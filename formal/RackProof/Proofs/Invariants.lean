import RackProof.Rack.Interpret
import RackProof.Rack.Connection
import RackProof.Proofs.Oracle
import RackProof.Proofs.Response

/-!
# Oracle safety, anti-smuggling, Rack 3, and connection invariants

These theorems extend `RackProof.Proofs.Oracle` from top-level `.accept`
outcomes to **every** reachable leaf outcome across `choice`, `discouraged`,
lenient parsing, and autocorrection paths, as well as connection-level
progress in `RackProof.Rack.Connection`.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

/-! ## Outcome traversal predicates -/

/-- Every `.accept` leaf reachable in `o` (through `choice` and `discouraged`)
satisfies `P`. -/
@[simp] def Outcome.AllAccepts (P : Request → Nat → Accept → Prop) : Outcome → Prop
  | .accept req n a => P req n a
  | .choice _ _ alts => ∀ o ∈ alts, o.AllAccepts P
  | .discouraged _ _ o => o.AllAccepts P
  | _ => True

/-- No `.accept` leaf is reachable anywhere in `o` (including inside `choice`
and `discouraged`). -/
@[simp] def Outcome.NoAccept (o : Outcome) : Prop :=
  o.AllAccepts (fun _ _ _ => False)

/-- Every `After` continuation (on both `.accept` and `.reject` leaves)
reachable in `o` satisfies `P`. -/
@[simp] def Outcome.AllAfter (P : After → Prop) : Outcome → Prop
  | .accept _ _ a => P a.after
  | .reject _ _ _ af => P af
  | .choice _ _ alts => ∀ o ∈ alts, o.AllAfter P
  | .discouraged _ _ o => o.AllAfter P
  | _ => True

/-- Whether a `Presence` requires the key to be present. -/
@[simp] def Presence.isRequired : Presence → Bool
  | .required => true
  | .requiredBy _ => true
  | .optional => false
  | .recommended _ => false

theorem Outcome.AllAccepts.mono {P Q : Request → Nat → Accept → Prop}
    (h : ∀ req n a, P req n a → Q req n a) :
    ∀ {o : Outcome}, o.AllAccepts P → o.AllAccepts Q
  | .incomplete _, _ => by simp
  | .reject _ _ _ _, _ => by simp
  | .unsupported _, _ => by simp
  | .accept req n a, hp => by simp only [Outcome.AllAccepts] at hp ⊢; exact h req n a hp
  | .choice _ _ alts, hp => by
    simp only [Outcome.AllAccepts] at hp ⊢
    intro o ho
    exact (hp o ho).mono h
  | .discouraged _ _ o, hp => by
    simp only [Outcome.AllAccepts] at hp ⊢
    exact hp.mono h
termination_by o => o

theorem Outcome.AllAfter.mono {P Q : After → Prop} (h : ∀ af, P af → Q af) :
    ∀ {o : Outcome}, o.AllAfter P → o.AllAfter Q
  | .incomplete _, _ => by simp
  | .reject _ _ _ af, hp => by simp only [Outcome.AllAfter] at hp ⊢; exact h af hp
  | .unsupported _, _ => by simp
  | .accept _ _ a, hp => by simp only [Outcome.AllAfter] at hp ⊢; exact h a.after hp
  | .choice _ _ alts, hp => by
    simp only [Outcome.AllAfter] at hp ⊢
    intro o ho
    exact (hp o ho).mono h
  | .discouraged _ _ o, hp => by
    simp only [Outcome.AllAfter] at hp ⊢
    exact hp.mono h
termination_by o => o

theorem Outcome.AllAccepts.and {P Q : Request → Nat → Accept → Prop} :
    ∀ {o : Outcome}, o.AllAccepts P → o.AllAccepts Q →
      o.AllAccepts (fun req n a => P req n a ∧ Q req n a)
  | .incomplete _, _, _ => by simp
  | .reject _ _ _ _, _, _ => by simp
  | .unsupported _, _, _ => by simp
  | .accept _ _ _, hp, hq => by simp only [Outcome.AllAccepts] at hp hq ⊢; exact ⟨hp, hq⟩
  | .choice _ _ _, hp, hq => by
    simp only [Outcome.AllAccepts] at hp hq ⊢
    intro o ho
    exact (hp o ho).and (hq o ho)
  | .discouraged _ _ _, hp, hq => by
    simp only [Outcome.AllAccepts] at hp hq ⊢
    exact hp.and hq
termination_by o => o

theorem Outcome.NoAccept.toAllAccepts {P : Request → Nat → Accept → Prop}
    {o : Outcome} (h : o.NoAccept) : o.AllAccepts P :=
  Outcome.AllAccepts.mono (fun _ _ _ hf => False.elim hf) h

theorem withHeadLength_allAccepts {P Q : Request → Nat → Accept → Prop} {n : Nat}
    (h : ∀ req m a, P req m a → Q req n { a with after := a.after.shift n }) :
    ∀ {o : Outcome}, o.AllAccepts P → (withHeadLength n o).AllAccepts Q
  | .incomplete _, _ => by simp [withHeadLength]
  | .reject _ _ _ _, _ => by simp [withHeadLength]
  | .unsupported _, _ => by simp [withHeadLength]
  | .accept req m a, hp => by simp only [withHeadLength, Outcome.AllAccepts] at hp ⊢; exact h req m a hp
  | .choice _ _ alts, hp => by
    simp only [withHeadLength, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact withHeadLength_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [withHeadLength, Outcome.AllAccepts] at hp ⊢
    exact withHeadLength_allAccepts h hp
termination_by o => o

theorem withHeadLength_noAccept {n : Nat} {o : Outcome} (h : o.NoAccept) :
    (withHeadLength n o).NoAccept :=
  withHeadLength_allAccepts (fun _ _ _ hf => hf) h

theorem withHeadLength_allAfter {P Q : After → Prop} {n : Nat}
    (h : ∀ af, P af → Q (af.shift n)) :
    ∀ {o : Outcome}, o.AllAfter P → (withHeadLength n o).AllAfter Q
  | .incomplete _, _ => by simp [withHeadLength]
  | .reject _ _ _ af, hp => by simp only [withHeadLength, Outcome.AllAfter] at hp ⊢; exact h af hp
  | .unsupported _, _ => by simp [withHeadLength]
  | .accept _ _ a, hp => by simp only [withHeadLength, Outcome.AllAfter] at hp ⊢; exact h a.after hp
  | .choice _ _ alts, hp => by
    simp only [withHeadLength, Outcome.AllAfter, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact withHeadLength_allAfter h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [withHeadLength, Outcome.AllAfter] at hp ⊢
    exact withHeadLength_allAfter h hp
termination_by o => o

theorem NonAccept.withHeadLength_toOutcome_noAccept {n : Nat} :
    ∀ {r : NonAccept}, r.toOutcome.NoAccept → (r.withHeadLength n).toOutcome.NoAccept
  | .incomplete _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .reject _ _ _ _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .unsupported _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .choice _ _ alts, h => by
    simp only [NonAccept.withHeadLength, NonAccept.toOutcome, Outcome.NoAccept,
      Outcome.AllAccepts, List.mem_map] at h ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact withHeadLength_noAccept (h o ho)

theorem NonAccept.withHeadLength_toOutcome_allAccepts {P Q : Request → Nat → Accept → Prop} {n : Nat}
    (h : ∀ req m a, P req m a → Q req n { a with after := a.after.shift n }) :
    ∀ {r : NonAccept}, r.toOutcome.AllAccepts P → (r.withHeadLength n).toOutcome.AllAccepts Q
  | .incomplete _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .reject _ _ _ _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .unsupported _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .choice _ _ alts, hp => by
    simp only [NonAccept.withHeadLength, NonAccept.toOutcome, Outcome.AllAccepts, List.mem_map] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact withHeadLength_allAccepts h (hp o ho)

theorem NonAccept.withHeadLength_toOutcome_allAfter {P Q : After → Prop} {n : Nat}
    (h : ∀ af, P af → Q (af.shift n)) :
    ∀ {r : NonAccept}, r.toOutcome.AllAfter P → (r.withHeadLength n).toOutcome.AllAfter Q
  | .incomplete _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .reject _ _ _ af, hp => by
    simp only [NonAccept.withHeadLength, NonAccept.toOutcome, Outcome.AllAfter] at hp ⊢
    exact h af hp
  | .unsupported _, _ => by simp [NonAccept.withHeadLength, NonAccept.toOutcome]
  | .choice _ _ alts, hp => by
    simp only [NonAccept.withHeadLength, NonAccept.toOutcome, Outcome.AllAfter, List.mem_map] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact withHeadLength_allAfter h (hp o ho)

theorem forceClose_allAccepts {P : Request → Nat → Accept → Prop} {c : Requirement} :
    ∀ {o : Outcome}, o.AllAccepts P → (forceClose c o).AllAccepts P
  | .incomplete _, _ => by simp [forceClose]
  | .reject _ _ _ (.next _), _ => by simp [forceClose]
  | .reject _ _ _ (.stop _), _ => by simp [forceClose]
  | .reject _ _ _ (.close _), _ => by simp [forceClose]
  | .unsupported _, _ => by simp [forceClose]
  | .accept _ _ _, hp => by simpa [forceClose] using hp
  | .choice _ _ alts, hp => by
    simp only [forceClose, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact forceClose_allAccepts (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [forceClose, Outcome.AllAccepts] at hp ⊢
    exact forceClose_allAccepts hp
termination_by o => o

theorem forceClose_noAccept {c : Requirement} {o : Outcome} (h : o.NoAccept) :
    (forceClose c o).NoAccept :=
  forceClose_allAccepts h

theorem forceClose_allAfter {P : After → Prop} {c : Requirement} (hc : P (.close c)) :
    ∀ {o : Outcome}, o.AllAfter P → (forceClose c o).AllAfter P
  | .incomplete _, _ => by simp [forceClose]
  | .reject _ _ _ (.next _), _ => by simpa [forceClose] using hc
  | .reject _ _ _ (.stop _), _ => by simpa [forceClose] using hc
  | .reject _ _ _ (.close _), hp => by simpa [forceClose] using hp
  | .unsupported _, _ => by simp [forceClose]
  | .accept _ _ _, hp => by simpa [forceClose] using hp
  | .choice _ _ alts, hp => by
    simp only [forceClose, Outcome.AllAfter, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact forceClose_allAfter hc (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [forceClose, Outcome.AllAfter] at hp ⊢
    exact forceClose_allAfter hc hp
termination_by o => o

theorem advising_noAccept (r : Requirement) (fb : RejectResponse) (rec_ : List Nat)
    (adv : Requirement) (d : String) (af : After) :
    ∀ o ∈ advising r fb rec_ adv d af, o.NoAccept := by
  intro o ho
  simp only [advising, List.mem_cons, List.not_mem_nil, or_false] at ho
  rcases ho with rfl | rfl <;> simp

theorem advising_allAfter {P : After → Prop} (r : Requirement) (fb : RejectResponse)
    (rec_ : List Nat) (adv : Requirement) (d : String) {af : After} (haf : P af) :
    ∀ o ∈ advising r fb rec_ adv d af, o.AllAfter P := by
  intro o ho
  simp only [advising, List.mem_cons, List.not_mem_nil, or_false] at ho
  rcases ho with rfl | rfl <;> simpa using haf

theorem wrapAll_allAccepts {P : Request → Nat → Accept → Prop} :
    ∀ (ws : List Wrapper) (inner : Outcome),
      (∀ w ∈ ws, ∀ o ∈ w.alternatives, o.AllAccepts P) →
      inner.AllAccepts P →
      (wrapAll ws inner).AllAccepts P
  | [], inner, _, hi => hi
  | w :: ws, inner, hws, hi => by
    apply wrapAll_allAccepts ws
    · intro w' hw'
      exact hws w' (List.mem_cons_of_mem w hw')
    · simp only [Outcome.AllAccepts]
      intro o ho
      simp only [List.mem_append, List.mem_singleton] at ho
      rcases ho with ho | rfl
      · exact hws w (List.mem_cons_self ..) o ho
      · unfold Wrapper.inner
        split <;> simpa using hi

theorem wrapAll_allAfter {P : After → Prop} :
    ∀ (ws : List Wrapper) (inner : Outcome),
      (∀ w ∈ ws, ∀ o ∈ w.alternatives, o.AllAfter P) →
      inner.AllAfter P →
      (wrapAll ws inner).AllAfter P
  | [], inner, _, hi => hi
  | w :: ws, inner, hws, hi => by
    apply wrapAll_allAfter ws
    · intro w' hw'
      exact hws w' (List.mem_cons_of_mem w hw')
    · simp only [Outcome.AllAfter]
      intro o ho
      simp only [List.mem_append, List.mem_singleton] at ho
      rcases ho with ho | rfl
      · exact hws w (List.mem_cons_self ..) o ho
      · unfold Wrapper.inner
        split <;> simpa using hi

/-- Every outcome returned by a `Decision` satisfies `P` on its `.accept` leaves. -/
@[simp] def Decision.AllAccepts (P : Request → Nat → Accept → Prop) (req : Request) : Decision → Prop
  | .refuse r => r.toOutcome.AllAccepts P
  | .deliver a => P req 0 a

@[simp] def Decision.NoAccept (req : Request) (d : Decision) : Prop :=
  d.AllAccepts (fun _ _ _ => False) req

@[simp] def Decision.AllAfter (P : After → Prop) : Decision → Prop
  | .refuse r => r.toOutcome.AllAfter P
  | .deliver a => P a.after

/-! ## Helper lemmas on `decide` -/

private theorem declines_noAccept (req : Request) (af : After) :
    ∀ (r : Requirement) (d : String) (alts : After → List Outcome),
      (r, d, alts) ∈
        ((if req.fields.any (fun f => f.name.contains 95) then
            [(Req.fieldNameUnderscore, "a field name contains an underscore",
              fun after => [Outcome.reject Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore" after])] else []) ++
         (if singletonFields.any (fun n => (fieldValues req.fields n).length > 1) then
            [(Req.singletonRepeated, "a field defined to carry a single value is repeated",
              fun after => [Outcome.reject Req.singletonRepeated .errorOrClose "a field defined to carry a single value is repeated" after])]
          else []) ++
         (if (((fieldValues req.fields (ascii "expect")).flatMap members).filter (· ≠ [])).any
               (fun m => m.map lower ≠ ascii "100-continue") then
            [(Req.expectUnknown, "an expectation other than 100-continue",
              fun after => [Outcome.reject Req.expectUnknown (.exactly [417]) "an expectation other than 100-continue" after])] else []) ++
         (if ¬ supportedMethods.contains req.line.method then
            [(Req.methodUnrecognized, "a method the server need not implement", fun after =>
               advising Req.methodUnrecognized .errorOrClose [501, 405] Req.methodNotImplemented
                 "a method the server need not implement" after)] else []) ++
         (if req.line.minor ≠ 48 ∧ req.line.minor ≠ 49 then
            [(Req.versionMinor, "HTTP/1 minor version above 1", fun (after : After) =>
               ([.discouraged Req.versionMinor "refusing an HTTP/1 minor version above 1"
                 (.reject Req.versionMinor .errorOrClose "HTTP/1 minor version above 1" after)] : List Outcome))] else []) ++
         (if (fieldValues req.fields (ascii "host")).any hasEmptyHostValue then
            [(Req.emptyAuthority, "an empty Host, so the target URI's authority is empty",
              fun after => [Outcome.reject Req.emptyAuthority .clientError "an empty Host, so the target URI's authority is empty" after])]
          else if (fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
              (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false) then
            [(Req.emptyAuthority, "no Host, so the target URI's authority is empty",
              fun after => [Outcome.reject Req.emptyAuthority .clientError "no Host, so the target URI's authority is empty" after])] else []) ++
         (if (fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
              (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false) then
            [(Req.hostIpv6ZoneId, "an IPv6 address literal with an RFC 6874 zone identifier",
              fun after => [Outcome.reject Req.hostIpv6ZoneId .status400 "an IPv6 address literal with an RFC 6874 zone identifier" after])] else []) ++
         (if (fieldValues req.fields (ascii "host")).any hasHostPortOverflow ||
              (match classifyTarget req.line.target with | .absolute a _ _ _ => hasHostPortOverflow a | _ => false) then
            [(Req.hostInvalid, "a Host port outside the 16-bit TCP port range",
              fun after => [Outcome.reject Req.hostInvalid .status400 "a Host port outside the 16-bit TCP port range" after])] else []) ++
         (if objectionablePath req.line.target then
            [(Req.pathInfoRestricted, "a path the server may find objectionable",
              fun after => [Outcome.reject Req.pathInfoRestricted .errorOrClose "a path the server may find objectionable" after])] else []) ++
         (sizeRefusals req).map (fun (r, resp, d) => (r, d, fun after => [Outcome.reject r resp d after]))) →
      ∀ o ∈ alts af, o.NoAccept := by
  intro r d alts hmem o ho
  simp only [List.mem_append, List.mem_map] at hmem
  rcases hmem with (((((((((h | h) | h) | h) | h) | h) | h) | h) | h) | h)
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩
    exact advising_noAccept _ _ _ _ _ _ o ho
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · split at h
    · simp at h; rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
    · cases hcond : ((fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
          (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false))
      · rw [hcond] at h; simp at h
      · rw [hcond] at h; simp only [↓reduceIte, List.mem_singleton, Prod.mk.injEq] at h
        rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · cases hcond : ((fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
        (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false))
    · rw [hcond] at h; simp at h
    · rw [hcond] at h; simp only [↓reduceIte, List.mem_singleton, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · split at h <;> simp at h <;> (rcases h with ⟨_, rfl, rfl, rfl⟩; simp at ho; subst ho; simp)
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simp
  · rcases h with ⟨⟨r', resp', d'⟩, _, heq⟩
    injection heq with _ h2
    injection h2 with _ h3
    subst h3
    simp at ho; subst ho; simp

private theorem declines_allAfter {P : After → Prop} (req : Request) {af : After} (haf : P af) :
    ∀ (r : Requirement) (d : String) (alts : After → List Outcome),
      (r, d, alts) ∈
        ((if req.fields.any (fun f => f.name.contains 95) then
            [(Req.fieldNameUnderscore, "a field name contains an underscore",
              fun after => [Outcome.reject Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore" after])] else []) ++
         (if singletonFields.any (fun n => (fieldValues req.fields n).length > 1) then
            [(Req.singletonRepeated, "a field defined to carry a single value is repeated",
              fun after => [Outcome.reject Req.singletonRepeated .errorOrClose "a field defined to carry a single value is repeated" after])]
          else []) ++
         (if (((fieldValues req.fields (ascii "expect")).flatMap members).filter (· ≠ [])).any
               (fun m => m.map lower ≠ ascii "100-continue") then
            [(Req.expectUnknown, "an expectation other than 100-continue",
              fun after => [Outcome.reject Req.expectUnknown (.exactly [417]) "an expectation other than 100-continue" after])] else []) ++
         (if ¬ supportedMethods.contains req.line.method then
            [(Req.methodUnrecognized, "a method the server need not implement", fun after =>
               advising Req.methodUnrecognized .errorOrClose [501, 405] Req.methodNotImplemented
                 "a method the server need not implement" after)] else []) ++
         (if req.line.minor ≠ 48 ∧ req.line.minor ≠ 49 then
            [(Req.versionMinor, "HTTP/1 minor version above 1", fun (after : After) =>
               ([.discouraged Req.versionMinor "refusing an HTTP/1 minor version above 1"
                 (.reject Req.versionMinor .errorOrClose "HTTP/1 minor version above 1" after)] : List Outcome))] else []) ++
         (if (fieldValues req.fields (ascii "host")).any hasEmptyHostValue then
            [(Req.emptyAuthority, "an empty Host, so the target URI's authority is empty",
              fun after => [Outcome.reject Req.emptyAuthority .clientError "an empty Host, so the target URI's authority is empty" after])]
          else if (fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
              (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false) then
            [(Req.emptyAuthority, "no Host, so the target URI's authority is empty",
              fun after => [Outcome.reject Req.emptyAuthority .clientError "no Host, so the target URI's authority is empty" after])] else []) ++
         (if (fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
              (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false) then
            [(Req.hostIpv6ZoneId, "an IPv6 address literal with an RFC 6874 zone identifier",
              fun after => [Outcome.reject Req.hostIpv6ZoneId .status400 "an IPv6 address literal with an RFC 6874 zone identifier" after])] else []) ++
         (if (fieldValues req.fields (ascii "host")).any hasHostPortOverflow ||
              (match classifyTarget req.line.target with | .absolute a _ _ _ => hasHostPortOverflow a | _ => false) then
            [(Req.hostInvalid, "a Host port outside the 16-bit TCP port range",
              fun after => [Outcome.reject Req.hostInvalid .status400 "a Host port outside the 16-bit TCP port range" after])] else []) ++
         (if objectionablePath req.line.target then
            [(Req.pathInfoRestricted, "a path the server may find objectionable",
              fun after => [Outcome.reject Req.pathInfoRestricted .errorOrClose "a path the server may find objectionable" after])] else []) ++
         (sizeRefusals req).map (fun (r, resp, d) => (r, d, fun after => [Outcome.reject r resp d after]))) →
      ∀ o ∈ alts af, o.AllAfter P := by
  intro r d alts hmem o ho
  simp only [List.mem_append, List.mem_map] at hmem
  rcases hmem with (((((((((h | h) | h) | h) | h) | h) | h) | h) | h) | h)
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩
    exact advising_allAfter _ _ _ _ _ haf o ho
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · split at h
    · simp at h; rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
    · cases hcond : ((fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
          (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false))
      · rw [hcond] at h; simp at h
      · rw [hcond] at h; simp only [↓reduceIte, List.mem_singleton, Prod.mk.injEq] at h
        rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · cases hcond : ((fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
        (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false))
    · rw [hcond] at h; simp at h
    · rw [hcond] at h; simp only [↓reduceIte, List.mem_singleton, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · split at h <;> simp at h <;> (rcases h with ⟨_, rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf)
  · split at h <;> simp at h
    rcases h with ⟨rfl, rfl, rfl⟩; simp at ho; subst ho; simpa using haf
  · rcases h with ⟨⟨r', resp', d'⟩, _, heq⟩
    injection heq with _ h2
    injection h2 with _ h3
    subst h3
    simp at ho; subst ho; simpa using haf

private theorem frame_refuse_noAccept (req : Request) (rest : Bytes) (r : NonAccept)
    (hf : frame req rest = .refuse r) : r.toOutcome.NoAccept := by
  unfold frame at hf
  dsimp only at hf
  split at hf
  · split at hf
    · injection hf with h; subst h; simp [NonAccept.toOutcome]
    · split at hf
      · injection hf with h; subst h; simp [NonAccept.toOutcome]
      · split at hf
        · injection hf with h; subst h; simp [NonAccept.toOutcome]
        · split at hf
          · split at hf
            · injection hf with h; subst h
              simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
              exact advising_noAccept _ _ _ _ _ _
            · split at hf
              · unfold frameKnownCodings at hf
                dsimp only at hf
                cases hdc : decodeChunked false rest with
                | done c t e w =>
                  rw [hdc] at hf
                  dsimp only at hf
                  split at hf
                  · cases hf
                  · injection hf with h; subst h; simp [NonAccept.toOutcome]
                | incomplete _ =>
                  rw [hdc] at hf
                  injection hf with h; subst h
                  simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                  exact advising_noAccept _ _ _ _ _ _
                | malformed _ =>
                  rw [hdc] at hf
                  injection hf with h; subst h
                  simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                  exact advising_noAccept _ _ _ _ _ _
              · injection hf with h; subst h
                simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                exact advising_noAccept _ _ _ _ _ _
          · split at hf
            · injection hf with h; subst h; simp [NonAccept.toOutcome]
            · injection hf with h; subst h
              simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
              exact advising_noAccept _ _ _ _ _ _
            · cases hf
  · split at hf
    · injection hf with h; subst h; simp [NonAccept.toOutcome]
    · cases hms : ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) with
      | nil => rw [hms] at hf; cases hf
      | cons first tail =>
        rw [hms] at hf
        dsimp only at hf
        split at hf
        · injection hf with h; subst h; simp [NonAccept.toOutcome]
        · split at hf
          · injection hf with h; subst h; simp [NonAccept.toOutcome]
          · split at hf
            · injection hf with h; subst h; simp [NonAccept.toOutcome]
            · cases hf

/-- Core structural invariant of `decide`: every `.accept` leaf produced by
`decide req rest` originates from a valid host, valid framing, and `expectations`
of a shape constructed from `req` and `frame req rest`. -/
theorem decide_allAccepts_core (req : Request) (rest : Bytes)
    {P : Request → Nat → Accept → Prop}
    (hbody : ∀ (content : Bytes) (trailers : List Field) (wire : Nat)
        (cl : Option (List Bytes)) (pres : Presence)
        (fRej : List (Requirement × RejectResponse × String))
        (close : Option Requirement) (lenient : Option (Requirement × String)),
      req.line.major = 49 →
      (fieldValues req.fields (ascii "host")).length ≤ 1 →
      (req.line.minor ≠ 48 → (fieldValues req.fields (ascii "host")).length = 1) →
      (∀ h ∈ fieldValues req.fields (ascii "host"), isHostValue h = true) →
      frame req rest = .body content trailers wire cl pres fRej close lenient →
      ∀ (s : Shape),
        s.body = content →
        s.bodyWire = wire →
        s.contentLength = cl →
        s.trailers = trailers →
        s.pathInfoPresence = .required →
        (∀ p ∈ s.forbiddenKeys, ∃ lname, p.1 = envKey lname) →
        (∀ r, close = some r → s.after = .close r) →
        (s.after = .next wire ∨ ∃ r, s.after = .close r) →
        P req 0 (expectations s)) :
    (decide req rest).AllAccepts P req := by
  unfold decide
  dsimp +zetaHave only
  have hdecl : ∀ af, ∀ x ∈
      ((if req.fields.any (fun f => f.name.contains 95) then
          [(Req.fieldNameUnderscore, "a field name contains an underscore",
            fun after => [Outcome.reject Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore" after])] else []) ++
       (if singletonFields.any (fun n => (fieldValues req.fields n).length > 1) then
          [(Req.singletonRepeated, "a field defined to carry a single value is repeated",
            fun after => [Outcome.reject Req.singletonRepeated .errorOrClose "a field defined to carry a single value is repeated" after])]
        else []) ++
       (if (((fieldValues req.fields (ascii "expect")).flatMap members).filter (· ≠ [])).any
             (fun m => m.map lower ≠ ascii "100-continue") then
          [(Req.expectUnknown, "an expectation other than 100-continue",
            fun after => [Outcome.reject Req.expectUnknown (.exactly [417]) "an expectation other than 100-continue" after])] else []) ++
       (if ¬ supportedMethods.contains req.line.method then
          [(Req.methodUnrecognized, "a method the server need not implement", fun after =>
             advising Req.methodUnrecognized .errorOrClose [501, 405] Req.methodNotImplemented
               "a method the server need not implement" after)] else []) ++
       (if req.line.minor ≠ 48 ∧ req.line.minor ≠ 49 then
          [(Req.versionMinor, "HTTP/1 minor version above 1", fun (after : After) =>
             ([.discouraged Req.versionMinor "refusing an HTTP/1 minor version above 1"
               (.reject Req.versionMinor .errorOrClose "HTTP/1 minor version above 1" after)] : List Outcome))] else []) ++
       (if (fieldValues req.fields (ascii "host")).any hasEmptyHostValue then
          [(Req.emptyAuthority, "an empty Host, so the target URI's authority is empty",
            fun after => [Outcome.reject Req.emptyAuthority .clientError "an empty Host, so the target URI's authority is empty" after])]
        else if (fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
            (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false) then
          [(Req.emptyAuthority, "no Host, so the target URI's authority is empty",
            fun after => [Outcome.reject Req.emptyAuthority .clientError "no Host, so the target URI's authority is empty" after])] else []) ++
       (if (fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
            (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false) then
          [(Req.hostIpv6ZoneId, "an IPv6 address literal with an RFC 6874 zone identifier",
            fun after => [Outcome.reject Req.hostIpv6ZoneId .status400 "an IPv6 address literal with an RFC 6874 zone identifier" after])] else []) ++
       (if (fieldValues req.fields (ascii "host")).any hasHostPortOverflow ||
            (match classifyTarget req.line.target with | .absolute a _ _ _ => hasHostPortOverflow a | _ => false) then
          [(Req.hostInvalid, "a Host port outside the 16-bit TCP port range",
            fun after => [Outcome.reject Req.hostInvalid .status400 "a Host port outside the 16-bit TCP port range" after])] else []) ++
       (if objectionablePath req.line.target then
          [(Req.pathInfoRestricted, "a path the server may find objectionable",
            fun after => [Outcome.reject Req.pathInfoRestricted .errorOrClose "a path the server may find objectionable" after])] else []) ++
       (sizeRefusals req).map (fun (r, resp, d) => (r, d, fun after => [Outcome.reject r resp d after]))),
      ∀ o ∈ x.2.2 af, o.NoAccept := by
    intro af ⟨r, d, alts⟩ hx
    exact declines_noAccept req af r d alts hx
  have hrefuse : ∀ (decls : List (Requirement × String × (After → List Outcome)))
      (r : Requirement) (resp : RejectResponse) (d : String) (af : After),
      (∀ x ∈ decls, ∀ o ∈ x.2.2 af, o.NoAccept) →
      (if decls = [] then Decision.refuse (.reject r resp d af)
       else Decision.refuse (.choice r d (.reject r resp d af :: decls.flatMap (fun (_, _, alts) => alts af)))).AllAccepts P req := by
    intro decls r resp d af hd
    split
    · simp [NonAccept.toOutcome]
    · simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts]
      intro o ho
      simp only [List.mem_cons, List.mem_flatMap] at ho
      rcases ho with rfl | ⟨x, hx, ho⟩
      · simp
      · exact (hd x hx o ho).toAllAccepts
  have hrefuseAdv : ∀ (decls : List (Requirement × String × (After → List Outcome)))
      (r : Requirement) (rec_ : List Nat) (adv : Requirement) (d : String)
      (af : After) (also : List Outcome),
      (∀ x ∈ decls, ∀ o ∈ x.2.2 af, o.NoAccept) →
      (∀ o ∈ also, o.NoAccept) →
      (Decision.refuse (.choice r d (advising r .errorOrClose rec_ adv d af ++ also ++
        decls.flatMap (fun (_, _, alts) => alts af)))).AllAccepts P req := by
    intro decls r rec_ adv d af also hd halso
    simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts]
    intro o ho
    simp only [List.mem_append, List.mem_flatMap] at ho
    rcases ho with (ho | ho) | ⟨x, hx, ho⟩
    · exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
    · exact (halso o ho).toAllAccepts
    · exact (hd x hx o ho).toAllAccepts
  by_cases hmaj : req.line.major ≠ 49
  · rw [ite_eq_left_of_eq_true _ _ (eq_true hmaj)]
    simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts]
    intro o ho
    exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
  · rw [ite_eq_right_of_eq_false _ _ (eq_false hmaj)]
    have hmaj49 : req.line.major = 49 := Classical.byContradiction hmaj
    by_cases hctrl : req.line.target.any isControl = true
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hctrl)]
      exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hctrl)]
      by_cases hempty : hasEmptyHost req.line.target = true
      · rw [ite_eq_left_of_eq_true _ _ (eq_true hempty)]
        exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
      · rw [ite_eq_right_of_eq_false _ _ (eq_false hempty)]
        split
        · rename_i hparts
          by_cases hconn : req.line.method = ascii "CONNECT"
          · rw [ite_eq_left_of_eq_true _ _ (eq_true hconn)]
            by_cases hbadp : (stripHierarchicalScheme req.line.target).isNone = true ∧ hasBadPort req.line.target = true
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hbadp)]
              exact hrefuse _ _ _ _ _ (hdecl _)
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hbadp)]
              exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
          · rw [ite_eq_right_of_eq_false _ _ (eq_false hconn)]
            by_cases hother : isOtherSchemeURI req.line.target = true
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hother)]
              exact hrefuse _ _ _ _ _ (hdecl _)
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hother)]
              by_cases hms : isMethodSpecificTarget req.line.method (classifyTarget req.line.target) = true
              · rw [ite_eq_left_of_eq_true _ _ (eq_true hms)]
                exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
              · rw [ite_eq_right_of_eq_false _ _ (eq_false hms)]
                by_cases hof : req.line.target.head? = some 47
                · rw [ite_eq_left_of_eq_true _ _ (eq_true hof)]
                  exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
                · rw [ite_eq_right_of_eq_false _ _ (eq_false hof)]
                  by_cases h10 : req.line.minor = 48 ∧ (stripHierarchicalScheme req.line.target).isNone = true
                  · rw [ite_eq_left_of_eq_true _ _ (eq_true h10)]
                    exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
                  · rw [ite_eq_right_of_eq_false _ _ (eq_false h10)]
                    exact hrefuseAdv _ _ _ _ _ _ [] (hdecl _) (by simp)
        · rename_i paths pathPresence query authority hparts
          have hpathReq : pathPresence = .required := by
            by_cases hconn : req.line.method = ascii "CONNECT"
            · simp only [hconn, ↓reduceIte] at hparts
              cases ht : classifyTarget req.line.target <;> rw [ht] at hparts <;> simp at hparts
              exact hparts.2.1.symm
            · simp only [hconn, ↓reduceIte] at hparts
              cases ht : classifyTarget req.line.target <;> rw [ht] at hparts <;>
                simp only [targetParts] at hparts
              · injection hparts with h; injection h with _ h2; injection h2 with h3 _; exact h3.symm
              · injection hparts with h; injection h with _ h2; injection h2 with h3 _; exact h3.symm
              · split at hparts
                · injection hparts with h; injection h with _ h2; injection h2 with h3 _; exact h3.symm
                · cases hparts
              · cases hparts
              · cases hparts
              · cases hparts
          by_cases hdup : (fieldValues req.fields (ascii "host")).length > 1
          · rw [ite_eq_left_of_eq_true _ _ (eq_true hdup)]
            exact hrefuse _ _ _ _ _ (hdecl _)
          · rw [ite_eq_right_of_eq_false _ _ (eq_false hdup)]
            have hhost_le : (fieldValues req.fields (ascii "host")).length ≤ 1 := by omega
            by_cases hmiss : req.line.minor ≠ 48 ∧ (fieldValues req.fields (ascii "host")).length = 0
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hmiss)]
              exact hrefuse _ _ _ _ _ (hdecl _)
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hmiss)]
              have hhost_11 : req.line.minor ≠ 48 → (fieldValues req.fields (ascii "host")).length = 1 := by
                intro hm
                have hne : (fieldValues req.fields (ascii "host")).length ≠ 0 := fun h0 => hmiss ⟨hm, h0⟩
                omega
              by_cases hinv : (fieldValues req.fields (ascii "host")).any (fun h => ¬ isHostValue h) = true
              · rw [ite_eq_left_of_eq_true _ _ (eq_true hinv)]
                exact hrefuse _ _ _ _ _ (hdecl _)
              · rw [ite_eq_right_of_eq_false _ _ (eq_false hinv)]
                have hhost_valid : ∀ h ∈ fieldValues req.fields (ascii "host"), isHostValue h = true := by
                  intro h hh
                  simp only [List.any_eq_true, decide_eq_true_eq, not_exists, not_and,
                    Classical.not_not] at hinv
                  exact hinv h hh
                cases hfr : frame req rest with
                | refuse r =>
                  have hrna := frame_refuse_noAccept req rest r hfr
                  cases r with
                  | reject q resp det af => exact hrefuse _ q resp det _ (hdecl _)
                  | incomplete q => simp [NonAccept.toOutcome]
                  | unsupported why => simp [NonAccept.toOutcome]
                  | choice q det alts =>
                    dsimp only
                    cases (if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                           else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                           else none) with
                    | some c =>
                      simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts,
                        List.mem_map]
                      rintro _ ⟨o, ho, rfl⟩
                      simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts] at hrna
                      exact (forceClose_noAccept (hrna o ho)).toAllAccepts
                    | none => exact hrna.toAllAccepts
                | body content trailers wire contentLength presence framingRejects close lenient =>
                  dsimp only
                  have hclose : ∀ r, close = some r →
                      (match (match close with
                        | some r => some r
                        | none =>
                          if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                          else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                          else none) with
                       | some c => After.close c
                       | none => After.next wire) = .close r := by
                    intro r hr; subst hr; rfl
                  have hafter : (match (match close with
                        | some r => some r
                        | none =>
                          if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                          else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                          else none) with
                       | some c => After.close c
                       | none => After.next wire) = .next wire ∨
                      ∃ r, (match (match close with
                        | some r => some r
                        | none =>
                          if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                          else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                          else none) with
                       | some c => After.close c
                       | none => After.next wire) = .close r := by
                    cases (match close with
                        | some r => some r
                        | none =>
                          if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                          else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                          else none) with
                    | none => left; rfl
                    | some c => right; exact ⟨c, rfl⟩
                  have hshape : ∀ (fields : List PField) (ir mr br lr : Requirement)
                      (kr : List (String × Requirement)) (akr : Option Requirement),
                      P req 0 (expectations
                        { method := req.line.method, pathInfo := paths, pathInfoPresence := pathPresence,
                          query := query,
                          protocols :=
                            if req.line.minor = 48 ∨ req.line.minor = 49 then [ascii "HTTP/1." ++ [req.line.minor]]
                            else [ascii "HTTP/1.1", ascii "HTTP/1." ++ [req.line.minor]],
                          fields := fields, hostOverride := authority, body := content, bodyWire := wire,
                          trailers := trailers,
                          contentLength := contentLength, contentLengthPresence := presence,
                          invokeRequirement := ir, methodRequirement := mr, bodyRequirement := br,
                          lengthRequirement := lr, keyRequirements := kr, allKeysRequirement := akr,
                          after := match (match close with
                            | some r => some r
                            | none =>
                              if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                              else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                              else none) with
                            | some c => After.close c
                            | none => After.next wire,
                          forbiddenKeys := if fields.length < req.fields.length then
                            (req.fields.filter fun f => f.name.contains 95).map fun u => (envKey (u.name.map lower), Req.fieldNameUnderscore)
                            else [] }) := by
                    intro fields ir mr br lr kr akr
                    apply hbody content trailers wire contentLength presence framingRejects close lenient
                      hmaj49 hhost_le hhost_11 hhost_valid hfr
                    · rfl
                    · rfl
                    · rfl
                    · rfl
                    · exact hpathReq
                    · intro p hp
                      by_cases hfl : fields.length < req.fields.length
                      · simp only [hfl, ↓reduceIte, List.mem_map] at hp
                        rcases hp with ⟨u, _, rfl⟩
                        exact ⟨u.name.map lower, rfl⟩
                      · simp only [hfl, ↓reduceIte, List.not_mem_nil] at hp
                    · exact hclose
                    · exact hafter
                  split
                  · simp only [Decision.AllAccepts]
                    apply hbody content trailers wire contentLength presence framingRejects close lenient
                      hmaj49 hhost_le hhost_11 hhost_valid hfr
                    · rfl
                    · rfl
                    · rfl
                    · rfl
                    · exact hpathReq
                    · intro p hp
                      by_cases hfl : (if (req.fields.filter fun f => f.name.contains 95).any (fun u =>
                          ["CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_HOST", "HTTP_TRANSFER_ENCODING"].contains (envKey (u.name.map lower)) ||
                            req.fields.any (fun f => envKey (f.name.map lower) = envKey (u.name.map lower) ∧ f.name.map lower ≠ u.name.map lower))
                          then req.fields.filter fun f => ¬ f.name.contains 95 else req.fields).length < req.fields.length
                      · simp only [hfl, ↓reduceIte, List.mem_map] at hp
                        rcases hp with ⟨u, _, rfl⟩
                        exact ⟨u.name.map lower, rfl⟩
                      · simp only [hfl, ↓reduceIte, List.not_mem_nil] at hp
                    · intro r hr; subst hr; rfl
                    · dsimp only
                      cases close with
                      | some c => right; exact ⟨c, rfl⟩
                      | none =>
                        dsimp only
                        by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true hc1)]; right; exact ⟨_, rfl⟩
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false hc1)]
                          by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
                          · rw [ite_eq_left_of_eq_true _ _ (eq_true hc2)]; right; exact ⟨_, rfl⟩
                          · rw [ite_eq_right_of_eq_false _ _ (eq_false hc2)]; left; rfl
                  · rename_i last earlier hrev
                    have hws : ∀ (w : Wrapper), w ∈ last :: earlier → ∀ o ∈ w.alternatives, o.AllAccepts P := by
                      intro w hw o ho
                      rw [← hrev, List.mem_reverse] at hw
                      simp only [List.mem_append] at hw
                      rcases hw with ((((((((((((((hw | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw) | hw)
                      · -- underscoreWrappers
                        by_cases hu : (req.fields.filter fun f => f.name.contains 95) = []
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true hu)] at hw; simp at hw
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false hu)] at hw
                          simp only [List.mem_singleton] at hw; subst hw
                          simp only [List.mem_append, List.mem_singleton] at ho
                          rcases ho with rfl | ho
                          · simp
                          · split at ho
                            · simp at ho
                            · simp only [List.mem_singleton] at ho; subst ho
                              simp only [Outcome.AllAccepts]
                              apply hbody content trailers wire contentLength presence framingRejects close lenient
                                hmaj49 hhost_le hhost_11 hhost_valid hfr
                              · rfl
                              · rfl
                              · rfl
                              · rfl
                              · exact hpathReq
                              · intro p hp
                                by_cases hfl : (req.fields.filter fun f => ¬ f.name.contains 95).length < req.fields.length
                                · simp only [hfl, ↓reduceIte, List.mem_map] at hp
                                  rcases hp with ⟨u, _, rfl⟩
                                  exact ⟨u.name.map lower, rfl⟩
                                · simp only [hfl, ↓reduceIte, List.not_mem_nil] at hp
                              · intro r hr; subst hr; rfl
                              · dsimp only
                                cases close with
                                | some c => right; exact ⟨c, rfl⟩
                                | none =>
                                  dsimp only
                                  by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
                                  · rw [ite_eq_left_of_eq_true _ _ (eq_true hc1)]; right; exact ⟨_, rfl⟩
                                  · rw [ite_eq_right_of_eq_false _ _ (eq_false hc1)]
                                    by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
                                    · rw [ite_eq_left_of_eq_true _ _ (eq_true hc2)]; right; exact ⟨_, rfl⟩
                                    · rw [ite_eq_right_of_eq_false _ _ (eq_false hc2)]; left; rfl
                      · -- lenient sec wrapper
                        cases lenient with
                        | none => simp at hw
                        | some pair =>
                          rcases pair with ⟨r, det⟩
                          dsimp only at hw
                          by_cases hobs : r.id = Req.obsFold.id
                          · rw [ite_eq_left_of_eq_true _ _ (eq_true hobs)] at hw
                            simp only [List.mem_singleton] at hw; subst hw
                            simp only [List.mem_singleton] at ho; subst ho; simp
                          · rw [ite_eq_right_of_eq_false _ _ (eq_false hobs)] at hw
                            by_cases hctl : r.id = Req.fieldValueNul.id ∨ r.id = Req.fieldValueControl.id
                            · rw [ite_eq_left_of_eq_true _ _ (eq_true hctl)] at hw
                              simp only [List.mem_singleton] at hw; subst hw
                              simp only [List.mem_singleton] at ho; subst ho; simp
                            · rw [ite_eq_right_of_eq_false _ _ (eq_false hctl)] at hw; simp at hw
                      · -- framingRejects
                        simp only [List.mem_map] at hw
                        rcases hw with ⟨⟨r, resp, det⟩, _, rfl⟩
                        by_cases hcp : r.id = Req.chunkedParams.id
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true hcp)] at ho
                          simp only [List.mem_singleton] at ho; subst ho; simp
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false hcp)] at ho
                          by_cases h10 : r.id = Req.teHttp10.id ∧ fieldValues req.fields (ascii "content-length") = [] ∧
                              (req.line.method = ascii "POST" ∨ content ≠ [])
                          · rw [ite_eq_left_of_eq_true _ _ (eq_true h10)] at ho
                            exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
                          · rw [ite_eq_right_of_eq_false _ _ (eq_false h10)] at ho
                            by_cases hunk : r.id = Req.teUnknown.id
                            · rw [ite_eq_left_of_eq_true _ _ (eq_true hunk)] at ho
                              exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
                            · rw [ite_eq_right_of_eq_false _ _ (eq_false hunk)] at ho
                              simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                      · -- lenient outer wrapper
                        cases lenient with
                        | none => simp at hw
                        | some pair =>
                          rcases pair with ⟨r, det⟩
                          simp only [List.mem_singleton] at hw; subst hw
                          exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
                      · -- secTeAndCl
                        split at hw
                        · simp only [List.mem_singleton] at hw; subst hw
                          simp only [List.mem_singleton] at ho; subst ho; simp
                        · simp at hw
                      · -- targetUserinfo
                        split at hw
                        · simp only [List.mem_singleton] at hw; subst hw
                          simp only [List.mem_singleton] at ho; subst ho; simp
                        · simp at hw
                      · -- requestLine8000
                        by_cases h8000 : 1024 < req.line.method.length + req.line.target.length + 10 ∧
                            req.line.method.length + req.line.target.length + 10 ≤ limitRequestLine
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true h8000)] at hw
                          simp only [List.mem_singleton] at hw; subst hw
                          simp only [List.mem_singleton] at ho; subst ho; simp
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false h8000)] at hw; simp at hw
                      · -- optionsAsterisk
                        cases ht : classifyTarget req.line.target <;> rw [ht] at hw <;> simp at hw
                        subst hw; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                      · -- misdirectedHttps
                        cases ht : classifyTarget req.line.target <;> rw [ht] at hw <;> simp at hw
                        rcases hw with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                      · -- otherScheme
                        cases ht : classifyTarget req.line.target <;> rw [ht] at hw <;> simp at hw
                        rcases hw with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                      · -- http10RequestUriOrigin
                        cases ht : classifyTarget req.line.target <;> rw [ht] at hw <;> simp at hw
                        rcases hw with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                      · -- getContentFraming
                        split at hw
                        · simp only [List.mem_singleton] at hw; subst hw
                          simp only [mayReject, List.mem_singleton] at ho; subst ho; simp
                        · simp at hw
                      · -- http10PostCl / http10BodyCl
                        split at hw
                        · split at hw
                          · simp only [List.mem_singleton] at hw; subst hw
                            exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
                          · split at hw
                            · simp only [List.mem_singleton] at hw; subst hw
                              exact (advising_noAccept _ _ _ _ _ _ o ho).toAllAccepts
                            · simp at hw
                        · simp at hw
                      · -- traceLoopback
                        split at hw
                        · split at hw <;> (simp only [List.mem_singleton] at hw; subst hw; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp)
                        · simp at hw
                      · -- remaining declines
                        simp only [List.mem_map, List.mem_filter] at hw
                        rcases hw with ⟨⟨r, det, alts⟩, ⟨hmem, _⟩, rfl⟩
                        exact (declines_noAccept req _ r det alts hmem o ho).toAllAccepts
                    simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts]
                    intro o ho
                    simp only [List.mem_append, List.mem_singleton] at ho
                    rcases ho with ho | rfl
                    · exact hws last (List.mem_cons_self ..) o ho
                    · unfold Wrapper.inner
                      split
                      · simp only [Outcome.AllAccepts]
                        apply wrapAll_allAccepts
                        · intro w hw
                          exact hws w (List.mem_cons_of_mem last (List.mem_reverse.mp hw))
                        · simp only [Outcome.AllAccepts]
                          apply hbody content trailers wire contentLength presence framingRejects close lenient
                            hmaj49 hhost_le hhost_11 hhost_valid hfr
                          · rfl
                          · rfl
                          · rfl
                          · rfl
                          · exact hpathReq
                          · intro p hp
                            by_cases hfl : (if (req.fields.filter fun f => f.name.contains 95).any (fun u =>
                                ["CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_HOST", "HTTP_TRANSFER_ENCODING"].contains (envKey (u.name.map lower)) ||
                                  req.fields.any (fun f => envKey (f.name.map lower) = envKey (u.name.map lower) ∧ f.name.map lower ≠ u.name.map lower))
                                then req.fields.filter fun f => ¬ f.name.contains 95 else req.fields).length < req.fields.length
                            · simp only [hfl, ↓reduceIte, List.mem_map] at hp
                              rcases hp with ⟨u, _, rfl⟩
                              exact ⟨u.name.map lower, rfl⟩
                            · simp only [hfl, ↓reduceIte, List.not_mem_nil] at hp
                          · intro r hr; subst hr; rfl
                          · dsimp only
                            cases close with
                            | some c => right; exact ⟨c, rfl⟩
                            | none =>
                              dsimp only
                              by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
                              · rw [ite_eq_left_of_eq_true _ _ (eq_true hc1)]; right; exact ⟨_, rfl⟩
                              · rw [ite_eq_right_of_eq_false _ _ (eq_false hc1)]
                                by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
                                · rw [ite_eq_left_of_eq_true _ _ (eq_true hc2)]; right; exact ⟨_, rfl⟩
                                · rw [ite_eq_right_of_eq_false _ _ (eq_false hc2)]; left; rfl
                      · apply wrapAll_allAccepts
                        · intro w hw
                          exact hws w (List.mem_cons_of_mem last (List.mem_reverse.mp hw))
                        · simp only [Outcome.AllAccepts]
                          apply hbody content trailers wire contentLength presence framingRejects close lenient
                            hmaj49 hhost_le hhost_11 hhost_valid hfr
                          · rfl
                          · rfl
                          · rfl
                          · rfl
                          · exact hpathReq
                          · intro p hp
                            by_cases hfl : (if (req.fields.filter fun f => f.name.contains 95).any (fun u =>
                                ["CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_HOST", "HTTP_TRANSFER_ENCODING"].contains (envKey (u.name.map lower)) ||
                                  req.fields.any (fun f => envKey (f.name.map lower) = envKey (u.name.map lower) ∧ f.name.map lower ≠ u.name.map lower))
                                then req.fields.filter fun f => ¬ f.name.contains 95 else req.fields).length < req.fields.length
                            · simp only [hfl, ↓reduceIte, List.mem_map] at hp
                              rcases hp with ⟨u, _, rfl⟩
                              exact ⟨u.name.map lower, rfl⟩
                            · simp only [hfl, ↓reduceIte, List.not_mem_nil] at hp
                          · intro r hr; subst hr; rfl
                          · dsimp only
                            cases close with
                            | some c => right; exact ⟨c, rfl⟩
                            | none =>
                              dsimp only
                              by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
                              · rw [ite_eq_left_of_eq_true _ _ (eq_true hc1)]; right; exact ⟨_, rfl⟩
                              · rw [ite_eq_right_of_eq_false _ _ (eq_false hc1)]
                                by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
                                · rw [ite_eq_left_of_eq_true _ _ (eq_true hc2)]; right; exact ⟨_, rfl⟩
                                · rw [ite_eq_right_of_eq_false _ _ (eq_false hc2)]; left; rfl

/-! ## Lifting lemmas from `decide` to `decideCorrecting`, `interpret`, `lenientOutcome`, and `judge` -/

theorem Decision.AllAccepts.mono {P Q : Request → Nat → Accept → Prop} {req : Request} :
    ∀ {d : Decision}, d.AllAccepts P req → (∀ r m a, P r m a → Q r m a) → d.AllAccepts Q req
  | .deliver _, h, hm => hm _ _ _ h
  | .refuse _, h, hm => Outcome.AllAccepts.mono hm h

theorem recoverTarget_keys (env : List EnvExpect) (path query : Bytes) :
    (env.map (recoverTarget path query)).map (·.key) = env.map (·.key) := by
  rw [List.map_map]
  rfl

theorem relabelTarget_allAccepts {path query : Bytes} {P : Request → Nat → Accept → Prop} :
    ∀ {o : Outcome},
      o.AllAccepts (fun r n a => P r n { a with env := a.env.map (recoverTarget path query) }) →
      (Outcome.relabelTarget path query o).AllAccepts P
  | .incomplete _, _ => by simp [Outcome.relabelTarget]
  | .reject _ _ _ _, _ => by simp [Outcome.relabelTarget]
  | .unsupported _, _ => by simp [Outcome.relabelTarget]
  | .accept _ _ _, h => by simp only [Outcome.relabelTarget, Outcome.AllAccepts] at h ⊢; exact h
  | .discouraged _ _ o, h => by
    simp only [Outcome.relabelTarget, Outcome.AllAccepts] at h ⊢
    exact relabelTarget_allAccepts (path := path) (query := query) h
  | .choice _ _ alts, h => by
    simp only [Outcome.relabelTarget, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at h ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact relabelTarget_allAccepts (path := path) (query := query) (h o ho)
termination_by o => o

theorem relabelTarget_allAfter {path query : Bytes} {P : After → Prop} :
    ∀ {o : Outcome}, o.AllAfter P → (Outcome.relabelTarget path query o).AllAfter P
  | .incomplete _, _ => by simp [Outcome.relabelTarget]
  | .reject _ _ _ _, h => by simp only [Outcome.relabelTarget, Outcome.AllAfter] at h ⊢; exact h
  | .unsupported _, _ => by simp [Outcome.relabelTarget]
  | .accept _ _ _, h => by simp only [Outcome.relabelTarget, Outcome.AllAfter] at h ⊢; exact h
  | .discouraged _ _ o, h => by
    simp only [Outcome.relabelTarget, Outcome.AllAfter] at h ⊢
    exact relabelTarget_allAfter (path := path) (query := query) h
  | .choice _ _ alts, h => by
    simp only [Outcome.relabelTarget, Outcome.AllAfter, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at h ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact relabelTarget_allAfter (path := path) (query := query) (h o ho)
termination_by o => o

theorem decideCorrecting_allAccepts {req : Request} {rest : Bytes}
    {P : Request → Nat → Accept → Prop}
    (h1 : (decide req rest).AllAccepts P req)
    (h2 : (decide { req with line := { req.line with target := autocorrectTarget req.line.target } } rest).AllAccepts
      (fun r m a => P r m { a with env := a.env.map (recoverTarget (originalPath req.line.target) (originalQuery req.line.target)) })
      { req with line := { req.line with target := autocorrectTarget req.line.target } }) :
    (decideCorrecting req rest).AllAccepts P req := by
  unfold decideCorrecting
  dsimp only
  cases hd : decide req rest with
  | deliver a => rw [hd] at h1; exact h1
  | refuse r =>
    rw [hd] at h1
    cases r with
    | incomplete q => exact h1
    | reject q resp d af => exact h1
    | unsupported why => exact h1
    | choice q d alts =>
      dsimp only
      split
      · cases hd2 : decide { req with line := { req.line with target := autocorrectTarget req.line.target } } rest with
        | deliver a =>
          rw [hd2] at h2
          simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts] at h1 h2 ⊢
          intro o ho
          simp only [List.mem_append, List.mem_singleton] at ho
          rcases ho with ho | rfl
          · exact h1 o ho
          · simpa [Outcome.relabelTarget] using h2
        | refuse r' =>
          rw [hd2] at h2
          cases r' with
          | incomplete _ | reject _ _ _ _ | unsupported _ => exact h1
          | choice r' d' alts' =>
            simp only [Decision.AllAccepts, NonAccept.toOutcome, Outcome.AllAccepts] at h1 h2 ⊢
            intro o ho
            simp only [List.mem_append, List.mem_singleton] at ho
            rcases ho with ho | rfl
            · exact h1 o ho
            · simpa [Outcome.AllAccepts] using relabelTarget_allAccepts (path := originalPath req.line.target) (query := originalQuery req.line.target) (o := .choice r' d' alts') (by simpa [Outcome.AllAccepts] using h2)
      · exact h1

theorem interpret_allAccepts {req : Request} {n : Nat} {rest : Bytes}
    {P Q : Request → Nat → Accept → Prop}
    (h : ∀ req' m a, P req' m a → Q req' n { a with after := a.after.shift n })
    (hd : (decideCorrecting req rest).AllAccepts P req) :
    (interpret req n rest).AllAccepts Q := by
  unfold interpret
  cases hdc : decideCorrecting req rest with
  | refuse r =>
    rw [hdc] at hd
    exact NonAccept.withHeadLength_toOutcome_allAccepts h hd
  | deliver a =>
    rw [hdc] at hd
    simpa using h req 0 a hd

theorem interpret_noAccept {req : Request} {n : Nat} {rest : Bytes}
    (hd : (decideCorrecting req rest).NoAccept req) :
    (interpret req n rest).NoAccept :=
  interpret_allAccepts (fun _ _ _ hf => hf) hd

theorem lenientOutcome_allAccepts {bs : Bytes} {P : Request → Nat → Accept → Prop}
    (h : ∀ lf req n rest devs, lenient lf bs = .ok req n rest devs →
      (interpret req n rest).AllAccepts P) :
    (lenientOutcome bs).AllAccepts P := by
  unfold lenientOutcome
  cases hl : lenient true bs with
  | fail r =>
    -- Every `fail` from `lenient` is a `NonAccept` with no `.accept` leaves.
    have hfail : r.toOutcome.NoAccept := by
      unfold lenient at hl
      cases hsc : lenientScan true [] [] [] bs with
      | none => rw [hsc] at hl; cases hl
      | some val =>
        rcases val with ⟨lines, rest, d₁⟩
        rw [hsc] at hl
        cases lines with
        | nil => cases hl
        | cons first ls =>
          dsimp only at hl
          cases hrl : lenientRequestLine first with
          | none =>
            rw [hrl] at hl; injection hl with hr; subst hr
            simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
            exact advising_noAccept _ _ _ _ _ _
          | some rl =>
            rw [hrl] at hl
            cases hfl : lenientFields ls [] [] with
            | ok _ => rw [hfl] at hl; cases hl
            | error err =>
              rw [hfl] at hl; injection hl with hr; subst hr
              -- Prove every `lenientFields` error has no `.accept` leaves.
              suffices ∀ (ls' : List Bytes) (acc : Folded) (devs : List Deviation) (e : NonAccept),
                  lenientFields ls' acc devs = .error e → e.toOutcome.NoAccept from
                this ls [] [] err hfl
              intro ls'
              induction ls' with
              | nil => intro _ _ _ he; cases he
              | cons l t ih =>
                intro acc devs e he
                unfold lenientFields at he
                split at he
                · cases acc with
                  | nil => exact ih _ _ _ he
                  | cons _ _ => exact ih _ _ _ he
                · cases hdw : l.dropWhile isTchar with
                  | nil =>
                    rw [hdw] at he; injection he with h'; subst h'
                    simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                    exact advising_noAccept _ _ _ _ _ _
                  | cons c r' =>
                    rw [hdw] at he
                    dsimp only at he
                    split at he
                    · injection he with h'; subst h'
                      simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                      exact advising_noAccept _ _ _ _ _ _
                    · split at he
                      · exact ih _ _ _ he
                      · split at he
                        · injection he with h'; subst h'; simp [NonAccept.toOutcome]
                        · injection he with h'; subst h'
                          simp only [NonAccept.toOutcome, Outcome.NoAccept, Outcome.AllAccepts]
                          exact advising_noAccept _ _ _ _ _ _
    exact hfail.toAllAccepts
  | incomplete => simp
  | ok req n rest devs =>
    dsimp only
    have hwrap : ∀ o, o.AllAccepts P →
        (let o := if devs.contains .obsFold then
           Outcome.discouraged Req.secObsFold "delivering a request with obsolete line folding" o else o
         if devs.contains .nul ∨ devs.contains .control ∨ devs.contains .bareCR then
           Outcome.discouraged Req.secFieldValueControl "delivering a request with a NUL, bare CR, or control octet in a field value" o
         else o).AllAccepts P := by
      intro o ho
      have ho1 : (if devs.contains .obsFold then
          Outcome.discouraged Req.secObsFold "delivering a request with obsolete line folding" o else o).AllAccepts P := by
        split
        · simp only [Outcome.AllAccepts]; exact ho
        · exact ho
      dsimp +zetaHave only
      by_cases hc2 : devs.contains .nul ∨ devs.contains .control ∨ devs.contains .bareCR
      · rw [ite_eq_left_of_eq_true _ _ (eq_true hc2)]; simp only [Outcome.AllAccepts]; exact ho1
      · rw [ite_eq_right_of_eq_false _ _ (eq_false hc2)]; exact ho1
    simp only [Outcome.AllAccepts]
    intro o ho
    simp only [List.mem_append, List.mem_map] at ho
    rcases ho with hrej | ⟨o', ho', rfl⟩
    · -- Rejections have no `.accept` leaves.
      have hrej_na : o.NoAccept := by
        have hstep3 : ∀ (xs : List Outcome), (∀ x ∈ xs, x.NoAccept) →
            ∀ x ∈ (if (req.fields.any (·.name.map lower = ascii "transfer-encoding")) ∧
                ((req.fields.any (·.name.map lower = ascii "content-length")) ∨ req.line.minor = 48) then
              xs.map (forceClose Req.teCloseAfter) else xs), x.NoAccept := by
          intro xs hxs x hx
          split at hx
          · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; exact forceClose_noAccept (hxs y hy)
          · exact hxs x hx
        have hstep2 : ∀ (xs : List Outcome), (∀ x ∈ xs, x.NoAccept) →
            ∀ x ∈ (if req.line.minor = 48 ∧ devs.all (· == Deviation.requestLineWhitespace) then
                xs.map (.discouraged Req.tolerant10 "rejecting an HTTP/1.0 request line for its whitespace")
              else if devs.all (· == Deviation.leadingEmptyLine) ∧ singleLeadingEmptyLine bs then
                xs.map (.discouraged Req.leadingEmptyLine "rejecting a request after one empty line")
              else xs), x.NoAccept := by
          intro xs hxs x hx
          split at hx
          · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; simpa using hxs y hy
          · split at hx
            · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; simpa using hxs y hy
            · exact hxs x hx
        apply hstep3 _ (hstep2 _ _) o hrej
        intro x hx
        cases hfold : devs.all (· == Deviation.obsFold) <;> rw [hfold] at hx
        · exact advising_noAccept _ _ _ _ _ _ x hx
        · simp only [↓reduceIte, List.mem_singleton] at hx; subst hx; simp
      exact hrej_na.toAllAccepts
    · apply hwrap
      simp only [List.mem_singleton] at ho'
      rcases ho' with rfl | has
      · exact h true req n rest devs hl
      · split at has
        · cases hl2 : lenient false bs with
          | ok req' n' rest' devs' =>
            rw [hl2] at has
            simp only [List.mem_singleton] at has; subst has
            exact h false req' n' rest' devs' hl2
          | incomplete =>
            rw [hl2] at has
            simp only [List.mem_singleton] at has; subst has; simp
          | fail _ => rw [hl2] at has; simp at has
        · simp at has

theorem mapAccepts_allAccepts {P Q : Request → Nat → Accept → Prop} {f : Accept → Accept}
    (h : ∀ q n a, P q n a → Q q n (f a)) :
    ∀ {o : Outcome}, o.AllAccepts P → (mapAccepts f o).AllAccepts Q
  | .incomplete _, _ => by simp [mapAccepts]
  | .reject _ _ _ _, _ => by simp [mapAccepts]
  | .unsupported _, _ => by simp [mapAccepts]
  | .accept q n a, hp => by simp only [mapAccepts, Outcome.AllAccepts] at hp ⊢; exact h q n a hp
  | .choice _ _ alts, hp => by
    simp only [mapAccepts, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact mapAccepts_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [mapAccepts, Outcome.AllAccepts] at hp ⊢
    exact mapAccepts_allAccepts h hp
termination_by o => o

theorem requireAgreement_allAccepts {P : Request → Nat → Accept → Prop} {o : Outcome}
    (hc : ∀ q n a, P q n a → P q n a.closeOnConflict)
    (h : o.AllAccepts P) : o.requireAgreement.AllAccepts P := by
  simp only [Outcome.requireAgreement]
  split
  · exact h
  · exact mapAccepts_allAccepts hc h

private theorem closeOnConflict_allAfter {P : After → Prop}
    (hc : P (.close Req.secFramingAgreement)) :
    ∀ {o : Outcome}, o.AllAfter P → (mapAccepts Accept.closeOnConflict o).AllAfter P
  | .accept _ _ a, hp => by
    simp only [mapAccepts, Outcome.AllAfter, Accept.closeOnConflict] at hp ⊢
    split <;> assumption
  | .choice _ _ alts, hp => by
    simp only [mapAccepts, Outcome.AllAfter, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact closeOnConflict_allAfter hc (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [mapAccepts, Outcome.AllAfter] at hp ⊢
    exact closeOnConflict_allAfter hc hp
  | .incomplete _, _ => by simp [mapAccepts]
  | .reject _ _ _ _, hp => by simpa [mapAccepts] using hp
  | .unsupported _, _ => by simp [mapAccepts]
termination_by o => o

theorem judge_allAccepts {bs : Bytes} {P : Request → Nat → Accept → Prop}
    (hstrict : ∀ h n, parseHead bs = .head h n →
      (interpret (Request.ofHead h) n (bs.drop n)).AllAccepts P)
    (hlenient : ∀ lf req n rest devs, lenient lf bs = .ok req n rest devs →
      (interpret req n rest).AllAccepts P)
    (hc : ∀ q n a, P q n a → P q n a.closeOnConflict := by
      intro q n a h
      cases ha : a.after <;> simpa only [Accept.closeOnConflict, ha] using h) :
    (judge bs).AllAccepts P := by
  unfold judge ofParse
  cases hp : parseHead bs with
  | incomplete => simp
  | invalid _ => exact requireAgreement_allAccepts hc (lenientOutcome_allAccepts hlenient)
  | head h n => exact hstrict h n hp

/-! ## 1. Anti-smuggling & HTTP/1.1 Host invariants -/

/-- When `Transfer-Encoding` is absent and `Content-Length` values conflict,
`frame` refuses the request. -/
theorem frame_conflicting_cl_refuses {req : Request} {rest : Bytes}
    (hte : fieldValues req.fields (ascii "transfer-encoding") = [])
    (hconf : (((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) |>.map decimal?).eraseDups.length > 1) :
    ∃ r, frame req rest = .refuse r := by
  unfold frame
  dsimp +zetaHave only
  simp only [hte, ne_eq, not_true_eq_false, ↓reduceIte]
  by_cases hempty : fieldValues req.fields (ascii "content-length") ≠ [] ∧
      ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) = []
  · rw [ite_eq_left_of_eq_true _ _ (eq_true hempty)]; exact ⟨_, rfl⟩
  · rw [ite_eq_right_of_eq_false _ _ (eq_false hempty)]
    cases hms : ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) with
    | nil =>
      rw [hms] at hconf
      simp at hconf
    | cons first tail =>
      rw [hms] at hconf
      dsimp only
      by_cases h1 : (first :: tail).any (fun v => (decimal? v).isNone) = true
      · rw [ite_eq_left_of_eq_true _ _ (eq_true h1)]; exact ⟨_, rfl⟩
      · rw [ite_eq_right_of_eq_false _ _ (eq_false h1)]
        rw [ite_eq_left_of_eq_true _ _ (eq_true hconf)]; exact ⟨_, rfl⟩

/-- **Anti-smuggling (conflicting Content-Length):** When `Transfer-Encoding` is
absent and `Content-Length` carries conflicting decimal values, `interpret`
never yields an `.accept` leaf anywhere (not even inside `choice` or
`discouraged`). -/
theorem interpret_conflicting_cl_no_accept (req : Request) (n : Nat) (rest : Bytes)
    (hte : fieldValues req.fields (ascii "transfer-encoding") = [])
    (hconf : (((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) |>.map decimal?).eraseDups.length > 1) :
    (interpret req n rest).NoAccept := by
  apply interpret_noAccept
  apply decideCorrecting_allAccepts
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ _ _ _ hfr
    obtain ⟨r, hr⟩ := frame_conflicting_cl_refuses hte hconf
    rw [hr] at hfr; cases hfr
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ _ _ _ hfr
    obtain ⟨r, hr⟩ := frame_conflicting_cl_refuses (req := { req with line := { req.line with target := autocorrectTarget req.line.target } }) hte hconf
    rw [hr] at hfr; cases hfr

/-- **Anti-smuggling (judge never accepts conflicting Content-Length):** In
`judge bs`, for every reachable `.accept req n a` (strict or lenient, inside
`choice` or `discouraged`), if `Transfer-Encoding` is absent then every
non-empty `Content-Length` member is a valid decimal and at most one distinct
value appears. -/
theorem judge_no_conflicting_cl (bs : Bytes) :
    (judge bs).AllAccepts fun req _ _ =>
      fieldValues req.fields (ascii "transfer-encoding") = [] →
        let ms := ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ [])
        (∀ v ∈ ms, (decimal? v).isSome = true) ∧ (ms.map decimal?).eraseDups.length ≤ 1 := by
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun req _ _ =>
      fieldValues req.fields (ascii "transfer-encoding") = [] →
        let ms := ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ [])
        (∀ v ∈ ms, (decimal? v).isSome = true) ∧ (ms.map decimal?).eraseDups.length ≤ 1 := by
    intro req n rest
    have hdec : ∀ r, (decide r rest).AllAccepts (fun req _ _ =>
        fieldValues req.fields (ascii "transfer-encoding") = [] →
          let ms := ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ [])
          (∀ v ∈ ms, (decimal? v).isSome = true) ∧ (ms.map decimal?).eraseDups.length ≤ 1) r := by
      intro r
      apply decide_allAccepts_core
      intro content trailers wire cl pres fRej close lenient _ _ _ _ hfr _ _ _ _ _ _ _ _ _ hte
      unfold frame at hfr
      simp only [hte, ne_eq, not_true_eq_false, ↓reduceIte] at hfr
      split at hfr
      · cases hfr
      · cases hms : ((fieldValues r.fields (ascii "content-length")).flatMap members).filter (· ≠ []) with
        | nil => simp
        | cons first tail =>
          rw [hms] at hfr
          dsimp only at hfr
          split at hfr
          · cases hfr
          · rename_i hdec_ok
            split at hfr
            · cases hfr
            · rename_i hnodup
              constructor
              · intro v hv
                simp only [List.any_eq_true, Option.isNone_iff_eq_none, not_exists, not_and] at hdec_ok
                cases hdv : decimal? v with
                | none => exact absurd hdv (hdec_ok v hv)
                | some _ => rfl
              · omega
    apply interpret_allAccepts (fun _ _ _ hp => hp)
    apply decideCorrecting_allAccepts (hdec req)
      (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } })
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)

/-- Whether `(body, wire)` is produced by chunked decoding of `rest` (strict or
under RFC 9112 §2.2 / §5.2 / RFC 9110 §5.5 leniency). -/
def ChunkedDecoded (rest : Bytes) (body : Bytes) (wire : Nat) : Prop :=
  ∃ trailers ext,
    decodeChunked false rest = .done body trailers ext wire ∨
    decodeChunked true rest = .done body trailers ext wire ∨
    decodeChunked true rest (crSP := true) = .done body trailers ext wire ∨
    decodeChunked true rest (crSP := true) (fold := true) = .done body trailers ext wire ∨
    decodeChunked true rest (crSP := true) (fold := true) (allowCtl := true) = .done body trailers ext wire ∨
    decodeChunked true rest (crSP := true) (fold := true) (allowNul := true) (allowCtl := true) = .done body trailers ext wire

private theorem decoded_done_spec (rest : Bytes) {c : Bytes} {t : List Field} {e w : Nat}
    {len : Option (Requirement × String)}
    (h : (match decodeChunked false rest with
      | .malformed d =>
        match decodeChunked true rest with
        | .done c t e w => (Chunked.done c t e w, some (Req.lineTerminator, "a trailer field line ended by a bare LF"))
        | _ =>
          match decodeChunked true rest (crSP := true) with
          | .done c t e w => (Chunked.done c t e w, some (Req.lineTerminator, "a bare CR in a trailer field line"))
          | _ =>
            match decodeChunked true rest (crSP := true) (fold := true) with
            | .done c t e w => (Chunked.done c t e w, some (Req.obsFold, "a folded trailer field line"))
            | _ =>
              match decodeChunked true rest (crSP := true) (fold := true) (allowCtl := true) with
              | .done c t e w => (Chunked.done c t e w, some (Req.fieldValueControl, "a control octet in a trailer field value"))
              | _ =>
                match decodeChunked true rest (crSP := true) (fold := true) (allowNul := true) (allowCtl := true) with
                | .done c t e w => (Chunked.done c t e w, some (Req.fieldValueNul, "a NUL octet in a trailer field value"))
                | _ => (Chunked.malformed d, none)
      | r => (r, none)) = (.done c t e w, len)) :
    ChunkedDecoded rest c w := by
  cases h0 : decodeChunked false rest with
  | done c0 t0 e0 w0 =>
    rw [h0] at h; injection h with h1; injection h1 with hc _ _ hw; subst hc hw
    exact ⟨t0, e0, Or.inl h0⟩
  | incomplete _ => rw [h0] at h; cases h
  | malformed d =>
    rw [h0] at h
    cases h1 : decodeChunked true rest with
    | done c1 t1 e1 w1 =>
      rw [h1] at h; injection h with h'; injection h' with hc _ _ hw; subst hc hw
      exact ⟨t1, e1, Or.inr (Or.inl h1)⟩
    | incomplete _ | malformed _ =>
      rw [h1] at h
      cases h2 : decodeChunked true rest (crSP := true) with
      | done c2 t2 e2 w2 =>
        rw [h2] at h; injection h with h'; injection h' with hc _ _ hw; subst hc hw
        exact ⟨t2, e2, Or.inr (Or.inr (Or.inl h2))⟩
      | incomplete _ | malformed _ =>
        rw [h2] at h
        cases h3 : decodeChunked true rest (crSP := true) (fold := true) with
        | done c3 t3 e3 w3 =>
          rw [h3] at h; injection h with h'; injection h' with hc _ _ hw; subst hc hw
          exact ⟨t3, e3, Or.inr (Or.inr (Or.inr (Or.inl h3)))⟩
        | incomplete _ | malformed _ =>
          rw [h3] at h
          cases h4 : decodeChunked true rest (crSP := true) (fold := true) (allowCtl := true) with
          | done c4 t4 e4 w4 =>
            rw [h4] at h; injection h with h'; injection h' with hc _ _ hw; subst hc hw
            exact ⟨t4, e4, Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h4))))⟩
          | incomplete _ | malformed _ =>
            rw [h4] at h
            cases h5 : decodeChunked true rest (crSP := true) (fold := true) (allowNul := true) (allowCtl := true) with
            | done c5 t5 e5 w5 =>
              rw [h5] at h; injection h with h'; injection h' with hc _ _ hw; subst hc hw
              exact ⟨t5, e5, Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h5))))⟩
            | incomplete _ | malformed _ => rw [h5] at h; cases h

/-- **Anti-smuggling (TE + CL):** When both `Transfer-Encoding` and
`Content-Length` are present, every reachable `.accept` leaf in
`interpret req n rest` frames the body via chunked decoding of `rest` (never
via `Content-Length`) and requires closing the connection afterwards
(`a.after = .close Req.teCloseAfter`). -/
theorem interpret_te_and_cl_chunked_and_close (req : Request) (n : Nat) (rest : Bytes)
    (hte : fieldValues req.fields (ascii "transfer-encoding") ≠ [])
    (hcl : fieldValues req.fields (ascii "content-length") ≠ []) :
    (interpret req n rest).AllAccepts fun _ _ a =>
      ChunkedDecoded rest a.body a.bodyWire ∧ a.after = .close Req.teCloseAfter := by
  have hdec : ∀ (r : Request),
      fieldValues r.fields (ascii "transfer-encoding") ≠ [] →
      fieldValues r.fields (ascii "content-length") ≠ [] →
      (decide r rest).AllAccepts
        (fun _ _ a => ChunkedDecoded rest a.body a.bodyWire ∧ a.after = .close Req.teCloseAfter) r := by
    intro r hte' hcl'
    apply decide_allAccepts_core
    intro content trailers wire cl pres fRej close lenient _ _ _ _ hfr s hs_body hs_wire _ _ _ _ hs_close _
    unfold frame at hfr
    dsimp +zetaHave only at hfr
    rw [ite_eq_left_of_eq_true _ _ (eq_true hte')] at hfr
    split at hfr
    · cases hfr
    · split at hfr
      · cases hfr
      · split at hfr
        · cases hfr
        · split at hfr
          · split at hfr
            · cases hfr
            · split at hfr
              · unfold frameKnownCodings at hfr
                cases hdc : decodeChunked false rest with
                | done c t e w =>
                  rw [hdc] at hfr
                  cases c with
                  | nil =>
                    simp only [decodeKnownCoding, ↓reduceIte] at hfr
                    injection hfr with hc ht hw _ _ _ hcl_eq _
                    subst hc hw
                    have hclose_eq : close = some Req.teCloseAfter := by
                      rw [← hcl_eq]; simp [hcl']
                    have hcd : ChunkedDecoded rest [] w := ⟨t, e, Or.inl hdc⟩
                    refine ⟨?_, ?_⟩
                    · simpa [expectations, hs_body, hs_wire] using hcd
                    · simpa [expectations] using hs_close _ hclose_eq
                  | cons _ _ =>
                    simp only [decodeKnownCoding, List.cons_ne_nil, ↓reduceIte, hcl'] at hfr
                    cases hfr
                | incomplete _ => rw [hdc] at hfr; cases hfr
                | malformed _ => rw [hdc] at hfr; cases hfr
              · cases hfr
          · split at hfr
            · cases hfr
            · cases hfr
            · rename_i c t e w len hdec_eq
              injection hfr with hc ht hw _ _ _ hcl_eq _
              subst hc hw
              have hclose_eq : close = some Req.teCloseAfter := by
                rw [← hcl_eq]; simp [hcl']
              have hcd := decoded_done_spec rest hdec_eq
              refine ⟨?_, ?_⟩
              · simpa [expectations, hs_body, hs_wire] using hcd
              · simpa [expectations] using hs_close _ hclose_eq
  apply interpret_allAccepts (P := fun _ _ a => ChunkedDecoded rest a.body a.bodyWire ∧ a.after = .close Req.teCloseAfter)
  · intro _ _ a ⟨hch, haf⟩
    exact ⟨hch, by simp [haf, After.shift]⟩
  · apply decideCorrecting_allAccepts (hdec req hte hcl)
      (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } } hte hcl)

/-- **Anti-smuggling (judge TE + CL closes):** In `judge bs`, every reachable
`.accept req n a` whose request carries both `Transfer-Encoding` and
`Content-Length` requires closing the connection afterwards. -/
theorem judge_te_and_cl_closes (bs : Bytes) :
    (judge bs).AllAccepts fun req _ a =>
      fieldValues req.fields (ascii "transfer-encoding") ≠ [] →
      fieldValues req.fields (ascii "content-length") ≠ [] →
      a.after = .close Req.teCloseAfter := by
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun req _ a =>
      fieldValues req.fields (ascii "transfer-encoding") ≠ [] →
      fieldValues req.fields (ascii "content-length") ≠ [] →
      a.after = .close Req.teCloseAfter := by
    intro req n rest
    by_cases hte : fieldValues req.fields (ascii "transfer-encoding") = []
    · apply interpret_allAccepts (fun _ _ _ hp => hp)
      apply decideCorrecting_allAccepts
      · apply decide_allAccepts_core
        intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hte' _
        exact absurd hte hte'
      · apply decide_allAccepts_core
        intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hte' _
        exact absurd hte hte'
    · by_cases hcl : fieldValues req.fields (ascii "content-length") = []
      · apply interpret_allAccepts (fun _ _ _ hp => hp)
        apply decideCorrecting_allAccepts
        · apply decide_allAccepts_core
          intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hcl'
          exact absurd hcl hcl'
        · apply decide_allAccepts_core
          intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hcl'
          exact absurd hcl hcl'
      · exact (interpret_te_and_cl_chunked_and_close req n rest hte hcl).mono
          (fun _ _ _ h _ _ => h.2)
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)
    (by
      intro q n a h hte hcl
      simp [Accept.closeOnConflict, h hte hcl])

/-- **HTTP/1.1 Host required:** An HTTP/1.1 (or any non-1.0) request without a
`Host` field never yields an `.accept` leaf in `interpret`. -/
theorem interpret_http11_missing_host_no_accept (req : Request) (n : Nat) (rest : Bytes)
    (hminor : req.line.minor ≠ 48)
    (hhost : fieldValues req.fields (ascii "host") = []) :
    (interpret req n rest).NoAccept := by
  apply interpret_noAccept
  apply decideCorrecting_allAccepts
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ _ h11 _ _
    have h1 := h11 hminor
    rw [hhost] at h1; simp at h1
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ _ h11 _ _
    have h1 := h11 hminor
    rw [hhost] at h1; simp at h1

/-- **No duplicate Host:** A request with more than one `Host` field line never
yields an `.accept` leaf in `interpret`. -/
theorem interpret_duplicate_host_no_accept (req : Request) (n : Nat) (rest : Bytes)
    (hdup : (fieldValues req.fields (ascii "host")).length > 1) :
    (interpret req n rest).NoAccept := by
  apply interpret_noAccept
  apply decideCorrecting_allAccepts
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ hle _ _ _
    omega
  · apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ hle _ _ _
    dsimp only at hle; omega

/-- **Host invariants across all oracle paths:** In `judge bs`, every reachable
`.accept req n a` (strict or lenient, inside `choice` or `discouraged`) has at
most one `Host` header, exactly one `Host` header when HTTP/1.1 (`minor ≠ 48`),
and every `Host` value satisfies `isHostValue`. -/
theorem judge_host_invariants (bs : Bytes) :
    (judge bs).AllAccepts fun req _ _ =>
      (fieldValues req.fields (ascii "host")).length ≤ 1 ∧
      (req.line.minor ≠ 48 → (fieldValues req.fields (ascii "host")).length = 1) ∧
      (∀ h ∈ fieldValues req.fields (ascii "host"), isHostValue h = true) := by
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun req _ _ =>
      (fieldValues req.fields (ascii "host")).length ≤ 1 ∧
      (req.line.minor ≠ 48 → (fieldValues req.fields (ascii "host")).length = 1) ∧
      (∀ h ∈ fieldValues req.fields (ascii "host"), isHostValue h = true) := by
    intro req n rest
    have hdec : ∀ r, (decide r rest).AllAccepts (fun req _ _ =>
        (fieldValues req.fields (ascii "host")).length ≤ 1 ∧
        (req.line.minor ≠ 48 → (fieldValues req.fields (ascii "host")).length = 1) ∧
        (∀ h ∈ fieldValues req.fields (ascii "host"), isHostValue h = true)) r := by
      intro r
      apply decide_allAccepts_core
      intro _ _ _ _ _ _ _ _ _ hle h11 hval _ _ _ _ _ _ _ _ _ _
      exact ⟨hle, h11, hval⟩
    apply interpret_allAccepts (fun _ _ _ hp => hp)
    apply decideCorrecting_allAccepts (hdec req)
      (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } })
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)

/-! ## 2. Oracle self-consistency & Rack 3 invariants -/

/-- `envKey` never produces `"HTTP_CONTENT_TYPE"` or `"HTTP_CONTENT_LENGTH"`. -/
theorem envKey_ne_http_content (lname : Bytes) :
    envKey lname ≠ "HTTP_CONTENT_TYPE" ∧ envKey lname ≠ "HTTP_CONTENT_LENGTH" := by
  unfold envKey
  dsimp +zetaHave only
  generalize h : asciiString (lname.map fun b => if b = 45 then 95 else upper b) = mapped
  split
  · rename_i heq
    simp only [Bool.or_eq_true, decide_eq_true_eq] at heq
    rcases heq with rfl | rfl <;> decide
  · rename_i hne
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hne
    constructor <;> intro heq
    · have : mapped = "CONTENT_TYPE" := by
        have hlist := congrArg String.toList heq
        simp only [String.toList_append] at hlist
        have hdrop := congrArg (List.drop 5) hlist
        simp at hdrop
        exact String.ext_iff.mpr hdrop
      exact hne.1 this
    · have : mapped = "CONTENT_LENGTH" := by
        have hlist := congrArg String.toList heq
        simp only [String.toList_append] at hlist
        have hdrop := congrArg (List.drop 5) hlist
        simp at hdrop
        exact String.ext_iff.mpr hdrop
      exact hne.2 this

/-- `envKey` never produces `"rack.url_scheme"`, `"SERVER_NAME"`, or `"SERVER_PORT"`. -/
theorem envKey_ne_rack_meta (lname : Bytes) :
    envKey lname ≠ "rack.url_scheme" ∧ envKey lname ≠ "SERVER_NAME" ∧ envKey lname ≠ "SERVER_PORT" := by
  unfold envKey
  dsimp +zetaHave only
  generalize asciiString (lname.map fun b => if b = 45 then 95 else upper b) = mapped
  split
  · rename_i heq
    simp only [Bool.or_eq_true, decide_eq_true_eq] at heq
    rcases heq with rfl | rfl <;> decide
  · refine ⟨?_, ?_, ?_⟩ <;> intro heq <;>
    · have hlist := congrArg (fun s => s.toList.take 5) heq
      simp only [String.toList_append] at hlist
      rw [List.take_append_of_le_length (by decide)] at hlist
      cases hlist

private theorem expectations_env_ne_http_content (s : Shape) :
    ∀ e ∈ (expectations s).env, e.key ≠ "HTTP_CONTENT_TYPE" ∧ e.key ≠ "HTTP_CONTENT_LENGTH" := by
  intro e he
  unfold expectations at he
  dsimp +zetaHave only at he
  simp only [List.mem_append] at he
  rcases he with (((he | he) | he) | he) | he
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with rfl | rfl | rfl | rfl | rfl <;> simp
  · simp only [List.mem_map] at he
    rcases he with ⟨⟨n, named⟩, _, rfl⟩
    dsimp +zetaHave only
    by_cases hk : (envKey n).startsWith "HTTP_" = true
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hk)]; exact envKey_ne_http_content n
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hk)]; exact envKey_ne_http_content n
  · cases hcl : s.contentLength with
    | none => rw [hcl] at he; simp at he
    | some vs => rw [hcl] at he; simp only [List.mem_singleton] at he; subst he; simp
  · by_cases hct : ((fieldGroups s.fields).filter fun (n, _) => ¬(s.contentLength.isSome ∧ n = ascii "content-length")).any (·.1 = ascii "content-type") = true
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hct)] at he; simp at he
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hct)] at he
      by_cases hbody : s.body = []
      · rw [ite_eq_left_of_eq_true _ _ (eq_true hbody)] at he; simp only [List.mem_singleton] at he; subst he; simp
      · rw [ite_eq_right_of_eq_false _ _ (eq_false hbody)] at he; simp only [List.mem_singleton] at he; subst he; simp
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with ((rfl | rfl | rfl) | he) | rfl
    · simp
    · simp
    · simp
    · cases hho : s.hostOverride with
      | none => rw [hho] at he; simp at he
      | some a =>
        rw [hho] at he
        cases hhd : (fieldValues s.fields (ascii "host")).head? with
        | none => rw [hhd] at he; simp at he
        | some h =>
          rw [hhd] at he
          dsimp only at he
          by_cases hhm : (hostOnly a).map lower = (hostOnly (trimOWS h)).map lower
          · rw [ite_eq_left_of_eq_true _ _ (eq_true hhm)] at he; simp at he
          · rw [ite_eq_right_of_eq_false _ _ (eq_false hhm)] at he; simp only [List.mem_singleton] at he; subst he; simp
    · simp

private theorem mem_of_mem_eraseDupsBy {α : Type} {r : α → α → Bool} :
    ∀ {a : α} {l : List α}, a ∈ l.eraseDupsBy r → a ∈ l := by
  have aux : ∀ (l acc : List α) (a : α), a ∈ List.eraseDupsBy.loop r l acc → a ∈ l ∨ a ∈ acc := by
    intro l
    induction l with
    | nil => intro acc a ha; right; simpa [List.eraseDupsBy.loop] using ha
    | cons x xs ih =>
      intro acc a ha
      unfold List.eraseDupsBy.loop at ha
      split at ha
      · rcases ih acc a ha with h | h
        · exact Or.inl (List.mem_cons_of_mem x h)
        · exact Or.inr h
      · rcases ih (x :: acc) a ha with h | h
        · exact Or.inl (List.mem_cons_of_mem x h)
        · simp only [List.mem_cons] at h
          rcases h with rfl | h
          · exact Or.inl (List.mem_cons_self ..)
          · exact Or.inr h
  intro a l ha
  rcases aux l [] a ha with h | h
  · exact h
  · simp at h

private theorem mem_of_mem_eraseDups {α : Type} [BEq α] {a : α} {l : List α}
    (h : a ∈ l.eraseDups) : a ∈ l :=
  mem_of_mem_eraseDupsBy h

theorem expectations_env_absent_disjoint (s : Shape)
    (hforb : ∀ p ∈ s.forbiddenKeys, ∃ lname, p.1 = envKey lname) :
    ∀ e ∈ (expectations s).env, e.presence.isRequired = true →
      ∀ p ∈ (expectations s).absent, p.1 ≠ e.key := by
  intro e he hreq p hp heq
  have hnot_http_content := expectations_env_ne_http_content s e he
  unfold expectations at he hp
  dsimp +zetaHave only at he hp
  simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false, List.mem_filter,
    decide_eq_true_eq] at hp
  rcases hp with (rfl | rfl) | ⟨hp', _⟩
  · exact hnot_http_content.1 heq.symm
  · exact hnot_http_content.2 heq.symm
  · simp only [List.mem_map, List.mem_filter] at hp'
    have hp_envkey : ∃ lname, p.1 = envKey lname := by
      rcases hp' with ⟨k, ⟨hk, _⟩, rfl⟩ | ⟨hmem, _⟩
      · have hk' : k ∈ (s.trailers.map fun t => envKey (t.name.map lower)) :=
          mem_of_mem_eraseDups hk
        simp only [List.mem_map] at hk'
        rcases hk' with ⟨t, _, rfl⟩
        exact ⟨t.name.map lower, rfl⟩
      · exact hforb p hmem
    simp only [List.mem_append] at he
    rcases he with (((he | he) | he) | he) | he
    · rcases hp' with ⟨k, ⟨_, hnot⟩, rfl⟩ | ⟨_, hnot⟩
      · exact (of_decide_eq_true hnot) (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inl (List.mem_append.mpr (Or.inl he))), heq.symm⟩))
      · exact hnot (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inl (List.mem_append.mpr (Or.inl he))), heq.symm⟩))
    · rcases hp' with ⟨k, ⟨_, hnot⟩, rfl⟩ | ⟨_, hnot⟩
      · exact (of_decide_eq_true hnot) (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inl (List.mem_append.mpr (Or.inr he))), heq.symm⟩))
      · exact hnot (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inl (List.mem_append.mpr (Or.inr he))), heq.symm⟩))
    · rcases hp' with ⟨k, ⟨_, hnot⟩, rfl⟩ | ⟨_, hnot⟩
      · exact (of_decide_eq_true hnot) (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inr he), heq.symm⟩))
      · exact hnot (List.contains_iff_mem.mpr (List.mem_map.mpr ⟨e, List.mem_append.mpr (Or.inr he), heq.symm⟩))
    · by_cases hct : ((fieldGroups s.fields).filter fun (n, _) => ¬(s.contentLength.isSome ∧ n = ascii "content-length")).any (·.1 = ascii "content-type") = true
      · rw [ite_eq_left_of_eq_true _ _ (eq_true hct)] at he; simp at he
      · rw [ite_eq_right_of_eq_false _ _ (eq_false hct)] at he
        by_cases hbody : s.body = []
        · rw [ite_eq_left_of_eq_true _ _ (eq_true hbody)] at he; simp only [List.mem_singleton] at he; subst he; simp [Presence.isRequired] at hreq
        · rw [ite_eq_right_of_eq_false _ _ (eq_false hbody)] at he; simp only [List.mem_singleton] at he; subst he; simp [Presence.isRequired] at hreq
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at he
      rcases hp_envkey with ⟨lname, hlname⟩
      rcases he with ((rfl | rfl | rfl) | he) | rfl
      · exact (envKey_ne_rack_meta lname).1 (hlname.symm.trans heq)
      · exact (envKey_ne_rack_meta lname).1 (hlname.symm.trans heq)
      · exact (envKey_ne_rack_meta lname).2.1 (hlname.symm.trans heq)
      · cases hho : s.hostOverride with
        | none => rw [hho] at he; simp at he
        | some a =>
          rw [hho] at he
          cases hhd : (fieldValues s.fields (ascii "host")).head? with
          | none => rw [hhd] at he; simp at he
          | some h =>
            rw [hhd] at he
            dsimp only at he
            by_cases hhm : (hostOnly a).map lower = (hostOnly (trimOWS h)).map lower
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hhm)] at he; simp at he
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hhm)] at he; simp only [List.mem_singleton] at he; subst he; simp [Presence.isRequired] at hreq
      · exact (envKey_ne_rack_meta lname).2.2 (hlname.symm.trans heq)

/-- **Oracle self-consistency:** In every reachable `.accept` leaf of `judge bs`
(strict or lenient, inside `choice` or `discouraged`), no required environment
expectation has its key listed in `absent`. -/
theorem judge_env_absent_disjoint (bs : Bytes) :
    (judge bs).AllAccepts fun _ _ a =>
      ∀ e ∈ a.env, e.presence.isRequired = true → ∀ p ∈ a.absent, p.1 ≠ e.key := by
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun _ _ a =>
      ∀ e ∈ a.env, e.presence.isRequired = true → ∀ p ∈ a.absent, p.1 ≠ e.key := by
    intro req n rest
    have hdec : ∀ r, (decide r rest).AllAccepts
        (fun _ _ a => ∀ e ∈ a.env, e.presence.isRequired = true → ∀ p ∈ a.absent, p.1 ≠ e.key) r := by
      intro r
      apply decide_allAccepts_core
      intro _ _ _ _ _ _ _ _ _ _ _ _ _ s _ _ _ _ _ hforb _ _
      exact expectations_env_absent_disjoint s hforb
    apply interpret_allAccepts (fun _ _ _ hp => hp)
    apply decideCorrecting_allAccepts (hdec req)
    exact Decision.AllAccepts.mono (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } }) fun _ _ _ h e he hreq p hp => by
      simp only [List.mem_map] at he
      rcases he with ⟨e', he', rfl⟩
      exact h e' he' hreq p hp
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)

theorem expectations_rack3_core_keys (s : Shape) :
    "REQUEST_METHOD" ∈ (expectations s).env.map (·.key) ∧
    "SCRIPT_NAME" ∈ (expectations s).env.map (·.key) ∧
    "PATH_INFO" ∈ (expectations s).env.map (·.key) ∧
    "QUERY_STRING" ∈ (expectations s).env.map (·.key) ∧
    "SERVER_PROTOCOL" ∈ (expectations s).env.map (·.key) ∧
    "rack.url_scheme" ∈ (expectations s).env.map (·.key) ∧
    "HTTP_CONTENT_TYPE" ∈ (expectations s).absent.map (·.1) ∧
    "HTTP_CONTENT_LENGTH" ∈ (expectations s).absent.map (·.1) ∧
    "HTTP_CONTENT_TYPE" ∉ (expectations s).env.map (·.key) ∧
    "HTTP_CONTENT_LENGTH" ∉ (expectations s).env.map (·.key) := by
  have hne := expectations_env_ne_http_content s
  unfold expectations
  dsimp +zetaHave only
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp
  · simp
  · simp
  · simp
  · simp
  · simp
  · simp
  · simp
  · intro hmem
    simp only [List.mem_map] at hmem
    rcases hmem with ⟨e, he, hkey⟩
    exact (hne e he).1 hkey
  · intro hmem
    simp only [List.mem_map] at hmem
    rcases hmem with ⟨e, he, hkey⟩
    exact (hne e he).2 hkey

/-- **Rack 3 core keys:** Every reachable `.accept` leaf of `judge bs` includes
`REQUEST_METHOD`, `SCRIPT_NAME`, `PATH_INFO`, `QUERY_STRING`,
`SERVER_PROTOCOL`, and `rack.url_scheme`, forbids `HTTP_CONTENT_TYPE` and
`HTTP_CONTENT_LENGTH` in `absent`, and never places them in `env`. -/
theorem judge_rack3_core_keys (bs : Bytes) :
    (judge bs).AllAccepts fun _ _ a =>
      "REQUEST_METHOD" ∈ a.env.map (·.key) ∧
      "SCRIPT_NAME" ∈ a.env.map (·.key) ∧
      "PATH_INFO" ∈ a.env.map (·.key) ∧
      "QUERY_STRING" ∈ a.env.map (·.key) ∧
      "SERVER_PROTOCOL" ∈ a.env.map (·.key) ∧
      "rack.url_scheme" ∈ a.env.map (·.key) ∧
      "HTTP_CONTENT_TYPE" ∈ a.absent.map (·.1) ∧
      "HTTP_CONTENT_LENGTH" ∈ a.absent.map (·.1) ∧
      "HTTP_CONTENT_TYPE" ∉ a.env.map (·.key) ∧
      "HTTP_CONTENT_LENGTH" ∉ a.env.map (·.key) := by
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun _ _ a =>
      "REQUEST_METHOD" ∈ a.env.map (·.key) ∧
      "SCRIPT_NAME" ∈ a.env.map (·.key) ∧
      "PATH_INFO" ∈ a.env.map (·.key) ∧
      "QUERY_STRING" ∈ a.env.map (·.key) ∧
      "SERVER_PROTOCOL" ∈ a.env.map (·.key) ∧
      "rack.url_scheme" ∈ a.env.map (·.key) ∧
      "HTTP_CONTENT_TYPE" ∈ a.absent.map (·.1) ∧
      "HTTP_CONTENT_LENGTH" ∈ a.absent.map (·.1) ∧
      "HTTP_CONTENT_TYPE" ∉ a.env.map (·.key) ∧
      "HTTP_CONTENT_LENGTH" ∉ a.env.map (·.key) := by
    intro req n rest
    have hdec : ∀ r, (decide r rest).AllAccepts (fun _ _ a =>
        "REQUEST_METHOD" ∈ a.env.map (·.key) ∧
        "SCRIPT_NAME" ∈ a.env.map (·.key) ∧
        "PATH_INFO" ∈ a.env.map (·.key) ∧
        "QUERY_STRING" ∈ a.env.map (·.key) ∧
        "SERVER_PROTOCOL" ∈ a.env.map (·.key) ∧
        "rack.url_scheme" ∈ a.env.map (·.key) ∧
        "HTTP_CONTENT_TYPE" ∈ a.absent.map (·.1) ∧
        "HTTP_CONTENT_LENGTH" ∈ a.absent.map (·.1) ∧
        "HTTP_CONTENT_TYPE" ∉ a.env.map (·.key) ∧
        "HTTP_CONTENT_LENGTH" ∉ a.env.map (·.key)) r := by
      intro r
      apply decide_allAccepts_core
      intro _ _ _ _ _ _ _ _ _ _ _ _ _ s _ _ _ _ _ _ _ _
      exact expectations_rack3_core_keys s
    apply interpret_allAccepts (fun _ _ _ hp => hp)
    apply decideCorrecting_allAccepts (hdec req)
    exact Decision.AllAccepts.mono (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } }) fun _ _ a h => by
      simpa only [recoverTarget_keys] using h
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)

/-! ## 3. Bounds on `judge` -/

private theorem takeLine_rest_lt {lf crSP : Bool} :
    ∀ {bs l rest : Bytes} {bare : Bool},
      takeLine lf crSP bs = .line l rest bare → rest.length < bs.length
  | [], _, _, _, h => by cases h
  | [b], _, _, _, h => by
    unfold takeLine at h
    split at h
    · split at h
      · injection h with _ hr; subst hr; simp
      · cases h
    · cases h
  | b :: c :: rest, l, r, bare, h => by
    unfold takeLine at h
    split at h
    · split at h
      · injection h with _ hr; subst hr; simp; omega
      · split at h
        · cases htl : takeLine lf crSP (c :: rest) with
          | line l' r' bare' =>
            rw [htl] at h; injection h with _ hr; subst hr
            have ih := takeLine_rest_lt htl
            simp at ih ⊢; omega
          | incomplete | malformed => rw [htl] at h; cases h
        · cases h
    · split at h
      · split at h
        · injection h with _ hr; subst hr; simp
        · cases h
      · cases htl : takeLine lf crSP (c :: rest) with
        | line l' r' bare' =>
          rw [htl] at h; injection h with _ hr; subst hr
          have ih := takeLine_rest_lt htl
          simp at ih ⊢; omega
        | incomplete | malformed => rw [htl] at h; cases h

private theorem trailerSection_rest_le {lf crSP fold allowNul allowCtl : Bool} :
    ∀ {fuel : Nat} {acc : List Field} {bs : Bytes} {ts : List Field} {after : Bytes},
      trailerSection lf crSP fold fuel acc bs allowNul allowCtl = some (some (ts, after)) → after.length ≤ bs.length
  | 0, _, _, _, _, h => by cases h
  | fuel + 1, acc, bs, ts, after, h => by
    unfold trailerSection at h
    cases htl : takeLine lf crSP bs with
    | incomplete | malformed => rw [htl] at h; cases h
    | line l rest bare =>
      rw [htl] at h
      have hlt := takeLine_rest_lt htl
      cases l with
      | nil =>
        injection h with h1; injection h1 with h2; injection h2 with _ hr; subst hr; omega
      | cons b bs' =>
        dsimp only at h
        cases acc with
        | nil =>
          cases hpf : parseTrailerField allowNul allowCtl (b :: bs') with
          | none => rw [hpf] at h; cases h
          | some f =>
            rw [hpf] at h
            have ih := trailerSection_rest_le h
            omega
        | cons f more =>
          simp only [List.head?_cons] at h
          split at h
          · split at h
            · have ih := trailerSection_rest_le h; omega
            · cases h
          · cases hpf : parseTrailerField allowNul allowCtl (b :: bs') with
            | none => rw [hpf] at h; cases h
            | some f' =>
              rw [hpf] at h
              have ih := trailerSection_rest_le h; omega

private theorem decodeChunks_wire_le {lf crSP fold allowNul allowCtl : Bool} {total : Nat} :
    ∀ {fuel : Nat} {acc : Bytes} {ext : Nat} {bs content : Bytes} {trailers : List Field}
      {e wire : Nat},
      bs.length ≤ total →
      decodeChunks lf crSP fold total fuel acc ext bs allowNul allowCtl = .done content trailers e wire →
      wire ≤ total
  | 0, _, _, _, _, _, _, _, _, h => by cases h
  | fuel + 1, acc, ext, bs, content, trailers, e, wire, hle, h => by
    unfold decodeChunks at h
    cases htl : takeLine false false bs with
    | incomplete => rw [htl] at h; dsimp only at h; split at h <;> cases h
    | malformed => rw [htl] at h; cases h
    | line line rest bare =>
      rw [htl] at h
      dsimp only at h
      have hlt := takeLine_rest_lt htl
      cases hcs : chunkSizeLine line with
      | none => rw [hcs] at h; cases h
      | some p =>
        rcases p with ⟨n, e'⟩
        rw [hcs] at h
        cases n with
        | zero =>
          cases htr : trailerSection lf crSP fold (rest.length + 1) [] rest allowNul allowCtl with
          | none => rw [htr] at h; cases h
          | some opt =>
            rw [htr] at h
            cases opt with
            | none => cases h
            | some pair =>
              injection h with _ _ _ hw; subst hw; omega
        | succ m =>
          by_cases hlt' : rest.length < m + 1 + 2
          · simp only [hlt', ↓reduceIte] at h
            split at h
            · cases h
            · split at h <;> cases h
          · simp only [hlt', ↓reduceIte] at h
            by_cases hcr : (rest.drop (m + 1)).take 2 = [13, 10]
            · simp only [hcr, ↓reduceIte] at h
              exact decodeChunks_wire_le (by simp only [List.length_drop]; omega) h
            · simp only [hcr, ↓reduceIte] at h; cases h

private theorem decodeChunked_wire_le {lf crSP fold allowNul allowCtl : Bool} {bs content : Bytes}
    {trailers : List Field} {ext wire : Nat}
    (h : decodeChunked lf bs crSP fold allowNul allowCtl = .done content trailers ext wire) :
    wire ≤ bs.length :=
  decodeChunks_wire_le (Nat.le_refl _) h

private theorem chunkedDecoded_wire_le {rest body : Bytes} {wire : Nat}
    (h : ChunkedDecoded rest body wire) : wire ≤ rest.length := by
  rcases h with ⟨t, e, h0 | h1 | h2 | h3 | h4 | h5⟩
  · exact decodeChunked_wire_le h0
  · exact decodeChunked_wire_le h1
  · exact decodeChunked_wire_le h2
  · exact decodeChunked_wire_le h3
  · exact decodeChunked_wire_le h4
  · exact decodeChunked_wire_le h5

theorem frame_body_wire_le {req : Request} {rest content : Bytes} {trailers : List Field}
    {wire : Nat} {cl : Option (List Bytes)} {pres : Presence}
    {fRej : List (Requirement × RejectResponse × String)}
    {close : Option Requirement} {lenient : Option (Requirement × String)}
    (hf : frame req rest = .body content trailers wire cl pres fRej close lenient) :
    wire ≤ rest.length := by
  unfold frame at hf
  dsimp +zetaHave only at hf
  split at hf
  · split at hf
    · cases hf
    · split at hf
      · cases hf
      · split at hf
        · cases hf
        · split at hf
          · split at hf
            · cases hf
            · split at hf
              · unfold frameKnownCodings at hf
                dsimp only at hf
                cases hdc : decodeChunked false rest with
                | done c t e w =>
                  rw [hdc] at hf
                  dsimp only at hf
                  split at hf
                  · injection hf with _ _ hw; subst hw
                    exact decodeChunked_wire_le hdc
                  · cases hf
                | incomplete _ => rw [hdc] at hf; cases hf
                | malformed _ => rw [hdc] at hf; cases hf
              · cases hf
          · split at hf
            · cases hf
            · cases hf
            · rename_i c t e w len hdec_eq
              injection hf with _ _ hw; subst hw
              exact chunkedDecoded_wire_le (decoded_done_spec rest hdec_eq)
  · split at hf
    · cases hf
    · cases hms : ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) with
      | nil =>
        rw [hms] at hf; injection hf with _ _ hw; subst hw; exact Nat.zero_le _
      | cons first tail =>
        rw [hms] at hf; dsimp only at hf
        split at hf
        · cases hf
        · split at hf
          · cases hf
          · split at hf
            · cases hf
            · rename_i hge
              injection hf with _ _ hw; subst hw; omega

private theorem frame_refuse_allAfter_le {req : Request} {rest : Bytes} {r : NonAccept}
    (hf : frame req rest = .refuse r) :
    r.toOutcome.AllAfter (fun af => ∀ k, af = .next k → k ≤ rest.length) := by
  unfold frame at hf
  dsimp +zetaHave only at hf
  split at hf
  · split at hf
    · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
    · split at hf
      · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
      · split at hf
        · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
        · split at hf
          · have haf : ∀ k, (if req.line.minor = 48 ∨ fieldValues req.fields (ascii "content-length") ≠ []
                then After.close Req.teCloseAfter
                else match decodeChunked false rest with
                  | .done _ _ _ wire => After.next wire
                  | _ => After.stop Req.teUnknown) = .next k → k ≤ rest.length := by
              intro k hk
              split at hk
              · cases hk
              · cases hdc : decodeChunked false rest with
                | done c t e w =>
                  rw [hdc] at hk; injection hk with h; subst h
                  exact decodeChunked_wire_le hdc
                | incomplete _ => rw [hdc] at hk; cases hk
                | malformed _ => rw [hdc] at hk; cases hk
            split at hf
            · injection hf with h; subst h
              simp only [NonAccept.toOutcome, Outcome.AllAfter]
              exact advising_allAfter _ _ _ _ _ haf
            · split at hf
              · unfold frameKnownCodings at hf
                dsimp only at hf
                cases hdc : decodeChunked false rest with
                | done c t e w =>
                  rw [hdc] at hf
                  dsimp only at hf
                  split at hf
                  · cases hf
                  · injection hf with h; subst h; simp [NonAccept.toOutcome]
                | incomplete _ =>
                  rw [hdc] at hf
                  injection hf with h; subst h
                  simp only [NonAccept.toOutcome, Outcome.AllAfter]
                  exact advising_allAfter _ _ _ _ _ (fun k hk => by split at hk <;> cases hk)
                | malformed _ =>
                  rw [hdc] at hf
                  injection hf with h; subst h
                  simp only [NonAccept.toOutcome, Outcome.AllAfter]
                  exact advising_allAfter _ _ _ _ _ (fun k hk => by split at hk <;> cases hk)
              · injection hf with h; subst h
                simp only [NonAccept.toOutcome, Outcome.AllAfter]
                exact advising_allAfter _ _ _ _ _ haf
          · split at hf
            · injection hf with h; subst h; simp [NonAccept.toOutcome]
            · injection hf with h; subst h
              simp only [NonAccept.toOutcome, Outcome.AllAfter]
              apply advising_allAfter
              intro k hk; split at hk <;> cases hk
            · cases hf
  · split at hf
    · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
    · cases hms : ((fieldValues req.fields (ascii "content-length")).flatMap members).filter (· ≠ []) with
      | nil => rw [hms] at hf; cases hf
      | cons first tail =>
        rw [hms] at hf; dsimp only at hf
        split at hf
        · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
        · split at hf
          · injection hf with h; subst h; simp only [NonAccept.toOutcome, Outcome.AllAfter]; intro k hk; cases hk
          · split at hf
            · injection hf with h; subst h; simp [NonAccept.toOutcome]
            · cases hf

private theorem decide_allAfter_le (req : Request) (rest : Bytes) :
    (decide req rest).AllAfter (fun af => ∀ k, af = .next k → k ≤ rest.length) := by
  let P : After → Prop := fun af => ∀ k, af = .next k → k ≤ rest.length
  have hP_close : ∀ r, P (.close r) := fun _ _ h => by cases h
  have hP_stop : ∀ r, P (.stop r) := fun _ _ h => by cases h
  unfold decide
  dsimp +zetaHave only
  have hafterRef : ∀ r, P (if req.line.method = ascii "CONNECT" then .close Req.connectRejectClose else
      match (match frame req rest with
        | .body _ _ _ _ _ _ (some r) _ => some r
        | _ =>
          if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
          else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
          else none), frame req rest with
      | some c, _ => .close c
      | none, .body _ _ wire _ _ _ _ _ => .next wire
      | none, _ => .stop r) := by
    intro r
    split
    · exact hP_close _
    · cases hfr : frame req rest with
      | refuse _ =>
        dsimp only
        by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
        · simp only [hc1, ↓reduceIte]; exact hP_close _
        · simp only [hc1]
          by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
          · simp only [hc2]; exact hP_close _
          · simp only [hc2, ↓reduceIte]; exact hP_stop _
      | body content trailers wire cl pres fRej close lenient =>
        have hw := frame_body_wire_le hfr
        cases close with
        | some _ => exact hP_close _
        | none =>
          by_cases hc1 : (connectionOptions req.fields).contains (ascii "close") = true
          · simp only [hc1, ↓reduceIte]; exact hP_close _
          · simp only [hc1]
            by_cases hc2 : req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") = true
            · simp only [hc2]; exact hP_close _
            · simp only [hc2, ↓reduceIte]; intro k hk; injection hk with h; subst h; exact hw
  have hdecl : ∀ af, P af → ∀ x ∈
      ((if req.fields.any (fun f => f.name.contains 95) then
          [(Req.fieldNameUnderscore, "a field name contains an underscore",
            fun after => [Outcome.reject Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore" after])] else []) ++
       (if singletonFields.any (fun n => (fieldValues req.fields n).length > 1) then
          [(Req.singletonRepeated, "a field defined to carry a single value is repeated",
            fun after => [Outcome.reject Req.singletonRepeated .errorOrClose "a field defined to carry a single value is repeated" after])]
        else []) ++
       (if (((fieldValues req.fields (ascii "expect")).flatMap members).filter (· ≠ [])).any
             (fun m => m.map lower ≠ ascii "100-continue") then
          [(Req.expectUnknown, "an expectation other than 100-continue",
            fun after => [Outcome.reject Req.expectUnknown (.exactly [417]) "an expectation other than 100-continue" after])] else []) ++
       (if ¬ supportedMethods.contains req.line.method then
          [(Req.methodUnrecognized, "a method the server need not implement", fun after =>
             advising Req.methodUnrecognized .errorOrClose [501, 405] Req.methodNotImplemented
               "a method the server need not implement" after)] else []) ++
       (if req.line.minor ≠ 48 ∧ req.line.minor ≠ 49 then
          [(Req.versionMinor, "HTTP/1 minor version above 1", fun (after : After) =>
             ([.discouraged Req.versionMinor "refusing an HTTP/1 minor version above 1"
               (.reject Req.versionMinor .errorOrClose "HTTP/1 minor version above 1" after)] : List Outcome))] else []) ++
       (if (fieldValues req.fields (ascii "host")).any hasEmptyHostValue then
          [(Req.emptyAuthority, "an empty Host, so the target URI's authority is empty",
            fun after => [Outcome.reject Req.emptyAuthority .clientError "an empty Host, so the target URI's authority is empty" after])]
        else if (fieldValues req.fields (ascii "host")).isEmpty && req.line.minor == 48 &&
            (match classifyTarget req.line.target with | .origin _ _ | .asterisk => true | _ => false) then
          [(Req.emptyAuthority, "no Host, so the target URI's authority is empty",
            fun after => [Outcome.reject Req.emptyAuthority .clientError "no Host, so the target URI's authority is empty" after])] else []) ++
       (if (fieldValues req.fields (ascii "host")).any isHostWithZoneId ||
            (match classifyTarget req.line.target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false) then
          [(Req.hostIpv6ZoneId, "an IPv6 address literal with an RFC 6874 zone identifier",
            fun after => [Outcome.reject Req.hostIpv6ZoneId .status400 "an IPv6 address literal with an RFC 6874 zone identifier" after])] else []) ++
       (if (fieldValues req.fields (ascii "host")).any hasHostPortOverflow ||
            (match classifyTarget req.line.target with | .absolute a _ _ _ => hasHostPortOverflow a | _ => false) then
          [(Req.hostInvalid, "a Host port outside the 16-bit TCP port range",
            fun after => [Outcome.reject Req.hostInvalid .status400 "a Host port outside the 16-bit TCP port range" after])] else []) ++
       (if objectionablePath req.line.target then
          [(Req.pathInfoRestricted, "a path the server may find objectionable",
            fun after => [Outcome.reject Req.pathInfoRestricted .errorOrClose "a path the server may find objectionable" after])] else []) ++
       (sizeRefusals req).map (fun (r, resp, d) => (r, d, fun after => [Outcome.reject r resp d after]))),
      ∀ o ∈ x.2.2 af, o.AllAfter P := by
    intro af haf ⟨r, d, alts⟩ hx
    exact declines_allAfter req haf r d alts hx
  have hrefuse : ∀ (decls : List (Requirement × String × (After → List Outcome)))
      (r : Requirement) (resp : RejectResponse) (d : String) (af : After),
      P af →
      (∀ x ∈ decls, ∀ o ∈ x.2.2 af, o.AllAfter P) →
      (if decls = [] then Decision.refuse (.reject r resp d af)
       else Decision.refuse (.choice r d (.reject r resp d af :: decls.flatMap (fun (_, _, alts) => alts af)))).AllAfter P := by
    intro decls r resp d af haf hd
    split
    · simpa [NonAccept.toOutcome] using haf
    · simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter]
      intro o ho
      simp only [List.mem_cons, List.mem_flatMap] at ho
      rcases ho with rfl | ⟨x, hx, ho⟩
      · simpa using haf
      · exact hd x hx o ho
  have hrefuseAdv : ∀ (decls : List (Requirement × String × (After → List Outcome)))
      (r : Requirement) (rec_ : List Nat) (adv : Requirement) (d : String)
      (af : After), P af →
      (∀ x ∈ decls, ∀ o ∈ x.2.2 af, o.AllAfter P) →
      (Decision.refuse (.choice r d (advising r .errorOrClose rec_ adv d af ++ [] ++
        decls.flatMap (fun (_, _, alts) => alts af)))).AllAfter P := by
    intro decls r rec_ adv d af haf hd
    simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter]
    intro o ho
    simp only [List.mem_append, List.not_mem_nil, or_false, List.mem_flatMap] at ho
    rcases ho with ho | ⟨x, hx, ho⟩
    · exact advising_allAfter _ _ _ _ _ haf o ho
    · exact hd x hx o ho
  by_cases hmaj : req.line.major ≠ 49
  · rw [ite_eq_left_of_eq_true _ _ (eq_true hmaj)]
    simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter]
    exact advising_allAfter _ _ _ _ _ (hP_stop _)
  · rw [ite_eq_right_of_eq_false _ _ (eq_false hmaj)]
    by_cases hctrl : req.line.target.any isControl = true
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hctrl)]
      exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hctrl)]
      by_cases hempty : hasEmptyHost req.line.target = true
      · rw [ite_eq_left_of_eq_true _ _ (eq_true hempty)]
        exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
      · rw [ite_eq_right_of_eq_false _ _ (eq_false hempty)]
        split
        · by_cases hconn : req.line.method = ascii "CONNECT"
          · rw [ite_eq_left_of_eq_true _ _ (eq_true hconn)]
            by_cases hbadp : (stripHierarchicalScheme req.line.target).isNone = true ∧ hasBadPort req.line.target = true
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hbadp)]
              exact hrefuse _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hbadp)]
              exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
          · rw [ite_eq_right_of_eq_false _ _ (eq_false hconn)]
            by_cases hother : isOtherSchemeURI req.line.target = true
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hother)]
              exact hrefuse _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hother)]
              by_cases hms : isMethodSpecificTarget req.line.method (classifyTarget req.line.target) = true
              · rw [ite_eq_left_of_eq_true _ _ (eq_true hms)]
                exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
              · rw [ite_eq_right_of_eq_false _ _ (eq_false hms)]
                by_cases hof : req.line.target.head? = some 47
                · rw [ite_eq_left_of_eq_true _ _ (eq_true hof)]
                  exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
                · rw [ite_eq_right_of_eq_false _ _ (eq_false hof)]
                  by_cases h10 : req.line.minor = 48 ∧ (stripHierarchicalScheme req.line.target).isNone = true
                  · rw [ite_eq_left_of_eq_true _ _ (eq_true h10)]
                    exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
                  · rw [ite_eq_right_of_eq_false _ _ (eq_false h10)]
                    exact hrefuseAdv _ _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
        · rename_i paths pathPresence query authority _
          by_cases hdup : (fieldValues req.fields (ascii "host")).length > 1
          · rw [ite_eq_left_of_eq_true _ _ (eq_true hdup)]
            exact hrefuse _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
          · rw [ite_eq_right_of_eq_false _ _ (eq_false hdup)]
            by_cases hmiss : req.line.minor ≠ 48 ∧ (fieldValues req.fields (ascii "host")).length = 0
            · rw [ite_eq_left_of_eq_true _ _ (eq_true hmiss)]
              exact hrefuse _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
            · rw [ite_eq_right_of_eq_false _ _ (eq_false hmiss)]
              by_cases hinv : (fieldValues req.fields (ascii "host")).any (fun h => ¬ isHostValue h) = true
              · rw [ite_eq_left_of_eq_true _ _ (eq_true hinv)]
                exact hrefuse _ _ _ _ _ (hafterRef _) (hdecl _ (hafterRef _))
              · rw [ite_eq_right_of_eq_false _ _ (eq_false hinv)]
                cases hfr : frame req rest with
                | refuse r =>
                  have hraf := frame_refuse_allAfter_le hfr
                  cases r with
                  | reject q resp det af =>
                    simp only [NonAccept.toOutcome, Outcome.AllAfter] at hraf
                    have haf' : P (match (if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                             else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                             else none) with
                      | some c => After.close c
                      | none => af) := by
                      cases (if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                             else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                             else none) with
                      | some _ => exact hP_close _
                      | none => exact hraf
                    exact hrefuse _ q resp det _ haf' (hdecl _ haf')
                  | incomplete q => simp [NonAccept.toOutcome]
                  | unsupported why => simp [NonAccept.toOutcome]
                  | choice q det alts =>
                    dsimp only
                    cases (if (connectionOptions req.fields).contains (ascii "close") then some Req.connectionClose
                           else if req.line.minor = 48 ∧ ¬ (connectionOptions req.fields).contains (ascii "keep-alive") then some Req.http10Close
                           else none) with
                    | some c =>
                      simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter,
                        List.mem_map]
                      rintro _ ⟨o, ho, rfl⟩
                      simp only [NonAccept.toOutcome, Outcome.AllAfter] at hraf
                      exact forceClose_allAfter (hP_close _) (hraf o ho)
                    | none => exact hraf
                | body content trailers wire cl pres fRej close lenient =>
                  have hw := frame_body_wire_le hfr
                  dsimp only
                  have hafterP : ∀ (opt : Option Requirement), P (match opt with | some c => After.close c | none => After.next wire) := by
                    intro opt
                    cases opt with
                    | some c => exact hP_close c
                    | none => intro k hk; injection hk with h; subst h; exact hw
                  have hafterRefB : ∀ (opt : Option Requirement) (r : Requirement),
                      P (if req.line.method = ascii "CONNECT" then After.close Req.connectRejectClose else
                        match opt, Frame.body content trailers wire cl pres fRej close lenient with
                        | some c, _ => .close c
                        | none, .body _ _ wire _ _ _ _ _ => .next wire
                        | none, _ => .stop r) := by
                    intro opt r
                    by_cases hconn : req.line.method = ascii "CONNECT"
                    · rw [ite_eq_left_of_eq_true _ _ (eq_true hconn)]; exact hP_close _
                    · rw [ite_eq_right_of_eq_false _ _ (eq_false hconn)]
                      cases opt with
                      | some c => exact hP_close c
                      | none => intro k hk; injection hk with h; subst h; exact hw
                  have hfrAfter : ∀ (opt : Option Requirement) (r : Requirement),
                      P (if r.id = Req.teAndCl.id ∨ r.id = Req.teHttp10.id then .close Req.teCloseAfter
                        else if r.id = Req.contentLengthRepeated.id then .close Req.framingErrorClose
                        else if req.line.method = ascii "CONNECT" then .close Req.connectRejectClose else
                        match opt, Frame.body content trailers wire cl pres fRej close lenient with
                        | some c, _ => .close c
                        | none, .body _ _ wire _ _ _ _ _ => .next wire
                        | none, _ => .stop r) := by
                    intro opt r
                    by_cases h1 : r.id = Req.teAndCl.id ∨ r.id = Req.teHttp10.id
                    · rw [ite_eq_left_of_eq_true _ _ (eq_true h1)]; exact hP_close _
                    · rw [ite_eq_right_of_eq_false _ _ (eq_false h1)]
                      by_cases h2 : r.id = Req.contentLengthRepeated.id
                      · rw [ite_eq_left_of_eq_true _ _ (eq_true h2)]; exact hP_close _
                      · rw [ite_eq_right_of_eq_false _ _ (eq_false h2)]; exact hafterRefB opt r
                  split
                  · simp only [Decision.AllAfter, expectations]; exact hafterP _
                  · rename_i last earlier hrev
                    have hws : ∀ (w : Wrapper), w ∈ last :: earlier → ∀ o ∈ w.alternatives, o.AllAfter P := by
                      intro w hw' o ho
                      rw [← hrev, List.mem_reverse] at hw'
                      simp only [List.mem_append] at hw'
                      rcases hw' with ((((((((((((((hw' | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw') | hw')
                      · by_cases hu : (req.fields.filter fun f => f.name.contains 95) = []
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true hu)] at hw'; simp at hw'
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false hu)] at hw'
                          simp only [List.mem_singleton] at hw'; subst hw'
                          simp only [List.mem_append, List.mem_singleton] at ho
                          rcases ho with rfl | ho
                          · simp only [Outcome.AllAfter]; exact hafterRefB _ Req.fieldNameUnderscore
                          · split at ho
                            · simp at ho
                            · simp only [List.mem_singleton] at ho; subst ho
                              simp only [Outcome.AllAfter, expectations]; exact hafterP _
                      · cases lenient with
                        | none => simp at hw'
                        | some pair =>
                          rcases pair with ⟨r, det⟩
                          dsimp only at hw'
                          have hite : ∀ (b : Bool) (a₁ a₂ : After), P a₁ → P a₂ → P (if b = true then a₁ else a₂) := by
                            intro b a₁ a₂ h1 h2; cases b <;> simpa using (by first | exact h1 | exact h2)
                          by_cases hobs : r.id = Req.obsFold.id
                          · rw [ite_eq_left_of_eq_true _ _ (eq_true hobs)] at hw'
                            simp only [List.mem_singleton] at hw'; subst hw'
                            simp only [List.mem_singleton] at ho; subst ho
                            simp only [Outcome.AllAfter]
                            exact hite _ _ _ (hafterRefB _ Req.secObsFold) (hP_stop _)
                          · rw [ite_eq_right_of_eq_false _ _ (eq_false hobs)] at hw'
                            by_cases hctl : r.id = Req.fieldValueNul.id ∨ r.id = Req.fieldValueControl.id
                            · rw [ite_eq_left_of_eq_true _ _ (eq_true hctl)] at hw'
                              simp only [List.mem_singleton] at hw'; subst hw'
                              simp only [List.mem_singleton] at ho; subst ho
                              simp only [Outcome.AllAfter]
                              exact hite _ _ _ (hafterRefB _ Req.secFieldValueControl) (hP_stop _)
                            · rw [ite_eq_right_of_eq_false _ _ (eq_false hctl)] at hw'; simp at hw'
                      · simp only [List.mem_map] at hw'
                        rcases hw' with ⟨⟨r, resp, det⟩, _, rfl⟩
                        by_cases hcp : r.id = Req.chunkedParams.id
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true hcp)] at ho
                          simp only [List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hfrAfter _ r
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false hcp)] at ho
                          by_cases h10 : r.id = Req.teHttp10.id ∧ fieldValues req.fields (ascii "content-length") = [] ∧
                              (req.line.method = ascii "POST" ∨ content ≠ [])
                          · rw [ite_eq_left_of_eq_true _ _ (eq_true h10)] at ho
                            exact advising_allAfter _ _ _ _ _ (hfrAfter _ r) o ho
                          · rw [ite_eq_right_of_eq_false _ _ (eq_false h10)] at ho
                            by_cases hunk : r.id = Req.teUnknown.id
                            · rw [ite_eq_left_of_eq_true _ _ (eq_true hunk)] at ho
                              exact advising_allAfter _ _ _ _ _ (hfrAfter _ r) o ho
                            · rw [ite_eq_right_of_eq_false _ _ (eq_false hunk)] at ho
                              simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hfrAfter _ r
                      · cases lenient with
                        | none => simp at hw'
                        | some pair =>
                          rcases pair with ⟨r, det⟩
                          dsimp only at hw'
                          have hite : ∀ (b : Bool) (a₁ a₂ : After), P a₁ → P a₂ → P (if b = true then a₁ else a₂) := by
                            intro b a₁ a₂ h1 h2; cases b <;> simpa using (by first | exact h1 | exact h2)
                          simp only [List.mem_singleton] at hw'; subst hw'
                          exact advising_allAfter _ _ _ _ _ (hite _ _ _ (hafterRefB _ r) (hP_stop _)) o ho
                      · split at hw'
                        · simp only [List.mem_singleton] at hw'; subst hw'
                          simp only [List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hP_close _
                        · simp at hw'
                      · split at hw'
                        · simp only [List.mem_singleton] at hw'; subst hw'
                          simp only [List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                        · simp at hw'
                      · by_cases h8000 : 1024 < req.line.method.length + req.line.target.length + 10 ∧
                            req.line.method.length + req.line.target.length + 10 ≤ limitRequestLine
                        · rw [ite_eq_left_of_eq_true _ _ (eq_true h8000)] at hw'
                          simp only [List.mem_singleton] at hw'; subst hw'
                          simp only [List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                        · rw [ite_eq_right_of_eq_false _ _ (eq_false h8000)] at hw'; simp at hw'
                      · cases ht : classifyTarget req.line.target <;> rw [ht] at hw' <;> simp at hw'
                        subst hw'; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                      · cases ht : classifyTarget req.line.target <;> rw [ht] at hw' <;> simp at hw'
                        rcases hw' with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                      · cases ht : classifyTarget req.line.target <;> rw [ht] at hw' <;> simp at hw'
                        rcases hw' with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                      · cases ht : classifyTarget req.line.target <;> rw [ht] at hw' <;> simp at hw'
                        rcases hw' with ⟨_, rfl⟩; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _
                      · split at hw'
                        · simp only [List.mem_singleton] at hw'; subst hw'
                          simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hP_close _
                        · simp at hw'
                      · split at hw'
                        · split at hw'
                          · simp only [List.mem_singleton] at hw'; subst hw'
                            exact advising_allAfter _ _ _ _ _ (hafterRefB _ Req.http10PostCl) o ho
                          · split at hw'
                            · simp only [List.mem_singleton] at hw'; subst hw'
                              exact advising_allAfter _ _ _ _ _ (hafterRefB _ Req.http10BodyCl) o ho
                            · simp at hw'
                        · simp at hw'
                      · split at hw'
                        · split at hw' <;> (simp only [List.mem_singleton] at hw'; subst hw'; simp only [mayReject, List.mem_singleton] at ho; subst ho; simp only [Outcome.AllAfter]; exact hafterRefB _ _)
                        · simp at hw'
                      · simp only [List.mem_map, List.mem_filter] at hw'
                        rcases hw' with ⟨⟨r, det, alts⟩, ⟨hmem, _⟩, rfl⟩
                        exact declines_allAfter req (hafterRefB _ r) r det alts hmem o ho
                    simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter]
                    intro o ho
                    simp only [List.mem_append, List.mem_singleton] at ho
                    rcases ho with ho | rfl
                    · exact hws last (List.mem_cons_self ..) o ho
                    · unfold Wrapper.inner
                      split
                      · simp only [Outcome.AllAfter]
                        apply wrapAll_allAfter
                        · intro w hw'
                          exact hws w (List.mem_cons_of_mem last (List.mem_reverse.mp hw'))
                        · simp only [Outcome.AllAfter, expectations]; exact hafterP _
                      · apply wrapAll_allAfter
                        · intro w hw'
                          exact hws w (List.mem_cons_of_mem last (List.mem_reverse.mp hw'))
                        · simp only [Outcome.AllAfter, expectations]; exact hafterP _

private theorem lenientScan_rest_lt {lf : Bool} :
    ∀ {lines : List Bytes} {cur : Bytes} {devs : List Deviation} {input : Bytes}
      {outLines : List Bytes} {rest : Bytes} {outDevs : List Deviation},
      lenientScan lf lines cur devs input = some (outLines, rest, outDevs) →
      rest.length < input.length
  | lines, cur, devs, [], _, _, _, h => by simp [lenientScan] at h
  | lines, cur, devs, b :: bs, outLines, rest, outDevs, h => by
    unfold lenientScan at h
    split at h
    · cases bs with
      | nil => cases h
      | cons c rest' =>
        dsimp only at h
        split at h
        · split at h
          · split at h
            · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
            · injection h with h1; injection h1 with _ h2; injection h2 with hr _; subst hr; simp; omega
          · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
        · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
    · split at h
      · split at h
        · split at h
          · split at h
            · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
            · injection h with h1; injection h1 with _ h2; injection h2 with hr _; subst hr; simp
          · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
        · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
      · have ih := lenientScan_rest_lt h; simp at ih ⊢; omega
termination_by _ _ _ input _ _ _ _ => input.length

private theorem lenient_ok_bounds {lf : Bool} {bs : Bytes} {req : Request} {n : Nat}
    {rest : Bytes} {devs : List Deviation}
    (h : lenient lf bs = .ok req n rest devs) :
    0 < n ∧ n ≤ bs.length ∧ n + rest.length = bs.length := by
  unfold lenient at h
  cases hsc : lenientScan lf [] [] [] bs with
  | none => rw [hsc] at h; cases h
  | some val =>
    rcases val with ⟨lines, rest', d₁⟩
    rw [hsc] at h
    have hlt := lenientScan_rest_lt hsc
    cases lines with
    | nil => cases h
    | cons first ls =>
      dsimp only at h
      cases hrl : lenientRequestLine first with
      | none => rw [hrl] at h; cases h
      | some _ =>
        rw [hrl] at h
        cases hfl : lenientFields ls [] [] with
        | error _ => rw [hfl] at h; cases h
        | ok _ =>
          rw [hfl] at h
          injection h with _ hn hr _
          subst hn hr
          omega

private theorem encodes_pos {h : Head} {pre : Bytes} (he : Encodes h pre) : 0 < pre.length := by
  rcases he with ⟨_, flines, _, _, rfl⟩
  simp [wire]; omega

/-- **Head and body bounds across all oracle paths:** Every reachable
`.accept req n a` in `judge bs` (strict or lenient, inside `choice` or
`discouraged`) satisfies `0 < n`, `n ≤ bs.length`, and
`n + a.bodyWire ≤ bs.length`. -/
theorem judge_accept_bounds (bs : Bytes) :
    (judge bs).AllAccepts fun _ n a => 0 < n ∧ n ≤ bs.length ∧ n + a.bodyWire ≤ bs.length := by
  have hinterp : ∀ req n rest, 0 < n → n + rest.length = bs.length →
      (interpret req n rest).AllAccepts fun _ m a => 0 < m ∧ m ≤ bs.length ∧ m + a.bodyWire ≤ bs.length := by
    intro req n rest hpos hsum
    have hdec : ∀ r, (decide r rest).AllAccepts (fun _ _ a => a.bodyWire ≤ rest.length) r := by
      intro r
      apply decide_allAccepts_core
      intro content trailers wire cl pres fRej close lenient _ _ _ _ hfr s _ hs_wire _ _ _ _ _ _
      have hw := frame_body_wire_le hfr
      simpa [expectations, hs_wire] using hw
    apply interpret_allAccepts (P := fun _ _ a => a.bodyWire ≤ rest.length)
    · intro _ _ a hw
      dsimp only
      refine ⟨hpos, by omega, by omega⟩
    · apply decideCorrecting_allAccepts (hdec req)
        (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } })
  refine judge_allAccepts ?_ ?_
  · intro h n hp
    obtain ⟨pre, rest, e, hn, enc⟩ := parseHead_sound hp
    have hpos : 0 < n := by rw [hn]; exact encodes_pos enc
    have hsum : n + (bs.drop n).length = bs.length := by
      rw [e, hn]; simp
    exact hinterp _ n (bs.drop n) hpos hsum
  · intro lf req n rest devs hl
    obtain ⟨hpos, _, hsum⟩ := lenient_ok_bounds hl
    exact hinterp req n rest hpos hsum

/-- **Continuation offset bounds across all oracle paths:** Every `After.next k`
reachable in `judge bs` (on both `.accept` and `.reject` leaves, strict or
lenient, inside `choice` or `discouraged`) satisfies `0 < k ∧ k ≤ bs.length`. -/
theorem judge_after_bounds (bs : Bytes) :
    (judge bs).AllAfter fun af => ∀ k, af = .next k → 0 < k ∧ k ≤ bs.length := by
  let Q : After → Prop := fun af => ∀ k, af = .next k → 0 < k ∧ k ≤ bs.length
  have hQ_close : ∀ r, Q (.close r) := fun _ _ h => by cases h
  have hQ_stop : ∀ r, Q (.stop r) := fun _ _ h => by cases h
  have hinterp : ∀ req n rest, 0 < n → n + rest.length = bs.length →
      (interpret req n rest).AllAfter Q := by
    intro req n rest hpos hsum
    have hdc : (decideCorrecting req rest).AllAfter (fun af => ∀ k, af = .next k → k ≤ rest.length) := by
      unfold decideCorrecting
      dsimp only
      have hd1 := decide_allAfter_le req rest
      cases hd : decide req rest with
      | deliver a => rw [hd] at hd1; exact hd1
      | refuse r =>
        rw [hd] at hd1
        cases r with
        | incomplete _ | reject _ _ _ _ | unsupported _ => exact hd1
        | choice q d alts =>
          dsimp only
          split
          · cases hd2 : decide { req with line := { req.line with target := autocorrectTarget req.line.target } } rest with
            | deliver a =>
              have hd2' := decide_allAfter_le { req with line := { req.line with target := autocorrectTarget req.line.target } } rest
              rw [hd2] at hd2'
              simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter] at hd1 hd2' ⊢
              intro o ho
              simp only [List.mem_append, List.mem_singleton] at ho
              rcases ho with ho | rfl
              · exact hd1 o ho
              · simpa [Outcome.relabelTarget] using hd2'
            | refuse r' =>
              have hd2' := decide_allAfter_le { req with line := { req.line with target := autocorrectTarget req.line.target } } rest
              rw [hd2] at hd2'
              cases r' with
              | incomplete _ | reject _ _ _ _ | unsupported _ => exact hd1
              | choice r' d' alts' =>
                simp only [Decision.AllAfter, NonAccept.toOutcome, Outcome.AllAfter] at hd1 hd2' ⊢
                intro o ho
                simp only [List.mem_append, List.mem_singleton] at ho
                rcases ho with ho | rfl
                · exact hd1 o ho
                · simpa [Outcome.AllAfter] using relabelTarget_allAfter (path := originalPath req.line.target) (query := originalQuery req.line.target) (o := .choice r' d' alts') (by simpa [Outcome.AllAfter] using hd2')
          · exact hd1
    have hshift : ∀ af : After, (∀ k, af = .next k → k ≤ rest.length) → Q (af.shift n) := by
      intro af haf k hk
      cases af with
      | next m =>
        simp only [After.shift] at hk
        injection hk with h; subst h
        have hm := haf m rfl
        omega
      | close _ => simp [After.shift] at hk
      | stop _ => simp [After.shift] at hk
    unfold interpret
    cases hdc_eq : decideCorrecting req rest with
    | refuse r =>
      rw [hdc_eq] at hdc
      exact NonAccept.withHeadLength_toOutcome_allAfter hshift hdc
    | deliver a =>
      rw [hdc_eq] at hdc
      simpa using hshift a.after hdc
  unfold judge ofParse
  cases hp : parseHead bs with
  | incomplete => simp
  | head h n =>
    obtain ⟨pre, rest, e, hn, enc⟩ := parseHead_sound hp
    have hpos : 0 < n := by rw [hn]; exact encodes_pos enc
    have hsum : n + (bs.drop n).length = bs.length := by rw [e, hn]; simp
    exact hinterp _ n (bs.drop n) hpos hsum
  | invalid _ =>
    suffices (lenientOutcome bs).AllAfter Q by
      change (lenientOutcome bs).requireAgreement.AllAfter Q
      simp only [Outcome.requireAgreement]
      split
      · exact this
      · exact closeOnConflict_allAfter (hQ_close _) this
    unfold lenientOutcome
    cases hl : lenient true bs with
    | incomplete => simp
    | fail r =>
      -- Every `lenient` failure uses `.stop`.
      unfold lenient at hl
      cases hsc : lenientScan true [] [] [] bs with
      | none => rw [hsc] at hl; cases hl
      | some val =>
        rcases val with ⟨lines, rest, d₁⟩
        rw [hsc] at hl
        cases lines with
        | nil => cases hl
        | cons first ls =>
          dsimp only at hl
          cases hrl : lenientRequestLine first with
          | none =>
            rw [hrl] at hl; injection hl with hr; subst hr
            simp only [NonAccept.toOutcome, Outcome.AllAfter]
            exact advising_allAfter _ _ _ _ _ (hQ_stop _)
          | some _ =>
            rw [hrl] at hl
            cases hfl : lenientFields ls [] [] with
            | ok _ => rw [hfl] at hl; cases hl
            | error err =>
              rw [hfl] at hl; injection hl with hr; subst hr
              suffices ∀ (ls' : List Bytes) (acc : Folded) (devs : List Deviation) (e : NonAccept),
                  lenientFields ls' acc devs = .error e → e.toOutcome.AllAfter Q from
                this ls [] [] err hfl
              intro ls'
              induction ls' with
              | nil => intro _ _ _ he; cases he
              | cons l t ih =>
                intro acc devs e he
                unfold lenientFields at he
                split at he
                · cases acc with
                  | nil => exact ih _ _ _ he
                  | cons _ _ => exact ih _ _ _ he
                · cases hdw : l.dropWhile isTchar with
                  | nil =>
                    rw [hdw] at he; injection he with h'; subst h'
                    simp only [NonAccept.toOutcome, Outcome.AllAfter]
                    exact advising_allAfter _ _ _ _ _ (hQ_stop _)
                  | cons c r' =>
                    rw [hdw] at he
                    dsimp only at he
                    split at he
                    · injection he with h'; subst h'
                      simp only [NonAccept.toOutcome, Outcome.AllAfter]
                      exact advising_allAfter _ _ _ _ _ (hQ_stop _)
                    · split at he
                      · exact ih _ _ _ he
                      · split at he
                        · injection he with h'; subst h'; simpa [NonAccept.toOutcome] using hQ_stop _
                        · injection he with h'; subst h'
                          simp only [NonAccept.toOutcome, Outcome.AllAfter]
                          exact advising_allAfter _ _ _ _ _ (hQ_stop _)
    | ok req n rest devs =>
      dsimp only
      have hwrap : ∀ o, o.AllAfter Q →
          (let o := if devs.contains .obsFold then
             Outcome.discouraged Req.secObsFold "delivering a request with obsolete line folding" o else o
           if devs.contains .nul ∨ devs.contains .control ∨ devs.contains .bareCR then
             Outcome.discouraged Req.secFieldValueControl "delivering a request with a NUL, bare CR, or control octet in a field value" o
           else o).AllAfter Q := by
        intro o ho
        have ho1 : (if devs.contains .obsFold then
            Outcome.discouraged Req.secObsFold "delivering a request with obsolete line folding" o else o).AllAfter Q := by
          split
          · simp only [Outcome.AllAfter]; exact ho
          · exact ho
        dsimp +zetaHave only
        by_cases hc2 : devs.contains .nul ∨ devs.contains .control ∨ devs.contains .bareCR
        · simp only [hc2, ↓reduceIte, Outcome.AllAfter]; exact ho1
        · simp only [hc2, ↓reduceIte]; exact ho1
      simp only [Outcome.AllAfter]
      intro o ho
      simp only [List.mem_append, List.mem_map] at ho
      rcases ho with hrej | ⟨o', ho', rfl⟩
      · have hstep3 : ∀ (xs : List Outcome), (∀ x ∈ xs, x.AllAfter Q) →
            ∀ x ∈ (if (req.fields.any (·.name.map lower = ascii "transfer-encoding")) ∧
                ((req.fields.any (·.name.map lower = ascii "content-length")) ∨ req.line.minor = 48) then
              xs.map (forceClose Req.teCloseAfter) else xs), x.AllAfter Q := by
          intro xs hxs x hx
          split at hx
          · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; exact forceClose_allAfter (hQ_close _) (hxs y hy)
          · exact hxs x hx
        have hstep2 : ∀ (xs : List Outcome), (∀ x ∈ xs, x.AllAfter Q) →
            ∀ x ∈ (if req.line.minor = 48 ∧ devs.all (· == Deviation.requestLineWhitespace) then
                xs.map (.discouraged Req.tolerant10 "rejecting an HTTP/1.0 request line for its whitespace")
              else if devs.all (· == Deviation.leadingEmptyLine) ∧ singleLeadingEmptyLine bs then
                xs.map (.discouraged Req.leadingEmptyLine "rejecting a request after one empty line")
              else xs), x.AllAfter Q := by
          intro xs hxs x hx
          split at hx
          · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; simpa using hxs y hy
          · split at hx
            · simp only [List.mem_map] at hx; rcases hx with ⟨y, hy, rfl⟩; simpa using hxs y hy
            · exact hxs x hx
        apply hstep3 _ (hstep2 _ _) o hrej
        intro x hx
        cases hfold : devs.all (· == Deviation.obsFold) <;> rw [hfold] at hx
        · exact advising_allAfter _ _ _ _ _ (hQ_stop _) x hx
        · simp only [↓reduceIte, List.mem_singleton] at hx; subst hx; simpa using hQ_stop _
      · apply hwrap
        simp only [List.mem_singleton] at ho'
        rcases ho' with rfl | has
        · obtain ⟨hpos, _, hsum⟩ := lenient_ok_bounds hl
          exact hinterp req n rest hpos hsum
        · split at has
          · cases hl2 : lenient false bs with
            | ok req' n' rest' devs' =>
              rw [hl2] at has
              simp only [List.mem_singleton] at has; subst has
              obtain ⟨hpos, _, hsum⟩ := lenient_ok_bounds hl2
              exact hinterp req' n' rest' hpos hsum
            | incomplete =>
              rw [hl2] at has
              simp only [List.mem_singleton] at has; subst has; simp
            | fail _ => rw [hl2] at has; simp at has
          · simp at has

/-! ## 4. Connection progress & terminal invariants (`Connection.lean`) -/

/-- If every `After` in `o` is terminal (`.close` or `.stop`, never `.next`),
then `nextOffsets o = []`. -/
theorem nextOffsets_eq_nil_of_terminal :
    ∀ {o : Outcome}, o.AllAfter (fun af => ∀ k, af ≠ .next k) → nextOffsets o = []
  | .incomplete _, _ => by simp [nextOffsets]
  | .unsupported _, _ => by simp [nextOffsets]
  | .reject _ _ _ af, h => by
    simp only [Outcome.AllAfter] at h
    cases af with
    | next k => exact absurd rfl (h k)
    | close _ => simp [nextOffsets]
    | stop _ => simp [nextOffsets]
  | .accept _ _ a, h => by
    simp only [Outcome.AllAfter] at h
    cases haf : a.after with
    | next k => exact absurd haf (h k)
    | close _ => simp [nextOffsets, haf]
    | stop _ => simp [nextOffsets, haf]
  | .discouraged _ _ o, h => by
    simp only [Outcome.AllAfter] at h
    simpa [nextOffsets] using nextOffsets_eq_nil_of_terminal h
  | .choice _ _ alts, h => by
    simp only [Outcome.AllAfter] at h
    simp only [nextOffsets, List.flatMap_eq_nil_iff, List.mem_attach, true_implies, Subtype.forall]
    intro o ho
    exact nextOffsets_eq_nil_of_terminal (h o ho)
termination_by o => o

/-- A body that raises after the head never lets the connection continue
where it could not before. -/
theorem afterHead_after_not_next (base : Accept) (h : ∀ k, base.after ≠ .next k) :
    ∀ k, (afterHead base).after ≠ .next k := by
  intro k
  unfold afterHead
  split
  · dsimp only; split <;> simp
  · exact h k

/-- A body that raises after the head leaves a connection that must stop as
it is. -/
theorem afterHead_after_stop (base : Accept) (q : Requirement) (h : base.after = .stop q) :
    (afterHead base).after = .stop q := by
  unfold afterHead
  split
  · dsimp only; rw [h]
  · exact h

/-- `writable` keeps what follows on the connection: every alternative it
offers has the delivery's own `after`. -/
theorem writable_allAfter (P : After → Prop) (spec : ResponseSpec) (r : Request) (n : Nat) (a : Accept)
    (h : P a.after) : (writable spec r n a).AllAfter P := by
  unfold writable
  split
  · simpa only [Outcome.AllAfter] using h
  · split
    · simpa only [Outcome.AllAfter, refusedResponse] using h
    · split
      · simpa only [Outcome.AllAfter, refusedResponse] using h
      · split
        · simp only [Outcome.AllAfter]
          intro o ho
          simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
          rcases ho with rfl | rfl
          · simpa only [Outcome.AllAfter] using h
          · simpa only [Outcome.AllAfter, refusedResponse] using h
        · split
          · simp only [Outcome.AllAfter]
            intro o ho
            simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
            rcases ho with rfl | rfl
            · simpa only [Outcome.AllAfter] using h
            · simpa only [Outcome.AllAfter, refusedResponse] using h
          · split
            · simp only [Outcome.AllAfter]
              intro o ho
              simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
              rcases ho with rfl | rfl
              · simpa only [Outcome.AllAfter] using h
              · simpa only [Outcome.AllAfter, refusedResponse] using h
            · simpa only [Outcome.AllAfter] using h

/-- **CONNECT never continues on the connection:** For any `CONNECT` request
(including a `2xx CONNECT` tunnel), `respond` replaces `after` with `.stop`
(on `2xx`) or `.close` (on non-`2xx`), so no `.next` continuation is ever
emitted. -/
theorem respond_connect_no_continuation (spec : ResponseSpec) (r : Request) (n : Nat) (a : Accept)
    (hconn : r.line.method = ascii "CONNECT") :
    (respond spec (.accept r n a)).AllAfter (fun af => ∀ k, af ≠ .next k) ∧
    nextOffsets (respond spec (.accept r n a)) = [] := by
  have hall : (respond spec (.accept r n a)).AllAfter (fun af => ∀ k, af ≠ .next k) := by
    unfold respond
    dsimp only
    rw [lengthMismatched_connect _ _ _ _ hconn]
    dsimp only
    split
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · simp only [Outcome.AllAfter]
          apply afterHead_after_not_next
          intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · simp only [Outcome.AllAfter]
          apply afterHead_after_not_next
          intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl | rfl
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl | rfl
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]
          apply afterHead_after_not_next
          intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]
          apply afterHead_after_not_next
          intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]
        apply afterHead_after_not_next
        intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; intro k; simp
      · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · simp only [Outcome.AllAfter]; intro o ho
        by_cases hup : spec.bodyKind = .protocolUpgradeRaises
        · simp only [hup, ↓reduceIte, List.cons_append, List.nil_append, List.mem_cons,
            List.not_mem_nil, or_false] at ho
          rcases ho with rfl | rfl | rfl
          · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
          · simp only [Outcome.AllAfter]; intro o' ho'; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho'
            rcases ho' with rfl | rfl
            · simp only [Outcome.AllAfter]
              apply afterHead_after_not_next
              intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
            · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
          · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
        · simp only [hup, ↓reduceIte, List.cons_append, List.nil_append,
            List.mem_cons, List.not_mem_nil, or_false] at ho
          rcases ho with rfl | rfl | rfl
          · simp only [Outcome.AllAfter]; intro k; simp
          · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
          · simp only [Outcome.AllAfter]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · apply writable_allAfter; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
    · split
      · split
        · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
          rcases ho with rfl | rfl
          · simp only [Outcome.AllAfter, refusedResponse]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
          · simp only [Outcome.AllAfter]; intro k; simp
        · simp only [Outcome.AllAfter, refusedResponse]; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
      · apply writable_allAfter; intro k; by_cases h2 : 200 ≤ spec.status ∧ spec.status < 300 <;> simp [hconn, h2]
  exact ⟨hall, nextOffsets_eq_nil_of_terminal hall⟩

/-- **2xx CONNECT tunnel:** A `2xx` response to a `CONNECT` request always ends
with `.stop _` (never `.next _` or `.close _`). -/
theorem respond_connect_2xx_tunnel (spec : ResponseSpec) (r : Request) (n : Nat) (a : Accept)
    (hconn : r.line.method = ascii "CONNECT")
    (h2xx : 200 ≤ spec.status ∧ spec.status < 300) :
    (respond spec (.accept r n a)).AllAfter (fun af => ∃ req, af = .stop req) := by
  unfold respond
  dsimp only
  rw [lengthMismatched_connect _ _ _ _ hconn]
  dsimp only
  split
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]
        exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]
        exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl | rfl
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl | rfl
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [Outcome.AllAfter]
        exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [Outcome.AllAfter]
        exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
  · split
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]
      exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
    rcases ho with rfl | rfl
    · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
    · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · simp only [Outcome.AllAfter]; intro o ho
      by_cases hup : spec.bodyKind = .protocolUpgradeRaises
      · simp only [hup, ↓reduceIte, List.cons_append, List.nil_append, List.mem_cons,
          List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl | rfl
        · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
        · simp only [Outcome.AllAfter]; intro o' ho'; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho'
          rcases ho' with rfl | rfl
          · simp only [Outcome.AllAfter]
            exact ⟨Req.connectResponse, afterHead_after_stop _ _ (by simp [hconn, h2xx.1, h2xx.2])⟩
          · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
        · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
      · simp only [hup, ↓reduceIte, List.cons_append, List.nil_append,
          List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl | rfl
        · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
        · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
        · simp only [Outcome.AllAfter]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · apply writable_allAfter; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
  · split
    · split
      · simp only [Outcome.AllAfter]; intro o ho; simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · simp only [Outcome.AllAfter, refusedResponse]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
        · simp only [Outcome.AllAfter]; exact ⟨_, rfl⟩
      · simp only [Outcome.AllAfter, refusedResponse]; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩
    · apply writable_allAfter; exact ⟨Req.connectResponse, by simp [hconn, h2xx.1, h2xx.2]⟩

/-- Every continuation edge `(k, child)` in a connection tree satisfies `P k`
(strict forward progress and slice bounds). -/
@[simp] def Conn.AllSteps (P : Nat → Nat → Prop) (len : Nat) : Conn → Prop
  | .node _ conts => ∀ p ∈ conts, P p.1 len ∧ p.2.AllSteps P (len - p.1)
termination_by c => c
decreasing_by
  have h := List.sizeOf_lt_of_mem ‹_›
  cases p
  simp only [Prod.mk.sizeOf_spec] at h
  simp only [Conn.node.sizeOf_spec]
  omega

private theorem judgeConnectionGo_strict_progress
    (specs : List ResponseSpec) (index : Nat) (label : Option Requirement)
    (later : Bool) (earlier : List String) (gets : List (Bytes × Nat))
    (oks : List (Bytes × Nat × Option Nat)) (pos : Nat) (bs : Bytes) :
    (judgeConnectionGo specs index label later earlier gets oks pos bs).AllSteps
      (fun k len => 0 < k ∧ k ≤ len) bs.length := by
  unfold judgeConnectionGo
  simp only [Conn.AllSteps]
  intro p hp
  simp only [List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp
  rcases hp with ⟨k, hk, rfl⟩
  simp only [List.mem_filter, decide_eq_true_eq] at hk
  obtain ⟨_, hpos, hle⟩ := hk
  refine ⟨⟨hpos, hle⟩, ?_⟩
  simpa [List.length_drop] using judgeConnectionGo_strict_progress _ _ _ _ _ _ _ _ (bs.drop k)
termination_by bs.length
decreasing_by
  simp only [List.length_drop]
  omega

/-- **Connection strict forward progress:** Every continuation offset `k`
anywhere in `judgeConnection specs bs` makes strict forward progress (`0 < k`)
and lies within the remaining input (`k ≤ remaining.length`). -/
theorem judgeConnection_strict_progress (specs : List ResponseSpec) (bs : Bytes) :
    (judgeConnection specs bs).AllSteps (fun k len => 0 < k ∧ k ≤ len) bs.length :=
  judgeConnectionGo_strict_progress specs 0 none false [] [] [] 0 bs

/-- **No continuation after terminal outcomes:** Whenever the first outcome of
`judgeConnection specs bs` has no `.next` leaves (e.g., every leaf ends in
`.close` or `.stop`, including after a `2xx CONNECT` tunnel), no continuation
is emitted (`conts = []`). -/
theorem judgeConnection_no_continuation_after_terminal (specs : List ResponseSpec) (bs : Bytes)
    {first : Outcome} {conts : List (Nat × Conn)}
    (hconn : judgeConnection specs bs = .node first conts)
    (hterm : first.AllAfter (fun af => ∀ k, af ≠ .next k)) :
    conts = [] := by
  have hnil : nextOffsets first = [] := nextOffsets_eq_nil_of_terminal hterm
  unfold judgeConnection judgeConnectionGo at hconn
  dsimp +zetaHave only at hconn
  injection hconn with hf hc
  rw [← hc, hf, hnil]
  rfl

/-! ## Response header consistency across the connection -/

/-- No header expected in `e.headers` has a name listed in `e.forbidden`. -/
@[simp] def ResponseExpect.HeadersDisjointForbidden (e : ResponseExpect) : Prop :=
  ∀ h ∈ e.headers, ∀ f ∈ e.forbidden, h.1 ≠ f.1

/-- Every `.accept` leaf anywhere in a connection tree satisfies `P`. -/
@[simp] def Conn.AllAccepts (P : Request → Nat → Accept → Prop) : Conn → Prop
  | .node first conts => first.AllAccepts P ∧ ∀ p ∈ conts, p.2.AllAccepts P
termination_by c => c
decreasing_by
  have h := List.sizeOf_lt_of_mem ‹_›
  cases p
  simp only [Prod.mk.sizeOf_spec] at h
  simp only [Conn.node.sizeOf_spec]
  omega

private theorem responseFor_forbidden_names (spec : ResponseSpec) (req : Request) (after : After)
    {f : Bytes × Requirement} (hf : f ∈ (responseFor spec req after).forbidden) :
    f.1 = ascii "transfer-encoding" ∨ f.1 = ascii "content-length" := by
  unfold responseFor at hf
  dsimp only at hf
  simp only [List.mem_append] at hf
  rcases hf with (hf | hf) | hf
  · split at hf
    · simp only [List.mem_singleton] at hf; subst hf; exact Or.inl rfl
    · cases hf
  · split at hf
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at hf
      rcases hf with rfl | rfl
      · exact Or.inr rfl
      · exact Or.inl rfl
    · cases hf
  · split at hf
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at hf
      rcases hf with rfl | rfl
      · exact Or.inr rfl
      · exact Or.inl rfl
    · cases hf

private theorem ascii_upgrade_ne_te_cl :
    ascii "upgrade" ≠ ascii "transfer-encoding" ∧ ascii "upgrade" ≠ ascii "content-length" := by
  have h1 : ascii "upgrade" = [117, 112, 103, 114, 97, 100, 101] := by
    unfold ascii
    rw [show "upgrade" = String.ofList ['u','p','g','r','a','d','e'] by decide, ofList_toUTF8_ascii (by decide)]
    rfl
  have h2 : ascii "transfer-encoding" = [116, 114, 97, 110, 115, 102, 101, 114, 45, 101, 110, 99, 111, 100, 105, 110, 103] := by
    unfold ascii
    rw [show "transfer-encoding" = String.ofList ['t','r','a','n','s','f','e','r','-','e','n','c','o','d','i','n','g'] by decide,
        ofList_toUTF8_ascii (by decide)]
    rfl
  have h3 : ascii "content-length" = [99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] := by
    unfold ascii
    rw [show "content-length" = String.ofList ['c','o','n','t','e','n','t','-','l','e','n','g','t','h'] by decide,
        ofList_toUTF8_ascii (by decide)]
    rfl
  rw [h1, h2, h3]
  decide

private theorem writable_headersDisjointForbidden (spec : ResponseSpec) (r : Request) (n : Nat) (a : Accept)
    (h : a.response.HeadersDisjointForbidden) :
    (writable spec r n a).AllAccepts (fun _ _ a' => a'.response.HeadersDisjointForbidden) := by
  unfold writable
  have href : ∀ req, (refusedResponse req a).response.HeadersDisjointForbidden := by
    intro req x hx; cases hx
  split
  · simpa only [Outcome.AllAccepts] using h
  · split
    · simpa only [Outcome.AllAccepts] using href _
    · split
      · simpa only [Outcome.AllAccepts] using href _
      · split
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl)
          · simpa only [Outcome.AllAccepts] using h
          · simpa only [Outcome.AllAccepts] using href _
        · split
          · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
            rintro _ (rfl | rfl)
            · simpa only [Outcome.AllAccepts] using h
            · simpa only [Outcome.AllAccepts] using href _
          · split
            · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
              rintro _ (rfl | rfl)
              · simpa only [Outcome.AllAccepts] using h
              · simpa only [Outcome.AllAccepts] using href _
            · simpa only [Outcome.AllAccepts] using h

private theorem respond_headersDisjointForbidden (spec : ResponseSpec) :
    ∀ (o : Outcome), (respond spec o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _ => by simp [respond]
  | .reject _ _ _ _ => by simp [respond]
  | .unsupported _ => by simp [respond]
  | .choice _ _ alts => by
    simp only [respond, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists]
    rintro _ ⟨o, _, rfl⟩
    exact respond_headersDisjointForbidden spec o
  | .discouraged _ _ o => by
    simp only [respond, Outcome.AllAccepts]
    exact respond_headersDisjointForbidden spec o
  | .accept r n a => by
    unfold respond
    dsimp only
    let isConnect := r.line.method = ascii "CONNECT"
    let tunnel := isConnect ∧ 200 ≤ spec.status ∧ spec.status < 300
    let earlyResp := spec.earlyResponse ∧ r.line.minor = 49 ∧ a.bodyWire > 0
    let after := if tunnel then .stop Req.connectResponse
      else if isConnect then .close Req.connectRejectClose else a.after
    let expects := ((fieldValues r.fields (ascii "expect")).flatMap members).map (·.map lower)
    let wantContinue := r.line.minor ≥ 49 ∧ expects.contains (ascii "100-continue") ∧ a.bodyWire > 0
    let resp : ResponseExpect :=
      if spec.raiseError then
        { responseFor spec r after with
          status := 500
          content := .serverError
          contentRequirement := if spec.responseFinished then Req.responseFinishedError else Req.resp500Fallback
          headers := []
          joinableHeaders := []
          multiHeaderRequirement := none
          earlyHints := []
          earlyHintsRequirement := none }
      else
        { responseFor spec r after with
          expectContinue := if wantContinue then some Req.expectContinue else none
          expectContinueCloseAnnounced := if wantContinue then some Req.closeAnnounced else none
          earlyResponse := if earlyResp then some Req.requestStreamingNotBuffered else none
          contentRequirement :=
            if spec.bodyKind = .streaming ∨ spec.bodyKind = .streamingNoClose ∨
                spec.bodyKind = .gatedStream then Req.streamingBodyWrite
            else if spec.bodyKind = .toPath then Req.bodyToPath
            else (responseFor spec r after).contentRequirement }
    have hresp : resp.HeadersDisjointForbidden := by
      unfold resp
      split
      · intro h hh; cases hh
      · intro h hh f hf
        exact responseFor_headers_disjoint_forbidden spec r after hh hf
    have hresp_forb : ∀ f ∈ resp.forbidden, f.1 = ascii "transfer-encoding" ∨ f.1 = ascii "content-length" := by
      unfold resp
      split <;> exact fun f hf => responseFor_forbidden_names spec r after hf
    cases hlm : lengthMismatched spec r n
        { a with
          response := resp
          responseRequirement := if spec.raiseError ∧ ¬ spec.responseFinished then Req.resp500Fallback else a.responseRequirement
          body := if spec.readsBody then a.body else []
          after := after
          facts := a.facts ++ inputFacts spec a.body a.bodyWire ++ bodyFacts spec r ++ gateFacts spec r } with
    | some o =>
      unfold lengthMismatched at hlm
      split at hlm
      · split at hlm
        · cases hlm
        · injection hlm with ho
          subst ho
          simp only [Outcome.AllAccepts, List.mem_append, List.mem_cons, List.not_mem_nil, or_false]
          intro o' ho'
          rcases ho' with (rfl | hcond) | (rfl | rfl)
          · simp only [Outcome.AllAccepts]
            split <;> simpa only [ResponseExpect.HeadersDisjointForbidden] using hresp
          · split at hcond
            · simp only [List.mem_singleton] at hcond; subst hcond
              simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
            · cases hcond
          · simp only [Outcome.AllAccepts]
            intro h hh f hf
            simp only [List.mem_filter] at hh
            exact hresp h hh.1 f hf
          · simp only [Outcome.AllAccepts]; intro h hh; cases hh
      · cases hlm
    | none =>
      dsimp only
      have hfail : ({ responseFor spec r after with
          status := 500, content := .serverError, contentRequirement := Req.secBodyErrorNotCompleted,
          lengthOfApplicationBody := none, headers := [], joinableHeaders := [],
          multiHeaderRequirement := none, earlyHints := [], earlyHintsRequirement := none } : ResponseExpect).HeadersDisjointForbidden := by
        intro h hh; cases hh
      split
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl)
          · simp only [Outcome.AllAccepts]; unfold afterHead
            split <;> exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simpa only [Outcome.AllAccepts] using hfail
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl)
          · simp only [Outcome.AllAccepts]; unfold afterHead
            split <;> exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simpa only [Outcome.AllAccepts] using hfail
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl | rfl)
          · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]
            exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]
            exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simpa only [Outcome.AllAccepts] using hfail
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl | rfl)
          · simpa only [Outcome.AllAccepts] using hfail
          · simp only [Outcome.AllAccepts]; unfold afterHead
            split <;> exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]
            exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl)
          · simpa only [Outcome.AllAccepts] using hfail
          · simp only [Outcome.AllAccepts]; unfold afterHead
            split <;> exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
      · split
        · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]; intro h hh; cases hh
        · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
          rintro _ (rfl | rfl)
          · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]
            exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
          · simp only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden]
            exact fun h hh f hf => responseFor_headers_disjoint_forbidden spec r after hh hf
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl) <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl)
        · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
        · simpa only [Outcome.AllAccepts] using hfail
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl) <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl) <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl)
        · simp only [Outcome.AllAccepts]; unfold afterHead
          split <;> exact hresp
        · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl) <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
        rintro _ (rfl | rfl) <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
      · split
        · simp only [Outcome.AllAccepts]
          intro o ho
          by_cases hup : spec.bodyKind = .protocolUpgradeRaises
          · simp only [eq_true hup, ↓reduceIte, List.cons_append, List.nil_append, List.mem_cons,
              List.not_mem_nil, or_false] at ho
            rcases ho with rfl | rfl | rfl
            · simp only [Outcome.AllAccepts]
              intro h hh f hf
              have hfn := hresp_forb f hf
              split at hh
              · simp only [List.mem_append, List.mem_singleton] at hh
                rcases hh with hh | rfl
                · exact hresp h hh f hf
                · rcases hfn with hfn | hfn
                  · rw [hfn]; exact ascii_upgrade_ne_te_cl.1
                  · rw [hfn]; exact ascii_upgrade_ne_te_cl.2
              · simp only [List.mem_singleton] at hh
                subst hh
                rcases hfn with hfn | hfn
                · rw [hfn]; exact ascii_upgrade_ne_te_cl.1
                · rw [hfn]; exact ascii_upgrade_ne_te_cl.2
            · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
              rintro _ (rfl | rfl)
              · simp only [Outcome.AllAccepts]; unfold afterHead
                split <;> exact hresp
              · simpa only [Outcome.AllAccepts] using hfail
            · simpa only [Outcome.AllAccepts] using hresp
          · simp only [hup, ↓reduceIte, List.cons_append, List.nil_append,
              List.mem_cons, List.not_mem_nil, or_false] at ho
            rcases ho with rfl | rfl | rfl
            · simp only [Outcome.AllAccepts]
              intro h hh f hf
              have hfn := hresp_forb f hf
              split at hh
              · simp only [List.mem_append, List.mem_singleton] at hh
                rcases hh with hh | rfl
                · exact hresp h hh f hf
                · rcases hfn with hfn | hfn
                  · rw [hfn]; exact ascii_upgrade_ne_te_cl.1
                  · rw [hfn]; exact ascii_upgrade_ne_te_cl.2
              · simp only [List.mem_singleton] at hh
                subst hh
                rcases hfn with hfn | hfn
                · rw [hfn]; exact ascii_upgrade_ne_te_cl.1
                · rw [hfn]; exact ascii_upgrade_ne_te_cl.2
            · simpa only [Outcome.AllAccepts] using hresp
            · simpa only [Outcome.AllAccepts] using hresp
        · exact writable_headersDisjointForbidden spec r n _ hresp
      · split
        · split
          · simp only [Outcome.AllAccepts, List.mem_cons, List.not_mem_nil, or_false]
            rintro _ (rfl | rfl)
            · simp only [Outcome.AllAccepts, refusedResponse]; intro h hh; cases hh
            · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hresp
          · simp only [Outcome.AllAccepts, refusedResponse]; intro h hh; cases hh
        · exact writable_headersDisjointForbidden spec r n _ hresp
termination_by o => o

private theorem preserves_headersDisjointForbidden {f : Accept → Accept}
    (hf : ∀ a, a.response.HeadersDisjointForbidden → (f a).response.HeadersDisjointForbidden) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (mapAccepts f o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [mapAccepts]
  | .reject _ _ _ _, _ => by simp [mapAccepts]
  | .unsupported _, _ => by simp [mapAccepts]
  | .accept _ _ a, hp => by simp only [mapAccepts, Outcome.AllAccepts] at hp ⊢; exact hf a hp
  | .choice _ _ alts, hp => by
    simp only [mapAccepts, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact preserves_headersDisjointForbidden hf (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [mapAccepts, Outcome.AllAccepts] at hp ⊢
    exact preserves_headersDisjointForbidden hf hp
termination_by o => o

private theorem relabel_preserves_hdf (r : Requirement) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (relabel r o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [relabel]
  | .reject _ _ _ _, _ => by simp [relabel]
  | .unsupported _, _ => by simp [relabel]
  | .accept _ _ _, hp => by simpa only [relabel, Outcome.AllAccepts] using hp
  | .choice _ _ _, hp => by
    simp only [relabel, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact relabel_preserves_hdf r (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [relabel, Outcome.AllAccepts] at hp ⊢; exact relabel_preserves_hdf r hp
termination_by o => o

private theorem inOrder_preserves_hdf :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (inOrder o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [inOrder]
  | .reject _ _ _ _, _ => by simp [inOrder]
  | .unsupported _, _ => by simp [inOrder]
  | .accept _ _ _, hp => by simpa only [inOrder, Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
  | .choice _ _ _, hp => by
    simp only [inOrder, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact inOrder_preserves_hdf (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [inOrder, Outcome.AllAccepts] at hp ⊢; exact inOrder_preserves_hdf hp
termination_by o => o

private theorem noCarryover_preserves_hdf (earlier : List String) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (noCarryover earlier o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [noCarryover]
  | .reject _ _ _ _, _ => by simp [noCarryover]
  | .unsupported _, _ => by simp [noCarryover]
  | .accept _ _ _, hp => by simpa only [noCarryover, Outcome.AllAccepts] using hp
  | .choice _ _ _, hp => by
    simp only [noCarryover, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact noCarryover_preserves_hdf earlier (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [noCarryover, Outcome.AllAccepts] at hp ⊢; exact noCarryover_preserves_hdf earlier hp
termination_by o => o

private theorem sameFields_preserves_hdf (gets : List (Bytes × Nat)) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (sameFields gets o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [sameFields]
  | .reject _ _ _ _, _ => by simp [sameFields]
  | .unsupported _, _ => by simp [sameFields]
  | .accept _ _ _, hp => by
    unfold sameFields
    split
    · split <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
    · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
  | .choice _ _ _, hp => by
    simp only [sameFields, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact sameFields_preserves_hdf gets (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [sameFields, Outcome.AllAccepts] at hp ⊢; exact sameFields_preserves_hdf gets hp
termination_by o => o

private theorem notModified_preserves_hdf (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat)) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (notModified spec oks o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [notModified]
  | .reject _ _ _ _, _ => by simp [notModified]
  | .unsupported _, _ => by simp [notModified]
  | .accept _ _ _, hp => by
    unfold notModified
    split
    · split <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
    · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
  | .choice _ _ _, hp => by
    simp only [notModified, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact notModified_preserves_hdf spec oks (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [notModified, Outcome.AllAccepts] at hp ⊢; exact notModified_preserves_hdf spec oks hp
termination_by o => o

private theorem partialContent_preserves_hdf (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat)) :
    ∀ {o : Outcome}, o.AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) →
      (partialContent spec oks o).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden)
  | .incomplete _, _ => by simp [partialContent]
  | .reject _ _ _ _, _ => by simp [partialContent]
  | .unsupported _, _ => by simp [partialContent]
  | .accept _ _ _, hp => by
    unfold partialContent
    split
    · split <;> simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
    · simpa only [Outcome.AllAccepts, ResponseExpect.HeadersDisjointForbidden] using hp
  | .choice _ _ _, hp => by
    simp only [partialContent, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩; exact partialContent_preserves_hdf spec oks (hp o ho)
  | .discouraged _ _ _, hp => by
    simp only [partialContent, Outcome.AllAccepts] at hp ⊢; exact partialContent_preserves_hdf spec oks hp
termination_by o => o

private theorem judgeConnectionGo_headers_disjoint_forbidden
    (specs : List ResponseSpec) (index : Nat) (label : Option Requirement)
    (later : Bool) (earlier : List String) (gets : List (Bytes × Nat))
    (oks : List (Bytes × Nat × Option Nat)) (pos : Nat) (bs : Bytes) :
    (judgeConnectionGo specs index label later earlier gets oks pos bs).AllAccepts
      (fun _ _ a => a.response.HeadersDisjointForbidden) := by
  unfold judgeConnectionGo
  simp only [Conn.AllAccepts]
  refine ⟨?_, ?_⟩
  · unfold judgeConnectionGo.indexed
    refine preserves_headersDisjointForbidden (f := fun a => { a with respondIndex := index }) (fun _ h => h) ?_
    apply partialContent_preserves_hdf
    apply notModified_preserves_hdf
    apply sameFields_preserves_hdf
    apply noCarryover_preserves_hdf
    have h1 : (judgeConnectionGo.labelled label
        (abandon (specs.headD {}) (respond (specs.headD {}) (judgeConnectionGo.judgeHere bs)))).AllAccepts
        (fun _ _ a => a.response.HeadersDisjointForbidden) := by
      have hab : (abandon (specs.headD {}) (respond (specs.headD {}) (judgeConnectionGo.judgeHere bs))).AllAccepts
          (fun _ _ a => a.response.HeadersDisjointForbidden) := by
        unfold abandon
        split
        · exact preserves_headersDisjointForbidden
            (f := fun a => { a with
              response := { a.response with content := .abandoned, contentRequirement := Req.secClientAbortStopsBody }
              after := .stop Req.secClientAbortStopsBody })
            (fun _ h => h) (respond_headersDisjointForbidden _ _)
        · exact respond_headersDisjointForbidden _ _
      cases label with
      | none => exact hab
      | some r => exact relabel_preserves_hdf r hab
    cases later with
    | false => exact h1
    | true => exact inOrder_preserves_hdf h1
  · intro p hp
    simp only [List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp
    rcases hp with ⟨k, hk, rfl⟩
    simp only [List.mem_filter, decide_eq_true_eq] at hk
    obtain ⟨_, hpos, hle⟩ := hk
    exact judgeConnectionGo_headers_disjoint_forbidden _ _ _ _ _ _ _ _ (bs.drop k)
termination_by bs.length
decreasing_by
  simp only [List.length_drop]
  omega

/-- **Response header consistency across every connection:** at every depth and
under every permitted alternative of `judgeConnection specs bs`, no expected
response header in `a.response.headers` has a name listed in
`a.response.forbidden`. -/
theorem judgeConnection_response_headers_disjoint_forbidden (specs : List ResponseSpec) (bs : Bytes) :
    (judgeConnection specs bs).AllAccepts (fun _ _ a => a.response.HeadersDisjointForbidden) :=
  judgeConnectionGo_headers_disjoint_forbidden specs 0 none false [] [] [] 0 bs

/-! ## SERVER_PORT requirement and compression-coding parameter rejection -/

/-- **`SERVER_PORT` presence & digits invariant (RFC 3875 §4.1.15, Rack SPEC):**
every reachable `.accept` leaf of `judge bs` requires `SERVER_PORT` (under
`Req.rfc3875ServerPort`) with a digits-only value pattern (under `Req.serverPort`). -/
theorem judge_server_port_required (bs : Bytes) :
    (judge bs).AllAccepts fun _ _ a =>
      ∃ e ∈ a.env, e.key = "SERVER_PORT" ∧
        e.requirement.id = Req.serverPort.id ∧
        e.presence.isRequired = true ∧
        e.regex = some "\\A[0-9]+\\z" := by
  have hexp : ∀ s : Shape,
      ∃ e ∈ (expectations s).env, e.key = "SERVER_PORT" ∧
        e.requirement.id = Req.serverPort.id ∧
        e.presence.isRequired = true ∧
        e.regex = some "\\A[0-9]+\\z" := by
    intro s
    refine ⟨⟨"SERVER_PORT", [], Req.serverPort, .requiredBy Req.rfc3875ServerPort, some "\\A[0-9]+\\z"⟩, ?_, rfl, rfl, rfl, rfl⟩
    unfold expectations
    simp
  have hinterp : ∀ req n rest, (interpret req n rest).AllAccepts fun _ _ a =>
      ∃ e ∈ a.env, e.key = "SERVER_PORT" ∧
        e.requirement.id = Req.serverPort.id ∧
        e.presence.isRequired = true ∧
        e.regex = some "\\A[0-9]+\\z" := by
    intro req n rest
    have hdec : ∀ r, (decide r rest).AllAccepts
        (fun _ _ a => ∃ e ∈ a.env, e.key = "SERVER_PORT" ∧
          e.requirement.id = Req.serverPort.id ∧
          e.presence.isRequired = true ∧
          e.regex = some "\\A[0-9]+\\z") r := by
      intro r
      apply decide_allAccepts_core
      intro _ _ _ _ _ _ _ _ _ _ _ _ _ s _ _ _ _ _ _ _ _
      exact hexp s
    apply interpret_allAccepts (fun _ _ _ hp => hp)
    apply decideCorrecting_allAccepts (hdec req)
    exact Decision.AllAccepts.mono (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } }) fun _ _ _ h => by
      rcases h with ⟨e, he, hk, hr, hreq, hrx⟩
      refine ⟨recoverTarget (originalPath req.line.target) (originalQuery req.line.target) e, List.mem_map.mpr ⟨e, he, rfl⟩, hk, ?_, hreq, hrx⟩
      simp [recoverTarget, hk, hr]
  exact judge_allAccepts (fun h n _ => hinterp _ _ _) (fun _ req n rest _ _ => hinterp _ _ _)

/-- **Compression transfer-coding parameters never accepted (RFC 9112 §7.2):**
when `Transfer-Encoding` contains a known compression coding with parameters
before `chunked`, `frame` refuses and `interpret` has no `.accept` leaf. -/
theorem interpret_compression_coding_params_no_accept (req : Request) (n : Nat) (rest : Bytes)
    (hte : fieldValues req.fields (ascii "transfer-encoding") ≠ [])
    (hparam : ∃ c ∈ ((((fieldValues req.fields (ascii "transfer-encoding")).flatMap members).filter (· ≠ [])).map coding |>.filterMap id).dropLast,
      knownCodings.contains c.1 = true ∧ c.2 = true) :
    (interpret req n rest).NoAccept := by
  have hfr : ∀ r : Request,
      fieldValues r.fields (ascii "transfer-encoding") = fieldValues req.fields (ascii "transfer-encoding") →
      ∃ ref, frame r rest = .refuse ref := by
    intro r hfeq
    unfold frame
    dsimp +zetaHave only
    rw [hfeq, ite_eq_left_of_eq_true _ _ (eq_true hte)]
    split
    · exact ⟨_, rfl⟩
    · split
      · exact ⟨_, rfl⟩
      · split
        · exact ⟨_, rfl⟩
        · split
          · split
            · exact ⟨_, rfl⟩
            · exfalso
              rename_i hno_p
              have hany : ((((fieldValues req.fields (ascii "transfer-encoding")).flatMap members).filter (· ≠ [])).map coding |>.filterMap id).dropLast.any
                  (fun (n, hasP) => knownCodings.contains n && hasP) = true := by
                rw [List.any_eq_true]
                rcases hparam with ⟨c, hmem, hk, hp⟩
                exact ⟨c, hmem, by rw [Bool.and_eq_true]; exact ⟨hk, hp⟩⟩
              exact hno_p hany
          · exfalso
            rename_i hne_others
            have hdrop_nil : ((((fieldValues req.fields (ascii "transfer-encoding")).flatMap members).filter (· ≠ [])).map coding |>.filterMap id).dropLast = [] := by
              have hmap : ((((((fieldValues req.fields (ascii "transfer-encoding")).flatMap members).filter (· ≠ [])).map coding).filterMap id).map Prod.fst).dropLast = [] := by
                simpa using hne_others
              rw [← List.map_dropLast] at hmap
              exact List.map_eq_nil_iff.mp hmap
            rcases hparam with ⟨c, hc, _⟩
            rw [hdrop_nil] at hc
            cases hc
  have hdec : ∀ r : Request,
      fieldValues r.fields (ascii "transfer-encoding") = fieldValues req.fields (ascii "transfer-encoding") →
      (decide r rest).AllAccepts (fun _ _ _ => False) r := by
    intro r hfeq
    apply decide_allAccepts_core
    intro _ _ _ _ _ _ _ _ _ _ _ _ hbody
    rcases hfr r hfeq with ⟨ref, href⟩
    rw [href] at hbody; cases hbody
  exact interpret_noAccept (decideCorrecting_allAccepts (hdec req rfl)
    (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } } rfl))

end RackProof.Rack
