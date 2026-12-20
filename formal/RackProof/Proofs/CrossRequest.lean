import RackProof.Proofs.Invariants

/-!
# Rules that relate the requests on one connection

`judgeConnection` judges every request a connection may carry, and adds to
each the rules that depend on the requests before it. This file states those
rules as a property of the whole outcome tree, `Conn.CrossRequest`, and
proves that every tree `judgeConnection` builds has it
(`judgeConnection_crossRequest`).

The property is stated from what earlier requests on the path delivered, not
from how `judgeConnectionGo` accumulates it: the lists it threads are plain
concatenations along the path, and every rule reads them only through
membership.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

/-! ## The rules, for one delivery -/

/-- Every failure to deliver the request is reported under `label`, when one
is set: the invocation, the body and each environment value. -/
def Accept.Relabelled (label : Option Requirement) (a : Accept) : Prop :=
  ∀ r, label = some r →
    a.invokeRequirement = r ∧ a.bodyRequirement = r ∧ ∀ e ∈ a.env, e.requirement = r

/-- The request is answered in its turn: by the application's response
number `index`, and, for any request but the first, under the rule on the
order of pipelined responses (RFC 9112 §9.3.2). -/
def Accept.InTurn (index : Nat) (a : Accept) : Prop :=
  a.respondIndex = index ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)

/-- Nothing is carried over (RFC 9110 §3.3): each `HTTP_` key an earlier
request delivered is one this request carries itself, or must be absent. -/
def Accept.CarriesNothingOver (earlier : List String) (a : Accept) : Prop :=
  ∀ k ∈ earlier, k ∈ a.httpKeys ∨ ∃ p ∈ a.absent, p.1 = k

/-- A HEAD for a target an earlier GET asked for is held to the fields of
the response to such a GET (RFC 9110 §9.3.2). `gets` are the targets of
earlier GETs with their offsets in the input. -/
def Accept.HeadMatchesGet (gets : List (Bytes × Nat)) (q : Request) (a : Accept) : Prop :=
  q.line.method = ascii "HEAD" → ∀ p, (q.line.target, p) ∈ gets →
    ∃ p', (q.line.target, p') ∈ gets ∧
      a.response.sameFieldsAs = some (p', Req.headSameFields, contentDeterminedFields)

/-- A 304 to a GET for a target an earlier 200 answered repeats that 200's
validator fields, and its Content-Length, if any, is that 200's content
length (RFC 9110 §15.4.5, §8.6). `oks` are the targets earlier 200s answered,
with their offsets and content lengths. -/
def Accept.Revalidates304 (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat))
    (q : Request) (a : Accept) : Prop :=
  spec.status = 304 → q.line.method = ascii "GET" → ∀ p len, (q.line.target, p, len) ∈ oks →
    ∃ p' len', (q.line.target, p', len') ∈ oks ∧
      a.response.sameValidatorsAs = some (p', Req.resp304Fields, validatorFields) ∧
      a.response.contentLengthMustBe = len'.map (·, Req.resp304ContentLength)

/-- A 206 to a GET for a target an earlier 200 answered repeats that 200's
validator fields, and when `If-Range` is absent, its representation header
fields (RFC 9110 §15.3.7). -/
def Accept.Revalidates206 (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat))
    (q : Request) (a : Accept) : Prop :=
  spec.status = 206 → q.line.method = ascii "GET" → ∀ p len, (q.line.target, p, len) ∈ oks →
    ∃ p' len', (q.line.target, p', len') ∈ oks ∧
      a.response.sameValidatorsAs = some (p', Req.resp206Fields, partialContentFields q)

/-- Every cross-request rule, for one delivery. -/
structure Accept.CrossRequest (spec : ResponseSpec) (index : Nat) (label : Option Requirement)
    (earlier : List String) (gets : List (Bytes × Nat)) (oks : List (Bytes × Nat × Option Nat))
    (q : Request) (a : Accept) : Prop where
  relabelled : a.Relabelled label
  inTurn : a.InTurn index
  carriesNothingOver : a.CarriesNothingOver earlier
  headMatchesGet : a.HeadMatchesGet gets q
  revalidates304 : a.Revalidates304 spec oks q
  revalidates206 : a.Revalidates206 spec oks q

/-! ## The rules, for a connection -/

/-- The targets of the GET requests `o` may deliver. -/
def deliveredGets (o : Outcome) : List Bytes :=
  ((deliveredTargets o).filter (·.1 = ascii "GET")).map (·.2)

/-- Every delivery anywhere in a connection's outcome tree obeys the
cross-request rules, with respect to what the requests before it on its path
delivered.

For the request at depth `index`, starting `pos` octets into the input and
answered by the head of `specs`:
* `earlier` holds every `HTTP_` key a request before it delivered;
* `gets` holds the target and offset of every GET before it;
* `oks` holds the target, offset and content length of every GET before it
  that was answered with a 200;
* `label` is set once a request before it left a body unread, so that the
  server had to find this request where that body ends (RFC 9112 §9.3). -/
def Conn.CrossRequest (specs : List ResponseSpec) (index : Nat) (label : Option Requirement)
    (earlier : List String) (gets : List (Bytes × Nat)) (oks : List (Bytes × Nat × Option Nat))
    (pos : Nat) : Conn → Prop
  | .node first conts =>
    first.AllAccepts (fun q _ a => a.CrossRequest (specs.headD {}) index label earlier gets oks q) ∧
    ∀ p ∈ conts,
      p.2.CrossRequest (if specs.length > 1 then specs.tail else specs) (index + 1)
        (if (if (specs.headD {}).readsBody then [] else offsetsAfterBodies first).contains p.1
          then some Req.readBodyOrClose else label)
        (earlier ++ deliveredKeys first)
        (gets ++ (deliveredGets first).map (·, pos))
        (if (specs.headD {}).status = 200
          then oks ++ (deliveredGets first).map (·, pos, (specs.headD {}).bodyLength) else oks)
        (pos + p.1)
termination_by c => c
decreasing_by
  have h := List.sizeOf_lt_of_mem ‹_›
  cases p
  simp only [Prod.mk.sizeOf_spec] at h
  simp only [Conn.node.sizeOf_spec]
  omega

/-! ## How each rule rewrites the deliveries of an outcome -/

theorem Outcome.allAccepts_of_forall {P : Request → Nat → Accept → Prop} (h : ∀ q n a, P q n a) :
    ∀ {o : Outcome}, o.AllAccepts P
  | .incomplete _ => by simp
  | .reject _ _ _ _ => by simp
  | .unsupported _ => by simp
  | .accept q n a => by simpa using h q n a
  | .choice _ _ alts => by
    simp only [Outcome.AllAccepts]
    intro o _
    exact Outcome.allAccepts_of_forall h
  | .discouraged _ _ o => by
    simp only [Outcome.AllAccepts]
    exact Outcome.allAccepts_of_forall h
termination_by o => o

theorem relabel_allAccepts {P Q : Request → Nat → Accept → Prop} {r : Requirement}
    (h : ∀ q n a, P q n a → (relabel r (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (relabel r o).AllAccepts Q
  | .incomplete _, _ => by simp [relabel]
  | .reject _ _ _ _, _ => by simp [relabel]
  | .unsupported _, _ => by simp [relabel]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [relabel, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact relabel_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [relabel, Outcome.AllAccepts] at hp ⊢
    exact relabel_allAccepts h hp
termination_by o => o

theorem inOrder_allAccepts {P Q : Request → Nat → Accept → Prop}
    (h : ∀ q n a, P q n a → (inOrder (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (inOrder o).AllAccepts Q
  | .incomplete _, _ => by simp [inOrder]
  | .reject _ _ _ _, _ => by simp [inOrder]
  | .unsupported _, _ => by simp [inOrder]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [inOrder, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact inOrder_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [inOrder, Outcome.AllAccepts] at hp ⊢
    exact inOrder_allAccepts h hp
termination_by o => o

theorem noCarryover_allAccepts {P Q : Request → Nat → Accept → Prop} {earlier : List String}
    (h : ∀ q n a, P q n a → (noCarryover earlier (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (noCarryover earlier o).AllAccepts Q
  | .incomplete _, _ => by simp [noCarryover]
  | .reject _ _ _ _, _ => by simp [noCarryover]
  | .unsupported _, _ => by simp [noCarryover]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [noCarryover, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact noCarryover_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [noCarryover, Outcome.AllAccepts] at hp ⊢
    exact noCarryover_allAccepts h hp
termination_by o => o

theorem sameFields_allAccepts {P Q : Request → Nat → Accept → Prop} {gets : List (Bytes × Nat)}
    (h : ∀ q n a, P q n a → (sameFields gets (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (sameFields gets o).AllAccepts Q
  | .incomplete _, _ => by simp [sameFields]
  | .reject _ _ _ _, _ => by simp [sameFields]
  | .unsupported _, _ => by simp [sameFields]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [sameFields, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact sameFields_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [sameFields, Outcome.AllAccepts] at hp ⊢
    exact sameFields_allAccepts h hp
termination_by o => o

theorem notModified_allAccepts {P Q : Request → Nat → Accept → Prop} {spec : ResponseSpec}
    {oks : List (Bytes × Nat × Option Nat)}
    (h : ∀ q n a, P q n a → (notModified spec oks (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (notModified spec oks o).AllAccepts Q
  | .incomplete _, _ => by simp [notModified]
  | .reject _ _ _ _, _ => by simp [notModified]
  | .unsupported _, _ => by simp [notModified]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [notModified, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact notModified_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [notModified, Outcome.AllAccepts] at hp ⊢
    exact notModified_allAccepts h hp
termination_by o => o

theorem partialContent_allAccepts {P Q : Request → Nat → Accept → Prop} {spec : ResponseSpec}
    {oks : List (Bytes × Nat × Option Nat)}
    (h : ∀ q n a, P q n a → (partialContent spec oks (.accept q n a)).AllAccepts Q) :
    ∀ {o : Outcome}, o.AllAccepts P → (partialContent spec oks o).AllAccepts Q
  | .incomplete _, _ => by simp [partialContent]
  | .reject _ _ _ _, _ => by simp [partialContent]
  | .unsupported _, _ => by simp [partialContent]
  | .accept q n a, hp => h q n a (by simpa using hp)
  | .choice _ _ alts, hp => by
    simp only [partialContent, Outcome.AllAccepts, List.mem_map, List.mem_attach, true_and,
      Subtype.exists] at hp ⊢
    rintro _ ⟨o, ho, rfl⟩
    exact partialContent_allAccepts h (hp o ho)
  | .discouraged _ _ o, hp => by
    simp only [partialContent, Outcome.AllAccepts] at hp ⊢
    exact partialContent_allAccepts h hp
termination_by o => o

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

/-! ## One request on the connection -/

/-- Whatever a request is judged to be, the rules `judgeConnectionGo`
applies to it give every delivery the cross-request properties. -/
theorem crossRequest_of_rules (spec : ResponseSpec) (index : Nat) (label : Option Requirement)
    (later : Bool) (earlier : List String) (gets : List (Bytes × Nat))
    (oks : List (Bytes × Nat × Option Nat)) (hlater : 0 < index → later = true) (o : Outcome) :
    (judgeConnectionGo.indexed index (partialContent spec oks (notModified spec oks
      (sameFields gets (noCarryover earlier (judgeConnectionGo.ordered later
        (judgeConnectionGo.labelled label o))))))).AllAccepts
      (fun q _ a => a.CrossRequest spec index label earlier gets oks q) := by
  have h0 : (judgeConnectionGo.labelled label o).AllAccepts (fun _ _ a => a.Relabelled label) := by
    cases label with
    | none => exact Outcome.allAccepts_of_forall (fun _ _ _ r hr => by cases hr)
    | some r =>
      refine relabel_allAccepts (P := fun _ _ _ => True) (fun q n a _ => ?_)
        (Outcome.allAccepts_of_forall (fun _ _ _ => trivial))
      simp only [relabel, Outcome.AllAccepts]
      intro r' hr'
      cases hr'
      refine ⟨rfl, rfl, ?_⟩
      intro e he
      simp only [List.mem_map] at he
      obtain ⟨e', _, rfl⟩ := he
      rfl
  have h1 : (judgeConnectionGo.ordered later (judgeConnectionGo.labelled label o)).AllAccepts
      (fun _ _ a => a.Relabelled label ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)) := by
    cases later with
    | false =>
      exact h0.mono (fun _ _ _ h => ⟨h, fun hi => by cases hlater hi⟩)
    | true =>
      refine inOrder_allAccepts (fun q n a hp => ?_) h0
      simp only [inOrder, Outcome.AllAccepts]
      exact ⟨hp, fun _ => trivial⟩
  have h2 := noCarryover_allAccepts (earlier := earlier)
    (Q := fun _ _ a => (a.Relabelled label ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)) ∧
      a.CarriesNothingOver earlier) (fun q n a hp => by
    simp only [noCarryover, Outcome.AllAccepts]
    refine ⟨hp, ?_⟩
    intro k hk
    by_cases hc : k ∈ a.httpKeys
    · exact Or.inl hc
    · right
      by_cases ha : ∃ p ∈ a.absent, p.1 = k
      · obtain ⟨p, hp', rfl⟩ := ha
        exact ⟨p, List.mem_append_left _ hp', rfl⟩
      · refine ⟨(k, Req.noCarryover), List.mem_append_right _ (List.mem_map.mpr ⟨k, ?_, rfl⟩), rfl⟩
        simp only [List.mem_filter]
        refine ⟨hk, ?_⟩
        simpa using ⟨hc, fun p r hp' heq => ha ⟨(p, r), hp', heq⟩⟩) h1
  have h3 := sameFields_allAccepts (gets := gets)
    (Q := fun q _ a => ((a.Relabelled label ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)) ∧
      a.CarriesNothingOver earlier) ∧ a.HeadMatchesGet gets q) (fun q n a hp => by
    simp only [sameFields]
    split
    · split
      · rename_i t at_ hfind
        simp only [Outcome.AllAccepts]
        refine ⟨hp, fun _ _ _ => ⟨at_, ?_, rfl⟩⟩
        have hmem := List.mem_of_find?_eq_some hfind
        have hpred := List.find?_some hfind
        simp only [decide_eq_true_eq] at hpred
        rw [← hpred]
        exact hmem
      · rename_i hfind
        simp only [Outcome.AllAccepts]
        refine ⟨hp, fun _ p hmem => ?_⟩
        rw [List.find?_eq_none] at hfind
        exact absurd (by simp) (hfind _ hmem)
    · rename_i hne
      simp only [Outcome.AllAccepts]
      exact ⟨hp, fun hhead => absurd hhead hne⟩) h2
  have h4 := notModified_allAccepts (spec := spec) (oks := oks)
    (Q := fun q _ a => (((a.Relabelled label ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)) ∧
      a.CarriesNothingOver earlier) ∧ a.HeadMatchesGet gets q) ∧ a.Revalidates304 spec oks q)
    (fun q n a hp => by
    simp only [notModified]
    split
    · split
      · rename_i t at_ len hfind
        simp only [Outcome.AllAccepts]
        refine ⟨hp, fun _ _ _ _ _ => ⟨at_, len, ?_, rfl, rfl⟩⟩
        have hmem := List.mem_of_find?_eq_some hfind
        have hpred := List.find?_some hfind
        simp only [decide_eq_true_eq] at hpred
        rw [← hpred]
        exact hmem
      · rename_i hfind
        simp only [Outcome.AllAccepts]
        refine ⟨hp, fun _ _ p len hmem => ?_⟩
        rw [List.find?_eq_none] at hfind
        exact absurd (by simp) (hfind _ hmem)
    · rename_i hne
      simp only [Outcome.AllAccepts]
      exact ⟨hp, fun h304 hget => absurd ⟨h304, hget⟩ hne⟩) h3
  have h5 := partialContent_allAccepts (spec := spec) (oks := oks)
    (Q := fun q _ a => ((((a.Relabelled label ∧ (0 < index → a.responseRequirement = Req.pipelineOrder)) ∧
      a.CarriesNothingOver earlier) ∧ a.HeadMatchesGet gets q) ∧ a.Revalidates304 spec oks q) ∧
      a.Revalidates206 spec oks q)
    (fun q n a hp => by
    simp only [partialContent]
    split
    · rename_i h206
      split
      · rename_i t at_ len hfind
        simp only [Outcome.AllAccepts]
        refine ⟨⟨hp.1, fun h304 => ?_⟩, fun _ _ _ _ _ => ⟨at_, len, ?_, rfl⟩⟩
        · have := h206.1; simp at this; omega
        · have hmem := List.mem_of_find?_eq_some hfind
          have hpred := List.find?_some hfind
          simp only [decide_eq_true_eq] at hpred
          rw [← hpred]
          exact hmem
      · rename_i hfind
        simp only [Outcome.AllAccepts]
        refine ⟨hp, fun _ _ p len hmem => ?_⟩
        rw [List.find?_eq_none] at hfind
        exact absurd (by simp) (hfind _ hmem)
    · rename_i hne
      simp only [Outcome.AllAccepts]
      exact ⟨hp, fun h206 hget => absurd ⟨h206, hget⟩ hne⟩) h4
  unfold judgeConnectionGo.indexed
  refine mapAccepts_allAccepts (fun q n a hp => ?_) h5
  obtain ⟨⟨⟨⟨⟨hl, ho⟩, hc⟩, hh⟩, h304⟩, h206⟩ := hp
  exact ⟨hl, ⟨rfl, ho⟩, hc, hh, h304, h206⟩

/-- The rules read what earlier requests delivered only through membership. -/
theorem Accept.CrossRequest.congr {spec : ResponseSpec} {index : Nat} {label : Option Requirement}
    {earlier earlier' : List String} {gets gets' : List (Bytes × Nat)}
    {oks oks' : List (Bytes × Nat × Option Nat)} {q : Request} {a : Accept}
    (he : ∀ k, k ∈ earlier' → k ∈ earlier) (hg : ∀ x, x ∈ gets' ↔ x ∈ gets)
    (ho : ∀ x, x ∈ oks' ↔ x ∈ oks)
    (h : a.CrossRequest spec index label earlier gets oks q) :
    a.CrossRequest spec index label earlier' gets' oks' q where
  relabelled := h.relabelled
  inTurn := h.inTurn
  carriesNothingOver := fun k hk => h.carriesNothingOver k (he k hk)
  headMatchesGet := fun hhead p hp => by
    obtain ⟨p', hp', heq⟩ := h.headMatchesGet hhead p ((hg _).mp hp)
    exact ⟨p', (hg _).mpr hp', heq⟩
  revalidates304 := fun hs hget p len hp => by
    obtain ⟨p', len', hp', heq⟩ := h.revalidates304 hs hget p len ((ho _).mp hp)
    exact ⟨p', len', (ho _).mpr hp', heq⟩
  revalidates206 := fun hs hget p len hp => by
    obtain ⟨p', len', hp', heq⟩ := h.revalidates206 hs hget p len ((ho _).mp hp)
    exact ⟨p', len', (ho _).mpr hp', heq⟩

/-! ## The whole connection -/

private theorem judgeConnectionGo_crossRequest
    (specs : List ResponseSpec) (index : Nat) (label : Option Requirement)
    (later : Bool) (earlier earlier' : List String) (gets gets' : List (Bytes × Nat))
    (oks oks' : List (Bytes × Nat × Option Nat)) (pos : Nat) (bs : Bytes)
    (hlater : 0 < index → later = true)
    (he : ∀ k, k ∈ earlier' → k ∈ earlier) (hg : ∀ x, x ∈ gets' ↔ x ∈ gets) (ho : ∀ x, x ∈ oks' ↔ x ∈ oks) :
    (judgeConnectionGo specs index label later earlier gets oks pos bs).CrossRequest
      specs index label earlier' gets' oks' pos := by
  unfold judgeConnectionGo
  simp only [Conn.CrossRequest]
  refine ⟨?_, ?_⟩
  · exact (crossRequest_of_rules (specs.headD {}) index label later earlier gets oks hlater _).mono
      (fun _ _ _ h => h.congr he hg ho)
  · intro p hp
    simp only [List.mem_map, List.mem_attach, true_and, Subtype.exists] at hp
    obtain ⟨k, hk, rfl⟩ := hp
    simp only [List.mem_filter, decide_eq_true_eq] at hk
    obtain ⟨_, hpos, hle⟩ := hk
    apply judgeConnectionGo_crossRequest
    · intro _; rfl
    · intro x hx
      simp only [List.mem_eraseDups, List.mem_append] at hx ⊢
      exact hx.imp (he x) id
    · intro x
      simp only [deliveredGets, List.mem_append, List.mem_map, List.mem_eraseDups, hg]
    · intro x
      by_cases h200 : (specs.headD {}).status = 200
      · simp only [h200, ↓reduceIte, deliveredGets, List.mem_append, List.mem_map,
          List.mem_eraseDups, ho]
      · simp only [h200, ↓reduceIte, ho]
termination_by bs.length
decreasing_by
  simp only [List.length_drop]
  omega

/-- **The cross-request rules hold on every connection.** In the outcome
tree for any input and any application responses, every delivery, at every
depth and under every permitted alternative:

* is answered in its turn, and after the first under the rule on the order
  of pipelined responses;
* sees none of the `HTTP_` keys an earlier request on its path delivered,
  unless it carries them itself;
* if it is a HEAD for a target an earlier GET asked for, is held to that
  GET's response fields;
* if it is a GET answered 304 or 206 for a target an earlier 200 answered,
  is held to that 200's validator fields (and, for a 304, content length);
* if an earlier request's body was left unread, has every failure reported
  under the rule that the server read that body or close. -/
theorem judgeConnection_crossRequest (specs : List ResponseSpec) (bs : Bytes) :
    (judgeConnection specs bs).CrossRequest specs 0 none [] [] [] 0 :=
  judgeConnectionGo_crossRequest specs 0 none false [] [] [] [] [] [] 0 bs
    (by omega) (fun _ h => h) (fun _ => Iff.rfl) (fun _ => Iff.rfl)

end RackProof.Rack
