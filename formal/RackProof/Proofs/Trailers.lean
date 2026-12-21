import RackProof.Proofs.Invariants

/-!
# Trailer fields are not merged into the environment

RFC 9110 §6.5.1: a recipient must not merge a trailer field into the header
section. Under Rack that means a trailer field never becomes an environment
variable. These theorems establish, for the oracle's expectations:

* `expectations_trailers_not_merged`: the key a trailer field would occupy is
  either one the request head already determines, or one that must be absent.
* `expectations_env_values_trailer_independent`: where the head already
  determines the key, the permitted values come from the head alone; nothing
  a trailer section holds changes any permitted value, the body or the
  connection's continuation.
* `judge_trailers_not_merged`: the first property for every delivery the
  oracle can reach, about the trailer section actually on the wire.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

/-- The environment key a trailer field would occupy if it were merged. -/
def trailerKey (t : Field) : String := envKey (t.name.map lower)

/-- No field of `trailers` is merged under `a`: its key is one the request
head already determines, or one the application must not see. -/
def TrailersNotMerged (trailers : List Field) (a : Accept) : Prop :=
  ∀ t ∈ trailers,
    trailerKey t ∈ a.env.map (·.key) ∨ (trailerKey t, Req.trailerNotMerged) ∈ a.absent

/-- How `expectations` lays out the environment and the absent keys: the keys
the head determines come first in `env`, and every trailer key not among them
is listed in `absent`. -/
private theorem expectations_layout (s : Shape) :
    ∃ (determined others : List EnvExpect) (forbidden : List (String × Requirement)),
      (expectations s).env = determined ++ others ∧
      (expectations s).absent =
        [("HTTP_CONTENT_TYPE", Req.envNoHttpContent), ("HTTP_CONTENT_LENGTH", Req.envNoHttpContent)] ++
          ((((s.trailers.map trailerKey).eraseDups.filter fun k =>
              ¬ (determined.map (·.key)).contains k).map fun k => (k, Req.trailerNotMerged)) ++
            forbidden).filter fun (k, _) => k ≠ "HTTP_CONTENT_TYPE" ∧ k ≠ "HTTP_CONTENT_LENGTH" :=
  ⟨_, _, _, List.append_assoc _ _ _, rfl⟩

/-- **Trailer fields are not merged.** For every trailer field, the key it
would occupy is either determined by the request head or must be absent,
cited under the rule against merging. -/
theorem expectations_trailers_not_merged (s : Shape) :
    TrailersNotMerged s.trailers (expectations s) := by
  intro t ht
  obtain ⟨determined, others, forbidden, henv, habs⟩ := expectations_layout s
  rw [henv, habs]
  by_cases hk : trailerKey t ∈ determined.map (·.key)
  · left
    simp only [List.map_append, List.mem_append]
    exact Or.inl hk
  · right
    have hne := envKey_ne_http_content (t.name.map lower)
    apply List.mem_append_right
    simp only [List.mem_filter, List.mem_append, List.mem_map, decide_eq_true_eq]
    refine ⟨Or.inl ⟨trailerKey t, ⟨?_, ?_⟩, rfl⟩, hne.1, hne.2⟩
    · exact List.mem_eraseDups.mpr (List.mem_map.mpr ⟨t, ht, rfl⟩)
    · simpa using hk

/-- **Trailer fields change no permitted value.** Replacing the trailer
section changes neither the keys the environment expects, nor the values
permitted for any of them, nor the body, nor what follows on the connection.
(A trailer section does change which requirement a wrong value is reported
under, and which keys must be absent.) -/
theorem expectations_env_values_trailer_independent (s : Shape) (trailers : List Field) :
    ((expectations { s with trailers := trailers }).env.map fun e => (e.key, e.permitted, e.regex)) =
      ((expectations s).env.map fun e => (e.key, e.permitted, e.regex)) ∧
    (expectations { s with trailers := trailers }).httpKeys = (expectations s).httpKeys ∧
    (expectations { s with trailers := trailers }).body = (expectations s).body ∧
    (expectations { s with trailers := trailers }).bodyWire = (expectations s).bodyWire ∧
    (expectations { s with trailers := trailers }).after = (expectations s).after := by
  refine ⟨?_, ?_, rfl, rfl, rfl⟩
  · unfold expectations
    dsimp +zetaHave only
    simp only [List.map_append, List.map_map]
    congr 1
    congr 1
    congr 1
    congr 1
    · apply List.map_congr_left
      rintro ⟨n, named⟩ _
      dsimp only [Function.comp_apply]
      split <;> rfl
    · cases s.contentLength <;> rfl
  · unfold expectations
    dsimp +zetaHave only
    simp only [List.map_append, List.map_map, List.filter_append]
    congr 1
    congr 1
    · congr 1
      apply List.map_congr_left
      rintro ⟨n, named⟩ _
      dsimp only [Function.comp_apply]
      split <;> rfl
    · cases s.contentLength <;> rfl

/-! ## Lifting to the oracle -/

private theorem lenientScan_rest_suffix {lf : Bool} :
    ∀ {lines : List Bytes} {cur : Bytes} {devs : List Deviation} {input : Bytes}
      {outLines : List Bytes} {rest : Bytes} {outDevs : List Deviation},
      lenientScan lf lines cur devs input = some (outLines, rest, outDevs) →
      ∃ pre, input = pre ++ rest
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
            · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: c :: pre, by simp [hpre]⟩
            · injection h with h1; injection h1 with _ h2; injection h2 with hr _; subst hr
              exact ⟨[b, c], rfl⟩
          · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: c :: pre, by simp [hpre]⟩
        · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: pre, by simp [hpre]⟩
    · split at h
      · split at h
        · split at h
          · split at h
            · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: pre, by simp [hpre]⟩
            · injection h with h1; injection h1 with _ h2; injection h2 with hr _; subst hr
              exact ⟨[b], rfl⟩
          · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: pre, by simp [hpre]⟩
        · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: pre, by simp [hpre]⟩
      · obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix h; exact ⟨b :: pre, by simp [hpre]⟩
termination_by _ _ _ input _ _ _ _ => input.length

/-- The octets the lenient parser leaves after a head are the input from the
reported head length on. -/
theorem lenient_ok_rest {lf : Bool} {bs : Bytes} {req : Request} {n : Nat}
    {rest : Bytes} {devs : List Deviation}
    (h : lenient lf bs = .ok req n rest devs) : rest = bs.drop n := by
  unfold lenient at h
  cases hsc : lenientScan lf [] [] [] bs with
  | none => rw [hsc] at h; cases h
  | some val =>
    rcases val with ⟨lines, rest', d₁⟩
    rw [hsc] at h
    obtain ⟨pre, hpre⟩ := lenientScan_rest_suffix hsc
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
          subst hn hr hpre
          simp

/-- The trailer section `frame` finds after the head of `req` is not merged
under `a`. -/
def FramedTrailersNotMerged (req : Request) (rest : Bytes) (a : Accept) : Prop :=
  ∀ content trailers wire cl pres fRej close lenient,
    frame req rest = .body content trailers wire cl pres fRej close lenient →
    TrailersNotMerged trailers a

private theorem decideCorrecting_trailers_not_merged (req : Request) (rest : Bytes) :
    (decideCorrecting req rest).AllAccepts (fun r _ a => FramedTrailersNotMerged r rest a) req := by
  have hdec : ∀ r, (decide r rest).AllAccepts (fun r' _ a => FramedTrailersNotMerged r' rest a) r := by
    intro r
    apply decide_allAccepts_core
    intro content trailers wire cl pres fRej close lenient _ _ _ _ hfr s _ _ _ htr _ _ _ _
    intro content' trailers' wire' cl' pres' fRej' close' lenient' hfr'
    rw [hfr] at hfr'
    injection hfr' with _ ht
    subst ht
    rw [← htr]
    exact expectations_trailers_not_merged s
  apply decideCorrecting_allAccepts (hdec req)
  exact Decision.AllAccepts.mono (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } }) fun _ _ a h => by
    intro content trailers wire cl pres fRej close lenient hfr t ht
    have hkeys : (a.env.map fun e =>
        if e.key = "PATH_INFO" ∨ e.key = "QUERY_STRING" then { e with requirement := Req.pathInfoForm } else e).map (·.key) =
        a.env.map (·.key) := by
      rw [List.map_map]
      apply List.map_congr_left
      intro e _
      dsimp only [Function.comp_apply]
      split <;> rfl
    have := h content trailers wire cl pres fRej close lenient hfr t ht
    simpa [hkeys] using this

/-- Every delivery `interpret` can reach leaves the trailer section of its
body unmerged. -/
theorem interpret_trailers_not_merged (req : Request) (n : Nat) (rest : Bytes) :
    (interpret req n rest).AllAccepts fun r _ a => FramedTrailersNotMerged r rest a :=
  interpret_allAccepts (fun _ _ _ hp => hp) (decideCorrecting_trailers_not_merged req rest)

/-- **The oracle never merges a trailer field.** In every delivery `judge bs`
can reach (strict or lenient, inside `choice` or `discouraged`), with head
length `n`: for each field of the trailer section that follows the head, the
environment key it would occupy is one the head already determines, whose
permitted values the trailer cannot change, or one the application must not
see. -/
theorem judge_trailers_not_merged (bs : Bytes) :
    (judge bs).AllAccepts fun r n a => FramedTrailersNotMerged r (bs.drop n) a := by
  have hinterp : ∀ req n rest, rest = bs.drop n →
      (interpret req n rest).AllAccepts fun r m a => FramedTrailersNotMerged r (bs.drop m) a := by
    intro req n rest hrest
    subst hrest
    exact interpret_allAccepts (fun _ _ _ hp => hp) (decideCorrecting_trailers_not_merged req (bs.drop n))
  exact judge_allAccepts (fun h n _ => hinterp _ n _ rfl)
    (fun _ req n rest _ hl => hinterp req n rest (lenient_ok_rest hl))
    (by
      intro q n a h
      cases ha : a.after <;> simpa only [Accept.closeOnConflict, ha, FramedTrailersNotMerged, TrailersNotMerged] using h)

end RackProof.Rack
