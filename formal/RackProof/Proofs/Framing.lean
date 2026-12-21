import RackProof.Proofs.Invariants

namespace RackProof.Rack

open RackProof RackProof.HTTP

def Frame.wireLength : Frame → Option Nat
  | .body _ _ wire _ _ _ _ _ => some wire
  | .refuse _ => none

theorem interpret_framing (req : Request) (n : Nat) (rest : Bytes) :
    (interpret req n rest).AllAccepts fun _ m a =>
      m = n ∧ (frame req rest).wireLength = some a.bodyWire ∧
      ∀ k, a.after = .next k → k = a.consumed m := by
  have hdec : ∀ r, (decide r rest).AllAccepts (fun _ _ a =>
      (frame r rest).wireLength = some a.bodyWire ∧
      (a.after = .next a.bodyWire ∨ ∃ c, a.after = .close c)) r := by
    intro r
    apply decide_allAccepts_core
    intro _ _ wire _ _ _ _ _ _ _ _ _ hframe s _ hw _ _ _ _ _ ha
    change (frame r rest).wireLength = some s.bodyWire ∧
      (s.after = .next s.bodyWire ∨ ∃ c, s.after = .close c)
    rw [hframe, hw]
    exact ⟨rfl, ha⟩
  apply interpret_allAccepts (P := fun _ _ a =>
    (frame req rest).wireLength = some a.bodyWire ∧
    (a.after = .next a.bodyWire ∨ ∃ c, a.after = .close c))
  · rintro _ _ a ⟨hw, ha⟩
    refine ⟨rfl, hw, ?_⟩
    rcases ha with ha | ⟨c, ha⟩ <;> simp [ha, After.shift, Accept.consumed, Nat.add_comm]
  · exact decideCorrecting_allAccepts (hdec req)
      (hdec { req with line := { req.line with target := autocorrectTarget req.line.target } })

theorem judge_next_eq_consumed (bs : Bytes) :
    (judge bs).AllAccepts fun _ n a => ∀ k, a.after = .next k → k = a.consumed n := by
  have h : ∀ req n rest, (interpret req n rest).AllAccepts fun _ m a =>
      ∀ k, a.after = .next k → k = a.consumed m :=
    fun req n rest => (interpret_framing req n rest).mono (fun _ _ _ hp => hp.2.2)
  exact judge_allAccepts (fun _ _ _ => h _ _ _) (fun _ _ _ _ _ _ => h _ _ _)
    (by
      intro q n a h
      unfold Accept.closeOnConflict
      split
      · intro k hk; cases hk
      · exact h)

theorem reuseOffsets_iff (P : Nat → Prop) : ∀ o : Outcome,
    (∀ k ∈ o.reuseOffsets, P k) ↔ o.AllAccepts (fun _ _ a => ∀ k, a.after = .next k → P k)
  | .incomplete _ | .unsupported _ | .reject _ _ _ _ => by simp [Outcome.reuseOffsets]
  | .accept _ _ a => by cases h : a.after <;> simp [Outcome.reuseOffsets, h]
  | .discouraged _ _ o => by
    simp only [Outcome.reuseOffsets, Outcome.AllAccepts]
    exact reuseOffsets_iff P o
  | .choice _ _ alts => by
    simp only [Outcome.reuseOffsets, List.mem_flatMap, List.mem_attach, true_and, Subtype.exists,
      Outcome.AllAccepts]
    constructor
    · intro h o ho
      exact (reuseOffsets_iff P o).mp (fun k hk => h k ⟨o, ho, hk⟩)
    · rintro h k ⟨o, ho, hk⟩
      exact (reuseOffsets_iff P o).mpr (h o ho) k hk
termination_by o => o

theorem interpret_reuse_offset (req : Request) (n : Nat) (rest : Bytes) :
    ∀ k ∈ (interpret req n rest).reuseOffsets, (frame req rest).wireLength.map (n + ·) = some k := by
  refine (reuseOffsets_iff (fun k => (frame req rest).wireLength.map (n + ·) = some k) _).mpr ?_
  apply (interpret_framing req n rest).mono
  rintro _ m a ⟨rfl, hw, ha⟩ k hk
  rw [hw, ha k hk]
  rfl

theorem requireAgreement_no_reuse (o : Outcome) (h : ∃ i ∈ o.reuseOffsets, ∃ j ∈ o.reuseOffsets, i ≠ j) :
    o.requireAgreement.reuseOffsets = [] := by
  simp only [Outcome.requireAgreement]
  split
  · rename_i same
    obtain ⟨i, hi, j, hj, ne⟩ := h
    simp only [List.all_eq_true, beq_iff_eq] at same
    exact absurd ((same i hi).trans (same j hj).symm) ne
  · apply List.eq_nil_iff_forall_not_mem.mpr
    apply (reuseOffsets_iff (fun _ => False) _).mpr
    apply mapAccepts_allAccepts (P := fun _ _ a => ∀ k, a.after = .next k → True)
    · intro _ _ a _ k hk
      cases ha : a.after <;> simp [Accept.closeOnConflict, ha] at hk
    · exact (reuseOffsets_iff (fun _ => True) o).mp (by simp)

theorem requireAgreement_preserves (o : Outcome)
    (agree : ∀ i ∈ o.reuseOffsets, ∀ j ∈ o.reuseOffsets, i = j) :
    o.requireAgreement = o := by
  simp only [Outcome.requireAgreement, List.all_eq_true, beq_iff_eq]
  apply ite_eq_left
  intro i hi
  apply agree i hi
  cases he : o.reuseOffsets with
  | nil => simp [he] at hi
  | cons x xs => simp [List.headD]

theorem judge_reuse_unique (bs : Bytes) :
    ∀ i ∈ (judge bs).reuseOffsets, ∀ j ∈ (judge bs).reuseOffsets, i = j := by
  unfold judge ofParse
  cases parseHead bs with
  | incomplete => simp [Outcome.reuseOffsets]
  | head h n =>
    intro i hi j hj
    have offset := interpret_reuse_offset (Request.ofHead h) n (bs.drop n)
    exact Option.some.inj ((offset i hi).symm.trans (offset j hj))
  | invalid _ =>
    let o := lenientOutcome bs
    change ∀ i ∈ o.requireAgreement.reuseOffsets, ∀ j ∈ o.requireAgreement.reuseOffsets, i = j
    by_cases conflict : ∃ i ∈ o.reuseOffsets, ∃ j ∈ o.reuseOffsets, i ≠ j
    · simp [requireAgreement_no_reuse o conflict]
    have agree : ∀ i ∈ o.reuseOffsets, ∀ j ∈ o.reuseOffsets, i = j := by
      intro i hi j hj
      exact Decidable.byContradiction fun ne => conflict ⟨i, hi, j, hj, ne⟩
    rw [requireAgreement_preserves o agree]
    exact agree

end RackProof.Rack
