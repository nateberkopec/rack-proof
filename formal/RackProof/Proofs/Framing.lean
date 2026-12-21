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

end RackProof.Rack
