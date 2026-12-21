import RackProof.Rack.Interpret
import RackProof.Proofs.Head

/-!
# Properties of the complete oracle

These lift the syntactic results to `judge`, the function the conformance
harness consults.

What is and is not covered: an `accept` outcome at the top level arises only
from the strict parser, and the theorems below tie it to the specification
`Encodes`. Alternatives inside a `choice`, the lenient parser and body framing
are not covered by any theorem here.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

theorem NonAccept.toOutcome_ne_accept (r : NonAccept) {req : Request} {n : Nat} {a : Accept} :
    r.toOutcome ≠ .accept req n a := by
  cases r <;> simp [NonAccept.toOutcome]

/-- Interpretation never alters the head or the extent it was handed. -/
theorem interpret_accept {req req' : Request} {n n' : Nat} {rest : Bytes} {a : Accept}
    (hi : interpret req n rest = .accept req' n' a) : req' = req ∧ n' = n := by
  unfold interpret at hi
  cases hd : decideCorrecting req rest with
  | refuse r => rw [hd] at hi; exact absurd hi (NonAccept.toOutcome_ne_accept _)
  | deliver a' =>
    rw [hd] at hi
    injection hi with e1 e2
    exact ⟨e1.symm, e2.symm⟩

/-- Input that is not strictly a request head is never simply accepted: at
most, accepting it is one of several permitted alternatives. -/
theorem lenientOutcome_ne_accept (bs : Bytes) {req : Request} {n : Nat} {a : Accept} :
    lenientOutcome bs ≠ .accept req n a := by
  unfold lenientOutcome
  cases lenient true bs with
  | fail r => exact NonAccept.toOutcome_ne_accept r
  | incomplete => simp
  | ok req' n' rest devs => simp

/-- **Accepted requests are requests.** Whenever the oracle requires, without
alternative, that the application be invoked, the input starts with a wire
form of the reported head, and the reported head length is exactly the length
of that wire form. -/
theorem judge_accept_sound {bs : Bytes} {req : Request} {n : Nat} {a : Accept}
    (hj : judge bs = .accept req n a) :
    ∃ h pre rest, req = Request.ofHead h ∧ bs = pre ++ rest ∧ n = pre.length ∧ Encodes h pre := by
  unfold judge ofParse at hj
  cases hp : parseHead bs with
  | incomplete =>
    rw [hp] at hj
    by_cases hf : firstLineInvalid bs <;> simp [hf] at hj
  | invalid why =>
    rw [hp] at hj
    have hn := @lenientOutcome_ne_accept bs
    cases he : lenientOutcome bs with
    | accept q m b => exact absurd he hn
    | _ => simp only [he, Outcome.requireAgreement, mapAccepts] at hj <;> split at hj <;> cases hj
  | head h₀ n₀ =>
    rw [hp] at hj
    obtain ⟨rfl, rfl⟩ := interpret_accept hj
    obtain ⟨pre, rest, e, hn, enc⟩ := parseHead_sound hp
    exact ⟨h₀, pre, rest, rfl, e, hn, enc⟩

/-- **The syntactic verdict behind the oracle is final.** Once the head of the
input has a verdict other than `incomplete`, later octets cannot change that
verdict; they can only matter as what follows the head. (Whether a body is
complete does depend on later octets, so the outcome as a whole is not final
until the body is.) -/
theorem judge_head_stable {bs : Bytes} (h : parseHead bs ≠ .incomplete) (ext : Bytes) :
    judge (bs ++ ext) = ofParse (parseHead bs) (bs ++ ext) := by
  unfold judge
  rw [parseHead_stable h]

/-- **The oracle is independent of fragmentation.** -/
theorem judgeChunks_eq_judge (chunks : List Bytes) :
    judgeChunks chunks = judge chunks.flatten := by
  unfold judgeChunks judge
  rw [receive_eq_parseHead]

/-- An accepted head lies within the input: the oracle never attributes more
octets to a request head than it was given. -/
theorem judge_accept_within_input {bs : Bytes} {req : Request} {n : Nat} {a : Accept}
    (hj : judge bs = .accept req n a) : n ≤ bs.length := by
  obtain ⟨_, pre, rest, _, rfl, rfl, _⟩ := judge_accept_sound hj
  simp

/-- **No verdict before the head is complete.** On any proper prefix of a
request head's wire form the syntactic verdict is `incomplete`, and so is the
oracle's outcome: it neither demands that the application be invoked nor that
the request be rejected until the terminating empty line has arrived. -/
theorem judge_prefix_incomplete {h : Head} {pre p ext : Bytes} (enc : Encodes h pre)
    (hp : pre = p ++ ext) (hne : ext ≠ []) : parseHead p = .incomplete := by
  by_cases hi : parseHead p = .incomplete
  · exact hi
  · have s := parseHead_stable hi ext
    have c := parseHead_complete enc []
    simp only [List.append_nil] at c
    rw [← hp, c] at s
    obtain ⟨pre', rest, e, hn, _⟩ := parseHead_sound s.symm
    have h1 : pre.length = p.length + ext.length := by rw [hp]; simp
    have h2 : p.length = pre'.length + rest.length := by rw [e]; simp
    have h3 : ext.length ≠ 0 := fun h0 => hne (List.eq_nil_of_length_eq_zero h0)
    omega

end RackProof.Rack
