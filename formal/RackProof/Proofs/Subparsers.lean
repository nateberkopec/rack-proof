import RackProof.Rack.Interpret
import RackProof.Proofs.Grammar
import RackProof.Proofs.Head

/-!
# URI, host, and decimal sub-parsers

Machine-checked specifications for the sub-parsers in `RackProof.Rack.Interpret`:

* `decimal?` — soundness, completeness, and round-trip with `decimalText`.
* `validPct` — equivalence to every `%` being followed by two hexadecimal digits (RFC 3986 §2.1).
* `isH16` — equivalence to `1*4HEXDIG` (RFC 3986 §3.2.2).
* `isDecOctet` — equivalence to `0..255` without leading zeros, and to the 5-branch ABNF of RFC 3986 §3.2.2.
* `isIPv4` — equivalence to four dot-separated `dec-octet`s (RFC 3986 §3.2.2).
* `isRegName` — characterization against `*( unreserved / pct-encoded / sub-delims )` (RFC 3986 §3.2.2).
* `originParts` — soundness and completeness for `origin-form = absolute-path [ "?" query ]` (RFC 9112 §3.2.1).
* `isIPv6`, `isIPvFuture`, `isIPLiteral` — exact equivalence to RFC 3986 §3.2.2 ABNF, plus rejection of multiple `::` and `> 8` pieces.
* `isHostValue` — exact equivalence to RFC 9110 §7.2 `Host = uri-host [ ":" port ]`.
* `removeDotSegments` — leading `/`, absence of `.`/`..` segments, and idempotence (RFC 3986 §5.2.4).
* `autocorrect` — soundness (no `#`, valid percent-encoding, only valid origin-form target octets).
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

/-! ## Hexadecimal digits and `validPct` -/

theorem isHex_eq_isHexDigit (b : Byte) : isHex b = isHexDigit b := by
  revert b; decide

theorem isHex_pct : isHex 37 = false := by decide

private theorem validPct_cons (x : Byte) (xs : Bytes) :
    validPct (x :: xs) =
      if x = 37 then
        match xs with
        | h1 :: h2 :: rest' => isHex h1 && isHex h2 && validPct rest'
        | _ => false
      else validPct xs := by
  cases xs with
  | nil => simp [validPct]
  | cons h1 r =>
    cases r with
    | nil => simp [validPct]
    | cons h2 rest' => simp [validPct]

theorem validPct_append_nonHex {a b : Bytes} {sep : Byte} (hs : sep ≠ 37) (hnh : isHex sep = false) :
    validPct (a ++ sep :: b) = (validPct a && validPct b) := by
  match a with
  | [] =>
    simp only [List.nil_append]
    rw [validPct_cons sep b]
    simp [hs, validPct]
  | [x] =>
    by_cases hx : x = 37
    · subst hx
      simp only [List.singleton_append]
      rw [validPct_cons 37 (sep :: b), validPct_cons 37 []]
      cases b <;> simp [hnh]
    · simp only [List.singleton_append]
      rw [validPct_cons x (sep :: b), validPct_cons sep b, validPct_cons x []]
      simp [hx, hs, validPct]
  | x :: y :: rest =>
    by_cases hx : x = 37
    · subst hx
      cases rest with
      | nil =>
        simp only [List.cons_append, List.nil_append]
        rw [validPct_cons 37 (y :: sep :: b), validPct_cons 37 [y]]
        simp [hnh]
      | cons z rest' =>
        simp only [List.cons_append]
        rw [validPct_cons 37 (y :: z :: (rest' ++ sep :: b)), validPct_cons 37 (y :: z :: rest')]
        simp only [↓reduceIte]
        rw [validPct_append_nonHex (a := rest') hs hnh]
        cases isHex y <;> cases isHex z <;> simp
    · simp only [List.cons_append]
      rw [validPct_cons x (y :: (rest ++ sep :: b)), validPct_cons x (y :: rest)]
      simp only [hx, ↓reduceIte]
      exact validPct_append_nonHex (a := y :: rest) hs hnh

/-- **RFC 3986 §2.1 `pct-encoded`:** `validPct bs = true` if and only if every
`%` octet in `bs` is followed by two hexadecimal digits. -/
theorem validPct_iff (bs : Bytes) :
    validPct bs = true ↔
      ∀ i (hi : i < bs.length), bs[i] = 37 →
        ∃ (h1 : i + 1 < bs.length) (h2 : i + 2 < bs.length),
          isHex bs[i + 1] = true ∧ isHex bs[i + 2] = true := by
  match bs with
  | [] => simp [validPct]
  | [x] =>
    by_cases hx : x = 37
    · subst hx
      simp only [validPct, ↓reduceIte, Bool.false_eq_true, false_iff]
      intro h
      obtain ⟨h1, _⟩ := h 0 (by simp) rfl
      simp at h1
    · simp only [validPct, hx, ↓reduceIte, true_iff]
      intro i hi h37
      have : i = 0 := by simp at hi; omega
      subst this; exact absurd h37 hx
  | [x, y] =>
    by_cases hx : x = 37
    · subst hx
      simp only [validPct, ↓reduceIte, Bool.false_eq_true, false_iff]
      intro h
      obtain ⟨_, h2, _⟩ := h 0 (by simp) rfl
      simp at h2
    · by_cases hy : y = 37
      · subst hy
        simp only [validPct, hx, ↓reduceIte, Bool.false_eq_true, false_iff]
        intro h
        obtain ⟨h1, _⟩ := h 1 (by simp) rfl
        simp at h1
      · simp only [validPct, hx, hy, ↓reduceIte, true_iff]
        intro i hi h37
        match i with
        | 0 => exact absurd h37 hx
        | 1 => exact absurd h37 hy
        | j + 2 => simp at hi; omega
  | x :: y :: z :: rest =>
    by_cases hx : x = 37
    · subst hx
      simp only [validPct, ↓reduceIte, Bool.and_eq_true]
      rw [validPct_iff rest]
      constructor
      · rintro ⟨⟨hy, hz⟩, hr⟩ i hi h37
        match i with
        | 0 => exact ⟨by simp, by simp, hy, hz⟩
        | 1 =>
          simp at h37; subst h37
          exact absurd hy (by rw [isHex_pct]; decide)
        | 2 =>
          simp at h37; subst h37
          exact absurd hz (by rw [isHex_pct]; decide)
        | j + 3 =>
          have hj : j < rest.length := by simp at hi; omega
          obtain ⟨h1, h2, hh1, hh2⟩ := hr j hj (by simpa using h37)
          exact ⟨by simp; omega, by simp; omega, by simpa using hh1, by simpa using hh2⟩
      · intro h
        obtain ⟨_, _, hy, hz⟩ := h 0 (by simp) rfl
        refine ⟨⟨by simpa using hy, by simpa using hz⟩, ?_⟩
        intro j hj h37
        obtain ⟨h1, h2, hh1, hh2⟩ := h (j + 3) (by simp; omega) (by simpa using h37)
        exact ⟨by simp at h1; omega, by simp at h2; omega, by simpa using hh1, by simpa using hh2⟩
    · simp only [validPct, hx, ↓reduceIte]
      rw [validPct_iff (y :: z :: rest)]
      constructor
      · intro hr i hi h37
        cases i with
        | zero => exact absurd h37 hx
        | succ j =>
          have hj : j < (y :: z :: rest).length := by simp at hi ⊢; omega
          obtain ⟨h1, h2, hh1, hh2⟩ := hr j hj (by simpa using h37)
          exact ⟨by simp at h1 ⊢; omega, by simp at h2 ⊢; omega, by simpa using hh1, by simpa using hh2⟩
      · intro h j hj h37
        obtain ⟨h1, h2, hh1, hh2⟩ := h (j + 1) (by simp at hj ⊢; omega) (by simpa using h37)
        exact ⟨by simp at h1 ⊢; omega, by simp at h2 ⊢; omega, by simpa using hh1, by simpa using hh2⟩

/-! ## Decimal numbers (`decimal?` and `decimalText`) -/

/-- **Soundness and completeness of `decimal?`:** `decimal? bs = some n` iff
`bs` is a non-empty sequence of ASCII digits whose base-10 value is `n`. -/
theorem decimal_iff (bs : Bytes) (n : Nat) :
    decimal? bs = some n ↔
      bs ≠ [] ∧ (∀ b ∈ bs, isDigit b = true) ∧
        bs.foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 = n := by
  unfold decimal?
  constructor
  · intro h
    split at h
    · rename_i hc
      injection h with hv
      exact ⟨hc.1, List.all_eq_true.mp hc.2, hv⟩
    · simp at h
  · rintro ⟨hne, hall, hv⟩
    have hc : bs ≠ [] ∧ bs.all isDigit = true := ⟨hne, List.all_eq_true.mpr hall⟩
    simp [hc, hv]

theorem decimal?_foldl_shift (bs : Bytes) (acc : Nat) :
    bs.foldl (fun a b => a * 10 + (b.toNat - 48)) acc =
      acc * 10 ^ bs.length + bs.foldl (fun a b => a * 10 + (b.toNat - 48)) 0 := by
  induction bs generalizing acc with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons, List.length_cons, Nat.zero_mul, Nat.zero_add]
    rw [ih (acc * 10 + (b.toNat - 48)), ih (b.toNat - 48)]
    rw [Nat.pow_succ, Nat.add_mul, Nat.add_assoc]
    have hmul : acc * 10 * 10 ^ bs.length = acc * (10 ^ bs.length * 10) := by
      rw [Nat.mul_assoc, Nat.mul_comm 10 (10 ^ bs.length)]
    rw [hmul]

theorem decimal?_foldl_append (a b : Bytes) :
    (a ++ b).foldl (fun acc x => acc * 10 + (x.toNat - 48)) 0 =
      a.foldl (fun acc x => acc * 10 + (x.toNat - 48)) 0 * 10 ^ b.length +
        b.foldl (fun acc x => acc * 10 + (x.toNat - 48)) 0 := by
  rw [List.foldl_append, decimal?_foldl_shift]

private theorem byteArray_toList_loop (ba : ByteArray) (i : Nat) (acc : List UInt8) :
    ByteArray.toList.loop ba i acc = acc.reverse ++ ba.data.toList.drop i := by
  fun_induction ByteArray.toList.loop ba i acc with
  | case1 i acc h ih =>
    rw [ih]
    have hlt : i < ba.data.size := h
    have hget : ba.get! i = ba.data[i] := by
      unfold ByteArray.get!
      exact getElem!_pos ba.data i hlt
    rw [hget]
    have hdrop : ba.data.toList.drop i = ba.data[i] :: ba.data.toList.drop (i + 1) := by
      have : i < ba.data.toList.length := by simpa using hlt
      rw [← List.getElem_cons_drop this]
      simp
    rw [hdrop]
    simp [List.append_assoc]
  | case2 i acc h =>
    have hge : ba.data.toList.length ≤ i := by
      rw [Array.length_toList]
      exact Nat.le_of_not_lt h
    simp [List.drop_eq_nil_of_le hge]

private theorem list_toByteArray_loop (bs : List UInt8) (acc : ByteArray) :
    (List.toByteArray.loop bs acc).data.toList = acc.data.toList ++ bs := by
  induction bs generalizing acc with
  | nil => simp [List.toByteArray.loop]
  | cons b bs ih =>
    simp only [List.toByteArray.loop]
    rw [ih]
    simp [ByteArray.push, List.append_assoc]

private theorem toByteArray_toList (bs : List UInt8) : bs.toByteArray.toList = bs := by
  unfold ByteArray.toList List.toByteArray
  rw [byteArray_toList_loop, list_toByteArray_loop]
  have hemp : ByteArray.empty.data.toList = [] := rfl
  rw [hemp]
  simp

private theorem utf8EncodeChar_ascii {c : Char} (hc : c.toNat < 128) :
    String.utf8EncodeChar c = [UInt8.ofNat c.toNat] := by
  unfold String.utf8EncodeChar
  have hle : c.val.toNat ≤ 127 := by
    have : c.val.toNat = c.toNat := rfl
    omega
  simp only [hle, ↓reduceIte]
  rfl

theorem ofList_toUTF8_ascii {cs : List Char} (hcs : ∀ c ∈ cs, c.toNat < 128) :
    (String.ofList cs).toUTF8.toList = cs.map (fun c => UInt8.ofNat c.toNat) := by
  unfold String.toUTF8
  rw [String.toByteArray_ofList]
  unfold List.utf8Encode
  rw [toByteArray_toList]
  induction cs with
  | nil => rfl
  | cons c cs ih =>
    simp only [List.flatMap_cons, List.map_cons]
    rw [utf8EncodeChar_ascii (hcs c (by simp)), ih (fun x hx => hcs x (by simp [hx]))]
    rfl

private theorem toDigitsCore_spec (fuel n : Nat) (ds : List Char) (hfuel : n < fuel)
    (hds : ∀ c ∈ ds, isDigit (UInt8.ofNat c.toNat) = true ∧ c.toNat < 128) :
    let cs := Nat.toDigitsCore 10 fuel n ds
    cs ≠ [] ∧ (∀ c ∈ cs, isDigit (UInt8.ofNat c.toNat) = true ∧ c.toNat < 128) ∧
      (cs.map (fun c => UInt8.ofNat c.toNat)).foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 =
        n * 10 ^ ds.length + (ds.map (fun c => UInt8.ofNat c.toNat)).foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 := by
  induction fuel generalizing n ds with
  | zero => omega
  | succ f ih =>
    unfold Nat.toDigitsCore
    have hd_lt : n % 10 < 10 := Nat.mod_lt n (by omega)
    have hch : isDigit (UInt8.ofNat (Nat.digitChar (n % 10)).toNat) = true ∧ (Nat.digitChar (n % 10)).toNat < 128 := by
      have : ∀ k < 10, isDigit (UInt8.ofNat (Nat.digitChar k).toNat) = true ∧ (Nat.digitChar k).toNat < 128 := by decide
      exact this (n % 10) hd_lt
    have hch_val : (UInt8.ofNat (Nat.digitChar (n % 10)).toNat).toNat - 48 = n % 10 := by
      have : ∀ k < 10, (UInt8.ofNat (Nat.digitChar k).toNat).toNat - 48 = k := by decide
      exact this (n % 10) hd_lt
    dsimp only
    split
    · rename_i hdiv
      have hmod : n % 10 = n := Nat.mod_eq_of_lt (by omega)
      refine ⟨by simp, ?_, ?_⟩
      · intro c hc
        simp only [List.mem_cons] at hc
        rcases hc with rfl | hc
        · exact hch
        · exact hds c hc
      · simp only [List.map_cons, List.foldl_cons, Nat.zero_mul, Nat.zero_add]
        rw [decimal?_foldl_shift, hch_val, hmod, List.length_map]
    · rename_i hdiv
      have hlt : n / 10 < f := by omega
      have hds' : ∀ c ∈ Nat.digitChar (n % 10) :: ds, isDigit (UInt8.ofNat c.toNat) = true ∧ c.toNat < 128 := by
        intro c hc
        simp only [List.mem_cons] at hc
        rcases hc with rfl | hc
        · exact hch
        · exact hds c hc
      obtain ⟨hne, hall, hval⟩ := ih (n / 10) (Nat.digitChar (n % 10) :: ds) hlt hds'
      refine ⟨hne, hall, ?_⟩
      rw [hval]
      simp only [List.length_cons, List.map_cons, List.foldl_cons, Nat.zero_mul, Nat.zero_add]
      rw [decimal?_foldl_shift, hch_val, List.length_map]
      rw [Nat.pow_succ, Nat.mul_comm (10 ^ ds.length) 10, ← Nat.mul_assoc, ← Nat.add_assoc, ← Nat.add_mul]
      have hdivmod : n / 10 * 10 + n % 10 = n := by omega
      rw [hdivmod]

/-- **Round-trip of `decimal?` and `decimalText`:** rendering any natural number
as decimal ASCII octets and parsing it back recovers the exact number. -/
theorem decimal_decimalText (n : Nat) : decimal? (decimalText n) = some n := by
  obtain ⟨hne, hall, hval⟩ := toDigitsCore_spec (n + 1) n [] (by omega) (by simp)
  have hstr : toString n = String.ofList (Nat.toDigitsCore 10 (n + 1) n []) := by
    simp [toString, Nat.repr, Nat.toDigits]
  unfold decimalText ascii
  rw [hstr, ofList_toUTF8_ascii (fun c hc => (hall c hc).2), decimal_iff]
  refine ⟨by simp [hne], ?_, ?_⟩
  · intro b hb
    simp only [List.mem_map] at hb
    obtain ⟨c, hc, rfl⟩ := hb
    exact (hall c hc).1
  · simpa using hval

/-! ## `isH16` (RFC 3986 §3.2.2) -/

/-- **RFC 3986 §3.2.2 `h16 = 1*4HEXDIG`:** `isH16 g = true` iff `g` consists of
1 to 4 hexadecimal digits. -/
theorem isH16_iff (g : Bytes) :
    isH16 g = true ↔ 1 ≤ g.length ∧ g.length ≤ 4 ∧ ∀ b ∈ g, isHexDigit b = true := by
  unfold isH16
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, isHex_eq_isHexDigit]
  exact ⟨fun ⟨⟨h1, h4⟩, hall⟩ => ⟨h1, h4, hall⟩, fun ⟨h1, h4, hall⟩ => ⟨⟨h1, h4⟩, hall⟩⟩

/-! ## `isDecOctet` (RFC 3986 §3.2.2) -/

private theorem digit_nonzero_ge_1 {b : Byte} (h : isDigit b = true) (hne : b ≠ 48) :
    1 ≤ b.toNat - 48 := by
  rw [isDigit_abnf] at h
  have : b.toNat ≠ 48 := fun heq => hne (UInt8.toNat_inj.mp heq)
  omega

private theorem foldl_ge_of_head_pos {a : Byte} {bs : Bytes} (ha : isDigit a = true) (hne : a ≠ 48) :
    10 ^ bs.length ≤ (a :: bs).foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 := by
  simp only [List.foldl_cons, Nat.zero_mul, Nat.zero_add]
  rw [decimal?_foldl_shift]
  have h1 := digit_nonzero_ge_1 ha hne
  have h2 : 1 * 10 ^ bs.length ≤ (a.toNat - 48) * 10 ^ bs.length := Nat.mul_le_mul_right _ h1
  omega

/-- **Semantic characterization of `isDecOctet`:** `g` is a `dec-octet` iff it
parses as a decimal number `n ≤ 255` with no leading zero (except `"0"` itself). -/
theorem isDecOctet_iff (g : Bytes) :
    isDecOctet g = true ↔
      ∃ n, decimal? g = some n ∧ n ≤ 255 ∧ (g.length = 1 ∨ g.head? ≠ some 48) := by
  unfold isDecOctet
  constructor
  · intro h
    simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.all_eq_true] at h
    rcases h with ⟨⟨⟨⟨_, _⟩, _⟩, hlead⟩, hany⟩
    cases hd : decimal? g with
    | none => simp [hd] at hany
    | some n =>
      simp only [hd, Option.any_some, decide_eq_true_eq] at hany
      exact ⟨n, rfl, hany, hlead⟩
  · rintro ⟨n, hd, hle, hlead⟩
    rw [decimal_iff] at hd
    rcases hd with ⟨hne, hall, hval⟩
    have h1 : 1 ≤ g.length := by
      cases g with
      | nil => exact absurd rfl hne
      | cons _ _ => simp
    have h3 : g.length ≤ 3 := by
      cases g with
      | nil => exact absurd rfl hne
      | cons a rest =>
        cases hlead with
        | inl hlen => omega
        | inr hnz =>
          simp only [List.head?, ne_eq, Option.some.injEq] at hnz
          have hge := foldl_ge_of_head_pos (bs := rest) (hall a (by simp)) hnz
          rw [hval] at hge
          apply Nat.le_of_not_lt
          intro hgt
          have hrl : 3 ≤ rest.length := by simp at hgt; omega
          have hpow : 10 ^ 3 ≤ 10 ^ rest.length := Nat.pow_le_pow_right (by omega) hrl
          omega
    have hdec : decimal? g = some n := (decimal_iff g n).mpr ⟨hne, hall, hval⟩
    simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.all_eq_true, hdec,
      Option.any_some]
    exact ⟨⟨⟨⟨h1, h3⟩, hall⟩, hlead⟩, hle⟩

/-- **RFC 3986 §3.2.2 `dec-octet` ABNF:** `isDecOctet` matches the exact
5-alternative ABNF rule (`0-9`, `10-99`, `100-199`, `200-249`, `250-255`). -/
theorem isDecOctet_abnf (g : Bytes) :
    isDecOctet g = true ↔
      (∃ a, g = [a] ∧ 0x30 ≤ a.toNat ∧ a.toNat ≤ 0x39) ∨
      (∃ a b, g = [a, b] ∧ 0x31 ≤ a.toNat ∧ a.toNat ≤ 0x39 ∧ 0x30 ≤ b.toNat ∧ b.toNat ≤ 0x39) ∨
      (∃ b c, g = [0x31, b, c] ∧ 0x30 ≤ b.toNat ∧ b.toNat ≤ 0x39 ∧ 0x30 ≤ c.toNat ∧ c.toNat ≤ 0x39) ∨
      (∃ b c, g = [0x32, b, c] ∧ 0x30 ≤ b.toNat ∧ b.toNat ≤ 0x34 ∧ 0x30 ≤ c.toNat ∧ c.toNat ≤ 0x39) ∨
      (∃ c, g = [0x32, 0x35, c] ∧ 0x30 ≤ c.toNat ∧ c.toNat ≤ 0x35) := by
  match g with
  | [] => simp [isDecOctet]
  | [a] =>
    have h : isDecOctet [a] = true ↔ 0x30 ≤ a.toNat ∧ a.toNat ≤ 0x39 := by revert a; decide
    rw [h]; simp
  | [a, b] =>
    simp only [isDecOctet_iff, decimal_iff, List.head?, ne_eq, Option.some.injEq,
      List.length_cons, List.length_nil, List.mem_cons, List.not_mem_nil, or_false,
      List.foldl_cons, List.foldl_nil, Nat.zero_mul, Nat.zero_add,
      List.cons.injEq, and_true, reduceCtorEq]
    constructor
    · rintro ⟨n, ⟨_, hall, hval⟩, _, hne⟩
      have ha := (isDigit_abnf a).mp (hall a (Or.inl rfl))
      have hb := (isDigit_abnf b).mp (hall b (Or.inr rfl))
      have hne' : a.toNat ≠ 48 := fun heq => (hne.resolve_left (by omega)) (UInt8.toNat_inj.mp heq)
      exact Or.inr (Or.inl ⟨a, b, ⟨rfl, rfl⟩, by omega, ha.2, hb.1, hb.2⟩)
    · rintro (⟨_, h, _⟩ | ⟨a', b', ⟨rfl, rfl⟩, ha1, ha2, hb1, hb2⟩ | ⟨_, _, h, _⟩ | ⟨_, _, h, _⟩ | ⟨_, h, _⟩)
      · exact absurd h.2 (by simp)
      · have h48 : (48 : Byte).toNat = 48 := rfl
        refine ⟨_, ⟨by simp, ?_, rfl⟩, by omega, Or.inr (fun heq => by have := congrArg UInt8.toNat heq; omega)⟩
        rintro x (rfl | rfl)
        · exact (isDigit_abnf _).mpr ⟨by omega, ha2⟩
        · exact (isDigit_abnf _).mpr ⟨hb1, hb2⟩
      · exact absurd h.2.2 (by simp)
      · exact absurd h.2.2 (by simp)
      · exact absurd h.2.2 (by simp)
  | [a, b, c] =>
    simp only [isDecOctet_iff, decimal_iff, List.head?, ne_eq, Option.some.injEq,
      List.length_cons, List.length_nil, List.mem_cons, List.not_mem_nil, or_false,
      List.foldl_cons, List.foldl_nil, Nat.zero_mul, Nat.zero_add,
      List.cons.injEq, and_true, reduceCtorEq]
    constructor
    · rintro ⟨n, ⟨_, hall, hval⟩, hle, hne⟩
      have ha := (isDigit_abnf a).mp (hall a (Or.inl rfl))
      have hb := (isDigit_abnf b).mp (hall b (Or.inr (Or.inl rfl)))
      have hc := (isDigit_abnf c).mp (hall c (Or.inr (Or.inr rfl)))
      have hne' : a.toNat ≠ 48 := fun heq => (hne.resolve_left (by omega)) (UInt8.toNat_inj.mp heq)
      have hval' : (a.toNat - 48) * 100 + (b.toNat - 48) * 10 + (c.toNat - 48) ≤ 255 := by omega
      by_cases ha1 : a.toNat = 0x31
      · exact Or.inr (Or.inr (Or.inl ⟨b, c, ⟨UInt8.toNat_inj.mp ha1, rfl, rfl⟩, hb.1, hb.2, hc.1, hc.2⟩))
      · have ha2 : a.toNat = 0x32 := by omega
        by_cases hb5 : b.toNat = 0x35
        · exact Or.inr (Or.inr (Or.inr (Or.inr ⟨c, ⟨UInt8.toNat_inj.mp ha2, UInt8.toNat_inj.mp hb5, rfl⟩, hc.1, by omega⟩)))
        · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨b, c, ⟨UInt8.toNat_inj.mp ha2, rfl, rfl⟩, hb.1, by omega, hc.1, hc.2⟩)))
    · rintro (⟨_, h, _⟩ | ⟨_, _, h, _⟩ |
              ⟨b', c', ⟨rfl, rfl, rfl⟩, hb1, hb2, hc1, hc2⟩ |
              ⟨b', c', ⟨rfl, rfl, rfl⟩, hb1, hb2, hc1, hc2⟩ |
              ⟨c', ⟨rfl, rfl, rfl⟩, hc1, hc2⟩)
      · exact absurd h.2 (by simp)
      · exact absurd h.2.2 (by simp)
      · have h49 : (0x31 : Byte).toNat = 49 := rfl
        refine ⟨_, ⟨by simp, ?_, rfl⟩, by omega, Or.inr (by decide)⟩
        rintro x (rfl | rfl | rfl)
        · decide
        · exact (isDigit_abnf _).mpr ⟨hb1, hb2⟩
        · exact (isDigit_abnf _).mpr ⟨hc1, hc2⟩
      · have h50 : (0x32 : Byte).toNat = 50 := rfl
        refine ⟨_, ⟨by simp, ?_, rfl⟩, by omega, Or.inr (by decide)⟩
        rintro x (rfl | rfl | rfl)
        · decide
        · exact (isDigit_abnf _).mpr ⟨hb1, by omega⟩
        · exact (isDigit_abnf _).mpr ⟨hc1, hc2⟩
      · have h50 : (0x32 : Byte).toNat = 50 := rfl
        have h53 : (0x35 : Byte).toNat = 53 := rfl
        refine ⟨_, ⟨by simp, ?_, rfl⟩, by omega, Or.inr (by decide)⟩
        rintro x (rfl | rfl | rfl)
        · decide
        · decide
        · exact (isDigit_abnf _).mpr ⟨hc1, by omega⟩
  | _ :: _ :: _ :: _ :: _ =>
    simp [isDecOctet]

/-! ## `splitAt` and `isIPv4` (RFC 3986 §3.2.2) -/

private def splitAtStep (sep : Byte) (acc : List Bytes × Bytes) (b : Byte) : List Bytes × Bytes :=
  if b = sep then (acc.2.reverse :: acc.1, []) else (acc.1, b :: acc.2)

private theorem splitAt_eq_foldl (sep : Byte) (bs : Bytes) :
    splitAt sep bs =
      let (ps, cur) := bs.foldl (splitAtStep sep) ([], [])
      (cur.reverse :: ps).reverse := rfl

private theorem foldl_splitAtStep_shift (sep : Byte) (bs : Bytes) (ps : List Bytes) (cur : Bytes) :
    let (ps', cur') := bs.foldl (splitAtStep sep) (ps, cur)
    (cur'.reverse :: ps').reverse =
      match (bs.foldl (splitAtStep sep) ([], [])) with
      | (ps0, cur0) =>
        match (cur0.reverse :: ps0).reverse with
        | [] => ps.reverse ++ [cur.reverse]
        | first :: rest => ps.reverse ++ (cur.reverse ++ first) :: rest := by
  induction bs generalizing ps cur with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons, splitAtStep]
    by_cases hb : b = sep
    · subst hb
      simp only [↓reduceIte, List.reverse_nil]
      have h1 := ih (cur.reverse :: ps) []
      have h2 := ih [[]] []
      dsimp only at h1 h2 ⊢
      rw [h1, h2]
      cases ((bs.foldl (splitAtStep b) ([], [])).2.reverse ::
          (bs.foldl (splitAtStep b) ([], [])).1).reverse with
      | nil => simp
      | cons first rest => simp
    · simp only [hb, ↓reduceIte]
      have h1 := ih ps (b :: cur)
      have h2 := ih [] [b]
      dsimp only at h1 h2 ⊢
      rw [h1, h2]
      cases ((bs.foldl (splitAtStep sep) ([], [])).2.reverse ::
          (bs.foldl (splitAtStep sep) ([], [])).1).reverse with
      | nil => simp
      | cons first rest => simp

theorem splitAt_nil (sep : Byte) : splitAt sep [] = [[]] := rfl

theorem splitAt_cons_sep (sep : Byte) (bs : Bytes) :
    splitAt sep (sep :: bs) = [] :: splitAt sep bs := by
  rw [splitAt_eq_foldl, splitAt_eq_foldl]
  simp only [List.foldl_cons, splitAtStep, ↓reduceIte, List.reverse_nil]
  have h := foldl_splitAtStep_shift sep bs [[]] []
  dsimp only at h
  rw [h]
  cases h2 : ((bs.foldl (splitAtStep sep) ([], [])).2.reverse ::
      (bs.foldl (splitAtStep sep) ([], [])).1).reverse with
  | nil => simp at h2
  | cons first rest => simp

theorem splitAt_cons_ne (sep b : Byte) (bs : Bytes) (hne : b ≠ sep) :
    splitAt sep (b :: bs) =
      match splitAt sep bs with
      | [] => [[b]]
      | first :: rest => (b :: first) :: rest := by
  rw [splitAt_eq_foldl, splitAt_eq_foldl]
  simp only [List.foldl_cons, splitAtStep, hne, ↓reduceIte]
  have h := foldl_splitAtStep_shift sep bs [] [b]
  dsimp only at h
  rw [h]
  cases ((bs.foldl (splitAtStep sep) ([], [])).2.reverse ::
      (bs.foldl (splitAtStep sep) ([], [])).1).reverse <;> simp

theorem splitAt_ne_nil (sep : Byte) (bs : Bytes) : splitAt sep bs ≠ [] := by
  rw [splitAt_eq_foldl]
  simp

theorem splitAt_no_sep (sep : Byte) (bs : Bytes) :
    ∀ p ∈ splitAt sep bs, sep ∉ p := by
  induction bs with
  | nil => simp [splitAt_nil]
  | cons b bs ih =>
    by_cases hb : b = sep
    · subst hb
      rw [splitAt_cons_sep]
      intro p hp
      simp only [List.mem_cons] at hp
      rcases hp with rfl | hp
      · simp
      · exact ih p hp
    · rw [splitAt_cons_ne sep b bs hb]
      cases h : splitAt sep bs with
      | nil => exact absurd h (splitAt_ne_nil sep bs)
      | cons first rest =>
        intro p hp
        simp only [List.mem_cons] at hp
        rcases hp with rfl | hp
        · simp only [List.mem_cons, not_or]
          exact ⟨Ne.symm hb, ih first (by rw [h]; simp)⟩
        · exact ih p (by rw [h]; simp [hp])

theorem splitAt_append_sep {sep : Byte} {a b : Bytes} (ha : sep ∉ a) :
    splitAt sep (a ++ sep :: b) = a :: splitAt sep b := by
  induction a with
  | nil => simpa using splitAt_cons_sep sep b
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at ha
    simp only [List.cons_append]
    rw [splitAt_cons_ne sep x _ (Ne.symm ha.1), ih ha.2]

theorem splitAt_of_no_sep {sep : Byte} {a : Bytes} (ha : sep ∉ a) :
    splitAt sep a = [a] := by
  induction a with
  | nil => rfl
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at ha
    rw [splitAt_cons_ne sep x a (Ne.symm ha.1), ih ha.2]

theorem joinWith_splitAt (sep : Byte) (bs : Bytes) :
    joinWith [sep] (splitAt sep bs) = bs := by
  induction bs with
  | nil => rfl
  | cons b bs ih =>
    by_cases hb : b = sep
    · subst hb
      rw [splitAt_cons_sep]
      cases h : splitAt b bs with
      | nil => exact absurd h (splitAt_ne_nil b bs)
      | cons first rest =>
        rw [h] at ih
        simp [joinWith, ih]
    · rw [splitAt_cons_ne sep b bs hb]
      cases h : splitAt sep bs with
      | nil => exact absurd h (splitAt_ne_nil sep bs)
      | cons first rest =>
        rw [h] at ih
        cases rest with
        | nil => simp [joinWith] at ih ⊢; exact ih
        | cons second rest' =>
          simp only [joinWith, List.cons_append] at ih ⊢
          rw [ih]

private theorem isDecOctet_no_dot {g : Bytes} (h : isDecOctet g = true) : (46 : Byte) ∉ g := by
  intro hmem
  rw [isDecOctet_iff] at h
  obtain ⟨_, hd, _, _⟩ := h
  rw [decimal_iff] at hd
  have hdig := hd.2.1 46 hmem
  have : isDigit 46 = false := by decide
  rw [this] at hdig; contradiction

/-- **RFC 3986 §3.2.2 `IPv4address`:** `isIPv4 bs = true` iff `bs` is four
`dec-octet`s separated by `.` (`0x2E`). -/
theorem isIPv4_iff (bs : Bytes) :
    isIPv4 bs = true ↔
      ∃ a b c d, isDecOctet a = true ∧ isDecOctet b = true ∧ isDecOctet c = true ∧ isDecOctet d = true ∧
        bs = a ++ [46] ++ b ++ [46] ++ c ++ [46] ++ d := by
  unfold isIPv4
  constructor
  · intro h
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
    rcases h with ⟨hlen, hall⟩
    have hj := joinWith_splitAt 46 bs
    cases hsp : splitAt 46 bs with
    | nil => simp [hsp] at hlen
    | cons a r1 =>
      cases r1 with
      | nil => simp [hsp] at hlen
      | cons b r2 =>
        cases r2 with
        | nil => simp [hsp] at hlen
        | cons c r3 =>
          cases r3 with
          | nil => simp [hsp] at hlen
          | cons d r4 =>
            cases r4 with
            | cons _ _ => simp [hsp] at hlen
            | nil =>
              rw [hsp] at hj hall
              simp only [joinWith, List.append_assoc] at hj
              refine ⟨a, b, c, d, hall a (by simp), hall b (by simp), hall c (by simp), hall d (by simp), ?_⟩
              simpa [List.append_assoc] using hj.symm
  · rintro ⟨a, b, c, d, ha, hb, hc, hd, rfl⟩
    have hsp : splitAt 46 (a ++ [46] ++ b ++ [46] ++ c ++ [46] ++ d) = [a, b, c, d] := by
      have h1 : a ++ [46] ++ b ++ [46] ++ c ++ [46] ++ d = a ++ 46 :: (b ++ 46 :: (c ++ 46 :: d)) := by
        simp [List.append_assoc]
      rw [h1, splitAt_append_sep (isDecOctet_no_dot ha), splitAt_append_sep (isDecOctet_no_dot hb),
        splitAt_append_sep (isDecOctet_no_dot hc), splitAt_of_no_sep (isDecOctet_no_dot hd)]
    rw [hsp]
    simp [ha, hb, hc, hd]

/-! ## `isRegName` (RFC 3986 §3.2.2) -/

/-- **RFC 3986 §3.2.2 `reg-name`:** `isRegName bs = true` iff every octet is
`unreserved`, `sub-delims`, or `%`, and every `%` begins a valid `pct-encoded`
triplet. -/
theorem isRegName_iff (bs : Bytes) :
    isRegName bs = true ↔
      (∀ b ∈ bs, isUnreserved b = true ∨ isSubDelim b = true ∨ b = 37) ∧ validPct bs = true := by
  unfold isRegName
  simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨hall, hvp⟩
    refine ⟨fun b hb => ?_, hvp⟩
    rcases hall b hb with (h1 | h2) | h3
    · exact Or.inl h1
    · exact Or.inr (Or.inl h2)
    · exact Or.inr (Or.inr h3)
  · rintro ⟨hall, hvp⟩
    refine ⟨fun b hb => ?_, hvp⟩
    rcases hall b hb with h1 | h2 | h3
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr h2)
    · exact Or.inr h3

/-- Every `IPv4address` is also a valid `reg-name` (RFC 3986 §3.2.2). -/
theorem isIPv4_imp_isRegName {bs : Bytes} (h : isIPv4 bs = true) : isRegName bs = true := by
  rw [isIPv4_iff] at h
  obtain ⟨a, b, c, d, ha, hb, hc, hd, rfl⟩ := h
  have hdec_char : ∀ g, isDecOctet g = true → ∀ x ∈ g, isDigit x = true := by
    intro g hg
    rw [isDecOctet_iff] at hg
    obtain ⟨_, hd, _, _⟩ := hg
    exact ((decimal_iff g _).mp hd).2.1
  have hdig_unres : ∀ x, isDigit x = true → isUnreserved x = true := by decide
  have hdot_unres : isUnreserved 46 = true := by decide
  have hdig_ne37 : ∀ x, isDigit x = true → x ≠ 37 := by decide
  have hvp_all : ∀ xs : Bytes, (∀ x ∈ xs, x ≠ 37) → validPct xs = true := by
    intro xs hxs
    rw [validPct_iff]
    intro i hi h37
    exact absurd h37 (hxs _ (List.getElem_mem hi))
  rw [isRegName_iff]
  constructor
  · intro x hx
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with (((((hx | rfl) | hx) | rfl) | hx) | rfl) | hx
    · exact Or.inl (hdig_unres x (hdec_char a ha x hx))
    · exact Or.inl hdot_unres
    · exact Or.inl (hdig_unres x (hdec_char b hb x hx))
    · exact Or.inl hdot_unres
    · exact Or.inl (hdig_unres x (hdec_char c hc x hx))
    · exact Or.inl hdot_unres
    · exact Or.inl (hdig_unres x (hdec_char d hd x hx))
  · apply hvp_all
    intro x hx
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with (((((hx | rfl) | hx) | rfl) | hx) | rfl) | hx
    · exact hdig_ne37 x (hdec_char a ha x hx)
    · decide
    · exact hdig_ne37 x (hdec_char b hb x hx)
    · decide
    · exact hdig_ne37 x (hdec_char c hc x hx)
    · decide
    · exact hdig_ne37 x (hdec_char d hd x hx)

/-! ## `originParts` (RFC 9112 §3.2.1) -/

/-- **Soundness of `originParts`:** every accepted origin-form target starts
with `/`, splits at the first `?` into an `absolute-path` and optional `query`
made of `pchar`/`/` (and `?` in the query), and has valid percent-encoding. -/
theorem originParts_sound {t path query : Bytes} (h : originParts t = some (path, query)) :
    path.head? = some 47 ∧
    (∀ b ∈ path, b ≠ 63 ∧ (isPcharByte b = true ∨ b = 47)) ∧
    (∀ b ∈ query, isPcharByte b = true ∨ b = 47 ∨ b = 63) ∧
    validPct t = true ∧
    ((t = path ∧ query = []) ∨ t = path ++ [63] ++ query) := by
  unfold originParts at h
  dsimp only at h
  split at h
  · rename_i hc
    injection h with hp
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with ⟨⟨⟨hhead, hpath⟩, hquery⟩, hvp⟩
    have hsplit := take_append_drop_while (p := (· != 63)) t
    have hpath_head : (t.takeWhile (· != 63)).head? = some 47 := by
      cases t with
      | nil => simp at hhead
      | cons b rest =>
        simp only [List.head?, Option.some.injEq] at hhead
        subst hhead
        simp [List.takeWhile]
    have hpath_prop : ∀ b ∈ t.takeWhile (· != 63), b ≠ 63 ∧ (isPcharByte b = true ∨ b = 47) := by
      intro b hb
      have hne : (b != 63) = true := mem_takeWhile (p := (· != 63)) hb
      exact ⟨by simpa using hne, hpath b hb⟩
    have hquery_prop : ∀ b ∈ (t.dropWhile (· != 63)).drop 1, isPcharByte b = true ∨ b = 47 ∨ b = 63 := by
      intro b hb
      rcases hquery b hb with (hp | h47) | h63
      · exact Or.inl hp
      · exact Or.inr (Or.inl h47)
      · exact Or.inr (Or.inr h63)
    refine ⟨hpath_head, hpath_prop, hquery_prop, hvp, ?_⟩
    cases hd : t.dropWhile (· != 63) with
    | nil =>
      rw [hd, List.append_nil] at hsplit
      exact Or.inl ⟨hsplit.symm, rfl⟩
    | cons x rest =>
      have hx : (x != 63) = false := head_dropWhile (p := (· != 63)) (by rw [hd]; rfl)
      have hx63 : x = 63 := by simpa using hx
      subst hx63
      rw [hd] at hsplit
      right
      simpa [List.append_assoc] using hsplit.symm
  · simp at h

/-- **Completeness of `originParts` (without query).** -/
theorem originParts_complete_noQuery {path : Bytes}
    (hhead : path.head? = some 47)
    (hpath : ∀ b ∈ path, b ≠ 63 ∧ (isPcharByte b = true ∨ b = 47))
    (hvp : validPct path = true) :
    originParts path = some (path, []) := by
  have htw : path.takeWhile (· != 63) = path :=
    takeWhile_all fun b hb => by simp [(hpath b hb).1]
  have hdw : path.dropWhile (· != 63) = [] :=
    dropWhile_all fun b hb => by simp [(hpath b hb).1]
  unfold originParts
  simp only [htw, hdw, List.drop_nil, hhead, hvp, List.all_nil, Bool.and_true, decide_true,
    Bool.true_and]
  have hall : path.all (fun b => isPcharByte b || b == 47) = true := by
    rw [List.all_eq_true]
    intro b hb
    simp only [Bool.or_eq_true, beq_iff_eq]
    exact (hpath b hb).2
  simp [hall]

/-- **Completeness of `originParts` (with query).** -/
theorem originParts_complete_query {path query : Bytes}
    (hhead : path.head? = some 47)
    (hpath : ∀ b ∈ path, b ≠ 63 ∧ (isPcharByte b = true ∨ b = 47))
    (hquery : ∀ b ∈ query, isPcharByte b = true ∨ b = 47 ∨ b = 63)
    (hvp_p : validPct path = true)
    (hvp_q : validPct query = true) :
    originParts (path ++ [63] ++ query) = some (path, query) := by
  have heq : path ++ [63] ++ query = path ++ 63 :: query := by simp [List.append_assoc]
  rw [heq]
  have htw : (path ++ 63 :: query).takeWhile (· != 63) = path :=
    takeWhile_append_stop (fun b hb => by simp [(hpath b hb).1]) (by decide)
  have hdw : (path ++ 63 :: query).dropWhile (· != 63) = 63 :: query :=
    dropWhile_append_stop (fun b hb => by simp [(hpath b hb).1]) (by decide)
  have hhead' : (path ++ 63 :: query).head? = some 47 := by
    cases path with
    | nil => simp at hhead
    | cons b rest => simpa using hhead
  have hvp : validPct (path ++ 63 :: query) = true := by
    rw [validPct_append_nonHex (by decide) (by decide), hvp_p, hvp_q]; rfl
  have hall_p : path.all (fun b => isPcharByte b || b == 47) = true := by
    rw [List.all_eq_true]
    intro b hb
    simp only [Bool.or_eq_true, beq_iff_eq]
    exact (hpath b hb).2
  have hall_q : query.all (fun b => isPcharByte b || b == 47 || b == 63) = true := by
    rw [List.all_eq_true]
    intro b hb
    simp only [Bool.or_eq_true, beq_iff_eq]
    rcases hquery b hb with h1 | h2 | h3
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr h2)
    · exact Or.inr h3
  unfold originParts
  simp [htw, hdw, hhead', hvp, hall_p, hall_q]

/-! ## `isIPv6` (RFC 3986 §3.2.2) -/

private theorem dropLast_append_of_getLast? {α : Type} {xs : List α} {x : α}
    (h : xs.getLast? = some x) : xs.dropLast ++ [x] = xs := by
  induction xs with
  | nil => simp at h
  | cons a rest ih =>
    cases rest with
    | nil => simp at h; subst h; rfl
    | cons b rest' =>
      simp only [List.getLast?_cons_cons] at h
      simp only [List.dropLast_cons_cons, List.cons_append, List.cons.injEq, true_and]
      exact ih h

private theorem getLast?_append_of_ne_nil {α : Type} (xs : List α) {ys : List α} (hne : ys ≠ []) :
    (xs ++ ys).getLast? = ys.getLast? := by
  induction xs with
  | nil => simp
  | cons a rest ih =>
    cases h : rest ++ ys with
    | nil =>
      have : ys = [] := by cases rest <;> simp at h; exact h
      exact absurd this hne
    | cons b bs =>
      rw [List.cons_append, h, List.getLast?_cons_cons, ← h, ih]

theorem splitAt_joinWith {sep : Byte} {gs : List Bytes} (hne : gs ≠ [])
    (hgs : ∀ g ∈ gs, sep ∉ g) :
    splitAt sep (joinWith [sep] gs) = gs := by
  induction gs with
  | nil => exact absurd rfl hne
  | cons g rest ih =>
    cases rest with
    | nil =>
      simp only [joinWith]
      exact splitAt_of_no_sep (hgs g (by simp))
    | cons g2 rest' =>
      have hg : sep ∉ g := hgs g (by simp)
      have hrew : joinWith [sep] (g :: g2 :: rest') = g ++ sep :: joinWith [sep] (g2 :: rest') := by
        simp [joinWith, List.append_assoc]
      rw [hrew, splitAt_append_sep hg, ih (by simp) (fun x hx => hgs x (by simp [hx]))]

private theorem isH16_ne_nil {g : Bytes} (h : isH16 g = true) : g ≠ [] := by
  rw [isH16_iff] at h
  intro heq; subst heq; simp at h

private theorem isH16_no_colon {g : Bytes} (h : isH16 g = true) : (58 : Byte) ∉ g := by
  rw [isH16_iff] at h
  intro hmem
  have := h.2.2 58 hmem
  have : isHexDigit 58 = false := by decide
  rw [this] at *; contradiction

private theorem isH16_no_rbracket {g : Bytes} (h : isH16 g = true) : (93 : Byte) ∉ g := by
  rw [isH16_iff] at h
  intro hmem
  have := h.2.2 93 hmem
  have : isHexDigit 93 = false := by decide
  rw [this] at *; contradiction

private theorem isIPv4_ne_nil {g : Bytes} (h : isIPv4 g = true) : g ≠ [] := by
  rw [isIPv4_iff] at h
  obtain ⟨a, b, c, d, _, _, _, _, rfl⟩ := h
  simp

private theorem isIPv4_no_colon {g : Bytes} (h : isIPv4 g = true) : (58 : Byte) ∉ g := by
  rw [isIPv4_iff] at h
  obtain ⟨a, b, c, d, ha, hb, hc, hd, rfl⟩ := h
  have hdec_no58 : ∀ x, isDecOctet x = true → (58 : Byte) ∉ x := by
    intro x hx hmem
    rw [isDecOctet_iff] at hx
    obtain ⟨_, hdec, _, _⟩ := hx
    have hdig := ((decimal_iff x _).mp hdec).2.1 58 hmem
    have : isDigit 58 = false := by decide
    rw [this] at hdig; contradiction
  intro hmem
  simp only [List.mem_append, List.mem_singleton] at hmem
  rcases hmem with (((((hmem | hEq) | hmem) | hEq) | hmem) | hEq) | hmem
  · exact hdec_no58 a ha hmem
  · exact absurd hEq (by decide)
  · exact hdec_no58 b hb hmem
  · exact absurd hEq (by decide)
  · exact hdec_no58 c hc hmem
  · exact absurd hEq (by decide)
  · exact hdec_no58 d hd hmem

private theorem isIPv4_no_rbracket {g : Bytes} (h : isIPv4 g = true) : (93 : Byte) ∉ g := by
  rw [isIPv4_iff] at h
  obtain ⟨a, b, c, d, ha, hb, hc, hd, rfl⟩ := h
  have hdec_no93 : ∀ x, isDecOctet x = true → (93 : Byte) ∉ x := by
    intro x hx hmem
    rw [isDecOctet_iff] at hx
    obtain ⟨_, hdec, _, _⟩ := hx
    have hdig := ((decimal_iff x _).mp hdec).2.1 93 hmem
    have : isDigit 93 = false := by decide
    rw [this] at hdig; contradiction
  intro hmem
  simp only [List.mem_append, List.mem_singleton] at hmem
  rcases hmem with (((((hmem | hEq) | hmem) | hEq) | hmem) | hEq) | hmem
  · exact hdec_no93 a ha hmem
  · exact absurd hEq (by decide)
  · exact hdec_no93 b hb hmem
  · exact absurd hEq (by decide)
  · exact hdec_no93 c hc hmem
  · exact absurd hEq (by decide)
  · exact hdec_no93 d hd hmem

private theorem isIPv4_not_isH16 {g : Bytes} (h : isIPv4 g = true) : isH16 g = false := by
  rw [isIPv4_iff] at h
  obtain ⟨a, b, c, d, _, _, _, _, rfl⟩ := h
  cases hh : isH16 (a ++ [46] ++ b ++ [46] ++ c ++ [46] ++ d) with
  | false => rfl
  | true =>
    rw [isH16_iff] at hh
    have h46 : (46 : Byte) ∈ a ++ [46] ++ b ++ [46] ++ c ++ [46] ++ d := by simp
    have hhex := hh.2.2 46 h46
    have : isHexDigit 46 = false := by decide
    rw [this] at hhex; contradiction

private theorem h16Pieces_iff (gs : List Bytes) (last : Bool) (n : Nat) :
    h16Pieces gs last = some n ↔
      ((∀ g ∈ gs, isH16 g = true) ∧ gs.length = n) ∨
      (last = true ∧ ∃ hs v4, (∀ g ∈ hs, isH16 g = true) ∧ isIPv4 v4 = true ∧
        gs = hs ++ [v4] ∧ hs.length + 2 = n) := by
  unfold h16Pieces
  cases hlast : gs.getLast? with
  | none =>
    have hnil : gs = [] := List.getLast?_eq_none_iff.mp hlast
    subst hnil
    constructor
    · intro h
      injection h with hn
      exact Or.inl ⟨by simp, hn⟩
    · rintro (⟨_, hn⟩ | ⟨_, hs, v4, _, _, heq, _⟩)
      · simp at hn; subst hn; rfl
      · simp at heq
  | some g =>
    have hgs_eq : gs.dropLast ++ [g] = gs := dropLast_append_of_getLast? hlast
    have hlen : gs.length = gs.dropLast.length + 1 := by
      conv => lhs; rw [← hgs_eq]
      simp
    dsimp only
    constructor
    · intro h
      by_cases hdl : gs.dropLast.all isH16 = true
      · simp only [hdl, ↓reduceIte] at h
        have hdl' : ∀ x ∈ gs.dropLast, isH16 x = true := List.all_eq_true.mp hdl
        by_cases hg : isH16 g = true
        · simp only [hg, ↓reduceIte, Option.some.injEq] at h
          left
          refine ⟨?_, h⟩
          intro x hx
          rw [← hgs_eq, List.mem_append, List.mem_singleton] at hx
          rcases hx with hx | rfl
          · exact hdl' x hx
          · exact hg
        · have hg' : isH16 g = false := by cases h' : isH16 g with | false => rfl | true => exact absurd h' hg
          simp only [hg', Bool.false_eq_true, ↓reduceIte] at h
          by_cases hv4 : (last && isIPv4 g) = true
          · simp only [hv4, ↓reduceIte, Option.some.injEq] at h
            simp only [Bool.and_eq_true] at hv4
            right
            exact ⟨hv4.1, gs.dropLast, g, hdl', hv4.2, hgs_eq.symm, by omega⟩
          · have hv4' : (last && isIPv4 g) = false := by
              cases h' : (last && isIPv4 g) with | false => rfl | true => exact absurd h' hv4
            simp only [hv4', Bool.false_eq_true, ↓reduceIte] at h
            cases h
      · have hdl' : gs.dropLast.all isH16 = false := by
          cases h' : gs.dropLast.all isH16 with | false => rfl | true => exact absurd h' hdl
        simp only [hdl', Bool.false_eq_true, ↓reduceIte] at h
        cases h
    · rintro (⟨hall, hn⟩ | ⟨rfl, hs, v4, hhs, hv4, rfl, hn⟩)
      · have hdl : gs.dropLast.all isH16 = true := by
          rw [List.all_eq_true]
          intro x hx
          apply hall x
          rw [← hgs_eq]; simp [hx]
        have hg : isH16 g = true := hall g (by rw [← hgs_eq]; simp)
        simp [hdl, hg, hn]
      · have hg_eq : g = v4 := by
          have : (hs ++ [v4]).getLast? = some v4 := by simp
          rw [this] at hlast
          exact (Option.some.inj hlast).symm
        subst hg_eq
        have hdl_eq : (hs ++ [g]).dropLast = hs := by simp
        rw [hdl_eq]
        have hdl : hs.all isH16 = true := List.all_eq_true.mpr hhs
        have hnot16 : isH16 g = false := isIPv4_not_isH16 hv4
        simp [hdl, hnot16, hv4, ← hn]

private theorem splitElision_cons_cons (b c : Byte) (rest : Bytes) :
    splitElision (b :: c :: rest) =
      if b = 58 ∧ c = 58 then some ([], rest)
      else (splitElision (c :: rest)).map fun (l, r) => (b :: l, r) := by
  by_cases hb : b = 58
  · subst hb
    by_cases hc : c = 58
    · subst hc; rfl
    · simp only [hc, and_false, ↓reduceIte]
      conv => lhs; unfold splitElision
      split
      · rename_i r heq; injection heq with _ h2; injection h2 with h3 _; exact absurd h3 hc
      · rename_i b' r' _ heq
        injection heq with hb' hr'
        subst hb' hr'
        rfl
      · rename_i heq; cases heq
  · simp only [hb, false_and, ↓reduceIte]
    conv => lhs; unfold splitElision
    split
    · rename_i r heq; injection heq with h1 _; exact absurd h1 hb
    · rename_i b' r' _ heq
      injection heq with hb' hr'
      subst hb' hr'
      rfl
    · rename_i heq; cases heq

private theorem splitElision_none_iff (bs : Bytes) :
    splitElision bs = none ↔ ∀ p s, bs ≠ p ++ 58 :: 58 :: s := by
  match bs with
  | [] =>
    simp only [splitElision, true_iff]
    intro p s h
    have := congrArg List.length h
    simp at this
  | [b] =>
    simp only [splitElision, Option.map_none, true_iff]
    intro p s h
    have := congrArg List.length h
    simp at this
    omega
  | b :: c :: rest =>
    rw [splitElision_cons_cons]
    by_cases hbc : b = 58 ∧ c = 58
    · rcases hbc with ⟨rfl, rfl⟩
      simp only [and_self, ↓reduceIte, reduceCtorEq, false_iff]
      intro h
      exact h [] rest rfl
    · simp only [hbc, ↓reduceIte, Option.map_eq_none_iff, splitElision_none_iff (c :: rest)]
      constructor
      · intro h p s heq
        cases p with
        | nil =>
          simp only [List.nil_append, List.cons.injEq] at heq
          exact hbc ⟨heq.1, heq.2.1⟩
        | cons x p' =>
          simp only [List.cons_append, List.cons.injEq] at heq
          exact h p' s heq.2
      · intro h p s heq
        exact h (b :: p) s (by simp [heq])

private theorem splitElision_some_iff (bs l r : Bytes) :
    splitElision bs = some (l, r) ↔
      bs = l ++ [58, 58] ++ r ∧ (∀ p s, l ≠ p ++ 58 :: 58 :: s) ∧ l.getLast? ≠ some 58 := by
  match bs with
  | [] =>
    simp only [splitElision, reduceCtorEq, false_iff]
    rintro ⟨h, _, _⟩
    have := congrArg List.length h
    simp at this
  | [b] =>
    simp only [splitElision, Option.map_none, reduceCtorEq, false_iff]
    rintro ⟨h, _, _⟩
    have := congrArg List.length h
    simp at this
    omega
  | b :: c :: rest =>
    rw [splitElision_cons_cons]
    by_cases hbc : b = 58 ∧ c = 58
    · rcases hbc with ⟨rfl, rfl⟩
      simp only [and_self, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
      constructor
      · rintro ⟨rfl, rfl⟩
        refine ⟨rfl, ?_, by simp⟩
        intro p s h; have := congrArg List.length h; simp at this
      · rintro ⟨heq, hno, hlast⟩
        cases l with
        | nil =>
          simp only [List.nil_append, List.cons_append, List.cons.injEq, true_and] at heq
          exact ⟨rfl, heq⟩
        | cons x l' =>
          cases l' with
          | nil =>
            simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
            exact absurd heq.1.symm (by simpa using hlast)
          | cons y l'' =>
            simp only [List.cons_append, List.cons.injEq] at heq
            exact absurd (show x :: y :: l'' = [] ++ 58 :: 58 :: l'' by simp [heq.1.symm, heq.2.1.symm]) (hno [] l'')
    · simp only [hbc, ↓reduceIte, Option.map_eq_some_iff]
      constructor
      · rintro ⟨⟨l', r'⟩, hrec, heq⟩
        injection heq with hl hr
        subst hl hr
        rw [splitElision_some_iff] at hrec
        rcases hrec with ⟨h1, h2, h3⟩
        refine ⟨by simp [h1], ?_, ?_⟩
        · intro p s hp
          cases p with
          | nil =>
            simp only [List.nil_append, List.cons.injEq] at hp
            cases l' with
            | nil => simp at hp
            | cons y l'' =>
              simp only [List.cons.injEq] at hp
              have : c = 58 := by
                have := congrArg List.head? h1
                simp [hp.2.1] at this
                exact this
              exact hbc ⟨hp.1, this⟩
          | cons x p' =>
            simp only [List.cons_append, List.cons.injEq] at hp
            exact h2 p' s hp.2
        · cases l' with
          | nil =>
            simp only [List.nil_append, List.cons_append, List.cons.injEq] at h1
            simp only [List.getLast?_singleton, ne_eq, Option.some.injEq]
            intro hb58
            exact hbc ⟨hb58, h1.1⟩
          | cons y l'' =>
            simpa [List.getLast?_cons_cons] using h3
      · rintro ⟨heq, hno, hlast⟩
        cases l with
        | nil =>
          simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
          exact absurd ⟨heq.1, heq.2.1⟩ hbc
        | cons x l' =>
          simp only [List.cons_append, List.cons.injEq] at heq
          rcases heq with ⟨rfl, hrest⟩
          refine ⟨(l', r), ?_, rfl⟩
          rw [splitElision_some_iff]
          refine ⟨hrest, fun p s hp => hno (b :: p) s (by simp [hp]), ?_⟩
          cases l' with
          | nil =>
            simp only [List.getLast?_singleton, ne_eq, Option.some.injEq] at hlast
            simp
          | cons y l'' => simpa [List.getLast?_cons_cons] using hlast

private theorem joinWith_colon_props {gs : List Bytes} (hgs : ∀ g ∈ gs, g ≠ [] ∧ (58 : Byte) ∉ g) :
    (∀ p s, joinWith [58] gs ≠ p ++ 58 :: 58 :: s) ∧
    (joinWith [58] gs).getLast? ≠ some 58 ∧
    (gs ≠ [] → joinWith [58] gs ≠ [] ∧ (joinWith [58] gs).head? ≠ some 58) := by
  induction gs with
  | nil =>
    refine ⟨fun p s h => by have := congrArg List.length h; simp [joinWith] at this,
      by simp [joinWith], fun h => absurd rfl h⟩
  | cons g rest ih =>
    obtain ⟨hg_ne, hg_no58⟩ := hgs g (by simp)
    have hg_head : g.head? ≠ some 58 := by
      cases g with
      | nil => exact absurd rfl hg_ne
      | cons x xs =>
        simp only [List.head?, ne_eq, Option.some.injEq]
        intro hx; subst hx; exact hg_no58 (by simp)
    cases rest with
    | nil =>
      simp only [joinWith]
      refine ⟨fun p s h => ?_, ?_, fun _ => ⟨hg_ne, hg_head⟩⟩
      · have h58 : (58 : Byte) ∈ g := by rw [h]; simp
        exact hg_no58 h58
      · intro hlast
        have h58 : (58 : Byte) ∈ g := List.mem_of_getLast? hlast
        exact hg_no58 h58
    | cons g2 rest' =>
      obtain ⟨ih_no, ih_last, ih_ne⟩ := ih (fun x hx => hgs x (by simp [hx]))
      obtain ⟨htail_ne, htail_head⟩ := ih_ne (by simp)
      have hrew : joinWith [58] (g :: g2 :: rest') = g ++ 58 :: joinWith [58] (g2 :: rest') := by
        simp [joinWith, List.append_assoc]
      rw [hrew]
      refine ⟨?_, ?_, fun _ => ⟨by simp [hg_ne], ?_⟩⟩
      · intro p s heq
        by_cases hlt : p.length < g.length
        · have hidx := congrArg (fun l => l[p.length]?) heq
          have hl : (g ++ 58 :: joinWith [58] (g2 :: rest'))[p.length]? = some g[p.length] := by
            rw [List.getElem?_append_left hlt, List.getElem?_eq_getElem hlt]
          have hr : (p ++ 58 :: 58 :: s)[p.length]? = some 58 := by simp
          rw [hl, hr] at hidx
          injection hidx with h58
          exact hg_no58 (h58 ▸ List.getElem_mem hlt)
        · by_cases heql : p.length = g.length
          · have hidx := congrArg (fun l => l[g.length + 1]?) heq
            have hl : (g ++ 58 :: joinWith [58] (g2 :: rest'))[g.length + 1]? = (joinWith [58] (g2 :: rest')).head? := by
              rw [List.getElem?_append_right (by omega)]
              have : g.length + 1 - g.length = 1 := by omega
              rw [this]
              cases joinWith [58] (g2 :: rest') <;> simp
            have hr : (p ++ 58 :: 58 :: s)[g.length + 1]? = some 58 := by
              rw [← heql, List.getElem?_append_right (by omega)]
              have : p.length + 1 - p.length = 1 := by omega
              rw [this]; simp
            rw [hl, hr] at hidx
            exact htail_head hidx
          · have hgt : g.length + 1 ≤ p.length := by omega
            have hdrop := congrArg (fun l => l.drop (g.length + 1)) heq
            have hl : (g ++ 58 :: joinWith [58] (g2 :: rest')).drop (g.length + 1) = joinWith [58] (g2 :: rest') := by
              have : g ++ 58 :: joinWith [58] (g2 :: rest') = (g ++ [58]) ++ joinWith [58] (g2 :: rest') := by
                simp [List.append_assoc]
              rw [this]
              have hlen : (g ++ [58]).length = g.length + 1 := by simp
              rw [← hlen, List.drop_left]
            have hr : (p ++ 58 :: 58 :: s).drop (g.length + 1) = p.drop (g.length + 1) ++ 58 :: 58 :: s := by
              rw [List.drop_append_of_le_length hgt]
            rw [hl, hr] at hdrop
            exact ih_no (p.drop (g.length + 1)) s hdrop
      · have hne58 : (58 :: joinWith [58] (g2 :: rest')) ≠ [] := by simp
        rw [getLast?_append_of_ne_nil g hne58]
        cases htl : joinWith [58] (g2 :: rest') with
        | nil => exact absurd htl htail_ne
        | cons y ys =>
          rw [htl] at ih_last
          simpa [List.getLast?_cons_cons] using ih_last
      · cases g with
        | nil => exact absurd rfl hg_ne
        | cons x xs => simpa using hg_head

private theorem splitAt_colon_if_joinWith {gs : List Bytes} (hgs : ∀ g ∈ gs, g ≠ [] ∧ (58 : Byte) ∉ g) :
    (if joinWith [58] gs = [] then [] else splitAt 58 (joinWith [58] gs)) = gs := by
  cases gs with
  | nil => simp [joinWith]
  | cons g rest =>
    have hne : joinWith [58] (g :: rest) ≠ [] := (joinWith_colon_props hgs).2.2 (by simp) |>.1
    simp only [hne, ↓reduceIte]
    exact splitAt_joinWith (by simp) (fun x hx => (hgs x hx).2)

/-- **RFC 3986 §3.2.2 `IPv6address`:** `isIPv6 bs = true` iff `bs` is either
8 `h16` pieces (or 6 `h16` pieces followed by an `IPv4address`) with no `::`,
or left and right runs joined by a single `::` totalling at most 7 pieces
(with an optional trailing `IPv4address` counting as 2 pieces). -/
theorem isIPv6_iff (bs : Bytes) :
    isIPv6 bs = true ↔
      (∃ hs, (∀ g ∈ hs, isH16 g = true) ∧
        ((hs.length = 8 ∧ bs = joinWith [58] hs) ∨
         (hs.length = 6 ∧ ∃ v4, isIPv4 v4 = true ∧ bs = joinWith [58] (hs ++ [v4])))) ∨
      (∃ ls rs, (∀ g ∈ ls, isH16 g = true) ∧ (∀ g ∈ rs, isH16 g = true) ∧
        ((ls.length + rs.length ≤ 7 ∧ bs = joinWith [58] ls ++ [58, 58] ++ joinWith [58] rs) ∨
         (ls.length + rs.length + 2 ≤ 7 ∧ ∃ v4, isIPv4 v4 = true ∧
           bs = joinWith [58] ls ++ [58, 58] ++ joinWith [58] (rs ++ [v4])))) := by
  unfold isIPv6
  constructor
  · intro h
    cases hse : splitElision bs with
    | none =>
      rw [hse] at h
      simp only [decide_eq_true_eq] at h
      rw [h16Pieces_iff] at h
      left
      have hj := joinWith_splitAt 58 bs
      rcases h with ⟨hall, hlen⟩ | ⟨_, hs, v4, hhs, hv4, hsp, hlen⟩
      · exact ⟨splitAt 58 bs, hall, Or.inl ⟨hlen, hj.symm⟩⟩
      · rw [hsp] at hj
        exact ⟨hs, hhs, Or.inr ⟨by omega, v4, hv4, hj.symm⟩⟩
    | some p =>
      rcases p with ⟨l, r⟩
      rw [hse] at h
      have hse' := (splitElision_some_iff bs l r).mp hse
      dsimp only at h
      cases hl : h16Pieces (if l = [] then [] else splitAt 58 l) false with
      | none => simp [hl] at h
      | some a =>
        cases hr : h16Pieces (if r = [] then [] else splitAt 58 r) true with
        | none => simp [hl, hr] at h
        | some b =>
          simp only [hl, hr, decide_eq_true_eq] at h
          rw [h16Pieces_iff] at hl hr
          have hl' : (∀ g ∈ (if l = [] then [] else splitAt 58 l), isH16 g = true) ∧
              (if l = [] then [] else splitAt 58 l).length = a := by
            rcases hl with h1 | ⟨hf, _⟩
            · exact h1
            · cases hf
          have hjl : l = joinWith [58] (if l = [] then [] else splitAt 58 l) := by
            by_cases hle : l = []
            · subst hle; rfl
            · simp only [hle, ↓reduceIte]; exact (joinWith_splitAt 58 l).symm
          have hjr : r = joinWith [58] (if r = [] then [] else splitAt 58 r) := by
            by_cases hre : r = []
            · subst hre; rfl
            · simp only [hre, ↓reduceIte]; exact (joinWith_splitAt 58 r).symm
          right
          rcases hr with ⟨hrall, hrlen⟩ | ⟨_, rs, v4, hrs, hv4, hrsp, hrlen⟩
          · refine ⟨if l = [] then [] else splitAt 58 l, if r = [] then [] else splitAt 58 r,
              hl'.1, hrall, Or.inl ⟨by omega, ?_⟩⟩
            rw [hse'.1, ← hjl, ← hjr]
          · refine ⟨if l = [] then [] else splitAt 58 l, rs, hl'.1, hrs, Or.inr ⟨by omega, v4, hv4, ?_⟩⟩
            rw [hse'.1, ← hjl, hjr, hrsp]
  · rintro (⟨hs, hhs, ⟨hlen, rfl⟩ | ⟨hlen, v4, hv4, rfl⟩⟩ |
            ⟨ls, rs, hls, hrs, ⟨hlen, rfl⟩ | ⟨hlen, v4, hv4, rfl⟩⟩)
    · have hprops := joinWith_colon_props (gs := hs) (fun g hg => ⟨isH16_ne_nil (hhs g hg), isH16_no_colon (hhs g hg)⟩)
      have hse : splitElision (joinWith [58] hs) = none := (splitElision_none_iff _).mpr hprops.1
      have hne : hs ≠ [] := by intro h0; subst h0; simp at hlen
      rw [hse, splitAt_joinWith hne (fun g hg => isH16_no_colon (hhs g hg))]
      simp only [decide_eq_true_eq, h16Pieces_iff]
      exact Or.inl ⟨hhs, hlen⟩
    · have hgs : ∀ g ∈ hs ++ [v4], g ≠ [] ∧ (58 : Byte) ∉ g := by
        intro g hg
        simp only [List.mem_append, List.mem_singleton] at hg
        rcases hg with hg | rfl
        · exact ⟨isH16_ne_nil (hhs g hg), isH16_no_colon (hhs g hg)⟩
        · exact ⟨isIPv4_ne_nil hv4, isIPv4_no_colon hv4⟩
      have hprops := joinWith_colon_props hgs
      have hse : splitElision (joinWith [58] (hs ++ [v4])) = none := (splitElision_none_iff _).mpr hprops.1
      rw [hse, splitAt_joinWith (by simp) (fun g hg => (hgs g hg).2)]
      simp only [decide_eq_true_eq, h16Pieces_iff]
      exact Or.inr ⟨trivial, hs, v4, hhs, hv4, rfl, by omega⟩
    · have hls' : ∀ g ∈ ls, g ≠ [] ∧ (58 : Byte) ∉ g := fun g hg => ⟨isH16_ne_nil (hls g hg), isH16_no_colon (hls g hg)⟩
      have hrs' : ∀ g ∈ rs, g ≠ [] ∧ (58 : Byte) ∉ g := fun g hg => ⟨isH16_ne_nil (hrs g hg), isH16_no_colon (hrs g hg)⟩
      have hprops := joinWith_colon_props hls'
      have hse : splitElision (joinWith [58] ls ++ [58, 58] ++ joinWith [58] rs) =
          some (joinWith [58] ls, joinWith [58] rs) :=
        (splitElision_some_iff _ _ _).mpr ⟨rfl, hprops.1, hprops.2.1⟩
      rw [hse]
      dsimp only
      rw [splitAt_colon_if_joinWith hls', splitAt_colon_if_joinWith hrs']
      have hl : h16Pieces ls false = some ls.length := (h16Pieces_iff ls false ls.length).mpr (Or.inl ⟨hls, rfl⟩)
      have hr : h16Pieces rs true = some rs.length := (h16Pieces_iff rs true rs.length).mpr (Or.inl ⟨hrs, rfl⟩)
      simp [hl, hr, hlen]
    · have hls' : ∀ g ∈ ls, g ≠ [] ∧ (58 : Byte) ∉ g := fun g hg => ⟨isH16_ne_nil (hls g hg), isH16_no_colon (hls g hg)⟩
      have hrs' : ∀ g ∈ rs ++ [v4], g ≠ [] ∧ (58 : Byte) ∉ g := by
        intro g hg
        simp only [List.mem_append, List.mem_singleton] at hg
        rcases hg with hg | rfl
        · exact ⟨isH16_ne_nil (hrs g hg), isH16_no_colon (hrs g hg)⟩
        · exact ⟨isIPv4_ne_nil hv4, isIPv4_no_colon hv4⟩
      have hprops := joinWith_colon_props hls'
      have hse : splitElision (joinWith [58] ls ++ [58, 58] ++ joinWith [58] (rs ++ [v4])) =
          some (joinWith [58] ls, joinWith [58] (rs ++ [v4])) :=
        (splitElision_some_iff _ _ _).mpr ⟨rfl, hprops.1, hprops.2.1⟩
      rw [hse]
      dsimp only
      rw [splitAt_colon_if_joinWith hls', splitAt_colon_if_joinWith hrs']
      have hl : h16Pieces ls false = some ls.length := (h16Pieces_iff ls false ls.length).mpr (Or.inl ⟨hls, rfl⟩)
      have hr : h16Pieces (rs ++ [v4]) true = some (rs.length + 2) :=
        (h16Pieces_iff (rs ++ [v4]) true (rs.length + 2)).mpr (Or.inr ⟨rfl, rs, v4, hrs, hv4, rfl, rfl⟩)
      rw [hl, hr]
      simpa [Nat.add_assoc] using hlen

private theorem splitElision_double_has_elision_in_right (a b c : Bytes) :
    ∃ l r p s, splitElision (a ++ [58, 58] ++ b ++ [58, 58] ++ c) = some (l, r) ∧
      r = p ++ 58 :: 58 :: s := by
  induction a with
  | nil =>
    refine ⟨[], b ++ [58, 58] ++ c, b, c, ?_, by simp [List.append_assoc]⟩
    simp [splitElision]
  | cons x a ih =>
    cases a with
    | nil =>
      by_cases hx : x = 58
      · subst hx
        refine ⟨[], 58 :: (b ++ [58, 58] ++ c), 58 :: b, c, ?_, by simp [List.append_assoc]⟩
        simp [splitElision]
      · obtain ⟨l, r, p, s, hse, hr⟩ := ih
        refine ⟨x :: l, r, p, s, ?_, hr⟩
        have hrew : [x] ++ [58, 58] ++ b ++ [58, 58] ++ c =
            x :: 58 :: (58 :: (b ++ [58, 58] ++ c)) := by simp [List.append_assoc]
        rw [hrew, splitElision_cons_cons]
        simp only [hx, false_and, ↓reduceIte]
        have hrew2 : 58 :: 58 :: (b ++ [58, 58] ++ c) = [] ++ [58, 58] ++ b ++ [58, 58] ++ c := by
          simp [List.append_assoc]
        rw [hrew2, hse]; rfl
    | cons y a' =>
      by_cases hxy : x = 58 ∧ y = 58
      · rcases hxy with ⟨rfl, rfl⟩
        refine ⟨[], a' ++ [58, 58] ++ b ++ [58, 58] ++ c, a', b ++ [58, 58] ++ c, ?_, by simp [List.append_assoc]⟩
        have hrew : (58 :: 58 :: a') ++ [58, 58] ++ b ++ [58, 58] ++ c =
            58 :: 58 :: (a' ++ [58, 58] ++ b ++ [58, 58] ++ c) := by simp [List.append_assoc]
        rw [hrew, splitElision_cons_cons]; simp
      · obtain ⟨l, r, p, s, hse, hr⟩ := ih
        refine ⟨x :: l, r, p, s, ?_, hr⟩
        have hrew : (x :: y :: a') ++ [58, 58] ++ b ++ [58, 58] ++ c =
            x :: y :: (a' ++ [58, 58] ++ b ++ [58, 58] ++ c) := by simp [List.append_assoc]
        rw [hrew, splitElision_cons_cons]
        simp only [hxy, ↓reduceIte]
        have hrew2 : y :: (a' ++ [58, 58] ++ b ++ [58, 58] ++ c) =
            (y :: a') ++ [58, 58] ++ b ++ [58, 58] ++ c := by simp [List.append_assoc]
        rw [hrew2, hse]; rfl

private theorem nil_mem_tail_splitAt_double (sep : Byte) (p s : Bytes) :
    [] ∈ (splitAt sep (p ++ sep :: sep :: s)).tail := by
  induction p with
  | nil =>
    simp only [List.nil_append]
    rw [splitAt_cons_sep, splitAt_cons_sep]
    simp
  | cons x p ih =>
    simp only [List.cons_append]
    by_cases hx : x = sep
    · subst hx
      rw [splitAt_cons_sep]
      exact List.mem_of_mem_tail ih
    · rw [splitAt_cons_ne sep x _ hx]
      cases hsp : splitAt sep (p ++ sep :: sep :: s) with
      | nil => exact absurd hsp (splitAt_ne_nil sep _)
      | cons first rest =>
        rw [hsp] at ih
        simpa using ih

/-- `isIPv6` rejects any input containing `::` more than once. -/
theorem isIPv6_rejects_double_elision (a b c : Bytes) :
    isIPv6 (a ++ [58, 58] ++ b ++ [58, 58] ++ c) = false := by
  obtain ⟨l, r, p, s, hse, hr⟩ := splitElision_double_has_elision_in_right a b c
  unfold isIPv6
  rw [hse]
  have hr_ne : r ≠ [] := by rw [hr]; intro h; have := congrArg List.length h; simp at this
  dsimp only
  simp only [hr_ne, ↓reduceIte]
  have hnil_mem : [] ∈ splitAt 58 r := by
    rw [hr]
    exact List.mem_of_mem_tail (nil_mem_tail_splitAt_double 58 p s)
  have hnone : h16Pieces (splitAt 58 r) true = none := by
    cases h : h16Pieces (splitAt 58 r) true with
    | none => rfl
    | some n =>
      rw [h16Pieces_iff] at h
      rcases h with ⟨hall, _⟩ | ⟨_, hs, v4, hhs, hv4, hsp, _⟩
      · have := isH16_ne_nil (hall [] hnil_mem)
        exact absurd rfl this
      · rw [hsp, List.mem_append, List.mem_singleton] at hnil_mem
        rcases hnil_mem with h1 | h2
        · exact absurd rfl (isH16_ne_nil (hhs [] h1))
        · exact absurd h2.symm (isIPv4_ne_nil hv4)
  rw [hnone]
  cases h16Pieces (if l = [] then [] else splitAt 58 l) false <;> rfl

/-- `isIPv6` rejects any colon-separated sequence of more than 8 non-empty
colon-free pieces. -/
theorem isIPv6_rejects_gt8_pieces {gs : List Bytes}
    (hgt : gs.length > 8) (hgs : ∀ g ∈ gs, g ≠ [] ∧ (58 : Byte) ∉ g) :
    isIPv6 (joinWith [58] gs) = false := by
  have hprops := joinWith_colon_props hgs
  have hse : splitElision (joinWith [58] gs) = none := (splitElision_none_iff _).mpr hprops.1
  have hne : gs ≠ [] := by intro h0; subst h0; simp at hgt
  unfold isIPv6
  rw [hse, splitAt_joinWith hne (fun g hg => (hgs g hg).2)]
  cases h : h16Pieces gs true with
  | none => rfl
  | some n =>
    rw [h16Pieces_iff] at h
    have hn : n ≠ 8 := by
      rcases h with ⟨_, rfl⟩ | ⟨_, hs, v4, _, _, hsp, rfl⟩
      · omega
      · have : gs.length = hs.length + 1 := by rw [hsp]; simp
        omega
    simp [hn]

/-! ## `isIPvFuture` and `isIPLiteral` (RFC 3986 §3.2.2) -/

private theorem lower_eq_118_iff (v : Byte) : lower v = 118 ↔ v = 86 ∨ v = 118 := by
  revert v; decide

private theorem isHex_46 : isHex 46 = false := by decide

/-- **RFC 3986 §3.2.2 `IPvFuture`:**
`IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`,
where `"v"` is case-insensitive per RFC 5234 §2.3. -/
theorem isIPvFuture_iff (bs : Bytes) :
    isIPvFuture bs = true ↔
      ∃ (v : Byte) (ver body : Bytes),
        (v = 86 ∨ v = 118) ∧
        ver ≠ [] ∧ (∀ b ∈ ver, isHexDigit b = true) ∧
        body ≠ [] ∧ (∀ b ∈ body, isUnreserved b = true ∨ isSubDelim b = true ∨ b = 58) ∧
        bs = v :: (ver ++ [46] ++ body) := by
  cases bs with
  | nil =>
    simp only [isIPvFuture, Bool.false_eq_true, false_iff]
    rintro ⟨_, _, _, _, _, _, _, _, h⟩; cases h
  | cons v rest =>
    unfold isIPvFuture
    constructor
    · intro h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      rcases h with ⟨hv, hrest⟩
      have hsplit := take_append_drop_while (p := isHex) rest
      cases hd : rest.dropWhile isHex with
      | nil => rw [hd] at hrest; simp at hrest
      | cons c tail =>
        rw [hd] at hrest hsplit
        by_cases hc : c = 46
        · subst hc
          simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, Bool.or_eq_true,
            beq_iff_eq] at hrest
          rcases hrest with ⟨⟨hver_ne, htail_ne⟩, htail⟩
          refine ⟨v, rest.takeWhile isHex, tail, (lower_eq_118_iff v).mp hv, hver_ne, ?_, htail_ne, ?_, ?_⟩
          · intro b hb; rw [← isHex_eq_isHexDigit]; exact mem_takeWhile hb
          · intro b hb
            rcases htail b hb with (h1 | h2) | h3
            · exact Or.inl h1
            · exact Or.inr (Or.inl h2)
            · exact Or.inr (Or.inr h3)
          · simp only [List.cons.injEq, true_and]
            simpa [List.append_assoc] using hsplit.symm
        · split at hrest
          · rename_i tail' heq; injection heq with h46 _; exact absurd h46 hc
          · cases hrest
    · rintro ⟨v', ver, body, hv, hver_ne, hver, hbody_ne, hbody, heq⟩
      injection heq with hv' hrest
      subst hv' hrest
      have hrew : ver ++ [46] ++ body = ver ++ 46 :: body := by simp [List.append_assoc]
      rw [hrew]
      have hver' : ∀ b ∈ ver, isHex b = true := fun b hb => by rw [isHex_eq_isHexDigit]; exact hver b hb
      have htw : (ver ++ 46 :: body).takeWhile isHex = ver := takeWhile_append_stop hver' isHex_46
      have hdw : (ver ++ 46 :: body).dropWhile isHex = 46 :: body := dropWhile_append_stop hver' isHex_46
      simp only [hdw, htw, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true,
        Bool.or_eq_true, beq_iff_eq]
      refine ⟨(lower_eq_118_iff v).mpr hv, ⟨hver_ne, hbody_ne⟩, fun b hb => ?_⟩
      rcases hbody b hb with h1 | h2 | h3
      · exact Or.inl (Or.inl h1)
      · exact Or.inl (Or.inr h2)
      · exact Or.inr h3

private theorem isIPv6_no_byte {addr : Bytes} (hv6 : isIPv6 addr = true) {c : Byte}
    (hc_hex : isHexDigit c = false) (hc_colon : c ≠ 58) (hc_dot : c ≠ 46) :
    c ∉ addr := by
  have h16 : ∀ g, isH16 g = true → c ∉ g := by
    intro g hg hmem
    rw [isH16_iff] at hg
    have := hg.2.2 c hmem
    rw [hc_hex] at this
    exact Bool.noConfusion this
  have hv4 : ∀ g, isIPv4 g = true → c ∉ g := by
    intro g hg hmem
    rw [isIPv4_iff] at hg
    obtain ⟨a, b, d, e, ha, hb, hd, he, rfl⟩ := hg
    have hdec : ∀ x, isDecOctet x = true → c ∉ x := by
      intro x hx hm
      rw [isDecOctet_iff] at hx
      obtain ⟨n, hdn, _⟩ := hx
      rw [decimal_iff] at hdn
      have hdig := hdn.2.1 c hm
      have hhex : isHexDigit c = true :=
        (by decide : ∀ b : Byte, isDigit b = true → isHexDigit b = true) c hdig
      rw [hc_hex] at hhex
      exact Bool.noConfusion hhex
    simp only [List.mem_append, List.mem_singleton] at hmem
    rcases hmem with (((((h1 | h2) | h3) | h4) | h5) | h6) | h7
    · exact hdec a ha h1
    · exact hc_dot h2
    · exact hdec b hb h3
    · exact hc_dot h4
    · exact hdec d hd h5
    · exact hc_dot h6
    · exact hdec e he h7
  have hjoin : ∀ gs : List Bytes, (∀ g ∈ gs, c ∉ g) → c ∉ joinWith [58] gs := by
    intro gs hgs
    induction gs with
    | nil => simp [joinWith]
    | cons g rest ih =>
      cases rest with
      | nil => exact hgs g (by simp)
      | cons g2 rest' =>
        simp only [joinWith, List.mem_append, List.mem_singleton, not_or]
        exact ⟨⟨hgs g (by simp), hc_colon⟩, ih (fun x hx => hgs x (by simp [hx]))⟩
  rw [isIPv6_iff] at hv6
  intro hmem
  rcases hv6 with ⟨hs, hhs, ⟨_, rfl⟩ | ⟨_, v4, hv4', rfl⟩⟩ |
                  ⟨ls, rs, hls, hrs, ⟨_, rfl⟩ | ⟨_, v4, hv4', rfl⟩⟩
  · exact hjoin hs (fun g hg => h16 g (hhs g hg)) hmem
  · apply hjoin (hs ++ [v4]) _ hmem
    intro g hg
    simp only [List.mem_append, List.mem_singleton] at hg
    rcases hg with hg | rfl
    · exact h16 g (hhs g hg)
    · exact hv4 g hv4'
  · simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hmem
    rcases hmem with (h1 | h2 | h3) | h4
    · exact hjoin ls (fun g hg => h16 g (hls g hg)) h1
    · exact hc_colon h2
    · exact hc_colon h3
    · exact hjoin rs (fun g hg => h16 g (hrs g hg)) h4
  · simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hmem
    rcases hmem with (h1 | h2 | h3) | h4
    · exact hjoin ls (fun g hg => h16 g (hls g hg)) h1
    · exact hc_colon h2
    · exact hc_colon h3
    · apply hjoin (rs ++ [v4]) _ h4
      intro g hg
      simp only [List.mem_append, List.mem_singleton] at hg
      rcases hg with hg | rfl
      · exact h16 g (hrs g hg)
      · exact hv4 g hv4'

/-- **RFC 6874 §2 `ZoneID`:** `ZoneID = 1*( unreserved / pct-encoded )`. -/
theorem isZoneId_iff (bs : Bytes) :
    isZoneId bs = true ↔
      bs ≠ [] ∧
      (∀ b ∈ bs, isUnreserved b = true ∨ b = 37) ∧
      validPct bs = true := by
  simp [isZoneId, List.all_eq_true, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, and_assoc]

/-- **RFC 6874 §2 `IPv6addrz`:** `IPv6addrz = IPv6address "%25" ZoneID`. -/
theorem isIPv6addrz_iff (bs : Bytes) :
    isIPv6addrz bs = true ↔
      ∃ addr zone : Bytes,
        isIPv6 addr = true ∧ isZoneId zone = true ∧
        bs = addr ++ [37, 50, 53] ++ zone := by
  unfold isIPv6addrz
  constructor
  · intro h
    have hsplit := take_append_drop_while (p := (· != 37)) bs
    cases hd : bs.dropWhile (· != 37) with
    | nil => rw [hd] at h; simp at h
    | cons a r1 =>
      rw [hd] at h hsplit
      cases r1 with
      | nil =>
        split at h <;> first | (rename_i heq; cases heq) | cases h
      | cons b r2 =>
        cases r2 with
        | nil =>
          split at h <;> first | (rename_i heq; cases heq) | cases h
        | cons c zone =>
          split at h
          · rename_i z heq
            injection heq with ha h1
            injection h1 with hb h2
            injection h2 with hc hz
            subst ha hb hc hz
            simp only [Bool.and_eq_true] at h
            refine ⟨bs.takeWhile (· != 37), zone, h.1, h.2, ?_⟩
            simpa [List.append_assoc] using hsplit.symm
          · cases h
  · rintro ⟨addr, zone, hv6, hz, rfl⟩
    have hno37 : (37 : Byte) ∉ addr := isIPv6_no_byte hv6 (by decide) (by decide) (by decide)
    have hrew : addr ++ [37, 50, 53] ++ zone = addr ++ 37 :: 50 :: 53 :: zone := by
      simp [List.append_assoc]
    rw [hrew]
    have hne37 : ∀ b ∈ addr, (b != 37) = true := fun b hb => by
      simp only [bne_iff_ne, ne_eq]
      intro h; exact hno37 (h ▸ hb)
    have htw : (addr ++ 37 :: 50 :: 53 :: zone).takeWhile (· != 37) = addr :=
      takeWhile_append_stop hne37 (by decide)
    have hdw : (addr ++ 37 :: 50 :: 53 :: zone).dropWhile (· != 37) = 37 :: 50 :: 53 :: zone :=
      dropWhile_append_stop hne37 (by decide)
    simp [htw, hdw, hv6, hz]

/-- **RFC 3986 §3.2.2 + RFC 6874 §2 `IP-literal` (inner content):** `isIPLiteral inner = true`
iff `inner` is an `IPv6address`, an `IPv6addrz` (RFC 6874 §2), or an `IPvFuture`. -/
theorem isIPLiteral_iff (inner : Bytes) :
    isIPLiteral inner = true ↔ isIPv6 inner = true ∨ isIPv6addrz inner = true ∨ isIPvFuture inner = true := by
  simp [isIPLiteral, Bool.or_eq_true, or_assoc]

/-! ## `isHostValue` (RFC 9110 §7.2) -/

private theorem isIPLiteral_no_rbracket {inner : Bytes} (h : isIPLiteral inner = true) :
    (93 : Byte) ∉ inner := by
  rw [isIPLiteral_iff] at h
  rcases h with hv6 | hv6z | hvf
  · exact isIPv6_no_byte hv6 (by decide) (by decide) (by decide)
  · rw [isIPv6addrz_iff] at hv6z
    obtain ⟨addr, zone, hv6, hz, rfl⟩ := hv6z
    rw [isZoneId_iff] at hz
    intro hmem
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hmem
    rcases hmem with (h1 | (h2 | h3 | h4)) | h5
    · exact isIPv6_no_byte hv6 (by decide) (by decide) (by decide) h1
    · exact absurd h2 (by decide)
    · exact absurd h3 (by decide)
    · exact absurd h4 (by decide)
    · rcases hz.2.1 93 h5 with hu | hp
      · exact absurd hu (by decide)
      · exact absurd hp (by decide)
  · rw [isIPvFuture_iff] at hvf
    obtain ⟨v, ver, body, hv, _, hver, _, hbody, rfl⟩ := hvf
    intro hmem
    simp only [List.mem_cons, List.mem_append] at hmem
    rcases hmem with h1 | (h2 | h3) | h4
    · rcases hv with rfl | rfl <;> exact absurd h1 (by decide)
    · exact absurd (hver 93 h2) (by decide)
    · exact absurd h3 (by decide)
    · rcases hbody 93 h4 with h5 | h6 | h7
      · exact absurd h5 (by decide)
      · exact absurd h6 (by decide)
      · exact absurd h7 (by decide)

private theorem isRegName_no_lbracket {host : Bytes} (h : isRegName host = true) :
    (91 : Byte) ∉ host := by
  rw [isRegName_iff] at h
  intro hmem
  rcases h.1 91 hmem with h1 | h2 | h3
  · exact absurd h1 (by decide)
  · exact absurd h2 (by decide)
  · exact absurd h3 (by decide)

private theorem isRegName_no_colon {host : Bytes} (h : isRegName host = true) :
    (58 : Byte) ∉ host := by
  rw [isRegName_iff] at h
  intro hmem
  rcases h.1 58 hmem with h1 | h2 | h3
  · exact absurd h1 (by decide)
  · exact absurd h2 (by decide)
  · exact absurd h3 (by decide)

private theorem isHostValue_not_lbracket {v : Bytes} (hv : v.head? ≠ some 91) :
    isHostValue v =
      (isRegName (v.takeWhile (· != 58)) &&
       (v.dropWhile (· != 58) = [] || ((v.dropWhile (· != 58)).drop 1).all isDigit)) := by
  cases v with
  | nil => rfl
  | cons b rest =>
    have hb : b ≠ 91 := by intro h; subst h; exact hv rfl
    unfold isHostValue
    split
    · rename_i rest' heq; injection heq with h1 _; exact absurd h1 hb
    · rfl

private theorem bne_of_not_mem {a : Byte} {xs : Bytes} (h : a ∉ xs) :
    ∀ b ∈ xs, (b != a) = true := by
  intro b hb
  simp only [bne_iff_ne, ne_eq]
  intro heq; subst heq; exact h hb

/-- **RFC 9110 §7.2 `Host = uri-host [ ":" port ]`:** `isHostValue v = true` iff
`v` is either a bracketed `IP-literal` (`[ IPv6address / IPvFuture ]`) with an
optional `":" *DIGIT` port, or a `reg-name` with an optional `":" *DIGIT` port. -/
theorem isHostValue_iff (v : Bytes) :
    isHostValue v = true ↔
      (∃ inner, isIPLiteral inner = true ∧
        (v = [91] ++ inner ++ [93] ∨
         ∃ port, (∀ b ∈ port, isDigit b = true) ∧ v = [91] ++ inner ++ [93, 58] ++ port)) ∨
      (∃ host, isRegName host = true ∧
        (v = host ∨
         ∃ port, (∀ b ∈ port, isDigit b = true) ∧ v = host ++ [58] ++ port)) := by
  constructor
  · intro h
    cases hv : v with
    | nil =>
      right
      exact ⟨[], by decide, Or.inl rfl⟩
    | cons b rest =>
      rw [hv] at h
      by_cases hb : b = 91
      · subst hb
        simp only [isHostValue] at h
        have hsplit := take_append_drop_while (p := (· != 93)) rest
        cases hd : rest.dropWhile (· != 93) with
        | nil => rw [hd] at h; simp at h
        | cons c after =>
          rw [hd] at h hsplit
          by_cases hc : c = 93
          · subst hc
            simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.all_eq_true] at h
            rcases h with ⟨hlit, hafter⟩
            left
            refine ⟨rest.takeWhile (· != 93), hlit, ?_⟩
            rcases hafter with rfl | ⟨hhead, hdig⟩
            · left; simpa [List.append_assoc] using congrArg (91 :: ·) hsplit.symm
            · cases after with
              | nil => simp at hhead
              | cons colon port =>
                simp only [List.head?, Option.some.injEq] at hhead
                subst hhead
                right
                refine ⟨port, by simpa using hdig, ?_⟩
                simpa [List.append_assoc] using congrArg (91 :: ·) hsplit.symm
          · split at h
            · rename_i after' heq; injection heq with h93 _; exact absurd h93 hc
            · cases h
      · have hnot91 : (b :: rest).head? ≠ some 91 := by simp [hb]
        rw [isHostValue_not_lbracket hnot91] at h
        simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.all_eq_true] at h
        rcases h with ⟨hreg, hport⟩
        have hsplit := take_append_drop_while (p := (· != 58)) (b :: rest)
        right
        refine ⟨(b :: rest).takeWhile (· != 58), hreg, ?_⟩
        cases hd : (b :: rest).dropWhile (· != 58) with
        | nil =>
          rw [hd, List.append_nil] at hsplit
          exact Or.inl hsplit.symm
        | cons c port =>
          have hc : (c != 58) = false := head_dropWhile (p := (· != 58)) (by rw [hd]; rfl)
          have hc58 : c = 58 := by simpa using hc
          subst hc58
          rw [hd] at hport hsplit
          rcases hport with hnil | hdig
          · cases hnil
          · right
            refine ⟨port, by simpa using hdig, ?_⟩
            simpa [List.append_assoc] using hsplit.symm
  · rintro (⟨inner, hlit, rfl | ⟨port, hdig, rfl⟩⟩ | ⟨host, hreg, rfl | ⟨port, hdig, rfl⟩⟩)
    · have hno93 := isIPLiteral_no_rbracket hlit
      have hrew : [91] ++ inner ++ [93] = 91 :: (inner ++ 93 :: []) := by simp
      rw [hrew]
      have htw : (inner ++ 93 :: []).takeWhile (· != 93) = inner :=
        takeWhile_append_stop (bne_of_not_mem hno93) (by decide)
      have hdw : (inner ++ 93 :: []).dropWhile (· != 93) = 93 :: [] :=
        dropWhile_append_stop (bne_of_not_mem hno93) (by decide)
      simp only [isHostValue, hdw, htw, hlit]
      simp
    · have hno93 := isIPLiteral_no_rbracket hlit
      have hrew : [91] ++ inner ++ [93, 58] ++ port = 91 :: (inner ++ 93 :: 58 :: port) := by
        simp [List.append_assoc]
      rw [hrew]
      have htw : (inner ++ 93 :: 58 :: port).takeWhile (· != 93) = inner :=
        takeWhile_append_stop (bne_of_not_mem hno93) (by decide)
      have hdw : (inner ++ 93 :: 58 :: port).dropWhile (· != 93) = 93 :: 58 :: port :=
        dropWhile_append_stop (bne_of_not_mem hno93) (by decide)
      have hdig' : port.all isDigit = true := List.all_eq_true.mpr hdig
      simp only [isHostValue, hdw, htw, hlit]
      simp [hdig']
    · have hno91 := isRegName_no_lbracket hreg
      have hno58 := isRegName_no_colon hreg
      have hhead : v.head? ≠ some 91 := by
        cases hv : v with
        | nil => simp
        | cons c cs =>
          simp only [List.head?, ne_eq, Option.some.injEq]
          intro hc; exact hno91 (by rw [hv, hc]; simp)
      rw [isHostValue_not_lbracket hhead,
          takeWhile_all (bne_of_not_mem hno58),
          dropWhile_all (bne_of_not_mem hno58)]
      simp [hreg]
    · have hno91 := isRegName_no_lbracket hreg
      have hno58 := isRegName_no_colon hreg
      have hrew : host ++ [58] ++ port = host ++ 58 :: port := by simp [List.append_assoc]
      rw [hrew]
      have hhead : (host ++ 58 :: port).head? ≠ some 91 := by
        cases host with
        | nil => simp
        | cons c cs => simp only [List.cons_append, List.head?, ne_eq, Option.some.injEq]; intro hc; exact hno91 (by rw [hc]; simp)
      rw [isHostValue_not_lbracket hhead,
          takeWhile_append_stop (bne_of_not_mem hno58) (by decide),
          dropWhile_append_stop (bne_of_not_mem hno58) (by decide)]
      have hdig' : port.all isDigit = true := List.all_eq_true.mpr hdig
      simp [hreg, hdig']

/-! ## `removeDotSegments` (RFC 3986 §5.2.4) -/

private def dotStep (acc : List Bytes) (s : Bytes) : List Bytes :=
  if s = [46] then acc else if s = [46, 46] then acc.drop 1 else s :: acc

private theorem foldl_dotStep_inv (segs acc : List Bytes)
    (hacc : ∀ s ∈ acc, (47 : Byte) ∉ s ∧ s ≠ [46] ∧ s ≠ [46, 46])
    (hsegs : ∀ s ∈ segs, (47 : Byte) ∉ s) :
    ∀ s ∈ segs.foldl dotStep acc, (47 : Byte) ∉ s ∧ s ≠ [46] ∧ s ≠ [46, 46] := by
  induction segs generalizing acc with
  | nil => exact hacc
  | cons seg rest ih =>
    simp only [List.foldl_cons]
    apply ih (dotStep acc seg)
    · intro s hs
      unfold dotStep at hs
      by_cases h1 : seg = [46]
      · simp only [h1, ↓reduceIte] at hs; exact hacc s hs
      · by_cases h2 : seg = [46, 46]
        · simp only [h2, ↓reduceIte] at hs
          exact hacc s (List.mem_of_mem_drop hs)
        · simp only [h1, h2, ↓reduceIte, List.mem_cons] at hs
          rcases hs with rfl | hs
          · exact ⟨hsegs s (by simp), h1, h2⟩
          · exact hacc s hs
    · intro x hx; exact hsegs x (by simp [hx])

private theorem foldl_dotStep_no_dots (segs acc : List Bytes)
    (hsegs : ∀ s ∈ segs, s ≠ [46] ∧ s ≠ [46, 46]) :
    segs.foldl dotStep acc = segs.reverse ++ acc := by
  induction segs generalizing acc with
  | nil => simp
  | cons seg rest ih =>
    obtain ⟨h1, h2⟩ := hsegs seg (by simp)
    simp only [List.foldl_cons, dotStep, h1, h2, ↓reduceIte]
    rw [ih (seg :: acc) (fun x hx => hsegs x (by simp [hx]))]
    simp [List.reverse_cons, List.append_assoc]

private theorem foldl_dotStep_last_nonDot (segs acc : List Bytes) (last : Bytes)
    (hlast : segs.getLast? = some last) (h1 : last ≠ [46]) (h2 : last ≠ [46, 46]) :
    segs.foldl dotStep acc ≠ [] := by
  have hdeq : segs.dropLast ++ [last] = segs := dropLast_append_of_getLast? hlast
  rw [← hdeq, List.foldl_append]
  simp [dotStep, h1, h2]

private theorem removeDotSegments_segments (p : Bytes) :
    let segs := splitAt 47 (p.drop 1)
    let out := (segs.foldl dotStep []).reverse
    let trailing := segs.getLast?.any (fun s => s = [46] ∨ s = [46, 46])
    let res := out ++ (if trailing then [[]] else [])
    res ≠ [] ∧ (∀ s ∈ res, (47 : Byte) ∉ s ∧ s ≠ [46] ∧ s ≠ [46, 46]) ∧
      removeDotSegments p = 47 :: joinWith [47] res := by
  dsimp only
  have hsegs_ne : splitAt 47 (p.drop 1) ≠ [] := splitAt_ne_nil 47 (p.drop 1)
  have hsegs_no47 : ∀ s ∈ splitAt 47 (p.drop 1), (47 : Byte) ∉ s := splitAt_no_sep 47 (p.drop 1)
  have hout_inv : ∀ s ∈ ((splitAt 47 (p.drop 1)).foldl dotStep []).reverse,
      (47 : Byte) ∉ s ∧ s ≠ [46] ∧ s ≠ [46, 46] := by
    intro s hs
    rw [List.mem_reverse] at hs
    exact foldl_dotStep_inv _ [] (by simp) hsegs_no47 s hs
  refine ⟨?_, ?_, rfl⟩
  · cases hgl : (splitAt 47 (p.drop 1)).getLast? with
    | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) hsegs_ne
    | some last =>
      by_cases hdot : last = [46] ∨ last = [46, 46]
      · simp [hdot]
      · have h1 : last ≠ [46] := fun h => hdot (Or.inl h)
        have h2 : last ≠ [46, 46] := fun h => hdot (Or.inr h)
        have hne_out := foldl_dotStep_last_nonDot (splitAt 47 (p.drop 1)) [] last hgl h1 h2
        simp only [Option.any_some, decide_eq_true_eq, hdot, ↓reduceIte, List.append_nil, ne_eq,
          List.reverse_eq_nil_iff]
        exact hne_out
  · intro s hs
    simp only [List.mem_append] at hs
    rcases hs with hs | hs
    · exact hout_inv s hs
    · split at hs
      · simp only [List.mem_singleton] at hs; subst hs; exact ⟨by simp, by decide, by decide⟩
      · simp at hs

/-- **`removeDotSegments` soundness (RFC 3986 §5.2.4):** the output always
starts with `/` (`0x2F`) and contains neither `.` nor `..` path segments. -/
theorem removeDotSegments_sound (p : Bytes) :
    (removeDotSegments p).head? = some 47 ∧
    ∀ s ∈ splitAt 47 ((removeDotSegments p).drop 1), s ≠ [46] ∧ s ≠ [46, 46] := by
  obtain ⟨hne, hinv, heq⟩ := removeDotSegments_segments p
  rw [heq]
  refine ⟨rfl, ?_⟩
  simp only [List.drop_succ_cons, List.drop_zero]
  rw [splitAt_joinWith hne (fun s hs => (hinv s hs).1)]
  intro s hs
  exact (hinv s hs).2

/-- **`removeDotSegments` idempotence:** applying `removeDotSegments` twice
yields the same path as applying it once. -/
theorem removeDotSegments_idempotent (p : Bytes) :
    removeDotSegments (removeDotSegments p) = removeDotSegments p := by
  obtain ⟨hne, hinv, heq⟩ := removeDotSegments_segments p
  let res := ((splitAt 47 (p.drop 1)).foldl dotStep []).reverse ++
    (if (splitAt 47 (p.drop 1)).getLast?.any (fun s => s = [46] ∨ s = [46, 46]) then [[]] else [])
  have hne' : res ≠ [] := hne
  have hinv' : ∀ s ∈ res, (47 : Byte) ∉ s ∧ s ≠ [46] ∧ s ≠ [46, 46] := hinv
  have heq' : removeDotSegments p = 47 :: joinWith [47] res := heq
  rw [heq']
  unfold removeDotSegments
  simp only [List.drop_succ_cons, List.drop_zero]
  rw [splitAt_joinWith hne' (fun s hs => (hinv' s hs).1)]
  have hfold : res.foldl (fun acc s => if s = [46] then acc else if s = [46, 46] then acc.drop 1 else s :: acc) [] =
      res.reverse := by
    have h := foldl_dotStep_no_dots res [] (fun s hs => (hinv' s hs).2)
    rw [List.append_nil] at h
    exact h
  have htrail : res.getLast?.any (fun s => s = [46] ∨ s = [46, 46]) = false := by
    cases hgl : res.getLast? with
    | none => rfl
    | some last =>
      have hmem : last ∈ res := List.mem_of_getLast? hgl
      obtain ⟨_, h1, h2⟩ := hinv' last hmem
      simp [h1, h2]
  rw [hfold, htrail]
  simp

/-! ## `autocorrect` (RFC 9112 §3.2) -/

private theorem hexUpper_isHex {n : Nat} (hn : n < 16) : isHex (autocorrect.hexUpper n) = true := by
  have : ∀ k < 16, isHex (autocorrect.hexUpper k) = true := by decide
  exact this n hn

private theorem isHex_isPcharByte {b : Byte} (h : isHex b = true) : isPcharByte b = true := by
  revert h; revert b; decide

private theorem isPcharByte_target_ne35 {b : Byte}
    (h : (isPcharByte b || b == 47 || b == 63) = true) : b ≠ 35 := by
  revert h; revert b; decide

private theorem isPcharByte_37 : isPcharByte 37 = true := by decide

private theorem autocorrect_pass_ne37 {b : Byte}
    (h : ((isPcharByte b && b != 37) || b == 47 || b == 63) = true) : b ≠ 37 := by
  revert h; revert b; decide

private theorem autocorrect_pass_ok {b : Byte}
    (h : ((isPcharByte b && b != 37) || b == 47 || b == 63) = true) :
    (isPcharByte b || b == 47 || b == 63) = true := by
  revert h; revert b; decide

private theorem encode_props (b : Byte) :
    validPct (autocorrect.encode b) = true ∧
    ∀ x ∈ autocorrect.encode b, (isPcharByte x || x == 47 || x == 63) = true := by
  have hdiv : b.toNat / 16 < 16 := by have := UInt8.toNat_lt b; omega
  have hmod : b.toNat % 16 < 16 := Nat.mod_lt _ (by omega)
  have hh1 : isHex (autocorrect.hexUpper (b.toNat / 16)) = true := hexUpper_isHex hdiv
  have hh2 : isHex (autocorrect.hexUpper (b.toNat % 16)) = true := hexUpper_isHex hmod
  refine ⟨by simp [autocorrect.encode, validPct, hh1, hh2], ?_⟩
  intro x hx
  simp only [autocorrect.encode, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl
  · simp [isPcharByte_37]
  · simp [isHex_isPcharByte hh1]
  · simp [isHex_isPcharByte hh2]

private theorem validPct_encode_append (b : Byte) (rest : Bytes) (hrest : validPct rest = true) :
    validPct (autocorrect.encode b ++ rest) = true := by
  have hdiv : b.toNat / 16 < 16 := by have := UInt8.toNat_lt b; omega
  have hmod : b.toNat % 16 < 16 := Nat.mod_lt _ (by omega)
  have hh1 : isHex (autocorrect.hexUpper (b.toNat / 16)) = true := hexUpper_isHex hdiv
  have hh2 : isHex (autocorrect.hexUpper (b.toNat % 16)) = true := hexUpper_isHex hmod
  simp [autocorrect.encode, validPct, hh1, hh2, hrest]

private theorem autocorrect_go_step (b : Byte) (rest : Bytes)
    (h : b ≠ 37 ∨ rest.length < 2) :
    autocorrect.go (b :: rest) =
      if ((isPcharByte b && b != 37) || b == 47 || b == 63) = true then b :: autocorrect.go rest
      else autocorrect.encode b ++ autocorrect.go rest := by
  cases rest with
  | nil => simp [autocorrect.go]
  | cons x r =>
    cases r with
    | nil => simp [autocorrect.go]
    | cons y r' =>
      have hb : b ≠ 37 := by
        rcases h with hb | hlt
        · exact hb
        · simp at hlt; omega
      conv => lhs; unfold autocorrect.go
      split
      · rename_i heq; cases heq
      · rename_i _ _ _ heq; injection heq with h1 _; exact absurd h1 hb
      · rename_i b' rest' _ heq
        injection heq with hb' hr'
        subst hb' hr'
        rfl

private theorem autocorrect_go_sound (n : Nat) : ∀ (xs : Bytes), xs.length ≤ n →
    validPct (autocorrect.go xs) = true ∧
    ∀ b ∈ autocorrect.go xs, (isPcharByte b || b == 47 || b == 63) = true := by
  induction n with
  | zero =>
    intro xs hxs
    have : xs = [] := List.eq_nil_of_length_eq_zero (Nat.le_zero.mp hxs)
    subst this
    simp [autocorrect.go, validPct]
  | succ n ih =>
    intro xs hxs
    cases xs with
    | nil => simp [autocorrect.go, validPct]
    | cons b rest =>
      by_cases htri : ∃ h1 h2 r, b = 37 ∧ rest = h1 :: h2 :: r
      · rcases htri with ⟨h1, h2, r, rfl, rfl⟩
        simp only [autocorrect.go]
        by_cases hh : (isHex h1 && isHex h2) = true
        · simp only [hh, ↓reduceIte]
          simp only [Bool.and_eq_true] at hh
          obtain ⟨hvp, hall⟩ := ih r (by simp at hxs; omega)
          refine ⟨by simp [validPct, hh.1, hh.2, hvp], ?_⟩
          intro x hx
          simp only [List.mem_cons] at hx
          rcases hx with rfl | rfl | rfl | hx
          · simp [isPcharByte_37]
          · simp [isHex_isPcharByte hh.1]
          · simp [isHex_isPcharByte hh.2]
          · exact hall x hx
        · have hh' : (isHex h1 && isHex h2) = false := by cases h' : (isHex h1 && isHex h2) <;> simp_all
          simp only [hh', Bool.false_eq_true, ↓reduceIte]
          obtain ⟨hvp, hall⟩ := ih (h1 :: h2 :: r) (by simp at hxs; omega)
          refine ⟨validPct_encode_append 37 _ hvp, ?_⟩
          intro x hx
          simp only [List.mem_append] at hx
          rcases hx with hx | hx
          · exact (encode_props 37).2 x hx
          · exact hall x hx
      · have hcond : b ≠ 37 ∨ rest.length < 2 := by
          by_cases hb : b = 37
          · right
            cases rest with
            | nil => simp
            | cons x r =>
              cases r with
              | nil => simp
              | cons y r' => exact absurd ⟨x, y, r', hb, rfl⟩ htri
          · exact Or.inl hb
        rw [autocorrect_go_step b rest hcond]
        obtain ⟨hvp, hall⟩ := ih rest (by simp at hxs; omega)
        by_cases hok : ((isPcharByte b && b != 37) || b == 47 || b == 63) = true
        · simp only [hok, ↓reduceIte]
          have hb_ne37 := autocorrect_pass_ne37 hok
          have hb_ok := autocorrect_pass_ok hok
          refine ⟨by rw [validPct_cons]; simp [hb_ne37, hvp], ?_⟩
          intro x hx
          simp only [List.mem_cons] at hx
          rcases hx with rfl | hx
          · exact hb_ok
          · exact hall x hx
        · have hok' : ((isPcharByte b && b != 37) || b == 47 || b == 63) = false := by
            cases h' : ((isPcharByte b && b != 37) || b == 47 || b == 63) <;> simp_all
          simp only [hok', Bool.false_eq_true, ↓reduceIte]
          refine ⟨validPct_encode_append b _ hvp, ?_⟩
          intro x hx
          simp only [List.mem_append] at hx
          rcases hx with hx | hx
          · exact (encode_props b).2 x hx
          · exact hall x hx

/-- **Soundness of `autocorrect` (RFC 9112 §3.2):** `autocorrect t` contains no
`#` (`0x23`), satisfies `validPct`, and every octet is a valid origin-form
target octet (`isPcharByte b || b == 47 || b == 63`). -/
theorem autocorrect_sound (t : Bytes) :
    (35 : Byte) ∉ autocorrect t ∧
    validPct (autocorrect t) = true ∧
    ∀ b ∈ autocorrect t, (isPcharByte b || b == 47 || b == 63) = true := by
  unfold autocorrect
  obtain ⟨hvp, hall⟩ := autocorrect_go_sound (t.takeWhile (· != 35)).length _ (Nat.le_refl _)
  refine ⟨?_, hvp, hall⟩
  intro h35
  exact isPcharByte_target_ne35 (hall 35 h35) rfl

private theorem mem_of_mem_takeWhile {p : Byte → Bool} {a : Byte} {xs : Bytes}
    (h : a ∈ xs.takeWhile p) : a ∈ xs := by
  induction xs with
  | nil => simp at h
  | cons b rest ih =>
    simp only [List.takeWhile] at h
    split at h
    · simp only [List.mem_cons] at h ⊢
      exact h.imp id ih
    · simp at h

private theorem mem_takeWhile_ne {a : Byte} {xs : Bytes} :
    a ∉ xs.takeWhile (· != a) := by
  induction xs with
  | nil => simp
  | cons b rest ih =>
    simp only [List.takeWhile]
    by_cases h : (b != a) = true
    · simp only [h, List.mem_cons, not_or]
      exact ⟨fun heq => by subst heq; simp at h, ih⟩
    · simp [h]

private theorem head?_takeWhile_of_head? {p : Byte → Bool} {a : Byte} {xs : Bytes}
    (hh : xs.head? = some a) (hp : p a = true) :
    (xs.takeWhile p).head? = some a := by
  cases xs with
  | nil => simp at hh
  | cons b rest =>
    simp only [List.head?_cons, Option.some.injEq] at hh
    subst hh
    simp [List.takeWhile, hp]

/-- **Structural soundness of `originalPath` (Rack SPEC `PATH_INFO` / `Rack::Lint`):**
`originalPath t` always starts with `/` (`0x2F`) and contains neither `#` (`0x23`)
nor `?` (`0x3F`). -/
theorem originalPath_sound (t : Bytes) :
    (originalPath t).head? = some 47 ∧ (35 : Byte) ∉ originalPath t ∧ (63 : Byte) ∉ originalPath t := by
  unfold originalPath
  split
  · rename_i h47
    have h1 : (t.takeWhile (· != 35)).head? = some 47 := head?_takeWhile_of_head? h47 (by decide)
    have h2 : ((t.takeWhile (· != 35)).takeWhile (· != 63)).head? = some 47 :=
      head?_takeWhile_of_head? h1 (by decide)
    refine ⟨h2, ?_, mem_takeWhile_ne⟩
    intro h35
    exact mem_takeWhile_ne (mem_of_mem_takeWhile h35)
  · split
    · rename_i rest _
      dsimp only
      split
      · rename_i hp47
        refine ⟨hp47, ?_, mem_takeWhile_ne⟩
        intro h35
        exact mem_takeWhile_ne (mem_of_mem_takeWhile h35)
      · decide
    · decide

/-! ## HTTP-version, Host port, and authorityPort sub-parsers -/

/-- **Exact equivalence of `isHttpVersion` to RFC 9112 §2.3
`HTTP-version = %s"HTTP" "/" DIGIT "." DIGIT`:** case-sensitive `"HTTP/"`
followed by a single major `DIGIT`, `"."`, and a single minor `DIGIT`. -/
theorem isHttpVersion_iff (v : Bytes) :
    isHttpVersion v = true ↔
      ∃ mj mn : Byte, isDigit mj = true ∧ isDigit mn = true ∧
        v = [72, 84, 84, 80, 47, mj, 46, mn] := by
  constructor
  · intro hv
    unfold isHttpVersion at hv
    split at hv
    · rename_i mj mn
      simp only [Bool.and_eq_true] at hv
      exact ⟨mj, mn, hv.1, hv.2, rfl⟩
    · simp at hv
  · rintro ⟨mj, mn, hmj, hmn, rfl⟩
    simp [isHttpVersion, hmj, hmn]

/-- **Non-digit Host port rejection (RFC 9110 §7.2, RFC 3986 §3.2.3):**
any port component in a valid `Host` value consists exclusively of `DIGIT`
octets (`port = *DIGIT`). -/
theorem isHostValue_port_digits {v : Bytes} (hv : isHostValue v = true) :
    (∀ inner port, v = 91 :: inner ++ 93 :: 58 :: port → (93 : Byte) ∉ inner →
      ∀ b ∈ port, isDigit b = true) ∧
    (∀ host port, v = host ++ 58 :: port → v.head? ≠ some 91 → (58 : Byte) ∉ host →
      ∀ b ∈ port, isDigit b = true) := by
  constructor
  · intro inner port heq hno93 b hb
    subst heq
    unfold isHostValue at hv
    simp only [List.cons_append] at hv
    have h93 : ∀ x ∈ inner, (x != 93) = true := fun x hx => by
      simp only [bne_iff_ne, ne_eq]; intro h; subst h; exact hno93 hx
    rw [List.dropWhile_append_of_pos h93] at hv
    simp only [List.dropWhile_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
      Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.head?_cons,
      List.drop_succ_cons, List.drop_zero, List.all_eq_true] at hv
    rcases hv.2 with hnil | ⟨_, hdig⟩
    · cases hnil
    · exact hdig b hb
  · intro host port heq hne91 hno58 b hb
    rw [isHostValue_not_lbracket hne91] at hv
    rw [heq] at hv
    have h58 : ∀ x ∈ host, (x != 58) = true := fun x hx => by
      simp only [bne_iff_ne, ne_eq]; intro h; subst h; exact hno58 hx
    rw [List.dropWhile_append_of_pos h58] at hv
    simp only [List.dropWhile_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
      Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, List.drop_succ_cons,
      List.drop_zero, List.all_eq_true] at hv
    rcases hv.2 with hnil | hdig
    · cases hnil
    · exact hdig b hb

/-- **`authorityPort` soundness:** whenever `authorityPort` extracts a port
from an authority, the port is non-empty and consists exclusively of `DIGIT`
octets. -/
theorem authorityPort_digits {authority port : Bytes}
    (h : authorityPort authority = some port) :
    port ≠ [] ∧ ∀ b ∈ port, isDigit b = true := by
  unfold authorityPort at h
  dsimp +zetaHave only at h
  generalize hrest : (if authority.head? = some 91 then
      match authority.dropWhile (· != 93) with
      | 93 :: 58 :: p => p
      | _ => []
    else
      match authority.dropWhile (· != 58) with
      | 58 :: p => p
      | _ => []) = rest at h
  split at h
  · rename_i hcond
    injection h with hp
    subst hp
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hcond
    exact hcond
  · cases h

end RackProof.Rack
