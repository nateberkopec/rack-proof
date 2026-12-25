import RackProof.Rack.Response
import RackProof.Proofs.Grammar
import RackProof.Proofs.Head
import RackProof.Proofs.Subparsers

/-!
# Response parsing and response rules

Machine-checked properties of:

* `parseStatusLine` — strict soundness, strict completeness, and status code range (`< 1000`).
* `readHead` — input bounds, stability under trailing bytes, and completeness for strict heads.
* `readChunks` — stability when well-formed, and completeness for strictly encoded chunked bodies.
* `responseFor` — removal of hop-by-hop, `x-cgi-*`, and `rack.*` headers, and
  disjointness of expected and forbidden headers.
* `imfFixdate` & `strictMediaType` — soundness of date and media-type parsers.
* `judgeResponse` — incomplete head reporting, registry completeness
  (`responseRules` ⊆ `Req.all`), and realizability (`canonical200` and
  `canonical204` produce zero violations).
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP

/-! ## `parseStatusLine` -/

private theorem digitsValue_three (a b c : Byte) :
    digitsValue [a, b, c] = (a - 48).toNat * 100 + (b - 48).toNat * 10 + (c - 48).toNat := by
  simp only [digitsValue, List.foldl_cons, List.foldl_nil, Nat.zero_mul, Nat.zero_add]
  omega

private theorem sub_48_toNat_lt_10 {d : Byte} (h : isDigit d = true) : (d - 48).toNat < 10 := by
  revert h; revert d; decide

private theorem sub_48_toNat_eq {d : Byte} (h : isDigit d = true) : (d - 48).toNat = d.toNat - 48 := by
  revert h; revert d; decide

/-- **Status-line strict soundness:** if `parseStatusLine` accepts a line as
strict, it has the exact RFC 9112 §4 form `HTTP/DIGIT.DIGIT SP 3DIGIT SP
reason-phrase`. -/
theorem parseStatusLine_strict_sound {l : Bytes} {sl : StatusLine}
    (h : parseStatusLine l = some sl) (hs : sl.strict = true) :
    ∃ ma mi a b c reason,
      isDigit ma = true ∧ isDigit mi = true ∧ isDigit a = true ∧ isDigit b = true ∧ isDigit c = true ∧
      (∀ x ∈ reason, isReasonByte x = true) ∧
      l = [72, 84, 84, 80, 47, ma, 46, mi, 32, a, b, c, 32] ++ reason ∧
      sl.version = [72, 84, 84, 80, 47, ma, 46, mi] ∧
      sl.status = (a.toNat - 48) * 100 + (b.toNat - 48) * 10 + (c.toNat - 48) := by
  unfold parseStatusLine at h
  split at h
  · rename_i ma mi a b c rest
    split at h
    · rename_i hdigs
      injection h with heq
      subst heq
      simp only [Bool.and_eq_true] at hdigs
      rcases hdigs with ⟨⟨⟨⟨hma, hmi⟩, ha⟩, hb⟩, hc⟩
      cases rest with
      | nil => simp at hs
      | cons sp reason =>
        by_cases hsp : sp = 32
        · subst hsp
          simp only [List.all_eq_true] at hs
          refine ⟨ma, mi, a, b, c, reason, hma, hmi, ha, hb, hc, hs, rfl, rfl, ?_⟩
          rw [digitsValue_three, sub_48_toNat_eq ha, sub_48_toNat_eq hb, sub_48_toNat_eq hc]
        · dsimp only at hs
          split at hs
          · rename_i r heq; injection heq with h1 _; exact absurd h1 hsp
          · simp at hs
    · simp at h
  · dsimp only at h
    split at h
    · injection h with heq
      subst heq
      simp at hs
    · simp at h

/-- **Status-line strict completeness:** every RFC 9112 §4 strict status line is
accepted with `strict = true` and its exact version and status code. -/
theorem parseStatusLine_strict_complete {ma mi a b c : Byte} {reason : Bytes}
    (hma : isDigit ma = true) (hmi : isDigit mi = true)
    (ha : isDigit a = true) (hb : isDigit b = true) (hc : isDigit c = true)
    (hreason : ∀ x ∈ reason, isReasonByte x = true) :
    parseStatusLine ([72, 84, 84, 80, 47, ma, 46, mi, 32, a, b, c, 32] ++ reason) =
      some { version := [72, 84, 84, 80, 47, ma, 46, mi],
             status := (a.toNat - 48) * 100 + (b.toNat - 48) * 10 + (c.toNat - 48),
             strict := true } := by
  simp only [List.cons_append, List.nil_append, parseStatusLine, hma, hmi, ha, hb, hc,
    Bool.and_self, ↓reduceIte]
  have hr : reason.all isReasonByte = true := List.all_eq_true.mpr hreason
  rw [hr, digitsValue_three, sub_48_toNat_eq ha, sub_48_toNat_eq hb, sub_48_toNat_eq hc]

/-- Any parsed status code is strictly less than 1000. -/
theorem parseStatusLine_status_lt {l : Bytes} {sl : StatusLine}
    (h : parseStatusLine l = some sl) : sl.status < 1000 := by
  unfold parseStatusLine at h
  split at h
  · rename_i ma mi a b c rest
    split at h
    · rename_i hdigs
      injection h with heq
      subst heq
      simp only [Bool.and_eq_true] at hdigs
      rcases hdigs with ⟨⟨⟨⟨_, _⟩, ha⟩, hb⟩, hc⟩
      rw [digitsValue_three]
      dsimp only
      have := sub_48_toNat_lt_10 ha
      have := sub_48_toNat_lt_10 hb
      have := sub_48_toNat_lt_10 hc
      omega
    · simp at h
  · dsimp only at h
    split at h
    · rename_i hlen
      injection h with heq
      subst heq
      generalize hcode : (((l.dropWhile (· ≠ 32)).dropWhile (· = 32)).takeWhile isDigit) = code at hlen ⊢
      have hall : ∀ x ∈ code, isDigit x = true := by
        intro x hx; rw [← hcode] at hx; exact mem_takeWhile hx
      cases code with
      | nil => simp at hlen
      | cons a r1 =>
        cases r1 with
        | nil => simp at hlen
        | cons b r2 =>
          cases r2 with
          | nil => simp at hlen
          | cons c r3 =>
            cases r3 with
            | cons _ _ => simp at hlen
            | nil =>
              rw [digitsValue_three]
              dsimp only
              have := sub_48_toNat_lt_10 (hall a (by simp))
              have := sub_48_toNat_lt_10 (hall b (by simp))
              have := sub_48_toNat_lt_10 (hall c (by simp))
              omega
    · simp at h

/-! ## `headLines` and `readHead` -/

private theorem findIdx?_append_of_some {α : Type} {p : α → Bool} {a b : List α} {i : Nat}
    (h : a.findIdx? p = some i) : (a ++ b).findIdx? p = some i ∧ i < a.length := by
  induction a generalizing i with
  | nil => simp at h
  | cons x a ih =>
    simp only [List.findIdx?_cons] at h
    cases hpx : p x
    · simp only [hpx, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : a.findIdx? p with
      | none => simp [hf] at h
      | some j =>
        simp only [hf, Option.map_some, Option.some.injEq] at h
        subst h
        obtain ⟨h1, h2⟩ := ih hf
        simp only [List.cons_append, List.findIdx?_cons, hpx, Bool.false_eq_true, ↓reduceIte,
          h1, Option.map_some, List.length_cons]
        exact ⟨trivial, by omega⟩
    · simp only [hpx, ↓reduceIte, Option.some.injEq] at h
      subst h
      simp [List.findIdx?_cons, hpx]

private theorem findIdx?_append_stop {α : Type} {p : α → Bool} {a b : List α} {x : α}
    (ha : ∀ y ∈ a, p y = false) (hx : p x = true) :
    (a ++ x :: b).findIdx? p = some a.length := by
  induction a with
  | nil => simp [List.findIdx?_cons, hx]
  | cons y a ih =>
    have hy : p y = false := ha y (by simp)
    simp only [List.cons_append, List.findIdx?_cons, hy]
    rw [ih (fun z hz => ha z (by simp [hz]))]
    simp

theorem headLines_stable {fuel fuel' : Nat} {bs rest ext : Bytes} {acc lines : List RLine}
    (h : headLines fuel bs acc = some (lines, rest)) (hle : fuel ≤ fuel') :
    headLines fuel' (bs ++ ext) acc = some (lines, rest ++ ext) ∧ rest.length < bs.length := by
  induction fuel generalizing fuel' bs acc with
  | zero => simp [headLines] at h
  | succ f ih =>
    cases fuel' with
    | zero => omega
    | succ f' =>
      unfold headLines at h ⊢
      cases hf : bs.findIdx? (· = 10) with
      | none => simp [hf] at h
      | some i =>
        rw [hf] at h
        obtain ⟨hf', hi⟩ := findIdx?_append_of_some (b := ext) hf
        rw [hf']
        have htake : (bs ++ ext).take i = bs.take i := List.take_append_of_le_length (by omega)
        have hdrop : (bs ++ ext).drop (i + 1) = bs.drop (i + 1) ++ ext :=
          List.drop_append_of_le_length (by omega)
        dsimp only at h ⊢
        rw [htake, hdrop]
        generalize hline : (if (bs.take i).getLast? = some 13 then ((bs.take i).dropLast, false) else (bs.take i, true)) = line at h ⊢
        by_cases hempty : line.1 = []
        · simp only [hempty, ↓reduceIte] at h ⊢
          injection h with hp
          obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
          have : (bs.drop (i + 1)).length = bs.length - (i + 1) := List.length_drop
          exact ⟨rfl, by omega⟩
        · simp only [hempty, ↓reduceIte] at h ⊢
          obtain ⟨hrec, hlt⟩ := ih (fuel' := f') h (by omega)
          refine ⟨hrec, ?_⟩
          simp only [List.length_drop] at hlt
          omega

/-- **Response head bounds:** a recognized response head occupies at least one
octet and lies within the input. -/
theorem readHead_within_input {bs : Bytes} {w : Written} (h : readHead bs = some w) :
    0 < w.headLength ∧ w.headLength ≤ bs.length := by
  unfold readHead at h
  cases hh : headLines (bs.length + 1) bs [] with
  | none => simp [hh] at h
  | some p =>
    rcases p with ⟨lines, rest⟩
    rw [hh] at h
    cases lines with
    | nil => simp at h
    | cons first more =>
      rcases first with ⟨l, bare⟩
      simp only [Option.some.injEq] at h
      subst h
      have ⟨_, hlt⟩ := headLines_stable (ext := []) hh (Nat.le_refl _)
      dsimp only
      omega

/-- **Response head stability:** once `readHead` recognizes a complete response
head, appending trailing octets (content or subsequent responses) never changes
the parsed head or its length. -/
theorem readHead_stable {bs ext : Bytes} {w : Written} (h : readHead bs = some w) :
    readHead (bs ++ ext) = some w := by
  unfold readHead at h ⊢
  cases hh : headLines (bs.length + 1) bs [] with
  | none => simp [hh] at h
  | some p =>
    rcases p with ⟨lines, rest⟩
    rw [hh] at h
    have hle : bs.length + 1 ≤ (bs ++ ext).length + 1 := by simp
    have ⟨hh', hlt⟩ := headLines_stable (ext := ext) hh hle
    rw [hh']
    cases lines with
    | nil => simp at h
    | cons first more =>
      rcases first with ⟨l, bare⟩
      simp only [Option.some.injEq] at h ⊢
      rw [← h]
      congr 1
      simp only [List.length_append]
      omega

private theorem isLineByte_ne_10 {b : Byte} (h : isLineByte b = true) : b ≠ 10 := by
  revert h; revert b; decide

private theorem isLineByte_ne_13 {b : Byte} (h : isLineByte b = true) : b ≠ 13 := by
  revert h; revert b; decide

private theorem isTchar_ne_58 {b : Byte} (h : isTchar b = true) : b ≠ 58 := by
  revert h; revert b; decide

private theorem isTchar_not_OWS {b : Byte} (h : isTchar b = true) : isOWS b = false := by
  revert h; revert b; decide

private theorem splitField_complete {n v : Bytes} (hne : n ≠ [])
    (hn : ∀ b ∈ n, isTchar b = true) (hv : ∀ b ∈ v, isFieldByte b = true) (bare : Bool) :
    splitField (n ++ [58] ++ v) bare =
      some { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := bare } := by
  have heq : n ++ [58] ++ v = n ++ 58 :: v := by simp [List.append_assoc]
  rw [heq]
  unfold splitField
  have htw : (n ++ 58 :: v).takeWhile (· ≠ 58) = n :=
    takeWhile_append_stop (fun b hb => by simp [isTchar_ne_58 (hn b hb)]) (by decide)
  have hdw : (n ++ 58 :: v).dropWhile (· ≠ 58) = 58 :: v :=
    dropWhile_append_stop (fun b hb => by simp [isTchar_ne_58 (hn b hb)]) (by decide)
  rw [htw, hdw]
  have hall_n : n.all isTchar = true := List.all_eq_true.mpr hn
  have hall_v : v.all isFieldByte = true := List.all_eq_true.mpr hv
  simp [hne, hall_n, hall_v]

private theorem headLines_crlf_line {fuel : Nat} {l rest : Bytes} {acc : List RLine}
    (hne : l ≠ []) (hl : ∀ b ∈ l, isLineByte b = true) :
    headLines (fuel + 1) (l ++ [13, 10] ++ rest) acc = headLines fuel rest ((l, false) :: acc) := by
  have heq : l ++ [13, 10] ++ rest = (l ++ [13]) ++ 10 :: rest := by simp [List.append_assoc]
  rw [heq]
  have hno10 : ∀ b ∈ l ++ [13], Decidable.decide (b = 10) = false := by
    intro b hb
    simp only [List.mem_append, List.mem_singleton] at hb
    rcases hb with hb | rfl
    · simp [isLineByte_ne_10 (hl b hb)]
    · decide
  have hf := findIdx?_append_stop (p := fun b => Decidable.decide (b = 10)) (a := l ++ [13]) (x := 10) (b := rest)
    hno10 (by decide)
  rw [headLines.eq_2, hf]
  have htake : ((l ++ [13]) ++ 10 :: rest).take (l ++ [13]).length = l ++ [13] := by
    rw [List.take_left]
  have hdrop : ((l ++ [13]) ++ 10 :: rest).drop ((l ++ [13]).length + 1) = rest := by
    have h1 : (l ++ [13]) ++ 10 :: rest = ((l ++ [13]) ++ [10]) ++ rest := by simp [List.append_assoc]
    rw [h1]
    have hlen : ((l ++ [13]) ++ [10]).length = (l ++ [13]).length + 1 := by simp
    rw [← hlen, List.drop_left]
  dsimp only
  rw [htake, hdrop]
  have hgl : (l ++ [13]).getLast? = some 13 := by simp
  have hdl : (l ++ [13]).dropLast = l := by simp
  rw [hgl, hdl]
  simp [hne]

private theorem headLines_empty_crlf {fuel : Nat} {rest : Bytes} {acc : List RLine} :
    headLines (fuel + 1) ([13, 10] ++ rest) acc = some ((([], false) :: acc).reverse, rest) := by
  have hf : ([13, 10] ++ rest).findIdx? (· = 10) = some 1 := by
    simp [List.findIdx?_cons]
  unfold headLines
  rw [hf]
  simp

private theorem headLines_crlf_lines {fuel : Nat} {ls : List Bytes} {rest : Bytes} {acc : List RLine}
    (hfuel : ls.length + 1 ≤ fuel)
    (hls : ∀ l ∈ ls, l ≠ [] ∧ ∀ b ∈ l, isLineByte b = true) :
    headLines fuel ((ls.flatMap (· ++ [13, 10])) ++ [13, 10] ++ rest) acc =
      some ((acc.reverse ++ ls.map (·, false) ++ [([], false)]), rest) := by
  induction ls generalizing fuel acc with
  | nil =>
    cases fuel with
    | zero => simp at hfuel
    | succ f =>
      simp only [List.flatMap_nil, List.nil_append, List.map_nil, List.append_nil]
      rw [headLines_empty_crlf]
      simp
  | cons l ls ih =>
    cases fuel with
    | zero => simp at hfuel
    | succ f =>
      have hl := hls l (by simp)
      have hrew : ((l :: ls).flatMap (· ++ [13, 10])) ++ [13, 10] ++ rest =
          l ++ [13, 10] ++ (ls.flatMap (· ++ [13, 10]) ++ [13, 10] ++ rest) := by
        simp [List.append_assoc]
      rw [hrew, headLines_crlf_line hl.1 hl.2]
      have hrec := ih (fuel := f) (acc := (l, false) :: acc) (by simp at hfuel; omega)
        (fun x hx => hls x (by simp [hx]))
      simpa [List.append_assoc] using hrec

/-- **Response head completeness:** every well-formed CRLF-framed response head
followed by arbitrary trailing octets is recognized with exact `headLength`,
`bareLF = false`, `badLines = []`, and exact parsed fields. -/
theorem readHead_complete {statusLine rest : Bytes} {fs : List (Bytes × Bytes)}
    (hs_ne : statusLine ≠ []) (hs_lb : ∀ b ∈ statusLine, isLineByte b = true)
    (hfs : ∀ p ∈ fs, p.1 ≠ [] ∧ (∀ b ∈ p.1, isTchar b = true) ∧ (∀ b ∈ p.2, isFieldByte b = true)) :
    let wire := statusLine ++ [13, 10] ++ (fs.flatMap fun (n, v) => n ++ [58] ++ v ++ [13, 10]) ++ [13, 10]
    readHead (wire ++ rest) = some {
      line := parseStatusLine statusLine
      fields := fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }
      badLines := []
      bareLF := false
      headLength := wire.length } := by
  intro wire
  let fieldRaw : List Bytes := fs.map fun (n, v) => n ++ [58] ++ v
  let allLines : List Bytes := statusLine :: fieldRaw
  have hall_flat : allLines.flatMap (· ++ [13, 10]) ++ [13, 10] = wire := by
    have hmap : fieldRaw.flatMap (· ++ [13, 10]) = fs.flatMap fun (n, v) => n ++ [58] ++ v ++ [13, 10] := by
      clear hfs
      induction fs with
      | nil => rfl
      | cons p fs ih =>
        rcases p with ⟨n, v⟩
        simp only [fieldRaw, List.map_cons, List.flatMap_cons, List.append_assoc] at ih ⊢
        rw [ih]
    simp [allLines, wire, hmap, List.append_assoc]
  have hall_wf : ∀ l ∈ allLines, l ≠ [] ∧ ∀ b ∈ l, isLineByte b = true := by
    intro l hl
    simp only [allLines, List.mem_cons] at hl
    rcases hl with rfl | hl
    · exact ⟨hs_ne, hs_lb⟩
    · simp only [fieldRaw, List.mem_map] at hl
      obtain ⟨⟨n, v⟩, hp, rfl⟩ := hl
      obtain ⟨hne, hn, hv⟩ := hfs (n, v) hp
      refine ⟨by simp [hne], ?_⟩
      intro b hb
      simp only [List.mem_append, List.mem_singleton] at hb
      rcases hb with (hb | rfl) | hb
      · exact isTchar_lineByte (hn b hb)
      · decide
      · exact isFieldByte_lineByte (hv b hb)
  have hlen_le : allLines.length + 1 ≤ (wire ++ rest).length + 1 := by
    have h1 : ∀ ls : List Bytes, ls.length ≤ (ls.flatMap (· ++ [13, 10])).length := by
      intro ls; induction ls with
      | nil => simp
      | cons _ _ ih => simp only [List.flatMap_cons, List.length_append, List.length_cons]; omega
    have h2 := h1 allLines
    have h3 : wire.length = (allLines.flatMap (· ++ [13, 10])).length + 2 := by
      rw [← hall_flat]; simp
    simp only [List.length_append]
    omega
  have hhl : headLines ((wire ++ rest).length + 1) (wire ++ rest) [] =
      some ((statusLine, false) :: (fieldRaw.map (·, false) ++ [([], false)]), rest) := by
    have h := headLines_crlf_lines (ls := allLines) (rest := rest) (acc := []) hlen_le hall_wf
    rw [hall_flat] at h
    simpa [allLines] using h
  unfold readHead
  rw [hhl]
  have hfilter : (fieldRaw.map (·, false) ++ [([], false)]).filter (·.1 ≠ []) = fieldRaw.map (·, false) := by
    rw [List.filter_append]
    have h1 : (fieldRaw.map (·, false)).filter (·.1 ≠ []) = fieldRaw.map (·, false) := by
      rw [List.filter_eq_self]
      intro p hp
      simp only [List.mem_map] at hp
      obtain ⟨l, hl, rfl⟩ := hp
      have := (hall_wf l (by simp [allLines, hl])).1
      simp [this]
    rw [h1]
    simp
  have hbare : (fieldRaw.map (·, false) ++ [([], false)]).any (·.2) = false := by
    simp
  have hparsed : (fieldRaw.map (·, false)).map (fun x =>
      if x.1.head?.any isOWS then (none, some x.1)
      else match splitField x.1 x.2 with | some f => (some f, none) | none => (none, some x.1)) =
      fs.map (fun (n, v) => (some { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }, none)) := by
    clear hhl hlen_le hall_wf hall_flat hfilter hbare
    induction fs with
    | nil => rfl
    | cons p fs ih =>
      rcases p with ⟨n, v⟩
      obtain ⟨hne, hn, hv⟩ := hfs (n, v) (by simp)
      have hhead_ows : (n ++ [58] ++ v).head?.any isOWS = false := by
        cases n with
        | nil => exact absurd rfl hne
        | cons c ns =>
          simp [isTchar_not_OWS (hn c (by simp))]
      have hsf := splitField_complete hne hn hv false
      simp only [fieldRaw, List.map_cons, hhead_ows, Bool.false_eq_true, ↓reduceIte, hsf]
      exact congrArg _ (ih (fun q hq => hfs q (by simp [hq])))
  dsimp only
  rw [hfilter, hbare]
  change some ({
      line := parseStatusLine statusLine
      fields := ((fieldRaw.map (·, false)).map (fun x =>
        if x.1.head?.any isOWS then (none, some x.1)
        else match splitField x.1 x.2 with | some f => (some f, none) | none => (none, some x.1))).filterMap (·.1)
      badLines := ((fieldRaw.map (·, false)).map (fun x =>
        if x.1.head?.any isOWS then (none, some x.1)
        else match splitField x.1 x.2 with | some f => (some f, none) | none => (none, some x.1))).filterMap (·.2)
      bareLF := false || false
      headLength := (wire ++ rest).length - rest.length } : Written) = _
  rw [hparsed]
  have hf1 : (fs.map fun (n, v) =>
      (some ({ name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false } : RField),
       (none : Option Bytes))).filterMap (·.1) =
      fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false } := by
    rw [List.filterMap_map]
    clear hhl hlen_le hall_wf hall_flat hfilter hbare hparsed hfs
    induction fs with
    | nil => rfl
    | cons p fs ih => simp [ih]
  have hf2 : (fs.map fun (n, v) =>
      (some ({ name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false } : RField),
       (none : Option Bytes))).filterMap (·.2) = [] := by
    rw [List.filterMap_map]
    clear hhl hlen_le hall_wf hall_flat hfilter hbare hparsed hfs hf1
    induction fs with
    | nil => rfl
    | cons p fs ih => simp [ih]
  rw [hf1, hf2]
  simp

/-! ## `readChunks` -/

/-- **Chunked reader stability:** once `readChunks` reads a complete, well-formed
chunked body, appending trailing octets (and providing at least as much fuel)
produces the exact same `ChunkedContent`. -/
theorem readChunks_stable {fuel fuel' : Nat} {acc bs ext : Bytes} {strict : Bool}
    (hwf : (readChunks fuel acc bs strict).wellFormed = true) (hle : fuel ≤ fuel') :
    readChunks fuel' acc (bs ++ ext) strict = readChunks fuel acc bs strict := by
  induction fuel generalizing fuel' acc bs strict with
  | zero => simp [readChunks] at hwf
  | succ f ih =>
    cases fuel' with
    | zero => omega
    | succ f' =>
      unfold readChunks at hwf ⊢
      cases hf : bs.findIdx? (· = 10) with
      | none => simp [hf] at hwf
      | some i =>
        rw [hf] at hwf
        obtain ⟨hf', hi⟩ := findIdx?_append_of_some (b := ext) hf
        rw [hf']
        have htake : (bs ++ ext).take i = bs.take i := List.take_append_of_le_length (by omega)
        have hdrop : (bs ++ ext).drop (i + 1) = bs.drop (i + 1) ++ ext :=
          List.drop_append_of_le_length (by omega)
        dsimp only at hwf ⊢
        rw [htake, hdrop]
        generalize hrest : bs.drop (i + 1) = rest at hwf ⊢
        generalize hline : (if (bs.take i).getLast? = some 13 then (bs.take i).dropLast else bs.take i) = line at hwf ⊢
        by_cases hdigs : line.takeWhile isHexDigit = []
        · simp [hdigs] at hwf
        · simp only [hdigs, ↓reduceIte] at hwf ⊢
          generalize hn : (line.takeWhile isHexDigit).foldl (fun n b => n * 16 + (hexValue b).getD 0) 0 = n at hwf ⊢
          by_cases hzero : n = 0
          · simp only [hzero, ↓reduceIte] at hwf ⊢
            cases hh : headLines (rest.length + 1) rest [] with
            | none => simp [hh] at hwf
            | some p =>
              rcases p with ⟨lines, rem⟩
              have hle_hl : rest.length + 1 ≤ ((rest ++ ext).length + 1) := by simp
              have ⟨hh', _⟩ := headLines_stable (ext := ext) hh hle_hl
              rw [hh']
          · simp only [hzero, ↓reduceIte] at hwf ⊢
            by_cases hcrlf : (rest.drop n).take 2 = [13, 10]
            · simp only [hcrlf, ↓reduceIte] at hwf ⊢
              have hlen_ge : n + 2 ≤ rest.length := by
                have hlen2 : ((rest.drop n).take 2).length = 2 := by rw [hcrlf]; rfl
                simp only [List.length_take, List.length_drop] at hlen2
                omega
              have hdrop_n : (rest ++ ext).drop n = rest.drop n ++ ext :=
                List.drop_append_of_le_length (by omega)
              have htake_2 : (rest.drop n ++ ext).take 2 = (rest.drop n).take 2 :=
                List.take_append_of_le_length (by simp; omega)
              have htake_n : (rest ++ ext).take n = rest.take n :=
                List.take_append_of_le_length (by omega)
              have hdrop_n2 : (rest ++ ext).drop (n + 2) = rest.drop (n + 2) ++ ext :=
                List.drop_append_of_le_length hlen_ge
              rw [hdrop_n, htake_2, hcrlf]
              simp only [↓reduceIte]
              rw [htake_n, hdrop_n2]
              exact ih hwf (by omega)
            · simp [hcrlf] at hwf

/-- Wire encoding of a list of `(hexSizeDigits, data)` chunks followed by the
terminating `0\r\n\r\n`. -/
def encodeChunks (cs : List (Bytes × Bytes)) : Bytes :=
  (cs.flatMap fun (sz, dat) => sz ++ [13, 10] ++ dat ++ [13, 10]) ++ [48, 13, 10, 13, 10]

private theorem isHexDigit_lineByte {b : Byte} (h : isHexDigit b = true) : isLineByte b = true := by
  revert h; revert b; decide

/-- **Chunked reader completeness:** every strictly encoded chunked body with
valid hex sizes and non-empty chunks, followed by arbitrary trailing octets, is
decoded to the exact concatenation of its chunk payloads with `strict = true`
and `wellFormed = true`. -/
theorem readChunks_complete {cs : List (Bytes × Bytes)} {acc rest : Bytes}
    (hcs : ∀ c ∈ cs, c.1 ≠ [] ∧ (∀ b ∈ c.1, isHexDigit b = true) ∧
      c.1.foldl (fun n b => n * 16 + (hexValue b).getD 0) 0 = c.2.length ∧ c.2.length > 0) :
    readChunks (cs.length + 1) acc (encodeChunks cs ++ rest) true =
      ⟨acc ++ (cs.map Prod.snd).flatten, [], true, true⟩ := by
  induction cs generalizing acc with
  | nil =>
    simp only [encodeChunks, List.flatMap_nil, List.nil_append, List.length_nil,
      List.map_nil, List.flatten_nil, List.append_nil]
    have hf : ([48, 13, 10, 13, 10] ++ rest).findIdx? (· = 10) = some 2 := by
      simp [List.findIdx?_cons]
    unfold readChunks
    rw [hf]
    simp only [List.cons_append, List.nil_append, List.take_succ_cons, List.take_zero,
      List.drop_succ_cons, List.drop_zero, List.getLast?_cons_cons, List.getLast?_singleton,
      ↓reduceIte]
    have hdl : ([48, 13] : Bytes).dropLast = [48] := rfl
    have htw : ([48] : Bytes).takeWhile isHexDigit = [48] := by decide
    have hdw : ([48] : Bytes).dropWhile isHexDigit = [] := by decide
    have hval : ([48] : Bytes).foldl (fun n b => n * 16 + (hexValue b).getD 0) 0 = 0 := by decide
    rw [hdl, htw, hdw, hval]
    have hhl' : headLines (rest.length + 1 + 1 + 1) (13 :: 10 :: rest) [] = some ([([], false)], rest) := by
      simpa using headLines_empty_crlf (fuel := rest.length + 2) (rest := rest) (acc := [])
    simp only [List.length_cons, ne_eq, reduceCtorEq, not_false_eq_true, ↓reduceIte]
    rw [hhl']
    simp [strictChunkExt]
  | cons c cs ih =>
    rcases c with ⟨sz, dat⟩
    obtain ⟨hsz_ne, hsz_hex, hsz_val, hdat_pos⟩ := hcs (sz, dat) (by simp)
    dsimp only at hsz_ne hsz_hex hsz_val hdat_pos
    have heq : encodeChunks ((sz, dat) :: cs) ++ rest =
        (sz ++ [13]) ++ 10 :: (dat ++ [13, 10] ++ encodeChunks cs ++ rest) := by
      simp [encodeChunks, List.append_assoc]
    rw [heq]
    have hno10 : ∀ b ∈ sz ++ [13], Decidable.decide (b = 10) = false := by
      intro b hb
      simp only [List.mem_append, List.mem_singleton] at hb
      rcases hb with hb | rfl
      · simp [isLineByte_ne_10 (isHexDigit_lineByte (hsz_hex b hb))]
      · decide
    have hf := findIdx?_append_stop (p := fun b => Decidable.decide (b = 10)) (a := sz ++ [13]) (x := 10)
      (b := dat ++ [13, 10] ++ encodeChunks cs ++ rest) hno10 (by decide)
    simp only [List.length_cons]
    unfold readChunks
    rw [hf]
    have htake : ((sz ++ [13]) ++ 10 :: (dat ++ [13, 10] ++ encodeChunks cs ++ rest)).take (sz ++ [13]).length =
        sz ++ [13] := List.take_left
    have hdrop : ((sz ++ [13]) ++ 10 :: (dat ++ [13, 10] ++ encodeChunks cs ++ rest)).drop ((sz ++ [13]).length + 1) =
        dat ++ [13, 10] ++ encodeChunks cs ++ rest := by
      have h1 : (sz ++ [13]) ++ 10 :: (dat ++ [13, 10] ++ encodeChunks cs ++ rest) =
          ((sz ++ [13]) ++ [10]) ++ (dat ++ [13, 10] ++ encodeChunks cs ++ rest) := by
        simp [List.append_assoc]
      rw [h1]
      have hlen : ((sz ++ [13]) ++ [10]).length = (sz ++ [13]).length + 1 := by simp
      rw [← hlen, List.drop_left]
    dsimp only
    rw [htake, hdrop]
    have hgl : (sz ++ [13]).getLast? = some 13 := by simp
    have hdl : (sz ++ [13]).dropLast = sz := by simp
    rw [hgl, hdl]
    simp only [↓reduceIte]
    have htw : sz.takeWhile isHexDigit = sz := takeWhile_all hsz_hex
    have hdw : sz.dropWhile isHexDigit = [] := dropWhile_all hsz_hex
    rw [htw, hdw, hsz_val]
    have hnz : ¬ (dat.length = 0) := by omega
    have hcrlf : ((dat ++ [13, 10] ++ encodeChunks cs ++ rest).drop dat.length).take 2 = [13, 10] := by
      simp [List.append_assoc]
    have htake_dat : (dat ++ [13, 10] ++ encodeChunks cs ++ rest).take dat.length = dat := by
      simp [List.append_assoc]
    have hdrop_dat : (dat ++ [13, 10] ++ encodeChunks cs ++ rest).drop (dat.length + 2) =
        encodeChunks cs ++ rest := by
      have h1 : dat ++ [13, 10] ++ encodeChunks cs ++ rest = (dat ++ [13, 10]) ++ (encodeChunks cs ++ rest) := by
        simp [List.append_assoc]
      rw [h1]
      have hlen : (dat ++ [13, 10]).length = dat.length + 2 := by simp
      rw [← hlen, List.drop_left]
    simp only [hsz_ne, hnz, strictChunkExt, hcrlf, htake_dat, hdrop_dat, ↓reduceIte,
      ne_eq, not_false_eq_true, decide_true, Bool.and_self]
    rw [ih (acc := acc ++ dat) (fun x hx => hcs x (by simp [hx]))]
    simp [List.append_assoc]

/-! ## Response rules (`responseFor`) -/

/-- **Removable, hop-by-hop, and `rack.*` headers are excluded:** no removable
header — including hop-by-hop headers, `Connection`-nominated headers, `x-cgi-*`
headers, and `rack.*` headers — is ever present in `(responseFor spec req after).headers`. -/
theorem responseFor_headers_no_removable (spec : ResponseSpec) (req : Request) (after : After)
    {n v : Bytes} (hmem : (n, v) ∈ (responseFor spec req after).headers) :
    removable spec n = false ∧
    ¬ (ascii "rack.").isPrefixOf n ∧
    ¬ (ascii "x-cgi-").isPrefixOf n ∧
    n ∉ removableFields spec := by
  unfold responseFor at hmem
  simp only [List.mem_filter, decide_eq_true_eq] at hmem
  have hrem : removable spec n = false := by
    cases h : removable spec n
    · rfl
    · exact absurd h hmem.2.1
  unfold removable at hrem
  simp only [Bool.or_eq_false_iff] at hrem
  rcases hrem with ⟨⟨hfields, hcgi⟩, hrack⟩
  have hnotmem : n ∉ removableFields spec := by
    intro hm
    have : (removableFields spec).contains n = true := by simp [hm]
    rw [this] at hfields
    contradiction
  exact ⟨by unfold removable; simp [hcgi, hrack, hnotmem],
    by simp [hrack], by simp [hcgi], hnotmem⟩

/-- **Unwritable fields are never expected:** no field of the application's
whose name is not a token, or whose value contains CR, LF or NUL, is present in
`(responseFor spec req after).headers`. -/
theorem responseFor_headers_no_invalid (spec : ResponseSpec) (req : Request) (after : After)
    {n v : Bytes} (hmem : (n, v) ∈ (responseFor spec req after).headers) :
    invalidField (n, v) = false := by
  unfold responseFor at hmem
  simp only [List.mem_filter, decide_eq_true_eq] at hmem
  cases h : invalidField (n, v)
  · rfl
  · exact absurd h hmem.2.2.1

/-- **Expected and forbidden response headers are disjoint:** no header in
`(responseFor spec req after).headers` has a name listed in
`(responseFor spec req after).forbidden`. -/
theorem responseFor_headers_disjoint_forbidden (spec : ResponseSpec) (req : Request) (after : After)
    {h : Bytes × Bytes} (hh : h ∈ (responseFor spec req after).headers)
    {f : Bytes × Requirement} (hf : f ∈ (responseFor spec req after).forbidden) :
    h.1 ≠ f.1 := by
  unfold responseFor at hh hf
  dsimp only at hh hf
  simp only [List.mem_filter, decide_eq_true_eq] at hh
  intro heq
  exact hh.2.2.2.2.2.2.2 (List.any_eq_true.mpr ⟨f, hf, by simp [heq]⟩)

/-! ## `imfFixdate` and `strictMediaType` -/

private theorem ascii_gmt : ascii " GMT" = [32, 71, 77, 84] := by
  have h : " GMT" = String.ofList [' ', 'G', 'M', 'T'] := by decide
  unfold ascii
  rw [h, ofList_toUTF8_ascii (by decide)]
  rfl

private theorem daysInMonth_le_31 (y m : Nat) : daysInMonth y m ≤ 31 := by
  unfold daysInMonth
  split <;> first | omega | (split <;> omega)

/-- **`imfFixdate` soundness (RFC 9110 §5.6.7):** every accepted `IMF-fixdate`
is 29 octets long, ends with `" GMT"`, and carries a day in `1..31`, hour
`≤ 23`, minute `≤ 59`, and second `≤ 60`. -/
theorem imfFixdate_sound {v : Bytes} {t : Int} (h : imfFixdate v = some t) :
    v.length = 29 ∧
    (ascii " GMT").isSuffixOf v = true ∧
    1 ≤ digitsValue ((v.drop 5).take 2) ∧ digitsValue ((v.drop 5).take 2) ≤ 31 ∧
    digitsValue ((v.drop 17).take 2) ≤ 23 ∧
    digitsValue ((v.drop 20).take 2) ≤ 59 ∧
    digitsValue ((v.drop 23).take 2) ≤ 60 := by
  unfold imfFixdate at h
  split at h
  · rename_i d1 d2 d3 a b m1 m2 m3 y1 y2 y3 y4 h1 h2 n1 n2 s1 s2
    dsimp only at h
    split at h
    · rename_i mi di _ _
      split at h
      · split at h
        · rename_i hbounds
          rcases hbounds with ⟨hd1, hdm, hh, hmin, hs⟩
          have hd31 : digitsValue [a, b] ≤ 31 := Nat.le_trans hdm (daysInMonth_le_31 _ _)
          refine ⟨rfl, ?_, hd1, hd31, hh, hmin, hs⟩
          rw [ascii_gmt]
          simp [List.isSuffixOf, List.isPrefixOf]
        · cases h
      · cases h
    · cases h
  · cases h

/-- **`strictMediaType` soundness (RFC 9110 §8.3.1):** every accepted media type
starts with `type "/" subtype` where both `type` and `subtype` are non-empty
`tchar` tokens. -/
theorem strictMediaType_sound {v : Bytes} (h : strictMediaType v = true) :
    ∃ type subtype rest,
      type ≠ [] ∧ (∀ b ∈ type, isTchar b = true) ∧
      subtype ≠ [] ∧ (∀ b ∈ subtype, isTchar b = true) ∧
      v = type ++ [47] ++ subtype ++ rest := by
  unfold strictMediaType at h
  dsimp only at h
  have hsplit1 := take_append_drop_while (p := isTchar) v
  cases hd : v.dropWhile isTchar with
  | nil => rw [hd] at h; simp at h
  | cons c r =>
    rw [hd] at h hsplit1
    by_cases hc : c = 47
    · subst hc
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at h
      rcases h with ⟨⟨ht_ne, hs_ne⟩, _⟩
      have hsplit2 := take_append_drop_while (p := isTchar) r
      refine ⟨v.takeWhile isTchar, r.takeWhile isTchar, r.dropWhile isTchar,
        ht_ne, fun _ hb => mem_takeWhile hb,
        hs_ne, fun _ hb => mem_takeWhile hb, ?_⟩
      calc v = v.takeWhile isTchar ++ 47 :: r := hsplit1.symm
        _ = v.takeWhile isTchar ++ 47 :: (r.takeWhile isTchar ++ r.dropWhile isTchar) := by rw [hsplit2]
        _ = v.takeWhile isTchar ++ [47] ++ r.takeWhile isTchar ++ r.dropWhile isTchar := by
              simp [List.append_assoc]
    · split at h
      · rename_i r' heq; injection heq with h47 _; exact absurd h47 hc
      · cases h

/-! ## `judgeResponse` invariants -/

/-- **Response head completeness (`judgeResponse`):** whenever `readHead bs`
returns `none` (an incomplete response head), `judgeResponse` reports a
`Req.respSyntax` violation. -/
theorem judgeResponse_incomplete_head (ctx : ResponseContext) (bs : Bytes)
    (h : readHead bs = none) :
    ∃ v ∈ judgeResponse ctx bs, v.requirement = Req.respSyntax := by
  unfold judgeResponse
  rw [judgeResponse.go.eq_def]
  split
  · exact ⟨violation Req.respSyntax "the response head is incomplete" "a complete head"
      (showBytes (bs.take 60)), by simp, rfl⟩
  · rename_i w hw
    rw [h] at hw
    cases hw

/-! ## Registry completeness (`responseRules` and `Req.all`) -/

private theorem injectionViolations_registered (ctx : ResponseContext) (message head : Bytes)
    {v : Violation} (hv : v ∈ injectionViolations ctx message head) :
    v.requirement ∈ responseRules := by
  unfold injectionViolations at hv
  split at hv
  · cases hv
  · simp only [List.mem_filterMap, Option.map_eq_some_iff] at hv
    rcases hv with ⟨_, _, _, _, rfl⟩
    simp [violation, responseRules]

private theorem forall_mem_append {α : Type} {P : α → Prop} {xs ys : List α}
    (hx : ∀ x ∈ xs, P x) (hy : ∀ x ∈ ys, P x) : ∀ x ∈ xs ++ ys, P x := by
  intro x h
  rcases List.mem_append.mp h with h | h
  · exact hx x h
  · exact hy x h

private theorem forall_mem_ite_nil {α : Type} {P : α → Prop} {c : Prop} [Decidable c] {xs : List α}
    (hx : c → ∀ x ∈ xs, P x) : ∀ x ∈ (if c then xs else []), P x := by
  intro x h
  split at h
  · exact hx ‹_› x h
  · cases h

private theorem forall_mem_nil_ite {α : Type} {P : α → Prop} {c : Prop} [Decidable c] {xs : List α}
    (hx : ¬ c → ∀ x ∈ xs, P x) : ∀ x ∈ (if c then [] else xs), P x := by
  intro x h
  split at h
  · cases h
  · exact hx ‹_› x h

private theorem forall_mem_singleton_viol {r : Requirement} {m e o : String}
    (hr : r ∈ responseRules) : ∀ v ∈ [violation r m e o], v.requirement ∈ responseRules := by
  intro v hv
  simp only [List.mem_singleton] at hv
  subst hv
  exact hr

private theorem judgeWritten_registered (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes) :
    ∀ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement ∈ responseRules := by
  unfold judgeWritten
  dsimp only
  have reg : ∀ (r : Requirement) (m e o : String), r ∈ responseRules →
      ∀ v ∈ [violation r m e o], v.requirement ∈ responseRules := fun _ _ _ _ hr =>
    forall_mem_singleton_viol hr
  have regNil : ∀ v ∈ ([] : List Violation), v.requirement ∈ responseRules := fun _ h => by cases h
  repeat apply forall_mem_append
  -- 1..7: syntaxV
  · cases w.line with
    | none => exact reg _ _ _ _ (by simp [responseRules])
    | some l =>
      apply forall_mem_nil_ite; intro _; exact reg _ _ _ _ (by simp [responseRules])
  · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
  · cases chunked with
    | none => exact regNil
    | some c =>
      apply forall_mem_append
      · apply forall_mem_nil_ite; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  · apply forall_mem_ite_nil; intro _
    cases (w.get "content-length").head? >>= decimal? with
    | none => exact regNil
    | some n =>
      apply forall_mem_nil_ite; intro _
      by_cases hlt : content.length + trailing.length < n
      · simp only [hlt, ↓reduceIte]
        apply forall_mem_nil_ite; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · simp only [hlt, ↓reduceIte]
        apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  -- 8: version
  · cases w.line with
    | none => exact regNil
    | some l =>
      apply forall_mem_nil_ite; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 9: dates
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · intro v hv; simp only [List.mem_flatMap] at hv
      rcases hv with ⟨f, _, hv⟩
      split at hv
      · exact reg _ _ _ _ (by simp [responseRules]) v hv
      · exact forall_mem_nil_ite (fun _ => reg _ _ _ _ (by simp [responseRules])) v hv
  -- 10: repeated
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  -- 11: framing
  · repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _
      intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _
      intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _
      split
      · exact reg _ _ _ _ (by simp [responseRules])
      · exact reg _ _ _ _ (by simp [responseRules])
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩
      split at hv
      · split at hv <;> cases hv; simp [violation, responseRules]
      · cases hv
  -- 12: partialAndRange
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _
      repeat apply forall_mem_append
      · split
        · exact reg _ _ _ _ (by simp [responseRules])
        · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _
        intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _
      split
      · exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 13: own
  · apply forall_mem_nil_ite; intro _
    repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _
      split
      · exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _
      repeat apply forall_mem_append
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · cases ctx.request with
        | none => exact regNil
        | some r =>
          intro v hv; simp only [List.mem_flatMap, List.mem_filterMap] at hv
          rcases hv with ⟨_, _, _, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _
      split
      · exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · cases ctx.request with
      | none => exact regNil
      | some r =>
        dsimp only
        split
        · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
        · exact regNil
  -- 14: lists
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  -- 15: commonForm
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
  -- 16: hop
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
  -- 17: roles
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 18: upgrade
  · apply forall_mem_nil_ite; intro _
    repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · split
      · exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 19: websocket
  · intro v hv; simp only [List.mem_flatMap, List.mem_filterMap] at hv
    rcases hv with ⟨_, _, _, _, hv⟩
    generalize @List.contains Bytes _ _ _ = b at hv
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hv
      subst hv; simp [violation, responseRules]
    · simp at hv
  -- 20: cookies
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
  -- 21: rack
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 22: trailers
  · cases chunked with
    | none => exact regNil
    | some c =>
      apply forall_mem_append
      · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
      · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
  -- 23: notModified
  · apply forall_mem_nil_ite; intro _
    apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
  -- 24: interims
  · intro v hv; simp only [List.mem_flatMap] at hv
    rcases hv with ⟨i, _, hv⟩
    revert v hv
    repeat apply forall_mem_append
    · cases i.line with
      | none => exact reg _ _ _ _ (by simp [responseRules])
      | some l =>
        apply forall_mem_nil_ite; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; simp [violation, responseRules]
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
  -- 25: interimTo10 ++ statusRange ++ comments
  · repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_append
      · cases w.line with
        | none =>
          apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
        | some _ =>
          apply forall_mem_ite_nil; intro _
          apply forall_mem_append
          · exact reg _ _ _ _ (by simp [responseRules])
          · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
      · apply forall_mem_ite_nil; intro _; exact reg _ _ _ _ (by simp [responseRules])
    · apply forall_mem_append
      · intro v hv; simp only [List.mem_filterMap] at hv
        rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]
      · intro v hv; simp only [List.mem_filterMap] at hv
        rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; simp [violation, responseRules]

private theorem judgeResponse_go_registered (ctx : ResponseContext) (interim : List Written) (bs : Bytes)
    {v : Violation} (hv : v ∈ judgeResponse.go ctx interim bs) :
    v.requirement ∈ responseRules := by
  rw [judgeResponse.go.eq_def] at hv
  split at hv
  · simp only [List.mem_append, List.mem_singleton] at hv
    rcases hv with ((hv | rfl) | hv) | hv
    · exact injectionViolations_registered ctx bs bs hv
    · simp [violation, responseRules]
    · split at hv
      · simp only [List.mem_singleton] at hv; subst hv; simp [violation, responseRules]
      · cases hv
    · split at hv
      · simp only [List.mem_singleton] at hv; subst hv; simp [violation, responseRules]
      · cases hv
  · rename_i w hw
    split at hv
    · exact judgeResponse_go_registered ctx (interim ++ [w]) (bs.drop w.headLength) hv
    · simp only [List.mem_append] at hv
      rcases hv with hv | hv
      · exact injectionViolations_registered ctx bs (bs.take w.headLength) hv
      · exact judgeWritten_registered ctx interim w _ _ _ v hv
termination_by bs.length
decreasing_by exact readHead_drop_lt ‹readHead bs = some _›

/-- **Response registry completeness:** every violation `judgeResponse` can emit
for any context and wire bytes cites a requirement listed in `responseRules`. -/
theorem judgeResponse_requirements_registered (ctx : ResponseContext) (bs : Bytes)
    {v : Violation} (hv : v ∈ judgeResponse ctx bs) :
    v.requirement ∈ responseRules :=
  judgeResponse_go_registered ctx [] bs hv

/-- **Every response rule is in `Req.all`:** no requirement in `responseRules`
can be missing from the oracle's exported requirement registry. -/
theorem responseRules_subset_all {r : Requirement} (hr : r ∈ responseRules) :
    r ∈ Req.all := by
  simp only [responseRules, List.mem_cons, List.not_mem_nil, or_false] at hr
  rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    (unfold Req.all; repeat (first | exact List.mem_cons_self | apply List.mem_cons_of_mem))

/-! ## Realizability (`canonical200` and `canonical204`) -/

private theorem ascii_eval (s : String) (cs : List Char) (bs : Bytes)
    (hs : s = String.ofList cs) (ha : ∀ c ∈ cs, c.toNat < 128)
    (hb : cs.map (fun c => UInt8.ofNat c.toNat) = bs) : ascii s = bs := by
  unfold ascii
  rw [hs, ofList_toUTF8_ascii ha, hb]

private theorem ascii_200_line : ascii "HTTP/1.1 200 OK" =
    [72, 84, 84, 80, 47, 49, 46, 49, 32, 50, 48, 48, 32, 79, 75] :=
  ascii_eval _ ['H','T','T','P','/','1','.','1',' ','2','0','0',' ','O','K'] _ (by decide) (by decide) (by decide)

private theorem ascii_204_line : ascii "HTTP/1.1 204 No Content" =
    [72, 84, 84, 80, 47, 49, 46, 49, 32, 50, 48, 52, 32, 78, 111, 32, 67, 111, 110, 116, 101, 110, 116] :=
  ascii_eval _ ['H','T','T','P','/','1','.','1',' ','2','0','4',' ','N','o',' ','C','o','n','t','e','n','t'] _
    (by decide) (by decide) (by decide)

private theorem ascii_http11_resp : ascii "HTTP/1.1" = [72, 84, 84, 80, 47, 49, 46, 49] :=
  ascii_eval _ ['H','T','T','P','/','1','.','1'] _ (by decide) (by decide) (by decide)

private theorem ascii_Date : ascii "Date" = [68, 97, 116, 101] :=
  ascii_eval _ ['D','a','t','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_date : ascii "date" = [100, 97, 116, 101] :=
  ascii_eval _ ['d','a','t','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_CT : ascii "Content-Type" = [67, 111, 110, 116, 101, 110, 116, 45, 84, 121, 112, 101] :=
  ascii_eval _ ['C','o','n','t','e','n','t','-','T','y','p','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_ct : ascii "content-type" = [99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] :=
  ascii_eval _ ['c','o','n','t','e','n','t','-','t','y','p','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_CL : ascii "Content-Length" = [67, 111, 110, 116, 101, 110, 116, 45, 76, 101, 110, 103, 116, 104] :=
  ascii_eval _ ['C','o','n','t','e','n','t','-','L','e','n','g','t','h'] _ (by decide) (by decide) (by decide)

private theorem ascii_cl : ascii "content-length" = [99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] :=
  ascii_eval _ ['c','o','n','t','e','n','t','-','l','e','n','g','t','h'] _ (by decide) (by decide) (by decide)

private theorem ascii_app_json : ascii "application/json" =
    [97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 106, 115, 111, 110] :=
  ascii_eval _ ['a','p','p','l','i','c','a','t','i','o','n','/','j','s','o','n'] _ (by decide) (by decide) (by decide)

private theorem ascii_te : ascii "transfer-encoding" =
    [116, 114, 97, 110, 115, 102, 101, 114, 45, 101, 110, 99, 111, 100, 105, 110, 103] :=
  ascii_eval _ ['t','r','a','n','s','f','e','r','-','e','n','c','o','d','i','n','g'] _ (by decide) (by decide) (by decide)

private theorem ascii_conn : ascii "connection" = [99, 111, 110, 110, 101, 99, 116, 105, 111, 110] :=
  ascii_eval _ ['c','o','n','n','e','c','t','i','o','n'] _ (by decide) (by decide) (by decide)

private theorem ascii_sc : ascii "set-cookie" = [115, 101, 116, 45, 99, 111, 111, 107, 105, 101] :=
  ascii_eval _ ['s','e','t','-','c','o','o','k','i','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_ka : ascii "keep-alive" = [107, 101, 101, 112, 45, 97, 108, 105, 118, 101] :=
  ascii_eval _ ['k','e','e','p','-','a','l','i','v','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_upg : ascii "upgrade" = [117, 112, 103, 114, 97, 100, 101] :=
  ascii_eval _ ['u','p','g','r','a','d','e'] _ (by decide) (by decide) (by decide)

private theorem ascii_pc : ascii "proxy-connection" =
    [112, 114, 111, 120, 121, 45, 99, 111, 110, 110, 101, 99, 116, 105, 111, 110] :=
  ascii_eval _ ['p','r','o','x','y','-','c','o','n','n','e','c','t','i','o','n'] _ (by decide) (by decide) (by decide)

private theorem ascii_wse : ascii "sec-websocket-extensions" =
    [115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45, 101, 120, 116, 101, 110, 115, 105, 111, 110, 115] :=
  ascii_eval _ ['s','e','c','-','w','e','b','s','o','c','k','e','t','-','e','x','t','e','n','s','i','o','n','s'] _
    (by decide) (by decide) (by decide)

private theorem ascii_wsp : ascii "sec-websocket-protocol" =
    [115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45, 112, 114, 111, 116, 111, 99, 111, 108] :=
  ascii_eval _ ['s','e','c','-','w','e','b','s','o','c','k','e','t','-','p','r','o','t','o','c','o','l'] _
    (by decide) (by decide) (by decide)

private theorem ascii_rack_pfx : ascii "rack." = [114, 97, 99, 107, 46] :=
  ascii_eval _ ['r','a','c','k','.'] _ (by decide) (by decide) (by decide)

private theorem ascii_ra : ascii "retry-after" = [114, 101, 116, 114, 121, 45, 97, 102, 116, 101, 114] :=
  ascii_eval _ ['r','e','t','r','y','-','a','f','t','e','r'] _ (by decide) (by decide) (by decide)

private theorem ascii_ofList (s : String) (cs : List Char)
    (hs : s = String.ofList cs) (ha : ∀ c ∈ cs, c.toNat < 128) :
    ascii s = cs.map (fun c => UInt8.ofNat c.toNat) := by
  unfold ascii
  rw [hs, ofList_toUTF8_ascii ha]

private theorem ascii_ne_of_eval {s t : String} {bs cs : Bytes}
    (hs : ascii s = bs) (ht : ascii t = cs) (hne : bs ≠ cs) : ascii s ≠ ascii t := by
  rw [hs, ht]; exact hne

/-- Canonical wire encoding of an HTTP/1.1 `200 OK` response carrying `Date`,
`Content-Type: application/json`, `Content-Length`, and `body`. -/
def canonical200 (date body : Bytes) : Bytes :=
  ascii "HTTP/1.1 200 OK" ++ [13, 10] ++
    ([(ascii "Date", (32 : Byte) :: date),
      (ascii "Content-Type", (32 : Byte) :: ascii "application/json"),
      (ascii "Content-Length", (32 : Byte) :: decimalText body.length)].flatMap fun (n, v) =>
        n ++ [58] ++ v ++ [13, 10]) ++
    [13, 10] ++ body

/-- Canonical wire encoding of an HTTP/1.1 `204 No Content` response carrying
`Date` and no framing headers or body. -/
def canonical204 (date : Bytes) : Bytes :=
  ascii "HTTP/1.1 204 No Content" ++ [13, 10] ++
    ([(ascii "Date", (32 : Byte) :: date)].flatMap fun (n, v) =>
        n ++ [58] ++ v ++ [13, 10]) ++
    [13, 10]

private theorem isDigit_fieldByte {b : Byte} (h : isDigit b = true) : isFieldByte b = true := by
  revert h; revert b; decide

private theorem isDigit_not_ows {b : Byte} (h : isDigit b = true) : isOWS b = false := by
  revert h; revert b; decide

private theorem isDigit_ne_quote {b : Byte} (h : isDigit b = true) : b ≠ 34 := by
  revert h; revert b; decide

private theorem no_quote_quotedPairsNecessary : ∀ {bs : Bytes}, (∀ b ∈ bs, b ≠ 34) → quotedPairsNecessary bs = true
  | [], _ => rfl
  | b :: bs, h => by
    have hb : b ≠ 34 := h b (by simp)
    have ih := no_quote_quotedPairsNecessary (bs := bs) (fun x hx => h x (by simp [hx]))
    unfold quotedPairsNecessary
    split
    · rename_i heq; cases heq
    · rename_i r heq; injection heq with h1 _; exact absurd h1 hb
    · rename_i _ r heq; injection heq with _ h2; subst h2; exact ih

private theorem trimOWS_of_non_ows_edges {v : Bytes} {a b : Byte}
    (hhead : v.head? = some a) (ha : isOWS a = false)
    (hlast : v.getLast? = some b) (hb : isOWS b = false) :
    trimOWS (32 :: v) = v := by
  unfold trimOWS
  cases v with
  | nil => simp at hhead
  | cons x xs =>
    simp only [List.head?_cons, Option.some.injEq] at hhead
    subst hhead
    have hsp : isOWS 32 = true := by decide
    simp only [List.dropWhile_cons, hsp, ↓reduceIte, ha, Bool.false_eq_true]
    have h1 := trimRight_append_ows (v := x :: xs) (o := []) (by simp) (by
      intro y hy
      rw [hlast] at hy
      injection hy with hy
      subst hy
      exact hb)
    simpa using h1

private theorem ascii_months_bytes : monthNames.map ascii =
    [[74,97,110],[70,101,98],[77,97,114],[65,112,114],[77,97,121],[74,117,110],
     [74,117,108],[65,117,103],[83,101,112],[79,99,116],[78,111,118],[68,101,99]] := by
  simp only [monthNames, List.map_cons, List.map_nil]
  have h1 : ascii "Jan" = [74,97,110] := ascii_eval _ ['J','a','n'] _ (by decide) (by decide) (by decide)
  have h2 : ascii "Feb" = [70,101,98] := ascii_eval _ ['F','e','b'] _ (by decide) (by decide) (by decide)
  have h3 : ascii "Mar" = [77,97,114] := ascii_eval _ ['M','a','r'] _ (by decide) (by decide) (by decide)
  have h4 : ascii "Apr" = [65,112,114] := ascii_eval _ ['A','p','r'] _ (by decide) (by decide) (by decide)
  have h5 : ascii "May" = [77,97,121] := ascii_eval _ ['M','a','y'] _ (by decide) (by decide) (by decide)
  have h6 : ascii "Jun" = [74,117,110] := ascii_eval _ ['J','u','n'] _ (by decide) (by decide) (by decide)
  have h7 : ascii "Jul" = [74,117,108] := ascii_eval _ ['J','u','l'] _ (by decide) (by decide) (by decide)
  have h8 : ascii "Aug" = [65,117,103] := ascii_eval _ ['A','u','g'] _ (by decide) (by decide) (by decide)
  have h9 : ascii "Sep" = [83,101,112] := ascii_eval _ ['S','e','p'] _ (by decide) (by decide) (by decide)
  have h10 : ascii "Oct" = [79,99,116] := ascii_eval _ ['O','c','t'] _ (by decide) (by decide) (by decide)
  have h11 : ascii "Nov" = [78,111,118] := ascii_eval _ ['N','o','v'] _ (by decide) (by decide) (by decide)
  have h12 : ascii "Dec" = [68,101,99] := ascii_eval _ ['D','e','c'] _ (by decide) (by decide) (by decide)
  rw [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12]

private theorem ascii_days_bytes : dayNames.map ascii =
    [[77,111,110],[84,117,101],[87,101,100],[84,104,117],[70,114,105],[83,97,116],[83,117,110]] := by
  simp only [dayNames, List.map_cons, List.map_nil]
  have h1 : ascii "Mon" = [77,111,110] := ascii_eval _ ['M','o','n'] _ (by decide) (by decide) (by decide)
  have h2 : ascii "Tue" = [84,117,101] := ascii_eval _ ['T','u','e'] _ (by decide) (by decide) (by decide)
  have h3 : ascii "Wed" = [87,101,100] := ascii_eval _ ['W','e','d'] _ (by decide) (by decide) (by decide)
  have h4 : ascii "Thu" = [84,104,117] := ascii_eval _ ['T','h','u'] _ (by decide) (by decide) (by decide)
  have h5 : ascii "Fri" = [70,114,105] := ascii_eval _ ['F','r','i'] _ (by decide) (by decide) (by decide)
  have h6 : ascii "Sat" = [83,97,116] := ascii_eval _ ['S','a','t'] _ (by decide) (by decide) (by decide)
  have h7 : ascii "Sun" = [83,117,110] := ascii_eval _ ['S','u','n'] _ (by decide) (by decide) (by decide)
  rw [h1, h2, h3, h4, h5, h6, h7]

private theorem imfFixdate_props {v : Bytes} {t : Int} (h : imfFixdate v = some t) :
    (∀ b ∈ v, isFieldByte b = true) ∧
    (∀ b ∈ v, b ≠ 34) ∧
    trimOWS (32 :: v) = v ∧
    v.head?.all (!isOWS ·) = true := by
  unfold imfFixdate at h
  split at h
  · rename_i d1 d2 d3 a b m1 m2 m3 y1 y2 y3 y4 h1 h2 n1 n2 s1 s2
    dsimp only at h
    split at h
    · rename_i mi di hmi hdi
      split at h
      · rename_i hdigs
        have hm_mem : [m1, m2, m3] ∈ monthNames.map ascii := by
          have hm := List.findIdx?_eq_some_iff_getElem.mp hmi
          have hget : monthNames[mi]'(hm.1) ∈ monthNames := List.getElem_mem hm.1
          have heq : ascii (monthNames[mi]'(hm.1)) = [m1, m2, m3] := by
            have := hm.2.1; simpa using this
          rw [← heq]
          exact List.mem_map.mpr ⟨_, hget, rfl⟩
        have hd_mem : [d1, d2, d3] ∈ dayNames.map ascii := by
          have hd := List.findIdx?_eq_some_iff_getElem.mp hdi
          have hget : dayNames[di]'(hd.1) ∈ dayNames := List.getElem_mem hd.1
          have heq : ascii (dayNames[di]'(hd.1)) = [d1, d2, d3] := by
            have := hd.2.1; simpa using this
          rw [← heq]
          exact List.mem_map.mpr ⟨_, hget, rfl⟩
        rw [ascii_months_bytes] at hm_mem
        rw [ascii_days_bytes] at hd_mem
        have hm_fb : ∀ x ∈ [m1, m2, m3], isFieldByte x = true ∧ x ≠ 34 := by
          have hall : ∀ s ∈ ([[74,97,110],[70,101,98],[77,97,114],[65,112,114],[77,97,121],[74,117,110],
              [74,117,108],[65,117,103],[83,101,112],[79,99,116],[78,111,118],[68,101,99]] : List Bytes),
              ∀ x ∈ s, isFieldByte x = true ∧ x ≠ 34 := by decide
          exact hall _ hm_mem
        have hd_fb : ∀ x ∈ [d1, d2, d3], isFieldByte x = true ∧ x ≠ 34 := by
          have hall : ∀ s ∈ ([[77,111,110],[84,117,101],[87,101,100],[84,104,117],[70,114,105],[83,97,116],[83,117,110]] : List Bytes),
              ∀ x ∈ s, isFieldByte x = true ∧ x ≠ 34 := by decide
          exact hall _ hd_mem
        have hd1_nows : isOWS d1 = false := by
          have hall : ∀ s ∈ ([[77,111,110],[84,117,101],[87,101,100],[84,104,117],[70,114,105],[83,97,116],[83,117,110]] : List Bytes),
              ∀ c, s.head? = some c → isOWS c = false := by decide
          exact hall _ hd_mem d1 rfl
        simp only [List.all_eq_true, List.mem_cons, List.not_mem_nil, or_false] at hdigs
        have hfb : ∀ x ∈ [d1, d2, d3, 44, 32, a, b, 32, m1, m2, m3, 32, y1, y2, y3, y4, 32, h1, h2, 58, n1, n2, 58, s1, s2, 32, 71, 77, 84], isFieldByte x = true := by
          intro x hx
          simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
          rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
            rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
          · exact (hd_fb _ (by simp)).1
          · exact (hd_fb _ (by simp)).1
          · exact (hd_fb _ (by simp)).1
          · decide
          · decide
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · decide
          · exact (hm_fb _ (by simp)).1
          · exact (hm_fb _ (by simp)).1
          · exact (hm_fb _ (by simp)).1
          · decide
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · decide
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · decide
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · decide
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · exact isDigit_fieldByte (hdigs _ (by simp))
          · decide
          · decide
          · decide
          · decide
        have hnq : ∀ x ∈ [d1, d2, d3, 44, 32, a, b, 32, m1, m2, m3, 32, y1, y2, y3, y4, 32, h1, h2, 58, n1, n2, 58, s1, s2, 32, 71, 77, 84], x ≠ 34 := by
          intro x hx
          simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
          rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
            rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
          · exact (hd_fb _ (by simp)).2
          · exact (hd_fb _ (by simp)).2
          · exact (hd_fb _ (by simp)).2
          · decide
          · decide
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · decide
          · exact (hm_fb _ (by simp)).2
          · exact (hm_fb _ (by simp)).2
          · exact (hm_fb _ (by simp)).2
          · decide
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · decide
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · decide
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · decide
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · exact isDigit_ne_quote (hdigs _ (by simp))
          · decide
          · decide
          · decide
          · decide
        refine ⟨hfb, hnq, ?_, ?_⟩
        · exact trimOWS_of_non_ows_edges (a := d1) (b := 84) rfl hd1_nows rfl (by decide)
        · simp [hd1_nows]
      · cases h
    · cases h
  · cases h

private theorem decimalText_props (n : Nat) :
    decimalText n ≠ [] ∧
    (∀ b ∈ decimalText n, isDigit b = true) ∧
    trimOWS (32 :: decimalText n) = decimalText n ∧
    (decimalText n).head?.all (!isOWS ·) = true := by
  have hd := decimal_decimalText n
  have hiff := (decimal_iff (decimalText n) n).mp hd
  obtain ⟨hne, hdig, _⟩ := hiff
  cases hdt : decimalText n with
  | nil => exact absurd hdt hne
  | cons x xs =>
    have hx : isOWS x = false := isDigit_not_ows (hdig x (by simp [hdt]))
    have hlast : ∃ y, (x :: xs).getLast? = some y ∧ isOWS y = false := by
      have hne' : x :: xs ≠ [] := List.cons_ne_nil x xs
      refine ⟨(x :: xs).getLast hne', List.getLast?_eq_some_getLast hne', ?_⟩
      exact isDigit_not_ows (hdig _ (by rw [hdt]; exact List.getLast_mem hne'))
    obtain ⟨y, hyl, hy⟩ := hlast
    refine ⟨by simp, fun b hb => hdig b (by simpa [hdt] using hb), ?_, by simp [hx]⟩
    exact trimOWS_of_non_ows_edges rfl hx hyl hy

private theorem date_not_in_listResponseFields : listResponseFields.contains (ascii "date") = false := by
  have h1 : ascii "connection" = [99,111,110,110,101,99,116,105,111,110] := ascii_conn
  have h2 : ascii "transfer-encoding" = [116,114,97,110,115,102,101,114,45,101,110,99,111,100,105,110,103] := ascii_te
  have h3 : ascii "upgrade" = [117,112,103,114,97,100,101] := ascii_upg
  have h4 : ascii "allow" = [97,108,108,111,119] := ascii_eval _ ['a','l','l','o','w'] _ (by decide) (by decide) (by decide)
  have h5 : ascii "vary" = [118,97,114,121] := ascii_eval _ ['v','a','r','y'] _ (by decide) (by decide) (by decide)
  simp only [listResponseFields, List.map_cons, List.map_nil, h1, h2, h3, h4, h5, ascii_date]
  decide

private theorem cl_not_in_listResponseFields : listResponseFields.contains (ascii "content-length") = false := by
  have h1 : ascii "connection" = [99,111,110,110,101,99,116,105,111,110] := ascii_conn
  have h2 : ascii "transfer-encoding" = [116,114,97,110,115,102,101,114,45,101,110,99,111,100,105,110,103] := ascii_te
  have h3 : ascii "upgrade" = [117,112,103,114,97,100,101] := ascii_upg
  have h4 : ascii "allow" = [97,108,108,111,119] := ascii_eval _ ['a','l','l','o','w'] _ (by decide) (by decide) (by decide)
  have h5 : ascii "vary" = [118,97,114,121] := ascii_eval _ ['v','a','r','y'] _ (by decide) (by decide) (by decide)
  simp only [listResponseFields, List.map_cons, List.map_nil, h1, h2, h3, h4, h5, ascii_cl]
  decide

private theorem date_not_mem_listResponseFields : ([100, 97, 116, 101] : Bytes) ∉ listResponseFields := by
  have h := date_not_in_listResponseFields
  rw [ascii_date] at h
  intro hm
  exact Bool.false_ne_true (h.symm.trans (List.elem_eq_true_of_mem hm))

private theorem cl_not_mem_listResponseFields :
    ([99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] : Bytes) ∉ listResponseFields := by
  have h := cl_not_in_listResponseFields
  rw [ascii_cl] at h
  intro hm
  exact Bool.false_ne_true (h.symm.trans (List.elem_eq_true_of_mem hm))

private theorem ascii_server : ascii "server" = [115, 101, 114, 118, 101, 114] :=
  ascii_eval _ ['s','e','r','v','e','r'] _ rfl (by decide) rfl

private theorem commentDisallowedFields_bytes : commentDisallowedFields =
    [[99,111,110,110,101,99,116,105,111,110],
     [116,114,97,110,115,102,101,114,45,101,110,99,111,100,105,110,103],
     [117,112,103,114,97,100,101],
     [97,108,108,111,119]] := by
  unfold commentDisallowedFields
  simp only [List.map_cons, List.map_nil]
  congr 1; exact ascii_eval _ ['c','o','n','n','e','c','t','i','o','n'] _ rfl (by decide) rfl
  congr 1; exact ascii_eval _ ['t','r','a','n','s','f','e','r','-','e','n','c','o','d','i','n','g'] _ rfl (by decide) rfl
  congr 1; exact ascii_eval _ ['u','p','g','r','a','d','e'] _ rfl (by decide) rfl
  congr 1; exact ascii_eval _ ['a','l','l','o','w'] _ rfl (by decide) rfl

private theorem otherRoleFields_bytes : otherRoleFields =
    [[104,111,115,116], [101,120,112,101,99,116], [116,101],
     [97,117,116,104,111,114,105,122,97,116,105,111,110],
     [112,114,111,120,121,45,97,117,116,104,111,114,105,122,97,116,105,111,110],
     [112,114,111,120,121,45,97,117,116,104,101,110,116,105,99,97,116,101],
     [112,114,111,120,121,45,97,117,116,104,101,110,116,105,99,97,116,105,111,110,45,105,110,102,111],
     [97,103,101],
     [99,111,111,107,105,101], [114,97,110,103,101], [105,102,45,109,97,116,99,104],
     [105,102,45,110,111,110,101,45,109,97,116,99,104],
     [105,102,45,109,111,100,105,102,105,101,100,45,115,105,110,99,101],
     [105,102,45,117,110,109,111,100,105,102,105,101,100,45,115,105,110,99,101],
     [105,102,45,114,97,110,103,101], [109,97,120,45,102,111,114,119,97,114,100,115],
     [114,101,102,101,114,101,114], [102,114,111,109], [117,115,101,114,45,97,103,101,110,116],
     [118,105,97], [102,111,114,119,97,114,100,101,100]] := by
  simp only [otherRoleFields, List.map_cons, List.map_nil]
  have h1 := ascii_ofList "host" ['h','o','s','t'] (by decide) (by decide)
  have h2 := ascii_ofList "expect" ['e','x','p','e','c','t'] (by decide) (by decide)
  have h3 := ascii_ofList "te" ['t','e'] (by decide) (by decide)
  have h4 := ascii_ofList "authorization" ['a','u','t','h','o','r','i','z','a','t','i','o','n'] (by decide) (by decide)
  have h5 := ascii_ofList "proxy-authorization" ['p','r','o','x','y','-','a','u','t','h','o','r','i','z','a','t','i','o','n'] (by decide) (by decide)
  have h5a := ascii_ofList "proxy-authenticate" ['p','r','o','x','y','-','a','u','t','h','e','n','t','i','c','a','t','e'] (by decide) (by decide)
  have h5b := ascii_ofList "proxy-authentication-info" ['p','r','o','x','y','-','a','u','t','h','e','n','t','i','c','a','t','i','o','n','-','i','n','f','o'] (by decide) (by decide)
  have h5c := ascii_ofList "age" ['a','g','e'] (by decide) (by decide)
  have h6 := ascii_ofList "cookie" ['c','o','o','k','i','e'] (by decide) (by decide)
  have h7 := ascii_ofList "range" ['r','a','n','g','e'] (by decide) (by decide)
  have h8 := ascii_ofList "if-match" ['i','f','-','m','a','t','c','h'] (by decide) (by decide)
  have h9 := ascii_ofList "if-none-match" ['i','f','-','n','o','n','e','-','m','a','t','c','h'] (by decide) (by decide)
  have h10 := ascii_ofList "if-modified-since" ['i','f','-','m','o','d','i','f','i','e','d','-','s','i','n','c','e'] (by decide) (by decide)
  have h11 := ascii_ofList "if-unmodified-since" ['i','f','-','u','n','m','o','d','i','f','i','e','d','-','s','i','n','c','e'] (by decide) (by decide)
  have h12 := ascii_ofList "if-range" ['i','f','-','r','a','n','g','e'] (by decide) (by decide)
  have h13 := ascii_ofList "max-forwards" ['m','a','x','-','f','o','r','w','a','r','d','s'] (by decide) (by decide)
  have h14 := ascii_ofList "referer" ['r','e','f','e','r','e','r'] (by decide) (by decide)
  have h15 := ascii_ofList "from" ['f','r','o','m'] (by decide) (by decide)
  have h16 := ascii_ofList "user-agent" ['u','s','e','r','-','a','g','e','n','t'] (by decide) (by decide)
  have h17 := ascii_ofList "via" ['v','i','a'] (by decide) (by decide)
  have h18 := ascii_ofList "forwarded" ['f','o','r','w','a','r','d','e','d'] (by decide) (by decide)
  rw [h1, h2, h3, h4, h5, h5a, h5b, h5c, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18]
  decide

private theorem singleton_not_dup_of_nodup_names {fs : List RField}
    (h : ∀ f1 f2, f1 ∈ fs → f2 ∈ fs → f1.name = f2.name → f1 = f2)
    (hnd : fs.Nodup) (n : Bytes) : ¬ (fs.filter (·.name = n)).length > 1 := by
  have hsub : (fs.filter (·.name = n)).Nodup := hnd.filter _
  cases hflt : fs.filter (·.name = n) with
  | nil => simp
  | cons a tl =>
    cases tl with
    | nil => simp
    | cons b rest =>
      rw [hflt] at hsub
      have ha : a ∈ fs ∧ a.name = n := by
        have hm : a ∈ fs.filter (·.name = n) := by rw [hflt]; simp
        simpa [List.mem_filter] using hm
      have hb : b ∈ fs ∧ b.name = n := by
        have hm : b ∈ fs.filter (·.name = n) := by rw [hflt]; simp
        simpa [List.mem_filter] using hm
      have heq := h a b ha.1 hb.1 (ha.2.trans hb.2.symm)
      subst heq
      simp at hsub

/-- **Realizability of a canonical HTTP/1.1 200 response:** for any HTTP/1.1
request (other than `HEAD` or `CONNECT`), any `body : Bytes`, and any valid
`IMF-fixdate` within `[ctx.from_ - 5, ctx.to_ + 5]`, the canonical wire response
`canonical200 date body` satisfies `judgeResponse` with zero violations
(neither mandatory nor recommended). -/
theorem canonical200_conforms (req : Request) (date body : Bytes) (from_ to_ : Nat) (closed : Bool)
    (t : Int)
    (h11 : req.line.minor = 49)
    (hnoHead : req.line.method ≠ ascii "HEAD")
    (hnoConnect : req.line.method ≠ ascii "CONNECT")
    (hdate : imfFixdate date = some t)
    (htlo : (from_ : Int) - 5 ≤ t) (hthi : t ≤ (to_ : Int) + 5) :
    judgeResponse
      { request := some req, spec := {}, own := false, closed := closed,
        from_ := from_, to_ := to_, headMethod := false }
      (canonical200 date body) = [] := by
  obtain ⟨hd_fb, hd_nq, hd_trim, hd_head⟩ := imfFixdate_props hdate
  obtain ⟨hcl_ne, hcl_dig, hcl_trim, hcl_head⟩ := decimalText_props body.length
  let fs : List (Bytes × Bytes) :=
    [(ascii "Date", (32 : Byte) :: date),
     (ascii "Content-Type", (32 : Byte) :: ascii "application/json"),
     (ascii "Content-Length", (32 : Byte) :: decimalText body.length)]
  let wire : Bytes := ascii "HTTP/1.1 200 OK" ++ [13, 10] ++
    (fs.flatMap fun (n, v) => n ++ [58] ++ v ++ [13, 10]) ++ [13, 10]
  let rfields : List RField :=
    [{ name := ascii "date", value := date, afterColon := 32 :: date, bareLF := false },
     { name := ascii "content-type", value := ascii "application/json", afterColon := 32 :: ascii "application/json", bareLF := false },
     { name := ascii "content-length", value := decimalText body.length, afterColon := 32 :: decimalText body.length, bareLF := false }]
  let w : Written := ⟨some ⟨ascii "HTTP/1.1", 200, true⟩, rfields, [], false, wire.length⟩
  have hline : parseStatusLine (ascii "HTTP/1.1 200 OK") =
      some ⟨ascii "HTTP/1.1", 200, true⟩ := by
    rw [ascii_200_line, ascii_http11_resp]; rfl
  have hct_trim : trimOWS ((32 : Byte) :: ascii "application/json") = ascii "application/json" := by
    rw [ascii_app_json]; decide
  have hDateLo : (ascii "Date").map lower = ascii "date" := by rw [ascii_Date, ascii_date]; decide
  have hCTLo : (ascii "Content-Type").map lower = ascii "content-type" := by rw [ascii_CT, ascii_ct]; decide
  have hCLLo : (ascii "Content-Length").map lower = ascii "content-length" := by rw [ascii_CL, ascii_cl]; decide
  have hfields_eq : (fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }) = rfields := by
    simp only [fs, rfields, List.map_cons, List.map_nil, hDateLo, hCTLo, hCLLo, hd_trim, hct_trim, hcl_trim]
  have hrh : readHead (canonical200 date body) = some w := by
    have hs1 : ascii "HTTP/1.1 200 OK" ≠ [] := by rw [ascii_200_line]; decide
    have hs2 : ∀ b ∈ ascii "HTTP/1.1 200 OK", isLineByte b = true := by rw [ascii_200_line]; decide
    have hDate1 : ascii "Date" ≠ [] := by rw [ascii_Date]; decide
    have hDate2 : ∀ b ∈ ascii "Date", isTchar b = true := by rw [ascii_Date]; decide
    have hCT1 : ascii "Content-Type" ≠ [] := by rw [ascii_CT]; decide
    have hCT2 : ∀ b ∈ ascii "Content-Type", isTchar b = true := by rw [ascii_CT]; decide
    have hCL1 : ascii "Content-Length" ≠ [] := by rw [ascii_CL]; decide
    have hCL2 : ∀ b ∈ ascii "Content-Length", isTchar b = true := by rw [ascii_CL]; decide
    have h := readHead_complete (statusLine := ascii "HTTP/1.1 200 OK") (fs := fs) (rest := body)
      hs1 hs2 (by
        intro p hp
        simp only [fs, List.mem_cons, List.not_mem_nil, or_false] at hp
        rcases hp with rfl | rfl | rfl
        · refine ⟨hDate1, hDate2, fun b hb => ?_⟩
          simp only [List.mem_cons] at hb
          rcases hb with rfl | hb
          · decide
          · exact hd_fb b hb
        · refine ⟨hCT1, hCT2, fun b hb => ?_⟩
          simp only [ascii_app_json, List.mem_cons] at hb
          rcases hb with rfl | hb
          · decide
          · revert hb; revert b; decide
        · refine ⟨hCL1, hCL2, fun b hb => ?_⟩
          simp only [List.mem_cons] at hb
          rcases hb with rfl | hb
          · decide
          · exact isDigit_fieldByte (hcl_dig b hb))
    have h' : readHead (canonical200 date body) = some {
        line := parseStatusLine (ascii "HTTP/1.1 200 OK")
        fields := fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }
        badLines := []
        bareLF := false
        headLength := wire.length } := by simpa [canonical200, wire, fs] using h
    rw [h', hline, hfields_eq]
  unfold judgeResponse
  rw [judgeResponse.go.eq_def]
  rw [hrh]
  dsimp only
  have hdrop : (canonical200 date body).drop w.headLength = body := by
    change (wire ++ body).drop wire.length = body
    exact List.drop_left
  have hcl_dec : decimal? (decimalText body.length) = some body.length := decimal_decimalText body.length
  have hd_q : quotedPairsNecessary date = true := no_quote_quotedPairsNecessary hd_nq
  have hcl_q : quotedPairsNecessary (decimalText body.length) = true :=
    no_quote_quotedPairsNecessary (fun b hb => isDigit_ne_quote (hcl_dig b hb))
  have h_inv : ({} : ResponseSpec).invalidFields = [] := by
    simp only [ResponseSpec.invalidFields, ascii_ct, ascii_app_json]; decide
  have h_lm : ({} : ResponseSpec).lengthMismatch = none := by
    simp only [ResponseSpec.lengthMismatch, ascii_ct, ascii_cl]; decide
  have h_date_ne_ct : ascii "date" ≠ ascii "content-type" := ascii_ne_of_eval ascii_date ascii_ct (by decide)
  have h_date_ne_cl : ascii "date" ≠ ascii "content-length" := ascii_ne_of_eval ascii_date ascii_cl (by decide)
  have h_ct_ne_cl : ascii "content-type" ≠ ascii "content-length" := ascii_ne_of_eval ascii_ct ascii_cl (by decide)
  have h_rep_nil : (singletonResponseFields.filterMap fun n =>
      let k := (rfields.filter (·.name = n)).length
      if k > 1 then some (violation Req.respFieldNotRepeated s!"{showBytes n} appears on {k} field lines"
        "one field line" s!"{k}") else none) = [] := by
    rw [List.filterMap_eq_nil_iff]
    intro n _
    have hle : ¬ (rfields.filter (·.name = n)).length > 1 := by
      apply singleton_not_dup_of_nodup_names
      · intro f1 f2 h1 h2 heq
        simp only [rfields, List.mem_cons, List.not_mem_nil, or_false] at h1 h2
        rcases h1 with rfl | rfl | rfl <;> rcases h2 with rfl | rfl | rfl
        · rfl
        · exact absurd heq h_date_ne_ct
        · exact absurd heq h_date_ne_cl
        · exact absurd heq.symm h_date_ne_ct
        · rfl
        · exact absurd heq h_ct_ne_cl
        · exact absurd heq.symm h_date_ne_cl
        · exact absurd heq.symm h_ct_ne_cl
        · rfl
      · simp only [rfields, List.nodup_cons, List.mem_cons, List.not_mem_nil, or_false, List.nodup_nil, and_true]
        refine ⟨?_, ?_⟩
        · rintro (h | h)
          · exact h_date_ne_ct (congrArg RField.name h)
          · exact h_date_ne_cl (congrArg RField.name h)
        · exact ⟨fun h => h_ct_ne_cl (congrArg RField.name h), not_false⟩
    simp [hle]
  have hw_status : w.status = 200 := rfl
  have hw_te : w.listMembers "transfer-encoding" = [] := by
    simp [w, rfields, Written.listMembers, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_te]
  have hw_conn : w.listMembers "connection" = [] := by
    simp [w, rfields, Written.listMembers, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_conn]
  have hw_cl : w.get "content-length" = [decimalText body.length] := by
    simp [w, rfields, Written.get, ascii_date, ascii_ct, ascii_cl]
  have hw_has_date : w.has "date" = true := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl]
  have hw_has_cl : w.has "content-length" = true := by simp [Written.has, hw_cl]
  have hw_has_te : w.has "transfer-encoding" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_te]
  have hw_has_ka : w.has "keep-alive" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_ka]
  have hw_has_upg : w.has "upgrade" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_upg]
  have hw_has_pc : w.has "proxy-connection" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl, ascii_pc]
  have hw_has_ct : w.has "content-type" = true := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ct, ascii_cl]
  have hnoHead_any : Option.any (fun x => Decidable.decide (x.line.method = ascii "HEAD")) (some req) = false := by
    simp [hnoHead]
  have hnoConn_any : Option.any (fun x => Decidable.decide (x.line.method = ascii "CONNECT")) (some req) = false := by
    simp [hnoConnect]
  simp only [hw_status, hw_te, hw_cl, hdrop, hnoHead_any, hnoConn_any, Bool.false_eq_true,
    show ¬ (100 ≤ 200 ∧ 200 < 200 ∧ 200 ≠ 101) by decide,
    ↓reduceIte, List.getLast?_nil, reduceCtorEq, ne_eq, not_true_eq_false, List.head?_cons]
  rw [show injectionViolations ⟨some req, {}, false, closed, from_, to_, false⟩
      (canonical200 date body) ((canonical200 date body).take w.headLength) = [] by
    simp [injectionViolations, h_inv]]
  rw [List.nil_append]
  unfold judgeWritten
  dsimp only
  simp only [hw_status, hw_te, hw_conn, hw_cl, hw_has_date, hw_has_cl, hw_has_te, hw_has_ct,
    hnoHead_any, hnoConn_any, h_lm, ResponseSpec.bodyKnown, ResponseSpec.bodyRaises]
  have hw_fields : w.fields = rfields := rfl
  have hw_line : w.line = some ⟨ascii "HTTP/1.1", 200, true⟩ := rfl
  have hw_bad : w.badLines = [] := rfl
  have hw_bare : w.bareLF = false := rfl
  have h_date_not_role' : ([100, 97, 116, 101] : Bytes) ∉ otherRoleFields := by
    rw [otherRoleFields_bytes]; decide
  have h_cl_not_role' : ([99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] : Bytes) ∉ otherRoleFields := by
    rw [otherRoleFields_bytes]; decide
  have h_date_not_cd : ([100, 97, 116, 101] : Bytes) ∉ commentDisallowedFields := by
    rw [commentDisallowedFields_bytes]; decide
  have h_cl_not_cd : ([99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] : Bytes) ∉ commentDisallowedFields := by
    rw [commentDisallowedFields_bytes]; decide
  simp only [hw_fields, hw_line, hw_bad, hw_bare, h_rep_nil]
  simp only [rfields, List.filter_cons, List.filter_nil, List.map_cons, List.map_nil,
    List.filterMap_cons, List.filterMap_nil, List.flatMap_nil,
    List.any_cons, List.any_nil, List.take_succ_cons, List.append_nil,
    hw_has_ka, hw_has_upg, hw_has_pc,
    ascii_date, ascii_ct, ascii_cl, ascii_sc, ascii_wse, ascii_wsp, ascii_rack_pfx, ascii_ra, ascii_app_json, ascii_server]
  simp [h11, hcl_dec, hdate, htlo, hthi, hd_head, hcl_head, hd_q, hcl_q,
    date_not_mem_listResponseFields, cl_not_mem_listResponseFields, h_date_not_role', h_cl_not_role',
    h_date_not_cd, h_cl_not_cd]

/-- **Realizability of a canonical HTTP/1.1 204 No Content response:** for any
request and any valid `IMF-fixdate` within `[ctx.from_ - 5, ctx.to_ + 5]`, the
canonical wire response `canonical204 date` (carrying no `Content-Length`, no
`Transfer-Encoding`, and no body) satisfies `judgeResponse` with zero
violations. -/
theorem canonical204_conforms (req : Option Request) (date : Bytes) (from_ to_ : Nat) (closed : Bool)
    (t : Int) (hdate : imfFixdate date = some t)
    (htlo : (from_ : Int) - 5 ≤ t) (hthi : t ≤ (to_ : Int) + 5) :
    judgeResponse
      { request := req, spec := { status := 204, headers := [] }, own := false, closed := closed,
        from_ := from_, to_ := to_, headMethod := false }
      (canonical204 date) = [] := by
  obtain ⟨hd_fb, hd_nq, hd_trim, hd_head⟩ := imfFixdate_props hdate
  let fs : List (Bytes × Bytes) := [(ascii "Date", (32 : Byte) :: date)]
  let wire : Bytes := ascii "HTTP/1.1 204 No Content" ++ [13, 10] ++
    (fs.flatMap fun (n, v) => n ++ [58] ++ v ++ [13, 10]) ++ [13, 10]
  let rfields : List RField :=
    [{ name := ascii "date", value := date, afterColon := 32 :: date, bareLF := false }]
  let w : Written := ⟨some ⟨ascii "HTTP/1.1", 204, true⟩, rfields, [], false, wire.length⟩
  have hline : parseStatusLine (ascii "HTTP/1.1 204 No Content") =
      some ⟨ascii "HTTP/1.1", 204, true⟩ := by
    rw [ascii_204_line, ascii_http11_resp]; rfl
  have hDateLo : (ascii "Date").map lower = ascii "date" := by rw [ascii_Date, ascii_date]; decide
  have hfields_eq : (fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }) = rfields := by
    simp only [fs, rfields, List.map_cons, List.map_nil, hDateLo, hd_trim]
  have hrh : readHead (canonical204 date) = some w := by
    have hs1 : ascii "HTTP/1.1 204 No Content" ≠ [] := by rw [ascii_204_line]; decide
    have hs2 : ∀ b ∈ ascii "HTTP/1.1 204 No Content", isLineByte b = true := by rw [ascii_204_line]; decide
    have hDate1 : ascii "Date" ≠ [] := by rw [ascii_Date]; decide
    have hDate2 : ∀ b ∈ ascii "Date", isTchar b = true := by rw [ascii_Date]; decide
    have h := readHead_complete (statusLine := ascii "HTTP/1.1 204 No Content") (fs := fs) (rest := [])
      hs1 hs2 (by
        intro p hp
        simp only [fs, List.mem_cons, List.not_mem_nil, or_false] at hp
        rcases hp with rfl
        refine ⟨hDate1, hDate2, fun b hb => ?_⟩
        simp only [List.mem_cons] at hb
        rcases hb with rfl | hb
        · decide
        · exact hd_fb b hb)
    have h' : readHead (canonical204 date) = some {
        line := parseStatusLine (ascii "HTTP/1.1 204 No Content")
        fields := fs.map fun (n, v) => { name := n.map lower, value := trimOWS v, afterColon := v, bareLF := false }
        badLines := []
        bareLF := false
        headLength := wire.length } := by simpa [canonical204, wire, fs] using h
    rw [h', hline, hfields_eq]
  unfold judgeResponse
  rw [judgeResponse.go.eq_def]
  rw [hrh]
  dsimp only
  have hd_q : quotedPairsNecessary date = true := no_quote_quotedPairsNecessary hd_nq
  have h_inv : ({ status := 204, headers := [] } : ResponseSpec).invalidFields = [] := by decide
  have h_lm : ({ status := 204, headers := [] } : ResponseSpec).lengthMismatch = none := by decide
  have h_rep_nil : (singletonResponseFields.filterMap fun n =>
      let k := (rfields.filter (·.name = n)).length
      if k > 1 then some (violation Req.respFieldNotRepeated s!"{showBytes n} appears on {k} field lines"
        "one field line" s!"{k}") else none) = [] := by
    rw [List.filterMap_eq_nil_iff]
    intro n _
    by_cases h : ascii "date" = n <;> simp [rfields, h]
  have hw_status : w.status = 204 := rfl
  have hw_te : w.listMembers "transfer-encoding" = [] := by
    simp [w, rfields, Written.listMembers, Written.get, ascii_date, ascii_te]
  have hw_conn : w.listMembers "connection" = [] := by
    simp [w, rfields, Written.listMembers, Written.get, ascii_date, ascii_conn]
  have hw_cl : w.get "content-length" = [] := by
    simp [w, rfields, Written.get, ascii_date, ascii_cl]
  have hw_has_date : w.has "date" = true := by
    simp [w, rfields, Written.has, Written.get]
  have hw_has_cl : w.has "content-length" = false := by simp [Written.has, hw_cl]
  have hw_has_te : w.has "transfer-encoding" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_te]
  have hw_has_ka : w.has "keep-alive" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_ka]
  have hw_has_upg : w.has "upgrade" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_upg]
  have hw_has_pc : w.has "proxy-connection" = false := by
    simp [w, rfields, Written.has, Written.get, ascii_date, ascii_pc]
  have hdrop204 : (canonical204 date).drop w.headLength = [] := by
    change wire.drop wire.length = []
    simp
  simp only [hw_status, hdrop204, show ¬ (100 ≤ 204 ∧ 204 < 200 ∧ 204 ≠ 101) by decide,
    show ¬ (204 = 101) by decide, show ¬ (204 < 100) by decide,
    ↓reduceIte, true_or, false_or]
  rw [show injectionViolations ⟨req, { status := 204, headers := [] }, false, closed, from_, to_, false⟩
      (canonical204 date) ((canonical204 date).take w.headLength) = [] by
    simp [injectionViolations, h_inv]]
  rw [List.nil_append]
  unfold judgeWritten
  dsimp only
  simp only [hw_status, hw_te, hw_conn, hw_cl, hw_has_date, hw_has_cl, hw_has_te, h_lm,
    ResponseSpec.bodyKnown, ResponseSpec.bodyRaises]
  have hw_fields : w.fields = rfields := rfl
  have hw_line : w.line = some ⟨ascii "HTTP/1.1", 204, true⟩ := rfl
  have hw_bad : w.badLines = [] := rfl
  have hw_bare : w.bareLF = false := rfl
  have h_date_not_role' : ([100, 97, 116, 101] : Bytes) ∉ otherRoleFields := by
    rw [otherRoleFields_bytes]; decide
  have h_date_not_cd : ([100, 97, 116, 101] : Bytes) ∉ commentDisallowedFields := by
    rw [commentDisallowedFields_bytes]; decide
  simp only [hw_fields, hw_line, hw_bad, hw_bare, h_rep_nil]
  simp only [rfields, List.filter_cons, List.filter_nil, List.map_nil,
    List.filterMap_cons, List.filterMap_nil, List.flatMap_nil,
    List.any_nil, List.length_nil, List.take_succ_cons, List.append_nil,
    hw_has_ka, hw_has_upg, hw_has_pc,
    ascii_date, ascii_ct, ascii_cl, ascii_sc, ascii_wse, ascii_wsp, ascii_rack_pfx, ascii_ra, ascii_server]
  simp [hdate, htlo, hthi, hd_head, hd_q, date_not_mem_listResponseFields, h_date_not_role',
    hw_has_cl, hw_has_te, h_date_not_cd]

/-! ## 206 multipart/byteranges and OPTIONS response rules -/

/-- **206 `multipart/byteranges` boundary requirement (RFC 9110 §15.3.7.2):**
whenever a 206 response carries `Content-Type: multipart/byteranges` without a
non-empty `boundary` parameter, `judgeWritten` emits a `Req.resp206Multipart`
violation. -/
theorem judgeWritten_206_multipart_boundary (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (h206 : w.status = 206)
    (hmp : ((w.get "content-type").filter fun ct => mediaTypeBase ct = ascii "multipart/byteranges") ≠ [])
    (hnob : ¬ ((w.get "content-type").filter fun ct => mediaTypeBase ct = ascii "multipart/byteranges").any hasBoundaryParam = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.resp206Multipart := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.resp206Multipart
    "the multipart/byteranges 206 response carries no non-empty boundary parameter"
    "Content-Type: multipart/byteranges; boundary=..."
    (showBytes (joinWith (ascii ", ") ((w.get "content-type").filter fun ct => mediaTypeBase ct = ascii "multipart/byteranges"))), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; right
  left
  simp only [h206, ↓reduceIte, List.mem_append]
  left; left; right
  simp [hmp, hnob]

/-- **206 `multipart/byteranges` single-range prohibition (RFC 9110 §15.3.7.2):**
whenever a server generates a `multipart/byteranges` 206 response to a
single-range request, `judgeWritten` emits a `Req.resp206Multipart` violation. -/
theorem judgeWritten_206_multipart_single_range (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (h206 : w.status = 206)
    (hmp : ((w.get "content-type").filter fun ct => mediaTypeBase ct = ascii "multipart/byteranges") ≠ [])
    (hsingle : isSingleRangeRequest ctx.request = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.resp206Multipart := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.resp206Multipart
    "the server generated a multipart/byteranges 206 response to a single-range request"
    "a single-part 206 response with Content-Range"
    (showBytes (joinWith (ascii ", ") ((w.get "content-type").filter fun ct => mediaTypeBase ct = ascii "multipart/byteranges"))), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; right
  left
  simp only [h206, ↓reduceIte, List.mem_append]
  left; right
  simp [hmp, hsingle]

/-- **Server-answered `OPTIONS` feature header recommendation (RFC 9110 §9.3.7):**
whenever the server itself writes a 2xx response to `OPTIONS` with no
feature-indicating header (such as `Allow`), `judgeWritten` emits a
`Req.respOptionsAllow` violation. -/
theorem judgeWritten_own_options_2xx_allow (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hown : ctx.own = true)
    (hopt : ctx.request.any (·.line.method = ascii "OPTIONS") = true)
    (hlo : 200 ≤ w.status) (hhi : w.status < 300)
    (hnof : ¬ optionsFeatureFields.any (fun n => w.fields.any (·.name = n)) = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.respOptionsAllow := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.respOptionsAllow
    "the server's 2xx response to OPTIONS carries no feature-indicating header (such as Allow)"
    "Allow or another feature-indicating header" "(absent)", ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; right
  simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
  left; left; left; left; left; right
  simp [hopt, hlo, hhi, hnof]

/-! ## Role statuses, 401 challenges, 301 Location, Retry-After, and 206 If-Range -/

/-- **Proxy/gateway status codes prohibited from origin servers (RFC 9110 §2.2):**
whenever the server itself generates a proxy/gateway status code (`203`, `407`,
`502`, `504`), `judgeWritten` emits a `Req.respRoleElements` violation. -/
theorem judgeWritten_own_other_role_status (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hown : ctx.own = true)
    (hstat : otherRoleStatuses.contains w.status = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.respRoleElements := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.respRoleElements
    s!"the server generated status {w.status}, a status code of another role"
    "no proxy or gateway status code (203, 407, 502, 504)" (toString w.status), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; right
  right
  simp [hown, List.contains_iff_mem.mp hstat]

/-- **401 `WWW-Authenticate` challenge syntax (RFC 9110 §11.6.1):**
whenever the server itself generates a `401` response whose `WWW-Authenticate`
field(s) do not match `1#challenge`, `judgeWritten` emits a `Req.resp401Challenge`
violation. -/
theorem judgeWritten_own_401_challenge (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hown : ctx.own = true)
    (h401 : w.status = 401)
    (hbad : ¬ (w.get "www-authenticate").all isChallengeList = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.resp401Challenge := by
  unfold judgeWritten
  dsimp +zetaHave only
  by_cases hemp : w.get "www-authenticate" = []
  · refine ⟨violation Req.resp401Challenge "the 401 response carries no WWW-Authenticate field"
      "a challenge (auth-scheme [ 1*SP ( token68 / #auth-param ) ])" "(absent)", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; right
    simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
    left; left; left; left; right
    simp [h401, hemp]
  · refine ⟨violation Req.resp401Challenge
      "the 401 response's WWW-Authenticate field does not match the challenge grammar"
      "1#challenge (auth-scheme [ 1*SP ( token68 / #auth-param ) ])"
      (showBytes (joinWith (ascii ", ") (w.get "www-authenticate"))), ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; right
    simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
    left; left; left; left; right
    simp [h401, hemp, hbad]

/-- **301 `Location` URI-reference syntax (RFC 9110 §10.2.2, §15.4.2):**
whenever the server itself generates a `301` response whose `Location` field(s)
do not match `URI-reference`, `judgeWritten` emits a `Req.resp301Location`
violation. -/
theorem judgeWritten_own_301_location_syntax (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hown : ctx.own = true)
    (h301 : w.status = 301)
    (hbad : ¬ (w.get "location").all isUriReference = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.resp301Location := by
  unfold judgeWritten
  dsimp +zetaHave only
  by_cases hemp : w.get "location" = []
  · refine ⟨violation Req.resp301Location "the 301 response carries no Location field"
      "a Location field containing a URI-reference" "(absent)", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; right
    simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
    left; left; left; left; left; left; left; left; left; right
    simp [h301, hemp]
  · refine ⟨violation Req.resp301Location
      "the 301 response's Location field is not a valid URI-reference"
      "URI-reference (RFC 9110 §10.2.2)"
      (showBytes (joinWith (ascii ", ") (w.get "location"))), ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; right
    simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
    left; left; left; left; left; left; left; left; left; right
    simp [h301, hemp, hbad]

/-- **Server-generated `Retry-After` syntax (RFC 9110 §10.2.3, §2.2):**
whenever the server generates a `Retry-After` header whose value is neither an
`IMF-fixdate` nor `delay-seconds` (`1*DIGIT`), `judgeWritten` emits a
`Req.respSyntax` violation. -/
theorem judgeWritten_retry_after_invalid (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (f : RField) (hf : f ∈ w.fields)
    (hown : ctx.own = true)
    (hname : f.name = ascii "retry-after")
    (hbad : isRetryAfter f.value = false) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.respSyntax := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.respSyntax
    "the Retry-After the server generated is neither an IMF-fixdate nor delay-seconds"
    "IMF-fixdate or 1*DIGIT" (showBytes f.value), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; left; left; left; left; left
  right
  simp only [List.mem_filterMap, List.mem_filter]
  exact ⟨f, ⟨⟨hf, by simp [hown]⟩, by simp [hname]⟩, by simp [hbad]⟩

/-- **206 `If-Range` extra representation header avoidance (RFC 9110 §15.3.7):**
whenever a server generates an extra representation header field (such as
`Content-Type` other than `multipart/byteranges`, `Content-Encoding`,
`Content-Language`, or `Last-Modified`) on a `206` response to a request with
`If-Range`, `judgeWritten` emits a `Req.resp206IfRange` violation. -/
theorem judgeWritten_206_if_range_extra_rep (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (f : RField) (hf : f ∈ w.fields)
    (hown : ctx.own = true)
    (h206 : w.status = 206)
    (hir : (ctx.request.any fun r => fieldValues r.fields (ascii "if-range") ≠ []) = true)
    (hrep : representationFields.contains f.name = true)
    (hnotmp : ¬ (f.name = ascii "content-type" ∧ mediaTypeBase f.value = ascii "multipart/byteranges")) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.resp206IfRange := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.resp206IfRange
    s!"the server generated extra representation header {showBytes f.name} in a 206 response to an If-Range request"
    "no extra representation header fields beyond those required"
    (showBytes f.name), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; right
  left
  simp only [h206, ↓reduceIte, List.mem_append]
  right
  simp only [hir, ↓reduceIte, List.mem_map, List.mem_filter]
  exact ⟨f, ⟨⟨hf, by simp [hown]⟩, by simp [List.contains_iff_mem.mp hrep, hnotmp]⟩, rfl⟩

/-! ## No-content framing, media-type parameters, `TE` qvalues, and `quoted-pair` scoping -/

/-- **204 framing prohibition (RFC 9110 §8.6, RFC 9112 §6.1):** any 204 response
carrying `Content-Length` or `Transfer-Encoding` is flagged by `judgeWritten`
under `Req.noContentStatus`. -/
theorem judgeWritten_204_no_framing (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (h204 : w.status = 204)
    (hbad : w.has "content-length" = true ∨ w.has "transfer-encoding" = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.noContentStatus := by
  unfold judgeWritten
  dsimp +zetaHave only
  rcases hbad with hcl | hte
  · let n := "content-length"
    refine ⟨violation Req.noContentStatus s!"a {w.status} response carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; left; right
    simp [h204, hcl, n]
  · let n := "transfer-encoding"
    refine ⟨violation Req.noContentStatus s!"a {w.status} response carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; left; right
    simp [h204, hte, n]

/-- **101 framing prohibition (RFC 9110 §8.6, §15.2.2, RFC 9112 §6.1):** any 101
response carrying `Content-Length` or `Transfer-Encoding` is flagged by
`judgeWritten` under `Req.noContentStatus`. -/
theorem judgeWritten_101_no_framing (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (h101 : w.status = 101)
    (hbad : w.has "content-length" = true ∨ w.has "transfer-encoding" = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.noContentStatus := by
  unfold judgeWritten
  dsimp +zetaHave only
  rcases hbad with hcl | hte
  · let n := "content-length"
    refine ⟨violation Req.noContentStatus s!"a {w.status} response carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; left; right
    simp [h101, hcl, n]
  · let n := "transfer-encoding"
    refine ⟨violation Req.noContentStatus s!"a {w.status} response carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; left; right
    simp [h101, hte, n]

/-- **2xx CONNECT framing prohibition (RFC 9110 §8.6, §9.3.6, RFC 9112 §6.1):**
any 2xx response to `CONNECT` carrying `Content-Length` or `Transfer-Encoding`
is flagged by `judgeWritten` under `Req.connectResponse`. -/
theorem judgeWritten_connect_2xx_no_framing (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hconn : ctx.request.any (·.line.method = ascii "CONNECT") = true)
    (hlo : 200 ≤ w.status) (hhi : w.status < 300)
    (hbad : w.has "content-length" = true ∨ w.has "transfer-encoding" = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.connectResponse := by
  unfold judgeWritten
  dsimp +zetaHave only
  rcases hbad with hcl | hte
  · let n := "content-length"
    refine ⟨violation Req.connectResponse s!"a {w.status} response to CONNECT carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; right
    simp [hconn, hlo, hhi, hcl, n]
  · let n := "transfer-encoding"
    refine ⟨violation Req.connectResponse s!"a {w.status} response to CONNECT carries {n}" s!"no {n}" "present", ?_, rfl⟩
    simp only [List.mem_append]
    left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
    left; left; left; right
    simp [hconn, hlo, hhi, hte, n]

/-- **204 unexpected body octets (RFC 9112 §6.3, RFC 9110 §15.3.5):** whenever a
204 response (to a non-HEAD, non-CONNECT request) is followed by unexpected body
octets, `judgeResponse` flags them under `Req.noContentStatus`. -/
theorem judgeResponse_204_unexpected_body (ctx : ResponseContext) (bs : Bytes) (w : Written)
    (hrh : readHead bs = some w) (h204 : w.status = 204)
    (hnoHead : ¬ (ctx.headMethod = true ∨ ctx.request.any (·.line.method = ascii "HEAD") = true))
    (hnoConn : ctx.request.any (·.line.method = ascii "CONNECT") = false)
    (hrest : bs.drop w.headLength ≠ []) :
    ∃ v ∈ judgeResponse ctx bs, v.requirement = Req.noContentStatus := by
  unfold judgeResponse
  rw [judgeResponse.go.eq_def, hrh]
  dsimp only
  simp only [h204, hnoConn, show ¬ (100 ≤ 204 ∧ 204 < 200 ∧ 204 ≠ 101) by decide,
    show ¬ (204 = 101) by decide, show ¬ (204 < 100) by decide,
    Bool.false_eq_true, false_and, or_self, true_or, ↓reduceIte]
  refine ⟨violation Req.noContentStatus s!"a {w.status} response carries content"
    "no content" (showBytes (([] ++ bs.drop w.headLength).take 60)), ?_, rfl⟩
  simp only [List.mem_append]
  right
  unfold judgeWritten
  dsimp +zetaHave only
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
  left; left; right
  simp [h204, hnoHead, hrest]

/-- **HEAD unexpected body octets (RFC 9110 §9.3.2, RFC 9112 §6.3):** whenever a
final response to a `HEAD` request is followed by unexpected body octets,
`judgeResponse` flags them under `Req.headNoContent`. -/
theorem judgeResponse_head_unexpected_body (ctx : ResponseContext) (bs : Bytes) (w : Written)
    (hrh : readHead bs = some w)
    (hfinal : 200 ≤ w.status)
    (hhead : ctx.headMethod = true)
    (hnoConn : ctx.request.any (·.line.method = ascii "CONNECT") = false)
    (hrest : bs.drop w.headLength ≠ []) :
    ∃ v ∈ judgeResponse ctx bs, v.requirement = Req.headNoContent := by
  unfold judgeResponse
  rw [judgeResponse.go.eq_def, hrh]
  dsimp only
  have hnot1xx : ¬ (100 ≤ w.status ∧ w.status < 200 ∧ w.status ≠ 101) := by omega
  have hnot101 : ¬ (w.status = 101) := by omega
  have hnotlt100 : ¬ (w.status < 100) := by omega
  simp only [hnot1xx, hnot101, hnotlt100, hhead, hnoConn,
    Bool.false_eq_true, false_and, or_self, or_true, true_or, ↓reduceIte]
  refine ⟨violation Req.headNoContent "the response to a HEAD request carries content"
    "no content" (showBytes (([] ++ bs.drop w.headLength).take 60)), ?_, rfl⟩
  simp only [List.mem_append]
  right
  unfold judgeWritten
  dsimp +zetaHave only
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; left; left; right
  left; left; right
  simp [hhead, hrest]

/-- **`strictMediaType` accepts empty parameters (RFC 9110 §5.6.6):**
`parameters = *( OWS ";" OWS [ parameter ] )` allows trailing or consecutive
semicolons such as `text/plain;` and `text/plain; ; charset=utf-8`. -/
theorem strictMediaType_empty_param :
    strictMediaType (ascii "text/plain;") = true ∧
    strictMediaType (ascii "text/plain; ; charset=utf-8") = true := by
  have h1 : ascii "text/plain;" = [116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 59] :=
    ascii_eval _ ['t','e','x','t','/','p','l','a','i','n',';'] _ (by decide) (by decide) (by decide)
  have h2 : ascii "text/plain; ; charset=utf-8" =
      [116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 59, 32, 59, 32, 99, 104, 97, 114, 115, 101, 116, 61, 117, 116, 102, 45, 56] :=
    ascii_eval _ ['t','e','x','t','/','p','l','a','i','n',';',' ',';',' ','c','h','a','r','s','e','t','=','u','t','f','-','8'] _
      (by decide) (by decide) (by decide)
  rw [h1, h2]
  decide

/-- **`isZeroQvalue` digit-count soundness (RFC 9110 §12.4.2):** every accepted
zero qvalue is either `"0"` or `"0."` followed by at most 3 `"0"` digits
(`0*3DIGIT`), rejecting `"0.0000"`. -/
theorem isZeroQvalue_max_3_digits {v : Bytes} (h : isZeroQvalue v = true) :
    v = [48] ∨ ∃ rest, v = 48 :: 46 :: rest ∧ rest.length ≤ 3 ∧ ∀ b ∈ rest, b = 48 := by
  unfold isZeroQvalue at h
  split at h
  · exact Or.inl rfl
  · rename_i rest
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, beq_iff_eq] at h
    exact Or.inr ⟨rest, rfl, h.1, h.2⟩
  · cases h

/-- **`teMemberAcceptable` quoted-string & qvalue handling (RFC 9110 §10.1.4,
§12.4.2):** semicolons inside `quoted-string` parameter values do not split
parameters (so `gzip;foo="a;q=0"` stays acceptable), and `q=0.0000` is not
treated as a valid zero qvalue while `q=0.000` is. -/
theorem teMemberAcceptable_quoted_param :
    teMemberAcceptable (ascii "gzip;foo=\"a;q=0\"") = some (ascii "gzip") ∧
    teMemberAcceptable (ascii "gzip;q=0.0000") = some (ascii "gzip") ∧
    teMemberAcceptable (ascii "gzip;q=0.000") = none := by
  have h1 : ascii "gzip;foo=\"a;q=0\"" = [103, 122, 105, 112, 59, 102, 111, 111, 61, 34, 97, 59, 113, 61, 48, 34] :=
    ascii_eval _ ['g','z','i','p',';','f','o','o','=','"','a',';','q','=','0','"'] _ (by decide) (by decide) (by decide)
  have h2 : ascii "gzip;q=0.0000" = [103, 122, 105, 112, 59, 113, 61, 48, 46, 48, 48, 48, 48] :=
    ascii_eval _ ['g','z','i','p',';','q','=','0','.','0','0','0','0'] _ (by decide) (by decide) (by decide)
  have h3 : ascii "gzip;q=0.000" = [103, 122, 105, 112, 59, 113, 61, 48, 46, 48, 48, 48] :=
    ascii_eval _ ['g','z','i','p',';','q','=','0','.','0','0','0'] _ (by decide) (by decide) (by decide)
  have hg : ascii "gzip" = [103, 122, 105, 112] :=
    ascii_eval _ ['g','z','i','p'] _ (by decide) (by decide) (by decide)
  have hxg : ascii "x-gzip" = [120, 45, 103, 122, 105, 112] :=
    ascii_eval _ ['x','-','g','z','i','p'] _ (by decide) (by decide) (by decide)
  have hxc : ascii "x-compress" = [120, 45, 99, 111, 109, 112, 114, 101, 115, 115] :=
    ascii_eval _ ['x','-','c','o','m','p','r','e','s','s'] _ (by decide) (by decide) (by decide)
  have htr : ascii "trailers" = [116, 114, 97, 105, 108, 101, 114, 115] :=
    ascii_eval _ ['t','r','a','i','l','e','r','s'] _ (by decide) (by decide) (by decide)
  have hq : ascii "q" = [113] :=
    ascii_eval _ ['q'] _ (by decide) (by decide) (by decide)
  simp only [teMemberAcceptable, canonicalCoding, h1, h2, h3, hg, hxg, hxc, htr, hq]
  decide

private theorem req_ne_of_id_ne {r₁ r₂ : Requirement} (h : r₁.id ≠ r₂.id) : r₁ ≠ r₂ :=
  fun heq => h (congrArg Requirement.id heq)

/-- **`quotedPairsNecessary` scoping (RFC 9110 §5.6.4):** when no field of a
response belongs to `quotedStringResponseFields`, `judgeWritten` never emits a
`Req.respCommonForm` violation for unnecessary `quoted-pair`s. -/
theorem judgeWritten_quotedPairs_scoped (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hno : ∀ f ∈ w.fields, quotedStringResponseFields.contains f.name = false) :
    ∀ v ∈ judgeWritten ctx interim w content chunked trailing,
      v.requirement = Req.respCommonForm →
      v.expected ≠ "a quoted-pair only before DQUOTE or backslash" := by
  unfold judgeWritten
  dsimp only
  have hnotcf : ∀ {r : Requirement} {m e o : String}, r.id ≠ Req.respCommonForm.id →
      ∀ v ∈ [violation r m e o], v.requirement = Req.respCommonForm →
      v.expected ≠ "a quoted-pair only before DQUOTE or backslash" := by
    intro r m e o hr v hv hreq
    simp only [List.mem_singleton] at hv; subst hv
    exact absurd hreq (req_ne_of_id_ne hr)
  have hbadreq : ∀ {r : Requirement} {m e o : String}, r.id ≠ Req.respCommonForm.id →
      (violation r m e o).requirement = Req.respCommonForm →
      (violation r m e o).expected ≠ "a quoted-pair only before DQUOTE or backslash" := by
    intro r m e o hr hreq
    exact absurd hreq (req_ne_of_id_ne hr)
  repeat apply forall_mem_append
  -- 1..7: syntaxV
  · cases w.line with
    | none => exact hnotcf (by decide)
    | some l => apply forall_mem_nil_ite; intro _; exact hnotcf (by decide)
  · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
  · cases chunked with
    | none => intro _ h; cases h
    | some c =>
      apply forall_mem_append
      · apply forall_mem_nil_ite; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  · apply forall_mem_ite_nil; intro _
    cases (w.get "content-length").head? >>= decimal? with
    | none => intro _ h; cases h
    | some n =>
      apply forall_mem_nil_ite; intro _
      by_cases hlt : content.length + trailing.length < n
      · simp only [hlt, ↓reduceIte]; apply forall_mem_nil_ite; intro _; exact hnotcf (by decide)
      · simp only [hlt, ↓reduceIte]; apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  -- 8: version
  · cases w.line with
    | none => intro _ h; cases h
    | some l => apply forall_mem_nil_ite; intro _; exact hnotcf (by decide)
  -- 9: dates
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · intro v hv; simp only [List.mem_flatMap] at hv; rcases hv with ⟨_, _, hv⟩
      split at hv
      · exact hnotcf (by decide) v hv
      · exact forall_mem_nil_ite (fun _ => hnotcf (by decide)) v hv
  -- 10: repeated
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  -- 11: framing
  · repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _
      intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _
      intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _
      split <;> exact hnotcf (by decide)
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩
      split at hv
      · split at hv <;> cases hv; exact hbadreq (by decide)
      · cases hv
  -- 12: partialAndRange
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _
      repeat apply forall_mem_append
      · split
        · exact hnotcf (by decide)
        · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _
        intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _
      split
      · exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  -- 13: own
  · apply forall_mem_nil_ite; intro _
    repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _
      split
      · exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _
      repeat apply forall_mem_append
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · cases ctx.request with
        | none => intro _ h; cases h
        | some r =>
          intro v hv; simp only [List.mem_flatMap, List.mem_filterMap] at hv
          rcases hv with ⟨_, _, _, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _
      split
      · exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · cases ctx.request with
      | none => intro _ h; cases h
      | some r =>
        dsimp only; split
        · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
        · intro _ h; cases h
  -- 14: lists
  · intro v hv; simp only [List.mem_filterMap] at hv
    rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  -- 15: commonForm
  · apply forall_mem_append
    · intro v hv _
      simp only [List.mem_filterMap] at hv
      rcases hv with ⟨f, _, hv⟩
      split at hv
      · cases hv
      · cases hv
        intro heq
        dsimp only [violation] at heq
        have hlast := congrArg (fun s => s.toList.reverse.head?) heq
        simp only [toString, String.toList_append, List.reverse_append] at hlast
        have h1 : (": value".toList.reverse ++ (showBytes f.name).toList.reverse).head? = some 'e' := rfl
        rw [h1] at hlast
        exact absurd hlast (by decide)
    · intro v hv _
      simp only [List.mem_map, List.mem_filter] at hv
      rcases hv with ⟨f, ⟨hf1, hf2⟩, _⟩
      rw [hno f hf1.1] at hf2
      simp at hf2
  -- 16: hop
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
  -- 17: roles
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  -- 18: upgrade
  · apply forall_mem_nil_ite; intro _
    repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · split
      · exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  -- 19: websocket
  · intro v hv; simp only [List.mem_flatMap, List.mem_filterMap] at hv
    rcases hv with ⟨_, _, _, _, hv⟩
    generalize @List.contains Bytes _ _ _ = b at hv
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hv
      subst hv; exact hbadreq (by decide)
    · simp at hv
  -- 20: cookies
  · apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
  -- 21: rack
  · apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  -- 22: trailers
  · cases chunked with
    | none => intro _ h; cases h
    | some c =>
      apply forall_mem_append
      · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
      · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
  -- 23: notModified
  · apply forall_mem_nil_ite; intro _
    apply forall_mem_append
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
  -- 24: interims
  · intro v hv; simp only [List.mem_flatMap] at hv
    rcases hv with ⟨i, _, hv⟩
    revert v hv
    repeat apply forall_mem_append
    · cases i.line with
      | none => exact hnotcf (by decide)
      | some l => apply forall_mem_nil_ite; intro _; exact hnotcf (by decide)
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · intro v hv; simp only [List.mem_map] at hv; rcases hv with ⟨_, _, rfl⟩; exact hbadreq (by decide)
    · intro v hv; simp only [List.mem_filterMap] at hv
      rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
  -- 25: interimTo10 ++ statusRange ++ comments
  · repeat apply forall_mem_append
    · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_append
      · cases w.line with
        | none => apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
        | some _ =>
          apply forall_mem_ite_nil; intro _
          apply forall_mem_append
          · exact hnotcf (by decide)
          · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
      · apply forall_mem_ite_nil; intro _; exact hnotcf (by decide)
    · apply forall_mem_append
      · intro v hv; simp only [List.mem_filterMap] at hv
        rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)
      · intro v hv; simp only [List.mem_filterMap] at hv
        rcases hv with ⟨_, _, hv⟩; split at hv <;> cases hv; exact hbadreq (by decide)

/-- **Mandatory `GET` and `HEAD` support (RFC 9110 §9.1):**
whenever the server itself answers `501 (Not Implemented)` to a `GET` or `HEAD`
request without `Transfer-Encoding`, `judgeWritten` emits a `Req.methodsGetHead`
violation. -/
theorem judgeWritten_own_get_head_501 (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (hown : ctx.own = true)
    (h501 : w.status = 501)
    (hreq : ctx.request.any (fun r => mandatoryMethods.contains r.line.method ∧
      fieldValues r.fields (ascii "transfer-encoding") = []) = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.methodsGetHead := by
  unfold judgeWritten
  dsimp +zetaHave only
  refine ⟨violation Req.methodsGetHead
    "the server answered 501 (Not Implemented) to a GET or HEAD request"
    "support for GET and HEAD" "501", ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; left; left; left; left; left; right
  simp only [hown, not_true_eq_false, ↓reduceIte, List.mem_append]
  left; right
  simp only [h501, hreq, and_self, ↓reduceIte, List.mem_singleton]

/-- **`Upgrade` requires `Connection: upgrade` (RFC 9110 §7.8, §7.6.1):**
whenever a server sends `101 (Switching Protocols)` for an HTTP/1.1 request whose
`Connection` header does not list `upgrade`, `judgeWritten` emits a
`Req.upgradeOnlyOffered` violation. -/
theorem judgeWritten_101_without_connection_upgrade (ctx : ResponseContext) (interim : List Written)
    (w : Written) (content : Bytes) (chunked : Option ChunkedContent) (trailing : Bytes)
    (req : Request) (hreq : ctx.request = some req)
    (h101 : w.status = 101) (hminor : req.line.minor ≠ 48)
    (hnoconn : ¬ (connectionOptions req.fields).contains (ascii "upgrade") = true) :
    ∃ v ∈ judgeWritten ctx interim w content chunked trailing, v.requirement = Req.upgradeOnlyOffered := by
  unfold judgeWritten
  dsimp +zetaHave only
  have hoff : upgradeProtocols req.fields = [] := by
    unfold upgradeProtocols
    simp only [hnoconn, Bool.false_eq_true, ↓reduceIte]
  refine ⟨violation Req.upgradeOnlyOffered
    "the server switched to a protocol the request did not offer"
    (showBytes (joinWith (ascii ", ") []))
    (showBytes (joinWith (ascii ", ") ((w.listMembers "upgrade").map fun p => p.takeWhile (· ≠ 47)))), ?_, rfl⟩
  simp only [List.mem_append]
  left; left; left; left; left; left; left; right
  simp [h101, hreq, hminor, hoff]

end RackProof.Rack
