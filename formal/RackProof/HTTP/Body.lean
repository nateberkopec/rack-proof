import RackProof.Constants
import RackProof.HTTP.Head

/-!
# Message body framing

RFC 9112 §6 frames a request body either by `Content-Length` or by the chunked
transfer coding (§7.1). This module decodes a chunked body, following the
grammar of RFC 9112 §7.1 exactly:

```
chunked-body   = *chunk last-chunk trailer-section CRLF
chunk          = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
chunk-size     = 1*HEXDIG
last-chunk     = 1*("0") [ chunk-ext ] CRLF
chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
chunk-ext-name = token
chunk-ext-val  = token / quoted-string
trailer-section = *( field-line CRLF )
```

Chunk sizes are natural numbers, so no size overflows. Only the start-line and
field lines may be terminated by a bare LF (RFC 9112 §2.2); trailer fields are
field lines, chunk-size lines are not.

`RackProof.Proofs.Body` defines the declarative specification `ChunkedEncodes`
for the strict CRLF form (`decodeChunked false`) and proves soundness,
completeness, uniqueness, stability, and prefix incompleteness. -/

namespace RackProof.HTTP

open RackProof

/-- Result of decoding a chunked body from the start of a byte stream. -/
inductive Chunked where
  /-- The body is complete: its content, its trailer fields, the total length
  of its chunk extensions, and how many octets of the stream it occupies. -/
  | done (content : Bytes) (trailers : List Field) (extLength : Nat) (wire : Nat)
  /-- More input is needed. `huge` says a chunk size is at least 2^31, beyond
  what a server could hold in a 32-bit integer. -/
  | incomplete (huge : Bool)
  /-- The stream is not a chunked body. -/
  | malformed (detail : String)

def hexValue (b : Byte) : Option Nat :=
  if 48 ≤ b && b ≤ 57 then some (b.toNat - 48)
  else if 65 ≤ b && b ≤ 70 then some (b.toNat - 55)
  else if 97 ≤ b && b ≤ 102 then some (b.toNat - 87)
  else none

def isHexDigit (b : Byte) : Bool := (hexValue b).isSome

/-- The first line of a byte stream. -/
inductive Line where
  | line (content rest : Bytes) (bareLF : Bool)
  | incomplete
  | malformed

/-- Split off the first line. It ends at CRLF, or, if `lf` is set, at a bare
LF. A CR not followed by LF makes the line malformed, or, if `crSP` is set,
reads as SP (RFC 9112 §2.2); any other LF makes it malformed. -/
def takeLine (lf : Bool) (crSP : Bool := false) : Bytes → Line
  | [] => .incomplete
  | [b] => if b = 10 then (if lf then .line [] [] true else .malformed) else .incomplete
  | b :: c :: rest =>
    if b = 13 then
      if c = 10 then .line [] rest false
      else if crSP then
        match takeLine lf crSP (c :: rest) with
        | .line l r bare => .line (32 :: l) r bare
        | x => x
      else .malformed
    else if b = 10 then (if lf then .line [] (c :: rest) true else .malformed)
    else
      match takeLine lf crSP (c :: rest) with
      | .line l r bare => .line (b :: l) r bare
      | x => x

/-- `quoted-string` (RFC 9110 §5.6.4) at the start of the input; returns what
follows the closing quote. -/
def quotedRest : Bytes → Option Bytes
  | [] => none
  | 34 :: r => some r
  | 92 :: c :: r => if c = 9 || c = 32 || (33 ≤ c && c != 127) then quotedRest r else none
  | c :: r =>
    if c = 9 || c = 32 || c = 33 || (35 ≤ c && c ≤ 91) || (93 ≤ c && c ≤ 126) || 128 ≤ c then
      quotedRest r
    else none

/-- `chunk-ext`: zero or more `BWS ";" BWS name [ BWS "=" BWS value ]`. -/
def chunkExt : Nat → Bytes → Bool
  | _, [] => true
  | 0, _ => false
  | fuel + 1, bs =>
    match bs.dropWhile isOWS with
    | 59 :: r =>
      let r := r.dropWhile isOWS
      let name := r.takeWhile isTchar
      let r := r.dropWhile isTchar
      if name = [] then false
      else
        match r.dropWhile isOWS with
        | 61 :: v =>
          let v := v.dropWhile isOWS
          match v with
          | 34 :: q =>
            match quotedRest q with
            | some after => chunkExt fuel after
            | none => false
          | _ =>
            let tok := v.takeWhile isTchar
            if tok = [] then false else chunkExt fuel (v.dropWhile isTchar)
        | _ => chunkExt fuel r
    | _ => false

/-- A chunk-size line: the size and the length of its extensions. -/
def chunkSizeLine (line : Bytes) : Option (Nat × Nat) :=
  let digits := line.takeWhile isHexDigit
  let ext := line.dropWhile isHexDigit
  if digits = [] then none
  else if chunkExt (ext.length + 1) ext then
    some (digits.foldl (fun n b => n * 16 + (hexValue b).getD 0) 0, ext.length)
  else none

/-- Parse one trailer field line, optionally permitting NUL (replaced with SP)
and/or other control octets in the value (RFC 9110 §5.5). -/
def parseTrailerField (allowNul allowCtl : Bool) (l : Bytes) : Option Field :=
  if !allowNul && !allowCtl then parseFieldLine l
  else
    let n := l.takeWhile isTchar
    match l.dropWhile isTchar with
    | 58 :: r =>
      let ok (b : Byte) : Bool :=
        isFieldByte b || (allowNul && b == 0) || (allowCtl && b != 0 && b != 13 && b != 10)
      if n ≠ [] ∧ r.all ok then
        let cleaned := if allowNul then r.map (fun b => if b = 0 then 32 else b) else r
        some ⟨n, trimOWS cleaned⟩
      else none
    | _ => none

/-- The trailer section and the final CRLF. With `fold`, a line that starts
with whitespace continues the previous field line (RFC 9112 §5.2). With
`allowNul`/`allowCtl`, trailer field values may contain NUL (replaced with SP)
or other control octets (RFC 9110 §5.5). -/
def trailerSection (lf : Bool) (crSP fold : Bool) (fuel : Nat) (acc : List Field) (bs : Bytes)
    (allowNul allowCtl : Bool := false) : Option (Option (List Field × Bytes)) :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    match takeLine lf crSP bs with
    | .incomplete => some none
    | .malformed => none
    | .line [] rest _ => some (some (acc.reverse, rest))
    | .line l rest _ =>
      let ok (b : Byte) : Bool :=
        isFieldByte b || (allowNul && b == 0) || (allowCtl && b != 0 && b != 13 && b != 10)
      let cleanFold (bs : Bytes) : Bytes :=
        if allowNul then bs.map (fun b => if b = 0 then 32 else b) else bs
      match l.head?, acc with
      | some w, f :: more =>
        if fold ∧ (w = 32 ∨ w = 9) then
          if l.all ok then
            trailerSection lf crSP fold fuel ({ f with value := f.value ++ [32] ++ trimOWS (cleanFold l) } :: more) rest
              allowNul allowCtl
          else none
        else
          match parseTrailerField allowNul allowCtl l with
          | some f' => trailerSection lf crSP fold fuel (f' :: acc) rest allowNul allowCtl
          | none => none
      | _, _ =>
        match parseTrailerField allowNul allowCtl l with
        | some f => trailerSection lf crSP fold fuel (f :: acc) rest allowNul allowCtl
        | none => none

/-- Decode chunks. `fuel` bounds the number of chunks; the input length is
always enough. -/
def decodeChunks (lf : Bool) (crSP fold : Bool) (total : Nat) (fuel : Nat) (acc : Bytes) (ext : Nat) (bs : Bytes)
    (allowNul allowCtl : Bool := false) : Chunked :=
  match fuel with
  | 0 => .incomplete false
  | fuel + 1 =>
    match takeLine false false bs with
    | .incomplete =>
      -- A chunk-size line starts with a hexadecimal digit; no later octet can
      -- make up for one that does not.
      if (bs.head?.map isHexDigit) = some false then .malformed "a chunk-size line does not start with a hexadecimal digit"
      else .incomplete false
    | .malformed => .malformed "a chunk-size line is not terminated by CRLF"
    | .line line rest _ =>
      match chunkSizeLine line with
      | none => .malformed "a chunk-size line does not match the chunk grammar"
      | some (0, e) =>
        match trailerSection lf crSP fold (rest.length + 1) [] rest allowNul allowCtl with
        | none => .malformed "the trailer section is not a sequence of field lines"
        | some none => .incomplete false
        | some (some (trailers, after)) => .done acc trailers (ext + e) (total - after.length)
      | some (n, e) =>
        if rest.length < n + 2 then
          if rest.length ≤ n then .incomplete (n ≥ Policy.int32OverflowThreshold)
          else if rest.drop n = [13] then .incomplete false
          else .malformed "chunk data is not followed by CRLF"
        else if (rest.drop n).take 2 = [13, 10] then
          decodeChunks lf crSP fold total fuel (acc ++ rest.take n) (ext + e) (rest.drop (n + 2)) allowNul allowCtl
        else .malformed "chunk data is not followed by CRLF"

/-- Decode a chunked body at the start of `bs`. If `lf` is set, trailer field
lines may end in a bare LF (RFC 9112 §2.2); if `crSP`, a bare CR in a trailer
field line reads as SP (RFC 9112 §2.2); if `fold`, a folded trailer line is
unfolded (RFC 9112 §5.2); if `allowNul`/`allowCtl`, trailer field values may
contain NUL (replaced with SP) or other control octets (RFC 9110 §5.5). -/
def decodeChunked (lf : Bool) (bs : Bytes) (crSP fold allowNul allowCtl : Bool := false) : Chunked :=
  decodeChunks lf crSP fold bs.length (bs.length + 1) [] 0 bs allowNul allowCtl

end RackProof.HTTP
