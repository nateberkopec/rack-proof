import RackProof.Rack.Response

/-!
# Verified conformance checker

Evaluates a server's recorded TCP transcript and application observations
against the oracle's `Conn` verdict tree. This moves response stream framing,
pattern/constraint matching, verdict-tree search, and branch scoring into Lean
so the Ruby harness performs only process management and socket I/O.

Machine-checked properties of this module live in `RackProof.Proofs.Check`.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP RackProof.Standards

/-! ## Modes, observations, and transcripts -/

/-- Whether checking a Rack server (full Rack + HTTP + security rules) or an
HTTP-only server (HTTP + security rules only). -/
inductive CheckMode where
  | rack
  | http
  deriving DecidableEq

/-- How the corresponding request constrains response framing. -/
inductive HeadKind where
  | normal
  | head
  | connect
  deriving DecidableEq

/-- Native HTTP observation recorded by an HTTP-only probe server. -/
structure HttpObservation where
  method : Option Bytes := none
  protocol : Option Bytes := none
  host : Option Bytes := none
  fields : List (Bytes × Bytes) := []

/-- One recorded application invocation. -/
structure Observation where
  rawRecord : Bytes := []
  env : List (String × Bytes) := []
  facts : List (String × Bytes) := []
  body : Bytes := []
  http : Option HttpObservation := none

/-- Everything the harness observed on one TCP connection. -/
structure Transcript where
  raw : Bytes := []
  closed : Bool := false
  reset : Bool := false
  halfClosed : Bool := false
  from_ : Nat := 0
  to_ : Nat := 0
  waits : List (Nat × Bytes) := []
  records : List Observation := []
  appBodies : List (Option Bytes) := []
  judgeWritten : Bool := true
  /-- Set only when the server is independently known to lack persistence
  support. An early close alone does not establish that (RFC 9112 §9.5). -/
  nonPersistent : Bool := false

/-- One conformance finding emitted by the checker. -/
structure Finding where
  requirement : Requirement
  message : String
  expected : String
  observed : String
  isWritten : Bool := false

/-- Result of checking one connection transcript against the oracle. -/
structure CheckResult where
  findings : List Finding
  unsupported : Bool

/-! ## Display helpers -/

private def hexDigitUpper (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (55 + n)

/-- Printable representation of raw octets (matching `RackProof::Bytes.show`). -/
def showOctets (bs : Bytes) : String :=
  String.ofList <| bs.flatMap fun b =>
    if b == 13 then ['\\', 'r']
    else if b == 10 then ['\\', 'n']
    else if b == 9 then ['\\', 't']
    else if 32 ≤ b ∧ b ≤ 126 then [Char.ofNat b.toNat]
    else ['\\', 'x', hexDigitUpper (b.toNat / 16), hexDigitUpper (b.toNat % 16)]

def quoteOctets (bs : Bytes) : String :=
  "\"" ++ showOctets bs ++ "\""

private def timesStr (n : Nat) : String :=
  if n = 1 then "once" else s!"{n} times"

private def commaJoinStr (xs : List String) : String :=
  ", ".intercalate xs

/-! ## Response stream parser -/

structure ParsedInterim where
  version : Bytes
  status : Nat
  headers : List (Bytes × Bytes)

structure ParsedResponse where
  version : Option Bytes := none
  status : Option Nat := none
  headers : List (Bytes × Bytes) := []
  body : Bytes := []
  interim : List ParsedInterim := []
  complete : Bool := false
  malformed : Option String := none

def ParsedResponse.headerValues (r : ParsedResponse) (name : Bytes) : List Bytes :=
  let lo := name.map lower
  (r.headers.filter fun (n, _) => n.map lower = lo).map (·.2)

def ParsedResponse.hasHeader (r : ParsedResponse) (name : Bytes) : Bool :=
  !(r.headerValues name).isEmpty

def ParsedResponse.connectionOptions (r : ParsedResponse) : List Bytes :=
  ((r.headerValues (ascii "connection")).flatMap members).map (·.map lower)

def ParsedInterim.headerValues (r : ParsedInterim) (name : Bytes) : List Bytes :=
  let lo := name.map lower
  (r.headers.filter fun (n, _) => n.map lower = lo).map (·.2)

/-- First index `≥ start` where `needle` appears as a sublist of `hay`, or `none`. -/
def findSublistFrom (hay needle : Bytes) (start : Nat) : Option Nat :=
  let sub := hay.drop start
  let rec go (idx : Nat) : Bytes → Option Nat
    | [] => if needle.isEmpty then some idx else none
    | xs@(_ :: tl) =>
      if needle.isPrefixOf xs then some idx else go (idx + 1) tl
  go start sub

/-- Whether `bs` has a bare LF (not preceded by CR) or bare CR (not followed by
LF; a trailing CR at end of buffer is not yet known to be bare). -/
def hasBareLineBreak (bs : Bytes) : Bool :=
  let rec go (prevCR : Bool) : Bytes → Bool
    | [] => false
    | 10 :: rest => if prevCR then go false rest else true
    | 13 :: [] => false
    | 13 :: 10 :: rest => go false rest
    | 13 :: _ => true
    | _ :: rest => go false rest
  go false bs

/-- Split `bs` on CRLF (`\r\n`), preserving empty trailing elements. -/
def splitCRLF (bs : Bytes) : List Bytes :=
  let rec go (cur : Bytes) : Bytes → List Bytes
    | [] => [cur.reverse]
    | 13 :: 10 :: rest => cur.reverse :: go [] rest
    | b :: rest => go (b :: cur) rest
  go [] bs

/-- Validate a chunk-size line according to RFC 9112 §7.1 & §7.1.1:
`1*HEXDIG *( BWS ";" BWS token [ BWS "=" BWS ( token / quoted-string ) ] )`. -/
def parseChunkSizeLine (line : Bytes) : Option Nat :=
  (chunkSizeLine line).map (·.1)

/-- Result of strict chunked response body decoding:
`(decoded, nextPos?, error?)`. `nextPos? = none ∧ error? = none` means incomplete. -/
def dechunkAt (raw : Bytes) (pos : Nat) : Bytes × Option Nat × Option String :=
  go pos []
where
  go (p : Nat) (acc : Bytes) : Bytes × Option Nat × Option String :=
    match findSublistFrom raw [13, 10] p with
    | none =>
      let rest := raw.drop p
      if hasBareLineBreak rest then (acc, none, some "bare CR or LF in chunk-size line")
      else (acc, none, none)
    | some lineEnd =>
      if _hlt : lineEnd < p ∨ lineEnd + 2 > raw.length then (acc, none, none)
      else
        let sizeLine := (raw.drop p).take (lineEnd - p)
        match parseChunkSizeLine sizeLine with
        | none => (acc, none, some s!"invalid chunk-size line \"{showOctets sizeLine}\"")
        | some size =>
          let dataStart := lineEnd + 2
          if size = 0 then
            match findSublistFrom raw [13, 10, 13, 10] lineEnd with
            | none =>
              let rest := raw.drop dataStart
              if hasBareLineBreak rest then (acc, none, some "bare CR or LF in trailer section")
              else (acc, none, none)
            | some trailerEnd =>
              if trailerEnd > dataStart then
                let trailerLines := splitCRLF ((raw.drop dataStart).take (trailerEnd - dataStart))
                if trailerLines.any fun l => l.contains 13 || l.contains 10 then
                  (acc, none, some "bare CR or LF in trailer section")
                else (acc, some (min (trailerEnd + 4) raw.length), none)
              else (acc, some (min (trailerEnd + 4) raw.length), none)
          else if raw.length ≤ dataStart + size then
            (acc, none, none)
          else if raw.length = dataStart + size + 1 then
            if raw[dataStart + size]? = some 13 then (acc, none, none)
            else (acc, none, some "chunk data not followed by CRLF")
          else if (raw.drop (dataStart + size)).take 2 ≠ [13, 10] then
            (acc, none, some "chunk data not followed by CRLF")
          else
            let chunk := (raw.drop dataStart).take size
            go (dataStart + size + 2) (acc ++ chunk)
  termination_by raw.length - p
  decreasing_by omega

/-- Parse strict response status line `HTTP/DIGIT.DIGIT SP 3DIGIT [SP reason]`. -/
def parseRespStatusLine (l : Bytes) : Option (Bytes × Nat) :=
  match l with
  | 72 :: 84 :: 84 :: 80 :: 47 :: ma :: 46 :: mi :: 32 :: a :: b :: c :: rest =>
    if isDigit ma && isDigit mi && isDigit a && isDigit b && isDigit c then
      match rest with
      | [] => some ([72, 84, 84, 80, 47, ma, 46, mi], digitsValue [a, b, c])
      | 32 :: r =>
        if r.any fun x => x == 13 || x == 10 then none
        else some ([72, 84, 84, 80, 47, ma, 46, mi], digitsValue [a, b, c])
      | _ => none
    else none
  | _ => none

/-- Parse a response field line `token ":" value`, returning `(rawName, trimmedValue)`. -/
def parseRespFieldLine (l : Bytes) : Option (Bytes × Bytes) :=
  let name := l.takeWhile (· ≠ 58)
  match l.dropWhile (· ≠ 58) with
  | 58 :: val =>
    if !name.isEmpty && name.all isTchar then some (name, trimOWS val)
    else none
  | _ => none

private def parseAllFieldLines : List Bytes → Except Bytes (List (Bytes × Bytes))
  | [] => .ok []
  | l :: ls =>
    match parseRespFieldLine l with
    | none => .error l
    | some f => (parseAllFieldLines ls).map (f :: ·)

private def isDigitsOnly (bs : Bytes) : Bool :=
  !bs.isEmpty && bs.all isDigit

/-- Frame one parsed final response starting at `bodyStart`. -/
def frameResponse (raw : Bytes) (bodyStart : Nat) (version : Bytes) (status : Nat)
    (headers : List (Bytes × Bytes)) (interim : List ParsedInterim)
    (hk : HeadKind) (closed : Bool) : ParsedResponse × Nat :=
  let mkResp (body : Bytes) (complete : Bool) (atPos : Nat) : ParsedResponse × Nat :=
    ({ version := some version, status := some status, headers := headers, body := body,
       interim := interim, complete := complete, malformed := none }, min atPos raw.length)
  let mkMalformed (what : String) : ParsedResponse × Nat :=
    ({ interim := interim, complete := false, malformed := some what }, raw.length)
  let teValues := (headers.filter fun (n, _) => n.map lower = ascii "transfer-encoding").map (·.2)
  let lengths := (headers.filter fun (n, _) => n.map lower = ascii "content-length").map (·.2)
  if (hk = .connect ∧ Status.successMin ≤ status ∧ status ≤ Status.successMax) ∨ status = Status.switchingProtocols then
    mkResp [] true raw.length
  else if hk = .head ∨ status = Status.noContent ∨ status = Status.notModified then
    mkResp [] true bodyStart
  else if !teValues.isEmpty then
    let teMembers := (teValues.flatMap members).map (·.map lower)
    if (teMembers.filter (· = ascii "chunked")).length > 1 then
      mkMalformed s!"Transfer-Encoding {teValues.map showOctets}"
    else if teMembers.getLast? = some (ascii "chunked") then
      let (body, afterPos, err) := dechunkAt raw bodyStart
      match err with
      | some e => mkMalformed s!"chunked body: {e}"
      | none =>
        match afterPos with
        | some p => mkResp body true p
        | none => mkResp body false raw.length
    else
      mkResp (raw.drop bodyStart) closed raw.length
  else if !lengths.isEmpty then
    match lengths.eraseDups with
    | [v] =>
      match decimal? v with
      | some n =>
        if isDigitsOnly v then
          let avail := raw.length - bodyStart
          if avail ≥ n then mkResp ((raw.drop bodyStart).take n) true (bodyStart + n)
          else mkResp (raw.drop bodyStart) false raw.length
        else mkMalformed s!"Content-Length {lengths.map showOctets}"
      | none => mkMalformed s!"Content-Length {lengths.map showOctets}"
    | _ => mkMalformed s!"Content-Length {lengths.map showOctets}"
  else
    mkResp (raw.drop bodyStart) closed raw.length

/-- Parse the next HTTP response (including any preceding `1xx` interim
responses) starting at offset `pos` of `raw`. Returns `none` when `pos ≥ raw.length`,
otherwise `some (response, nextPos)`. Terminates by `raw.length - pos`. -/
def parseResponseAt (raw : Bytes) (pos : Nat) (hk : HeadKind) (closed : Bool) :
    Option (ParsedResponse × Nat) :=
  if pos ≥ raw.length then none
  else some (go pos [])
where
  go (p : Nat) (interim : List ParsedInterim) : ParsedResponse × Nat :=
    match findSublistFrom raw [13, 10, 13, 10] p with
    | none =>
      let rest := raw.drop p
      if hasBareLineBreak rest then
        ({ interim := interim, complete := false, malformed := some "bare CR or LF in response head" }, raw.length)
      else if closed || raw.length - p > 65536 then
        ({ interim := interim, complete := false, malformed := none }, raw.length)
      else
        ({ interim := interim, complete := false, malformed := none }, min p raw.length)
    | some headEnd =>
      if _hbad : headEnd < p ∨ headEnd + 4 > raw.length then
        ({ interim := interim, complete := false, malformed := none }, raw.length)
      else
        let headBytes := (raw.drop p).take (headEnd - p)
        let lines := splitCRLF headBytes
        if lines.any fun l => l.contains 13 || l.contains 10 then
          ({ interim := interim, complete := false, malformed := some "bare CR or LF in response head" }, raw.length)
        else
          match lines with
          | [] => ({ interim := interim, complete := false, malformed := some "empty response head" }, raw.length)
          | statusLine :: fieldLines =>
            match parseRespStatusLine statusLine with
            | none =>
              ({ interim := interim, complete := false,
                 malformed := some s!"status line \"{showOctets statusLine}\"" }, raw.length)
            | some (ver, status) =>
              match parseAllFieldLines fieldLines with
              | .error badLine =>
                ({ interim := interim, complete := false,
                   malformed := some s!"field line \"{showOctets badLine}\"" }, raw.length)
              | .ok headers =>
                let bodyStart := headEnd + 4
                if Status.infoMin ≤ status ∧ status < Status.successMin ∧ status ≠ Status.switchingProtocols then
                  let inter : ParsedInterim := { version := ver, status := status, headers := headers }
                  if bodyStart ≥ raw.length then
                    ({ interim := interim ++ [inter], complete := false, malformed := none }, raw.length)
                  else
                    go bodyStart (interim ++ [inter])
                else
                  frameResponse raw bodyStart ver status headers interim hk closed
  termination_by raw.length - p
  decreasing_by omega

/-! ## Pattern and constraint matching -/

/-- Whether `v` matches a segmented pattern (segments separated by `1*SP`). -/
def matchPattern (pat : Pattern) (v : Bytes) : Bool :=
  go true pat v
where
  go (first : Bool) : Pattern → Bytes → Bool
    | [], rest => rest.isEmpty
    | seg :: segs, rest =>
      let rest' :=
        if first then some rest
        else
          let spaces := rest.takeWhile (· = 32)
          if spaces.isEmpty then none else some (rest.drop spaces.length)
      match rest' with
      | none => false
      | some r =>
        if seg.isPrefixOf r then go false segs (r.drop seg.length)
        else false

/-- `IP-literal / IPv4address / reg-name` (RFC 3986 §3.2.2) without `:port`. -/
def isUriHost (v : Bytes) : Bool :=
  match v with
  | 91 :: rest =>
    match rest.dropWhile (· != 93) with
    | [93] => isIPLiteral (rest.takeWhile (· != 93))
    | _ => false
  | _ => isRegName v

private def unescapeRegexLiteral : List Char → List Char
  | '\\' :: c :: rest => c :: unescapeRegexLiteral rest
  | c :: rest => c :: unescapeRegexLiteral rest
  | [] => []

private def hasSublistAfter (hay needle after : Bytes) : Bool :=
  (List.range (hay.length + 1)).any fun i =>
    needle.isPrefixOf (hay.drop i) && containsBytes (hay.drop (i + needle.length)) after

/-- Evaluate the oracle's regex constraints purely in Lean. Every regex
emitted by `RackProof.Rack.Interpret` and `RackProof.Rack.Connection` is
handled directly against its specification grammar. -/
def matchesRegex (re : String) (v : Bytes) : Bool :=
  if re == hostRegex then isUriHost v
  else if re == mediaTypeRegex then strictMediaType v
  else if re == rackKeysRegex then
    v.isEmpty ||
      (v.splitOn 44).all fun tok => rackVariables.contains (asciiString tok)
  else if re == "\\A[0-9]+\\z" then
    !v.isEmpty && v.all isDigit
  else if re == "close" then
    containsBytes v (ascii "close")
  else if re == "\\A(?!.*close.*(?:each|call))" then
    !(hasSublistAfter v (ascii "close") (ascii "each") ||
      hasSublistAfter v (ascii "close") (ascii "call"))
  else if re == "\\A(?!.*each)" then
    !containsBytes v (ascii "each")
  else if re == "\\A(?!.*close)" then
    !containsBytes v (ascii "close")
  else if re == "\\A(?!.*call.*call)" then
    !hasSublistAfter v (ascii "call") (ascii "call")
  else if re == "\\A(?:each,)?close(?:,close)*\\z" then
    match v.splitOn 44 with
    | [c] => c = ascii "close"
    | a :: rest => (a = ascii "each" || a = ascii "close") && !rest.isEmpty && rest.all (· = ascii "close")
    | [] => false
  else if re == "\\Aeach(?:,close)+\\z" then
    match v.splitOn 44 with
    | a :: rest => a = ascii "each" && !rest.isEmpty && rest.all (· = ascii "close")
    | [] => false
  else if re == "\\A(?:each)?\\z" then
    v.isEmpty || v = ascii "each"
  else if re == "\\Aeach\\z" then
    v = ascii "each"
  else if re == "\\A(?:call,)?close(?:,close)*\\z" then
    match v.splitOn 44 with
    | [c] => c = ascii "close"
    | a :: rest => (a = ascii "call" || a = ascii "close") && !rest.isEmpty && rest.all (· = ascii "close")
    | [] => false
  else if re == "\\Acall(?:,close)+\\z" then
    match v.splitOn 44 with
    | a :: rest => a = ascii "call" && !rest.isEmpty && rest.all (· = ascii "close")
    | [] => false
  else if re == "\\Acall(?:,close)*\\z" then
    match v.splitOn 44 with
    | a :: rest => a = ascii "call" && rest.all (· = ascii "close")
    | [] => false
  else if re.startsWith "\\A(?!(?i:" && re.endsWith ")\\z)" then
    let inner := String.ofList (unescapeRegexLiteral ((re.toList.drop 9).dropLast.dropLast.dropLast.dropLast))
    v.map lower ≠ (ascii inner).map lower
  else
    false

/-- Whether `e` permits observed value `v`. -/
def permitsEnvValue (e : EnvExpect) (v : Bytes) : Bool :=
  e.permitted.any (matchPattern · v) ||
    match e.regex with
    | some re => matchesRegex re v
    | none => false

private def formatExpected (pats : List Pattern) (regex : Option String) : String :=
  let vs := pats.map (fun p => quoteOctets (joinWith [32] p)) ++
    match regex with
    | some r => [s!"a value matching /{r}/"]
    | none => []
  if vs.isEmpty then "(absent)" else " or ".intercalate vs

/-! ## Verdict-tree evaluation -/

private structure CheckState where
  records : List Observation
  pos : Nat
  responses : List (Nat × ParsedResponse) := []

structure CheckPath where
  findings : List Finding
  unsupported : Bool
  mismatch : Bool := false

def isRackOnly (mode : CheckMode) (r : Requirement) : Bool :=
  mode = .http && r.category = .rack

def isMandatory (mode : CheckMode) (r : Requirement) : Bool :=
  r.level = .must && !isRackOnly mode r

private def isInvokedFinding (f : Finding) : Bool :=
  !f.isWritten &&
    (f.message.startsWith "the application was invoked" ||
     f.message.startsWith "the application completed")

/-- Ranking tuple matching `Checker#choose`:
1. `0` if zero mandatory branch findings, else `1`
2. count of unexpected-invocation findings
3. count of mandatory branch findings
4. total branch findings. -/
def pathScore (mode : CheckMode) (p : CheckPath) : Nat × Nat × Nat × Nat :=
  let branch := p.findings.filter fun f => !f.isWritten && !isRackOnly mode f.requirement
  let mandatory := (branch.filter fun f => f.requirement.level = .must).length
  let invoked := (p.findings.filter isInvokedFinding).length
  (if mandatory = 0 then 0 else 1, invoked, mandatory, branch.length)

def scoreLt (a b : Nat × Nat × Nat × Nat) : Bool :=
  a.1 < b.1 ||
    (a.1 = b.1 && (a.2.1 < b.2.1 ||
      (a.2.1 = b.2.1 && (a.2.2.1 < b.2.2.1 ||
        (a.2.2.1 = b.2.2.1 && a.2.2.2 < b.2.2.2)))))

def minPathByScore (mode : CheckMode) (best : CheckPath) : List CheckPath → CheckPath
  | [] => best
  | p :: ps =>
    if scoreLt (pathScore mode p) (pathScore mode best) then
      minPathByScore mode p ps
    else
      minPathByScore mode best ps

/-- Choose the best permitted reading across all paths through the verdict tree. -/
def choosePath (mode : CheckMode) (paths : List CheckPath) : CheckPath :=
  let supported := paths.filter (!·.unsupported)
  match supported with
  | [] => paths.headD ⟨[], true, false⟩
  | _ =>
    let taken := supported.filter (!·.mismatch)
    let cand := if taken.isEmpty then supported else taken
    match cand with
    | [] => paths.headD ⟨[], true, false⟩
    | p :: ps => minPathByScore mode p ps

private def headKindOf (method : Bytes) : HeadKind :=
  if method = ascii "HEAD" then .head
  else if method = ascii "CONNECT" then .connect
  else .normal

private def describeResponse (closed : Bool) : Option ParsedResponse → String
  | none => if closed then "connection closed without a response" else "no response within the time limit"
  | some r =>
    match r.malformed with
    | some m => s!"a malformed response ({m})"
    | none =>
      if !r.complete then "an incomplete response"
      else s!"response with status {r.status.getD 0}"

private def describeStream (raw : Bytes) (pos : Nat) (closed : Bool) : String :=
  match parseResponseAt raw pos .normal closed with
  | some (r, _) => describeResponse closed (some r)
  | none => describeResponse closed none

private def trailingContent (raw : Bytes) (pos : Nat) : Bool :=
  let rest := raw.drop pos
  !rest.isEmpty && !(ascii "HTTP/").isPrefixOf rest

/-- Whether an HTTP response begins at `pos` (as opposed to trailing content
from the previous response, such as a body on a HEAD error response). -/
private def hasFurtherResponse (raw : Bytes) (pos : Nat) : Bool :=
  (ascii "HTTP/").isPrefixOf (raw.drop pos)

private def headerDelivered (headers : List (Bytes × Bytes)) (name value : Bytes) (joinable : Bool) : Bool :=
  let lo := name.map lower
  let vals := (headers.filter fun (n, _) => n.map lower = lo).map (·.2)
  vals.contains value ||
    (joinable && vals.any fun line => (line.splitOn 44).any fun part => trimOWS part = value)

/-- Ruby's `headers.to_h`: the last value per name, in order of first appearance. -/
private def lastPerName (headers : List (Bytes × Bytes)) : List (Bytes × Bytes) :=
  headers.foldl (fun acc (n, v) =>
    if acc.any (·.1 = n) then acc.map fun p => if p.1 = n then (n, v) else p
    else acc ++ [(n, v)]) []

/-- Canonical hijack wire octets matching `ProbeApp.hijack_octets`. -/
def hijackOctets (status : Nat) (headers : List (Bytes × Bytes)) (content : Bytes) : Bytes :=
  let lines := (lastPerName headers).flatMap fun (n, v) => n ++ [58, 32] ++ v ++ [13, 10]
  ascii "HTTP/1.1 " ++ decimalText status ++ ascii " Hijacked\r\n" ++
    lines ++ ascii "content-length: " ++ decimalText content.length ++
    ascii "\r\nconnection: close\r\n\r\n" ++ content

/-- What a hijacking application that talks both ways writes: its own 101
response, matching `ProbeApp.hijack_echo_head`, then the octets it read. -/
def hijackEchoOctets (headers : List (Bytes × Bytes)) (content : Bytes) : Bytes :=
  let lines := (lastPerName headers).flatMap fun (n, v) => n ++ [58, 32] ++ v ++ [13, 10]
  ascii "HTTP/1.1 101 Switching Protocols\r\n" ++ lines ++ [13, 10] ++ content

private def specAt (specs : List ResponseSpec) (idx : Nat) : ResponseSpec :=
  match specs with
  | [] => {}
  | _ => (specs[min idx (specs.length - 1)]?).getD {}

private def appBodyAt (bodies : List (Option Bytes)) (idx : Nat) : Option Bytes :=
  match bodies with
  | [] => none
  | _ => (bodies[min idx (bodies.length - 1)]?).getD none

private def contentEq : Content → Content → Bool
  | .none, .none => true
  | .application, .application => true
  | .tunnel, .tunnel => true
  | .verbatim, .verbatim => true
  | .serverError, .serverError => true
  | .cutShort, .cutShort => true
  | .abandoned, .abandoned => true
  | _, _ => false

private def requestOf (bs : Bytes) : Option Request :=
  match parseHead bs with
  | .head h _ => some (Request.ofHead h)
  | _ =>
    match lenient true bs with
    | .ok r _ _ _ => some r
    | _ => none

private def writtenFindings (tx : Transcript) (input : Bytes) (specs : List ResponseSpec)
    (respIdx : Nat) (offset from_ to_ : Nat) (own : Bool) : List Finding :=
  if !tx.judgeWritten || to_ ≤ from_ then []
  else
    let rq := input.drop offset
    let msg := (tx.raw.drop from_).take (to_ - from_)
    let spec := if own then {} else specAt specs respIdx
    let ctx : ResponseContext :=
      { request := requestOf rq
        spec := spec
        own := own
        closed := tx.closed && to_ ≥ tx.raw.length
        from_ := tx.from_
        to_ := tx.to_
        headMethod := (ascii "HEAD ").isPrefixOf rq }
    (judgeResponse ctx msg).map fun v =>
      { requirement := v.requirement, message := v.message,
        expected := v.expected, observed := v.observed, isWritten := true }

private def checkExpectedValues (expects : List EnvExpect) (observed : List (String × Bytes)) : List Finding :=
  expects.filterMap fun e =>
    match observed.find? (·.1 = e.key) with
    | some (_, v) =>
      if permitsEnvValue e v then none
      else
        some { requirement := e.requirement
               message := s!"{e.key} is not a permitted value"
               expected := formatExpected e.permitted e.regex
               observed := quoteOctets v }
    | none =>
      match e.presence with
      | .optional => none
      | .required =>
        some { requirement := e.requirement
               message := s!"{e.key} is absent"
               expected := formatExpected e.permitted e.regex
               observed := "(absent)" }
      | .recommended r | .requiredBy r =>
        some { requirement := r
               message := s!"{e.key} is absent"
               expected := formatExpected e.permitted e.regex
               observed := "(absent)" }

private def checkHttpFieldExpects (expects : List HttpFieldExpect) (observed : List (Bytes × Bytes)) : List Finding :=
  expects.filterMap fun e =>
    match observed.find? (·.1 = e.name) with
    | some (_, v) =>
      if e.permitted.any (matchPattern · v) then none
      else
        some { requirement := e.requirement
               message := s!"{showOctets e.name} is not a permitted value"
               expected := formatExpected e.permitted none
               observed := quoteOctets v }
    | none =>
      match e.presence with
      | .optional => none
      | .required =>
        some { requirement := e.requirement
               message := s!"{showOctets e.name} is absent"
               expected := formatExpected e.permitted none
               observed := "(absent)" }
      | .recommended r | .requiredBy r =>
        some { requirement := r
               message := s!"{showOctets e.name} is absent"
               expected := formatExpected e.permitted none
               observed := "(absent)" }

private def checkHttpObservation (a : Accept) (obs : HttpObservation) (body : Bytes) : List Finding :=
  let h := a.http
  let grouped : List (Bytes × List Bytes) :=
    obs.fields.foldl (fun acc (n, v) =>
      let lo := n.map lower
      if acc.any (·.1 = lo) then acc.map fun (k, vs) => if k = lo then (k, vs ++ [v]) else (k, vs)
      else acc ++ [(lo, [v])]) []
  let combined : List (Bytes × Bytes) :=
    grouped.map fun (name, vs) =>
      (name, if name = ascii "cookie" then joinWith (ascii "; ") vs else joinWith (ascii ", ") vs)
  let combined :=
    match obs.host with
    | some hv => if combined.any (·.1 = ascii "host") then combined else combined ++ [(ascii "host", hv)]
    | none => combined
  let checkSingle (key : String) (pats : List Pattern) (req : Requirement) (val : Option Bytes) : List Finding :=
    match val with
    | some v =>
      if pats.any (matchPattern · v) then []
      else [{ requirement := req, message := s!"{key} is not a permitted value",
              expected := formatExpected pats none, observed := quoteOctets v }]
    | none =>
      [{ requirement := req, message := s!"{key} is absent",
         expected := formatExpected pats none, observed := "(absent)" }]
  let methodF := checkSingle "method" h.method h.methodRequirement obs.method
  let protoF := checkSingle "protocol" h.protocols h.protocolRequirement obs.protocol
  let hostOverrideF :=
    if h.hostOverride.isEmpty then []
    else
      let hv := obs.host.orElse fun _ => (combined.find? (·.1 = ascii "host")).map (·.2)
      match hv with
      | none => []
      | some v =>
        if h.hostOverride.any (matchPattern · v) then []
        else [{ requirement := h.hostOverrideRequirement, message := "host is not a permitted value",
                expected := formatExpected h.hostOverride none, observed := quoteOctets v }]
  let fieldValues :=
    match obs.host with
    | some hv =>
      if combined.any (·.1 = ascii "host") then
        combined.map fun (k, v) => if k = ascii "host" then (k, hv) else (k, v)
      else combined ++ [(ascii "host", hv)]
    | none => combined
  let fieldsF := checkHttpFieldExpects h.fields fieldValues
  let absentF := h.absentFields.filterMap fun (name, req) =>
    match combined.find? (·.1 = name) with
    | none => none
    | some (_, v) =>
      some { requirement := req, message := s!"field {showOctets name} must not be present",
             expected := "(absent)", observed := quoteOctets v }
  let bodyF :=
    if body = a.body then []
    else [{ requirement := a.bodyRequirement, message := "the request body is not the one sent",
            expected := quoteOctets a.body, observed := quoteOctets body }]
  methodF ++ protoF ++ hostOverrideF ++ fieldsF ++ absentF ++ bodyF

private def checkEnvironment (mode : CheckMode) (a : Accept) (rec_ : Observation) : List Finding :=
  match mode, rec_.http with
  | .http, some hobs => checkHttpObservation a hobs rec_.body
  | _, _ =>
    let envF := checkExpectedValues a.env rec_.env
    let factsF := checkExpectedValues a.facts rec_.facts
    let absentF := a.absent.filterMap fun (k, req) =>
      match rec_.env.find? (·.1 = k) with
      | none => none
      | some (_, v) =>
        some { requirement := req, message := s!"{k} must not be present",
               expected := "(absent)", observed := quoteOctets v }
    let known := a.httpKeys ++ a.absent.map (·.1)
    let extraHttp := (rec_.env.filter fun (k, _) => k.startsWith "HTTP_" && !known.contains k).mergeSort
      (fun x y => x.1 ≤ y.1)
    let extraF := extraHttp.map fun (k, v) =>
      { requirement := Req.envHttpCorrespondence
        message := s!"{k} does not correspond to a request header field"
        expected := "(absent)"
        observed := quoteOctets v }
    let bodyF :=
      if rec_.body = a.body then []
      else [{ requirement := a.bodyRequirement, message := "the request body is not the one sent",
              expected := quoteOctets a.body, observed := quoteOctets rec_.body }]
    envF ++ factsF ++ absentF ++ extraF ++ bodyF

private def outcomeHasAcceptOrReject : Outcome → Bool
  | .accept _ _ _ => true
  | .reject _ _ _ _ => true
  | .choice _ _ alts => alts.attach.any fun ⟨o, _⟩ => outcomeHasAcceptOrReject o
  | .discouraged _ _ o => outcomeHasAcceptOrReject o
  | _ => false

private def checkExpectContinue (tx : Transcript) (req : Request) (a : Accept)
    (conts : List (Nat × Conn)) (resp : ParsedResponse) (received : Bytes) : List Finding :=
  match a.response.expectContinue with
  | none => []
  | some ecReq =>
    if received.isEmpty then
      [{ requirement := ecReq
         message := "the server waited for the content before answering Expect: 100-continue"
         expected := "100 (Continue) or a final response before the content"
         observed := "nothing" }]
    else
      let parsed := (parseResponseAt received 0 (headKindOf req.line.method) tx.closed).map (·.1)
      match parsed with
      | some p =>
        if p.interim.any (·.status = Status.continue_) then []
        else if p.complete && p.status.any (· ≥ Status.successMin) then
          let hasNext :=
            match a.after with
            | .next k =>
              match conts.find? (·.1 = k) with
              | some (_, c) => outcomeHasAcceptOrReject c.first
              | none => false
            | _ => false
          match a.response.expectContinueCloseAnnounced with
          | some annReq =>
            if tx.closed && !resp.connectionOptions.contains (ascii "close") && !hasNext then
              let obs := commaJoinStr ((resp.headerValues (ascii "connection")).map showOctets)
              [{ requirement := annReq
                 message := "the early final response before the request content does not announce that the connection will close"
                 expected := "Connection: close"
                 observed := if obs.isEmpty then "(absent)" else obs }]
            else []
          | none => []
        else
          let obs :=
            if !p.interim.isEmpty then
              "interim response with status " ++ commaJoinStr (p.interim.map fun i => toString i.status)
            else describeResponse tx.closed (some p)
          [{ requirement := ecReq
             message := "the server answered Expect: 100-continue with neither 100 (Continue) nor a final response before the content"
             expected := "100 (Continue) or a final response before the content"
             observed := obs }]
      | none =>
        [{ requirement := ecReq
           message := "the server answered Expect: 100-continue with neither 100 (Continue) nor a final response before the content"
           expected := "100 (Continue) or a final response before the content"
           observed := describeResponse tx.closed none }]

private def checkEarlyResponse (tx : Transcript) (req : Request) (expect : ResponseExpect)
    (received : Bytes) : List Finding :=
  match expect.earlyResponse with
  | none => []
  | some erReq =>
    let parsed := (parseResponseAt received 0 (headKindOf req.line.method) tx.closed).map (·.1)
    if parsed.any (fun p => p.complete && p.status.any (· ≥ Status.successMin)) then []
    else
      [{ requirement := erReq
         message := "the server waited for the rest of the request body before sending the application's early final response"
         expected := s!"a final response with status {expect.status} before the rest of the body was sent"
         observed := if received.isEmpty then "nothing" else describeResponse tx.closed parsed }]

private def checkCutShortRaises (tx : Transcript) (spec : ResponseSpec) (appBody : Option Bytes)
    (expect : ResponseExpect) (resp? : Option ParsedResponse) : List Finding :=
  let req := expect.contentRequirement
  match resp? with
  | none =>
    [{ requirement := req, message := "no response arrived",
       expected := s!"the start of a response with status {expect.status}, left incomplete",
       observed := describeResponse tx.closed none }]
  | some resp =>
    match resp.status with
    | none =>
      if spec.bodyKind = .earlyHintsRaises && resp.malformed.isNone && !resp.interim.isEmpty then
        []
      else
        [{ requirement := req
           message := if resp.malformed.isSome then "the response is malformed" else "no response arrived"
           expected := s!"the start of a response with status {expect.status}, left incomplete"
           observed := describeResponse tx.closed (some resp) }]
    | some st =>
      if spec.bodyKind = .earlyHintsRaises then
        [{ requirement := req
           message := "a non-5xx final response arrived after the application raised following rack.early_hints"
           expected := "a 5xx response, or connection closed after 103 Early Hints"
           observed := s!"response with status {st}" }]
      else
      let statusF :=
        if st = expect.status then []
        else [{ requirement := req, message := "the response status is not the application's",
                expected := toString expect.status, observed := toString st }]
      let produced := appBody.getD []
      let bodyF :=
        if resp.body.isPrefixOf produced then []
        else [{ requirement := req
                message := "the content is not the start of what the body produced before it raised"
                expected := quoteOctets produced, observed := quoteOctets resp.body }]
      let delimited := resp.hasHeader (ascii "transfer-encoding") || resp.hasHeader (ascii "content-length")
      let compF :=
        if resp.complete && delimited then
          [{ requirement := req
             message := "the response was completed although the body raised an exception"
             expected := "a response left incomplete, then the connection closed"
             observed := s!"a complete response with status {st}" }]
        else []
      let hdrF := expect.headers.filterMap fun (name, val) =>
        if headerDelivered resp.headers name val (expect.joinableHeaders.contains name) then none
        else
          let obs := commaJoinStr ((resp.headerValues name).map showOctets)
          some { requirement := expect.headersRequirement
                 message := s!"the response lacks the application's {showOctets name} field"
                 expected := s!"{showOctets name}: {showOctets val}"
                 observed := if obs.isEmpty then "(absent)" else obs }
      let verF :=
        if resp.version = some (ascii "HTTP/1.1") then []
        else [{ requirement := Req.responseVersion
                message := "the response version is not HTTP/1.1"
                expected := "HTTP/1.1"
                observed := match resp.version with | some v => showOctets v | none => "(none)" }]
      let _ := spec
      statusF ++ bodyF ++ compF ++ hdrF ++ verF

private def checkResponseFindings (tx : Transcript) (req : Request) (headLen : Nat) (a : Accept)
    (conts : List (Nat × Conn)) (spec : ResponseSpec) (appBodyOpt : Option Bytes) (rawRecord : Bytes)
    (offset respStart nextPos : Nat) (resp? : Option ParsedResponse)
    (earlierResps : List (Nat × ParsedResponse)) : List Finding :=
  let expect := a.response
  let requirement := a.responseRequirement
  if contentEq expect.content .cutShort &&
      (spec.bodyKind = .eachRaises || spec.bodyKind = .callRaises ||
       spec.bodyKind = .hijackPartialRaises || spec.bodyKind = .toPathRaises ||
       spec.bodyKind = .earlyHintsRaises || spec.bodyKind = .protocolUpgradeRaises) then
    checkCutShortRaises tx spec appBodyOpt expect resp?
  else
    let cutShortOk :=
      match resp? with
      | some r => contentEq expect.content .cutShort && r.status.isSome && r.malformed.isNone
      | none => false
    let completeOk :=
      match resp? with
      | some r => r.complete || cutShortOk
      | none => false
    if !completeOk then
      let useEc :=
        match expect.expectContinue, resp? with
        | some ecReq, some r => if r.interim.any (·.status = Status.continue_) && !tx.closed then some ecReq else none
        | _, _ => none
      [{ requirement := useEc.getD requirement
         message := if resp?.any (·.malformed.isSome) then "the response is malformed" else "no complete response arrived"
         expected := s!"a response with status {expect.status}"
         observed := describeResponse tx.closed resp? }]
    else
      match resp? with
      | none => []
      | some resp =>
        let st := resp.status.getD 0
        let statusF :=
          if contentEq expect.content .serverError then
            if Status.serverErrorMin ≤ st ∧ st ≤ Status.serverErrorMax then []
            else [{ requirement := requirement, message := "the response status is not a 5xx server error",
                    expected := "5xx", observed := toString st }]
          else if st ≠ expect.status then
            [{ requirement := requirement, message := "the response status is not the application's",
               expected := toString expect.status, observed := toString st }]
          else []
        let appBodyFull := appBodyOpt.getD rawRecord
        if contentEq expect.content .verbatim then
          let octets :=
            if spec.bodyKind = .hijackFullEcho then hijackEchoOctets spec.headers appBodyFull
            else hijackOctets spec.status spec.headers appBodyFull
          let slice := (tx.raw.drop respStart).take (octets.length + 1)
          if slice = octets then statusF
          else statusF ++ [{ requirement := expect.contentRequirement
                             message := "the client did not receive exactly what the application wrote"
                             expected := quoteOctets octets
                             observed := quoteOctets (tx.raw.drop respStart) }]
        else
          let echoF :=
            if contentEq expect.content .tunnel &&
               (spec.bodyKind = .websocketEcho || spec.bodyKind = .hijackPartialEcho) &&
               appBodyOpt.any (!·.isEmpty) then
              let expectedFrame := appBodyOpt.getD []
              let tunnelOctets :=
                match findSublistFrom tx.raw [13, 10, 13, 10] respStart with
                | some he => tx.raw.drop (he + 4)
                | none => []
              if tunnelOctets = expectedFrame then []
              else [{ requirement := expect.contentRequirement
                      message :=
                        if spec.bodyKind = .websocketEcho then
                          "the client did not receive the expected WebSocket frame after 101"
                        else "the client did not receive what the callable wrote back after 101"
                      expected := quoteOctets expectedFrame
                      observed := quoteOctets tunnelOctets }]
            else []
          let upgradeRaisesF :=
            if contentEq expect.content .tunnel && spec.bodyKind = .protocolUpgradeRaises then
              let produced := appBodyOpt.getD []
              let tunnelOctets :=
                match findSublistFrom tx.raw [13, 10, 13, 10] respStart with
                | some he => tx.raw.drop (he + 4)
                | none => []
              if tunnelOctets.isPrefixOf produced then []
              else [{ requirement := Req.secBodyErrorNotCompleted
                      message := "unexpected octets followed 101 Switching Protocols after the upgrade body raised"
                      expected := quoteOctets produced
                      observed := quoteOctets tunnelOctets }]
            else []
          let (appBody, surplus) :=
            match expect.contentPrefix with
            | some k => (appBodyFull.take k, appBodyFull.drop k)
            | none => (appBodyFull, [])
          let bodyF :=
            match expect.content, expect.contentPrefix with
            | .cutShort, some k =>
              if !resp.complete && resp.body.isPrefixOf appBody then []
              else [{ requirement := expect.contentRequirement
                      message := "the response is not an incomplete start of the application's body"
                      expected := s!"fewer than {k} octets of {quoteOctets appBody}"
                      observed := quoteOctets resp.body }]
            | .application, _ | .cutShort, none =>
              if resp.body = appBody then []
              else [{ requirement := expect.contentRequirement
                      message := "the response body is not the application's"
                      expected := quoteOctets appBody
                      observed := quoteOctets resp.body }]
            | _, _ => []
          let surplusF :=
            match expect.contentPrefix with
            | some _ =>
              if !contentEq expect.content .cutShort &&
                 (trailingContent tx.raw nextPos ||
                  (!surplus.isEmpty && (tx.raw.drop nextPos).take surplus.length = surplus)) then
                [{ requirement := expect.contentRequirement
                   message := "octets of the application's body follow the content its Content-Length declared"
                   expected := "nothing but the next response"
                   observed := quoteOctets ((tx.raw.drop nextPos).take 40) }]
              else []
            | none => []
          let noneContentF :=
            if contentEq expect.content .none then
              if st = Status.switchingProtocols then
                let extra :=
                  match findSublistFrom tx.raw [13, 10, 13, 10] respStart with
                  | some he => tx.raw.drop (he + 4)
                  | none => []
                if !extra.isEmpty then
                  [{ requirement := expect.contentRequirement
                     message := "the response carries content"
                     expected := "no content"
                     observed := quoteOctets (extra.take 40) }]
                else []
              else if !resp.body.isEmpty then
                [{ requirement := expect.contentRequirement
                   message := "the response carries content"
                   expected := "no content"
                   observed := quoteOctets (resp.body.take 40) }]
              else if trailingContent tx.raw nextPos then
                [{ requirement := expect.contentRequirement
                   message := "the response carries content"
                   expected := "no content"
                   observed := quoteOctets ((tx.raw.drop nextPos).take 40) }]
              else []
            else []
          let hdrF := expect.headers.filterMap fun (name, val) =>
            let isJoin := expect.joinableHeaders.contains name
            if headerDelivered resp.headers name val isJoin then none
            else
              let reqId := if isJoin then expect.multiHeaderRequirement.getD expect.headersRequirement
                           else expect.headersRequirement
              let obs := commaJoinStr ((resp.headerValues name).map showOctets)
              some { requirement := reqId
                     message := s!"the response lacks the application's {showOctets name} field"
                     expected := s!"{showOctets name}: {showOctets val}"
                     observed := if obs.isEmpty then "(absent)" else obs }
          let hintsF :=
            match expect.earlyHintsRequirement with
            | none => []
            | some ehReq =>
              if expect.earlyHints.isEmpty then []
              else
                let early := resp.interim.filter (·.status = Status.earlyHints)
                if early.isEmpty then []
                else
                  let globalF := (expect.earlyHints.flatten).filterMap fun (name, val) =>
                    if early.any (fun i => headerDelivered i.headers name val true) then none
                    else
                      let got := commaJoinStr ((early.flatMap (·.headerValues name)).map showOctets)
                      some { requirement := ehReq
                             message := s!"the 103 (Early Hints) response lacks the hinted {showOctets name} field"
                             expected := s!"{showOctets name}: {showOctets val}"
                             observed := if got.isEmpty then "(absent)" else got }
                  if globalF.isEmpty && early.length = expect.earlyHints.length then
                    (early.zip expect.earlyHints).flatMap fun (inter, fields) =>
                      fields.filterMap fun (name, val) =>
                        if headerDelivered inter.headers name val true then none
                        else
                          let got := commaJoinStr ((inter.headerValues name).map showOctets)
                          some { requirement := ehReq
                                 message := s!"a 103 (Early Hints) response lacks its hinted {showOctets name} field"
                                 expected := s!"{showOctets name}: {showOctets val}"
                                 observed := if got.isEmpty then "(absent)" else got }
                  else globalF
          let forbF := expect.forbidden.filterMap fun (name, fReq) =>
            if !resp.hasHeader name then none
            else
              some { requirement := fReq
                     message := s!"the response carries {showOctets name}"
                     expected := s!"no {showOctets name} field"
                     observed := commaJoinStr ((resp.headerValues name).map showOctets) }
          let lenAppF :=
            match expect.lengthOfApplicationBody with
            | none => []
            | some lenReq =>
              match (resp.headerValues (ascii "content-length")).head? with
              | none => []
              | some clv =>
                let parsedLen := (decimal? clv).getD 0
                if parsedLen = appBody.length then []
                else [{ requirement := lenReq
                        message := "the Content-Length is not the length of the application's body"
                        expected := toString appBody.length
                        observed := showOctets clv }]
          let noInterimF :=
            match expect.noInterim with
            | none => []
            | some niReq =>
              if resp.interim.isEmpty then []
              else [{ requirement := niReq
                      message := "a 1xx response was sent"
                      expected := "no 1xx response"
                      observed := commaJoinStr (resp.interim.map fun i => toString i.status) }]
          let annCloseF :=
            match expect.announceClose with
            | none => []
            | some acReq =>
              if resp.connectionOptions.contains (ascii "close") then []
              else
                let obs := commaJoinStr ((resp.headerValues (ascii "connection")).map showOctets)
                [{ requirement := acReq
                   message := "the response does not carry the close connection option"
                   expected := "Connection: close"
                   observed := if obs.isEmpty then "(absent)" else obs }]
          let clMustBeF :=
            match expect.contentLengthMustBe with
            | none => []
            | some (mustVal, mustReq) =>
              match (resp.headerValues (ascii "content-length")).head? with
              | none => []
              | some clv =>
                if (decimal? clv).getD 0 = mustVal then []
                else [{ requirement := mustReq
                        message := "the Content-Length is not the length of the content of the 200 to the same request"
                        expected := toString mustVal
                        observed := showOctets clv }]
          let sameValF :=
            match expect.sameValidatorsAs with
            | none => []
            | some (atOff, svReq, fields) =>
              match earlierResps.find? (·.1 = atOff) with
              | some (_, earlier) =>
                if !earlier.complete then []
                else
                  let missing := fields.filter fun n => earlier.hasHeader n && !resp.hasHeader n
                  if missing.isEmpty then []
                  else [{ requirement := svReq
                          message := s!"the {st} lacks fields the 200 to the same request carried"
                          expected := commaJoinStr (missing.map showOctets)
                          observed := "(absent)" }]
              | none => []
          let sameFieldsF :=
            match expect.sameFieldsAs with
            | none => []
            | some (atOff, sfReq, except) =>
              match earlierResps.find? (·.1 = atOff) with
              | some (_, earlier) =>
                if !earlier.complete then []
                else
                  let namesOf (r : ParsedResponse) : List Bytes :=
                    ((r.headers.map fun (n, _) => n.map lower).eraseDups.filter (!except.contains ·)).mergeSort
                      (fun x y => asciiString x ≤ asciiString y)
                  let en := namesOf earlier
                  let rn := namesOf resp
                  if en = rn then []
                  else [{ requirement := sfReq
                          message := "the HEAD response does not carry the fields the GET response did"
                          expected := commaJoinStr (en.map showOctets)
                          observed := commaJoinStr (rn.map showOctets) }]
              | none => []
          let headEnd := offset + headLen
          let ecF :=
            match expect.expectContinue, tx.waits.find? (·.1 = headEnd) with
            | some _, some (_, wbytes) => checkExpectContinue tx req a conts resp wbytes
            | _, _ => []
          let consumed := a.consumed headLen
          let erF :=
            match expect.earlyResponse, tx.waits.find? (fun (s, _) => s < offset + consumed) with
            | some _, some (_, wbytes) => checkEarlyResponse tx req expect wbytes
            | _, _ => []
          let verF :=
            if resp.version = some (ascii "HTTP/1.1") then []
            else [{ requirement := Req.responseVersion
                    message := "the response version is not HTTP/1.1"
                    expected := "HTTP/1.1"
                    observed := match resp.version with | some v => showOctets v | none => "(none)" }]
          statusF ++ echoF ++ upgradeRaisesF ++ bodyF ++ surplusF ++ noneContentF ++ hdrF ++ hintsF ++ forbF ++
            lenAppF ++ noInterimF ++ annCloseF ++ clMustBeF ++ sameValF ++ sameFieldsF ++
            ecF ++ erF ++ verF

private def permittedRejection (closed : Bool) (rr : RejectResponse) (resp? : Option ParsedResponse) :
    Bool × String :=
  let st := resp?.bind (·.status)
  match rr with
  | .status400 => (st = some Status.badRequest, "a 400 response")
  | .errorOrClose =>
    ((st.any (· ≥ Status.clientErrorMin)) || (st.isNone && closed), "a 4xx or 5xx response, or the connection closed")
  | .clientError =>
    ((st.any fun s => Status.clientErrorMin ≤ s ∧ s ≤ Status.clientErrorMax) || (st.isNone && closed), "a 4xx response, or the connection closed")
  | .anyResponse => (st.isSome, "a response")
  | .exactly codes =>
    (st.any codes.contains, "a response with status " ++ " or ".intercalate (codes.map toString))

private def octetsAfterHead (input : Bytes) (offset : Nat) : Bool :=
  let rest := input.drop offset
  let e1 := (findSublistFrom rest [13, 10, 13, 10] 0).map (· + 4)
  let e2 := (findSublistFrom rest [10, 10] 0).map (· + 2)
  match e1, e2 with
  | some a, some b => min a b < rest.length
  | some a, none => a < rest.length
  | none, some b => b < rest.length
  | none, none => false

private def leftoversFindings (state : CheckState) (req? : Option Requirement) : List Finding :=
  if state.records.isEmpty then []
  else [{ requirement := req?.getD Req.invokeOnce
          message := s!"the application was invoked {timesStr state.records.length} for octets that are not a request it may deliver"
          expected := "no further invocation"
          observed := s!"{state.records.length} more" }]

private def missingCloseAnnouncement (req : Requirement) (resp : ParsedResponse) : List Finding :=
  let obs := commaJoinStr ((resp.headerValues (ascii "connection")).map showOctets)
  [{ requirement := req
     message := "the response does not announce closure"
     expected := "Connection: close"
     observed := if obs.isEmpty then "(absent)" else obs }]

private def closeOptionFindings (tx : Transcript) (resp? : Option ParsedResponse) (state : CheckState) :
    List Finding :=
  match resp? with
  | none => []
  | some resp =>
    if !resp.complete then []
    else if !resp.connectionOptions.contains (ascii "close") then
      if tx.nonPersistent && resp.status.any (· ≥ Status.successMin) then
        missingCloseAnnouncement afterRules.nonPersistentClose resp
      else []
    else
      let moreF :=
        if !state.records.isEmpty || hasFurtherResponse tx.raw state.pos then
          [{ requirement := afterRules.closeOption
             message := "the server went on after a response with the close option"
             expected := "nothing more on the connection"
             observed := "a further invocation or response" }]
        else []
      let openF :=
        if !tx.closed then
          [{ requirement := afterRules.closeOption
             message := "the connection was not closed after a response with the close option"
             expected := "the server closes the connection"
             observed := "it stayed open" }]
        else []
      moreF ++ openF

private def earlyCloseFindings (tx : Transcript) (resp? : Option ParsedResponse) (cont? : Option Conn) : List Finding :=
  match cont? with
  | none => []
  | some c =>
    if !outcomeHasAcceptOrReject c.first then []
    else
      let base := [{ requirement := afterRules.mayClose
                     message := "the server closed the connection before answering a later request"
                     expected := "a persistent connection"
                     observed := "closed" }]
      let ann :=
        match resp? with
        | some r =>
          if !tx.nonPersistent && r.complete && !r.connectionOptions.contains (ascii "close") then
            missingCloseAnnouncement afterRules.closeAnnounced r
          else []
        | none => []
      base ++ ann

private def incompleteResponseLoop (tx : Transcript) (input : Bytes) (specs : List ResponseSpec)
    (req : Requirement) (offset : Nat) (startPos : Nat) : List Finding :=
  go startPos []
where
  go (p : Nat) (acc : List Finding) : List Finding :=
    if _hlt : p ≥ tx.raw.length then acc
    else
      match parseResponseAt tx.raw p .normal tx.closed with
      | none => acc
      | some (resp, nextPos) =>
        let ownF :=
          if resp.status.isSome then
            writtenFindings tx input specs 0 offset p (if resp.complete then nextPos else tx.raw.length) true
          else []
        let acc := acc ++ ownF
        let allowedError :=
          if offset < input.length then resp.status.any (· ≥ Status.clientErrorMin)
          else resp.status = some Status.requestTimeout
        if allowedError then
          if _hprog : nextPos > p then go nextPos acc else acc
        else
          acc ++ [{ requirement := req
                    message := if offset < input.length then
                      "a response other than an error arrived before the request was complete"
                    else
                      "an unsolicited response arrived when no further request was sent"
                    expected := if offset < input.length then "no response, or an error status" else "no further response"
                    observed := describeResponse tx.closed (some resp) }]
  termination_by tx.raw.length - p
  decreasing_by omega

private def lastResponseIncomplete (tx : Transcript) : Bool :=
  go 0 none
where
  go (p : Nat) (last : Option ParsedResponse) : Bool :=
    if _hlt : p ≥ tx.raw.length then
      match last with
      | none => true
      | some r => !r.complete
    else
      match parseResponseAt tx.raw p .normal tx.closed with
      | none =>
        match last with
        | none => true
        | some r => !r.complete
      | some (r, nextPos) =>
        if !r.complete then true
        else if _hprog : nextPos > p then go nextPos (some r)
        else !r.complete
  termination_by tx.raw.length - p
  decreasing_by omega

private def connectionFindings (tx : Transcript) : List Finding :=
  let closeF :=
    if tx.halfClosed && !tx.closed then
      [{ requirement := clientCloseRule
         message := "the connection stayed open after the client closed its side"
         expected := "the server closes once it has answered"
         observed := "it stayed open" }]
    else []
  let resetF :=
    if tx.reset then
      [{ requirement := resetRule
         message := "the server reset the connection"
         expected := "a close in stages, which cannot lose the response"
         observed := if lastResponseIncomplete tx then "a reset that cut a response short" else "a reset" }]
    else []
  closeF ++ resetF

private def lookupResp (resps : List (Nat × ParsedResponse)) (off : Nat) : Option ParsedResponse :=
  (resps.find? (·.1 = off)).map (·.2)

private def setResp (resps : List (Nat × ParsedResponse)) (off : Nat) :
    Option ParsedResponse → List (Nat × ParsedResponse)
  | none => resps
  | some r => (off, r) :: resps

private def findCont (k : Nat) : (cs : List (Nat × Conn)) → Option { c : Conn // (k, c) ∈ cs }
  | [] => none
  | (off, c) :: rest =>
    if h : off = k then some ⟨c, by subst h; simp⟩
    else (findCont k rest).map fun ⟨c', hmem⟩ => ⟨c', List.mem_cons_of_mem _ hmem⟩

/-- Evaluate what follows a request on the connection, delegating to `evalCont`
for any continuation offset present in `conts`. -/
private def evalAfter (tx : Transcript) (conts : List (Nat × Conn))
    (af : After) (offset : Nat) (state : CheckState) (findings : List Finding)
    (evalCont : (c : Conn) → (∃ k, (k, c) ∈ conts) → Nat → CheckState → List CheckPath) :
    List CheckPath :=
  let findings := findings ++ closeOptionFindings tx (lookupResp state.responses offset) state
  match af with
  | .next k =>
    let contEntry := findCont k conts
    if state.records.isEmpty && state.pos ≥ tx.raw.length && tx.closed then
      [⟨findings ++ earlyCloseFindings tx (lookupResp state.responses offset) (contEntry.map (·.1)), false, false⟩]
    else
      match contEntry with
      | some ⟨nextConn, hmem⟩ =>
        (evalCont nextConn ⟨k, hmem⟩ (offset + k) state).map fun p =>
          { p with findings := findings ++ p.findings }
      | none =>
        let extra := leftoversFindings state none
        let extra :=
          if hasFurtherResponse tx.raw state.pos then
            match parseResponseAt tx.raw state.pos .normal tx.closed with
            | some (further, _) =>
              extra ++ [{ requirement := Req.responseDelivered, message := "a further response was sent",
                          expected := "nothing more on the connection",
                          observed := describeResponse tx.closed (some further) }]
            | none => extra
          else extra
        [⟨findings ++ extra, false, false⟩]
  | .close req =>
    let extra := leftoversFindings state (some req)
    let extra :=
      if hasFurtherResponse tx.raw state.pos then
        match parseResponseAt tx.raw state.pos .normal tx.closed with
        | some (further, _) =>
          extra ++ [{ requirement := req, message := "a further response was sent",
                      expected := "nothing more on the connection",
                      observed := describeResponse tx.closed (some further) }]
        | none => extra
      else extra
    let extra :=
      if !tx.closed then
        extra ++ [{ requirement := req, message := "the connection was not closed",
                    expected := "the server closes the connection after its response",
                    observed := "it stayed open" }]
      else extra
    [⟨findings ++ extra, false, false⟩]
  | .stop req =>
    let extra := leftoversFindings state (some req)
    let extra :=
      if hasFurtherResponse tx.raw state.pos then
        match parseResponseAt tx.raw state.pos .normal tx.closed with
        | some (further, _) =>
          extra ++ [{ requirement := req, message := "a further response was sent",
                      expected := "nothing more on the connection",
                      observed := describeResponse tx.closed (some further) }]
        | none => extra
      else extra
    let extra :=
      if !tx.closed && req.level ≠ .must then
        extra ++ [{ requirement := req, message := "the connection was not closed",
                    expected := "the server closes the connection after its response",
                    observed := "it stayed open" }]
      else extra
    [⟨findings ++ extra, false, false⟩]

/-- Evaluate one `Outcome` node (with its parent `conts`) against `state`.
Terminates structurally on `sizeOf o`. -/
private def evalOutcome (mode : CheckMode) (tx : Transcript) (input : Bytes) (specs : List ResponseSpec)
    (conts : List (Nat × Conn)) (offset : Nat) (state : CheckState)
    (evalCont : (c : Conn) → (∃ k, (k, c) ∈ conts) → Nat → CheckState → List CheckPath) :
    Outcome → List CheckPath
  | .choice _ _ alts =>
    alts.attach.flatMap fun ⟨alt, _halt⟩ =>
      evalOutcome mode tx input specs conts offset state evalCont alt
  | .discouraged req detail inner =>
    let mand := req.level = .must
    let note : Finding :=
      { requirement := req
        message := if mand then s!"the server took an RFC-permitted course forbidden by security policy ({detail})"
                   else s!"the server took a permitted course a recommendation advises against ({detail})"
        expected := if mand then "refusal" else "the recommended behavior"
        observed := if mand then "delivery" else "the discouraged behavior" }
    (evalOutcome mode tx input specs conts offset state evalCont inner).map fun p =>
      { p with findings := p.findings ++ [note] }
  | .accept req headLen a =>
    match state.records with
    | [] =>
      let hk := headKindOf req.line.method
      let parsed := parseResponseAt tx.raw state.pos hk tx.closed
      let ownF :=
        match parsed with
        | some (resp, nextPos) =>
          writtenFindings tx input specs a.respondIndex offset state.pos
            (if resp.complete then nextPos else tx.raw.length) true
        | none => []
      let notInvoked : Finding :=
        { requirement := a.invokeRequirement
          message := "the application was not invoked"
          expected := "one invocation"
          observed := describeStream tx.raw state.pos tx.closed }
      -- A missing invocation cannot erase a required close. Otherwise this
      -- branch can outrank an observed refusal with an advisory status.
      match a.after, parsed with
      | .close _, some (resp, nextPos) =>
        let resps := setResp state.responses offset (some resp)
        evalAfter tx conts a.after offset { state with pos := nextPos, responses := resps }
          (notInvoked :: ownF) evalCont
      | _, _ => [⟨notInvoked :: ownF, false, false⟩]
    | rec_ :: restRecs =>
      let envF := checkEnvironment mode a rec_
      if contentEq a.response.content .abandoned then
        evalAfter tx conts a.after offset { state with records := restRecs, pos := tx.raw.length } envF evalCont
      else
        let hk := headKindOf req.line.method
        let parsed := parseResponseAt tx.raw state.pos hk tx.closed
        let (resp?, nextPos) :=
          match parsed with
          | some (r, p) => (some r, p)
          | none => (none, state.pos)
        let resps' := setResp state.responses offset resp?
        let spec := specAt specs a.respondIndex
        let appBodyOpt := appBodyAt tx.appBodies a.respondIndex
        let respF := checkResponseFindings tx req headLen a conts spec appBodyOpt rec_.rawRecord
          offset state.pos nextPos resp? state.responses
        let writtenF :=
          match resp? with
          | some r =>
            if !contentEq a.response.content .verbatim &&
               !(r.status.isNone && spec.bodyKind = .earlyHintsRaises) then
              writtenFindings tx input specs a.respondIndex offset state.pos
                (if r.complete && !trailingContent tx.raw nextPos then nextPos else tx.raw.length)
                (contentEq a.response.content .serverError)
            else []
          | none => []
        evalAfter tx conts a.after offset { records := restRecs, pos := nextPos, responses := resps' }
          (envF ++ respF ++ writtenF) evalCont
  | .reject req rr detail af =>
    let isHead := (ascii "HEAD ").isPrefixOf (input.drop offset)
    let hk : HeadKind := if isHead then .head else .normal
    let parsed := parseResponseAt tx.raw state.pos hk tx.closed
    let (resp?, nextPos) :=
      match parsed with
      | some (r, p) => (some r, p)
      | none => (none, state.pos)
    let resps' := setResp state.responses offset resp?
    let (permitted, expected) := permittedRejection tx.closed rr resp?
    let ownF :=
      match resp? with
      | some r =>
        writtenFindings tx input specs 0 offset state.pos
          (if r.complete && !trailingContent tx.raw nextPos then nextPos else tx.raw.length)
          state.records.isEmpty
      | none => []
    let announceF :=
      match af, resp? with
      | .close c, some r =>
        if c.id = Req.connectionClose.id && r.complete && !r.connectionOptions.contains (ascii "close") then
          let obs := commaJoinStr ((r.headerValues (ascii "connection")).map showOctets)
          [{ requirement := Req.connectionCloseAnnounced
             message := "the response does not carry the close connection option"
             expected := "Connection: close"
             observed := if obs.isEmpty then "(absent)" else obs }]
        else []
      | _, _ => []
    let permF :=
      if permitted then []
      else [{ requirement := req
              message := s!"the response is not permitted ({detail})"
              expected := expected
              observed := describeResponse tx.closed resp? }]
    let findings := ownF ++ announceF ++ permF
    let permission := req.level ≠ .must
    let basePaths := evalAfter tx conts af offset { state with pos := nextPos, responses := resps' } findings evalCont
    let basePaths := if permission && !permitted then basePaths.map fun p => { p with mismatch := true } else basePaths
    match state.records with
    | [] => basePaths
    | _ :: restRecs =>
      let invoked : Finding :=
        { requirement := req
          message := "the application was invoked"
          expected := s!"no invocation ({detail})"
          observed := "an invocation" }
      let invPaths := evalAfter tx conts af offset { records := restRecs, pos := nextPos, responses := resps' }
        (findings ++ [invoked]) evalCont
      let invPaths := if permission then invPaths.map fun p => { p with mismatch := true } else invPaths
      let canBeLater :=
        match af with
        | .next _ => true
        | _ => octetsAfterHead input offset
      if canBeLater then invPaths ++ basePaths else invPaths
  | .incomplete req =>
    let closeOnEofF :=
      if req.id = Req.bodyIncomplete.id && tx.halfClosed && !tx.closed then
        [{ requirement := req
           message := "the connection was not closed after the client closed its side"
           expected := "the server considers the request incomplete and closes"
           observed := "it stayed open" }]
      else []
    let invF :=
      if state.records.isEmpty then []
      else [{ requirement := req
              message := s!"the application completed {timesStr state.records.length} before the request was complete"
              expected := "no completed invocation"
              observed := "an invocation" }]
    let respF := incompleteResponseLoop tx input specs req offset state.pos
    [⟨closeOnEofF ++ invF ++ respF, false, false⟩]
  | .unsupported _ =>
    [⟨[], true, false⟩]
termination_by o => sizeOf o
decreasing_by
  · have h1 := List.sizeOf_lt_of_mem _halt
    simp only [Outcome.choice.sizeOf_spec]
    omega
  · simp only [Outcome.discouraged.sizeOf_spec]
    omega

/-- Evaluate a full `Conn` verdict tree against a connection transcript.
Terminates by `sizeOf c`. -/
def evalConn (mode : CheckMode) (tx : Transcript) (input : Bytes) (specs : List ResponseSpec)
    (offset : Nat) (state : CheckState) : (c : Conn) → List CheckPath
  | .node o cs =>
    evalOutcome mode tx input specs cs offset state
      (fun c' _hmem off' st' => evalConn mode tx input specs off' st' c') o
termination_by c => sizeOf c
decreasing_by
  obtain ⟨k, hk⟩ := _hmem
  have h1 := List.sizeOf_lt_of_mem hk
  simp only [Conn.node.sizeOf_spec, Prod.mk.sizeOf_spec] at h1 ⊢
  omega

/-- Evaluate a connection verdict tree `conn` against observed transcript `tx`
and return the best-path findings (filtered for `mode`) and whether the
scenario is unsupported. -/
def checkVerdict (mode : CheckMode) (input : Bytes) (specs : List ResponseSpec)
    (conn : Conn) (tx : Transcript) : CheckResult :=
  let initState : CheckState := { records := tx.records, pos := 0, responses := [] }
  let paths := evalConn mode tx input specs 0 initState conn
  let best := choosePath mode paths
  let combined := best.findings ++ connectionFindings tx
  let findings := if mode = .http then combined.filter (!isRackOnly mode ·.requirement) else combined
  { findings := findings, unsupported := best.unsupported }

/-- End-to-end conformance check: judge `input` with `specs` and evaluate
transcript `tx` against the resulting verdict tree. -/
def checkConnection (mode : CheckMode) (input : Bytes) (specs : List ResponseSpec)
    (tx : Transcript) : CheckResult :=
  checkVerdict mode input specs (withHttpCarryover [] (judgeConnection specs input)) tx

end RackProof.Rack
