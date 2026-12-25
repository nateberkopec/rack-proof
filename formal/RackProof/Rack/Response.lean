import RackProof.Rack.Connection

/-!
# Responses as written

`respond` says what a response must carry given what the application returned.
This module judges the octets a server actually wrote for one request: its
interim responses, its final response's head, and the framing of its
content. Every rule a response can break is checked here, whether the server
produced the response itself or serialized it from the application's.

A field is the server's own when the application did not return that field
with that value; rules about what a server generates apply to those fields,
and to every field of a response the server wrote without invoking the
application.

Machine-checked properties of these definitions (head and chunked-body readers,
`responseFor`, `imfFixdate`, `strictMediaType`, registry completeness, and
realizability) live in `RackProof.Proofs.Response`.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP RackProof.Standards

/-- One way a response breaks a rule. -/
structure Violation where
  requirement : Requirement
  message : String
  expected : String
  observed : String

/-- What the oracle knows about the response being judged. -/
structure ResponseContext where
  /-- The request it answers, when the octets were a request. -/
  request : Option Request
  /-- What the application returned, when the server invoked it. -/
  spec : ResponseSpec
  /-- The server wrote the response without invoking the application. -/
  own : Bool
  /-- The connection was closed after the response. -/
  closed : Bool
  /-- Seconds since 1970-01-01 when the exchange began and ended: the
  response was generated in between. -/
  from_ : Nat
  to_ : Nat
  /-- The raw request bytes began with a HEAD request-line (even when the
  request itself was malformed and did not parse into `request`). -/
  headMethod : Bool := false

/-! ## Reading a response -/

/-- A line of a response head: its octets, and whether it ended in a bare LF
rather than CRLF. -/
abbrev RLine := Bytes × Bool

/-- Split a head into lines up to and including the empty line, and return the
octets after it. `none` if the head is not complete. -/
def headLines : Nat → Bytes → List RLine → Option (List RLine × Bytes)
  | 0, _, _ => none
  | fuel + 1, bs, acc =>
    match bs.findIdx? (· = 10) with
    | none => none
    | some i =>
      let raw := bs.take i
      let rest := bs.drop (i + 1)
      let line : RLine := if raw.getLast? = some 13 then (raw.dropLast, false) else (raw, true)
      if line.1 = [] then some ((line :: acc).reverse, rest)
      else headLines fuel rest (line :: acc)

structure StatusLine where
  version : Bytes
  status : Nat
  /-- The line matches `HTTP-version SP status-code SP reason-phrase`. -/
  strict : Bool

def isReasonByte (b : Byte) : Bool := b == 9 || b == 32 || (33 ≤ b && b != 127)

def digitsValue (ds : Bytes) : Nat := ds.foldl (fun n d => n * 10 + (d - 48).toNat) 0

/-- Read a status line, strictly if possible, otherwise as words. -/
def parseStatusLine (l : Bytes) : Option StatusLine :=
  match l with
  | 72 :: 84 :: 84 :: 80 :: 47 :: ma :: 46 :: mi :: 32 :: a :: b :: c :: rest =>
    if isDigit ma && isDigit mi && isDigit a && isDigit b && isDigit c then
      some { version := [72, 84, 84, 80, 47, ma, 46, mi], status := digitsValue [a, b, c],
             strict := match rest with
               | 32 :: reason => reason.all isReasonByte
               | _ => false }
    else none
  | _ =>
    let version := l.takeWhile (· ≠ 32)
    let code := ((l.dropWhile (· ≠ 32)).dropWhile (· = 32)).takeWhile isDigit
    if code.length = 3 then some { version := version, status := digitsValue code, strict := false }
    else none

/-- A field line of a response as written. -/
structure RField where
  /-- Lowercased name. -/
  name : Bytes
  /-- The value without surrounding whitespace. -/
  value : Bytes
  /-- What follows the colon, as written. -/
  afterColon : Bytes
  bareLF : Bool

/-- One response as written. -/
structure Written where
  line : Option StatusLine
  fields : List RField
  /-- Lines of the header section that are not field lines, or start with
  whitespace (a fold, or whitespace before the first field). -/
  badLines : List Bytes
  /-- Some line ended in a bare LF. -/
  bareLF : Bool
  /-- How many octets the head occupies. -/
  headLength : Nat

def splitField (l : Bytes) (bare : Bool) : Option RField :=
  let name := l.takeWhile (· ≠ 58)
  match l.dropWhile (· ≠ 58) with
  | 58 :: rest =>
    if name ≠ [] ∧ name.all isTchar ∧ rest.all isFieldByte then
      some { name := name.map lower, value := trimOWS rest, afterColon := rest, bareLF := bare }
    else none
  | _ => none

def readHead (bs : Bytes) : Option Written :=
  match headLines (bs.length + 1) bs [] with
  | none => none
  | some (lines, rest) =>
    match lines with
    | [] => none
    | (first, bare) :: more =>
      let fieldLines := more.filter (·.1 ≠ [])
      let parsed := fieldLines.map fun (l, b) =>
        if l.head?.any isOWS then (none, some l) else
        match splitField l b with
        | some f => (some f, none)
        | none => (none, some l)
      some { line := parseStatusLine first
             fields := parsed.filterMap (·.1)
             badLines := parsed.filterMap (·.2)
             bareLF := bare || more.any (·.2)
             headLength := bs.length - rest.length }

def Written.get (w : Written) (name : String) : List Bytes :=
  (w.fields.filter (·.name = ascii name)).map (·.value)

def Written.has (w : Written) (name : String) : Bool := w.get name ≠ []

def Written.status (w : Written) : Nat := (w.line.map (·.status)).getD 0

/-- Members of every field line with this name, lowercased. -/
def Written.listMembers (w : Written) (name : String) : List Bytes :=
  ((w.get name).flatMap fun v => members v).map (·.map lower)

/-! ## Chunked content as written -/

/-- `chunk-size [ chunk-ext ]` without any whitespace: the only form a sender
may generate (RFC 9110 §5.6.3 forbids generating BWS). -/
def strictChunkExt : Nat → Bytes → Bool
  | _, [] => true
  | 0, _ => false
  | fuel + 1, 59 :: r =>
    let name := r.takeWhile isTchar
    let r := r.dropWhile isTchar
    if name = [] then false
    else
      match r with
      | 61 :: 34 :: q =>
        match quotedRest q with
        | some after => strictChunkExt fuel after
        | none => false
      | 61 :: v =>
        let tok := v.takeWhile isTchar
        if tok = [] then false else strictChunkExt fuel (v.dropWhile isTchar)
      | _ => strictChunkExt fuel r
  | _, _ => false

/-- The result of reading chunked content: the content, the trailer field
lines, whether every chunk line was in strict form, and whether the framing
was complete and well formed. -/
structure ChunkedContent where
  content : Bytes
  trailers : List RField
  strict : Bool
  wellFormed : Bool

def readChunks : Nat → Bytes → Bytes → Bool → ChunkedContent
  | 0, acc, _, strict => ⟨acc, [], strict, false⟩
  | fuel + 1, acc, bs, strict =>
    match bs.findIdx? (· = 10) with
    | none => ⟨acc, [], strict, false⟩
    | some i =>
      let raw := bs.take i
      let rest := bs.drop (i + 1)
      let line := if raw.getLast? = some 13 then raw.dropLast else raw
      let crlf := raw.getLast? = some 13
      let digits := line.takeWhile isHexDigit
      let ext := line.dropWhile isHexDigit
      let ok := crlf && digits ≠ [] && strictChunkExt (ext.length + 1) ext
      if digits = [] then ⟨acc, [], false, false⟩
      else
        let n := digits.foldl (fun n b => n * 16 + (hexValue b).getD 0) 0
        if n = 0 then
          match headLines (rest.length + 1) rest [] with
          | none => ⟨acc, [], strict && ok, false⟩
          | some (lines, _) =>
            let fs := (lines.filter (·.1 ≠ [])).map fun (l, b) => splitField l b
            ⟨acc, fs.filterMap id, strict && ok && fs.all (·.isSome) && lines.all (!·.2), true⟩
        else if (rest.drop n).take 2 = [13, 10] then
          readChunks fuel (acc ++ rest.take n) (rest.drop (n + 2)) (strict && ok)
        else ⟨acc ++ rest.take n, [], false, false⟩

/-- The octets remaining after a complete chunked body, or `none` if the
chunked framing did not finish cleanly. Kept separate from `readChunks` so
`readChunks_stable` and `readChunks_complete` remain unchanged. -/
def readChunksRest : Nat → Bytes → Option Bytes
  | 0, _ => none
  | fuel + 1, bs =>
    match bs.findIdx? (· = 10) with
    | none => none
    | some i =>
      let raw := bs.take i
      let rest := bs.drop (i + 1)
      let line := if raw.getLast? = some 13 then raw.dropLast else raw
      let digits := line.takeWhile isHexDigit
      if digits = [] then none
      else
        let n := digits.foldl (fun n b => n * 16 + (hexValue b).getD 0) 0
        if n = 0 then
          match headLines (rest.length + 1) rest [] with
          | none => none
          | some (_, after) => some after
        else if (rest.drop n).take 2 = [13, 10] then
          readChunksRest fuel (rest.drop (n + 2))
        else none

/-! ## Dates -/

def monthNames : List String := ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
def dayNames : List String := ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

def isLeapYear (y : Nat) : Bool :=
  (y % 4 == 0 && y % 100 != 0) || y % 400 == 0

def daysInMonth (y m : Nat) : Nat :=
  match m with
  | 2 => if isLeapYear y then 29 else 28
  | 4 | 6 | 9 | 11 => 30
  | _ => 31

/-- Days from 1970-01-01 to the given civil date (proleptic Gregorian). -/
def daysFromCivil (y m d : Nat) : Int :=
  let y : Int := if m ≤ 2 then y - 1 else y
  let era := (if y ≥ 0 then y else y - 399) / 400
  let yoe := y - era * 400
  let mp : Int := (m + 9) % 12
  let doy := (153 * mp + 2) / 5 + d - 1
  let doe := yoe * 365 + yoe / 4 - yoe / 100 + doy
  era * 146097 + doe - 719468

/-- An `IMF-fixdate` (RFC 9110 §5.6.7), as seconds since 1970-01-01. Validates
calendar days per month (including leap years) and that `day-name` matches the
date's actual day of the week (1970-01-01 was Thursday). -/
def imfFixdate (v : Bytes) : Option Int :=
  match v with
  | [d1, d2, d3, 44, 32, a, b, 32, m1, m2, m3, 32, y1, y2, y3, y4, 32, h1, h2, 58, n1, n2, 58, s1, s2, 32, 71, 77, 84] =>
    let digits := [a, b, y1, y2, y3, y4, h1, h2, n1, n2, s1, s2]
    match monthNames.findIdx? (ascii · = [m1, m2, m3]), dayNames.findIdx? (ascii · = [d1, d2, d3]) with
    | some mi, some di =>
      if digits.all isDigit then
        let year := digitsValue [y1, y2, y3, y4]
        let month := mi + 1
        let day := digitsValue [a, b]
        let hour := digitsValue [h1, h2]
        let minute := digitsValue [n1, n2]
        let second := digitsValue [s1, s2]
        if 1 ≤ day ∧ day ≤ daysInMonth year month ∧ hour ≤ 23 ∧ minute ≤ 59 ∧ second ≤ 60 then
          let days := daysFromCivil year month day
          if ((days + 3).emod 7).toNat = di then
            some (days * 86400 + hour * 3600 + minute * 60 + second)
          else none
        else none
      else none
    | _, _ => none
  | _ => none

/-! ## The rules -/

/-- Fields that a response may carry on one field line only: those whose
value is not a comma-separated list (RFC 9110 §5.3), and those RFC 6455
§11.3 forbids repeating in a response. `Set-Cookie` is the exception RFC 9110
§5.3 names. -/
def singletonResponseFields : List Bytes :=
  ["content-length", "content-type", "date", "location", "server", "last-modified", "etag", "expires",
   "retry-after", "content-location", "content-range", "age", "sec-websocket-accept",
   "sec-websocket-protocol", "sec-websocket-extensions"].map ascii

/-- List-valued response fields whose value a server generates. -/
def listResponseFields : List Bytes :=
  ["connection", "transfer-encoding", "upgrade", "allow", "vary"].map ascii

/-- Fields intended for every recipient of the content, which no connection
option may name (RFC 9110 §7.6.1). -/
def endToEndFields : List Bytes :=
  ["cache-control", "content-encoding", "content-language", "content-length", "content-location",
   "content-range", "content-type", "date", "etag", "expires", "last-modified", "location",
   "set-cookie", "vary"].map ascii

/-- Fields only a client, an intermediary or a cache generates (RFC 9110
§2.2): an origin server adding one generates an element of another role. -/
def otherRoleFields : List Bytes :=
  ["host", "expect", "te", "authorization", "proxy-authorization", "proxy-authenticate",
   "proxy-authentication-info", "age", "cookie", "range", "if-match", "if-none-match",
   "if-modified-since", "if-unmodified-since", "if-range", "max-forwards", "referer",
   "from", "user-agent", "via", "forwarded"].map ascii

/-- Status codes only a proxy or gateway generates (RFC 9110 §15.3.4, §15.5.8,
§15.6.3, §15.6.5): an origin server generating one generates an element of
another role (RFC 9110 §2.2). -/
def otherRoleStatuses : List Nat := [203, 407, 502, 504]

/-- Fields a sender must not put in a trailer section (RFC 9110 §6.5.1):
those used for framing, routing, request modifiers, authentication, response
control and content format. -/
def forbiddenTrailerFields : List Bytes :=
  ["content-length", "transfer-encoding", "trailer", "host", "content-type", "content-encoding",
   "content-range", "authorization", "www-authenticate", "set-cookie", "cache-control", "expires",
   "date", "location", "retry-after", "vary", "age", "connection", "upgrade", "te"].map ascii

/-- Sensitive request fields that a TRACE loop-back should exclude (RFC 9110 §9.3.8). -/
def sensitiveTraceFields : List Bytes :=
  ["authorization", "proxy-authorization", "cookie"].map ascii

/-- Response header fields that indicate optional features or methods
implemented by the server for OPTIONS (RFC 9110 §9.3.7). -/
def optionsFeatureFields : List Bytes :=
  ["allow", "accept-ranges", "accept-patch", "accept-post", "dav", "public",
   "access-control-allow-methods", "alt-svc"].map ascii

/-- Canonical lowercased transfer coding name (RFC 9110 §8.4.1.1, §8.4.1.3). -/
def canonicalCoding (c : Bytes) : Bytes :=
  let l := c.map lower
  if l = ascii "x-gzip" then ascii "gzip"
  else if l = ascii "x-compress" then ascii "compress"
  else l

/-- Split on `sep` outside RFC 9110 §5.6.4 `quoted-string`s (respecting
backslash-escaped `quoted-pair`s inside double quotes). -/
def splitOutsideQuotes (sep : Byte) (v : Bytes) : List Bytes :=
  let step (acc : List Bytes × Bytes × Bool × Bool) (b : Byte) : List Bytes × Bytes × Bool × Bool :=
    let (ms, cur, inQuote, escaped) := acc
    if inQuote then
      if escaped then (ms, b :: cur, true, false)
      else if b = 92 then (ms, b :: cur, true, true)
      else if b = 34 then (ms, b :: cur, false, false)
      else (ms, b :: cur, true, false)
    else if b = sep then (cur.reverse :: ms, [], false, false)
    else if b = 34 then (ms, b :: cur, true, false)
    else (ms, b :: cur, false, false)
  let (ms, cur, _, _) := v.foldl step ([], [], false, false)
  (cur.reverse :: ms).reverse

/-- Whether a qvalue (RFC 9110 §12.4.2) denotes zero ("not acceptable"):
`"0"` or `"0."` followed by `0*3("0")`. -/
def isZeroQvalue : Bytes → Bool
  | [48] => true
  | 48 :: 46 :: rest => rest.length ≤ 3 && rest.all (· == 48)
  | _ => false

/-- The canonical transfer coding advertised by one `TE` list member, if it is
neither `"trailers"` nor ranked with `q=0` (RFC 9110 §10.1.4, RFC 9112 §7.4). -/
def teMemberAcceptable (m : Bytes) : Option Bytes :=
  let parts := splitOutsideQuotes 59 m
  let name := trimOWS (parts.headD [])
  let lname := name.map lower
  if lname = [] ∨ lname = ascii "trailers" then none
  else
    let rejected := (parts.drop 1).any fun p =>
      let k := (trimOWS (p.takeWhile (· != 61))).map lower
      match p.dropWhile (· != 61) with
      | 61 :: v => k = ascii "q" && isZeroQvalue (trimOWS v)
      | _ => false
    if rejected then none else some (canonicalCoding name)

/-- Whether the request's `TE` header field advertises `coding` as acceptable. -/
def teAccepts (req : Option Request) (coding : Bytes) : Bool :=
  let target := canonicalCoding coding
  match req with
  | none => false
  | some r =>
    let advertised := ((fieldValues r.fields (ascii "te")).flatMap members).filterMap teMemberAcceptable
    advertised.contains target

/-- Lowercased media type without parameters (e.g. `multipart/byteranges`). -/
def mediaTypeBase (v : Bytes) : Bytes :=
  (trimOWS (v.takeWhile (· != 59))).map lower

/-- Whether a `Content-Type` header value carries a non-empty `boundary`
parameter (RFC 9110 §15.3.7.2). -/
def hasBoundaryParam (ct : Bytes) : Bool :=
  go (ct.length + 1) (ct.dropWhile (· != 59))
where
  go : Nat → Bytes → Bool
    | 0, _ => false
    | fuel + 1, bs =>
      match bs.dropWhile isOWS with
      | 59 :: r =>
        let r := r.dropWhile isOWS
        let pname := r.takeWhile isTchar
        match (r.dropWhile isTchar).dropWhile isOWS with
        | 61 :: v =>
          match v.dropWhile isOWS with
          | 34 :: q =>
            match quotedRest q with
            | some after =>
              (pname.map lower == ascii "boundary" && q.head? != some 34) || go fuel after
            | none => false
          | v' =>
            let tok := v'.takeWhile isTchar
            (pname.map lower == ascii "boundary" && !tok.isEmpty) || go fuel (v'.dropWhile isTchar)
        | _ => false
      | _ => false

/-- Whether `req` explicitly requests a single range (`Range: unit=spec` with
exactly one non-empty range-spec, RFC 9110 §14.1.1, §15.3.7.2). -/
def isSingleRangeRequest (req : Option Request) : Bool :=
  match req with
  | some r =>
    match fieldValues r.fields (ascii "range") with
    | [v] =>
      match v.dropWhile (· != 61) with
      | 61 :: rhs => ((members rhs).filter (· ≠ [])).length = 1
      | _ => false
    | _ => false
  | none => false

/-- Whether `v` is an unsatisfied byte-range `Content-Range` value:
`bytes */<complete-length>` (RFC 9110 §14.4). -/
def isUnsatisfiedByteRange (v : Bytes) : Bool :=
  let l := (trimOWS v).map lower
  if (ascii "bytes */").isPrefixOf l then
    let len := l.drop 8
    len ≠ [] && len.all isDigit
  else false

def showBytes (bs : Bytes) : String := asciiString bs

/-- Whether `needle` occurs in `hay`. -/
def containsBytes (hay needle : Bytes) : Bool :=
  (List.range (hay.length + 1)).any fun i => needle.isPrefixOf (hay.drop i)

def violation (r : Requirement) (message expected observed : String) : Violation :=
  ⟨r, message, expected, observed⟩

/-- A `Content-Type` value in strict form: `type "/" subtype *( OWS ";" OWS
[ parameter ] )` (RFC 9110 §8.3.1, §5.6.6) with no whitespace around `/` or
`=`, and each parameter value a token or a quoted-string. -/
def strictMediaType (v : Bytes) : Bool :=
  let t := v.takeWhile isTchar
  match v.dropWhile isTchar with
  | 47 :: r =>
    let s := r.takeWhile isTchar
    t != [] && s != [] && params (r.length + 1) (r.dropWhile isTchar)
  | _ => false
where
  params : Nat → Bytes → Bool
    | _, [] => true
    | 0, _ => false
    | fuel + 1, bs =>
      match (bs.dropWhile isOWS) with
      | 59 :: r =>
        let r := r.dropWhile isOWS
        match r with
        | [] => true
        | 59 :: _ => params fuel r
        | _ =>
          let n := r.takeWhile isTchar
          match r.dropWhile isTchar with
          | 61 :: 34 :: q => n != [] && (match quotedRest q with | some a => params fuel a | none => false)
          | 61 :: w =>
            let tok := w.takeWhile isTchar
            n != [] && tok != [] && params fuel (w.dropWhile isTchar)
          | _ => false
      | _ => false

/-- A `Retry-After` value in sender form (RFC 9110 §10.2.3, §5.6.7):
`IMF-fixdate / delay-seconds` where `delay-seconds = 1*DIGIT`. -/
def isRetryAfter (v : Bytes) : Bool :=
  (decimal? v).isSome || (imfFixdate v).isSome

/-- `token68` character before trailing `=` (RFC 9110 §11.2):
`ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"` -/
def isToken68Char (b : Byte) : Bool :=
  isAlpha b || isDigit b || b == 45 || b == 46 || b == 95 || b == 126 || b == 43 || b == 47

/-- Parse `token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`,
returning the remaining bytes. -/
def takeToken68 (bs : Bytes) : Option Bytes :=
  let body := bs.takeWhile isToken68Char
  if body.isEmpty then none
  else some ((bs.dropWhile isToken68Char).dropWhile (· == 61))

/-- Parse `auth-param = token BWS "=" BWS ( token / quoted-string )` (RFC 9110 §11.2),
returning the remaining bytes. -/
def takeAuthParam (bs : Bytes) : Option Bytes :=
  let name := bs.takeWhile isTchar
  if name.isEmpty then none
  else
    match (bs.dropWhile isTchar).dropWhile isOWS with
    | 61 :: r =>
      match r.dropWhile isOWS with
      | 34 :: q => quotedRest q
      | v =>
        let tok := v.takeWhile isTchar
        if tok.isEmpty then none else some (v.dropWhile isTchar)
    | _ => none

/-- Whether `v` is a non-empty comma-separated list of HTTP authentication
challenges `1#challenge` where `challenge = auth-scheme [ 1*SP ( token68 / #auth-param ) ]`
(RFC 9110 §11.3, §11.6.1). -/
def isChallengeList (v : Bytes) : Bool :=
  parseChallenge (v.length + 1) (v.dropWhile isOWS)
where
  parseChallenge : Nat → Bytes → Bool
    | 0, _ => false
    | fuel + 1, bs =>
      let scheme := bs.takeWhile isTchar
      if scheme.isEmpty then false
      else
        let afterScheme := bs.dropWhile isTchar
        match afterScheme with
        | [] => true
        | 32 :: rest =>
          let afterSP := rest.dropWhile (· == 32)
          match afterSP with
          | [] => true
          | 44 :: more => parseChallenge fuel (more.dropWhile isOWS)
          | _ =>
            match takeAuthParam afterSP with
            | some r1 => parseAfterParam fuel r1
            | none =>
              match takeToken68 afterSP with
              | some r1 =>
                match r1.dropWhile isOWS with
                | [] => true
                | 44 :: more => parseChallenge fuel (more.dropWhile isOWS)
                | _ => false
              | none => false
        | _ =>
          match afterScheme.dropWhile isOWS with
          | [] => true
          | 44 :: more => parseChallenge fuel (more.dropWhile isOWS)
          | _ => false
  parseAfterParam : Nat → Bytes → Bool
    | 0, _ => false
    | fuel + 1, bs =>
      match bs.dropWhile isOWS with
      | [] => true
      | 44 :: more =>
        let next := more.dropWhile isOWS
        match takeAuthParam next with
        | some r2 => parseAfterParam fuel r2
        | none => parseChallenge fuel next
      | _ => false

/-- Whether `v` is a non-empty `URI-reference` (RFC 3986 §4.1, RFC 9110 §10.2.2). -/
def isUriReference (v : Bytes) : Bool :=
  if v.isEmpty then false
  else
    let beforeFrag := v.takeWhile (· != 35)
    let fragOk := match v.dropWhile (· != 35) with
      | [] => true
      | 35 :: frag => frag.all (fun b => isPcharByte b || b == 47 || b == 63) && validPct frag
      | _ => false
    let main := beforeFrag.takeWhile (· != 63)
    let queryOk := match beforeFrag.dropWhile (· != 63) with
      | [] => true
      | 63 :: q => q.all (fun b => isPcharByte b || b == 47 || b == 63) && validPct q
      | _ => false
    let isPathSegs (bs : Bytes) : Bool :=
      bs.all (fun b => isPcharByte b || b == 47) && validPct bs
    let isUriAuth (a : Bytes) (requireHost : Bool) : Bool :=
      match splitAuthority a with
      | some (_, hostport) =>
        isHostValue hostport && (!requireHost || !(hostport.takeWhile (· != 58)).isEmpty)
      | none => false
    let mainOk := match main with
      | [] => true
      | 47 :: 47 :: rest =>
        isUriAuth (rest.takeWhile (· != 47)) false && isPathSegs (rest.dropWhile (· != 47))
      | 47 :: rest => isPathSegs rest
      | _ =>
        let firstSeg := main.takeWhile (· != 47)
        if firstSeg.contains 58 then
          let scheme := main.takeWhile (· != 58)
          let schemeOk := match scheme with
            | c :: rest => isAlpha c && rest.all (fun b => isAlpha b || isDigit b || b == 43 || b == 45 || b == 46)
            | [] => false
          let hier := (main.dropWhile (· != 58)).drop 1
          let isHttp := let ls := scheme.map lower; ls == ascii "http" || ls == ascii "https"
          let hierOk := match hier with
            | 47 :: 47 :: rest =>
              isUriAuth (rest.takeWhile (· != 47)) isHttp && isPathSegs (rest.dropWhile (· != 47))
            | _ => isPathSegs hier
          schemeOk && hierOk
        else isPathSegs main
    mainOk && queryOk && fragOk

/-- `ctext = HTAB / SP / %x21-27 / %x2A-5B / %x5D-7E / obs-text` (RFC 9110 §5.6.5). -/
def isCtext (b : Byte) : Bool :=
  b == 9 || b == 32 || (33 ≤ b && b ≤ 39) || (42 ≤ b && b ≤ 91) || (93 ≤ b && b ≤ 126) || 128 ≤ b

/-- `quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )` (RFC 9110 §5.6.4). -/
def isQuotedPairByte (b : Byte) : Bool :=
  b == 9 || b == 32 || (33 ≤ b && b ≤ 126) || 128 ≤ b

/-- Parse a `comment = "(" *( ctext / quoted-pair / comment ) ")"` (RFC 9110 §5.6.5),
returning the remaining octets after the matching `")"` on success. -/
def parseComment : Nat → Bytes → Option Bytes
  | 0, _ => none
  | fuel + 1, 40 :: rest => go fuel rest
  | _, _ => none
where
  go : Nat → Bytes → Option Bytes
    | 0, _ => none
    | _, [] => none
    | _, 41 :: rest => some rest
    | fuel + 1, 92 :: b :: rest =>
      if isQuotedPairByte b then go fuel rest else none
    | _, [92] => none
    | fuel + 1, 40 :: rest =>
      match go fuel rest with
      | some after => go fuel after
      | none => none
    | fuel + 1, b :: rest =>
      if isCtext b then go fuel rest else none

/-- Whether `v` is a single RFC 9110 §5.6.5 `comment`. -/
def isComment (v : Bytes) : Bool :=
  parseComment (v.length + 1) v == some []

/-- `product = token [ "/" product-version ]` (RFC 9110 §10.1.5). -/
def isProduct (v : Bytes) : Bool :=
  let name := v.takeWhile (· != 47)
  match v.dropWhile (· != 47) with
  | [] => !name.isEmpty && name.all isTchar
  | 47 :: ver => !name.isEmpty && name.all isTchar && !ver.isEmpty && ver.all isTchar
  | _ => false

/-- `Server = product *( RWS ( product / comment ) )` (RFC 9110 §10.2.4). -/
def isServerHeader (v : Bytes) : Bool :=
  let first := v.takeWhile (fun b => !isOWS b && b != 40)
  let rest := v.drop first.length
  isProduct first && go (rest.length + 1) rest
where
  go : Nat → Bytes → Bool
    | 0, _ => false
    | _, [] => true
    | fuel + 1, bs =>
      let ws := bs.takeWhile isOWS
      let afterWs := bs.drop ws.length
      if ws.isEmpty || afterWs.isEmpty then false
      else match afterWs with
      | 40 :: _ =>
        match parseComment (afterWs.length + 1) afterWs with
        | some tail => go fuel tail
        | none => false
      | _ =>
        let tok := afterWs.takeWhile (fun b => !isOWS b && b != 40)
        isProduct tok && go fuel (afterWs.drop tok.length)

/-- Response header fields whose grammar is a token/list and forbids comments
(RFC 9110 §5.6.5). -/
def commentDisallowedFields : List Bytes :=
  ["connection", "transfer-encoding", "upgrade", "allow"].map ascii

/-- Response header fields whose grammar uses `quoted-string` (RFC 9110 §5.6.4,
§5.6.6, §8.3.1, §10.1.4, §11.2, RFC 9111 §5.2, RFC 6266, RFC 6455, RFC 8288). -/
def quotedStringResponseFields : List Bytes :=
  ["content-type", "content-disposition", "transfer-encoding",
   "www-authenticate", "proxy-authenticate", "authentication-info",
   "proxy-authentication-info", "cache-control", "link",
   "sec-websocket-extensions", "alt-svc", "strict-transport-security",
   "accept-patch", "accept-post", "warning"].map ascii

/-- In a quoted-string of `v`, a backslash precedes only DQUOTE or backslash
(RFC 9110 §5.6.4 advises against other quoted-pairs). -/
def quotedPairsNecessary : Bytes → Bool
  | [] => true
  | 34 :: r => inQuote r
  | _ :: r => quotedPairsNecessary r
where
  inQuote : Bytes → Bool
    | [] => true
    | 92 :: c :: r => (c = 34 || c = 92) && inQuote r
    | 34 :: r => quotedPairsNecessary r
    | _ :: r => inQuote r

/-- Judge one response as written. `w` is its head, `content` what the client
received as its content (decoded), `chunked` the chunked framing if it was
chunked, `interim` the heads of the 1xx responses before it, and `trailing` any
octets following the framed body within the response slice. -/
def judgeWritten (ctx : ResponseContext) (interim : List Written) (w : Written) (content : Bytes)
    (chunked : Option ChunkedContent) (trailing : Bytes := []) : List Violation :=
  let req := ctx.request
  let status := w.status
  let isHead := ctx.headMethod ∨ req.any (·.line.method = ascii "HEAD")
  let minor := req.map (·.line.minor)
  let appFields := if ctx.own then [] else ctx.spec.headers
  -- The application's body raised once it had produced its content.
  let cutShort := ¬ ctx.own ∧ ctx.spec.bodyRaises ∧ ¬ ctx.spec.raiseError
  let appField (f : RField) : Bool :=
    appFields.contains (f.name, f.value) ∨
    (f.name ≠ ascii "set-cookie" ∧
      let vs := (appFields.filter (·.1 = f.name)).map (·.2)
      vs.length > 1 ∧ (f.value = joinWith (ascii ",") vs ∨ f.value = joinWith (ascii ", ") vs))
  let ownField (f : RField) : Bool := ¬ appField f
  let generated := w.fields.filter ownField
  let isConnect := req.any (·.line.method = ascii "CONNECT")
  let isTrace := req.any (·.line.method = ascii "TRACE")
  let isOptions := req.any (·.line.method = ascii "OPTIONS")
  let canHaveContent := ¬ (status < Status.successMin ∨ status = Status.noContent ∨ status = Status.notModified ∨ isHead ∨
    (isConnect ∧ Status.successMin ≤ status ∧ status < Status.redirectMin))
  let teMembers := w.listMembers "transfer-encoding"
  let connection := w.listMembers "connection"
  let requestValues (n : String) : List Bytes :=
    match req with
    | some r => ((fieldValues r.fields (ascii n)).flatMap members).map (·.map lower)
    | none => []
  let syntaxV : List Violation :=
    (match w.line with
     | some l => if l.strict then [] else
         [violation Req.respSyntax "the status line does not match the grammar"
           "HTTP-version SP status-code SP reason-phrase CRLF" "a different status line"]
     | none => [violation Req.respSyntax "the response does not start with a status line"
           "HTTP-version SP status-code SP reason-phrase CRLF" "no status line"]) ++
    (if w.bareLF then [violation Req.respSyntax "a line of the response head ends in a bare LF" "CRLF" "LF"] else []) ++
    (w.badLines.map fun l => violation Req.respSyntax
      (if l.head?.any isOWS then "a line of the header section starts with whitespace (a fold, or whitespace before the first field)"
       else "a line of the header section is not a field line") "field-name \":\" OWS field-value OWS CRLF" (showBytes (l.take 60))) ++
    (match chunked with
     | some c =>
       -- A body that raised leaves its chunked content unterminated: that is
       -- what the server must do, and only the chunks it wrote are judged.
       (if c.strict ∧ (c.wellFormed ∨ cutShort) then [] else
          [violation Req.respSyntax "the chunked content is not in the form RFC 9112 §7.1 lets a sender generate"
            "chunk-size [ chunk-ext ] CRLF chunk-data CRLF, without whitespace" "a different framing"]) ++
       (if trailing ≠ [] then
          [violation Req.respSyntax "trailing octets follow the end of the chunked response"
            "no octets after the terminating empty line" (showBytes (trailing.take 60))]
        else [])
     | none => []) ++
    ((w.get "content-length").filterMap fun v =>
      if (decimal? v).isSome then none
      else some (violation Req.respSyntax "the response Content-Length is not a decimal number"
        "1*DIGIT" (showBytes v))) ++
    (if canHaveContent ∧ teMembers = [] then
       match (w.get "content-length").head? >>= decimal? with
       | some n =>
         let actualLen := content.length + trailing.length
         if actualLen < n ∧ cutShort then []
         else if actualLen < n then
           -- An application whose content-length is not the length of its
           -- body leaves a server that has sent the head no way but to
           -- stop short and close (Security Policy §20).
           if ¬ ctx.own ∧ ctx.spec.lengthMismatch.isSome then []
           else
           [violation Req.respSyntax "the response body is shorter than Content-Length"
             s!"{n} octets" s!"{actualLen} octets"]
         else if actualLen > n then
           [violation Req.respSyntax "the response body is longer than Content-Length"
             s!"{n} octets" s!"{actualLen} octets"]
         else []
       | none => []
     else []) ++
    ((generated.filter (·.name = ascii "content-type")).filterMap fun f =>
      if strictMediaType f.value then none
      else some (violation Req.respSyntax "the Content-Type the server generated is not a media type in strict form"
        "type/subtype, parameters as token or quoted-string" (showBytes f.value))) ++
    ((generated.filter (·.name = ascii "retry-after")).filterMap fun f =>
      if isRetryAfter f.value then none
      else some (violation Req.respSyntax "the Retry-After the server generated is neither an IMF-fixdate nor delay-seconds"
        "IMF-fixdate or 1*DIGIT" (showBytes f.value)))
  let version : List Violation :=
    match w.line with
    | some l =>
      if l.version = ascii "HTTP/1.1" ∨ l.version = ascii "HTTP/1.0" then []
      else [violation Req.respVersionConformant "the response names a version the server does not implement"
        "HTTP/1.1 or HTTP/1.0" (showBytes l.version)]
    | none => []
  let dates : List Violation :=
    (if Status.successMin ≤ status ∧ status < Status.serverErrorMin ∧ ¬ w.has "date" then
       [violation Req.dateOrigin "the response carries no Date field" "a Date field" "(absent)"] else []) ++
    ((generated.filter (·.name = ascii "date")).flatMap fun f =>
      match imfFixdate f.value with
      | none => [violation Req.dateFormat "the Date the server generated is not an IMF-fixdate"
          "day-name, DD Mon YYYY HH:MM:SS GMT" (showBytes f.value)]
      | some t =>
        if (ctx.from_ : Int) - 5 ≤ t ∧ t ≤ (ctx.to_ : Int) + 5 then []
        else [violation Req.dateAccurate "the Date the server generated is not the time of the response"
          s!"between {ctx.from_} and {ctx.to_} seconds after 1970, give or take 5" s!"{t}"])
  let repeated : List Violation :=
    singletonResponseFields.filterMap fun n =>
      let k := (w.fields.filter (·.name = n)).length
      if k > 1 then some (violation Req.respFieldNotRepeated s!"{showBytes n} appears on {k} field lines"
        "one field line" s!"{k}") else none
  let framing : List Violation :=
    (if minor = some 48 ∧ w.has "transfer-encoding" then
       [violation Req.noChunkedTo10 "the response to an HTTP/1.0 request carries Transfer-Encoding"
         "no Transfer-Encoding" (showBytes (joinWith (ascii ", ") (w.get "transfer-encoding")))]
     else []) ++
    (if minor = some 48 ∧ canHaveContent ∧ ¬ w.has "content-length" ∧ teMembers = [] ∧
        connection.contains (ascii "keep-alive") then
       [violation Req.http10KeepAliveLength
         "the close-delimited HTTP/1.0 response carries Connection: keep-alive without a self-defined message length"
         "Content-Length or no keep-alive connection option"
         (showBytes (joinWith (ascii ", ") (w.get "connection")))]
     else []) ++
    (if w.has "content-length" ∧ w.has "transfer-encoding" then
       [violation Req.respNoClWithTe "the response carries both Content-Length and Transfer-Encoding"
         "one of them" "both"] else []) ++
    (if (teMembers.filter (· = ascii "chunked")).length > 1 then
       [violation Req.respChunkedOnce "the chunked coding is applied more than once" "chunked at most once"
         (showBytes (joinWith (ascii ", ") teMembers))] else []) ++
    (if teMembers ≠ [] ∧ teMembers.getLast? ≠ some (ascii "chunked") ∧ ¬ ctx.closed then
       [violation Req.respCodingFinal "a transfer coding other than chunked is applied, chunked is not final, and the connection stays open"
         "chunked as the final coding, or a close-delimited response" (showBytes (joinWith (ascii ", ") teMembers))] else []) ++
    (if minor = some 49 ∧ canHaveContent ∧ ¬ w.has "content-length" ∧ teMembers.getLast? ≠ some (ascii "chunked") ∧
        ctx.spec.bodyKind ≠ .hijackPartial ∧ ctx.spec.bodyKind ≠ .hijackPartialNil ∧
        ctx.spec.bodyKind ≠ .hijackPartialRaises then
       [violation Req.respLengthDelimited "the response content is delimited only by closing the connection"
         "Content-Length or chunked" "a close-delimited response"] else []) ++
    (if ¬ ctx.own ∧ ctx.spec.bodyKnown ∧ canHaveContent ∧ ¬ w.has "content-length" ∧
        ¬ ctx.spec.headers.any (fun (n, _) => n = ascii "content-length" ∨ n = ascii "transfer-encoding") then
       [violation Req.respLengthKnown "the content's length was known before the head was sent, but the response has no Content-Length"
         "a Content-Length field" "(absent)"] else []) ++
    (if minor = some 48 ∧ canHaveContent ∧ content = [] ∧ w.get "content-length" ≠ [ascii "0"] then
       [violation Req.http10EmptyCl "an HTTP/1.0 response without content does not carry Content-Length: 0"
         "Content-Length: 0" ((w.get "content-length").map showBytes |>.toString)] else []) ++
    (if status = Status.resetContent ∧
        (content ≠ [] ∨ (w.has "content-length" ∧ w.get "content-length" ≠ [ascii "0"])) then
       [violation Req.resp205NoContent
         (if content ≠ [] then "the 205 (Reset Content) response carries content"
          else "the 205 (Reset Content) response carries a non-zero Content-Length")
         "no content (zero-length body)"
         (if content ≠ [] then showBytes (content.take 60)
          else showBytes (joinWith (ascii ", ") (w.get "content-length")))] else []) ++
    (if (100 ≤ status ∧ status < 200) ∨ status = 204 then
       (["content-length", "transfer-encoding"].filterMap fun n =>
         if w.has n then some (violation Req.noContentStatus s!"a {status} response carries {n}" s!"no {n}" "present")
         else none)
     else []) ++
    (if isConnect ∧ 200 ≤ status ∧ status < 300 then
       (["content-length", "transfer-encoding"].filterMap fun n =>
         if w.has n then some (violation Req.connectResponse s!"a {status} response to CONNECT carries {n}" s!"no {n}" "present")
         else none)
     else []) ++
    (if (status = 204 ∨ status = 304 ∨ isHead) ∧ (content ≠ [] ∨ trailing ≠ []) then
       let extra := content ++ trailing
       if isHead then
         [violation Req.headNoContent "the response to a HEAD request carries content"
           "no content" (showBytes (extra.take 60))]
       else
         [violation Req.noContentStatus s!"a {status} response carries content"
           "no content" (showBytes (extra.take 60))]
     else []) ++
    (teMembers.filterMap fun m =>
       let name := trimOWS (m.takeWhile (· != 59))
       if name ≠ [] ∧ name ≠ ascii "chunked" ∧ ¬ teAccepts req name then
         some (violation Req.respTeNegotiated
           s!"the response applies transfer coding {showBytes name}, which the request's TE field did not advertise"
           "only chunked or transfer codings accepted in TE" (showBytes name))
       else none) ++
    (teMembers.filterMap fun m =>
       match coding m with
       | some (name, true) =>
         if knownCodings.contains name then
           some (violation Req.compressionCodingParams
             s!"the response applies parameters to compression transfer coding {showBytes name}"
             "no parameters on compression transfer codings" (showBytes m))
         else none
       | _ => none)
  let partialAndRange : List Violation :=
    (if status = Status.partialContent then
       let hasCR := w.has "content-range"
       let multipartCTs := (w.get "content-type").filter (fun ct => mediaTypeBase ct = ascii "multipart/byteranges")
       let isMultipart := multipartCTs ≠ []
       (if ¬ hasCR ∧ ¬ isMultipart then
          [violation Req.resp206ContentRange
            "the 206 response carries neither Content-Range nor Content-Type: multipart/byteranges"
            "Content-Range or Content-Type: multipart/byteranges" "(neither)"]
        else if hasCR ∧ isMultipart then
          [violation Req.resp206ContentRange
            "the multipart/byteranges 206 response also carries Content-Range in its header section"
            "Content-Range only inside each multipart body part"
            (showBytes (joinWith (ascii ", ") (w.get "content-range")))]
        else []) ++
       (if isMultipart ∧ ¬ multipartCTs.any hasBoundaryParam then
          [violation Req.resp206Multipart
            "the multipart/byteranges 206 response carries no non-empty boundary parameter"
            "Content-Type: multipart/byteranges; boundary=..."
            (showBytes (joinWith (ascii ", ") multipartCTs))]
        else []) ++
       (if isMultipart ∧ isSingleRangeRequest req then
          [violation Req.resp206Multipart
            "the server generated a multipart/byteranges 206 response to a single-range request"
            "a single-part 206 response with Content-Range"
            (showBytes (joinWith (ascii ", ") multipartCTs))]
        else []) ++
       (let hasIfRange := req.any fun r => fieldValues r.fields (ascii "if-range") ≠ []
        if hasIfRange then
          (generated.filter fun f =>
            representationFields.contains f.name ∧
              ¬ (f.name = ascii "content-type" ∧ mediaTypeBase f.value = ascii "multipart/byteranges")).map fun f =>
            violation Req.resp206IfRange
              s!"the server generated extra representation header {showBytes f.name} in a 206 response to an If-Range request"
              "no extra representation header fields beyond those required"
              (showBytes f.name)
        else [])
     else []) ++
    (let isByteRange := req.any fun r =>
       (fieldValues r.fields (ascii "range")).any fun v => (ascii "bytes=").isPrefixOf ((trimOWS v).map lower)
     if status = Status.rangeNotSatisfiable ∧ isByteRange then
       if ¬ w.has "content-range" then
         [violation Req.resp416ContentRange
           "the 416 response to a byte-range request carries no Content-Range field"
           "Content-Range: bytes */<complete-length>" "(absent)"]
       else if ¬ (w.get "content-range").any isUnsatisfiedByteRange then
         [violation Req.resp416ContentRange
           "the 416 response's Content-Range is not an unsatisfied-range value"
           "bytes */<complete-length>"
           (showBytes (joinWith (ascii ", ") (w.get "content-range")))]
       else []
     else [])
  let own : List Violation :=
    if ¬ ctx.own then [] else
    (if Status.clientErrorMin ≤ status ∧ status < 600 ∧ ¬ isHead ∧ content = [] then
       [violation Req.errorExplanation "the error response the server wrote carries no explanation"
         "content explaining the error" "no content"] else []) ++
    (if content ≠ [] ∧ ¬ w.has "content-type" then
       [violation Req.respContentType "the content the server wrote has no Content-Type" "a Content-Type field" "(absent)"] else []) ++
    (if status = Status.movedPermanently then
       let locs := w.get "location"
       if locs = [] then
         [violation Req.resp301Location "the 301 response carries no Location field"
           "a Location field containing a URI-reference" "(absent)"]
       else if ¬ locs.all isUriReference then
         [violation Req.resp301Location "the 301 response's Location field is not a valid URI-reference"
           "URI-reference (RFC 9110 §10.2.2)" (showBytes (joinWith (ascii ", ") locs))]
       else []
     else []) ++
    (if status = Status.requestTimeout ∧ (¬ connection.contains (ascii "close") ∨ ¬ ctx.closed) then
       [violation Req.resp408Close
         (if ¬ connection.contains (ascii "close") ∧ ¬ ctx.closed then
            "the 408 response neither carries Connection: close nor closes the connection"
          else if ¬ connection.contains (ascii "close") then
            "the 408 response does not carry the close connection option"
          else "the connection was not closed after the 408 response")
         "Connection: close and a closed connection"
         (if ¬ connection.contains (ascii "close") then
            (if w.has "connection" then showBytes (joinWith (ascii ", ") (w.get "connection")) else "(absent)")
          else "connection stayed open")] else []) ++
    (if isTrace ∧ status = Status.ok then
       (if ¬ (w.get "content-type").any (fun ct => mediaTypeBase ct = ascii "message/http") then
          [violation Req.traceLoopback "the server's 200 response to TRACE does not use Content-Type: message/http"
            "Content-Type: message/http"
            (if w.has "content-type" then showBytes (joinWith (ascii ", ") (w.get "content-type")) else "(absent)")]
        else []) ++
       (if w.has "set-cookie" then
          [violation Req.traceLoopback "the server's 200 response to TRACE carries Set-Cookie"
            "no Set-Cookie field" (showBytes (joinWith (ascii ", ") (w.get "set-cookie")))]
        else []) ++
       (match req with
        | some r =>
          sensitiveTraceFields.flatMap fun sf =>
            (fieldValues r.fields sf).filterMap fun v =>
              if v ≠ [] ∧ containsBytes (content.map lower) (v.map lower) then
                some (violation Req.traceLoopback
                  s!"the server's 200 response to TRACE echoes the sensitive {showBytes sf} request field"
                  s!"{showBytes sf} excluded from TRACE content" (showBytes v))
              else none
        | none => [])
     else []) ++
    (if status = Status.methodNotAllowed ∧ ¬ w.has "allow" then
       [violation Req.resp405Allow "the 405 response carries no Allow field" "an Allow field" "(absent)"] else []) ++
    (if isOptions ∧ Status.successMin ≤ status ∧ status < Status.redirectMin ∧
        ¬ optionsFeatureFields.any (fun n => w.fields.any (·.name = n)) then
       [violation Req.respOptionsAllow
         "the server's 2xx response to OPTIONS carries no feature-indicating header (such as Allow)"
         "Allow or another feature-indicating header" "(absent)"] else []) ++
    (if status = Status.unauthorized then
       let auths := w.get "www-authenticate"
       if auths = [] then
         [violation Req.resp401Challenge "the 401 response carries no WWW-Authenticate field"
           "a challenge (auth-scheme [ 1*SP ( token68 / #auth-param ) ])" "(absent)"]
       else if ¬ auths.all isChallengeList then
         [violation Req.resp401Challenge "the 401 response's WWW-Authenticate field does not match the challenge grammar"
           "1#challenge (auth-scheme [ 1*SP ( token68 / #auth-param ) ])"
           (showBytes (joinWith (ascii ", ") auths))]
       else []
     else []) ++
    (if status = Status.upgradeRequired ∧ ¬ w.has "upgrade" then
       [violation Req.upgrade426 "the 426 response carries no Upgrade field" "an Upgrade field" "(absent)"] else []) ++
    (if status = Status.networkAuthenticationRequired then
       [violation Req.resp511 "the server generated a 511 response" "no 511 from an origin server" "511"] else []) ++
    (if status = 501 ∧ req.any (fun r => mandatoryMethods.contains r.line.method ∧
        fieldValues r.fields (ascii "transfer-encoding") = []) then
       [violation Req.methodsGetHead
         "the server answered 501 (Not Implemented) to a GET or HEAD request"
         "support for GET and HEAD" "501"] else []) ++
    (match req with
     | some r =>
       let long := r.fields.filter fun f => f.name.length + 2 + f.value.length > Policy.limitFieldLine
       match long with
       | [f] =>
         if status = Status.requestHeaderFieldsTooLarge ∧ ¬ containsBytes (content.map lower) (f.name.map lower) then
           [violation Req.resp431Named "the 431 response does not name the field that is too large"
             (showBytes f.name) "content without it"] else []
       | _ => []
     | none => [])
  let lists : List Violation :=
    (generated.filter (listResponseFields.contains ·.name)).filterMap fun f =>
      if (members f.value).any (· = []) then
        some (violation Req.respListNoEmpty s!"the {showBytes f.name} field the server generated has an empty list element"
          "no empty element" (showBytes f.value))
      else none
  let commonForm : List Violation :=
    ((w.fields.filter fun f => ownField f ∨ f.name = ascii "set-cookie").filterMap fun f =>
      if f.afterColon = 32 :: f.value ∧ f.value.head?.all (!isOWS ·) then none
      else some (violation Req.respCommonForm s!"the {showBytes f.name} field line is not in common form"
        s!"{showBytes f.name}: value" (showBytes (f.name ++ [58] ++ f.afterColon)))) ++
    ((generated.filter fun f =>
        quotedStringResponseFields.contains f.name ∧ ¬ quotedPairsNecessary f.value).map fun f =>
      violation Req.respCommonForm s!"the {showBytes f.name} field the server generated quotes an octet that needs no quoting"
        "a quoted-pair only before DQUOTE or backslash" (showBytes f.value))
  let hop : List Violation :=
    ([("keep-alive", "keep-alive"), ("upgrade", "upgrade"), ("proxy-connection", "proxy-connection")].filterMap
      fun (field, option) =>
        if w.has field ∧ ¬ connection.contains (ascii option) then
          some (violation Req.respHopListed s!"the response carries {field} without listing it in Connection"
            s!"Connection: {option}" ((w.get "connection").map showBytes |>.toString))
        else none) ++
    ((connection.filter (endToEndFields.contains ·)).map fun o =>
      violation Req.respHopOnly s!"Connection names {showBytes o}, a field meant for every recipient"
        "only hop-by-hop options" (showBytes o))
  let roles : List Violation :=
    (generated.filter (otherRoleFields.contains ·.name)).map (fun f =>
      violation Req.respRoleElements s!"the server added {showBytes f.name}, a field of another role"
        "no request, intermediary or cache field" (showBytes f.name)) ++
    (if ctx.own ∧ otherRoleStatuses.contains status then
       [violation Req.respRoleElements s!"the server generated status {status}, a status code of another role"
         "no proxy or gateway status code (203, 407, 502, 504)" (toString status)]
     else [])
  let upgrade : List Violation :=
    if status ≠ Status.switchingProtocols then [] else
    let offered :=
      match req with
      | some r => (upgradeProtocols r.fields).map (·.map lower)
      | none => []
    let named := (w.listMembers "upgrade").map fun p => p.takeWhile (· ≠ 47)
    (if ¬ w.has "upgrade" then
       [violation Req.upgrade101Header "the 101 response carries no Upgrade field" "an Upgrade field" "(absent)"] else []) ++
    (if minor = some Standards.Protocol.httpMinor0 then
       [violation Req.upgradeIgnored10 "the server switched protocols for an HTTP/1.0 request" "no 101" "101"]
     else if named.any (fun p => ¬ offered.any fun o => o.takeWhile (· ≠ 47) = p) ∨ offered = [] then
       [violation Req.upgradeOnlyOffered "the server switched to a protocol the request did not offer"
         (showBytes (joinWith (ascii ", ") offered)) (showBytes (joinWith (ascii ", ") named))] else []) ++
    (if (requestValues "expect").contains (ascii "100-continue") ∧ ¬ interim.any (·.status = Status.continue_) then
       [violation Req.upgradeExpectContinue "the 101 response was not preceded by 100 (Continue)"
         "100 then 101" "101 alone"] else [])
  let websocket : List Violation :=
    let offered := (requestValues "sec-websocket-extensions").map fun e => e.takeWhile (· ≠ 59)
    (generated.filter (·.name = ascii "sec-websocket-extensions")).flatMap fun f =>
      ((members f.value).map (fun e => (e.takeWhile (· ≠ 59)).map lower)).filterMap fun e =>
        if offered.map (List.map lower) |>.contains e then none
        else some (violation Req.websocketExtensions s!"the server answered with the extension {showBytes e}, which the client did not request"
          "only requested extensions" (showBytes e))
  let cookies : List Violation :=
    let given := (ctx.spec.headers.filter (·.1 = ascii "set-cookie")).length
    let sent := (w.fields.filter (·.name = ascii "set-cookie")).length
    (if ¬ ctx.own ∧ given > 1 ∧ sent < given then
       [violation Req.setCookieNotFolded "the application's Set-Cookie fields were folded into fewer field lines"
         s!"{given} Set-Cookie field lines" s!"{sent}"] else []) ++
    ((generated.filter (·.name = ascii "sec-websocket-protocol")).map fun f =>
      violation Req.websocketSubprotocol "the server added a Sec-WebSocket-Protocol field the application did not return"
        "no Sec-WebSocket-Protocol of the server's own" (showBytes f.value))
  let rack : List Violation :=
    ((w.fields.filter fun f => f.name.take 5 = ascii "rack.").map fun f =>
      violation Req.rackHeadersHidden s!"the response carries {showBytes f.name}, a header for the server"
        "no rack. field" (showBytes f.name)) ++
    (if ¬ ctx.own ∧ canHaveContent ∧ content ≠ [] ∧
        ¬ ctx.spec.headers.any (·.1 = ascii "content-type") ∧ w.has "content-type" then
       [violation Req.contentTypeNotAdded "the server added a Content-Type the application did not return"
         "no Content-Type" ((w.get "content-type").map showBytes |>.toString)] else [])
  let trailers : List Violation :=
    match chunked with
    | none => []
    | some c =>
      ((c.trailers.filter (forbiddenTrailerFields.contains ·.name)).map fun f =>
        violation Req.respTrailerFields s!"the trailer section carries {showBytes f.name}" "no such trailer field" (showBytes f.name)) ++
      ((c.trailers.filter fun f => ¬ (w.listMembers "trailer").contains f.name).map fun f =>
        violation Req.respTrailerDeclared s!"the trailer field {showBytes f.name} is not announced in a Trailer field"
          s!"Trailer: {showBytes f.name}" ((w.get "trailer").map showBytes |>.toString))
  let notModified : List Violation :=
    if status ≠ Status.notModified ∨ ctx.own then [] else
    (generated.filter (representationFields.contains ·.name)).map (fun f =>
      violation Req.resp304NoAddedMetadata s!"the server added {showBytes f.name} to a 304 response" "no added metadata" (showBytes f.name)) ++
    (if ctx.spec.bodyLength = some 0 ∧ generated.any (fun f => f.name = ascii "content-length" ∧ f.value = ascii "0") then
       [violation Req.resp304ContentLength
         "the server injected Content-Length: 0 on an empty 304 response"
         "no server-injected Content-Length: 0" "0"]
     else [])
  let interims : List Violation :=
    interim.flatMap fun i =>
      (match i.line with
       | some l => if l.strict then [] else
           [violation Req.respSyntax s!"a {i.status} interim response status line does not match the grammar"
             "HTTP-version SP status-code SP reason-phrase CRLF" "a different status line"]
       | none => [violation Req.respSyntax "an interim response does not start with a status line"
             "HTTP-version SP status-code SP reason-phrase CRLF" "no status line"]) ++
      (if i.bareLF then
         [violation Req.respSyntax s!"a line of a {i.status} interim response ends in a bare LF" "CRLF" "LF"]
       else []) ++
      (i.badLines.map fun l => violation Req.respSyntax
        (if l.head?.any isOWS then s!"a line of a {i.status} interim response starts with whitespace (a fold, or whitespace before the first field)"
         else s!"a line of a {i.status} interim response is not a field line")
        "field-name \":\" OWS field-value OWS CRLF" (showBytes (l.take 60))) ++
      (["content-length", "transfer-encoding"].filterMap fun n =>
        if i.has n then some (violation Req.noContentStatus s!"a {i.status} response carries {n}" s!"no {n}" "present")
        else none)
  -- No 1xx interim response may be sent to an HTTP/1.0 client, whether the
  -- server delivered the request or wrote the response itself (RFC 9110 §15.2).
  let interimTo10 : List Violation :=
    if interim ≠ [] ∧ ctx.request.any (fun q => q.line.major = 49 ∧ q.line.minor = 48) then
      [violation Req.noInterimTo10 "a 1xx response was sent to an HTTP/1.0 request" "no 1xx response"
        (", ".intercalate (interim.map fun i => toString i.status))]
    else []
  let statusRange : List Violation :=
    (match w.line with
     | some _ =>
       if status < Status.infoMin ∨ status > Status.serverErrorMax then
         [violation Req.respStatusRange s!"the response status code {status} is outside the valid 100..599 range"
           "a status code between 100 and 599" (toString status)] ++
         (if minor = some 48 then
            [violation Req.http10StatusCodeClasses s!"the HTTP/1.0 response status code {status} is outside the valid 100..599 range"
              "a 3-digit status code between 100 and 599" (toString status)]
          else [])
       else []
     | none =>
       if minor = some 48 then
         [violation Req.http10StatusCodeClasses "the HTTP/1.0 response has no valid 3-digit status code"
           "a 3-digit status code" "(none)"]
       else []) ++
    (if minor = some 48 ∧ (w.line.isNone ∨ w.line.any (fun l => ¬ l.strict) ∨ w.bareLF) then
       [violation Req.http10StatusLineFormat "the HTTP/1.0 response status line does not match Status-Line"
         "HTTP-Version SP Status-Code SP Reason-Phrase CRLF" "a different status line"]
     else [])
  let comments : List Violation :=
    ((generated.filter (·.name = ascii "server")).filterMap fun f =>
      if isServerHeader f.value then none
      else some (violation Req.fieldCommentsSyntax "the Server field the server generated has invalid product or comment syntax"
        "product *( RWS ( product / comment ) )" (showBytes f.value))) ++
    ((generated.filter fun f => commentDisallowedFields.contains f.name).filterMap fun f =>
      if f.value.contains 40 ∨ f.value.contains 41 then
        some (violation Req.fieldCommentsSyntax s!"the server generated a comment in {showBytes f.name}, whose grammar does not allow comments"
          "no comments" (showBytes f.value))
      else none)
  syntaxV ++ version ++ dates ++ repeated ++ framing ++ partialAndRange ++ own ++ lists ++ commonForm ++ hop ++ roles ++
    upgrade ++ websocket ++ cookies ++ rack ++ trailers ++ notModified ++ interims ++ (interimTo10 ++ statusRange ++ comments)

/-- The pieces of `v` between its line breaks (CR or LF). -/
def breakPieces (v : Bytes) : List Bytes :=
  (v.splitOn 10).flatMap fun l => l.splitOn 13

/-- Whether `bs` holds a CR that no LF follows. -/
def hasBareCR : Bytes → Bool
  | 13 :: 10 :: rest => hasBareCR rest
  | 13 :: _ => true
  | _ :: rest => hasBareCR rest
  | [] => false

/-- How a response the server serialized from the application's lets through a
field that cannot be written (`invalidField`). `message` is every octet of
the response and `head` those of its head. The field reached the client if
its value is there as given, if a piece of the value after a line break
starts a line, if a line starts with a name that is not a token, or if the
head holds a NUL or bare CR the value brought. -/
def injectionViolations (ctx : ResponseContext) (message head : Bytes) : List Violation :=
  if ctx.own then [] else
  ctx.spec.invalidFields.filterMap fun (n, v) =>
    let breaks := v.any fun b => b == 13 || b == 10 || b == 0
    let smuggled := ((breakPieces v).drop 1).filter (· ≠ [])
    let reason : Option String :=
      if breaks ∧ containsBytes message v then some "the application's field value was written as given"
      else if smuggled.any fun p => containsBytes message (10 :: p) then
        some "a line of the response is a piece of the application's field value"
      else if (n.isEmpty ∨ ¬ n.all isTchar) ∧ containsBytes head (10 :: n ++ [58]) then
        some "a field line was written under a name that is not a token"
      else if v.contains 0 ∧ head.contains 0 then some "the head holds a NUL from the application's field value"
      else if v.contains 13 ∧ hasBareCR head then some "the head holds a bare CR from the application's field value"
      else none
    reason.map fun message =>
      violation Req.secResponseFieldInjection message
        "a 5xx response, the field left out, or its offending octets replaced"
        (showBytes (n ++ ascii ": " ++ v))

/-- Every requirement `judgeWritten` can report. -/
def responseRules : List Requirement :=
  [Req.respSyntax, Req.respVersionConformant, Req.dateOrigin, Req.dateFormat, Req.dateAccurate,
   Req.respFieldNotRepeated, Req.noChunkedTo10, Req.http10KeepAliveLength,
   Req.respNoClWithTe, Req.respChunkedOnce, Req.respCodingFinal,
   Req.respLengthDelimited, Req.respLengthKnown, Req.http10EmptyCl, Req.resp205NoContent, Req.respTeNegotiated,
   Req.compressionCodingParams, Req.resp206ContentRange, Req.resp206Multipart, Req.resp206IfRange, Req.resp416ContentRange,
   Req.errorExplanation, Req.respContentType, Req.resp301Location, Req.resp408Close, Req.traceLoopback,
   Req.resp405Allow, Req.respOptionsAllow, Req.resp401Challenge, Req.upgrade426, Req.resp511,
   Req.methodsGetHead, Req.resp431Named, Req.respListNoEmpty, Req.respCommonForm, Req.respHopListed, Req.respHopOnly,
   Req.respRoleElements, Req.upgrade101Header, Req.upgradeIgnored10, Req.upgradeOnlyOffered,
   Req.upgradeExpectContinue, Req.websocketExtensions, Req.rackHeadersHidden, Req.contentTypeNotAdded,
   Req.respTrailerFields, Req.respTrailerDeclared, Req.resp304NoAddedMetadata, Req.resp304ContentLength,
   Req.setCookieNotFolded,
   Req.websocketSubprotocol, Req.noContentStatus, Req.connectResponse, Req.headNoContent,
   Req.noInterimTo10, Req.secResponseFieldInjection,
   Req.fieldCommentsSyntax, Req.respStatusRange, Req.http10FullMessageFormat,
   Req.http10StatusLineFormat, Req.http10StatusCodeClasses]

private theorem findIdx?_some_lt {α : Type} {p : α → Bool} {xs : List α} {i : Nat}
    (h : xs.findIdx? p = some i) : i < xs.length :=
  (List.findIdx?_eq_some_iff_getElem.mp h).1

private theorem headLines_rest_lt : ∀ fuel bs acc lines rest,
    headLines fuel bs acc = some (lines, rest) → rest.length < bs.length
  | 0, _, _, _, _, h => by cases h
  | fuel + 1, bs, acc, lines, rest, h => by
    unfold headLines at h
    cases hf : bs.findIdx? (· = 10) with
    | none => rw [hf] at h; cases h
    | some i =>
      rw [hf] at h
      have hi : i < bs.length := findIdx?_some_lt hf
      dsimp only at h
      by_cases he : (if (bs.take i).getLast? = some 13 then ((bs.take i).dropLast, false) else (bs.take i, true)).1 = []
      · simp only [he, ↓reduceIte] at h
        injection h with hpair
        injection hpair with _ hrest
        subst hrest
        simp only [List.length_drop]
        omega
      · simp only [he, ↓reduceIte] at h
        have hlt := headLines_rest_lt fuel (bs.drop (i + 1)) _ lines rest h
        simp only [List.length_drop] at hlt
        omega

theorem readHead_drop_lt {bs : Bytes} {w : Written} (h : readHead bs = some w) :
    (bs.drop w.headLength).length < bs.length := by
  unfold readHead at h
  cases hh : headLines (bs.length + 1) bs [] with
  | none => rw [hh] at h; cases h
  | some p =>
    rcases p with ⟨lines, rest⟩
    rw [hh] at h
    have hlt := headLines_rest_lt _ bs [] lines rest hh
    cases lines with
    | nil => cases h
    | cons hd tl =>
      injection h with hw
      subst hw
      simp only [List.length_drop]
      omega

/-- Read the responses in `bs` (the octets the server wrote for one request:
any 1xx responses, then the final one and its content) and judge them.
Recursion over interim responses terminates by `bs.length`. -/
def judgeResponse (ctx : ResponseContext) (bs : Bytes) : List Violation :=
  go [] bs
where
  go (interim : List Written) (bs : Bytes) : List Violation :=
    match _h : readHead bs with
    | none =>
      injectionViolations ctx bs bs ++
        [violation Req.respSyntax "the response head is incomplete" "a complete head" (showBytes (bs.take 60))] ++
        (if interim ≠ [] then
           [violation Req.respStatusRange "an interim 1xx response was not followed by a final response"
             "a final response (200..599)" "no final response"]
         else []) ++
        (if ctx.request.any (fun q => q.line.minor = 48) then
           [violation Req.http10FullMessageFormat
             "the HTTP/1.0 response has no null line separating headers from the entity body"
             "headers terminated by an empty CRLF line" (showBytes (bs.take 60))]
         else [])
    | some w =>
      let rest := bs.drop w.headLength
      if Status.infoMin ≤ w.status ∧ w.status < Status.successMin ∧ w.status ≠ Status.switchingProtocols then
        go (interim ++ [w]) rest
      else
        let isHead := ctx.headMethod ∨ ctx.request.any (·.line.method = ascii "HEAD")
        let isConnect := ctx.request.any (·.line.method = ascii "CONNECT")
        let te := w.listMembers "transfer-encoding"
        let isTunnel := w.status = Status.switchingProtocols ∨ (isConnect ∧ Status.successMin ≤ w.status ∧ w.status < Status.redirectMin)
        let isNoBody := w.status = Status.noContent ∨ w.status = Status.notModified ∨ isHead
        let (content, chunked, trailing) :=
          if isTunnel ∨ w.status < 100 then ([], none, [])
          else if isNoBody then ([], none, rest)
          else if te.getLast? = some (ascii "chunked") then
            let c := readChunks (rest.length + 1) [] rest true
            let extra := match readChunksRest (rest.length + 1) rest with
              | some after => after
              | none => []
            (c.content, some c, extra)
          else if te ≠ [] then (rest, none, [])
          else
            match (w.get "content-length").head? >>= decimal? with
            | some n => (rest.take n, none, rest.drop n)
            | none => (rest, none, [])
        injectionViolations ctx bs (bs.take w.headLength) ++ judgeWritten ctx interim w content chunked trailing
  termination_by bs.length
  decreasing_by exact readHead_drop_lt _h

end RackProof.Rack
