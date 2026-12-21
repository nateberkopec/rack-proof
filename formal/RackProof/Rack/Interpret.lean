import RackProof.Constants
import RackProof.HTTP.Head
import RackProof.HTTP.Body
import RackProof.Requirements

/-!
# From a byte stream to permitted Rack observations

`judge` is the complete executable oracle. For the start of a client byte
stream it returns one of six outcomes:

* `incomplete` — the request head or body has not arrived in full; the
  application must not complete, and any response is an error.
* `reject` — the application must not be invoked; a requirement says why and
  what responses are permitted.
* `accept` — the application must be invoked exactly once, and the Rack
  environment and request body it observes must satisfy the listed
  expectations.
* `choice` — the standards permit several behaviors. Each alternative is
  itself an outcome, and a server conforms if it satisfies any one of them.
* `discouraged` — an alternative a recommendation advises against.
* `unsupported` — the input is outside the modeled domain. The oracle makes no
  claim, and a harness must never count such a case as passing.

`judge` covers one request: its head, its body, and what may happen on the
connection afterwards (`After`). `RackProof.Rack.Connection` applies it to
every request a connection may carry.

Only the strict path, through `parseHead`, is covered by the theorems in
`RackProof.Proofs`. The lenient parser, target and body handling in this file
are executable definitions tied to cited requirements.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP RackProof.Standards

/-! ## Octet helpers -/

def lower (b : Byte) : Byte := if 65 ≤ b && b ≤ 90 then b + 32 else b
def upper (b : Byte) : Byte := if 97 ≤ b && b ≤ 122 then b - 32 else b

def ascii (s : String) : Bytes := s.toUTF8.toList

/-- Comma-join octet strings. -/
def asciiJoin : List Bytes → Bytes
  | [] => []
  | [v] => v
  | v :: vs => v ++ [44] ++ asciiJoin vs

/-- Render octets known to be ASCII (tokens) as a string. -/
def asciiString (bs : Bytes) : String := String.ofList (bs.map fun b => Char.ofNat b.toNat)

def isHex (b : Byte) : Bool := isDigit b || (65 ≤ b && b ≤ 70) || (97 ≤ b && b ≤ 102)

/-- `unreserved / sub-delims / ":" / "@"` — `pchar` without `pct-encoded`
(RFC 3986 §3.3), plus `%`, whose triplets are checked separately. -/
def isPcharByte (b : Byte) : Bool :=
  isAlpha b || isDigit b ||
    b == 45 || b == 46 || b == 95 || b == 126 ||                                   -- - . _ ~
    b == 33 || b == 36 || b == 38 || b == 39 || b == 40 || b == 41 || b == 42 ||    -- ! $ & ' ( ) *
    b == 43 || b == 44 || b == 59 || b == 61 ||                                     -- + , ; =
    b == 58 || b == 64 || b == 37                                                   -- : @ %

/-- Every `%` is followed by two hexadecimal digits. -/
def validPct : Bytes → Bool
  | [] => true
  | b :: rest =>
    if b = 37 then
      match rest with
      | h1 :: h2 :: rest' => isHex h1 && isHex h2 && validPct rest'
      | _ => false
    else validPct rest

def isControl (b : Byte) : Bool := b < 33 || b == 127

/-- All digits and non-empty: the `1*DIGIT` of `Content-Length`. -/
def decimal? (bs : Bytes) : Option Nat :=
  if bs ≠ [] ∧ bs.all isDigit then
    some (bs.foldl (fun n b => n * 10 + (b.toNat - 48)) 0)
  else none

/-! ## Outcomes -/

/-- A value pattern: segments separated by one or more `SP`. A plain value is
a single segment. Several segments arise only from unfolded line folding,
where RFC 9112 §5.2 leaves the number of `SP` octets to the recipient. -/
abbrev Pattern := List Bytes

/-- A field as interpreted: its name, a representative value, and the pattern
an observed value must match. -/
structure PField where
  name : Bytes
  value : Bytes
  pattern : Pattern
  /-- Set when a rule other than the general one governs this field's value,
  so that a wrong value is reported under that rule. -/
  governedBy : Option Requirement := none

/-- A request head as interpreted, from either the strict or lenient parser. -/
structure Request where
  line : RequestLine
  fields : List PField

def Request.ofHead (h : Head) : Request :=
  ⟨h.line, h.fields.map fun f => ⟨f.name, f.value, [f.value], none⟩⟩

/-- Whether an environment key has to be there at all. -/
inductive Presence where
  /-- The key must be present. -/
  | required
  /-- The key may be absent. -/
  | optional
  /-- The key may be absent, but a recommendation says it should be present. -/
  | recommended (requirement : Requirement)
  /-- The key must be present, and `requirement` is the one its absence
  breaks; a wrong value breaks the expectation's own requirement. -/
  | requiredBy (requirement : Requirement)

/-- What an observed Rack environment must contain for one key. -/
structure EnvExpect where
  key : String
  /-- If the key is present, its value must match one of these. More than one
  entry means the standards permit alternatives. -/
  permitted : List Pattern
  requirement : Requirement
  presence : Presence := .required
  /-- When set, a value is also permitted if it matches this regular
  expression (Ruby syntax). It carries a grammar decided here to the harness,
  which only applies it. -/
  regex : Option String := none

/-- Which responses are permitted when a request is not delivered. -/
inductive RejectResponse where
  /-- The server must answer with status 400. -/
  | status400
  /-- The server must answer with a 4xx or 5xx status, or close the
  connection without a response. -/
  | errorOrClose
  /-- The server answers the request itself, with any status. -/
  | anyResponse
  /-- The server must answer with a 4xx status, or close the connection
  without a response. -/
  | clientError
  /-- The server must answer with one of these statuses. -/
  | exactly (statuses : List Nat)

def RejectResponse.name : RejectResponse → String
  | .status400 => "status-400" | .errorOrClose => "error-or-close" | .anyResponse => "any-response"
  | .clientError => "client-error" | .exactly _ => "statuses"

/-- What may happen on the connection after a request. Offsets count octets
from the start of the request. -/
inductive After where
  /-- The server may keep the connection open; if it does, the next request
  starts this many octets after the start of this one. -/
  | next (offset : Nat)
  /-- The server must close the connection after its response, and deliver
  nothing further from it. -/
  | close (requirement : Requirement)
  /-- The server must deliver nothing further from the connection; it need
  not close it. -/
  | stop (requirement : Requirement)

def After.shift (n : Nat) : After → After
  | .next k => .next (k + n)
  | a => a

/-- The content a response must carry. -/
inductive Content where
  /-- No content at all. -/
  | none
  /-- Exactly the body the application returned. -/
  | application
  /-- The connection becomes a tunnel after the header section (a 2xx
  response to CONNECT, RFC 9112 §6.3); what follows is not checked. -/
  | tunnel
  /-- Exactly the octets the application wrote to the hijacked connection,
  and nothing else. -/
  | verbatim
  /-- A 5xx server error written by the server after the application raised
  an exception; its content is the server's own. -/
  | serverError
  /-- Fewer octets than the Content-Length the application declared: the
  whole of a body shorter than that, or with `contentPrefix` only a start of
  a longer one. The response stays incomplete, and the server closes the
  connection. -/
  | cutShort
  /-- The client abandons the response before it ends, so nothing about its
  completion or framing is checked: only what the application observes. -/
  | abandoned

/-- What the response to a delivered request must look like. Filled in by
`RackProof.Rack.respond` from the response the application returns. -/
structure ResponseExpect where
  /-- The status the application returns, which the response must carry. -/
  status : Nat := 200
  content : Content := .application
  contentRequirement : Requirement := Req.responseDelivered
  /-- Field lines the application returned, which must appear in the
  response: lowercased name and exact value. -/
  headers : List (Bytes × Bytes) := []
  /-- Non-Set-Cookie header names the application returned with multiple
  values (an Array), which a server may deliver as separate field lines or
  comma-joined (RFC 9110 §5.3). -/
  joinableHeaders : List Bytes := []
  /-- The requirement a missing value of a multi-value Array response header
  is reported under. -/
  multiHeaderRequirement : Option Requirement := none
  /-- Early hints the application passed to `rack.early_hints`, one list of
  `(lowercased name, value)` pairs per call. -/
  earlyHints : List (List (Bytes × Bytes)) := []
  /-- The requirement a `103 (Early Hints)` interim response that drops or
  corrupts hinted header fields violates. -/
  earlyHintsRequirement : Option Requirement := none
  /-- Field names that must not appear, with the requirement forbidding each. -/
  forbidden : List (Bytes × Requirement) := []
  /-- If the response carries Content-Length, it must equal the length of the
  application's body (HEAD). -/
  lengthOfApplicationBody : Option Requirement := none
  /-- No 1xx response may precede the final response. -/
  noInterim : Option Requirement := none
  /-- The response should carry the close connection option. -/
  announceClose : Option Requirement := none
  /-- The requirement a missing field of the application's is reported
  under. -/
  headersRequirement : Requirement := Req.responseDelivered
  /-- For a HEAD request after a GET for the same target on the connection:
  the offset in the input of that GET, whose response must carry the same
  field names, except those listed. -/
  sameFieldsAs : Option (Nat × Requirement × List Bytes) := none
  /-- The request announced content and asked for 100 (Continue): a client
  that holds the content back must get an answer without sending it. -/
  expectContinue : Option Requirement := none
  /-- When the server answers Expect: 100-continue with a final status code
  before the content arrives and closes the connection, it should announce
  the close (RFC 9110 §10.1.1). -/
  expectContinueCloseAnnounced : Option Requirement := none
  /-- A Content-Length, if the response carries one, must have this value. -/
  contentLengthMustBe : Option (Nat × Requirement) := none
  /-- For a 304 after a 200 for the same target on the connection: the
  offset in the input of that request, whose response's fields of these
  names the 304 must carry too. -/
  sameValidatorsAs : Option (Nat × Requirement × List Bytes) := none
  /-- The content is only this many leading octets of the application's
  body, with nothing after them that is not the next response; for content
  cut short, fewer than this many. -/
  contentPrefix : Option Nat := none
  /-- The application answered without reading the request body while the
  client held back the rest of it: a final response must arrive before the
  rest of the body is sent. -/
  earlyResponse : Option Requirement := none

/-- What an HTTP server must observe for one header field, keyed by its
lowercased wire field name without Rack's CGI `HTTP_` mangling. -/
structure HttpFieldExpect where
  name : Bytes
  permitted : List Pattern
  requirement : Requirement
  presence : Presence := .optional

/-- Native HTTP-level expectations for a delivered request, independent of
Rack's CGI environment mapping. Used when judging HTTP servers that do not
implement Rack. -/
structure HttpExpect where
  method : List Pattern := []
  methodRequirement : Requirement := Req.envRequestMethod
  protocols : List Pattern := []
  protocolRequirement : Requirement := Req.envServerProtocol
  /-- Permitted effective host/authority values when an absolute-form
  request-target overrides `Host` (RFC 9112 §3.2.2). -/
  hostOverride : List Pattern := []
  hostOverrideRequirement : Requirement := Req.targetAbsolute
  fields : List HttpFieldExpect := []
  /-- Lowercased field names that must not appear (trailers, dropped
  underscored fields, or fields carried over from an earlier request). -/
  absentFields : List (Bytes × Requirement) := []

/-- What the application must observe for a delivered request, and what may
happen on the connection afterwards. -/
structure Accept where
  env : List EnvExpect
  absent : List (String × Requirement)
  httpKeys : List String
  /-- Native HTTP-level expectations, without Rack's CGI mapping. -/
  http : HttpExpect := {}
  /-- The request body the application must be able to read. -/
  body : Bytes
  /-- How many octets after the head the body occupies on the wire. -/
  bodyWire : Nat
  /-- The requirement violated if the application reads a different body. -/
  bodyRequirement : Requirement
  /-- The requirement violated if the request is not delivered exactly once. -/
  invokeRequirement : Requirement
  after : After
  response : ResponseExpect := {}
  /-- What the application must find about its environment beyond string
  values: facts the probe application reports, such as which methods
  `rack.input` responds to. Keys are fact names. -/
  facts : List EnvExpect := []
  /-- The requirement violated if the response is missing or not the
  application's: delivery in general, or the order of pipelined responses. -/
  responseRequirement : Requirement := Req.responseDelivered
  /-- Requirements whose latitude the expectations include: a value they
  permit besides the plain one. -/
  permissions : List Requirement := []
  /-- Which of the scenario's responses the application gives this request:
  the application answers the requests on a connection in turn. -/
  respondIndex : Nat := 0

def Accept.consumed (a : Accept) (headLength : Nat) : Nat := headLength + a.bodyWire

inductive Outcome where
  /-- More input is needed. The application must not complete; any response
  is an error status. -/
  | incomplete (requirement : Requirement)
  | reject (requirement : Requirement) (response : RejectResponse) (detail : String) (after : After)
  | unsupported (reason : String)
  | accept (request : Request) (headLength : Nat) (expect : Accept)
  | choice (requirement : Requirement) (detail : String) (alternatives : List Outcome)
  /-- Permitted, but against a recommendation: a server that takes this path
  is reported as not following `requirement`. -/
  | discouraged (requirement : Requirement) (detail : String) (outcome : Outcome)

/-- A required rejection for which the standards recommend particular
statuses: answering with one of `recommended` follows the recommendation, any
other refusal `fallback` permits is reported as not following `advice`. -/
def advising (r : Requirement) (fallback : RejectResponse) (recommended : List Nat)
    (advice : Requirement) (detail : String) (after : After) : List Outcome :=
  [.reject r (.exactly recommended) detail after,
   .discouraged advice detail (.reject r fallback detail after)]

def rejectAdvising (r : Requirement) (fallback : RejectResponse) (recommended : List Nat)
    (advice : Requirement) (detail : String) (after : After) : Outcome :=
  .choice r detail (advising r fallback recommended advice detail after)

/-- Every outcome except delivering the request as it stands. -/
inductive NonAccept where
  | incomplete (requirement : Requirement)
  | reject (requirement : Requirement) (response : RejectResponse) (detail : String) (after : After)
  | unsupported (reason : String)
  | choice (requirement : Requirement) (detail : String) (alternatives : List Outcome)

def NonAccept.toOutcome : NonAccept → Outcome
  | .incomplete r => .incomplete r
  | .reject r resp d a => .reject r resp d a
  | .unsupported why => .unsupported why
  | .choice r d alts => .choice r d alts

/-! ## Request target -/

inductive Target where
  | origin (path query : Bytes)
  | absolute (authority path query : Bytes) (emptyPath : Bool)
  | asterisk
  | authority
  | control
  | invalid

/-- Path and query of an origin-form target, if it matches the grammar. -/
def originParts (t : Bytes) : Option (Bytes × Bytes) :=
  let path := t.takeWhile (· != 63)
  let query := (t.dropWhile (· != 63)).drop 1
  if t.head? = some 47 && path.all (fun b => isPcharByte b || b == 47) &&
      query.all (fun b => isPcharByte b || b == 47 || b == 63) && validPct t then
    some (path, query)
  else none

/-- Strip `http://` or `https://`, compared case-insensitively. -/
def stripScheme (t : Bytes) : Option Bytes :=
  let l := t.map lower
  if (ascii "http://").isPrefixOf l then some (t.drop 7)
  else if (ascii "https://").isPrefixOf l then some (t.drop 8)
  else none

/-- Strip `scheme "://"` where `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`
(RFC 3986 §3.1). -/
def stripHierarchicalScheme (t : Bytes) : Option Bytes :=
  let scheme := t.takeWhile (· != 58)
  match scheme with
  | c :: rest =>
    if isAlpha c && rest.all (fun b => isAlpha b || isDigit b || b == 43 || b == 45 || b == 46) then
      match t.dropWhile (· != 58) with
      | 58 :: 47 :: 47 :: after => some after
      | _ => none
    else none
  | [] => none

/-- Whether a request-target begins with the `https://` scheme (case-insensitively). -/
def isHttpsTarget (t : Bytes) : Bool :=
  (ascii "https://").isPrefixOf (t.map lower)

def isUnreserved (b : Byte) : Bool :=
  isAlpha b || isDigit b || b == 45 || b == 46 || b == 95 || b == 126

def isSubDelim (b : Byte) : Bool :=
  b == 33 || b == 36 || b == 38 || b == 39 || b == 40 || b == 41 || b == 42 || b == 43 ||
    b == 44 || b == 59 || b == 61

/-- `reg-name = *( unreserved / pct-encoded / sub-delims )` (RFC 3986
§3.2.2). IPv4 addresses are reg-names too. -/
def isRegName (bs : Bytes) : Bool :=
  bs.all (fun b => isUnreserved b || isSubDelim b || b == 37) && validPct bs

/-- Split at every occurrence of `sep`. -/
def splitAt (sep : Byte) (bs : Bytes) : List Bytes :=
  -- Pieces and the current piece are built in reverse, so that splitting
  -- takes time linear in the input.
  let step (acc : List Bytes × Bytes) (b : Byte) : List Bytes × Bytes :=
    if b = sep then (acc.2.reverse :: acc.1, []) else (acc.1, b :: acc.2)
  let (ps, cur) := bs.foldl step ([], [])
  (cur.reverse :: ps).reverse

/-- `h16 = 1*4HEXDIG`. -/
def isH16 (g : Bytes) : Bool := 1 ≤ g.length && g.length ≤ 4 && g.all isHex

/-- `dec-octet`: a decimal number from 0 to 255 without a leading zero. -/
def isDecOctet (g : Bytes) : Bool :=
  1 ≤ g.length && g.length ≤ 3 && g.all isDigit && (g.length = 1 || g.head? ≠ some 48) &&
    (decimal? g).any (· ≤ Standards.Limits.ipv4OctetMax)

/-- `IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet`. -/
def isIPv4 (bs : Bytes) : Bool :=
  let ps := splitAt 46 bs
  ps.length = 4 && ps.all isDecOctet

/-- How many 16-bit pieces a colon-separated run of `h16` stands for, the last
of which may be an `IPv4address` (two pieces) if `last`; none if it is not
such a run. -/
def h16Pieces (gs : List Bytes) (last : Bool) : Option Nat :=
  match gs.getLast? with
  | none => some 0
  | some g =>
    if gs.dropLast.all isH16 then
      if isH16 g then some gs.length
      else if last && isIPv4 g then some (gs.length + 1)
      else none
    else none

/-- The octets before and after the first `::`. -/
def splitElision : Bytes → Option (Bytes × Bytes)
  | 58 :: 58 :: rest => some ([], rest)
  | b :: rest => (splitElision rest).map fun (l, r) => (b :: l, r)
  | [] => none

/-- `IPv6address` (RFC 3986 §3.2.2): eight pieces, or fewer with exactly one
`::` standing for at least one. -/
def isIPv6 (bs : Bytes) : Bool :=
  match splitElision bs with
  | none => h16Pieces (splitAt 58 bs) true = some 8
  | some (l, r) =>
    let left := if l = [] then [] else splitAt 58 l
    let right := if r = [] then [] else splitAt 58 r
    match h16Pieces left false, h16Pieces right true with
    | some a, some b => a + b ≤ 7
    | _, _ => false

/-- `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`. -/
def isIPvFuture : Bytes → Bool
  | v :: rest =>
    lower v = 118 &&
      (match rest.dropWhile isHex with
       | 46 :: tail =>
         rest.takeWhile isHex ≠ [] && tail ≠ [] && tail.all (fun b => isUnreserved b || isSubDelim b || b == 58)
       | _ => false)
  | [] => false

/-- `ZoneID = 1*( unreserved / pct-encoded )` (RFC 6874 §2). -/
def isZoneId (bs : Bytes) : Bool :=
  bs ≠ [] && bs.all (fun b => isUnreserved b || b == 37) && validPct bs

/-- `IPv6addrz = IPv6address "%25" ZoneID` (RFC 6874 §2). -/
def isIPv6addrz (bs : Bytes) : Bool :=
  let addr := bs.takeWhile (· != 37)
  match bs.dropWhile (· != 37) with
  | 37 :: 50 :: 53 :: zone => isIPv6 addr && isZoneId zone
  | _ => false

/-- `IP-literal = "[" ( IPv6address / IPv6addrz / IPvFuture ) "]"`, without
the brackets (RFC 3986 §3.2.2, updated by RFC 6874 §2). -/
def isIPLiteral (inner : Bytes) : Bool :=
  isIPv6 inner || isIPv6addrz inner || isIPvFuture inner

/-- True when `v` is a `Host` value whose `IP-literal` carries an RFC 6874
`IPv6addrz` zone identifier (`[IPv6address%25ZoneID]` with optional `:port`). -/
def isHostWithZoneId (v : Bytes) : Bool :=
  match v with
  | 91 :: rest =>
    let inner := rest.takeWhile (· != 93)
    match rest.dropWhile (· != 93) with
    | 93 :: after => isIPv6addrz inner && (after = [] || (after.head? = some 58 && (after.drop 1).all isDigit))
    | _ => false
  | _ => false

/-- `Host = uri-host [ ":" port ]` (RFC 9110 §7.2), `port = *DIGIT`. -/
def isHostValue (v : Bytes) : Bool :=
  match v with
  | 91 :: rest =>
    let inner := rest.takeWhile (· != 93)
    match rest.dropWhile (· != 93) with
    | 93 :: after => isIPLiteral inner && (after = [] || (after.head? = some 58 && (after.drop 1).all isDigit))
    | _ => false
  | _ =>
    let host := v.takeWhile (· != 58)
    let port := v.dropWhile (· != 58)
    isRegName host && (port = [] || (port.drop 1).all isDigit)

/-- A `Host` field value whose host subcomponent is empty: `""`, `":80"`, `":"`.
Under RFC 9110 §4.2.1 & RFC 9112 §3.3, an `http` URI MUST NOT have an empty host,
so a server may reject such a request or apply a configured default. -/
def hasEmptyHostValue (v : Bytes) : Bool :=
  v.takeWhile (· != 58) = []

/-- The port octets of a `Host` value after its port colon, if present. -/
def hostPort (v : Bytes) : Option Bytes :=
  match v with
  | 91 :: rest =>
    match rest.dropWhile (· != 93) with
    | 93 :: 58 :: port => some port
    | _ => none
  | _ =>
    match v.dropWhile (· != 58) with
    | 58 :: port => some port
    | _ => none

/-- Whether a `Host` value carries a numeric port exceeding the 16-bit TCP port
range (`> 65535`, RFC 9110 §4.2.1 / §7.2). -/
def hasHostPortOverflow (v : Bytes) : Bool :=
  match hostPort v with
  | some port => (decimal? port).any (· > 65535)
  | none => false

/-- Split `uri-host ":" port` into the host (non-empty `IP-literal` or
`reg-name`) and the octets after the port's colon. -/
def splitAuthorityPort (t : Bytes) : Option (Bytes × Bytes) :=
  match t with
  | 91 :: rest =>
    let inner := rest.takeWhile (· != 93)
    match rest.dropWhile (· != 93) with
    | 93 :: 58 :: port => if isIPLiteral inner then some (91 :: inner ++ [93], port) else none
    | _ => none
  | _ =>
    let host := t.takeWhile (· != 58)
    match t.dropWhile (· != 58) with
    | 58 :: port => if host ≠ [] && isRegName host then some (host, port) else none
    | _ => none

/-- A valid TCP port number for `CONNECT`: `1*DIGIT` in `1..65535`
(RFC 9110 §9.3.6). -/
def isValidConnectPort (port : Bytes) : Bool :=
  match decimal? port with
  | some n => 1 ≤ n && n ≤ 65535
  | none => false

/-- `uri-host ":" port`, the target of `CONNECT` (RFC 9112 §3.2.3, RFC 9110 §9.3.6). -/
def isAuthorityForm (t : Bytes) : Bool :=
  match splitAuthorityPort t with
  | some (_, port) => isValidConnectPort port
  | none => false

/-- `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )` (RFC 3986 §3.2.1). -/
def isUserinfo (bs : Bytes) : Bool :=
  bs.all (fun b => isUnreserved b || isSubDelim b || b == 37 || b == 58) && validPct bs

/-- Split an authority into optional userinfo and `host [ ":" port ]`, requiring
at most one `@` and valid RFC 3986 §3.2.1 `userinfo` syntax. -/
def splitAuthority (authority : Bytes) : Option (Option Bytes × Bytes) :=
  let before := authority.takeWhile (· != 64)
  match authority.dropWhile (· != 64) with
  | [] => some (none, authority)
  | 64 :: hostport =>
    if !hostport.contains 64 && isUserinfo before then some (some before, hostport)
    else none
  | _ => none

/-- The host and port of an authority, without userinfo. -/
def authorityHost (authority : Bytes) : Bytes :=
  match authority.dropWhile (· != 64) with
  | 64 :: hostport => hostport
  | _ => authority

/-- An authority with a valid host and a colon, but an empty, non-numeric, or
out-of-range port. -/
def hasBadPort (t : Bytes) : Bool :=
  match splitAuthorityPort t with
  | some (_, port) => !isValidConnectPort port
  | none => false

/-- The authority of an http or https URI target. -/
def uriAuthority (t : Bytes) : Option Bytes :=
  (stripScheme t).map fun rest => rest.takeWhile (fun b => b != 47 && b != 63 && b != 35)

/-- An http or https URI whose host is empty: `http:///x`, `http://:80/x`,
`http://u@/x` (RFC 9110 §4.2.1). -/
def hasEmptyHost (t : Bytes) : Bool :=
  match uriAuthority t with
  | some a => (authorityHost a).takeWhile (· != 58) = []
  | none => false

/-- An http or https URI whose authority carries userinfo (RFC 9110 §4.2.4). -/
def hasUserinfo (t : Bytes) : Bool := (uriAuthority t).any (·.contains 64)

/-- An absolute-URI whose scheme is not http or https (RFC 3986 §3.1), and
that does not read as authority-form. -/
def isOtherSchemeURI (t : Bytes) : Bool :=
  let scheme := t.takeWhile (· != 58)
  match scheme with
  | c :: rest =>
    isAlpha c && rest.all (fun b => isAlpha b || isDigit b || b == 43 || b == 45 || b == 46) &&
      t.length > scheme.length + 1 && (stripScheme t).isNone && !isAuthorityForm t
  | [] => false

/-- The values of `%XX` escapes in `bs`. -/
def escapedOctets : Bytes → List Nat
  | 37 :: a :: b :: r =>
    (match hexValue a, hexValue b with
     | some x, some y => [x * 16 + y]
     | _, _ => []) ++ escapedOctets r
  | _ :: r => escapedOctets r
  | [] => []

/-- A path a server may find objectionable for `PATH_INFO` (RFC 3875 §4.1.5):
one with an encoded slash, a dot-segment (also percent-encoded) or an encoded
control octet. -/
def objectionablePath (t : Bytes) : Bool :=
  let path := t.takeWhile (· != 63)
  let dots : List Bytes := [".", "..", "%2e", "%2e%2e", ".%2e", "%2e."].map ascii
  path.head? = some 47 &&
    ((escapedOctets path).any (fun v => v = 47 || v < 32 || v = 127) ||
      (splitAt 47 path).any (fun seg => dots.contains (seg.map lower)) ||
      -- An encoded NUL anywhere, the query included (RFC 3986 §7.3).
      (escapedOctets t).contains 0)

/-- Classify a request-target (RFC 9112 §3.2). -/
def classifyTarget (t : Bytes) : Target :=
  if t.any isControl then .control
  else if t = [42] then .asterisk
  else if t.head? = some 47 then
    match originParts t with
    | some (p, q) => .origin p q
    | none => .invalid
  else
    match stripHierarchicalScheme t with
    | some rest =>
      let authority := rest.takeWhile (fun b => b != 47 && b != 63)
      let tail := rest.dropWhile (fun b => b != 47 && b != 63)
      -- An absolute-form target with an empty path denotes the path "/".
      let emptyPath := tail.head? ≠ some 47
      let tail := if emptyPath then 47 :: tail else tail
      match originParts tail, splitAuthority authority with
      | some (p, q), some (_, hostport) =>
        if hostport ≠ [] && isHostValue hostport then
          .absolute hostport p q emptyPath
        else .invalid
      | _, _ => .invalid
    | none => if isAuthorityForm t then .authority else .invalid

/-! ## Fields -/

def fieldValues (fs : List PField) (lname : Bytes) : List Bytes :=
  (fs.filter fun f => f.name.map lower = lname).map (·.value)

def fieldPatterns (fs : List PField) (lname : Bytes) : List Pattern :=
  (fs.filter fun f => f.name.map lower = lname).map (·.pattern)

/-- Lexicographic order on octet strings. -/
def bytesLe : Bytes → Bytes → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => a < b || (a == b && bytesLe as bs)

/-- The fields grouped by lowercased name: each distinct name, in order of
first appearance, with its fields in order. Grouping by sorting keeps a
request with many fields from costing time quadratic in their number. -/
def fieldGroups (fs : List PField) : List (Bytes × List PField) :=
  let indexed := (fs.foldl (fun (acc : Nat × List (Bytes × Nat × PField)) f =>
    (acc.1 + 1, (f.name.map lower, acc.1, f) :: acc.2)) (0, [])).2.reverse
  let sorted := indexed.mergeSort fun a b => if a.1 == b.1 then a.2.1 ≤ b.2.1 else bytesLe a.1 b.1
  -- Consecutive fields of one name, each group with its first position.
  let groups := sorted.foldr (fun (n, i, f) (acc : List (Bytes × Nat × List PField)) =>
    match acc with
    | (m, _, gs) :: rest => if m == n then (m, i, f :: gs) :: rest else (n, i, [f]) :: acc
    | [] => [(n, i, [f])]) []
  (groups.mergeSort fun a b => a.2.1 ≤ b.2.1).map fun (n, _, gs) => (n, gs)

/-- Distinct lowercased field names in order of first appearance. -/
def fieldNames (fs : List PField) : List Bytes :=
  (fieldGroups fs).map (·.1)

def joinWith (sep : Bytes) : List Bytes → Bytes
  | [] => []
  | [v] => v
  | v :: vs => v ++ sep ++ joinWith sep vs

/-- Join two patterns with a literal separator between them. -/
def glue (p : Pattern) (sep : Bytes) (q : Pattern) : Pattern :=
  p.dropLast ++ [p.getLast?.getD [] ++ sep ++ q.head?.getD []] ++ q.drop 1

def joinPatterns (sep : Bytes) : List Pattern → Pattern
  | [] => [[]]
  | [p] => p
  | p :: ps => glue p sep (joinPatterns sep ps)

/-- The permitted renderings of a field's combined value (RFC 9110 §5.3):
values in order, separated by a comma with optional whitespace. A recipient
may render that separator as `","` or `", "`. -/
def combined (values : List Pattern) : List Pattern :=
  match values with
  | [v] => [v]
  | vs => [joinPatterns [44] vs, joinPatterns [44, 32] vs]

/-- Cookie field lines combine as a cookie-string, with "; " (RFC 6265
§5.4): the same semantics RFC 3875 §4.1.18 asks for, where a comma would
change them. -/
def combinedFor (name : Bytes) (values : List Pattern) : List Pattern :=
  if name = ascii "cookie" ∧ values.length > 1 then [joinPatterns [59, 32] values] else combined values

/-- A string matched literally by a regular expression. -/
def regexEscape (s : String) : String :=
  String.join (s.toList.map fun c => if "\\^$.|?*+()[]{}-/".contains c then "\\" ++ c.toString else c.toString)

/-- The host of an authority, without its port. -/
def hostOnly (authority : Bytes) : Bytes :=
  if authority.head? = some 91 then (authority.takeWhile (· != 93)) ++ [93]
  else authority.takeWhile (· != 58)

/-- The non-empty decimal port of an authority (`host:port` or `[ip]:port`),
or `none` when no port or an empty port is given. -/
def authorityPort (authority : Bytes) : Option Bytes :=
  let rest :=
    if authority.head? = some 91 then
      match authority.dropWhile (· != 93) with
      | 93 :: 58 :: p => p
      | _ => []
    else
      match authority.dropWhile (· != 58) with
      | 58 :: p => p
      | _ => []
  if rest ≠ [] && rest.all isDigit then some rest else none

/-- The CGI-style environment key for a lowercased field name. -/
def envKey (lname : Bytes) : String :=
  let mapped := asciiString (lname.map fun b => if b = 45 then 95 else upper b)
  if mapped = "CONTENT_TYPE" || mapped = "CONTENT_LENGTH" then mapped else "HTTP_" ++ mapped

/-- Methods every general-purpose origin server MUST support (RFC 9110 §9.1). -/
def mandatoryMethods : List Bytes :=
  ["GET", "HEAD"].map ascii

/-- Methods every Rack server is expected to deliver. Any other token is a
valid method that a server may decline with an error. -/
def supportedMethods : List Bytes :=
  mandatoryMethods ++ ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"].map ascii

/-- Fields defined to carry a single value. `Host` and `Content-Length` have
rules of their own. -/
def singletonFields : List Bytes :=
  ["authorization", "content-type", "cookie", "date", "from", "if-modified-since", "if-range",
   "if-unmodified-since", "max-forwards", "origin", "proxy-authorization", "range", "referer",
   "user-agent", "sec-websocket-key", "sec-websocket-version"].map ascii

/-- Split on commas outside RFC 9110 §5.6.4 `quoted-string`s and trim each member. -/
def members (v : Bytes) : List Bytes :=
  let step (acc : List Bytes × Bytes × Bool × Bool) (b : Byte) : List Bytes × Bytes × Bool × Bool :=
    let (ms, cur, inQuote, escaped) := acc
    if inQuote then
      if escaped then (ms, b :: cur, true, false)
      else if b = 92 then (ms, b :: cur, true, true)
      else if b = 34 then (ms, b :: cur, false, false)
      else (ms, b :: cur, true, false)
    else if b = 44 then (cur.reverse :: ms, [], false, false)
    else if b = 34 then (ms, b :: cur, true, false)
    else (ms, b :: cur, false, false)
  let (ms, cur, _, _) := v.foldl step ([], [], false, false)
  (cur.reverse :: ms).reverse.map trimOWS

def decimalText (n : Nat) : Bytes := ascii (toString n)

/-- The connection options of a request, lowercased (RFC 9110 §7.6.1). -/
def connectionOptions (fs : List PField) : List Bytes :=
  ((fieldValues fs (ascii "connection")).flatMap members).map (·.map lower)

/-- Protocols offered by a request's `Upgrade` header field when the request
also includes the `"upgrade"` connection option in `Connection`
(RFC 9110 §7.8, §7.6.1). -/
def upgradeProtocols (fs : List PField) : List Bytes :=
  if (connectionOptions fs).contains (ascii "upgrade") then
    ((fieldValues fs (ascii "upgrade")).flatMap members).filter (· ≠ [])
  else []

/-! ## Size limits (Rack Proof Security Policy §6; canonical definitions in `RackProof.Policy`) -/

abbrev limitRequestLine : Nat := Policy.limitRequestLine
abbrev limitRequestLineMin : Nat := Policy.limitRequestLineMin
abbrev limitFieldName : Nat := Policy.limitFieldName
abbrev limitFieldLine : Nat := Policy.limitFieldLine
abbrev limitFieldCount : Nat := Policy.limitFieldCount
abbrev limitFieldSection : Nat := Policy.limitFieldSection
abbrev limitChunkExt : Nat := Policy.limitChunkExt
abbrev limitMethod : Nat := Policy.limitMethod

/-- Reasons a server may refuse a request for its size: the requirement, the
permitted responses, and a description. -/
def sizeRefusals (req : Request) : List (Requirement × RejectResponse × String) :=
  let line := req.line
  let lineLength := line.method.length + line.target.length + 10
  let fieldLine (f : PField) := f.name.length + 1 + f.value.length
  let total := (req.fields.map fun f => fieldLine f + 2).foldl (· + ·) 0
  (if lineLength > limitRequestLine then
     if line.target.length ≥ line.method.length then
       [(Req.targetTooLong, .exactly [Status.uriTooLong], "a request line longer than 8000 octets")]
     else [(Req.sizeLimits, .errorOrClose, "a request line longer than 8000 octets")]
   else []) ++
  (if line.method.length > limitMethod then
     [(Req.sizeLimits, .errorOrClose, "a method longer than 64 octets")]
   else []) ++
  (if req.fields.any (fun f => f.name.length > limitFieldName || fieldLine f > limitFieldLine) ||
      req.fields.length > limitFieldCount || total > limitFieldSection then
     [(Req.fieldsTooLarge, .clientError, "fields larger than the security policy's limits")]
   else [])

/-! ## Message body -/

/-- How the body after a request head is framed. -/
inductive Frame where
  | refuse (r : NonAccept)
  /-- The body's content, its trailer fields and wire length; the permitted
  values and presence of `CONTENT_LENGTH` if the framing determines them; the
  requirements under which the server may reject instead; whether the server
  must close the connection afterwards; and whether the trailer section is
  only valid when a bare LF ends a line. -/
  | body (content : Bytes) (trailers : List Field) (wire : Nat) (contentLength : Option (List Bytes))
      (presence : Presence) (mayReject : List (Requirement × RejectResponse × String))
      (close : Option Requirement) (lenient : Option (Requirement × String))

/-- `*( OWS ";" OWS transfer-parameter )` where
`transfer-parameter = token BWS "=" BWS ( token / quoted-string )` (RFC 9110 §10.1.4). -/
def transferParams : Nat → Bytes → Bool
  | _, [] => true
  | 0, _ => false
  | fuel + 1, bs =>
    match bs.dropWhile isOWS with
    | [] => true
    | 59 :: r =>
      let r := r.dropWhile isOWS
      let pname := r.takeWhile isTchar
      if pname = [] then false
      else
        match (r.dropWhile isTchar).dropWhile isOWS with
        | 61 :: v =>
          match v.dropWhile isOWS with
          | 34 :: q =>
            match quotedRest q with
            | some after => transferParams fuel after
            | none => false
          | v' =>
            let tok := v'.takeWhile isTchar
            if tok = [] then false else transferParams fuel (v'.dropWhile isTchar)
        | _ => false
    | _ => false

/-- Parse a `transfer-coding = token *( OWS ";" OWS transfer-parameter )`
(RFC 9110 §10.1.4): its lowercased name and whether parameters follow. -/
def coding (member : Bytes) : Option (Bytes × Bool) :=
  let name := member.takeWhile isTchar
  let rest := (member.dropWhile isTchar).dropWhile isOWS
  if name = [] then none
  else if rest = [] then some (name.map lower, false)
  else if transferParams (rest.length + 1) rest then some (name.map lower, true)
  else none

/-- Transfer codings a server may understand and remove (RFC 9112 §7.2,
§7.3): the oracle models stored-block and fixed-Huffman `gzip`/`x-gzip`
(RFC 1952) and `deflate` (RFC 1950/1951) decoding and marks unmodeled
compressed payloads unsupported. -/
def knownCodings : List Bytes := ["gzip", "x-gzip", "deflate", "compress", "x-compress"].map ascii

private structure BitReader where
  bytes : Array Byte
  bytePos : Nat
  bitPos : Nat

private def BitReader.readBit (r : BitReader) : Option (Nat × BitReader) :=
  if h : r.bytePos < r.bytes.size then
    let b := r.bytes[r.bytePos].toNat
    let bit := (b >>> r.bitPos) &&& 1
    let r' :=
      if r.bitPos + 1 < 8 then { r with bitPos := r.bitPos + 1 }
      else { r with bytePos := r.bytePos + 1, bitPos := 0 }
    some (bit, r')
  else none

private def BitReader.readBitsLSBGo (n shift acc : Nat) (r : BitReader) : Option (Nat × BitReader) :=
  match n with
  | 0 => some (acc, r)
  | n + 1 =>
    match r.readBit with
    | none => none
    | some (bit, r') => readBitsLSBGo n (shift + 1) (acc ||| (bit <<< shift)) r'

private def BitReader.readBitsLSB (n : Nat) (r : BitReader) : Option (Nat × BitReader) :=
  readBitsLSBGo n 0 0 r

private def BitReader.readBitsMSBGo (n acc : Nat) (r : BitReader) : Option (Nat × BitReader) :=
  match n with
  | 0 => some (acc, r)
  | n + 1 =>
    match r.readBit with
    | none => none
    | some (bit, r') => readBitsMSBGo n ((acc <<< 1) ||| bit) r'

private def BitReader.readBitsMSB (n : Nat) (r : BitReader) : Option (Nat × BitReader) :=
  readBitsMSBGo n 0 r

private def BitReader.alignByte (r : BitReader) : BitReader :=
  if r.bitPos = 0 then r else { r with bytePos := r.bytePos + 1, bitPos := 0 }

private def BitReader.readByteAligned (r : BitReader) : Option (Byte × BitReader) :=
  if h : r.bytePos < r.bytes.size then
    some (r.bytes[r.bytePos], { r with bytePos := r.bytePos + 1, bitPos := 0 })
  else none

private def BitReader.readBytesAligned (n : Nat) (r : BitReader) : Option (Array Byte × BitReader) :=
  if r.bytePos + n ≤ r.bytes.size then
    some (r.bytes.extract r.bytePos (r.bytePos + n), { r with bytePos := r.bytePos + n, bitPos := 0 })
  else none

private def BitReader.remainingBytes (r : BitReader) : Bytes :=
  let r' := r.alignByte
  (r'.bytes.extract r'.bytePos r'.bytes.size).toList

/-- RFC 1951 §3.2.6 fixed Huffman literal/length symbol decoder. -/
private def readFixedLitLen (r : BitReader) : Option (Nat × BitReader) :=
  match r.readBitsMSB 7 with
  | none => none
  | some (c7, r1) =>
    if c7 ≤ 23 then some (c7 + (1 <<< 8), r1)
    else
      match r1.readBit with
      | none => none
      | some (b8, r2) =>
        let c8 := (c7 <<< 1) ||| b8
        if 48 ≤ c8 ∧ c8 ≤ 191 then some (c8 - 48, r2)
        else if 192 ≤ c8 ∧ c8 ≤ 199 then some (c8 - 192 + 280, r2)
        else
          match r2.readBit with
          | none => none
          | some (b9, r3) =>
            let c9 := (c8 <<< 1) ||| b9
            if 400 ≤ c9 ∧ c9 ≤ 511 then some (c9 - 400 + 144, r3)
            else none

/-- RFC 1951 §3.2.5 length code (257..285) -> (base length, extra bits). -/
private def deflateLengthSpec (sym : Nat) : Option (Nat × Nat) :=
  match sym with
  | 257 => some (3, 0)   | 258 => some (4, 0)   | 259 => some (5, 0)   | 260 => some (6, 0)
  | 261 => some (7, 0)   | 262 => some (8, 0)   | 263 => some (9, 0)   | 264 => some (10, 0)
  | 265 => some (11, 1)  | 266 => some (13, 1)  | 267 => some (15, 1)  | 268 => some (17, 1)
  | 269 => some (19, 2)  | 270 => some (23, 2)  | 271 => some (27, 2)  | 272 => some (31, 2)
  | 273 => some (35, 3)  | 274 => some (43, 3)  | 275 => some (51, 3)  | 276 => some (59, 3)
  | 277 => some (67, 4)  | 278 => some (83, 4)  | 279 => some (99, 4)  | 280 => some (115, 4)
  | 281 => some (131, 5) | 282 => some (163, 5) | 283 => some (195, 5) | 284 => some (227, 5)
  | 285 => some (258, 0)
  | _ => none

/-- RFC 1951 §3.2.5 distance code (0..29) -> (base distance, extra bits). -/
private def deflateDistSpec (code : Nat) : Option (Nat × Nat) :=
  match code with
  | 0 => some (1, 0)      | 1 => some (2, 0)      | 2 => some (3, 0)      | 3 => some (4, 0)
  | 4 => some (5, 1)      | 5 => some (7, 1)      | 6 => some (9, 2)      | 7 => some (13, 2)
  | 8 => some (17, 3)     | 9 => some (25, 3)     | 10 => some (33, 4)    | 11 => some (49, 4)
  | 12 => some (65, 5)    | 13 => some (97, 5)    | 14 => some (129, 6)   | 15 => some (193, 6)
  | 16 => some (257, 7)   | 17 => some (385, 7)   | 18 => some (513, 8)   | 19 => some (769, 8)
  | 20 => some (1025, 9)  | 21 => some (1537, 9)  | 22 => some (2049, 10) | 23 => some (3073, 10)
  | 24 => some (4097, 11) | 25 => some (6145, 11) | 26 => some (8193, 12) | 27 => some (12289, 12)
  | 28 => some (16385, 13)| 29 => some (24577, 13)
  | _ => none

private def maxInflateOutput : Nat := 1 <<< 18

private def copyMatchGo (n dist : Nat) (acc : Array Byte) : Array Byte :=
  match n with
  | 0 => acc
  | n + 1 =>
    let b := acc.getD (acc.size - dist) 0
    copyMatchGo n dist (acc.push b)

private def copyMatch (out : Array Byte) (dist len : Nat) : Option (Array Byte) :=
  if dist = 0 ∨ dist > out.size ∨ out.size + len > maxInflateOutput then none
  else some (copyMatchGo len dist out)

private def inflateFixedBlock (fuel : Nat) (r : BitReader) (out : Array Byte) :
    Option (Array Byte × BitReader) :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    match readFixedLitLen r with
    | none => none
    | some (sym, r1) =>
      if sym < (1 <<< 8) then
        if out.size + 1 > maxInflateOutput then none
        else inflateFixedBlock fuel r1 (out.push sym.toUInt8)
      else if sym = (1 <<< 8) then
        some (out, r1)
      else
        match deflateLengthSpec sym with
        | none => none
        | some (lenBase, lenExtra) =>
          match r1.readBitsLSB lenExtra with
          | none => none
          | some (lenAdd, r2) =>
            let len := lenBase + lenAdd
            -- RFC 1951 §3.2.6: fixed distance codes are 5-bit MSB-first codes (0..29).
            match r2.readBitsMSB 5 with
            | none => none
            | some (distCode, r3) =>
              match deflateDistSpec distCode with
              | none => none
              | some (distBase, distExtra) =>
                match r3.readBitsLSB distExtra with
                | none => none
                | some (distAdd, r4) =>
                  let dist := distBase + distAdd
                  match copyMatch out dist len with
                  | none => none
                  | some out' => inflateFixedBlock fuel r4 out'

private def inflateDeflateGo (fuel symFuel : Nat) (r : BitReader) (out : Array Byte) :
    Option (Bytes × Bytes) :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    match r.readBit with
    | none => none
    | some (bfinal, r1) =>
      match r1.readBitsLSB 2 with
      | none => none
      | some (btype, r2) =>
        let stepResult : Option (Array Byte × BitReader) :=
          if btype = 0 then
            -- RFC 1951 §3.2.4: stored block (BTYPE = 00).
            let rAligned := r2.alignByte
            match rAligned.readByteAligned with
            | some (lenLo, r3) =>
              match r3.readByteAligned with
              | some (lenHi, r4) =>
                match r4.readByteAligned with
                | some (nlenLo, r5) =>
                  match r5.readByteAligned with
                  | some (nlenHi, r6) =>
                    let len := lenLo.toNat ||| (lenHi.toNat <<< 8)
                    let nlen := nlenLo.toNat ||| (nlenHi.toNat <<< 8)
                    if len + nlen ≠ 0xffff ∨ out.size + len > maxInflateOutput then none
                    else
                      match r6.readBytesAligned len with
                      | some (chunk, r7) => some (out ++ chunk, r7)
                      | none => none
                  | none => none
                | none => none
              | none => none
            | none => none
          else if btype = 1 then
            -- RFC 1951 §3.2.6: fixed Huffman block (BTYPE = 01).
            inflateFixedBlock symFuel r2 out
          else
            none
        match stepResult with
        | none => none
        | some (out', rNext) =>
          if bfinal = 1 then some (out'.toList, rNext.remainingBytes)
          else inflateDeflateGo fuel symFuel rNext out'

private def inflateDeflate (bs : Bytes) : Option (Bytes × Bytes) :=
  let bitFuel := bs.length * 8 + 1
  inflateDeflateGo (bs.length + 1) bitFuel ⟨bs.toArray, 0, 0⟩ #[]

private def decodeGzip (bs : Bytes) : Option Bytes :=
  match bs with
  | id1 :: id2 :: cm :: flg :: _ :: _ :: _ :: _ :: _ :: _ :: rest =>
    -- RFC 1952 §2.3.1: ID1=0x1f, ID2=0x8b, CM=8 (DEFLATE), FLG=0.
    if id1 ≠ 0x1f ∨ id2 ≠ 0x8b ∨ cm ≠ 8 ∨ flg ≠ 0 then none
    else
      match inflateDeflate rest with
      | some (out, [_, _, _, _, s0, s1, s2, s3]) =>
        let isize := s0.toNat ||| (s1.toNat <<< 8) ||| (s2.toNat <<< 16) ||| (s3.toNat <<< 24)
        if isize = out.length % (1 <<< 32) then some out else none
      | _ => none
  | _ => none

private def decodeZlib (bs : Bytes) : Option Bytes :=
  match bs with
  | cmf :: flg :: rest =>
    -- RFC 1950 §2.2: CM=8 (DEFLATE), FDICT=0, (CMF*256 + FLG) % 31 = 0.
    if cmf.toNat % 16 ≠ 8 ∨ (flg.toNat / 32) % 2 ≠ 0 ∨ ((cmf.toNat <<< 8) + flg.toNat) % 31 ≠ 0 then none
    else
      match inflateDeflate rest with
      | some (out, [_, _, _, _]) => some out
      | _ => none
  | _ => none

private def decodeTransferCoding (c : Bytes) (bs : Bytes) : Option Bytes :=
  if c = ascii "gzip" ∨ c = ascii "x-gzip" then decodeGzip bs
  else if c = ascii "deflate" then decodeZlib bs
  else none

/-- Remove a sequence of non-chunked transfer codings (applied left-to-right,
so decoded right-to-left per RFC 9112 §6.1) when supported by the oracle. -/
def decodeTransferCodings (codings : List Bytes) (bs : Bytes) : Option Bytes :=
  codings.reverse.foldlM (fun acc c => decodeTransferCoding c acc) bs

/-- Decode a known compression coding payload when `raw` is empty (always
empty) or when no conflicting `Content-Length` is present and the oracle
models the coding. -/
def decodeKnownCoding (codings : List Bytes) (cl : List Bytes) (raw : Bytes) : Option Bytes :=
  if raw = [] then some []
  else if cl = [] then decodeTransferCodings codings raw
  else none

/-- Frame a chunked request body that also carries one or more known
compression transfer codings before `chunked` (RFC 9112 §6.3, §7.2). -/
def frameKnownCodings (minor : UInt8) (rest : Bytes) (cl : List Bytes)
    (codings : List (Bytes × Bool)) (others : List Bytes)
    (after : After) (close : Option Requirement) : Frame :=
  let detail := "a transfer coding other than chunked"
  match decodeChunked false rest with
  | .done raw trailers ext wire =>
    match decodeKnownCoding others cl raw with
    | some content =>
      .body content trailers wire (some [decimalText content.length]) .optional
        ((if cl = [] then
            [(Req.lengthRequired, .exactly [Status.lengthRequired], "a chunked body without Content-Length")] else []) ++
         (if codings.any (·.2) then
            [(Req.chunkedParams, .errorOrClose, "parameters on the chunked transfer coding")] else []) ++
         (if minor = Standards.Protocol.httpMinor0 then
            [(Req.teHttp10, .errorOrClose, "Transfer-Encoding in an HTTP/1.0 request")] else []) ++
         (if cl ≠ [] then
            [(Req.teAndCl, .errorOrClose, "both Transfer-Encoding and Content-Length")] else []) ++
         (if ext > limitChunkExt then
            [(Req.sizeLimits, .clientError, "chunk extensions longer than 4096 octets")] else []) ++
         [(Req.teUnknown, .errorOrClose, detail)])
        (if minor = Standards.Protocol.httpMinor0 ∨ cl ≠ [] then close else none) none
    | none =>
      .refuse (.unsupported "a known compression transfer coding with non-empty content")
  | _ =>
    .refuse (.choice Req.teUnknown detail
      (advising Req.teUnknown .errorOrClose [Status.notImplemented] Req.teUnknown detail after))

/-- Frame the body of a request (RFC 9112 §6.3). -/
def frame (req : Request) (rest : Bytes) : Frame :=
  let te := fieldValues req.fields (ascii "transfer-encoding")
  let cl := fieldValues req.fields (ascii "content-length")
  if te ≠ [] then
    let parsed := ((te.flatMap members).filter (· ≠ [])).map coding
    let close := some Req.teCloseAfter
    if parsed.any (·.isNone) then
      .refuse (.reject Req.teNotChunked .status400
        "Transfer-Encoding is not a valid list of transfer codings" (.close Req.framingErrorClose))
    else
      let codings := parsed.filterMap id
      let names := codings.map (·.1)
      if names.getLast? ≠ some (ascii "chunked") then
        -- §6.3 requires 400; §6.1's recommendation of 501 for a coding not
        -- understood cannot weaken that.
        .refuse (.reject Req.teNotChunked
          (.exactly (if names.all (fun n => n = ascii "chunked" ∨ knownCodings.contains n) then [Status.badRequest] else [Status.badRequest, Status.notImplemented]))
          "chunked is not the final transfer coding" (.close Req.framingErrorClose))
      else
        let others := names.dropLast
        if others.contains (ascii "chunked") then
          -- RFC 9112 §6.1: chunked must not be applied more than once; §6.3 requires 400 + close.
          .refuse (.reject Req.teNotChunked .status400
            "the chunked transfer coding is applied more than once" (.close Req.framingErrorClose))
        else if others ≠ [] then
          -- A coding before chunked must be removed before the application
          -- reads the content (RFC 3875 §4.2); one the server cannot remove
          -- leaves it nothing to deliver.
          let minor := req.line.minor
          let after : After :=
            if minor = 48 ∨ cl ≠ [] then .close Req.teCloseAfter
            else match decodeChunked false rest with
              | .done _ _ _ wire => .next wire
              | _ => .stop Req.teUnknown
          if codings.dropLast.any (fun (n, hasP) => knownCodings.contains n && hasP) then
            let detail := "parameters on a compression transfer coding"
            .refuse (.choice Req.compressionCodingParams detail
              (advising Req.compressionCodingParams .errorOrClose [Status.badRequest, Status.notImplemented] Req.compressionCodingParams detail after))
          else
            let detail := "a transfer coding other than chunked"
            if others.all knownCodings.contains then
              frameKnownCodings minor rest cl codings others after close
            else
              .refuse (.choice Req.inputBody detail
                (advising Req.inputBody .errorOrClose [Status.notImplemented] Req.teUnknown detail after))
        else
          -- A body that is not chunked as RFC 9112 §7.1 has it may still decode
          -- under a leniency RFC 9112/9110 grants: a bare LF ending a trailer
          -- line (§2.2), a bare CR read as SP (§2.2), a folded trailer line
          -- (§5.2), or control/NUL octets in a trailer field value (RFC 9110 §5.5).
          let decoded : Chunked × Option (Requirement × String) :=
            match decodeChunked false rest with
            | .malformed d =>
              match decodeChunked true rest with
              | .done c t e w => (Chunked.done c t e w, some (Req.lineTerminator, "a trailer field line ended by a bare LF"))
              | _ =>
                match decodeChunked true rest (crSP := true) with
                | .done c t e w => (Chunked.done c t e w, some (Req.lineTerminator, "a bare CR in a trailer field line"))
                | _ =>
                  match decodeChunked true rest (crSP := true) (fold := true) with
                  | .done c t e w => (Chunked.done c t e w, some (Req.obsFold, "a folded trailer field line"))
                  | _ =>
                    match decodeChunked true rest (crSP := true) (fold := true) (allowCtl := true) with
                    | .done c t e w => (Chunked.done c t e w, some (Req.fieldValueControl, "a control octet in a trailer field value"))
                    | _ =>
                      match decodeChunked true rest (crSP := true) (fold := true) (allowNul := true) (allowCtl := true) with
                      | .done c t e w => (Chunked.done c t e w, some (Req.fieldValueNul, "a NUL octet in a trailer field value"))
                      | _ => (Chunked.malformed d, none)
            | r => (r, none)
          match decoded with
          | (.incomplete huge, _) =>
            .refuse (.incomplete (if huge then Req.chunkSizeOverflow else Req.bodyIncomplete))
          | (.malformed detail, _) =>
            -- With both Transfer-Encoding and Content-Length, or in HTTP/1.0, the
            -- framing is faulty and the connection must close (RFC 9112 §6.1).
            .refuse (.choice Req.chunkedMalformed detail
              (advising Req.chunkedMalformed .errorOrClose [Status.badRequest] Req.malformedClose detail
                (if req.line.minor = 48 ∨ cl ≠ [] then .close Req.teCloseAfter else .stop Req.chunkedMalformed)))
          | (.done content trailers ext wire, lenient) =>
            let minor := req.line.minor
            .body content trailers wire (some [decimalText content.length]) .optional
              -- Latitudes that apply to any such body come first, so that the
              -- outermost choice is the rule most specific to this request.
              ((if cl = [] then
                  [(Req.lengthRequired, .exactly [Status.lengthRequired], "a chunked body without Content-Length")] else []) ++
               (if content ≠ [] then
                  [(Req.contentTooLarge, .exactly [Status.contentTooLarge], "content the server may find too large")] else []) ++
               (if codings.any (·.2) then
                  [(Req.chunkedParams, .errorOrClose, "parameters on the chunked transfer coding")] else []) ++
               (if minor = 48 then
                  [(Req.teHttp10, .errorOrClose, "Transfer-Encoding in an HTTP/1.0 request")] else []) ++
               (if cl ≠ [] then
                  [(Req.teAndCl, .errorOrClose, "both Transfer-Encoding and Content-Length")] else []) ++
               (if ext > limitChunkExt then
                  [(Req.sizeLimits, .clientError, "chunk extensions longer than 4096 octets")] else []))
              (if minor = 48 ∨ cl ≠ [] then close else none) lenient
  else
    -- Content-Length is `1*DIGIT` (RFC 9110 §8.6), not a `#list` field. When a
    -- comma-separated value or repeated header appears (RFC 9112 §6.3), a
    -- recipient MAY reject with 400 or, if all non-empty elements are the same
    -- valid decimal value, accept that single value.
    let rawMembers := cl.flatMap members
    let ms := rawMembers.filter (· ≠ [])
    if cl ≠ [] ∧ ms = [] then
      .refuse (.reject Req.contentLengthInvalid .status400 "Content-Length is not a decimal number"
        (.close Req.framingErrorClose))
    else
    match ms with
    | [] => .body [] [] 0 (some []) .optional [] none none
    | first :: _ =>
      if ms.any (fun v => (decimal? v).isNone) then
        .refuse (.reject Req.contentLengthInvalid .status400 "Content-Length is not a decimal number"
          (.close Req.framingErrorClose))
      else if (ms.map decimal?).eraseDups.length > 1 then
        .refuse (.reject Req.contentLengthInvalid .status400 "Content-Length values disagree"
          (.close Req.framingErrorClose))
      else
        let n := (decimal? first).getD 0
        if rest.length < n then
          .refuse (.incomplete (if n ≥ Policy.int32OverflowThreshold then Req.contentLengthOverflow else Req.bodyIncomplete))
        else
          .body (rest.take n) [] n (some ([first, decimalText n].eraseDups))
            (if n = 0 then .optional else .required)
            ((if n > 0 then
               [(Req.contentTooLarge, .exactly [Status.contentTooLarge], "content the server may find too large")] else []) ++
             (if rawMembers.length > 1 then
               [(Req.contentLengthRepeated, .status400, "Content-Length contains a comma-separated list")]
             else []))
            none none

/-- Whether a chunked body at the start of `bs` has a chunk extension. -/
def hasChunkExtensions (bs : Bytes) : Bool :=
  match decodeChunked true bs with
  | .done _ _ ext _ => ext > 0
  | _ => false

/-! ## Expectations -/

/-- Everything that determines what the application must observe. -/
structure Shape where
  method : Bytes
  /-- Permitted values of `PATH_INFO`, and whether it may be absent. -/
  pathInfo : List Bytes
  pathInfoPresence : Presence
  query : Bytes
  /-- Permitted values of `SERVER_PROTOCOL`. -/
  protocols : List Bytes
  fields : List PField
  /-- The only permitted value of `HTTP_HOST`, when the request-target is in
  absolute-form: its authority overrides `Host` (RFC 9112 §3.2.2). -/
  hostOverride : Option Bytes
  body : Bytes
  bodyWire : Nat
  trailers : List Field
  contentLength : Option (List Bytes)
  contentLengthPresence : Presence
  invokeRequirement : Requirement
  /-- The requirements a wrong method, body or `CONTENT_LENGTH` is reported
  under: the general ones, or the rule that grants a latitude in play. -/
  methodRequirement : Requirement
  bodyRequirement : Requirement
  lengthRequirement : Requirement
  /-- Environment keys governed by a rule other than the general one. -/
  keyRequirements : List (String × Requirement)
  /-- A rule that governs every field's key not in `keyRequirements`. -/
  allKeysRequirement : Option Requirement := none
  after : After
  /-- Keys that must not be present, with the requirement forbidding each. -/
  forbiddenKeys : List (String × Requirement) := []
  /-- Lowercased HTTP field names that must not be present, with the requirement forbidding each. -/
  forbiddenFields : List (Bytes × Requirement) := []

/-- Fields a server that decodes the body may remove. -/
def framingFields : List Bytes := ["transfer-encoding"].map ascii

/-- `IP-literal / IPv4address / reg-name` (RFC 3986 §3.2.2) as a regular expression. -/
def hostRegex : String :=
  "\\A(?:\\[(?:(?:\\h{1,4}:){6}(?<ls32>\\h{1,4}:\\h{1,4}|(?<ipv4>(?<dec>25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]\\d|\\d)\\.\\g<dec>\\.\\g<dec>\\.\\g<dec>))|::(?:\\h{1,4}:){5}\\g<ls32>|\\h{1,4}?::(?:\\h{1,4}:){4}\\g<ls32>|(?:(?:\\h{1,4}:)?\\h{1,4})?::(?:\\h{1,4}:){3}\\g<ls32>|(?:(?:\\h{1,4}:){,2}\\h{1,4})?::(?:\\h{1,4}:){2}\\g<ls32>|(?:(?:\\h{1,4}:){,3}\\h{1,4})?::\\h{1,4}:\\g<ls32>|(?:(?:\\h{1,4}:){,4}\\h{1,4})?::\\g<ls32>|(?:(?:\\h{1,4}:){,5}\\h{1,4})?::\\h{1,4}|(?:(?:\\h{1,4}:){,6}\\h{1,4})?::|[vV]\\h+\\.[A-Za-z0-9\\-._~!$&'()*+,;=:]+)\\]|(?:[A-Za-z0-9\\-._~!$&'()*+,;=]|%\\h\\h)*)\\z"

/-- `media-type` (RFC 9110 §8.3.1) as a regular expression. -/
def mediaTypeRegex : String :=
  "\\A[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+(?:[ \\t]*;[ \\t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+=(?:[!#$%&'*+.^_`|~0-9A-Za-z-]+|\"(?:[^\"\\\\]|\\\\.)*\"))*\\z"

/-- The `rack.*` environment keys defined by the Rack 3.2 specification, plus
legacy Rack 2.2 keys kept by servers for backwards compatibility. -/
def rackVariables : List String :=
  ["rack.early_hints", "rack.errors", "rack.hijack", "rack.hijack?", "rack.hijack_io",
   "rack.input", "rack.logger", "rack.multipart.buffer_size", "rack.multipart.tempfile_factory",
   "rack.multiprocess", "rack.multithread", "rack.protocol", "rack.response_finished",
   "rack.run_once", "rack.session", "rack.session.options", "rack.tempfiles",
   "rack.url_scheme", "rack.version"]

private def escapeRegexLiteral (s : String) : String :=
  String.ofList <| s.toList.flatMap fun c =>
    if c == '.' || c == '?' then ['\\', c] else [c]

/-- The `rack.*` keys the probe application lists, comma-separated, as a
regular expression that admits only keys defined by the Rack 3.2 spec. -/
def rackKeysRegex : String :=
  "\\A(?:(?:" ++ "|".intercalate (rackVariables.map escapeRegexLiteral) ++ ")(?:,(?!\\z)|\\z))*\\z"

/-- Conditional request fields the origin server must evaluate (RFC 9110
§13.1). Under Rack the application evaluates them, so it must see them. -/
def preconditionFields : List Bytes := ["if-match", "if-none-match", "if-unmodified-since", "if-range"].map ascii

/-- Fields whose grammar is built from `OWS` or `RWS`, whose whitespace a
recipient may replace with a single `SP` (RFC 9110 §5.6.3). -/
def owsFields : List Bytes :=
  ["accept", "accept-charset", "accept-encoding", "accept-language", "cache-control", "connection",
   "content-encoding", "content-language", "expect", "te", "transfer-encoding", "upgrade",
   "user-agent", "via"].map ascii

/-! ## URI normalization (RFC 3986 §6.2.2) -/

/-- Percent-encoding triplets with uppercase hexadecimal digits (§6.2.2.1). -/
def upperEscapes : Bytes → Bytes
  | 37 :: a :: b :: r => 37 :: upper a :: upper b :: upperEscapes r
  | c :: r => c :: upperEscapes r
  | [] => []

/-- Percent-encoded unreserved characters decoded (§6.2.2.2). -/
def decodeUnreserved : Bytes → Bytes
  | 37 :: rest@(a :: b :: r) =>
    match hexValue a, hexValue b with
    | some x, some y =>
      let v : Byte := (x * 16 + y).toUInt8
      if isUnreserved v then v :: decodeUnreserved r else 37 :: a :: b :: decodeUnreserved r
    | _, _ => 37 :: decodeUnreserved rest
  | c :: r => c :: decodeUnreserved r
  | [] => []

/-- `remove_dot_segments` (RFC 3986 §5.2.4) for a path that starts with "/". -/
def removeDotSegments (p : Bytes) : Bytes :=
  let segs := splitAt 47 (p.drop 1)
  -- The output segments, most recent first.
  let out := (segs.foldl (fun acc s =>
    if s = [46] then acc else if s = [46, 46] then acc.drop 1 else s :: acc) []).reverse
  let trailing := segs.getLast?.any (fun s => s = [46] ∨ s = [46, 46])
  47 :: joinWith [47] (out ++ (if trailing then [[]] else []))

/-- A path as a server that normalizes it may deliver it: any of the three
syntax-based normalizations, alone or together. -/
def pathVariants (p : Bytes) : List Bytes :=
  if p.head? ≠ some 47 then [p]
  else
    let ds := [p, decodeUnreserved p]
    let us := ds ++ ds.map upperEscapes
    (us ++ us.map removeDotSegments).eraseDups

def queryVariants (q : Bytes) : List Bytes :=
  let ds := [q, decodeUnreserved q]
  (ds ++ ds.map upperEscapes).eraseDups

/-- A pattern whose every run of whitespace may be any run of `SP`. -/
def normalizedPattern (p : Pattern) : Pattern :=
  (p.flatMap (splitAt 32 ∘ List.map (fun b => if b = 9 then 32 else b))).filter (· ≠ [])

/-- Whether a pattern holds whitespace a recipient may normalize: an HTAB or
a run of more than one `SP` within a segment. -/
def hasLooseWhitespace (p : Pattern) : Bool :=
  p.any fun seg => seg.contains 9 || (seg.zip (seg.drop 1)).any (fun (a, b) => a = 32 ∧ b = 32)

/-- Whether an octet sequence contains `obs-text` octets (`0x80`–`0xFF`, RFC 9110 §5.6.4). -/
def hasObsText (bs : Bytes) : Bool :=
  bs.any (· ≥ 128)

/-- A fact the probe application reports, with the only value permitted. -/
def fact (key value : String) (r : Requirement) (presence : Presence := .required) : EnvExpect :=
  ⟨key, [[ascii value]], r, presence, none⟩

/-- What the application must find about its environment beyond string
values (Rack SPEC, The Request Environment, The Input Stream, The Error
Stream, Rack-Specific Variables). -/
def environmentFacts (s : Shape) : List EnvExpect :=
  let rawUpgrade := ((fieldValues s.fields (ascii "upgrade")).flatMap members).filter (· ≠ [])
  let hasConnUpgrade := (connectionOptions s.fields).contains (ascii "upgrade")
  let effectiveAuthority : Option Bytes :=
    s.hostOverride.orElse fun _ => (fieldValues s.fields (ascii "host")).head?
  let hasExplicitPort : Bool := (effectiveAuthority.bind authorityPort).isSome
  [fact "env.hash" "true" Req.envHash,
   fact "env.frozen" "false" Req.envHash,
   fact "env.string_keys" "true" Req.envHash,
   fact "cgi.binary" "true" Req.cgiBinary,
   fact "rack.input.responds" "each,gets,read" Req.inputInterface .optional,
   fact "rack.input.encoding" "ASCII-8BIT" Req.inputInterface .optional,
   fact "rack.input.binmode" "true" Req.inputInterface .optional,
   fact "rack.input.gets_at_eof" "nil" Req.inputEof .optional,
   fact "rack.input.read_length_at_eof" "nil" Req.inputEof .optional,
   fact "rack.input.read_at_eof" "\"\"" Req.inputEof .optional,
   fact "rack.input.read_nil_at_eof" "\"\"" Req.inputEof .optional,
   fact "rack.errors.responds" "flush,puts,write" Req.errorsInterface,
   fact "rack.hijack.callable" "true" Req.callables .optional,
   fact "rack.early_hints.callable" "true" Req.callables .optional,
   fact "rack.response_finished.callables" "true" Req.callables .optional,
   fact "rack.logger.responds" "debug,error,fatal,info,warn" Req.envLogger .optional,
   fact "rack.session.valid" "true" Req.envSession .optional,
   fact "rack.multipart.buffer_size.valid" "true" Req.envMultipartBufferSize .optional,
   fact "rack.multipart.tempfile_factory.callable" "true" Req.envMultipartTempfileFactory .optional,
   fact "rack.multipart.tempfile_factory.writable" "true" Req.envMultipartTempfileFactory .optional,
   fact "cgi.strings" "true" Req.cgiStringValues,
   fact "cgi.unique_case" "true" Req.rfc3875MetaVarCase .optional,
   ⟨"rack.keys", [], Req.rackPrefixReserved, .required, some rackKeysRegex⟩,
   -- An HTTP/1.0 server ignores Upgrade (RFC 9110 §7.8).
   -- An Upgrade field without Connection: upgrade is also ignored (RFC 9110 §7.8, §7.6.1).
   if s.protocols = [ascii "HTTP/1.0"] ∧ rawUpgrade ≠ [] then
     ⟨"rack.protocol", [[[]]], Req.upgradeIgnored10, .optional, none⟩
   else if rawUpgrade ≠ [] ∧ ¬ hasConnUpgrade then
     ⟨"rack.protocol", [[[]]], Req.upgradeOnlyOffered, .optional, none⟩
   else ⟨"rack.protocol", [[asciiJoin rawUpgrade]], Req.protocolKey, .optional, none⟩] ++
  (if hasExplicitPort then []
   else [fact "server.port.matches" "true" Req.rfc3875ServerPort .optional])

def expectations (s : Shape) : Accept :=
  let base : List EnvExpect :=
    [⟨"REQUEST_METHOD", [[s.method]], s.methodRequirement, .required, none⟩,
     ⟨"SCRIPT_NAME", [[[]]], Req.envScriptName, .optional, none⟩,
     ⟨"PATH_INFO", (s.pathInfo.flatMap pathVariants).eraseDups.map ([·]), Req.envPathInfo, s.pathInfoPresence, none⟩,
     ⟨"QUERY_STRING", (queryVariants s.query).map ([·]), Req.envQueryString, .required, none⟩,
     ⟨"SERVER_PROTOCOL", s.protocols.map ([·]), Req.envServerProtocol, .required, none⟩]
  let groups := (fieldGroups s.fields).filter fun (n, _) =>
    ¬(s.contentLength.isSome ∧ n = ascii "content-length")
  let trailerKeys := (s.trailers.map fun t => envKey (t.name.map lower)).eraseDups
  let fieldEnv : List EnvExpect := groups.map fun (n, named) =>
    let key := envKey n
    let pats := combinedFor n (named.map (·.pattern))
    let pats := if owsFields.contains n then
        pats ++ ((pats.filter hasLooseWhitespace).map normalizedPattern).filter (¬ pats.contains ·)
      else pats
    let governing : Option Requirement :=
      (((s.keyRequirements.find? fun kr => kr.1 = key).map (·.2)).orElse fun _ => s.allKeysRequirement).orElse fun _ =>
        if trailerKeys.contains key then some Req.trailerNotMerged
        else (named.findSome? (·.governedBy)).orElse fun _ =>
          if named.any (fun f => hasObsText f.value) then some Req.octetParsing else none
    if key.startsWith "HTTP_" then
      let pats := if n = ascii "host" then
          (match s.hostOverride with
           -- The authority as written, or normalized: the host in lowercase,
           -- an empty or default port dropped (RFC 3986 §6.2.3).
           | some a =>
             let dropPort := fun (x : Bytes) =>
               if (ascii ":80").isSuffixOf x || (ascii ":443").isSuffixOf x || (ascii ":").isSuffixOf x
               then hostOnly x else x
             ([a, a.map lower, dropPort a, dropPort (a.map lower)].eraseDups).map ([·])
           | none => pats)
        else pats
      let governing := if n = ascii "host" ∧ s.hostOverride.isSome then some Req.targetAbsolute else governing
      ⟨key, pats, governing.getD Req.envHttpFields,
        -- A field the server may refuse for its size, or must clean of NUL,
        -- may not be dropped instead.
        if governing.any (fun r => r.id = Req.fieldsTooLarge.id ∨ r.id = Req.fieldValueNul.id) then .required
        else if preconditionFields.contains n then .requiredBy Req.preconditionFields
        else if framingFields.contains n then .optional
        else if n = ascii "host" ∧ s.hostOverride.isSome then .optional
        else .recommended Req.envHttpCorrespondence, none⟩
    else ⟨key, pats, governing.getD Req.envContentFields,
      if key = "CONTENT_TYPE" ∧ (fieldValues s.fields n).any (· ≠ []) then .required else .optional, none⟩
  let lengthEnv : List EnvExpect :=
    match s.contentLength with
    | some vs =>
      [⟨"CONTENT_LENGTH", vs.map ([·]),
        if trailerKeys.contains "CONTENT_LENGTH" then Req.trailerNotMerged else s.lengthRequirement,
        s.contentLengthPresence, none⟩]
    | none => []
  let rackEnv : List EnvExpect :=
    [⟨"rack.url_scheme", ["http", "https", "ws", "wss"].map (fun v => [ascii v]), Req.urlScheme, .required, none⟩,
     ⟨"rack.url_scheme", [[ascii "http"]], Req.urlSchemeLastHop, .required, none⟩,
     ⟨"SERVER_NAME", [], Req.serverName, .required, some hostRegex⟩] ++
    -- An absolute-form target's host overrides Host (RFC 9112 §3.2.2): the
    -- Host field's host, where it differs, is no permitted SERVER_NAME.
    (match s.hostOverride, (fieldValues s.fields (ascii "host")).head? with
     | some a, some h =>
       if (hostOnly a).map lower = (hostOnly (trimOWS h)).map lower then []
       else [⟨"SERVER_NAME", [], Req.targetAbsolute, .optional,
               some ("\\A(?!(?i:" ++ regexEscape (asciiString (hostOnly (trimOWS h))) ++ ")\\z)")⟩]
     | _, _ => []) ++
    [
     ⟨"SERVER_PORT", [], Req.serverPort, .requiredBy Req.rfc3875ServerPort, some "\\A[0-9]+\\z"⟩]
  -- Without a Content-Type field, a server may determine the type of a
  -- body (RFC 3875 §4.1.3); without a body there is none.
  let typeEnv : List EnvExpect :=
    if groups.any (·.1 = ascii "content-type") then []
    else if s.body = [] then [⟨"CONTENT_TYPE", [[[]]], Req.envContentFields, .optional, none⟩]
    else [⟨"CONTENT_TYPE", [[[]]], Req.envContentFields, .optional, some mediaTypeRegex⟩]
  let env := base ++ fieldEnv ++ lengthEnv ++ typeEnv ++ rackEnv
  let normalized := (groups.filter fun (n, named) =>
    owsFields.contains n ∧ (named.map (·.pattern)).any hasLooseWhitespace).map (·.1)
  let expected := (base ++ fieldEnv ++ lengthEnv).map (·.key)
  let trailerAbsent := (trailerKeys.filter fun k => ¬ expected.contains k).map fun k => (k, Req.trailerNotMerged)
  let hostOverridePats : List Pattern :=
    match s.hostOverride with
    | some a =>
      let dropPort := fun (x : Bytes) =>
        if (ascii ":80").isSuffixOf x || (ascii ":443").isSuffixOf x || (ascii ":").isSuffixOf x
        then hostOnly x else x
      ([a, a.map lower, dropPort a, dropPort (a.map lower)].eraseDups).map ([·])
    | none => []
  let trailerNames := (s.trailers.map fun t => t.name.map lower).eraseDups
  let httpFieldExpects : List HttpFieldExpect :=
    groups.map (fun (n, named) =>
      let pats := combinedFor n (named.map (·.pattern))
      let pats := if owsFields.contains n then
          pats ++ ((pats.filter hasLooseWhitespace).map normalizedPattern).filter (¬ pats.contains ·)
        else pats
      let governing : Option Requirement :=
        (if n.contains 95 then some Req.fieldNameUnderscore else none).orElse
          (fun _ => s.allKeysRequirement) |>.orElse fun _ =>
          if trailerNames.contains n then some Req.trailerNotMerged
          else (named.findSome? (·.governedBy)).orElse fun _ =>
            if named.any (fun f => hasObsText f.value) then some Req.octetParsing else none
      let pats := if n = ascii "host" ∧ s.hostOverride.isSome then hostOverridePats else pats
      let governing := if n = ascii "host" ∧ s.hostOverride.isSome then some Req.targetAbsolute else governing
      let presence : Presence :=
        if governing.any (fun r => r.id = Req.fieldsTooLarge.id ∨ r.id = Req.fieldValueNul.id) then .required
        else if preconditionFields.contains n then .requiredBy Req.preconditionFields
        else if framingFields.contains n then .optional
        else if n = ascii "host" ∧ s.hostOverride.isSome then .optional
        else .recommended Req.envHttpCorrespondence
      ⟨n, pats, governing.getD Req.envHttpFields, presence⟩) ++
    (match s.contentLength with
     | some vs =>
       [⟨ascii "content-length", vs.map ([·]),
         if trailerNames.contains (ascii "content-length") then Req.trailerNotMerged else s.lengthRequirement,
         s.contentLengthPresence⟩]
     | none => [])
  let expectedNames := httpFieldExpects.map (·.name)
  let trailerAbsentHttp := (trailerNames.filter fun n => ¬ expectedNames.contains n).map fun n => (n, Req.trailerNotMerged)
  let httpExpect : HttpExpect :=
    { method := [[s.method]]
      methodRequirement := s.methodRequirement
      protocols := s.protocols.map ([·])
      protocolRequirement := Req.envServerProtocol
      hostOverride := hostOverridePats
      hostOverrideRequirement := Req.targetAbsolute
      fields := httpFieldExpects
      absentFields := trailerAbsentHttp ++ s.forbiddenFields.filter (fun (n, _) => ¬ expectedNames.contains n) }
  { env := env
    absent := [("HTTP_CONTENT_TYPE", Req.envNoHttpContent), ("HTTP_CONTENT_LENGTH", Req.envNoHttpContent)] ++
      (trailerAbsent ++ s.forbiddenKeys.filter (fun (k, _) => ¬ expected.contains k)).filter
        fun (k, _) => k ≠ "HTTP_CONTENT_TYPE" ∧ k ≠ "HTTP_CONTENT_LENGTH"
    httpKeys := expected.filter (·.startsWith "HTTP_")
    http := httpExpect
    body := s.body
    bodyWire := s.bodyWire
    bodyRequirement := s.bodyRequirement
    invokeRequirement := s.invokeRequirement
    after := s.after
    facts := environmentFacts s
    permissions := (if normalized = [] then [] else [Req.whitespaceNormalized]) ++
      (if (s.pathInfo.flatMap pathVariants).eraseDups.length > s.pathInfo.length ∨ (queryVariants s.query).length > 1 ∨
          s.hostOverride.isSome then [Req.uriNormalization] else []) }

/-! ## Interpreting a request head -/

/-- A refusal after which the connection must close, whatever else would
have followed it. -/
def forceClose (c : Requirement) : Outcome → Outcome
  | .reject r resp d (.next _) => .reject r resp d (.close c)
  | .reject r resp d (.stop _) => .reject r resp d (.close c)
  | .choice r d alts => .choice r d (alts.attach.map fun ⟨o, _⟩ => forceClose c o)
  | .discouraged r d o => .discouraged r d (forceClose c o)
  | o => o

/-- Either the request is delivered as it stands, or it is not. -/
inductive Decision where
  | refuse (r : NonAccept)
  | deliver (a : Accept)

/-- A reason the server may decline: a requirement, and the outcomes it
permits besides the one being wrapped. -/
structure Wrapper where
  requirement : Requirement
  detail : String
  alternatives : List Outcome
  /-- Whether delivering goes against the recommendation of `requirement`. -/
  discourageInner : Bool := false

def mayReject (r : Requirement) (response : RejectResponse) (detail : String) (after : After) : Wrapper :=
  ⟨r, detail, [.reject r response detail after], false⟩

/-- What a wrapper leaves of the outcome it wraps. -/
def Wrapper.inner (w : Wrapper) (o : Outcome) : Outcome :=
  if w.discourageInner then .discouraged w.requirement w.detail o else o

/-- Apply wrappers innermost first. -/
def wrapAll (ws : List Wrapper) (inner : Outcome) : Outcome :=
  ws.foldl (fun o w => .choice w.requirement w.detail (w.alternatives ++ [w.inner o])) inner

/-- Permitted `PATH_INFO` values, whether it may be absent, the query, and an
overriding authority, for a target a request may carry. Since the probe
application is mounted at the root (`SCRIPT_NAME` is empty), one of
`SCRIPT_NAME` or `PATH_INFO` must be non-empty, so an absolute-form target
with an empty path must have `PATH_INFO` set to `"/"`. -/
def targetParts : Target → Option (List Bytes × Presence × Bytes × Option Bytes)
  | .origin p q => some ([p], .required, q, none)
  | .absolute a p q _ => some ([p], .required, q, some a)
  | _ => none

/-- Whether `t` is a method-specific request-target form (`authority-form` for
non-`CONNECT` or `asterisk-form` for non-`OPTIONS`, RFC 9110 §7.1). -/
def isMethodSpecificTarget (method : Bytes) : Target → Bool
  | .authority => method != ascii "CONNECT"
  | .asterisk => method != ascii "OPTIONS"
  | _ => false

/-- Decide what a server must do with a request head and the octets after it.
Checks that make a request undeliverable come first; then the body is framed;
then every latitude the standards give the server is recorded as a choice
around the expectations. Offsets in the result count from the end of the
head. -/
def decide (req : Request) (rest : Bytes) : Decision :=
  let line := req.line
  let fs := req.fields
  let hosts := fieldValues fs (ascii "host")
  let target := classifyTarget line.target
  let isOptions := line.method = ascii "OPTIONS"
  let isConnect := line.method = ascii "CONNECT"
  let options := connectionOptions fs
  let framed := frame req rest
  -- Whether the server must close the connection after this request, and why.
  let closeAfter : Option Requirement :=
    match framed with
    | .body _ _ _ _ _ _ (some r) _ => some r
    | _ =>
      if options.contains (ascii "close") then some Req.connectionClose
      else if line.minor = 48 ∧ ¬ options.contains (ascii "keep-alive") then some Req.http10Close
      else none
  -- What may follow a refusal that does not itself require closing.
  let afterRefusal (r : Requirement) : After :=
    -- A refused CONNECT may be followed by tunnel octets a client sent
    -- optimistically; nothing after it may be read as a request (RFC 9931 §8).
    if isConnect then .close Req.connectRejectClose else
    match closeAfter, framed with
    | some c, _ => .close c
    | none, .body _ _ wire _ _ _ _ _ => .next wire
    | none, _ => .stop r
  let parts : Option (List Bytes × Presence × Bytes × Option Bytes) :=
    if isConnect then
      match target with
      | .authority => some ([line.target], .required, [], none)
      | _ => none
    else
      match target with
      | .asterisk => if isOptions then some ([[42]], .required, [], none) else none
      | t => targetParts t
  -- Reasons that let the server decline whatever else is true of the request.
  let simply (r : Requirement) (resp : RejectResponse) (d : String) :
      Requirement × String × (After → List Outcome) :=
    (r, d, fun after => [.reject r resp d after])
  let declines : List (Requirement × String × (After → List Outcome)) :=
    (if fs.any (fun f => f.name.contains 95) then
       [simply Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore"] else []) ++
    (if singletonFields.any (fun n => (fieldValues fs n).length > 1) then
       [simply Req.singletonRepeated .errorOrClose "a field defined to carry a single value is repeated"]
     else []) ++
    (if (((fieldValues fs (ascii "expect")).flatMap members).filter (· ≠ [])).any
          (fun m => m.map lower ≠ ascii "100-continue") then
       [simply Req.expectUnknown (.exactly [Status.expectationFailed]) "an expectation other than 100-continue"] else []) ++
    (if ¬ supportedMethods.contains line.method then
       [(Req.methodUnrecognized, "a method the server need not implement", fun after =>
          advising Req.methodUnrecognized .errorOrClose [Status.notImplemented, Status.methodNotAllowed] Req.methodNotImplemented
            "a method the server need not implement" after)] else []) ++
    (if line.minor ≠ 48 ∧ line.minor ≠ 49 then
       [(Req.versionMinor, "HTTP/1 minor version above 1", fun (after : After) =>
          ([.discouraged Req.versionMinor "refusing an HTTP/1 minor version above 1"
            (.reject Req.versionMinor .errorOrClose "HTTP/1 minor version above 1" after)] : List Outcome))] else []) ++
    (if hosts.any hasEmptyHostValue then
       [simply Req.emptyAuthority .clientError "an empty Host, so the target URI's authority is empty"]
     -- An HTTP/1.0 request may lack Host; with no authority in its target,
     -- the target URI's authority is then empty too (RFC 9112 §3.3).
     else if hosts.isEmpty && line.minor == 48 && (match target with | .origin _ _ | .asterisk => true | _ => false) then
       [simply Req.emptyAuthority .clientError "no Host, so the target URI's authority is empty"] else []) ++
    (if hosts.any isHostWithZoneId ||
        (match target with | .absolute auth _ _ _ => isHostWithZoneId auth | _ => false) then
       [simply Req.hostIpv6ZoneId .status400 "an IPv6 address literal with an RFC 6874 zone identifier"] else []) ++
    (if hosts.any hasHostPortOverflow || (match target with | .absolute a _ _ _ => hasHostPortOverflow a | _ => false) then
       [simply Req.hostInvalid .status400 "a Host port outside the 16-bit TCP port range"] else []) ++
    (if objectionablePath line.target then
       [simply Req.pathInfoRestricted .errorOrClose "a path the server may find objectionable"] else []) ++
    (sizeRefusals req).map (fun (r, resp, d) => simply r resp d)
  -- A required rejection, when the server may also decline for another
  -- reason: either response is permitted.
  let refuse (r : Requirement) (response : RejectResponse) (detail : String) (after : After) : Decision :=
    if declines = [] then .refuse (.reject r response detail after)
    else .refuse (.choice r detail
      (.reject r response detail after :: declines.flatMap (fun (_, _, alts) => alts after)))
  -- A required rejection where particular statuses are recommended.
  let refuseAdvising (r : Requirement) (recommended : List Nat) (advice : Requirement) (detail : String)
      (after : After) (also : List Outcome := []) : Decision :=
    .refuse (.choice r detail
      (advising r .errorOrClose recommended advice detail after ++ also ++
        declines.flatMap (fun (_, _, alts) => alts after)))
  if line.major ≠ 49 then
    .refuse (.choice Req.secVersionMajor "HTTP major version other than 1"
      (advising Req.secVersionMajor .errorOrClose [Status.httpVersionNotSupported] Req.versionMajor "HTTP major version other than 1"
        (.stop Req.secVersionMajor)))
  else if line.target.any isControl then
    refuseAdvising Req.targetControl [Status.badRequest, Status.movedPermanently] Req.targetInvalid "the request-target contains a control octet"
      (afterRefusal Req.targetControl)
  else if hasEmptyHost line.target then
    refuseAdvising Req.uriEmptyHost [Status.badRequest] Req.targetInvalid "an http or https URI with an empty host"
      (afterRefusal Req.uriEmptyHost)
  else
  match parts with
  | none =>
    if isConnect then
      if (stripHierarchicalScheme line.target).isNone ∧ hasBadPort line.target then
        refuse Req.connectPort .errorOrClose "a CONNECT target with an empty or invalid port"
          (afterRefusal Req.connectPort)
      else
        refuseAdvising Req.authorityFormSyntax [Status.badRequest, Status.movedPermanently] Req.targetInvalid
          "CONNECT requires an authority-form request-target (uri-host \":\" port)"
          (afterRefusal Req.authorityFormSyntax)
    else if isOtherSchemeURI line.target then
      -- An absolute-form target whose scheme is neither http nor https and
      -- cannot be parsed into a hierarchical authority + path cannot be
      -- delivered to a Rack application; refuse with a 4xx status.
      refuse Req.pathInfoForm .clientError
        "an absolute-form target whose scheme is neither http nor https" (afterRefusal Req.pathInfoForm)
    else if isMethodSpecificTarget line.method target then
      refuseAdvising Req.methodSpecificTargetForms [Status.badRequest, Status.movedPermanently] Req.targetInvalid
        "authority-form is only for CONNECT and asterisk-form is only for OPTIONS"
        (afterRefusal Req.methodSpecificTargetForms)
    else if line.target.head? = some 47 then
      refuseAdvising Req.originFormSyntax [Status.badRequest, Status.movedPermanently] Req.originFormSyntax
        "the request-target does not match origin-form"
        (afterRefusal Req.originFormSyntax)
    else if line.minor = 48 ∧ (stripHierarchicalScheme line.target).isNone then
      refuseAdvising Req.http10RequestUriOrigin [Status.badRequest, Status.movedPermanently] Req.targetInvalid
        "an HTTP/1.0 Request-URI must be abs_path or absoluteURI"
        (afterRefusal Req.http10RequestUriOrigin)
    else
      refuseAdvising Req.pathInfoForm [Status.badRequest, Status.movedPermanently] Req.targetInvalid "the request-target is not valid for this method"
        (afterRefusal Req.pathInfoForm)
  | some (paths, pathPresence, query, authority) =>
  if hosts.length > 1 then
    refuse Req.hostDuplicate .status400 "more than one Host field line" (afterRefusal Req.hostDuplicate)
  else if line.minor ≠ 48 ∧ hosts.length = 0 then
    refuse Req.hostMissing .status400 "HTTP/1.1 request without a Host field" (afterRefusal Req.hostMissing)
  else if hosts.any (fun h => ¬ isHostValue h) then
    refuse Req.hostInvalid .status400 "the Host value is not a host with an optional port"
      (afterRefusal Req.hostInvalid)
  else
  match framed with
  | .refuse (.reject r response detail after) =>
    refuse r response detail (match closeAfter with | some c => .close c | none => after)
  | .refuse r =>
    match closeAfter, r with
    | some c, .choice q d alts => .refuse (.choice q d (alts.map (forceClose c)))
    | _, r => .refuse r
  | .body content trailers wire contentLength presence framingRejects _ lenient =>
  -- Chunk extensions are present when the chunk-size lines hold more than
  -- the sizes: the wire carries more than content, CRLFs and the last chunk.
  let hasExtensions := contentLength.isSome ∧ hasChunkExtensions rest
  -- Framing alternatives that only grant a latitude: a body delivered
  -- wrongly is still reported under the general rule.
  let permissionOnly (r : Requirement) : Bool :=
    [Req.contentLengthRepeated, Req.sizeLimits, Req.lengthRequired, Req.chunkedParams,
     Req.contentTooLarge, Req.teUnknown].any (·.id = r.id)
  let listHas (n : String) : Bool := ((fieldValues fs (ascii n)).flatMap members).any (· = [])
  let teEmptyElements := listHas "transfer-encoding"
  let teHeaderEmptyElements := (fieldValues fs (ascii "te")).any fun v => v.contains 44 && (members v).any (· = [])
  let emptyListElements := teEmptyElements ∨ listHas "connection" ∨ listHas "expect" ∨ teHeaderEmptyElements
  let noBody := fieldValues fs (ascii "transfer-encoding") = [] ∧ fieldValues fs (ascii "content-length") = []
  let after : After := match closeAfter with
    | some c => .close c
    | none => .next wire
  let key (f : PField) := envKey (f.name.map lower)
  let plain := fs.filter fun f => ¬ f.name.contains 95
  let underscored := fs.filter fun f => f.name.contains 95
  let reserved := ["CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_HOST", "HTTP_TRANSFER_ENCODING"]
  let collides := underscored.any fun u =>
    reserved.contains (key u) ||
      fs.any (fun f => key f = key u ∧ f.name.map lower ≠ u.name.map lower)
  let shape (fields : List PField) : Shape :=
    { method := line.method, pathInfo := paths, pathInfoPresence := pathPresence, query := query,
      protocols :=
        if line.minor = 48 ∨ line.minor = 49 then [ascii "HTTP/1." ++ [line.minor]]
        else [ascii "HTTP/1.1", ascii "HTTP/1." ++ [line.minor]],
      fields := fields, hostOverride := authority, body := content, bodyWire := wire,
      trailers := trailers,
      contentLength := contentLength, contentLengthPresence := presence,
      invokeRequirement :=
        if authority.isSome then Req.targetAbsolute
        else if hasExtensions then Req.chunkExtIgnored
        else if emptyListElements then Req.listEmptyElements
        else if fields.any (fun f => hasObsText f.value) then Req.octetParsing
        else Req.invokeOnce,
      methodRequirement :=
        if supportedMethods.contains line.method then Req.envRequestMethod else Req.methodUnrecognized,
      bodyRequirement :=
        match framingRejects.find? (fun (r, _, _) => ¬ permissionOnly r) with
        | some (r, _, _) => r
        | none =>
          if hasExtensions then Req.chunkExtIgnored
          else if teEmptyElements then Req.listEmptyElements
          else if line.method = ascii "GET" ∧ content ≠ [] then Req.getContentFraming
          else Req.inputBody,
      lengthRequirement :=
        if noBody then Req.contentLengthPresence
        else match framingRejects.find? (fun (r, _, _) => ¬ permissionOnly r ∨ r.id = Req.contentLengthRepeated.id) with
        | some (r, _, _) => r
        | none => Req.envContentFields,
      keyRequirements := underscored.map (fun u => (key u, Req.fieldNameUnderscore)),
      allKeysRequirement :=
        if (sizeRefusals req).any (·.1.id = Req.fieldsTooLarge.id) then some Req.fieldsTooLarge else none,
      after := after,
      forbiddenKeys := if fields.length < fs.length then underscored.map fun u => (key u, Req.fieldNameUnderscore) else [],
      forbiddenFields := if fields.length < fs.length then underscored.map fun u => (u.name.map lower, Req.fieldNameUnderscore) else [] }
  let dropped := Outcome.accept req 0 (expectations (shape plain))
  let underscoreWrappers : List Wrapper :=
    if underscored = [] then []
    else
      [⟨Req.fieldNameUnderscore, "a field name contains an underscore",
        [.reject Req.fieldNameUnderscore .errorOrClose "a field name contains an underscore"
          (afterRefusal Req.fieldNameUnderscore)] ++
          (if collides then [] else [dropped]), false⟩]
  let framingAfter (r : Requirement) : After :=
    if r.id = Req.teAndCl.id ∨ r.id = Req.teHttp10.id then .close Req.teCloseAfter
    else if r.id = Req.contentLengthRepeated.id then .close Req.framingErrorClose
    else afterRefusal r
  let wrappers : List Wrapper :=
    underscoreWrappers ++
    (match lenient with
     | some (r, detail) =>
       if r.id = Req.obsFold.id then
         [⟨Req.secObsFold, detail, [.reject Req.secObsFold .status400 detail
            (if closeAfter.isSome then afterRefusal Req.secObsFold else .stop Req.chunkedMalformed)], true⟩]
       else if r.id = Req.fieldValueNul.id ∨ r.id = Req.fieldValueControl.id then
         [⟨Req.secFieldValueControl, detail, [.reject Req.secFieldValueControl .status400 detail
            (if closeAfter.isSome then afterRefusal Req.secFieldValueControl else .stop Req.chunkedMalformed)], true⟩]
       else []
     | none => []) ++
    framingRejects.map (fun (r, response, detail) =>
      if r.id = Req.chunkedParams.id then
        ⟨r, detail, [.reject r response detail (framingAfter r)], true⟩
      else if r.id = Req.teHttp10.id ∧ fieldValues fs (ascii "content-length") = [] ∧
          (line.method = ascii "POST" ∨ content ≠ []) then
        -- RFC 1945 §§7.2.2 and 8.3 recommend 400 when the server cannot
        -- determine the length. RFC 9112 §6.1 requires closure regardless.
        let advice := if line.method = ascii "POST" then Req.http10PostCl else Req.http10BodyCl
        ⟨r, detail, advising r response [Status.badRequest] advice detail (framingAfter r), false⟩
      else if r.id = Req.teUnknown.id then
        ⟨r, detail, advising r response [Status.notImplemented] r detail (framingAfter r), false⟩
      else mayReject r response detail (framingAfter r)) ++
    (match lenient with
     | some (r, detail) =>
       [⟨r, detail, advising r .errorOrClose [Status.badRequest] Req.malformedClose detail
          (if closeAfter.isSome then afterRefusal r else .stop Req.chunkedMalformed), false⟩]
     | none => []) ++
    (if framingRejects.any (·.1.id = Req.teAndCl.id) then
       [⟨Req.secTeAndCl, "both Transfer-Encoding and Content-Length",
         [.reject Req.secTeAndCl .errorOrClose "both Transfer-Encoding and Content-Length" (.close Req.teCloseAfter)], true⟩]
     else []) ++
    (if hasUserinfo line.target then
       [⟨Req.targetUserinfo, "userinfo in the request-target",
         [.reject Req.targetUserinfo (.exactly [Status.badRequest]) "userinfo in the request-target"
           (afterRefusal Req.targetUserinfo)], true⟩]
     else []) ++
    (let n := line.method.length + line.target.length + 10
     if Policy.limitRequestLineMin < n ∧ n ≤ Policy.limitRequestLine then
       [⟨Req.requestLine8000, "a request line longer than 1024 octets",
         [.discouraged Req.requestLine8000 "refusing a request line of at most 8000 octets"
           (.reject Req.requestLine8000 .errorOrClose "a request line longer than 1024 octets"
             (afterRefusal Req.requestLine8000))], false⟩]
     else []) ++
    (if target matches .asterisk then
       [mayReject Req.optionsAsterisk .anyResponse "OPTIONS in asterisk-form" (afterRefusal Req.optionsAsterisk)]
     else []) ++
    (if (match target with | .absolute _ _ _ _ => isHttpsTarget line.target | _ => false) then
       [mayReject Req.misdirectedHttps .clientError
         "an https target URI over an unsecured connection" (afterRefusal Req.misdirectedHttps)]
     else []) ++
    (if (match target with | .absolute _ _ _ _ => (stripScheme line.target).isNone | _ => false) then
       [mayReject Req.pathInfoForm .clientError
         "an absolute-form target whose scheme is neither http nor https" (afterRefusal Req.pathInfoForm)]
     else []) ++
    (if line.minor == 48 && (match target with | .absolute _ _ _ _ => true | _ => false) then
       [mayReject Req.http10RequestUriOrigin .status400
         "an HTTP/1.0 request to an origin server with an absoluteURI Request-URI"
         (afterRefusal Req.http10RequestUriOrigin)]
     else []) ++
    (if line.method = ascii "GET" ∧ content ≠ [] then
       [mayReject Req.getContentFraming .errorOrClose
         "a GET request carrying framed content" (.close Req.getContentFraming)]
     else []) ++
    (if line.minor = 48 ∧ noBody then
       if line.method = ascii "POST" then
         [⟨Req.http10PostCl, "HTTP/1.0 POST without Content-Length",
           advising Req.http10PostCl .errorOrClose [Status.badRequest, Status.lengthRequired] Req.http10PostCl
             "HTTP/1.0 POST without Content-Length" (afterRefusal Req.http10PostCl), true⟩]
       else if rest ≠ [] ∧ ¬ options.contains (ascii "keep-alive") ∧
           line.method ≠ ascii "GET" ∧ line.method ≠ ascii "HEAD" then
         [⟨Req.http10BodyCl, "HTTP/1.0 request with entity body and no Content-Length",
           advising Req.http10BodyCl .errorOrClose [Status.badRequest, Status.lengthRequired] Req.http10BodyCl
             "HTTP/1.0 request with entity body and no Content-Length" (afterRefusal Req.http10BodyCl), true⟩]
       else []
     else []) ++
    (if line.method = ascii "TRACE" then
       if fieldValues fs (ascii "transfer-encoding") = [] ∧ content = [] then
         [mayReject Req.traceLoopback (.exactly [Status.ok]) "TRACE handled by the server" (afterRefusal Req.traceLoopback)]
       else
         [mayReject Req.traceLoopback .status400 "a TRACE request with content" (afterRefusal Req.traceLoopback)]
     else []) ++
    (declines.filter fun (q, _, _) => q.id ≠ Req.fieldNameUnderscore.id).map
      (fun (r, detail, alts) => ⟨r, detail, alts (afterRefusal r), false⟩)
  let expect := expectations (shape (if collides then plain else fs))
  match wrappers.reverse with
  | [] => .deliver expect
  | last :: earlier =>
    .refuse (.choice last.requirement last.detail
      (last.alternatives ++ [last.inner (wrapAll earlier.reverse (.accept req 0 expect))]))

/-- Strip a fragment and percent-encode every octet an origin-form target may
not contain: the correction RFC 9112 §3.2 advises against making silently. -/
def autocorrect (t : Bytes) : Bytes :=
  go (t.takeWhile (· != 35))
where
  hexUpper (n : Nat) : Byte := UInt8.ofNat (if n < 10 then 48 + n else 55 + n)
  encode (b : Byte) : Bytes := [37, hexUpper (b.toNat / 16), hexUpper (b.toNat % 16)]
  go : Bytes → Bytes
    | [] => []
    | 37 :: h1 :: h2 :: rest =>
      if isHex h1 && isHex h2 then 37 :: h1 :: h2 :: go rest else encode 37 ++ go (h1 :: h2 :: rest)
    | b :: rest =>
      if (isPcharByte b && b != 37) || b == 47 || b == 63 then b :: go rest else encode b ++ go rest

/-- The path ends before any query or fragment, even on a malformed target,
when it begins with `/` (matching Rack::Lint's `REQUEST_PATH_ORIGIN_FORM`). -/
def originalPath (target : Bytes) : Option Bytes :=
  let tail :=
    if target.head? = some 47 then target
    else match stripHierarchicalScheme target with
      | some rest => rest.dropWhile (fun b => b != 47 && b != 63 && b != 35)
      | none => []
  let path := (tail.takeWhile (· != 35)).takeWhile (· != 63)
  if path.head? = some 47 then some path else none

/-- The query ends before any fragment, even on a malformed target. -/
def originalQuery (target : Bytes) : Bytes :=
  ((target.takeWhile (· != 35)).dropWhile (· != 63)).drop 1

/-- Rack::Lint checks origin-form `PATH_INFO` as starting with `/` without `#`,
and requires `QUERY_STRING` to be present. When a server processes a malformed
target instead of refusing or redirecting, the application may receive the
original path (without any fragment) and query bytes as well as the encoded forms. -/
def recoverTarget (path : Option Bytes) (query : Bytes) (e : EnvExpect) : EnvExpect :=
  let extras : List Pattern :=
    if e.key = "PATH_INFO" then
      match path with
      | some p => (pathVariants p).map ([·])
      | none => []
    else if e.key = "QUERY_STRING" then
      [[query]]
    else []
  let added := extras.filter (fun pat => ¬ e.permitted.contains pat)
  { e with
    requirement := if e.key = "PATH_INFO" then Req.pathInfoForm else e.requirement
    permitted := added ++ e.permitted }

def Outcome.relabelTarget (path : Option Bytes) (query : Bytes) : Outcome → Outcome
  | .accept r n a => .accept r n { a with env := a.env.map (recoverTarget path query) }
  | .choice r d alts => .choice r d (alts.attach.map fun ⟨o, _⟩ => Outcome.relabelTarget path query o)
  | .discouraged r d o => .discouraged r d (Outcome.relabelTarget path query o)
  | o => o

/-- Autocorrect an origin-form or hierarchical absolute-form target by stripping
any fragment and percent-encoding disallowed octets in the path and query
(RFC 9112 §3.2). -/
def autocorrectTarget (t : Bytes) : Bytes :=
  if t.head? = some 47 then
    autocorrect t
  else
    match stripHierarchicalScheme t with
    | some rest =>
      let schemePrefix := t.take (t.length - rest.length)
      let authority := rest.takeWhile (fun b => b != 47 && b != 63 && b != 35)
      let tail := rest.dropWhile (fun b => b != 47 && b != 63 && b != 35)
      schemePrefix ++ authority ++ autocorrect tail
    | none => t

/-- `decide`, and where an origin-form or hierarchical absolute-form target is
invalid only for octets it should have encoded or a fragment it should not carry,
also model delivery with either the original (fragment-stripped) or corrected
path and query. RFC 9112 §3.2 recommends a 400 or 301 instead. -/
def decideCorrecting (req : Request) (rest : Bytes) : Decision :=
  let line := req.line
  let corrected := autocorrectTarget line.target
  match decide req rest with
  | .refuse (.choice r d alts) =>
    if (r.id = Req.pathInfoForm.id ∨ r.id = Req.originFormSyntax.id) ∧ line.method ≠ ascii "CONNECT" ∧
        (line.target.head? = some 47 ∨ (stripHierarchicalScheme line.target).isSome) ∧
        corrected ≠ line.target then
      let req' := { req with line := { line with target := corrected } }
      match decide req' rest with
      | .deliver a =>
        .refuse (.choice r d (alts ++
          [.discouraged Req.targetInvalid "processing an invalid request-target without a redirect"
            (Outcome.relabelTarget (originalPath line.target) (originalQuery line.target) (.accept req' 0 a))]))
      | .refuse (.choice r' d' alts') =>
        .refuse (.choice r d (alts ++
          [.discouraged Req.targetInvalid "processing an invalid request-target without a redirect"
            (Outcome.relabelTarget (originalPath line.target) (originalQuery line.target) (.choice r' d' alts'))]))
      | _ => .refuse (.choice r d alts)
    else .refuse (.choice r d alts)
  | other => other

/-- Give every delivery inside an outcome its head length, and make every
offset count from the start of the request. -/
def withHeadLength (n : Nat) : Outcome → Outcome
  | .accept r _ a => .accept r n { a with after := a.after.shift n }
  | .reject q resp d af => .reject q resp d (af.shift n)
  | .choice r d alts => .choice r d (alts.attach.map fun ⟨o, _⟩ => withHeadLength n o)
  | .discouraged r d o => .discouraged r d (withHeadLength n o)
  | o => o

def NonAccept.withHeadLength (n : Nat) : NonAccept → NonAccept
  | .reject q resp d af => .reject q resp d (af.shift n)
  | .choice r d alts => .choice r d (alts.map (Rack.withHeadLength n))
  | r => r

/-- The outcome for a request head occupying `n` octets, followed by `rest`. -/
def interpret (req : Request) (n : Nat) (rest : Bytes) : Outcome :=
  match decideCorrecting req rest with
  | .refuse r => (r.withHeadLength n).toOutcome
  | .deliver a => .accept req n { a with after := a.after.shift n }

/-! ## Lenient parsing

Where strict parsing fails, RFC 9112 often lets a recipient continue anyway.
The functions below parse as leniently as the RFCs permit and record every
deviation, so that the outcome can be a choice between rejecting and
proceeding. -/

inductive Deviation where
  | bareLF | bareCRRequestLine | bareCR | leadingEmptyLine | requestLineWhitespace | whitespaceBeforeFields
  | obsFold | nul | control
  deriving DecidableEq

def Deviation.requirement : Deviation → Requirement
  | .bareLF | .bareCRRequestLine | .bareCR => Req.lineTerminator
  | .leadingEmptyLine => Req.leadingEmptyLine
  | .requestLineWhitespace => Req.requestLineWhitespace
  | .whitespaceBeforeFields => Req.whitespaceBeforeFields
  | .obsFold => Req.obsFold
  | .nul => Req.fieldValueNul
  | .control => Req.fieldValueControl

def Deviation.describe : Deviation → String
  | .bareLF => "an LF without CR"
  | .bareCRRequestLine | .bareCR => "a CR without LF"
  | .leadingEmptyLine => "an empty line before the request line"
  | .requestLineWhitespace => "a request line that differs from the grammar only in whitespace"
  | .whitespaceBeforeFields => "whitespace between the request line and the first field"
  | .obsFold => "line folding"
  | .nul => "a NUL octet in a field value"
  | .control => "a control octet in a field value"

/-- Split a head into lines, tolerating bare `CR` (read as `SP`) and bare `LF`
(read as a terminator if `lfTerminates`, otherwise as `SP`), and skipping
empty lines before the first line. `none` means the head is not complete. -/
def lenientScan (lfTerminates : Bool) (lines : List Bytes) (cur : Bytes) (devs : List Deviation) :
    Bytes → Option (List Bytes × Bytes × List Deviation)
  | [] => none
  | b :: bs =>
    if b = 13 then
      match bs with
      | [] => none
      | c :: rest =>
        if c = 10 then
          if cur = [] then
            if lines = [] then lenientScan lfTerminates [] [] (devs ++ [.leadingEmptyLine]) rest
            else some (lines.reverse, rest, devs)
          else lenientScan lfTerminates (cur.reverse :: lines) [] devs rest
        else lenientScan lfTerminates lines (32 :: cur)
          (devs ++ [if lines = [] then .bareCRRequestLine else .bareCR]) (c :: rest)
    else if b = 10 then
      if lfTerminates then
        if cur = [] then
          if lines = [] then lenientScan lfTerminates [] [] (devs ++ [.bareLF, .leadingEmptyLine]) bs
          else some (lines.reverse, bs, devs ++ [.bareLF])
        else lenientScan lfTerminates (cur.reverse :: lines) [] (devs ++ [.bareLF]) bs
      else lenientScan lfTerminates lines (32 :: cur) (devs ++ [.bareLF]) bs
    else lenientScan lfTerminates lines (b :: cur) devs bs
termination_by input => input.length

def isLenientSpace (b : Byte) : Bool := b == 32 || b == 9 || b == 11 || b == 12

/-- Split on runs of whitespace, ignoring leading and trailing whitespace. -/
def words (l : Bytes) : List Bytes :=
  let step (acc : List Bytes × Bytes) (b : Byte) : List Bytes × Bytes :=
    if isLenientSpace b then
      (if acc.2 = [] then acc.1 else acc.1 ++ [acc.2], [])
    else (acc.1, acc.2 ++ [b])
  let (ws, cur) := l.foldl step ([], [])
  if cur = [] then ws else ws ++ [cur]

/-- `HTTP-version = %s"HTTP" "/" DIGIT "." DIGIT` (RFC 9112 §2.3). -/
def isHttpVersion : Bytes → Bool
  | [72, 84, 84, 80, 47, mj, 46, mn] => isDigit mj && isDigit mn
  | _ => false

/-- Whether a line that failed `lenientRequestLine` has three whitespace-delimited
words with a valid method token and an invalid `HTTP-version` (RFC 9112 §2.3). -/
def isBadHttpVersionLine (l : Bytes) : Bool :=
  match words l with
  | [m, _, v] => m ≠ [] && m.all isTchar && !isHttpVersion v
  | _ => false

/-- A request line, strictly or on whitespace-delimited word boundaries
(RFC 9112 §3). -/
def lenientRequestLine (l : Bytes) : Option (RequestLine × List Deviation) :=
  match parseRequestLine l with
  | some rl => some (rl, [])
  | none =>
    match words l with
    | [m, t, [72, 84, 84, 80, 47, mj, 46, mn]] =>
      if m ≠ [] ∧ m.all isTchar ∧ isDigit mj ∧ isDigit mn then
        some (⟨m, t, mj, mn⟩, [.requestLineWhitespace])
      else none
    | _ => none

/-- Replace NUL with `SP` and note control octets (RFC 9110 §5.5). -/
def cleanValue (v : Bytes) : Bytes × List Deviation :=
  (v.map (fun b => if b = 0 then 32 else b),
   (if v.contains 0 then [.nul] else []) ++
   (if v.any (fun b => (b < 32 && b != 9 && b != 0) || b == 127) then [.control] else []))

/-- Field lines with their folded continuation lines and whether a NUL was
replaced, most recent first. -/
abbrev Folded := List (Bytes × List Bytes × Bool)

def lenientFields : List Bytes → Folded → List Deviation → Except NonAccept (Folded × List Deviation)
  | [], acc, devs => .ok (acc, devs)
  | l :: ls, acc, devs =>
    if (l.head?.map isOWS).getD false then
      let (piece, d) := cleanValue l
      match acc with
      | [] => lenientFields ls [] (devs ++ [.whitespaceBeforeFields])
      | (name, pieces, nul) :: earlier =>
        lenientFields ls ((name, pieces ++ [piece], nul || l.contains 0) :: earlier)
          (devs ++ [.obsFold] ++ d)
    else
      let name := l.takeWhile isTchar
      match l.dropWhile isTchar with
      | [] => .error (.choice Req.fieldLineSyntax "a field line has no colon" (advising Req.fieldLineSyntax .errorOrClose [Status.badRequest] Req.malformedClose "a field line has no colon" (.stop Req.malformedClose)))
      | c :: r =>
        if name = [] then
          .error (.choice Req.fieldLineSyntax "a field line has an empty or invalid field name" (advising Req.fieldLineSyntax .errorOrClose [Status.badRequest] Req.malformedClose "a field line has an empty or invalid field name" (.stop Req.malformedClose)))
        else if c = 58 then
          let (piece, d) := cleanValue r
          lenientFields ls ((name, [piece], r.contains 0) :: acc) (devs ++ d)
        else if isOWS c && ((c :: r).dropWhile isOWS).head? = some 58 then
          .error (.reject Req.fieldWsBeforeColon .status400 "whitespace between a field name and the colon" (.stop Req.malformedClose))
        else .error (.choice Req.fieldLineSyntax "a field line has an invalid field name" (advising Req.fieldLineSyntax .errorOrClose [Status.badRequest] Req.malformedClose "a field line has an invalid field name" (.stop Req.malformedClose)))

def foldedField (f : Bytes × List Bytes × Bool) : PField :=
  let pieces := (f.2.1.map trimOWS).filter (· ≠ [])
  let pattern := if pieces = [] then [[]] else pieces
  ⟨f.1, joinWith [32] pattern, pattern,
    if f.2.1.length > 1 then some Req.obsFold
    else if f.2.2 then some Req.fieldValueNul else none⟩

inductive Lenient where
  | fail (r : NonAccept)
  | incomplete
  | ok (req : Request) (n : Nat) (rest : Bytes) (devs : List Deviation)

def lenient (lfTerminates : Bool) (bs : Bytes) : Lenient :=
  match lenientScan lfTerminates [] [] [] bs with
  | none => .incomplete
  | some ([], _, _) => .incomplete
  | some (first :: ls, rest, d₁) =>
    match lenientRequestLine first with
    | none =>
      let rule := if isBadHttpVersionLine first then Req.versionSyntax else Req.requestLineSyntax
      let detail :=
        if isBadHttpVersionLine first then "HTTP-version does not match HTTP/DIGIT.DIGIT"
        else "the first line is not a request line"
      .fail (.choice rule detail
        (advising rule .errorOrClose [Status.badRequest] Req.malformedClose detail
          (.stop Req.malformedClose)))
    | some (rl, d₂) =>
      match lenientFields ls [] [] with
      | .error r => .fail r
      | .ok (folded, d₃) =>
        .ok ⟨rl, folded.reverse.map foldedField⟩ (bs.length - rest.length) rest (d₁ ++ d₂ ++ d₃)

/-- One empty line, and no more, before the first line (RFC 9112 §2.2 asks a
server to ignore at least one). -/
def singleLeadingEmptyLine : Bytes → Bool
  | 13 :: 10 :: c :: _ => c != 13 && c != 10
  | 10 :: c :: _ => c != 13 && c != 10
  | _ => false

/-- The outcome for input that is not strictly a request head. -/
def lenientOutcome (bs : Bytes) : Outcome :=
  match lenient true bs with
  | .fail r => r.toOutcome
  | .incomplete => .incomplete Req.incompleteHead
  | .ok req n rest devs =>
    let primary := ((devs.find? fun d => d.requirement.level == .must).orElse fun _ => devs.head?).getD .control
    let response : RejectResponse :=
      if devs.all (· == .obsFold) then .status400 else .errorOrClose
    -- An LF that is not taken as a terminator must be rejected or read as SP.
    let asSpace : List Outcome :=
      if devs.contains .bareLF then
        match lenient false bs with
        | .ok req' n' rest' _ => [interpret req' n' rest']
        | .incomplete => [.incomplete Req.incompleteHead]
        | .fail _ => []
      else []
    -- An invalid request line is answered with 400 or a 301 redirect to the
    -- target properly encoded (RFC 9112 §3.2); other malformed heads with 400
    -- (RFC 9112 §2.2).
    let recommended : List Nat := if devs.all (· == .requestLineWhitespace) then [Status.badRequest, Status.movedPermanently] else [Status.badRequest]
    let rejections : List Outcome :=
      match response with
      | .status400 => [.reject primary.requirement response primary.describe (.stop Req.malformedClose)]
      | _ => advising primary.requirement .errorOrClose recommended Req.malformedClose primary.describe
               (.stop Req.malformedClose)
    -- RFC 1945 asks HTTP/1.0 servers to be tolerant of whitespace in the
    -- request line.
    let rejections :=
      if req.line.minor = 48 ∧ devs.all (· == .requestLineWhitespace) then
        rejections.map (.discouraged Req.tolerant10 "rejecting an HTTP/1.0 request line for its whitespace")
      else if devs.all (· == .leadingEmptyLine) ∧ singleLeadingEmptyLine bs then
        rejections.map (.discouraged Req.leadingEmptyLine "rejecting a request after one empty line")
      else rejections
    -- A request with Transfer-Encoding and Content-Length, or an HTTP/1.0
    -- request with Transfer-Encoding, must be followed by a close however it
    -- is answered (RFC 9112 §6.1), a refusal for another reason included.
    let named (n : String) := req.fields.any (·.name.map lower = ascii n)
    let rejections :=
      if named "transfer-encoding" ∧ (named "content-length" ∨ req.line.minor = 48) then
        rejections.map (forceClose Req.teCloseAfter)
      else rejections
    let wrapSecDelivery (o : Outcome) : Outcome :=
      let o := if devs.contains .obsFold then
        .discouraged Req.secObsFold "delivering a request with obsolete line folding" o else o
      if devs.contains .nul ∨ devs.contains .control ∨ devs.contains .bareCR then
        .discouraged Req.secFieldValueControl "delivering a request with a NUL, bare CR, or control octet in a field value" o
      else o
    .choice primary.requirement primary.describe (rejections ++ ([interpret req n rest] ++ asSpace).map wrapSecDelivery)

/-- Whether the first line of `bs` is complete and is not a request line even
by the lenient reading RFC 9112 §3 permits. -/
def firstLineInvalid (bs : Bytes) : Bool :=
  let skipped := bs.dropWhile (fun b => b == 13 || b == 10)
  let line := skipped.takeWhile (fun b => b != 13 && b != 10)
  line ≠ [] && line.length < skipped.length && (lenientRequestLine line).isNone

/-- Apply `f` to every delivery in `o`. -/
def mapAccepts (f : Accept → Accept) : Outcome → Outcome
  | .accept q n a => .accept q n (f a)
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => mapAccepts f o)
  | .discouraged q d o => .discouraged q d (mapAccepts f o)
  | o => o

def Outcome.reuseOffsets : Outcome → List Nat
  | .accept _ _ a => match a.after with | .next k => [k] | _ => []
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => o.reuseOffsets
  | .discouraged _ _ o => o.reuseOffsets
  | _ => []

def Accept.closeOnConflict (a : Accept) : Accept :=
  match a.after with
  | .next _ => { a with after := .close Req.secFramingAgreement }
  | _ => a

def Outcome.requireAgreement (o : Outcome) : Outcome :=
  let offsets := o.reuseOffsets
  if offsets.all (· == offsets.headD 0) then o else mapAccepts Accept.closeOnConflict o

/-- The outcome a server is held to, given the syntactic verdict on `bs`. -/
def ofParse (p : Parse) (bs : Bytes) : Outcome :=
  match p with
  | .incomplete => .incomplete (if firstLineInvalid bs then Req.requestLineSyntax else Req.incompleteHead)
  | .invalid _ => (lenientOutcome bs).requireAgreement
  | .head h consumed => interpret (Request.ofHead h) consumed (bs.drop consumed)

/-- The executable oracle: the outcome a server is held to for a byte stream. -/
def judge (bs : Bytes) : Outcome := ofParse (parseHead bs) bs

/-- The outcome a server is held to after receiving the given fragments. -/
def judgeChunks (chunks : List Bytes) : Outcome := ofParse (receive chunks) chunks.flatten

end RackProof.Rack
