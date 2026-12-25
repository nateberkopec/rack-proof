import RackProof.Rack.Interpret

/-!
# Connections and responses

`judge` decides one request. A connection can carry several: pipelined, or
sent after the previous response. This module

* fills in what each response must look like, given what the application
  returns (`respond`), and
* applies `judge` to every request a connection may carry (`judgeConnection`):
  after each permitted outcome that lets the connection continue, the rest of
  the input is judged again from where that outcome says the next request
  starts.

Different alternatives of one outcome may frame the request differently, so a
connection is a tree: each continuation is keyed by the offset at which the
next request starts.

Machine-checked properties of these definitions (connection progress, terminal
outcomes, cross-request rules, and response header consistency) live in
`RackProof.Proofs.Invariants`, `RackProof.Proofs.CrossRequest`, and
`RackProof.Proofs.Response`.
-/

namespace RackProof.Rack

open RackProof RackProof.HTTP RackProof.Standards

/-- What kind of body the application returns (Rack SPEC, The Body), or how
it takes over the connection instead (Hijacking). -/
inductive BodyKind where
  | array | enumerable | enumerableNoClose | echoInput | echoInputNoClose | eachAndCall | eachAndCallNoClose
  | streaming | streamingNoClose | toPath | toPathRaises
  | hijackFull | hijackFullRaises | hijackPartial | hijackPartialNil | hijackPartialRaises
  /-- The application hijacks the connection of a client that offers an
  upgrade, writes a 101 response itself, reads as many octets as its body is
  long, and writes back what it read. -/
  | hijackFullEcho
  /-- The application answers a client that offers an upgrade with 101 and a
  partial hijack whose callable reads and writes back likewise. -/
  | hijackPartialEcho
  /-- An Enumerable Body that yields part of its content, waits until the
  client has received it (or a time limit passes), and yields the rest. -/
  | gated
  /-- A Streaming Body that writes and flushes part of its content, waits
  likewise, and writes the rest. -/
  | gatedStream
  /-- An Enumerable Body whose `each` yields its content and then raises. -/
  | eachRaises
  /-- A Streaming Body whose `call` writes its content and then raises. -/
  | callRaises
  /-- An Enumerable Body whose `each` yields its full content and whose `close` raises. -/
  | closeRaises
  /-- The application calls `rack.early_hints` and then raises before returning a response. -/
  | earlyHintsRaises
  /-- A `rack.response_finished` callback raises after the response is sent. -/
  | responseFinishedRaises
  /-- A Streaming Body for an upgraded protocol (`rack.protocol`) whose `call` raises after 101. -/
  | protocolUpgradeRaises
  /-- An Enumerable Body that goes on yielding for longer than a client that
  abandons the response waits. -/
  | endless
  /-- A Streaming Body for an upgraded protocol that reads from the stream
  and echoes back. -/
  | protocolEcho
  /-- A Streaming Body for a WebSocket upgrade that computes the RFC 6455
  handshake accept key and echoes a framed text message. -/
  | websocketEcho
  deriving DecidableEq

/-- How the probe application exercises `rack.input` (Rack SPEC, The Input Stream). -/
inductive InputMode where
  | read | readLength | gets | each | close
  /-- Reads the first octets of `rack.input` and signals the client before
  reading the rest, to verify the server does not buffer the entire request
  body before invoking the application. -/
  | gatedRead
  deriving DecidableEq

/-- The response the application returns to every request of a scenario. The
default is the probe application's own response: status 200, a JSON body
reporting what it observed. -/
structure ResponseSpec where
  status : Nat := Status.ok
  /-- Field lines with lowercased names. -/
  headers : List (Bytes × Bytes) := [(ascii "content-type", ascii "application/json")]
  /-- Whether the application reads the request body before answering. -/
  readsBody : Bool := true
  bodyKind : BodyKind := .array
  /-- The application appends callables to rack.response_finished. -/
  responseFinished : Bool := false
  /-- The application raises a RuntimeError before returning a response. -/
  raiseError : Bool := false
  /-- The application exercises `puts`, `write`, and `flush` on `rack.errors`. -/
  writeErrors : Bool := false
  /-- How the application reads or closes `rack.input`. -/
  inputMode : InputMode := .read
  /-- Early hints the application passes to `rack.early_hints`, one list of
  `(lowercased name, value)` pairs per call. -/
  earlyHints : List (List (Bytes × Bytes)) := []
  /-- The protocol the application asks to switch to with a rack.protocol
  response header, when the environment offers it. -/
  protocol : Option Bytes := none
  /-- The length of the body the application returns, when given. -/
  bodyLength : Option Nat := none
  /-- After its calls to `rack.early_hints` the application waits, before it
  returns, until the client has received a 103 (or a time limit passes). -/
  gateHints : Bool := false
  /-- The application returns an early final response without reading the
  request body while the client holds back the rest of it. -/
  earlyResponse : Bool := false

/-- A field the application returns that cannot be written as a field line:
its name is not a token, or its value contains CR, LF or NUL. -/
def invalidField (f : Bytes × Bytes) : Bool :=
  f.1.isEmpty || !f.1.all isTchar || f.2.any fun b => b == 13 || b == 10 || b == 0

/-- The fields of the application's response that cannot be written. -/
def ResponseSpec.invalidFields (spec : ResponseSpec) : List (Bytes × Bytes) :=
  spec.headers.filter invalidField

/-- A `content-length` field whose value is not a decimal number. -/
def invalidContentLength (f : Bytes × Bytes) : Bool :=
  f.1 = ascii "content-length" && (decimal? f.2).isNone

/-- The `content-length` fields of the application's response whose values are not decimal numbers. -/
def ResponseSpec.invalidContentLengths (spec : ResponseSpec) : List (Bytes × Bytes) :=
  spec.headers.filter invalidContentLength

/-- The application's status is not a three-digit status code of at least 100. -/
def ResponseSpec.invalidStatus (spec : ResponseSpec) : Bool :=
  spec.status < Status.validMin || spec.status > Status.validMax

/-- Whether the body is an Array, whose size is known before the head is
sent. -/
def ResponseSpec.bodyKnown (spec : ResponseSpec) : Bool := spec.bodyKind = .array

/-- Whether the body raises an exception once it has produced its content. -/
def ResponseSpec.bodyRaises (spec : ResponseSpec) : Bool :=
  spec.bodyKind = .eachRaises || spec.bodyKind = .callRaises || spec.bodyKind = .closeRaises ||
    spec.bodyKind = .earlyHintsRaises

/-- The length the application declares with a single valid content-length
field, and the length of the body it returns, when the two differ. -/
def ResponseSpec.lengthMismatch (spec : ResponseSpec) : Option (Nat × Nat) :=
  match (spec.headers.filter (·.1 = ascii "content-length")).map (·.2), spec.bodyLength with
  | [v], some actual =>
    match decimal? v with
    | some declared => if declared = actual then none else some (declared, actual)
    | none => none
  | _, _ => none

/-- Statuses whose responses never carry content (RFC 9112 §6.3). -/
def isNoContentStatus (s : Nat) : Bool := s < Status.successMin || s == Status.noContent || s == Status.notModified

/-- Fields of the application's response a server may remove or replace: the
hop-by-hop fields, those its `connection` field names (RFC 3875 §6.3.4),
and unrecognised `x-cgi-` fields (RFC 3875 §6.3.5). -/
def removableFields (spec : ResponseSpec) : List Bytes :=
  ["connection", "proxy-connection", "keep-alive", "te", "transfer-encoding", "upgrade"].map ascii ++
    ((spec.headers.filter (·.1 = ascii "connection")).flatMap fun (_, v) => (members v).map (·.map lower))

def removable (spec : ResponseSpec) (name : Bytes) : Bool :=
  (removableFields spec).contains name || (ascii "x-cgi-").isPrefixOf name ||
    -- Headers starting rack. are for the server and must not be sent at all.
    (ascii "rack.").isPrefixOf name

/-- What the response to `req` must look like when the application answers
with `spec`, and the connection continues as `after` says. -/
def responseFor (spec : ResponseSpec) (req : Request) (after : After) : ResponseExpect :=
  let isHead := req.line.method = ascii "HEAD"
  let is10 := req.line.minor = 48
  let tunnel := req.line.method = ascii "CONNECT" ∧ Status.successMin ≤ spec.status ∧ spec.status < Status.redirectMin
  let forbidden :=
    (if is10 then [(ascii "transfer-encoding", Req.noChunkedTo10)] else []) ++
    (if req.line.method = ascii "CONNECT" ∧ Status.successMin ≤ spec.status ∧ spec.status < Status.redirectMin then
       [(ascii "content-length", Req.connectResponse), (ascii "transfer-encoding", Req.connectResponse)]
     else []) ++
    (if spec.status < Status.successMin || spec.status == Status.noContent then
       [(ascii "content-length", Req.noContentStatus), (ascii "transfer-encoding", Req.noContentStatus)]
     else [])
  -- A field that cannot be written, is forbidden on this response, is a
  -- malformed Content-Length, is a Content-Length alongside Transfer-Encoding,
  -- or is a Content-Length on 205 or 304 is not expected: a server leaves it
  -- out or replaces it (RFC 9110 §15.4.5 only mandates Content-Location, Date,
  -- ETag, Vary, Cache-Control, and Expires on 304, and advises against other
  -- representation metadata).
  let hasAppTe := spec.headers.any (·.1 = ascii "transfer-encoding")
  let kept := spec.headers.filter fun f =>
    ¬ removable spec f.1 ∧ ¬ invalidField f ∧ ¬ invalidContentLength f ∧
      ¬ (hasAppTe && f.1 == ascii "content-length") ∧
      ¬ (isHead && spec.lengthMismatch.isSome && f.1 == ascii "content-length") ∧
      ¬ ((spec.status == Status.resetContent || spec.status == Status.notModified) && f.1 == ascii "content-length") ∧
      ¬ forbidden.any (·.1 = f.1)
  let joinable := ((kept.map (·.1)).eraseDups).filter fun n =>
    n ≠ ascii "set-cookie" ∧ (kept.filter (·.1 = n)).length > 1
  let hints := spec.earlyHints.map fun hs => hs.filter fun (n, _) => ¬ (ascii "rack.").isPrefixOf n
  { status := spec.status
    content := if tunnel then .tunnel else if isHead || isNoContentStatus spec.status || spec.status == Status.resetContent then .none else .application
    contentRequirement :=
      if isHead then Req.headNoContent
      else if isNoContentStatus spec.status then Req.noContentStatus
      else if spec.status == Status.resetContent then Req.resp205NoContent
      else Req.responseDelivered
    headers := kept
    joinableHeaders := joinable
    multiHeaderRequirement := if joinable ≠ [] then some Req.responseArrayHeaders else none
    earlyHints := hints
    earlyHintsRequirement := if hints ≠ [] then some Req.earlyHintsPayload else none
    forbidden := forbidden
    lengthOfApplicationBody :=
      if isHead ∧ ¬ isNoContentStatus spec.status ∧ spec.status ≠ Status.resetContent ∧
          spec.lengthMismatch.isNone then some Req.headContentLength else none
    headersRequirement :=
      if spec.status = Status.notModified then Req.resp304Fields
      else if spec.status = Status.partialContent then Req.resp206Fields
      else Req.responseDelivered
    noInterim := if is10 then some Req.noInterimTo10 else none
    announceClose :=
      match after with
      | .close r => if r.id = Req.connectionClose.id then some Req.connectionCloseAnnounced else none
      | _ => none }

/-- Number of lines `IO#gets` (default record separator `\n`) reads from `bs`. -/
def lineCount : Bytes → Nat
  | [] => 0
  | bs => go bs 0
where
  go : Bytes → Nat → Nat
    | [], n => n
    | [10], n => n + 1
    | 10 :: rest, n => go rest (n + 1)
    | [_], n => n + 1
    | _ :: rest, n => go rest n

/-- What the probe application reports about exercising `rack.input` beyond
reading the whole body. -/
def inputFacts (spec : ResponseSpec) (body : Bytes) (bodyWire : Nat) : List EnvExpect :=
  let bodyPres : Presence := if body = [] then .optional else .required
  match spec.inputMode with
  | .read => []
  | .readLength =>
    [⟨"rack.input.read_length", [[ascii "ok"]], Req.inputRead, bodyPres, none⟩,
     ⟨"rack.input.read_buffer", [[ascii "ok"]], Req.inputRead, bodyPres, none⟩]
  | .gets =>
    [⟨"rack.input.gets", [[ascii s!"ok:{lineCount body}"]], Req.inputGets, bodyPres, none⟩]
  | .each =>
    [⟨"rack.input.each", [[ascii "ok"]], Req.inputEach, bodyPres, none⟩]
  | .close =>
    [⟨"rack.input.close", [[ascii "ok"]], Req.inputClose, if bodyWire > 0 then .required else .optional, none⟩]
  | .gatedRead =>
    [⟨"input.gate", [[ascii "streamed"]], Req.requestStreamingNotBuffered, bodyPres, none⟩]

/-- What the probe application reports about how the server used its body,
`rack.response_finished`, and `rack.errors`. -/
def bodyFacts (spec : ResponseSpec) (req : Request) : List EnvExpect :=
  let calls (r : Requirement) (regex : String) : EnvExpect := ⟨"body.calls", [], r, .optional, some regex⟩
  let closed : EnvExpect := ⟨"body.calls", [], Req.bodyClosed, .required, some "close"⟩
  let notAfterClose := calls Req.bodyNotConsumedAfterClose "\\A(?!.*close.*(?:each|call))"
  let tunnel := req.line.method = ascii "CONNECT" ∧ Status.successMin ≤ spec.status ∧ spec.status < Status.redirectMin
  let noContent := req.line.method = ascii "HEAD" ∨ isNoContentStatus spec.status ∨
    spec.status = Status.resetContent ∨ tunnel
  let maySkipBody := noContent ∨ spec.invalidContentLengths ≠ [] ∨ spec.invalidFields ≠ []
  let eachCalls := if maySkipBody then "\\A(?:each,)?close(?:,close)*\\z" else "\\Aeach(?:,close)+\\z"
  let eachNoCloseCalls := if maySkipBody then "\\A(?:each)?\\z" else "\\Aeach\\z"
  let streamNoCloseCalls := if maySkipBody then "\\A(?!.*call.*call)" else "\\Acall(?:,close)*\\z"
  let streamCalls := if maySkipBody then "\\A(?:call,)?close(?:,close)*\\z" else "\\Acall(?:,close)+\\z"
  (match spec.bodyKind with
   | .enumerable | .gated | .echoInput => [closed, calls Req.bodyEachOnce eachCalls, notAfterClose]
   | .enumerableNoClose | .echoInputNoClose => [calls Req.bodyEachOnce eachNoCloseCalls]
   | .eachAndCallNoClose => [calls Req.bodyEachPreferred eachNoCloseCalls]
   | .streamingNoClose =>
     [calls Req.streamingBodyCall streamNoCloseCalls, calls Req.streamingBodyNoClose "\\A(?!.*close)",
      ⟨"call.args", [[ascii "1"]], Req.streamingBodyCall, .optional, none⟩,
      ⟨"stream.responds", [[ascii "<<,close,close_read,close_write,closed?,flush,read,write"]],
        Req.streamingBodyStream, .optional, none⟩]
   | .eachAndCall => [closed, calls Req.bodyEachPreferred eachCalls, notAfterClose]
   | .streaming | .gatedStream =>
     [closed, calls Req.streamingBodyCall streamCalls, notAfterClose,
      ⟨"call.args", [[ascii "1"]], Req.streamingBodyCall, .optional, none⟩,
      ⟨"stream.responds", [[ascii "<<,close,close_read,close_write,closed?,flush,read,write"]],
        Req.streamingBodyStream, .optional, none⟩]
   | .toPath =>
     [closed, ⟨"body.calls", [], Req.bodyToPath, .required, some "close"⟩, notAfterClose]
   | .toPathRaises => if spec.raiseError then [] else
     [closed, ⟨"body.calls", [], Req.bodyToPath, .required, some "close"⟩, notAfterClose]
   -- A body that raises is still consumed once at most and closed.
   | .eachRaises => if spec.raiseError then [] else [closed, calls Req.bodyEachOnce "\\A(?:each,)?close(?:,close)*\\z", notAfterClose]
   | .closeRaises => if spec.raiseError then [] else [closed, calls Req.bodyEachOnce eachCalls, notAfterClose]
   | .callRaises => if spec.raiseError then [] else
     [closed, calls Req.streamingBodyCall "\\A(?:call,)?close(?:,close)*\\z", notAfterClose,
      ⟨"call.args", [[ascii "1"]], Req.streamingBodyCall, .optional, none⟩,
      ⟨"stream.responds", [[ascii "<<,close,close_read,close_write,closed?,flush,read,write"]],
        Req.streamingBodyStream, .optional, none⟩]
   | .endless =>
     -- The client leaves while the body is still yielding: the server must
     -- not run it to its end, and must still close it.
     [closed, calls Req.bodyEachOnce "\\Aeach(?:,close)+\\z", notAfterClose,
      ⟨"body.exhausted", [[ascii "false"]], Req.secClientAbortStopsBody, .required, none⟩]
   | .hijackPartial | .hijackPartialRaises | .hijackPartialEcho =>
     -- Partial hijack must ignore the body part of the response tuple and not iterate it.
     [calls Req.partialHijack "\\A(?!.*each)"]
   | _ => []) ++
  (if spec.responseFinished || spec.bodyKind = .responseFinishedRaises then
     if spec.bodyKind = .responseFinishedRaises && !spec.raiseError then
       [⟨"response_finished.calls", [[ascii "2"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.args", [[ascii "4,4"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.error", [[ascii "nil,nil"], [ascii "nil,exception"]], Req.responseFinished,
          .optional, none⟩,
        ⟨"response_finished.order", [[ascii "second,first"]], Req.responseFinishedOrder, .optional, none⟩]
     else if spec.bodyKind = .endless then
       -- The response was not sent in full: the error may be nil or an exception.
       [⟨"response_finished.calls", [[ascii "2"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.args", [[ascii "4,4"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.error", [[ascii "nil,nil"], [ascii "exception,exception"]], Req.responseFinished,
          .optional, none⟩,
        ⟨"response_finished.order", [[ascii "second,first"]], Req.responseFinishedOrder, .optional, none⟩]
     -- An error in the body is an error while generating the response too.
     else if spec.raiseError || spec.bodyRaises then
       [⟨"response_finished.calls", [[ascii "2"]], Req.responseFinishedError, .optional, none⟩,
        ⟨"response_finished.args", [[ascii "4,4"]], Req.responseFinishedError, .optional, none⟩,
        ⟨"response_finished.error", [[ascii "exception,exception"]], Req.responseFinishedError, .optional, none⟩,
        ⟨"response_finished.order", [[ascii "second,first"]], Req.responseFinishedOrder, .optional, none⟩]
     else
       [⟨"response_finished.calls", [[ascii "2"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.args", [[ascii "4,4"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.error", [[ascii "nil,nil"]], Req.responseFinished, .optional, none⟩,
        ⟨"response_finished.order", [[ascii "second,first"]], Req.responseFinishedOrder, .optional, none⟩]
   else []) ++
  (if spec.writeErrors then
     [⟨"rack.errors.write", [[ascii "ok"]], Req.errorsWritable, .required, none⟩]
   else [])

/-- What the probe application reports about waiting, with output produced
and more to come, for the client to receive what it has produced. The
application reports "released" when the client received it and "timeout"
when the wait ran out, which is what a server that holds output back until
more is produced causes. A response without content has nothing to wait
for. An HTTP/1.0 client is left out: a server may have to collect the whole
body to give it a Content-Length, and is sent no 103. A server need not
offer `rack.early_hints`. -/
def gateFacts (spec : ResponseSpec) (req : Request) : List EnvExpect :=
  let tunnel := req.line.method = ascii "CONNECT" ∧ Status.successMin ≤ spec.status ∧ spec.status < Status.redirectMin
  let noContent := req.line.method = ascii "HEAD" ∨ isNoContentStatus spec.status ∨ tunnel ∨
    spec.bodyLength = some 0
  if spec.raiseError ∨ req.line.minor ≠ 49 then [] else
  (if (spec.bodyKind = .gated ∨ spec.bodyKind = .gatedStream) ∧ ¬ noContent then
     [⟨"body.gate", [[ascii "released"]], Req.streamingNotBuffered, .required, none⟩]
   else []) ++
  (if spec.gateHints ∧ spec.earlyHints ≠ [] then
     [⟨"early_hints.gate", [[ascii "released"]], Req.streamingNotBuffered, .optional, none⟩]
   else [])

/-- What a delivery looks like when the body raises and the server had already
sent the head. Content it has started stays cut short, and the connection is
closed. A response without content need not consume the body at all, and then
nothing fails. -/
def afterHead (base : Accept) : Accept :=
  match base.response.content with
  | .application =>
    { base with
      response := { base.response with
        content := .cutShort
        contentRequirement := Req.secBodyErrorNotCompleted }
      responseRequirement := Req.secBodyErrorNotCompleted
      after := match base.after with
        | .stop q => .stop q
        | _ => .close Req.secBodyErrorNotCompleted }
  | _ =>
    { base with
      facts := base.facts.map fun e =>
        if e.key = "response_finished.error" then
          { e with permitted := [[ascii "nil,nil"], [ascii "exception,exception"]] }
        else e }

/-- The application's content-length is not the length of its body (Security
Policy §20): the client must not be left to misframe what follows on the
connection. `base` is the delivery as it would be were the length right.
The server answers with a 5xx of its own; or corrects the framing and sends
the whole body; or keeps the declared length, and then sends exactly that
many octets of a longer body, or fewer octets than declared (all of a
shorter body) before closing the connection with the response incomplete. `none` when the lengths agree, or
the response carries no content of the application's. -/
def lengthMismatched (spec : ResponseSpec) (r : Request) (n : Nat) (base : Accept) : Option Outcome :=
  match spec.lengthMismatch with
  | some (declared, actual) =>
    if r.line.method = ascii "HEAD" ∨ r.line.method = ascii "CONNECT" ∨ spec.raiseError ∨
        isNoContentStatus spec.status ∨ spec.status = Status.resetContent ∨ spec.protocol.isSome ∨
        spec.bodyKind = .hijackFull ∨ spec.bodyKind = .hijackFullRaises ∨
        spec.bodyKind = .hijackPartial ∨ spec.bodyKind = .hijackPartialNil ∨
        spec.bodyKind = .hijackPartialRaises ∨ spec.bodyKind = .hijackFullEcho ∨
        spec.bodyKind = .hijackPartialEcho ∨ spec.bodyKind = .earlyHintsRaises ∨
        spec.bodyKind = .eachRaises ∨ spec.bodyKind = .callRaises then none
    else
      let rule := Req.secResponseLengthMismatch
      let withoutLength := base.response.headers.filter (·.1 ≠ ascii "content-length")
      let refused : Accept := { base with
        response := { base.response with
          status := Status.internalServerError
          content := .serverError
          contentRequirement := rule
          headers := []
          joinableHeaders := []
          multiHeaderRequirement := none
          earlyHints := []
          earlyHintsRequirement := none
          forbidden := []
          lengthOfApplicationBody := none
          expectContinue := none
          expectContinueCloseAnnounced := none }
        responseRequirement := rule }
      let corrected : Accept := { base with
        response := { base.response with headers := withoutLength, contentRequirement := rule }
        responseRequirement := rule }
      let asDeclared : Accept :=
        if declared < actual then
          { base with
            response := { base.response with contentPrefix := some declared, contentRequirement := rule }
            responseRequirement := rule }
        else
          { base with
            response := { base.response with content := .cutShort, contentRequirement := rule }
            responseRequirement := rule
            after := .close rule }
      -- A server that finds the body too long once the head is sent can
      -- still stop before the declared length and close.
      let abandoned : Accept := { base with
        response := { base.response with
          content := .cutShort, contentPrefix := some declared, contentRequirement := rule }
        responseRequirement := rule
        after := .close rule }
      some (.choice rule "the application's content-length is not the length of its body"
        ([.accept r n asDeclared] ++ (if declared < actual then [.accept r n abandoned] else []) ++
          [.accept r n corrected, .accept r n refused]))
  | none => none

/-- A CONNECT request is never a length mismatch: its 2xx response carries no
content, and any other closes the connection. -/
theorem lengthMismatched_connect (spec : ResponseSpec) (r : Request) (n : Nat) (base : Accept)
    (h : r.line.method = ascii "CONNECT") : lengthMismatched spec r n base = none := by
  unfold lengthMismatched
  split
  · simp [h]
  · rfl

/-- The delivery `a` answered by the server with a 5xx of its own, because
the application's response cannot be written; `r` is the requirement that
forbids writing it. Whether the server counts this as an error of the
application's is left open, so no error argument is expected of
`rack.response_finished`. -/
def refusedResponse (r : Requirement) (a : Accept) : Accept :=
  { a with
    response := { a.response with
      status := Status.internalServerError
      content := .serverError
      contentRequirement := r
      headers := []
      joinableHeaders := []
      multiHeaderRequirement := none
      earlyHints := []
      earlyHintsRequirement := none
      forbidden := []
      lengthOfApplicationBody := none }
    responseRequirement := r
    facts := a.facts.filter (·.key ≠ "response_finished.error") }

/-- Whether a body kind performs a full connection hijack (taking over the raw
socket before the server writes any HTTP status line). -/
def BodyKind.isFullHijack : BodyKind → Bool
  | .hijackFull | .hijackFullRaises | .hijackFullEcho => true
  | _ => false

/-- An informational 1xx status other than 101 (Switching Protocols): cannot
stand alone as a final HTTP response (RFC 9110 §15, §15.2). -/
def isNonFinal1xx (s : Nat) : Bool :=
  Status.infoMin ≤ s && s < Status.successMin && s != Status.switchingProtocols

/-- Outcome when the application returns 101 (Switching Protocols) without a
protocol upgrade or partial hijack. On HTTP/1.1 with an Upgrade offer the
server may refuse with 5xx or emit 101 and stop; on HTTP/1.0 or with no
Upgrade offer the server must refuse with 5xx. -/
def switchingOutcome (r : Request) (n : Nat) (base : Accept) (offered : List Bytes) : Outcome :=
  if r.line.minor = 49 ∧ offered ≠ [] then
    .choice Req.noContentStatus "the application returns 101 (Switching Protocols) without hijacking or rack.protocol"
      [.accept r n (refusedResponse Req.noContentStatus base),
       .accept r n { base with after := .stop Req.noContentStatus }]
  else
    let req := if r.line.minor = 48 then Req.upgradeIgnored10 else Req.upgradeOnlyOffered
    .accept r n (refusedResponse req base)

/-- What a server may do with a response of the application's that cannot be
written. An invalid status is answered with a 5xx; an invalid field is
answered with a 5xx, or the response is delivered without the field as given
(`responseFor` does not expect it, and `judgeWritten` checks that nothing of
it reached the client). -/
def writable (spec : ResponseSpec) (r : Request) (n : Nat) (a : Accept) : Outcome :=
  if spec.raiseError then .accept r n a
  else if spec.status < Status.validMin then .accept r n (refusedResponse Req.responseStatusInteger a)
  else if spec.status > Status.validMax then .accept r n (refusedResponse Req.secResponseStatusInvalid a)
  else if spec.invalidFields ≠ [] then
    .choice Req.secResponseFieldInjection "the application returns a field that cannot be written as a field line"
      [.accept r n a, .accept r n (refusedResponse Req.secResponseFieldInjection a)]
  else if spec.status = Status.resetContent ∧ (spec.bodyLength.any (· > 0) ∨
      spec.headers.any (fun (nm, v) => nm = ascii "content-length" ∧ v ≠ ascii "0")) then
    .choice Req.resp205NoContent "the application returns content or a non-zero Content-Length for a 205 (Reset Content) response"
      [.accept r n a, .accept r n (refusedResponse Req.resp205NoContent a)]
  else if spec.invalidContentLengths ≠ [] then
    .choice Req.respSyntax "the application returns a Content-Length that is not a decimal number"
      [.accept r n a, .accept r n (refusedResponse Req.respSyntax a)]
  else .accept r n a

/-- Outcome of delivering a response once `base` is constructed and
`lengthMismatched` did not short-circuit. -/
def respondBody (spec : ResponseSpec) (r : Request) (n : Nat) (base : Accept) : Outcome :=
  let fact (key value : String) (req : Requirement) : EnvExpect := ⟨key, [[ascii value]], req, .required, none⟩
  if ¬ spec.raiseError ∧ isNonFinal1xx spec.status ∧ ¬ spec.bodyKind.isFullHijack then
    let req := if r.line.minor = 48 then Req.noInterimTo10 else Req.respStatusRange
    .accept r n (refusedResponse req base)
  else
  let offered := (upgradeProtocols r.fields).map (·.map lower)
  -- The body raises once it has produced its content. A server that has
  -- not sent the head yet answers 5xx. One that has cannot take the head
  -- back: it leaves the response incomplete and closes, so that the client
  -- can tell the response failed (RFC 9112 §6.3). To an HTTP/1.0 request,
  -- or wherever else the content is delimited by the close alone, the
  -- start of the content followed by the close is all a server can do.
  let failed : Accept := { base with
    response := { responseFor spec r base.after with
      status := Status.internalServerError
      content := .serverError
      contentRequirement := Req.secBodyErrorNotCompleted
      -- The error response is the server's own, with its own length.
      lengthOfApplicationBody := none
      forbidden := []
      headers := []
      joinableHeaders := []
      multiHeaderRequirement := none
      earlyHints := []
      earlyHintsRequirement := none }
    responseRequirement := Req.secBodyErrorNotCompleted }
  match spec.bodyKind, spec.protocol with
  | .eachRaises, _ | .callRaises, _ =>
    if spec.raiseError then .accept r n base
    else if spec.status = Status.switchingProtocols then
      switchingOutcome r n base offered
    else
      .choice Req.secBodyErrorNotCompleted "the application's body raises an exception"
        [.accept r n (afterHead base), .accept r n failed]
  | .closeRaises, _ =>
    if spec.raiseError then .accept r n base
    else if spec.status = Status.switchingProtocols then
      switchingOutcome r n base offered
    else
      .choice Req.secBodyErrorNotCompleted "the application's body raises in close after the response is sent"
        [.accept r n base,
         .accept r n { base with after := match base.after with
           | .next _ => .close Req.secBodyErrorNotCompleted
           | other => other },
         .accept r n failed]
  | .toPathRaises, _ =>
    if spec.raiseError then .accept r n base
    else
      let setErr (v : String) (req : Requirement) (a : Accept) : Accept :=
        { a with facts := a.facts.map fun e =>
            if e.key = "response_finished.error" then
              { e with permitted := [[ascii v]], requirement := req }
            else e }
      .choice Req.secBodyErrorNotCompleted "the application's body raises in to_path"
        [.accept r n (setErr "exception,exception" Req.responseFinishedError failed),
         .accept r n (setErr "exception,exception" Req.responseFinishedError (afterHead base)),
         .accept r n (setErr "nil,nil" Req.responseFinished base)]
  | .earlyHintsRaises, _ =>
    if spec.raiseError then .accept r n base
    else
      .choice Req.secBodyErrorNotCompleted "the application raises after calling rack.early_hints"
        [.accept r n failed,
         .accept r n (afterHead base)]
  | .responseFinishedRaises, _ =>
    if spec.raiseError then .accept r n base
    else
      .choice Req.secBodyErrorNotCompleted "a rack.response_finished callback raises after the response is sent"
        [.accept r n base,
         .accept r n { base with after := match base.after with
           | .next _ => .close Req.secBodyErrorNotCompleted
           | other => other }]
  | .hijackFull, _ =>
    -- Hijacking is optional: a server that does not offer it serves the
    -- application's fallback response.
    .choice Req.fullHijack "the application hijacks the connection"
      [.accept r n { base with
         facts := base.facts ++ [fact "hijack" "full" Req.fullHijack, fact "hijack.io" "true" Req.fullHijack]
         response := { base.response with content := .verbatim, contentRequirement := Req.fullHijack }
         responseRequirement := Req.fullHijack
         after := .stop Req.fullHijack },
       .accept r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.fullHijack] }]
  | .hijackFullRaises, _ =>
    -- Full hijack followed by the application raising: once hijacked, the server
    -- must write nothing of its own (no trailing 500) on the connection.
    -- A server that does not offer hijack handles the raised exception with 5xx.
    .choice Req.fullHijack "the application hijacks the connection and then raises"
      [.accept r n { base with
         facts := base.facts ++ [fact "hijack" "full" Req.fullHijack, fact "hijack.io" "true" Req.fullHijack]
         response := { base.response with content := .verbatim, contentRequirement := Req.fullHijack }
         responseRequirement := Req.fullHijack
         after := .stop Req.fullHijack },
       .accept r n { failed with facts := failed.facts ++ [fact "hijack" "unsupported" Req.fullHijack] }]
  | .hijackPartial, _ | .hijackPartialNil, _ =>
    if ¬ spec.raiseError ∧ spec.status = Status.switchingProtocols then
      if r.line.minor = 49 ∧ offered ≠ [] then
        .choice Req.partialHijack "the application hijacks the connection with 101 (Switching Protocols)"
          [.accept r n { base with
             facts := base.facts ++
               [fact "hijack" "partial" Req.partialHijack,
                fact "hijack.stream.responds" "<<,close,close_read,close_write,closed?,flush,read,write" Req.partialHijack]
             response := { base.response with content := .tunnel, contentRequirement := Req.partialHijack }
             responseRequirement := Req.partialHijack
             after := .stop Req.partialHijack },
           switchingOutcome r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.partialHijack] } offered]
      else
        switchingOutcome r n base offered
    else
      let refuseAlts : List Outcome :=
        if spec.invalidContentLengths ≠ [] then [.accept r n (refusedResponse Req.respSyntax base)]
        else if spec.status = Status.resetContent ∧ (spec.bodyLength.any (· > 0) ∨
            spec.headers.any (fun (nm, v) => nm = ascii "content-length" ∧ v ≠ ascii "0")) then
          [.accept r n (refusedResponse Req.resp205NoContent base)]
        else []
      .choice Req.partialHijack "the application hijacks the connection after the head"
        ([.accept r n { base with
           facts := base.facts ++
             [fact "hijack" "partial" Req.partialHijack,
              fact "hijack.stream.responds" "<<,close,close_read,close_write,closed?,flush,read,write" Req.partialHijack]
           response := { base.response with contentRequirement := Req.partialHijack }
           responseRequirement := Req.partialHijack
           after := .stop Req.partialHijack },
         .accept r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.partialHijack] }] ++
         refuseAlts)
  | .hijackPartialRaises, _ =>
    let partialBase : Accept := { base with
      facts := base.facts ++
        [fact "hijack" "partial" Req.partialHijack,
         fact "hijack.stream.responds" "<<,close,close_read,close_write,closed?,flush,read,write" Req.partialHijack] }
    .choice Req.partialHijack "the application's partial hijack callable raises after the head"
      [.accept r n (afterHead partialBase),
       .accept r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.partialHijack] }]
  | .hijackFullEcho, _ =>
    -- The application takes over only for a client that offers an upgrade;
    -- it reports "unsupported" otherwise, as when the server has no hijack.
    .choice Req.fullHijack "the application hijacks the connection and talks both ways"
      [.accept r n { base with
         facts := base.facts ++ [fact "hijack" "full" Req.fullHijack, fact "hijack.io" "true" Req.fullHijack,
           fact "hijack.echo" "ok" Req.fullHijackRead]
         response := { base.response with
           status := Status.switchingProtocols
           content := .verbatim
           contentRequirement := Req.fullHijack }
         responseRequirement := Req.fullHijack
         after := .stop Req.fullHijack },
       .accept r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.fullHijack] }]
  | .hijackPartialEcho, _ =>
    .choice Req.partialHijack "the application switches protocols with a partial hijack and talks both ways"
      [.accept r n { base with
         facts := base.facts ++
           [fact "hijack" "partial" Req.partialHijack,
            fact "hijack.stream.responds" "<<,close,close_read,close_write,closed?,flush,read,write" Req.partialHijack,
            fact "hijack.echo" "ok" Req.partialHijackBidirectional]
         response := { base.response with
           status := Status.switchingProtocols
           content := .tunnel
           contentRequirement := Req.partialHijackBidirectional }
         responseRequirement := Req.partialHijack
         after := .stop Req.partialHijack },
       .accept r n { base with facts := base.facts ++ [fact "hijack" "unsupported" Req.partialHijack] }]
  | _, some p =>
    let fallback (b : Accept) : Outcome :=
      if ¬ spec.raiseError ∧ spec.status = Status.switchingProtocols then switchingOutcome r n b offered
      else writable spec r n b
    if r.line.minor = 49 ∧ offered.contains (p.map lower) then
      let isEcho := spec.bodyKind = .protocolEcho || spec.bodyKind = .websocketEcho
      let isUpgradeRaises := spec.bodyKind = .protocolUpgradeRaises
      let echoFacts := if isEcho then [fact "protocol.echo" "ok" Req.protocolUpgrade] else []
      let closeFact : List EnvExpect :=
        if isUpgradeRaises then [⟨"body.calls", [], Req.bodyClosed, .required, some "close"⟩] else []
      let upgradeHeaders := if isEcho then
        base.response.headers ++ [(ascii "upgrade", p)]
      else [(ascii "upgrade", p)]
      let upgradeAfter :=
        if isUpgradeRaises then
          match base.after with
          | .stop q => .stop q
          | _ => .close Req.secBodyErrorNotCompleted
        else .stop Req.protocolUpgrade
      let noSwitchAlts :=
        if isUpgradeRaises then
          [.discouraged Req.protocolUpgrade "answering with the application's status instead of switching"
             (.choice Req.secBodyErrorNotCompleted "the application's upgrade body raises an exception"
               [.accept r n (afterHead { base with facts := base.facts ++ [fact "protocol" "offered" Req.protocolUpgrade] ++ closeFact }),
                .accept r n { failed with facts := failed.facts ++ [fact "protocol" "offered" Req.protocolUpgrade] ++ closeFact }])]
        else
          [.discouraged Req.protocolUpgrade "answering with the application's status instead of switching"
             (fallback { base with facts := base.facts ++ [fact "protocol" "offered" Req.protocolUpgrade] })]
      .choice Req.protocolUpgrade "the application asks to switch protocols"
        ([.accept r n { base with
            facts := base.facts ++ [fact "protocol" "offered" Req.protocolUpgrade] ++ echoFacts ++ closeFact
            response := { base.response with
              status := Status.switchingProtocols
              content := .tunnel
              headers := upgradeHeaders
              headersRequirement := Req.protocolUpgrade
              contentRequirement := Req.protocolUpgrade }
            after := upgradeAfter }] ++ noSwitchAlts ++
         [fallback { base with facts := base.facts ++ [fact "protocol" "not-offered" Req.protocolUpgrade] }])
    else fallback base
  | _, _ =>
    if ¬ spec.raiseError ∧ spec.status = Status.switchingProtocols then
      switchingOutcome r n base offered
    else writable spec r n base

/-- Fill in the response every delivery must produce. An application that does
not read the body observes none. -/
def respond (spec : ResponseSpec) : Outcome → Outcome
  | .accept r n a =>
    -- After a 2xx response to CONNECT the connection is a tunnel: nothing
    -- that follows is a request (RFC 9112 §6.3).
    let isConnect := r.line.method = ascii "CONNECT"
    let tunnel := isConnect ∧ Status.successMin ≤ spec.status ∧ spec.status < Status.redirectMin
    let earlyResp := spec.earlyResponse ∧ r.line.minor = 49 ∧ a.bodyWire > 0
    -- A CONNECT answered otherwise is rejected; nothing after it may be read
    -- as a request (RFC 9931 §8).
    let after := if tunnel then .stop Req.connectResponse
      else if isConnect then .close Req.connectRejectClose else a.after
    let expects := ((fieldValues r.fields (ascii "expect")).flatMap members).map (·.map lower)
    let wantContinue := r.line.minor ≥ 49 ∧ expects.contains (ascii "100-continue") ∧ a.bodyWire > 0
    let resp :=
      if spec.raiseError then
        { responseFor spec r after with
          status := Status.internalServerError
          content := .serverError
          contentRequirement := if spec.responseFinished then Req.responseFinishedError else Req.resp500Fallback
          headers := []
          joinableHeaders := []
          multiHeaderRequirement := none
          earlyHints := []
          earlyHintsRequirement := none
          forbidden := []
          lengthOfApplicationBody := none }
      else
        { responseFor spec r after with
          expectContinue := if wantContinue then some Req.expectContinue else none
          expectContinueCloseAnnounced := if wantContinue then some Req.closeAnnounced else none
          earlyResponse := if earlyResp then some Req.requestStreamingNotBuffered else none
          contentRequirement :=
            if spec.bodyKind = .streaming ∨ spec.bodyKind = .streamingNoClose ∨
                spec.bodyKind = .gatedStream then Req.streamingBodyWrite
            else if spec.bodyKind = .toPath then Req.bodyToPath
            else (responseFor spec r after).contentRequirement }
    let base : Accept := { a with
      response := resp
      responseRequirement := if spec.raiseError ∧ ¬ spec.responseFinished then Req.resp500Fallback else a.responseRequirement
      body := if spec.readsBody then a.body else []
      after := after
      facts := a.facts ++ inputFacts spec a.body a.bodyWire ++ bodyFacts spec r ++ gateFacts spec r }
    match lengthMismatched spec r n base with
    | some o => o
    | none => respondBody spec r n base
  | .choice r d alts => .choice r d (alts.attach.map fun ⟨o, _⟩ => respond spec o)
  | .discouraged r d o => .discouraged r d (respond spec o)
  | o => o

/-- The offsets at which a next request may start, over every alternative. -/
def nextOffsets : Outcome → List Nat
  | .accept _ _ a => match a.after with | .next k => [k] | _ => []
  | .reject _ _ _ (.next k) => [k]
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => nextOffsets o
  | .discouraged _ _ o => nextOffsets o
  | _ => []

/-- The offsets that follow a delivered request whose body was not empty. -/
def offsetsAfterBodies : Outcome → List Nat
  | .accept _ _ a => match a.after with | .next k => if a.bodyWire > 0 then [k] else [] | _ => []
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => offsetsAfterBodies o
  | .discouraged _ _ o => offsetsAfterBodies o
  | _ => []

/-- Report every failure to deliver a request as expected under `r` instead:
a missing or extra delivery, a wrong environment or body, or an invocation
for octets that are not a request. -/
def relabel (r : Requirement) : Outcome → Outcome
  | .accept q n a =>
    .accept q n { a with
      invokeRequirement := r
      bodyRequirement := r
      env := a.env.map fun e => { e with requirement := r } }
  | .incomplete _ => .incomplete r
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => relabel r o)
  | .discouraged q d o => .discouraged q d (relabel r o)
  | o => o

/-- Report a missing, extra or wrong response under the order of pipelined
responses. -/
def inOrder : Outcome → Outcome
  | .accept q n a =>
    .accept q n { a with
      responseRequirement := Req.pipelineOrder
      response := { a.response with
        contentRequirement :=
          if a.response.contentRequirement.id = Req.responseDelivered.id then Req.pipelineOrder
          else a.response.contentRequirement } }
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => inOrder o)
  | .discouraged q d o => .discouraged q d (inOrder o)
  | o => o

/-- The `HTTP_` keys any delivery of `o` expects. -/
def deliveredKeys : Outcome → List String
  | .accept _ _ a => a.httpKeys
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => deliveredKeys o
  | .discouraged _ _ o => deliveredKeys o
  | _ => []

/-- A later request must not see an earlier request's fields (RFC 9110
§3.3): the `HTTP_` keys of earlier requests it does not carry must be absent. -/
def noCarryover (earlier : List String) : Outcome → Outcome
  | .accept q n a =>
    .accept q n { a with
      absent := a.absent ++ ((earlier.filter fun k => ¬ a.httpKeys.contains k ∧
        ¬ a.absent.any (·.1 = k)).map fun k => (k, Req.noCarryover)) }
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => noCarryover earlier o)
  | .discouraged q d o => .discouraged q d (noCarryover earlier o)
  | o => o

/-- Fields a HEAD response may lack although the GET response carries them:
those determined while generating the content (RFC 9110 §9.3.2), and Date. -/
def contentDeterminedFields : List Bytes := ["content-length", "transfer-encoding", "date"].map ascii

/-- The method and target of every request `o` may deliver. -/
def deliveredTargets : Outcome → List (Bytes × Bytes)
  | .accept r _ _ => [(r.line.method, r.line.target)]
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => deliveredTargets o
  | .discouraged _ _ o => deliveredTargets o
  | _ => []

/-- A HEAD for a target an earlier GET on the connection asked for must be
answered with the same fields (RFC 9110 §9.3.2). `gets` are the targets of
earlier GETs with their offsets in the input. -/
def sameFields (gets : List (Bytes × Nat)) : Outcome → Outcome
  | .accept q n a =>
    if q.line.method = ascii "HEAD" then
      match gets.find? (·.1 = q.line.target) with
      | some (_, at_) =>
        .accept q n { a with response := { a.response with
          sameFieldsAs := some (at_, Req.headSameFields, contentDeterminedFields) } }
      | none => .accept q n a
    else .accept q n a
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => sameFields gets o)
  | .discouraged q d o => .discouraged q d (sameFields gets o)
  | o => o

/-- The client abandons the response to an endless body while the body is
still yielding: nothing about the response's completion is checked, and
nothing follows on the connection. -/
def abandon (spec : ResponseSpec) : Outcome → Outcome :=
  if spec.bodyKind = .endless then
    mapAccepts fun a => { a with
      response := { a.response with content := .abandoned, contentRequirement := Req.secClientAbortStopsBody }
      after := .stop Req.secClientAbortStopsBody }
  else id

/-- Fields a 304 must repeat from the 200 to the same request (RFC 9110
§15.4.5), and Date (RFC 9110 §6.6.1). -/
def validatorFields : List Bytes :=
  ["content-location", "date", "etag", "vary", "cache-control", "expires"].map ascii

/-- A 304 to a GET for a target an earlier 200 on the connection answered:
its Content-Length, if any, is that 200's content length (RFC 9110 §8.6),
and it repeats the 200's validator fields (RFC 9110 §15.4.5). -/
def notModified (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat)) : Outcome → Outcome
  | .accept q n a =>
    if spec.status = Status.notModified ∧ q.line.method = ascii "GET" then
      match oks.find? (·.1 = q.line.target) with
      | some (_, at_, len) =>
        .accept q n { a with response := { a.response with
          contentLengthMustBe := len.map (·, Req.resp304ContentLength)
          sameValidatorsAs := some (at_, Req.resp304Fields, validatorFields) } }
      | none => .accept q n a
    else .accept q n a
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => notModified spec oks o)
  | .discouraged q d o => .discouraged q d (notModified spec oks o)
  | o => o

/-- Representation metadata fields beyond the always-required validator set
(RFC 9110 §8, §15.3.7; RFC 1945 §9.3). Content-Length has its own rule, and
Content-Location is in `validatorFields`. -/
def representationFields : List Bytes :=
  ["content-type", "content-encoding", "content-language", "last-modified"].map ascii

/-- Fields a 206 must repeat from an earlier 200 to the same target (RFC 9110
§15.3.7): always `validatorFields`, plus `representationFields` when the
request has no `If-Range` header field. -/
def partialContentFields (q : Request) : List Bytes :=
  if fieldValues q.fields (ascii "if-range") ≠ [] then validatorFields
  else validatorFields ++ representationFields

/-- A 206 to a GET for a target an earlier 200 on the connection answered
repeats the 200's validator fields, and when `If-Range` is absent, its
representation header fields (RFC 9110 §15.3.7). -/
def partialContent (spec : ResponseSpec) (oks : List (Bytes × Nat × Option Nat)) : Outcome → Outcome
  | .accept q n a =>
    if spec.status = Status.partialContent ∧ q.line.method = ascii "GET" then
      match oks.find? (·.1 = q.line.target) with
      | some (_, at_, _) =>
        .accept q n { a with response := { a.response with
          sameValidatorsAs := some (at_, Req.resp206Fields, partialContentFields q) } }
      | none => .accept q n a
    else .accept q n a
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => partialContent spec oks o)
  | .discouraged q d o => .discouraged q d (partialContent spec oks o)
  | o => o

/-- What a connection may carry: the outcome of its first request, and for
each offset at which a next request may start, what follows from there. -/
inductive Conn where
  | node (first : Outcome) (continuations : List (Nat × Conn))

def Conn.first : Conn → Outcome
  | .node o _ => o

/-- Judge every request a connection may carry. Recursion terminates by
`bs.length`, since every continuation offset `k` satisfies `0 < k ≤ bs.length`.
`label`, once set, reports every failure further down the connection under one
requirement. -/
def judgeConnectionGo (specs : List ResponseSpec) (index : Nat) (label : Option Requirement) (later : Bool)
    (earlier : List String) (gets : List (Bytes × Nat)) (oks : List (Bytes × Nat × Option Nat)) (pos : Nat)
    (bs : Bytes) : Conn :=
  let spec := specs.headD {}
  let first := indexed index (partialContent spec oks (notModified spec oks (sameFields gets (noCarryover earlier
    (ordered later (labelled label (abandon spec (respond spec (judgeHere bs)))))))))
  let offsets := (nextOffsets first).eraseDups.filter fun k => 0 < k ∧ k ≤ bs.length
  let unread := if spec.readsBody then [] else offsetsAfterBodies first
  let seen := (earlier ++ deliveredKeys first).eraseDups
  let getTargets := ((deliveredTargets first).filter (·.1 = ascii "GET")).eraseDups.map (·.2)
  let gets' := gets ++ getTargets.map (·, pos)
  let oks' := if spec.status = Status.ok then oks ++ getTargets.map (·, pos, spec.bodyLength) else oks
  -- The application answers the requests on the connection in turn; the
  -- last response it was given answers any further ones.
  let rest := if specs.length > 1 then specs.tail else specs
  .node first (offsets.attach.map fun ⟨k, hk⟩ =>
    -- If the application left a body unread, the server must still find
    -- the next request where the body ends (RFC 9112 §9.3).
    let label' := if unread.contains k then some Req.readBodyOrClose else label
    have hlt : (bs.drop k).length < bs.length := by
      simp only [offsets, List.mem_filter, decide_eq_true_eq] at hk
      simp only [List.length_drop]
      omega
    (k, judgeConnectionGo rest (index + 1) label' true seen gets' oks' (pos + k) (bs.drop k)))
termination_by bs.length
decreasing_by exact hlt
where
  labelled : Option Requirement → Outcome → Outcome
    | some r, o => relabel r o
    | none, o => o
  /-- Once every request has been answered, a further invocation is an extra
  delivery, not a premature one. -/
  judgeHere (bs : Bytes) : Outcome :=
    if bs.isEmpty then .incomplete Req.invokeOnce else judge bs
  /-- A later request's response must come in its turn (RFC 9112 §9.3.2). -/
  ordered : Bool → Outcome → Outcome
    | true, o => inOrder o
    | false, o => o
  indexed (i : Nat) : Outcome → Outcome := mapAccepts fun a => { a with respondIndex := i }

/-- What may follow any response on a connection: a response with the close
option must be the last, and where a further request may follow, a server
that closes instead goes against the recommendation to keep connections
open and should have announced the close. The harness checks these after
every response. -/
structure AfterRules where
  closeOption : Requirement := Req.closeAfterCloseSent
  mayClose : Requirement := Req.persistentConnections
  closeAnnounced : Requirement := Req.closeAnnounced
  nonPersistentClose : Requirement := Req.nonPersistentClose

def afterRules : AfterRules := {}

/-- Rules about a connection as a whole: a client that closes its side is
answered by a close, and a close loses no response to a reset. -/
def clientCloseRule : Requirement := Req.clientCloseHonored
def resetRule : Requirement := Req.lingeringClose

/-- A rule about several connections open at once: each is judged as if it
were alone, and none may show anything of another. The harness reports under
it what one connection's client or application invocations hold of another
connection's request. -/
def isolationRule : Requirement := Req.secConnectionIsolation

/-- Lowercased HTTP field names any delivered outcome of `o` carries. -/
def deliveredHttpFields : Outcome → List Bytes
  | .accept _ _ a => a.http.fields.map (·.name)
  | .choice _ _ alts => alts.attach.flatMap fun ⟨o, _⟩ => deliveredHttpFields o
  | .discouraged _ _ o => deliveredHttpFields o
  | _ => []

/-- A later request on a persistent connection must not see an earlier
request's HTTP header fields (RFC 9110 §3.3). -/
def noCarryoverHttpOutcome (earlier : List Bytes) : Outcome → Outcome
  | .accept q n a =>
    let present := a.http.fields.map (·.name)
    let extra := (earlier.filter fun name =>
      ¬ present.contains name ∧ ¬ a.http.absentFields.any (·.1 = name)).map fun name => (name, Req.noCarryover)
    .accept q n { a with http := { a.http with absentFields := a.http.absentFields ++ extra } }
  | .choice q d alts => .choice q d (alts.attach.map fun ⟨o, _⟩ => noCarryoverHttpOutcome earlier o)
  | .discouraged q d o => .discouraged q d (noCarryoverHttpOutcome earlier o)
  | o => o

/-- Annotate every continuation in a connection tree with HTTP-level field
non-carryover expectations from earlier requests. -/
def withHttpCarryover (earlier : List Bytes) : Conn → Conn
  | .node first conts =>
    let first' := noCarryoverHttpOutcome earlier first
    let seen := (earlier ++ deliveredHttpFields first').eraseDups
    .node first' (conts.attach.map fun ⟨(k, c), hc⟩ =>
      have hlt : sizeOf c < sizeOf (Conn.node first conts) := by
        have h := List.sizeOf_lt_of_mem hc
        simp only [Prod.mk.sizeOf_spec] at h
        simp only [Conn.node.sizeOf_spec]
        omega
      (k, withHttpCarryover seen c))
termination_by c => c
decreasing_by exact hlt

/-- The outcome tree for a connection carrying `bs`. -/
def judgeConnection (specs : List ResponseSpec) (bs : Bytes) : Conn :=
  judgeConnectionGo specs 0 none false [] [] [] 0 bs

end RackProof.Rack
