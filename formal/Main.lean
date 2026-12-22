import Lean.Data.Json
import RackProof

/-!
# `rackproof-oracle`

Serves the Lean oracle over a line-oriented JSON protocol on stdin/stdout.
One JSON object per line in, one per line out. Octet strings are hexadecimal,
so no wire data is ever assumed to be text.

Requests (`"protocol": 1`):

* `{"op":"judge","id":…,"input":"<hex>"}` — judge a byte stream.
* `{"op":"judge","id":…,"chunks":["<hex>",…]}` — judge a fragmented stream.
* Either may carry `"respond": {"status": 204, "headers": [["<hex name>", "<hex value>"]],
  "reads_body": false}`: what the application answers to every request. The
  default is the probe application's own response.

A verdict describes the first request on the connection; `continuations`
holds, for each offset at which a next request may start, the verdict for
what follows.
* `{"op":"check","id":…,"input":"<hex>",…}` — evaluate a recorded connection
  transcript against the oracle's verdict tree. Set `"non_persistent": true`
  only for a server known to lack support for persistent connections.
* `{"op":"requirements"}` — list every requirement the oracle can cite.

This file is input/output plumbing only. It makes no conformance decision.
-/

open Lean RackProof RackProof.HTTP RackProof.Rack

def protocolVersion : Nat := 1

def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def toHex (bs : Bytes) : String :=
  String.ofList (bs.flatMap fun b => [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)])

def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 55)
  else none

def fromHexChars : List Char → Option Bytes
  | [] => some []
  | a :: b :: rest => do
    let hi ← hexVal a
    let lo ← hexVal b
    let tail ← fromHexChars rest
    pure (UInt8.ofNat (hi * 16 + lo) :: tail)
  | _ => none

def fromHex (s : String) : Option Bytes := fromHexChars s.toList

def hex (bs : Bytes) : Json := Json.str (toHex bs)

def requirementJson (r : Requirement) : Json :=
  Json.mkObj [("id", r.id), ("category", r.category.name), ("level", r.level.name),
    ("source", r.source), ("text", r.text),
    ("policy", match r.policy with | some s => Json.str s | none => Json.null),
    ("quotes", Json.arr (r.quotes.map fun q =>
      Json.mkObj [("document", q.document), ("section", q.sec), ("text", q.text)]).toArray)]

def requestJson (r : Request) : Json :=
  Json.mkObj [
    ("method", hex r.line.method),
    ("target", hex r.line.target),
    ("version", Json.str (asciiString (ascii "HTTP/" ++ [r.line.major, 46, r.line.minor]))),
    ("fields", Json.arr (r.fields.map fun f => Json.arr #[hex f.name, hex f.value]).toArray)]

def presenceJson : Presence → List (String × Json)
  | .required => [("presence", "required")]
  | .optional => [("presence", "optional")]
  | .recommended r => [("presence", "recommended"), ("presence_requirement", r.id)]
  | .requiredBy r => [("presence", "required"), ("presence_requirement", r.id)]

def patternJson (p : Pattern) : Json := Json.arr (p.map hex).toArray

/-- What may follow a response on the connection. Whatever the kind, a
response with the close option must be the last (`close_option`); where a
next request may follow, the server may close first, against a
recommendation (`may_close`), and should then have announced it
(`close_announced`). -/
def afterJson : After → Json
  | .next k => Json.mkObj [("kind", "next"), ("offset", toJson k), ("may_close", afterRules.mayClose.id),
      ("close_announced", afterRules.closeAnnounced.id), ("non_persistent_close", afterRules.nonPersistentClose.id),
      ("close_option", afterRules.closeOption.id)]
  | .close r => Json.mkObj [("kind", "close"), ("requirement", r.id), ("close_option", afterRules.closeOption.id)]
  | .stop r => Json.mkObj [("kind", "stop"), ("requirement", r.id), ("close_option", afterRules.closeOption.id)]

def optReq : Option Requirement → Json
  | some r => Json.str r.id
  | none => Json.null

def responseExpectJson (e : ResponseExpect) : Json :=
  Json.mkObj [
    ("status", toJson e.status),
    ("content", match e.content with
      | .none => "none" | .application => "application" | .tunnel => "tunnel"
      | .verbatim => "verbatim" | .serverError => "server_error" | .cutShort => "cut_short"
      | .abandoned => "abandoned"),
    ("content_requirement", e.contentRequirement.id),
    ("headers", Json.arr (e.headers.map fun (n, v) => Json.arr #[hex n, hex v]).toArray),
    ("headers_requirement", e.headersRequirement.id),
    ("joinable_headers", Json.arr (e.joinableHeaders.map hex).toArray),
    ("multi_header_requirement", optReq e.multiHeaderRequirement),
    ("early_hints", Json.arr (e.earlyHints.map fun hs =>
      Json.arr (hs.map fun (n, v) => Json.arr #[hex n, hex v]).toArray).toArray),
    ("early_hints_requirement", optReq e.earlyHintsRequirement),
    ("forbidden", Json.arr (e.forbidden.map fun (n, r) =>
      Json.mkObj [("name", hex n), ("requirement", r.id)]).toArray),
    ("length_of_application_body", optReq e.lengthOfApplicationBody),
    ("no_interim", optReq e.noInterim),
    ("announce_close", optReq e.announceClose),
    ("same_fields_as", match e.sameFieldsAs with
      | some (k, r, except) => Json.mkObj [("offset", toJson k), ("requirement", r.id),
          ("except", Json.arr (except.map fun n => Json.str (asciiString n)).toArray)]
      | none => Json.null),
    ("version_requirement", Req.responseVersion.id),
    ("expect_continue", optReq e.expectContinue),
    ("expect_continue_close_announced", optReq e.expectContinueCloseAnnounced),
    ("content_length_must_be", match e.contentLengthMustBe with
      | some (n, r) => Json.mkObj [("value", toJson n), ("requirement", r.id)]
      | none => Json.null),
    ("same_validators_as", match e.sameValidatorsAs with
      | some (k, r, fields) => Json.mkObj [("offset", toJson k), ("requirement", r.id),
          ("fields", Json.arr (fields.map fun n => Json.str (asciiString n)).toArray)]
      | none => Json.null),
    ("content_prefix", match e.contentPrefix with
      | some n => toJson n
      | none => Json.null),
    ("early_response", optReq e.earlyResponse)]

def envExpectJson (e : EnvExpect) : Json :=
  Json.mkObj (([("key", Json.str e.key),
    ("permitted", Json.arr (e.permitted.map patternJson).toArray),
    ("requirement", Json.str e.requirement.id)] : List (String × Json)) ++ presenceJson e.presence ++
    (match e.regex with | some r => [("regex", Json.str r)] | none => []))

def httpFieldExpectJson (e : HttpFieldExpect) : Json :=
  Json.mkObj (([("name", hex e.name),
    ("permitted", Json.arr (e.permitted.map patternJson).toArray),
    ("requirement", Json.str e.requirement.id)] : List (String × Json)) ++ presenceJson e.presence)

def httpExpectJson (h : HttpExpect) : Json :=
  Json.mkObj [
    ("method", Json.mkObj [
      ("permitted", Json.arr (h.method.map patternJson).toArray),
      ("requirement", Json.str h.methodRequirement.id)]),
    ("protocol", Json.mkObj [
      ("permitted", Json.arr (h.protocols.map patternJson).toArray),
      ("requirement", Json.str h.protocolRequirement.id)]),
    ("host_override", Json.mkObj [
      ("permitted", Json.arr (h.hostOverride.map patternJson).toArray),
      ("requirement", Json.str h.hostOverrideRequirement.id)]),
    ("fields", Json.arr (h.fields.map httpFieldExpectJson).toArray),
    ("absent_fields", Json.arr (h.absentFields.map fun (n, r) =>
      Json.mkObj [("name", hex n), ("requirement", r.id)]).toArray)]

partial def outcomeJson : Outcome → List (String × Json)
  | .incomplete r =>
    ([("verdict", "incomplete"), ("requirement", r.id)] : List (String × Json)) ++
      -- A body that stops short must be followed by a close once the client
      -- has closed its side (RFC 9112 §6.3).
      (if r.id = Req.bodyIncomplete.id then [("close_on_eof", Json.str r.id)] else [])
  | .reject r resp detail after =>
    ([("verdict", "reject"), ("requirement", r.id), ("response", resp.name), ("detail", detail),
     ("after", afterJson after)] : List (String × Json)) ++
    (match resp with
     | .exactly codes => [("statuses", Json.arr (codes.map toJson).toArray)]
     | _ => []) ++
    -- The close the request asked for should be announced (RFC 9112 §9.6).
    (match after with
     | .close c => if c.id = Req.connectionClose.id then [("announce_close", Json.str Req.connectionCloseAnnounced.id)] else []
     | _ => [])
  | .unsupported reason =>
    [("verdict", "unsupported"), ("reason", reason)]
  | .choice r detail alts =>
    [("verdict", "choice"), ("requirement", r.id), ("detail", detail),
     ("alternatives", Json.arr (alts.map fun o => Json.mkObj (outcomeJson o)).toArray)]
  | .discouraged r detail o =>
    [("verdict", "discouraged"), ("requirement", r.id), ("detail", detail),
     ("outcome", Json.mkObj (outcomeJson o))]
  | .accept req headLength a =>
    [("verdict", "accept"), ("consumed", toJson (a.consumed headLength)),
     ("head_length", toJson headLength), ("request", requestJson req),
     ("env", Json.arr (a.env.map envExpectJson).toArray),
     ("facts", Json.arr (a.facts.map envExpectJson).toArray),
     ("absent", Json.arr (a.absent.map fun (k, r) =>
        Json.mkObj [("key", k), ("requirement", r.id)]).toArray),
     ("http_keys", Json.arr (a.httpKeys.map Json.str).toArray),
     ("http_keys_requirement", Req.envHttpCorrespondence.id),
     ("http", httpExpectJson a.http),
     ("body", hex a.body),
     ("body_requirement", a.bodyRequirement.id),
     ("invoke_requirement", a.invokeRequirement.id),
     ("response_requirement", a.responseRequirement.id),
     ("after", afterJson a.after),
     ("response", responseExpectJson a.response),
     ("permissions", Json.arr (a.permissions.map fun r => Json.str r.id).toArray),
     ("respond_index", toJson a.respondIndex)]

partial def connJson : Conn → Json
  | .node o cs =>
    Json.mkObj (outcomeJson o ++
      [("continuations", Json.arr (cs.map fun (k, c) =>
        Json.mkObj [("offset", toJson k), ("next", connJson c)]).toArray)])

/-- Every response is also judged as written, under these requirements. -/
def withRules : Json → Json
  | .obj kvs => Json.mkObj (kvs.toList ++ [("response_rules", Json.arr (responseRules.map fun r => Json.str r.id).toArray),
      ("client_close", clientCloseRule.id), ("reset", resetRule.id), ("isolation", isolationRule.id)])
  | j => j

def errorJson (msg : String) : Json :=
  Json.mkObj [("protocol", toJson protocolVersion), ("error", msg)]

/-- Read one response directive: what the application returns. -/
def specOne (r : Json) : Except String ResponseSpec := do
  let status := (r.getObjValAs? Nat "status").toOption.getD 200
  let readsBody := (r.getObjValAs? Bool "reads_body").toOption.getD true
  let bodyKind : BodyKind :=
    match (r.getObjValAs? String "body_kind").toOption.getD "array" with
    | "enumerable" => .enumerable | "enumerable_no_close" => .enumerableNoClose
    | "echo_input_no_close" => .echoInputNoClose | "each_and_call_no_close" => .eachAndCallNoClose
    | "streaming_no_close" => .streamingNoClose
    | "hijack_full_echo" => .hijackFullEcho | "hijack_partial_echo" => .hijackPartialEcho
    | "echo_input" => .echoInput | "each_and_call" => .eachAndCall | "streaming" => .streaming
    | "gated" => .gated | "gated_stream" => .gatedStream
    | "to_path" => .toPath | "to_path_raises" => .toPathRaises
    | "hijack_full" => .hijackFull | "hijack_full_raises" => .hijackFullRaises
    | "hijack_partial" => .hijackPartial | "hijack_partial_nil" => .hijackPartialNil
    | "hijack_partial_raises" => .hijackPartialRaises
    | "each_raises" => .eachRaises | "call_raises" => .callRaises | "close_raises" => .closeRaises
    | "early_hints_raises" => .earlyHintsRaises | "response_finished_raises" => .responseFinishedRaises
    | "protocol_upgrade_raises" => .protocolUpgradeRaises | "endless" => .endless
    | "protocol_echo" => .protocolEcho | "websocket_echo" => .websocketEcho | _ => .array
  let inputMode : InputMode :=
    match (r.getObjValAs? String "input_mode").toOption.getD "read" with
    | "read_length" => .readLength | "gets" => .gets | "each" => .each | "close" => .close
    | "gated_read" => .gatedRead | _ => .read
  let responseFinished := (r.getObjValAs? Bool "response_finished").toOption.getD false
  let raiseError := (r.getObjValAs? Bool "raise_error").toOption.getD false
  let writeErrors := (r.getObjValAs? Bool "write_errors").toOption.getD false
  let gateHints := (r.getObjValAs? Bool "gate_hints").toOption.getD false
  let earlyResponse := (r.getObjValAs? Bool "early_response").toOption.getD false
  let protocol := ((r.getObjValAs? String "protocol").toOption.bind fromHex)
  let headers ← match r.getObjValAs? (Array (Array String)) "headers" with
    | .ok hs => hs.toList.mapM fun pair =>
      match pair.toList with
      | [n, v] =>
        match fromHex n, fromHex v with
        | some n, some v => .ok (n.map lower, v)
        | _, _ => .error "respond.headers must be hexadecimal"
      | _ => .error "respond.headers entries must be [name, value]"
    | .error _ => .ok []
  let earlyHints ← match r.getObjVal? "early_hints" with
    | .error _ => .ok []
    | .ok .null => .ok []
    | .ok j =>
      match fromJson? (α := Array (Array (Array String))) j with
      | .ok calls => calls.toList.mapM fun fields =>
        fields.toList.mapM fun pair =>
          match pair.toList with
          | [n, v] =>
            match fromHex n, fromHex v with
            | some n, some v => .ok (n.map lower, v)
            | _, _ => .error "respond.early_hints must be hexadecimal"
          | _ => .error "respond.early_hints entries must be [name, value]"
      | .error _ => .error "respond.early_hints must be a list of header lists"
  let bodyLength := ((r.getObjValAs? String "body").toOption.bind fromHex).map (·.length)
  .ok { status := status, headers := headers, readsBody := readsBody, bodyKind := bodyKind,
        responseFinished := responseFinished, raiseError := raiseError, writeErrors := writeErrors,
        inputMode := inputMode, earlyHints := earlyHints, protocol := protocol, bodyLength := bodyLength,
        gateHints := gateHints, earlyResponse := earlyResponse }

/-- Read the optional response directive: one response, or a list the
application gives the requests on the connection in turn. -/
def specOf (req : Json) : Except String (List ResponseSpec) :=
  match req.getObjVal? "respond" with
  | .error _ => .ok [{}]
  | .ok (.arr rs) => rs.toList.mapM specOne
  | .ok r => (specOne r).map ([·])

def violationJson (v : Violation) : Json :=
  Json.mkObj [("requirement", v.requirement.id), ("message", v.message), ("expected", v.expected),
    ("observed", v.observed)]

def findingJson (f : Finding) : Json :=
  Json.mkObj [("requirement", f.requirement.id), ("message", f.message), ("expected", f.expected),
    ("observed", f.observed)]

private def appBodiesOf (req : Json) : List (Option Bytes) :=
  let one (r : Json) : Option Bytes :=
    (r.getObjValAs? String "body").toOption.bind fromHex
  match req.getObjVal? "respond" with
  | .error _ => [none]
  | .ok (.arr rs) => rs.toList.map one
  | .ok r => [one r]

private def parseHexMap (j : Json) : Except String (List (String × Bytes)) :=
  match j with
  | .obj kvs =>
    kvs.toList.mapM fun (k, v) =>
      match v.getStr? with
      | .ok s =>
        match fromHex s with
        | some bs => .ok (k, bs)
        | none => .error s!"non-hex value for key {k}"
      | .error _ => .error s!"value for key {k} must be a hex string"
  | .null => .ok []
  | _ => .error "expected JSON object of hex strings"

private def parseHttpObs (j : Json) : Except String HttpObservation := do
  let optHex (k : String) : Except String (Option Bytes) :=
    match j.getObjVal? k with
    | .error _ | .ok .null => .ok none
    | .ok (.str s) =>
      match fromHex s with
      | some bs => .ok (some bs)
      | none => .error s!"http.{k} must be hexadecimal"
    | .ok _ => .error s!"http.{k} must be a hex string"
  let method ← optHex "method"
  let protocol ← optHex "protocol"
  let host ← optHex "host"
  let fields ← match j.getObjVal? "fields" with
    | .error _ | .ok .null => .ok []
    | .ok (.arr arr) =>
      arr.toList.mapM fun pair =>
        match pair with
        | .arr #[.str nh, .str vh] =>
          match fromHex nh, fromHex vh with
          | some n, some v => .ok (n, v)
          | _, _ => .error "http.fields must be hexadecimal"
        | _ => .error "http.fields entries must be [hex, hex]"
    | .ok _ => .error "http.fields must be an array"
  .ok { method := method, protocol := protocol, host := host, fields := fields }

private def parseObservation (j : Json) : Except String Observation := do
  let rawRecord ← match j.getObjValAs? String "raw" with
    | .ok s =>
      match fromHex s with
      | some bs => .ok bs
      | none => .error "record.raw must be hexadecimal"
    | .error _ => .ok []
  let env ← match j.getObjVal? "env" with
    | .ok ej => parseHexMap ej
    | .error _ => .ok []
  let facts ← match j.getObjVal? "facts" with
    | .ok fj => parseHexMap fj
    | .error _ => .ok []
  let body ← match j.getObjValAs? String "body" with
    | .ok s =>
      match fromHex s with
      | some bs => .ok bs
      | none => .error "record.body must be hexadecimal"
    | .error _ => .ok []
  let http ← match j.getObjVal? "http" with
    | .error _ | .ok .null => .ok none
    | .ok hj => (parseHttpObs hj).map some
  .ok { rawRecord := rawRecord, env := env, facts := facts, body := body, http := http }

private def parseWaits (req : Json) : Except String (List (Nat × Bytes)) :=
  match req.getObjVal? "waits" with
  | .error _ | .ok .null => .ok []
  | .ok (.arr arr) =>
    arr.toList.mapM fun entry =>
      match entry with
      | .arr #[sentJ, valJ] =>
        match sentJ.getNat? with
        | .error _ => .error "wait sent offset must be a natural number"
        | .ok sent =>
          match valJ with
          | .str s =>
            match fromHex s with
            | some bs => .ok (sent, bs)
            | none => .error "wait bytes must be hexadecimal"
          | .bool true => .ok (sent, ascii "HTTP/1.1 100 Continue\r\n\r\n")
          | .bool false => .ok (sent, [])
          | _ => .error "wait value must be a hex string or boolean"
      | _ => .error "waits entries must be [sent, value]"
  | .ok _ => .error "waits must be an array"

private def parseTranscript (req : Json) : Except String Transcript := do
  let raw ← match req.getObjValAs? String "raw" with
    | .ok s =>
      match fromHex s with
      | some bs => .ok bs
      | none => .error "raw must be hexadecimal"
    | .error _ => .ok []
  let waits ← parseWaits req
  let records ← match req.getObjVal? "records" with
    | .error _ | .ok .null => .ok []
    | .ok (.arr arr) => arr.toList.mapM parseObservation
    | .ok _ => .error "records must be an array"
  .ok {
    raw := raw
    closed := (req.getObjValAs? Bool "closed").toOption.getD false
    reset := (req.getObjValAs? Bool "reset").toOption.getD false
    halfClosed := (req.getObjValAs? Bool "half_closed").toOption.getD false
    from_ := (req.getObjValAs? Nat "from").toOption.getD 0
    to_ := (req.getObjValAs? Nat "until").toOption.getD 0
    waits := waits
    records := records
    appBodies := appBodiesOf req
    nonPersistent := (req.getObjValAs? Bool "non_persistent").toOption.getD false
    judgeWritten := (req.getObjValAs? Bool "judge_written").toOption.getD true
  }

/-- The request a response answers, read as the oracle reads requests. -/
def requestOf (bs : Bytes) : Option Request :=
  match parseHead bs with
  | .head h _ => some (Request.ofHead h)
  | _ =>
    match lenient true bs with
    | .ok r _ _ _ => some r
    | _ => none

def handle (line : String) : Json :=
  match Json.parse line with
  | .error e => errorJson s!"invalid JSON: {e}"
  | .ok req =>
    match req.getObjValAs? Nat "protocol" with
    | .ok 1 =>
      let id := (req.getObjVal? "id").toOption.getD Json.null
      let reply (j : Json) : Json :=
        match j with
        | .obj kvs => Json.mkObj ([("protocol", toJson protocolVersion), ("id", id)] ++ kvs.toList)
        | other => other
      match req.getObjValAs? String "op" with
      | .ok "requirements" =>
        reply (Json.mkObj [("requirements", Json.arr (Req.all.map requirementJson).toArray)])
      | .ok "judge" =>
        match specOf req with
        | .error e => errorJson e
        | .ok spec =>
          match req.getObjValAs? String "input", req.getObjValAs? (Array String) "chunks" with
          | .ok input, _ =>
            match fromHex input with
            | some bs => reply (withRules (connJson (withHttpCarryover [] (judgeConnection spec bs))))
            | none => errorJson "input is not hexadecimal"
          | _, .ok chunks =>
            match chunks.toList.mapM fromHex with
            | some cs => reply (withRules (connJson (withHttpCarryover [] (judgeConnection spec cs.flatten))))
            | none => errorJson "chunks are not hexadecimal"
          | _, _ => errorJson "judge needs \"input\" or \"chunks\""
      | .ok "check" =>
        match specOf req, req.getObjValAs? String "input", parseTranscript req with
        | .ok specs, .ok inputHex, .ok tx =>
          match fromHex inputHex with
          | some bs =>
            let mode : CheckMode :=
              match (req.getObjValAs? String "mode").toOption.getD "rack" with
              | "http" => .http
              | _ => .rack
            let res := checkConnection mode bs specs tx
            reply (Json.mkObj [
              ("unsupported", toJson res.unsupported),
              ("findings", Json.arr (res.findings.map findingJson).toArray)])
          | none => errorJson "input is not hexadecimal"
        | .error e, _, _ => errorJson e
        | _, .error _, _ => errorJson "check needs \"input\""
        | _, _, .error e => errorJson e
      | .ok "response" =>
        match specOf req, req.getObjValAs? String "request", req.getObjValAs? String "message" with
        | .ok specs, .ok rq, .ok msg =>
          let spec := specs.headD {}
          match fromHex rq, fromHex msg with
          | some rq, some msg =>
            let ctx : ResponseContext :=
              { request := requestOf rq, spec := spec
                own := (req.getObjValAs? Bool "own").toOption.getD false
                closed := (req.getObjValAs? Bool "closed").toOption.getD false
                from_ := (req.getObjValAs? Nat "from").toOption.getD 0
                to_ := (req.getObjValAs? Nat "until").toOption.getD 0
                headMethod := (ascii "HEAD ").isPrefixOf rq }
            reply (Json.mkObj [("violations", Json.arr ((judgeResponse ctx msg).map violationJson).toArray)])
          | _, _ => errorJson "request and message must be hexadecimal"
        | .error e, _, _ => errorJson e
        | _, _, _ => errorJson "response needs \"request\" and \"message\""
      | _ => errorJson "unknown op"
    | _ => errorJson "unsupported protocol version"

partial def serve (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := line.trimAscii.toString
  unless line.isEmpty do
    stdout.putStrLn (handle line).compress
    stdout.flush
  serve stdin stdout

def main : IO Unit := do
  serve (← IO.getStdin) (← IO.getStdout)
