import Lean.Data.Json
import RackProof

/-!
# `rackproof-oracle-cov`

Coverage-instrumented entry point for fuzzing the compiled Lean oracle.
Links against `fuzz_cov.c` and SanitizerCoverage-instrumented object files for
`RackProof.Bytes`, `RackProof.HTTP.*`, and `RackProof.Rack.*`.

Line-oriented JSON protocol (`"protocol": 1`) on stdin/stdout:
* `{"op":"fuzz_eval","id":N,"input":"<hex>","commit":true,"respond":...}`
* `{"op":"fuzz_probe","id":N,"input":"<hex>","target_edges":[...],"respond":...}`
* `{"op":"fuzz_response","id":N,"request":"<hex>","message":"<hex>","commit":true,...}`
* `{"op":"fuzz_stats","id":N}`
* `{"op":"fuzz_reset","id":N}`
-/

open Lean RackProof RackProof.HTTP RackProof.Rack

@[extern "rackproof_cov_reset"]
opaque covReset : IO Unit

@[extern "rackproof_cov_reset_global"]
opaque covResetGlobal : IO Unit

@[extern "rackproof_cov_finish"]
opaque covFinish (commit : Bool) : IO (Array UInt32)

@[extern "rackproof_cov_touched_count"]
opaque covTouchedCount : IO UInt32

@[extern "rackproof_cov_covered"]
opaque covCovered : IO UInt32

@[extern "rackproof_cov_total"]
opaque covTotal : IO UInt32

@[extern "rackproof_cov_hits_all"]
opaque covHitsAll (targets : @& Array UInt32) : IO Bool

@[extern "rackproof_cov_filter_hit"]
opaque covFilterHit (targets : @& Array UInt32) : IO (Array UInt32)

@[extern "rackproof_cov_symbol"]
opaque covSymbol (guardId : UInt32) : IO String

private def fuzzProtocolVersion : Nat := 1

private def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 55)
  else none

private def fromHexChars : List Char → Option Bytes
  | [] => some []
  | a :: b :: rest => do
    let hi ← hexVal a
    let lo ← hexVal b
    let tail ← fromHexChars rest
    pure (UInt8.ofNat (hi * 16 + lo) :: tail)
  | _ => none

private def fromHex (s : String) : Option Bytes := fromHexChars s.toList

private def specOne (r : Json) : Except String ResponseSpec := do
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

private def specOf (req : Json) : Except String (List ResponseSpec) :=
  match req.getObjVal? "respond" with
  | .error _ => .ok [{}]
  | .ok (.arr rs) => rs.toList.mapM specOne
  | .ok r => (specOne r).map ([·])

private def outcomeSummary : Outcome → String × Option String
  | .incomplete r => ("incomplete", some r.id)
  | .reject r _ _ _ => ("reject", some r.id)
  | .unsupported _ => ("unsupported", none)
  | .choice r _ _ => ("choice", some r.id)
  | .discouraged r _ _ => ("discouraged", some r.id)
  | .accept _ _ _ => ("accept", none)

/-- Force traversal of the entire `Conn` tree so every branch in `Interpret`
and `Connection` is executed within the coverage measurement window. -/
private partial def forceOutcome : Outcome → Nat
  | .incomplete r => r.id.length
  | .reject r _ d _ => r.id.length + d.length
  | .unsupported s => s.length
  | .choice r _ alts => r.id.length + alts.foldl (fun n o => n + forceOutcome o) 0
  | .discouraged r _ o => r.id.length + forceOutcome o
  | .accept _ n a =>
    n + a.env.length + a.facts.length + a.absent.length + a.body.length +
      a.http.fields.length + a.response.headers.length + a.response.forbidden.length

private partial def forceConn : Conn → Nat
  | .node o cs => forceOutcome o + cs.foldl (fun n (k, c) => n + k + forceConn c) 0

private def requestOf (bs : Bytes) : Option Request :=
  match parseHead bs with
  | .head h _ => some (Request.ofHead h)
  | _ =>
    match lenient true bs with
    | .ok r _ _ _ => some r
    | _ => none

private def errorJson (msg : String) : Json :=
  Json.mkObj [("protocol", toJson fuzzProtocolVersion), ("error", msg)]

private def uniqueSymbols (edges : Array UInt32) : IO (Array String) := do
  let mut seen : Array String := #[]
  for e in edges do
    let sym ← covSymbol e
    unless seen.contains sym do
      seen := seen.push sym
  return seen

private def handleLine (line : String) : IO Json := do
  match Json.parse line with
  | .error e => return errorJson s!"invalid JSON: {e}"
  | .ok req =>
    match req.getObjValAs? Nat "protocol" with
    | .ok 1 =>
      let id := (req.getObjVal? "id").toOption.getD Json.null
      let reply (kvs : List (String × Json)) : Json :=
        Json.mkObj ([("protocol", toJson fuzzProtocolVersion), ("id", id)] ++ kvs)
      match req.getObjValAs? String "op" with
      | .ok "fuzz_stats" =>
        let covered ← covCovered
        let total ← covTotal
        return reply [("covered", toJson covered.toNat), ("total", toJson total.toNat)]
      | .ok "fuzz_reset" =>
        covResetGlobal
        let total ← covTotal
        return reply [("covered", toJson (0 : Nat)), ("total", toJson total.toNat)]
      | .ok "fuzz_eval" =>
        match specOf req, req.getObjValAs? String "input" with
        | .ok spec, .ok inputHex =>
          match fromHex inputHex with
          | some bs =>
            let commit := (req.getObjValAs? Bool "commit").toOption.getD true
            covReset
            let conn := withHttpCarryover [] (judgeConnection spec bs)
            let forced := forceConn conn
            let newEdges ← covFinish commit
            let touched ← covTouchedCount
            let covered ← covCovered
            let total ← covTotal
            let syms ← uniqueSymbols newEdges
            let (kind, reqId) := match conn with | .node o _ => outcomeSummary o
            return reply [
              ("verdict", Json.str kind),
              ("requirement", match reqId with | some s => Json.str s | none => Json.null),
              ("forced", toJson forced),
              ("new_edges", Json.arr (newEdges.map fun e => toJson e.toNat)),
              ("new_symbols", Json.arr (syms.map Json.str)),
              ("touched_count", toJson touched.toNat),
              ("covered", toJson covered.toNat),
              ("total", toJson total.toNat)
            ]
          | none => return errorJson "input is not hexadecimal"
        | .error e, _ => return errorJson e
        | _, .error _ => return errorJson "fuzz_eval needs \"input\""
      | .ok "fuzz_probe" =>
        match specOf req, req.getObjValAs? String "input", req.getObjValAs? (Array Nat) "target_edges" with
        | .ok spec, .ok inputHex, .ok targets =>
          match fromHex inputHex with
          | some bs =>
            covReset
            let conn := withHttpCarryover [] (judgeConnection spec bs)
            let forced := forceConn conn
            let targetU32 := targets.map UInt32.ofNat
            let hits ← covHitsAll targetU32
            let hitEdges ← covFilterHit targetU32
            let touched ← covTouchedCount
            let (kind, reqId) := match conn with | .node o _ => outcomeSummary o
            return reply [
              ("hits_all", Json.bool hits),
              ("hit_edges", Json.arr (hitEdges.map fun e => toJson e.toNat)),
              ("verdict", Json.str kind),
              ("requirement", match reqId with | some s => Json.str s | none => Json.null),
              ("forced", toJson forced),
              ("touched_count", toJson touched.toNat)
            ]
          | none => return errorJson "input is not hexadecimal"
        | .error e, _, _ => return errorJson e
        | _, _, _ => return errorJson "fuzz_probe needs \"input\" and \"target_edges\""
      | .ok "fuzz_response" =>
        match specOf req, req.getObjValAs? String "request", req.getObjValAs? String "message" with
        | .ok specs, .ok rqHex, .ok msgHex =>
          match fromHex rqHex, fromHex msgHex with
          | some rq, some msg =>
            let spec := specs.headD {}
            let commit := (req.getObjValAs? Bool "commit").toOption.getD true
            let ctx : ResponseContext :=
              { request := requestOf rq, spec := spec
                own := (req.getObjValAs? Bool "own").toOption.getD false
                closed := (req.getObjValAs? Bool "closed").toOption.getD false
                from_ := (req.getObjValAs? Nat "from").toOption.getD 0
                to_ := (req.getObjValAs? Nat "until").toOption.getD 0
                headMethod := (ascii "HEAD ").isPrefixOf rq }
            covReset
            let vs := judgeResponse ctx msg
            let forced := vs.foldl (fun n v => n + v.requirement.id.length) 0
            let newEdges ← covFinish commit
            let touched ← covTouchedCount
            let covered ← covCovered
            let total ← covTotal
            let syms ← uniqueSymbols newEdges
            return reply [
              ("violations", toJson vs.length),
              ("forced", toJson forced),
              ("new_edges", Json.arr (newEdges.map fun e => toJson e.toNat)),
              ("new_symbols", Json.arr (syms.map Json.str)),
              ("touched_count", toJson touched.toNat),
              ("covered", toJson covered.toNat),
              ("total", toJson total.toNat)
            ]
          | _, _ => return errorJson "request and message must be hexadecimal"
        | .error e, _, _ => return errorJson e
        | _, _, _ => return errorJson "fuzz_response needs \"request\" and \"message\""
      | _ => return errorJson "unknown op"
    | _ => return errorJson "unsupported protocol version"

private partial def serve (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := line.trimAscii.toString
  unless line.isEmpty do
    let resp ← handleLine line
    stdout.putStrLn resp.compress
    stdout.flush
  serve stdin stdout

def main : IO Unit := do
  serve (← IO.getStdin) (← IO.getStdout)
