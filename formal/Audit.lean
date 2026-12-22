import Lean
import RackProof

/-!
# Axiom audit

Checks every declaration in the `RackProof` modules — definitions as well as
theorems — and fails unless each depends only on Lean's three standard axioms.
In particular this rejects `sorryAx` (an incomplete proof), `Lean.ofReduceBool`
and `Lean.trustCompiler` (`native_decide`, which trusts the compiler), and any
axiom declared in this project.

Run with `lake env lean Audit.lean`.
-/

open Lean Elab Command

def allowedAxioms : List Name := [``propext, ``Quot.sound, ``Classical.choice]

/-- The theorems whose statements are the project's formal claims. The audit
fails if any is missing, so a claim cannot be silently dropped. -/
def headlineTheorems : List Name := [
  ``RackProof.HTTP.scan_sound,
  ``RackProof.HTTP.scan_complete,
  ``RackProof.HTTP.parseRequestLine_some,
  ``RackProof.HTTP.parseRequestLine_wire,
  ``RackProof.HTTP.parseFieldLine_some,
  ``RackProof.HTTP.parseFieldLine_complete,
  ``RackProof.HTTP.parseHead_sound,
  ``RackProof.HTTP.parseHead_complete,
  ``RackProof.HTTP.encodes_unique,
  ``RackProof.HTTP.parseHead_stable,
  ``RackProof.HTTP.receive_eq_parseHead,
  ``RackProof.HTTP.receive_fragmentation_independent,
  ``RackProof.HTTP.decodeChunked_sound,
  ``RackProof.HTTP.decodeChunked_within_input,
  ``RackProof.HTTP.decodeChunked_complete,
  ``RackProof.HTTP.chunkedEncodes_unique,
  ``RackProof.HTTP.decodeChunked_done_stable,
  ``RackProof.HTTP.decodeChunked_malformed_stable,
  ``RackProof.HTTP.decodeChunked_prefix_incomplete,
  ``RackProof.Rack.judge_accept_sound,
  ``RackProof.Rack.judge_accept_within_input,
  ``RackProof.Rack.judge_prefix_incomplete,
  ``RackProof.Rack.judge_head_stable,
  ``RackProof.Rack.judgeChunks_eq_judge,
  ``RackProof.isDigit_abnf,
  ``RackProof.isAlpha_abnf,
  ``RackProof.isHexDigit_abnf,
  ``RackProof.isOWS_abnf,
  ``RackProof.isTchar_abnf,
  ``RackProof.isFieldByte_abnf,
  ``RackProof.isUnreserved_abnf,
  ``RackProof.isSubDelim_abnf,
  ``RackProof.isPcharByte_abnf,
  ``RackProof.isControl_abnf,
  ``RackProof.Rack.validPct_iff,
  ``RackProof.Rack.decimal_iff,
  ``RackProof.Rack.decimal_decimalText,
  ``RackProof.Rack.isH16_iff,
  ``RackProof.Rack.isDecOctet_iff,
  ``RackProof.Rack.isDecOctet_abnf,
  ``RackProof.Rack.isIPv4_iff,
  ``RackProof.Rack.isRegName_iff,
  ``RackProof.Rack.isIPv4_imp_isRegName,
  ``RackProof.Rack.originParts_sound,
  ``RackProof.Rack.originParts_complete_noQuery,
  ``RackProof.Rack.originParts_complete_query,
  ``RackProof.Rack.isIPv6_iff,
  ``RackProof.Rack.isIPv6_rejects_double_elision,
  ``RackProof.Rack.isIPv6_rejects_gt8_pieces,
  ``RackProof.Rack.isIPvFuture_iff,
  ``RackProof.Rack.isIPv6addrz_iff,
  ``RackProof.Rack.isIPLiteral_iff,
  ``RackProof.Rack.isHostValue_iff,
  ``RackProof.Rack.isHostValue_port_digits,
  ``RackProof.Rack.isHttpVersion_iff,
  ``RackProof.Rack.authorityPort_digits,
  ``RackProof.Rack.removeDotSegments_sound,
  ``RackProof.Rack.removeDotSegments_idempotent,
  ``RackProof.Rack.autocorrect_sound,
  ``RackProof.Rack.originalPath_sound,
  ``RackProof.Rack.parseStatusLine_strict_sound,
  ``RackProof.Rack.parseStatusLine_strict_complete,
  ``RackProof.Rack.parseStatusLine_status_lt,
  ``RackProof.Rack.readHead_within_input,
  ``RackProof.Rack.readHead_stable,
  ``RackProof.Rack.readHead_complete,
  ``RackProof.Rack.readChunks_stable,
  ``RackProof.Rack.readChunks_complete,
  ``RackProof.Rack.responseFor_headers_no_removable,
  ``RackProof.Rack.responseFor_headers_disjoint_forbidden,
  ``RackProof.Rack.imfFixdate_sound,
  ``RackProof.Rack.strictMediaType_sound,
  ``RackProof.Rack.judgeResponse_incomplete_head,
  ``RackProof.Rack.judgeResponse_requirements_registered,
  ``RackProof.Rack.responseRules_subset_all,
  ``RackProof.Rack.canonical200_conforms,
  ``RackProof.Rack.canonical204_conforms,
  ``RackProof.Rack.judgeWritten_206_multipart_boundary,
  ``RackProof.Rack.judgeWritten_206_multipart_single_range,
  ``RackProof.Rack.judgeWritten_own_options_2xx_allow,
  ``RackProof.Rack.judgeWritten_own_other_role_status,
  ``RackProof.Rack.judgeWritten_own_401_challenge,
  ``RackProof.Rack.judgeWritten_own_301_location_syntax,
  ``RackProof.Rack.judgeWritten_retry_after_invalid,
  ``RackProof.Rack.judgeWritten_206_if_range_extra_rep,
  ``RackProof.Rack.judgeWritten_204_no_framing,
  ``RackProof.Rack.judgeWritten_101_no_framing,
  ``RackProof.Rack.judgeWritten_connect_2xx_no_framing,
  ``RackProof.Rack.judgeResponse_204_unexpected_body,
  ``RackProof.Rack.judgeResponse_head_unexpected_body,
  ``RackProof.Rack.strictMediaType_empty_param,
  ``RackProof.Rack.isZeroQvalue_max_3_digits,
  ``RackProof.Rack.teMemberAcceptable_quoted_param,
  ``RackProof.Rack.judgeWritten_quotedPairs_scoped,
  ``RackProof.Rack.judgeWritten_own_get_head_501,
  ``RackProof.Rack.judgeWritten_101_without_connection_upgrade,
  ``RackProof.Rack.lenientScan_strict_agree,
  ``RackProof.Rack.lenientRequestLine_strict_agree,
  ``RackProof.Rack.lenient_strict_agree,
  ``RackProof.HTTP.decodeChunked_lenient_agree,
  ``RackProof.Rack.interpret_conflicting_cl_no_accept,
  ``RackProof.Rack.judge_no_conflicting_cl,
  ``RackProof.Rack.interpret_te_and_cl_chunked_and_close,
  ``RackProof.Rack.judge_te_and_cl_closes,
  ``RackProof.Rack.interpret_http11_missing_host_no_accept,
  ``RackProof.Rack.interpret_duplicate_host_no_accept,
  ``RackProof.Rack.judge_host_invariants,
  ``RackProof.Rack.judge_env_absent_disjoint,
  ``RackProof.Rack.judge_rack3_core_keys,
  ``RackProof.Rack.judge_server_port_required,
  ``RackProof.Rack.interpret_compression_coding_params_no_accept,
  ``RackProof.Rack.interpret_framing,
  ``RackProof.Rack.judge_next_eq_consumed,
  ``RackProof.Rack.reuseOffsets_iff,
  ``RackProof.Rack.interpret_reuse_offset,
  ``RackProof.Rack.requireAgreement_no_reuse,
  ``RackProof.Rack.requireAgreement_preserves,
  ``RackProof.Rack.judge_reuse_unique,
  ``RackProof.Rack.judge_accept_bounds,
  ``RackProof.Rack.judge_after_bounds,
  ``RackProof.Rack.respond_connect_no_continuation,
  ``RackProof.Rack.respond_connect_2xx_tunnel,
  ``RackProof.Rack.judgeConnection_no_continuation_after_terminal,
  ``RackProof.Rack.judgeConnection_strict_progress,
  ``RackProof.Rack.judgeConnection_response_headers_disjoint_forbidden,
  ``RackProof.Rack.expectations_trailers_not_merged,
  ``RackProof.Rack.expectations_env_values_trailer_independent,
  ``RackProof.Rack.judge_trailers_not_merged,
  ``RackProof.Rack.judgeConnection_crossRequest,
  ``RackProof.Rack.parseResponseAt_bounds,
  ``RackProof.Rack.parseResponseAt_complete_progress,
  ``RackProof.Rack.matchPattern_single_iff,
  ``RackProof.Rack.choosePath_mem,
  ``RackProof.Rack.choosePath_sound_pass,
  ``RackProof.Rack.checkConnection_http_no_rack]

elab "#audit_axioms" : command => do
  let env ← getEnv
  let names := env.constants.fold (init := #[]) fun acc name _ =>
    match env.getModuleIdxFor? name with
    | some idx =>
      if (`RackProof).isPrefixOf env.header.moduleNames[idx.toNat]! then acc.push name else acc
    | none => acc
  let mut violations : Array String := #[]
  let mut theorems : Nat := 0
  for name in names do
    if let some (.thmInfo _) := env.find? name then theorems := theorems + 1
    let axioms ← collectAxioms name
    for ax in axioms do
      unless allowedAxioms.contains ax do
        violations := violations.push s!"{name} depends on {ax}"
  for name in headlineTheorems do
    match env.find? name with
    | some (.thmInfo _) =>
      let axioms ← collectAxioms name
      let shown := if axioms.isEmpty then "no axioms" else ", ".intercalate (axioms.toList.map toString)
      logInfo m!"{name}: {shown}"
    | _ => violations := violations.push s!"{name} is not a theorem of this project"
  unless violations.isEmpty do
    throwError "axiom audit failed:\n{"\n".intercalate violations.toList}"
  logInfo m!"axiom audit passed: {names.size} declarations ({theorems} theorems) depend only on {allowedAxioms}"

#audit_axioms
