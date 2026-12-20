# Proofs and Grammar

The Lean specification in `formal/` defines which octet strings are wire forms of an HTTP/1 request head (`Encodes`) and an executable parser (`parseHead`). Every theorem below is machine-checked without `sorry` using only Lean's three standard axioms (`formal/Audit.lean` enforces this).

These proofs cover the strict syntactic layer, strict/lenient parser agreement, strict chunked body framing, byte classifiers, URI/host/normalization/decimal sub-parsers, response head, chunked-body, date, and media-type readers, `responseFor` header filtering and `judgeResponse` head completeness, and whole-oracle safety, anti-smuggling, Rack 3 consistency, trailer handling, input bounds, connection progress, and cross-request invariants across all reachable outcomes (including `choice`, `discouraged`, lenient parsing, and autocorrection paths).

## Line framing

`wire` defines the octet encoding of CRLF-terminated lines followed by an empty line; `scan` extracts them from a byte stream.

Whatever `scan` recognizes really is those lines, each followed by CRLF, the empty line, and the remainder:

The Lean theorem "RackProof.HTTP.scan_sound" is machine-checked.

Every head made of framable lines is recognized with those exact lines and the trailing bytes untouched:

The Lean theorem "RackProof.HTTP.scan_complete" is machine-checked.

## Request and field lines

An accepted request line is `method SP request-target SP HTTP/DIGIT.DIGIT`, and every well-formed request line is accepted with its components:

The Lean theorem "RackProof.HTTP.parseRequestLine_some" is machine-checked.

The Lean theorem "RackProof.HTTP.parseRequestLine_wire" is machine-checked.

An accepted field line is a token followed immediately by `:`, with optional whitespace stripped from the value, and every well-formed field line is accepted regardless of surrounding OWS:

The Lean theorem "RackProof.HTTP.parseFieldLine_some" is machine-checked.

The Lean theorem "RackProof.HTTP.parseFieldLine_complete" is machine-checked.

## The request head

**Soundness:** If `parseHead` accepts a stream and reports `n` octets, the first `n` octets are a wire form of that head:

The Lean theorem "RackProof.HTTP.parseHead_sound" is machine-checked.

**Completeness:** Every stream starting with a wire form of a head is accepted as that exact head, consuming exactly its octets:

The Lean theorem "RackProof.HTTP.parseHead_complete" is machine-checked.

**Uniqueness:** A byte stream starts with at most one request head and one boundary, so no octet of a following request is consumed:

The Lean theorem "RackProof.HTTP.encodes_unique" is machine-checked.

**Stability:** Once `parseHead` returns anything other than `incomplete`, later input never changes the verdict:

The Lean theorem "RackProof.HTTP.parseHead_stable" is machine-checked.

## Independence from fragmentation

A receiver fed arbitrary chunks reaches the same verdict as one given the whole input, so TCP write boundaries cannot change the outcome:

The Lean theorem "RackProof.HTTP.receive_eq_parseHead" is machine-checked.

The Lean theorem "RackProof.HTTP.receive_fragmentation_independent" is machine-checked.

## Chunked body framing

`ChunkedEncodes` is the declarative specification of RFC 9112 §7.1 `chunked-body` in strict CRLF form; `decodeChunked false` is the executable decoder.

**Soundness:** If `decodeChunked false` returns `.done`, the input starts with a valid `ChunkedEncodes` wire form of the reported length, within the input bounds:

The Lean theorem "RackProof.HTTP.decodeChunked_sound" is machine-checked.

The Lean theorem "RackProof.HTTP.decodeChunked_within_input" is machine-checked.

**Completeness:** Every stream starting with a valid `ChunkedEncodes` wire form is decoded as `.done` with the exact content, trailers, extension length, and wire length, whatever follows:

The Lean theorem "RackProof.HTTP.decodeChunked_complete" is machine-checked.

**Uniqueness:** A byte stream starts with at most one chunked-body wire form and boundary, ruling out framing ambiguity:

The Lean theorem "RackProof.HTTP.chunkedEncodes_unique" is machine-checked.

**Stability:** Once `decodeChunked false` returns `.done` or `.malformed`, appending additional bytes preserves the verdict (and for `.done`, the exact decoded content, trailers, extension length, and wire length):

The Lean theorem "RackProof.HTTP.decodeChunked_done_stable" is machine-checked.

The Lean theorem "RackProof.HTTP.decodeChunked_malformed_stable" is machine-checked.

**Prefix incompleteness:** Every proper prefix of a valid chunked-body wire form yields `.incomplete`:

The Lean theorem "RackProof.HTTP.decodeChunked_prefix_incomplete" is machine-checked.

## The complete oracle

`judge` wraps the syntactic verdict with Rack environment expectations and rejections.

Whenever `judge` demands invocation without alternative, the input starts with a genuine request head of that exact length, within the input bounds:

The Lean theorem "RackProof.Rack.judge_accept_sound" is machine-checked.

The Lean theorem "RackProof.Rack.judge_accept_within_input" is machine-checked.

Every proper prefix of a request head yields `incomplete`:

The Lean theorem "RackProof.Rack.judge_prefix_incomplete" is machine-checked.

Once the head has a verdict, later input only reaches `judge` as body/subsequent bytes, and chunking the stream never changes the outcome:

The Lean theorem "RackProof.Rack.judge_head_stable" is machine-checked.

The Lean theorem "RackProof.Rack.judgeChunks_eq_judge" is machine-checked.

## ABNF byte classifiers

Each Boolean octet classifier is proved over all 256 byte values against its RFC ABNF rule (note: ABNF strings are case-insensitive per RFC 5234 §2.3):

- **DIGIT** (`%x30-39`, RFC 5234 §B.1):

The Lean theorem "RackProof.isDigit_abnf" is machine-checked.

- **ALPHA** (`%x41-5A / %x61-7A`, RFC 5234 §B.1):

The Lean theorem "RackProof.isAlpha_abnf" is machine-checked.

- **HEXDIG** (`DIGIT / "A".."F"`, RFC 5234 §B.1 & RFC 9112 §7.1):

The Lean theorem "RackProof.isHexDigit_abnf" is machine-checked.

- **OWS** (`SP / HTAB`, RFC 5234 §B.1 & RFC 9110 §5.6.3):

The Lean theorem "RackProof.isOWS_abnf" is machine-checked.

- **tchar** (method & field name tokens, RFC 9110 §5.6.2):

The Lean theorem "RackProof.isTchar_abnf" is machine-checked.

- **field-vchar / obs-text** (`%x21-7E / %x80-FF`, RFC 9110 §5.5 & RFC 5234 §B.1):

The Lean theorem "RackProof.isFieldByte_abnf" is machine-checked.

- **URI character classes** (`unreserved`, `sub-delims`, `pchar`, RFC 3986 §2.2, §2.3, §3.3):

The Lean theorem "RackProof.isUnreserved_abnf" is machine-checked.

The Lean theorem "RackProof.isSubDelim_abnf" is machine-checked.

The Lean theorem "RackProof.isPcharByte_abnf" is machine-checked.

- **Controls & SP** disallowed in request-targets (`CTL = %x00-1F / %x7F`, RFC 5234 §B.1 & RFC 9112 §3):

The Lean theorem "RackProof.isControl_abnf" is machine-checked.

## URI, host, and decimal sub-parsers

The sub-parsers in `RackProof.Rack.Interpret` are proved equivalent to their RFC 3986 and RFC 9112 grammars:

- **Percent-encoding** (`pct-encoded = "%" HEXDIG HEXDIG`, RFC 3986 §2.1): `validPct` holds if and only if every `%` octet is followed by two hexadecimal digits:

The Lean theorem "RackProof.Rack.validPct_iff" is machine-checked.

- **Decimal integers** (`1*DIGIT`, RFC 9110 §8.6): `decimal?` accepts exactly non-empty digit strings with their base-10 value, and round-trips with `decimalText`:

The Lean theorem "RackProof.Rack.decimal_iff" is machine-checked.

The Lean theorem "RackProof.Rack.decimal_decimalText" is machine-checked.

- **IPv6 16-bit group** (`h16 = 1*4HEXDIG`, RFC 3986 §3.2.2):

The Lean theorem "RackProof.Rack.isH16_iff" is machine-checked.

- **Decimal octet** (`dec-octet`, RFC 3986 §3.2.2): `isDecOctet` holds if and only if the octets parse as a decimal number `0 ≤ n ≤ 255` with no leading zero, and matches the exact 5-alternative ABNF rule:

The Lean theorem "RackProof.Rack.isDecOctet_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isDecOctet_abnf" is machine-checked.

- **IPv4 address** (`IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet`, RFC 3986 §3.2.2):

The Lean theorem "RackProof.Rack.isIPv4_iff" is machine-checked.

- **Registered name** (`reg-name = *( unreserved / pct-encoded / sub-delims )`, RFC 3986 §3.2.2), and every `IPv4address` is also a `reg-name`:

The Lean theorem "RackProof.Rack.isRegName_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isIPv4_imp_isRegName" is machine-checked.

- **Origin-form request-target** (`origin-form = absolute-path [ "?" query ]`, RFC 9112 §3.2.1): soundness and completeness (with and without a query component):

The Lean theorem "RackProof.Rack.originParts_sound" is machine-checked.

The Lean theorem "RackProof.Rack.originParts_complete_noQuery" is machine-checked.

The Lean theorem "RackProof.Rack.originParts_complete_query" is machine-checked.

- **IPv6 address** (`IPv6address`, RFC 3986 §3.2.2): exact soundness and completeness (8 `h16` pieces or 6 `h16` + `IPv4address` without `::`, or at most 7 pieces across a single `::` with optional trailing `IPv4address`), plus rejection of multiple `::` elisions and more than 8 pieces:

The Lean theorem "RackProof.Rack.isIPv6_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isIPv6_rejects_double_elision" is machine-checked.

The Lean theorem "RackProof.Rack.isIPv6_rejects_gt8_pieces" is machine-checked.

- **IPvFuture, IPv6addrz, and IP-literal** (`IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`, `IPv6addrz = IPv6address "%25" ZoneID`, `IP-literal = "[" ( IPv6address / IPv6addrz / IPvFuture ) "]"`, RFC 3986 §3.2.2 and RFC 6874 §2):

The Lean theorem "RackProof.Rack.isIPvFuture_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isIPv6addrz_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isIPLiteral_iff" is machine-checked.

- **Host header value** (`Host = uri-host [ ":" port ]`, RFC 9110 §7.2): exact equivalence to either a bracketed `IP-literal` or a `reg-name` with an optional `":" *DIGIT` port, and non-digit port rejection (`port = *DIGIT`):

The Lean theorem "RackProof.Rack.isHostValue_iff" is machine-checked.

The Lean theorem "RackProof.Rack.isHostValue_port_digits" is machine-checked.

- **HTTP-version and authority port** (`HTTP-version = %s"HTTP" "/" DIGIT "." DIGIT`, RFC 9112 §2.3; `authorityPort`, RFC 3875 §4.1.15): exact equivalence of `isHttpVersion` to case-sensitive single-digit major/minor syntax, and digits-only soundness of `authorityPort`:

The Lean theorem "RackProof.Rack.isHttpVersion_iff" is machine-checked.

The Lean theorem "RackProof.Rack.authorityPort_digits" is machine-checked.

- **Dot-segment removal** (`remove_dot_segments`, RFC 3986 §5.2.4): output always starts with `/`, contains no `.` or `..` segments, and is idempotent:

The Lean theorem "RackProof.Rack.removeDotSegments_sound" is machine-checked.

The Lean theorem "RackProof.Rack.removeDotSegments_idempotent" is machine-checked.

- **Target autocorrection** (RFC 9112 §3.2): `autocorrect` always strips `#`, produces valid percent-encoding (`validPct`), and emits only valid origin-form target octets:

The Lean theorem "RackProof.Rack.autocorrect_sound" is machine-checked.

## Response parsing and response rules

### Status line, response head, and chunked content

- **Status line** (`HTTP-version SP status-code SP reason-phrase`, RFC 9112 §4): strict soundness, strict completeness, and the bound `status < 1000` for every accepted status line:

The Lean theorem "RackProof.Rack.parseStatusLine_strict_sound" is machine-checked.

The Lean theorem "RackProof.Rack.parseStatusLine_strict_complete" is machine-checked.

The Lean theorem "RackProof.Rack.parseStatusLine_status_lt" is machine-checked.

- **Response head reader** (`readHead`): every recognized head has `0 < headLength ≤ bs.length`, is stable under appending trailing octets, and recognizes every well-formed CRLF-framed response head with exact fields and length:

The Lean theorem "RackProof.Rack.readHead_within_input" is machine-checked.

The Lean theorem "RackProof.Rack.readHead_stable" is machine-checked.

The Lean theorem "RackProof.Rack.readHead_complete" is machine-checked.

- **Chunked content reader** (`readChunks`): once a complete, well-formed chunked body is read, trailing octets never change the result, and every strictly encoded chunked body decodes to its exact payload:

The Lean theorem "RackProof.Rack.readChunks_stable" is machine-checked.

The Lean theorem "RackProof.Rack.readChunks_complete" is machine-checked.

### Response expectation invariants (`responseFor`)

- **Header filtering**: removable hop-by-hop headers, `Connection`-nominated headers, `x-cgi-*` headers, and `rack.*` headers are never present in `responseFor.headers`, and no expected header has a name listed in `responseFor.forbidden`:

The Lean theorem "RackProof.Rack.responseFor_headers_no_removable" is machine-checked.

The Lean theorem "RackProof.Rack.responseFor_headers_disjoint_forbidden" is machine-checked.

### Written response parsers, registry completeness, and realizability (`judgeResponse`)

- **Date and media-type parsers** (`imfFixdate`, RFC 9110 §5.6.7; `strictMediaType`, RFC 9110 §8.3.1): every accepted `IMF-fixdate` is 29 octets long, ends in `" GMT"`, and has bounded day (`1..31`), hour (`≤ 23`), minute (`≤ 59`), and second (`≤ 60`); every accepted `strictMediaType` starts with non-empty `tchar` `type "/" subtype`:

The Lean theorem "RackProof.Rack.imfFixdate_sound" is machine-checked.

The Lean theorem "RackProof.Rack.strictMediaType_sound" is machine-checked.

- **Incomplete response heads (`judgeResponse`)**: whenever `readHead bs = none`, `judgeResponse` always reports `Req.respSyntax` (and recursion over `1xx` interim responses is proved well-founded by input length, with no fuel truncation):

The Lean theorem "RackProof.Rack.judgeResponse_incomplete_head" is machine-checked.

- **Registry completeness**: every violation emitted by `judgeResponse` cites a requirement listed in `responseRules`, and every requirement in `responseRules` is exported in `Req.all`:

The Lean theorem "RackProof.Rack.judgeResponse_requirements_registered" is machine-checked.

The Lean theorem "RackProof.Rack.responseRules_subset_all" is machine-checked.

- **Realizability**: canonical wire encodings of an HTTP/1.1 `200 OK` framed-body response (`canonical200`) and a `204 No Content` response (`canonical204`) satisfy `judgeResponse` with zero violations (neither mandatory nor recommended) across all valid bodies and timestamps:

The Lean theorem "RackProof.Rack.canonical200_conforms" is machine-checked.

The Lean theorem "RackProof.Rack.canonical204_conforms" is machine-checked.

- **206 `multipart/byteranges` and server-answered `OPTIONS`** (RFC 9110 §15.3.7.2, §9.3.7): `judgeWritten` flags any `206` `multipart/byteranges` response lacking a non-empty `boundary` parameter or sent for a single-range request under `HTTP-RESPONSE-206-MULTIPART`, and flags any server-generated 2xx `OPTIONS` response lacking a feature-indicating header such as `Allow` under `HTTP-RESPONSE-OPTIONS-ALLOW`:

The Lean theorem "RackProof.Rack.judgeWritten_206_multipart_boundary" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_206_multipart_single_range" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_own_options_2xx_allow" is machine-checked.

- **Proxy-only status codes, `WWW-Authenticate` challenges, `Location` URI-references, `Retry-After`, and `206` `If-Range` representation headers** (RFC 9110 §2.2, §10.2.2, §10.2.3, §11.6.1, §15.3.7): `judgeWritten` flags server-generated proxy/gateway status codes (`203`, `407`, `502`, `504`) under `HTTP-RESPONSE-ROLE-ELEMENTS`, invalid `WWW-Authenticate` challenges on server-generated `401` under `HTTP-RESPONSE-401-CHALLENGE`, invalid `Location` URI-references on server-generated `301` under `HTTP-RESPONSE-301-LOCATION`, invalid server-generated `Retry-After` values under `HTTP-RESPONSE-SYNTAX`, and server-added representation headers on `206` responses to `If-Range` requests under `HTTP-RESPONSE-206-IF-RANGE`:

The Lean theorem "RackProof.Rack.judgeWritten_own_other_role_status" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_own_401_challenge" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_own_301_location_syntax" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_retry_after_invalid" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_206_if_range_extra_rep" is machine-checked.

- **No-content response framing and unexpected body octets** (RFC 9112 §6.1, §6.3; RFC 9110 §8.6, §9.3.2, §9.3.6, §15.2.2, §15.3.5): `judgeWritten` rejects `Content-Length` or `Transfer-Encoding` on `204`, `101`, and `2xx CONNECT` responses, and `judgeResponse` flags unexpected body octets after `204` and `HEAD` response heads instead of silently discarding them:

The Lean theorem "RackProof.Rack.judgeWritten_204_no_framing" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_101_no_framing" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_connect_2xx_no_framing" is machine-checked.

The Lean theorem "RackProof.Rack.judgeResponse_204_unexpected_body" is machine-checked.

The Lean theorem "RackProof.Rack.judgeResponse_head_unexpected_body" is machine-checked.

- **Response media-type parameters, `TE` qvalues and quoted parameters, and `quoted-pair` scoping** (RFC 9110 §5.6.4, §5.6.6, §10.1.4, §12.4.2): `strictMediaType` accepts empty parameters such as `text/plain;`, `isZeroQvalue` rejects qvalues with more than 3 fractional digits, `teMemberAcceptable` respects `quoted-string` boundaries when splitting `TE` parameters, and `quotedPairsNecessary` applies only to response headers whose grammar uses `quoted-string`:

The Lean theorem "RackProof.Rack.strictMediaType_empty_param" is machine-checked.

The Lean theorem "RackProof.Rack.isZeroQvalue_max_3_digits" is machine-checked.

The Lean theorem "RackProof.Rack.teMemberAcceptable_quoted_param" is machine-checked.

The Lean theorem "RackProof.Rack.judgeWritten_quotedPairs_scoped" is machine-checked.

## Strict and lenient parser agreement

Every strictly valid HTTP/1.x request head or chunked body is accepted identically by the lenient parsers with zero recorded deviations:

The Lean theorem "RackProof.Rack.lenientScan_strict_agree" is machine-checked.

The Lean theorem "RackProof.Rack.lenientRequestLine_strict_agree" is machine-checked.

The Lean theorem "RackProof.Rack.lenient_strict_agree" is machine-checked.

The Lean theorem "RackProof.HTTP.decodeChunked_lenient_agree" is machine-checked.

## Oracle safety, anti-smuggling, and Host invariants

These theorems quantify over **every** `.accept` leaf reachable in an `Outcome` (including inside `choice`, `discouraged`, lenient parsing, and autocorrection paths).

Conflicting `Content-Length` values (when `Transfer-Encoding` is absent) never yield an accepted leaf outcome, and every accepted leaf in `judge` has valid, non-conflicting `Content-Length` values:

The Lean theorem "RackProof.Rack.interpret_conflicting_cl_no_accept" is machine-checked.

The Lean theorem "RackProof.Rack.judge_no_conflicting_cl" is machine-checked.

When both `Transfer-Encoding` and `Content-Length` are present, framing uses chunked decoding (never `Content-Length`) and forces connection close afterwards (`After.close Req.teCloseAfter`):

The Lean theorem "RackProof.Rack.interpret_te_and_cl_chunked_and_close" is machine-checked.

The Lean theorem "RackProof.Rack.judge_te_and_cl_closes" is machine-checked.

An HTTP/1.1 request without `Host`, or any request with duplicate `Host` header lines, never yields an accepted leaf outcome; every accepted leaf in `judge` has at most one `Host` (exactly one for HTTP/1.1) and every `Host` value satisfies `isHostValue`:

The Lean theorem "RackProof.Rack.interpret_http11_missing_host_no_accept" is machine-checked.

The Lean theorem "RackProof.Rack.interpret_duplicate_host_no_accept" is machine-checked.

The Lean theorem "RackProof.Rack.judge_host_invariants" is machine-checked.

## Oracle self-consistency and Rack 3 invariants

In every accepted leaf of `judge`, no required environment expectation has its key listed in `absent`:

The Lean theorem "RackProof.Rack.judge_env_absent_disjoint" is machine-checked.

Every accepted leaf of `judge` includes the core Rack 3 environment keys (`REQUEST_METHOD`, `SCRIPT_NAME`, `PATH_INFO`, `QUERY_STRING`, `SERVER_PROTOCOL`, `rack.url_scheme`), forbids `HTTP_CONTENT_TYPE` and `HTTP_CONTENT_LENGTH` in `absent`, and never places them in `env`:

The Lean theorem "RackProof.Rack.judge_rack3_core_keys" is machine-checked.

Every accepted leaf of `judge` requires `SERVER_PORT` with digits-only syntax (RFC 3875 §4.1.15, Rack SPEC), and parameters on compression transfer codings before `chunked` never yield an accepted leaf (RFC 9112 §7.2):

The Lean theorem "RackProof.Rack.judge_server_port_required" is machine-checked.

The Lean theorem "RackProof.Rack.interpret_compression_coding_params_no_accept" is machine-checked.

## Input bounds and connection progress

Across all reachable leaves of `judge` (strict or lenient, inside `choice` or `discouraged`), every accepted head length `n` and body wire length satisfy `0 < n ∧ n ≤ bs.length ∧ n + bodyWire ≤ bs.length`, and every `After.next offset` satisfies `0 < offset ∧ offset ≤ bs.length`:

The Lean theorem "RackProof.Rack.judge_accept_bounds" is machine-checked.

The Lean theorem "RackProof.Rack.judge_after_bounds" is machine-checked.

At the connection level (`Connection.lean`), `CONNECT` requests never emit a `.next` continuation (`2xx CONNECT` always ends in `.stop` as a tunnel), terminal outcomes (`.close` or `.stop`) emit no continuations in `judgeConnection`, and every continuation offset anywhere in a `judgeConnection` tree makes strict forward progress (`0 < k ∧ k ≤ remaining.length`):

The Lean theorem "RackProof.Rack.respond_connect_no_continuation" is machine-checked.

The Lean theorem "RackProof.Rack.respond_connect_2xx_tunnel" is machine-checked.

The Lean theorem "RackProof.Rack.judgeConnection_no_continuation_after_terminal" is machine-checked.

The Lean theorem "RackProof.Rack.judgeConnection_strict_progress" is machine-checked.

Across every reachable delivery at every depth of `judgeConnection`, no expected response header in `a.response.headers` has a name listed in `a.response.forbidden`:

The Lean theorem "RackProof.Rack.judgeConnection_response_headers_disjoint_forbidden" is machine-checked.

## Trailer fields

A recipient must not merge a trailer field into the header section (RFC 9110 §6.5.1); under Rack, a trailer field never becomes an environment variable.

For every trailer field, the environment key it would occupy is either one the request head already determines, or one that must be absent, cited under `HTTP-TRAILER-NOT-MERGED`:

The Lean theorem "RackProof.Rack.expectations_trailers_not_merged" is machine-checked.

Where the head already determines the key, the trailer changes nothing the application may observe: replacing the trailer section alters no expected key, no permitted value, not the body, and not what follows on the connection. (It does alter which requirement a wrong value is reported under, and which keys must be absent.)

The Lean theorem "RackProof.Rack.expectations_env_values_trailer_independent" is machine-checked.

The first property holds for every delivery `judge` can reach (strict or lenient, inside `choice` or `discouraged`), about the trailer section that actually follows the head on the wire:

The Lean theorem "RackProof.Rack.judge_trailers_not_merged" is machine-checked.

## Rules across the requests of a connection

`Conn.CrossRequest` states, for a whole `judgeConnection` outcome tree, what each delivery owes to the requests before it on its path. It is phrased from what those requests delivered (every `HTTP_` key, every GET target with its offset, every GET target a 200 answered), not from how the oracle accumulates it. In every tree, for any input and any application responses, every delivery at every depth and under every permitted alternative:

- is answered by the application's response for its position, and after the first request under the rule on the order of pipelined responses (RFC 9112 §9.3.2);
- sees none of the `HTTP_` keys an earlier request delivered, unless it carries them itself (RFC 9110 §3.3);
- if it is a HEAD for a target an earlier GET asked for, is held to that GET's response fields (RFC 9110 §9.3.2);
- if it is a GET answered 304 or 206 for a target an earlier 200 answered, is held to that 200's validator fields and, for a 304, its content length (RFC 9110 §15.4.5, §15.3.7, §8.6);
- if an earlier request's body was left unread, has every failure to deliver it reported under the rule that the server read that body or close (RFC 9112 §9.3).

The Lean theorem "RackProof.Rack.judgeConnection_crossRequest" is machine-checked.

## Conformance checker and response stream framing

Response stream framing (`parseResponseAt`), pattern matching (`matchPattern`), verdict-tree path selection (`choosePath`), and full connection transcript checking (`checkConnection`) live in Lean (`RackProof/Rack/Check.lean`) so the Ruby harness performs only process control and socket I/O.

Response stream framing never moves the cursor backwards or past the end of the received buffer, and every complete response strictly advances the stream cursor:

The Lean theorem "RackProof.Rack.parseResponseAt_bounds" is machine-checked.

The Lean theorem "RackProof.Rack.parseResponseAt_complete_progress" is machine-checked.

Matching a single-segment pattern is exact byte-sequence equality:

The Lean theorem "RackProof.Rack.matchPattern_single_iff" is machine-checked.

Verdict-tree branch selection always chooses one of the evaluated paths when any supported path exists, and chooses a supported reading with zero mandatory branch findings whenever any supported, non-mismatched reading passes all mandatory branch rules:

The Lean theorem "RackProof.Rack.choosePath_mem" is machine-checked.

The Lean theorem "RackProof.Rack.choosePath_sound_pass" is machine-checked.

Checking a transcript in HTTP-only mode (`.http`) never reports a Rack-category requirement:

The Lean theorem "RackProof.Rack.checkConnection_http_no_rack" is machine-checked.
