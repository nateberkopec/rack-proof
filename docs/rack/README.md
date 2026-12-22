# Rack 3 Specification

Rack Proof models the Rack 3.2 application-facing contract directly against the **unedited, verbatim** specification documents:

| Document | Scope |
| --- | --- |
| [Rack 3.2.9 Specification](SPEC.md) | Verbatim copy of `SPEC.rdoc` from `rack 3.2.9` |
| [RFC 3875 — The Common Gateway Interface (CGI) Version 1.1](rfc3875.md) | Verbatim CGI 1.1 specification adopted by Rack |

Rather than pulling quotes out of context, individual sentences in those documents are bound directly to their stable requirement IDs and Lean formalizations in [test/varar/rack_spec.steps.rb](../../test/varar/rack_spec.steps.rb). Every section of both documents is classified as `in-scope`, `unmodeled`, or `out-of-scope` in the [Specification Scope Manifest](../scope.md). Every time the test suite runs, Varar executes each bound sentence against the Lean oracle, checks that the listed Lean definitions and theorems exist and are machine-checked, and verifies 100% character coverage of the scope manifest.

## Requirement & Proof Index

| Requirement ID | Spec section | Lean formalization & proofs |
| --- | --- | --- |
| `RACK-APP-INVOKED-ONCE` | [The Application](SPEC.md#the-application) | `RackProof.Rack.judge`, `RackProof.Rack.judge_accept_sound` |
| `RACK-ENV-HASH` | [The Request Environment](SPEC.md#the-request-environment) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-CGI-STRING-VALUES` | [CGI Variables](SPEC.md#cgi-variables) | `RackProof.Rack.environmentFacts` |
| `RACK-CGI-BINARY` | [CGI Variables](SPEC.md#cgi-variables) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-RACK-PREFIX-RESERVED` | [CGI Variables](SPEC.md#cgi-variables) | `RackProof.Rack.rackVariables`, `RackProof.Rack.environmentFacts` |
| `RACK-ENV-REQUEST-METHOD` | [`REQUEST_METHOD`](SPEC.md#request_method) | `RackProof.Rack.expectations`, `RackProof.HTTP.parseRequestLine_some` |
| `RACK-METHOD-FAITHFUL` | [`REQUEST_METHOD`](SPEC.md#request_method) | `RackProof.Rack.decide`, `RackProof.Rack.supportedMethods` |
| `RACK-ENV-SCRIPT-NAME` | [`SCRIPT_NAME`](SPEC.md#script_name) | `RackProof.Rack.expectations` |
| `RACK-ENV-PATH-INFO` | [`PATH_INFO`](SPEC.md#path_info) | `RackProof.Rack.originParts`, `RackProof.Rack.expectations` |
| `RACK-OPTIONS-ASTERISK` | [`PATH_INFO`](SPEC.md#path_info) | `RackProof.Rack.decide` |
| `RACK-PATH-INFO-FORM` | [`PATH_INFO`](SPEC.md#path_info) | `RackProof.Rack.decide`, `RackProof.Rack.decideCorrecting` |
| `RACK-ENV-QUERY-STRING` | [`QUERY_STRING`](SPEC.md#query_string) | `RackProof.Rack.originParts`, `RackProof.Rack.expectations`, `RackProof.Rack.originalQuery`, `RackProof.Rack.recoverTarget` |
| `RACK-SERVER-NAME` | [`SERVER_NAME`](SPEC.md#server_name) | `RackProof.Rack.hostRegex`, `RackProof.Rack.expectations` |
| `RACK-ENV-SERVER-PROTOCOL` | [`SERVER_PROTOCOL`](SPEC.md#server_protocol) | `RackProof.Rack.expectations` |
| `RACK-SERVER-PORT` | [`SERVER_PORT`](SPEC.md#server_port) | `RackProof.Rack.expectations` |
| `RACK-ENV-CONTENT-FIELDS` | [`CONTENT_TYPE`](SPEC.md#content_type) | `RackProof.Rack.envKey`, `RackProof.Rack.expectations` |
| `RACK-ENV-CONTENT-LENGTH-PRESENCE` | [`CONTENT_LENGTH`](SPEC.md#content_length) | `RackProof.Rack.frame`, `RackProof.Rack.expectations` |
| `RACK-ENV-HTTP-FIELDS` | [`HTTP_` Headers](SPEC.md#http_-headers) | `RackProof.Rack.expectations`, `RackProof.Rack.combined`, `RackProof.Rack.combinedFor`, `RackProof.Rack.envKey`, `RackProof.HTTP.parseFieldLine_complete` |
| `RACK-ENV-HTTP-CORRESPONDENCE` | [`HTTP_` Headers](SPEC.md#http_-headers) | `RackProof.Rack.expectations` |
| `RACK-ENV-NO-HTTP-CONTENT` | [`HTTP_` Headers](SPEC.md#http_-headers) | `RackProof.Rack.expectations` |
| `RACK-URL-SCHEME` | [`rack.url_scheme`](SPEC.md#rackurl_scheme) | `RackProof.Rack.expectations` |
| `RACK-URL-SCHEME-LAST-HOP` | [`rack.url_scheme`](SPEC.md#rackurl_scheme) | `RackProof.Rack.expectations` |
| `RACK-PROTOCOL` | [`rack.protocol`](SPEC.md#rackprotocol) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-LOGGER` | [`rack.logger`](SPEC.md#racklogger) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-SESSION` | [`rack.session`](SPEC.md#racksession) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-MULTIPART-BUFFER-SIZE` | [`rack.multipart.buffer_size`](SPEC.md#rackmultipartbuffer_size) | `RackProof.Rack.environmentFacts` |
| `RACK-ENV-MULTIPART-TEMPFILE-FACTORY` | [`rack.multipart.tempfile_factory`](SPEC.md#rackmultiparttempfile_factory) | `RackProof.Rack.environmentFacts` |
| `RACK-CALLABLES` | [`rack.hijack`](SPEC.md#rackhijack-2) | `RackProof.Rack.environmentFacts` |
| `RACK-RESPONSE-FINISHED` | [`rack.response_finished`](SPEC.md#rackresponse_finished) | `RackProof.Rack.bodyFacts` |
| `RACK-RESPONSE-FINISHED-ORDER` | [`rack.response_finished`](SPEC.md#rackresponse_finished) | `RackProof.Rack.bodyFacts` |
| `RACK-RESPONSE-FINISHED-ERROR` | [`rack.response_finished`](SPEC.md#rackresponse_finished) | `RackProof.Rack.bodyFacts`, `RackProof.Rack.respond` |
| `RACK-EARLY-HINTS-PAYLOAD` | [Early Hints](SPEC.md#early-hints) | `RackProof.Rack.responseFor` |
| `RACK-INPUT-BODY` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.frame`, `RackProof.HTTP.decodeChunked` |
| `RACK-INPUT-INTERFACE` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.environmentFacts` |
| `RACK-INPUT-EOF` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.environmentFacts` |
| `RACK-INPUT-READ` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.inputFacts` |
| `RACK-INPUT-GETS` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.inputFacts`, `RackProof.Rack.lineCount` |
| `RACK-INPUT-EACH` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.inputFacts` |
| `RACK-INPUT-CLOSE` | [The Input Stream](SPEC.md#the-input-stream) | `RackProof.Rack.inputFacts` |
| `RACK-ERRORS-INTERFACE` | [The Error Stream](SPEC.md#the-error-stream) | `RackProof.Rack.environmentFacts` |
| `RACK-ERRORS-WRITABLE` | [The Error Stream](SPEC.md#the-error-stream) | `RackProof.Rack.bodyFacts` |
| `RACK-FULL-HIJACK` | [Full Hijack](SPEC.md#full-hijack) | `RackProof.Rack.respond` |
| `RACK-FULL-HIJACK-READ` | [Full Hijack](SPEC.md#full-hijack) | `RackProof.Rack.respond` |
| `RACK-PARTIAL-HIJACK` | [Partial Hijack](SPEC.md#partial-hijack) | `RackProof.Rack.respond` |
| `RACK-PARTIAL-HIJACK-BIDIRECTIONAL` | [Partial Hijack](SPEC.md#partial-hijack) | `RackProof.Rack.respond` |
| `RACK-RESPONSE-DELIVERED` | [The Response](SPEC.md#the-response) | `RackProof.Rack.judge` |
| `RACK-RESPONSE-RACK-HEADERS-HIDDEN` | [The Headers](SPEC.md#the-headers) | `RackProof.Rack.judgeWritten` |
| `RACK-RESPONSE-ARRAY-HEADERS` | [The Headers](SPEC.md#the-headers) | `RackProof.Rack.responseFor` |
| `RACK-RESPONSE-PROTOCOL-UPGRADE` | [The `rack.protocol` Header](SPEC.md#the-rackprotocol-header) | `RackProof.Rack.respond` |
| `RACK-BODY-EACH-PREFERRED` | [The Body](SPEC.md#the-body) | `RackProof.Rack.bodyFacts` |
| `RACK-BODY-CLOSED` | [The Body](SPEC.md#the-body) | `RackProof.Rack.bodyFacts` |
| `RACK-STREAMING-BODY-NO-CLOSE` | [The Body](SPEC.md#the-body) | `RackProof.Rack.bodyFacts` |
| `RACK-BODY-NOT-CONSUMED-AFTER-CLOSE` | [The Body](SPEC.md#the-body) | `RackProof.Rack.bodyFacts` |
| `RACK-BODY-TO-PATH` | [The Body](SPEC.md#the-body) | `RackProof.Rack.bodyFacts`, `RackProof.Rack.respond` |
| `RACK-BODY-EACH-ONCE` | [Enumerable Body](SPEC.md#enumerable-body) | `RackProof.Rack.bodyFacts` |
| `RACK-STREAMING-BODY-CALL` | [Streaming Body](SPEC.md#streaming-body) | `RackProof.Rack.bodyFacts` |
| `RACK-STREAMING-BODY-STREAM` | [Streaming Body](SPEC.md#streaming-body) | `RackProof.Rack.bodyFacts` |
| `RACK-STREAMING-BODY-WRITE` | [Streaming Body](SPEC.md#streaming-body) | `RackProof.Rack.respond` |
| `RACK-RFC3875-PATH-INFO-RESTRICTED` | [RFC 3875 §4.1.5](rfc3875.md#415-path_info) | `RackProof.Rack.objectionablePath`, `RackProof.Rack.decide` |
| `RACK-RFC3875-SERVER-PORT` | [RFC 3875 §4.1.15](rfc3875.md#4115-server_port) | `RackProof.Rack.authorityPort`, `RackProof.Rack.expectations`, `RackProof.Rack.environmentFacts`, `RackProof.Rack.authorityPort_digits`, `RackProof.Rack.judge_server_port_required` |
| `RACK-RFC3875-FIELD-REPEATED-SINGLETON` | [RFC 3875 §4.1.18](rfc3875.md#4118-protocol-specific-meta-variables) | `RackProof.Rack.decide`, `RackProof.Rack.singletonFields` |
| `RACK-RESPONSE-STATUS-INTEGER` | [The Status](SPEC.md#the-status) | `RackProof.Rack.writable` |
| `RACK-RFC3875-META-VAR-CASE` | [RFC 3875 §4.1](rfc3875.md#41-request-meta-variables) | `RackProof.Rack.environmentFacts`, `RackProof.Rack.expectations` |
| `RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED` | [RFC 3875 §6.3.1](rfc3875.md#631-content-type) | `RackProof.Rack.judgeWritten` |
