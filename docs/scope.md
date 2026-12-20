# Specification Scope Manifest

Every upstream specification in [sources.json](sources.json) is checked in verbatim in its entirety. This manifest provides forward coverage completeness from each underlying standard into Rack Proof: every section — and every single character — of every imported specification is explicitly classified below as one of four states:

- `in-scope` — modeled in Lean with at least one bound verbatim sentence or ABNF code block in this section (via primary `spec:`, `extra_specs`, or `code_blocks`), and no known open normative gaps.
- `partial` — partially modeled in Lean (has wired requirement(s)), with explicit remaining normative gap(s) documented in Rationale / Notes.
- `unmodeled` — in scope for plain-TCP HTTP/1.x origin servers implementing Rack 3, with specific target sentence(s) / ABNF recorded as planned requirements in `test/varar/unmodeled_spec.steps.rb` and not yet formalized in Lean.
- `out-of-scope` — explicitly excluded with a rationale (collapsed by default in `spec.html`, clickable to expand and read verbatim).

This manifest is enforced by Varar (`test/varar/scope.steps.rb`) and `test/documentation_test.rb`. Run `rake docs:scope` to print the current inventory of `partial` and `unmodeled` open gaps.

Every imported specification in docs/sources.json has a scope table in this manifest.

Every character of every imported specification is classified as in-scope, partial, unmodeled, or out-of-scope.

Every HTTP and Rack requirement in the Lean specification is mapped in this manifest.

No section quoted as normative authority in Lean is marked out-of-scope.

## Coverage Inventory

The scope inventory across all imported specifications is:

| Specification | In-scope sections | Partial sections | Unmodeled sections | Out-of-scope sections | In-scope chars | Partial chars | Unmodeled chars | Out-of-scope chars |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `docs/rack/SPEC.md` | 36 | 0 | 1 | 7 | 15576 | 0 | 93 | 1931 |
| `docs/rack/rfc3875.md` | 17 | 0 | 1 | 70 | 14687 | 0 | 2202 | 54599 |
| `docs/http/rfc9112.md` | 25 | 1 | 2 | 54 | 49944 | 1770 | 1745 | 47184 |
| `docs/http/rfc9110.md` | 78 | 0 | 5 | 227 | 129277 | 0 | 8050 | 317666 |
| `docs/http/rfc1945.md` | 24 | 0 | 4 | 79 | 45232 | 0 | 7257 | 69647 |
| `docs/http/rfc6265.md` | 4 | 0 | 0 | 62 | 8241 | 0 | 0 | 60988 |
| `docs/http/rfc6455.md` | 8 | 0 | 0 | 86 | 13995 | 0 | 0 | 126761 |
| `docs/http/rfc6585.md` | 3 | 0 | 0 | 21 | 2621 | 0 | 0 | 11951 |
| `docs/http/rfc9931.md` | 1 | 0 | 0 | 26 | 1581 | 0 | 0 | 16582 |
| `docs/http/rfc3986.md` | 20 | 0 | 0 | 62 | 38132 | 0 | 0 | 87596 |
| `docs/http/rfc5234.md` | 2 | 0 | 0 | 29 | 3320 | 0 | 0 | 19275 |
| `docs/http/rfc5789.md` | 0 | 0 | 0 | 20 | 0 | 0 | 0 | 19172 |
| `docs/http/rfc6874.md` | 1 | 0 | 0 | 14 | 3137 | 0 | 0 | 13701 |
| `docs/http/rfc7239.md` | 0 | 0 | 0 | 35 | 0 | 0 | 0 | 30883 |
| `docs/http/rfc7405.md` | 1 | 0 | 0 | 11 | 1432 | 0 | 0 | 4414 |
| `docs/http/rfc8297.md` | 1 | 0 | 0 | 14 | 4055 | 0 | 0 | 7572 |
| `docs/http/rfc9111.md` | 0 | 0 | 0 | 75 | 0 | 0 | 0 | 77094 |
| `docs/http/rfc2119.md` | 1 | 0 | 0 | 11 | 703 | 0 | 0 | 3510 |
| **Total** | 222 | 1 | 13 | 903 | 331933 | 1770 | 19347 | 970526 |

## Rack 3.2.9 Specification

The scope of "docs/rack/SPEC.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| Rack Specification | out-of-scope | — | Informative introduction and Rack::Lint guidance |
| The Application | in-scope | `RACK-APP-INVOKED-ONCE` | — |
| The Request Environment | in-scope | `RACK-ENV-HASH` | — |
| CGI Variables | in-scope | `RACK-CGI-BINARY`, `RACK-ENV-CGI-STRING-VALUES`, `RACK-ENV-RACK-PREFIX-RESERVED` | Keys not defined by the Rack specification (other than `HTTP_*` uppercase headers) are treated as undefined behavior rather than required to contain a dot |
| `REQUEST_METHOD` | in-scope | `RACK-ENV-REQUEST-METHOD`, `RACK-METHOD-FAITHFUL` | — |
| `SCRIPT_NAME` | in-scope | `RACK-ENV-SCRIPT-NAME` | — |
| `PATH_INFO` | in-scope | `RACK-ENV-PATH-INFO`, `RACK-OPTIONS-ASTERISK`, `RACK-PATH-INFO-FORM` | — |
| `QUERY_STRING` | in-scope | `RACK-ENV-QUERY-STRING` | — |
| `SERVER_NAME` | in-scope | `RACK-SERVER-NAME` | — |
| `SERVER_PROTOCOL` | in-scope | `RACK-ENV-SERVER-PROTOCOL` | — |
| `SERVER_PORT` | in-scope | `RACK-SERVER-PORT` | Presence and listening-port accuracy on non-standard ports enforced by `RACK-RFC3875-SERVER-PORT` |
| `CONTENT_TYPE` | in-scope | `RACK-ENV-CONTENT-FIELDS` | — |
| `CONTENT_LENGTH` | in-scope | `RACK-ENV-CONTENT-LENGTH-PRESENCE` | — |
| `HTTP_HOST` | out-of-scope | — | Host authority validation covered by `HTTP-HOST-*` and `RACK-ENV-HTTP-FIELDS` |
| `HTTP_` Headers | in-scope | `RACK-ENV-HTTP-CORRESPONDENCE`, `RACK-ENV-HTTP-FIELDS`, `RACK-ENV-NO-HTTP-CONTENT` | — |
| Rack-Specific Variables | in-scope | — | Introductory section; normative rules in child `rack.*` subsections |
| `rack.url_scheme` | in-scope | `RACK-URL-SCHEME`, `RACK-URL-SCHEME-LAST-HOP` | — |
| `rack.protocol` | in-scope | `RACK-PROTOCOL` | — |
| `rack.session` | in-scope | `RACK-ENV-SESSION` | — |
| `rack.logger` | in-scope | `RACK-ENV-LOGGER` | — |
| `rack.multipart.buffer_size` | in-scope | `RACK-ENV-MULTIPART-BUFFER-SIZE` | — |
| `rack.multipart.tempfile_factory` | in-scope | `RACK-ENV-MULTIPART-TEMPFILE-FACTORY` | — |
| `rack.hijack?` | in-scope | — | Partial-hijack capability flag covered under Partial Hijack |
| `rack.hijack` | in-scope | `RACK-CALLABLES` | — |
| `rack.early_hints` | in-scope | — | Early hints callable covered under `RACK-CALLABLES` and Early Hints |
| `rack.input` | out-of-scope | — | Cross-reference to The Input Stream |
| `rack.errors` | out-of-scope | — | Cross-reference to The Error Stream |
| `rack.response_finished` | in-scope | `RACK-RESPONSE-FINISHED`, `RACK-RESPONSE-FINISHED-ERROR`, `RACK-RESPONSE-FINISHED-ORDER` | — |
| The Input Stream | in-scope | `RACK-INPUT-BODY`, `RACK-INPUT-CLOSE`, `RACK-INPUT-EACH`, `RACK-INPUT-EOF`, `RACK-INPUT-GETS`, `RACK-INPUT-INTERFACE`, `RACK-INPUT-READ` | — |
| The Error Stream | in-scope | `RACK-ERRORS-INTERFACE`, `RACK-ERRORS-WRITABLE` | — |
| Hijacking | out-of-scope | — | Overview of full and partial hijacking; normative rules in child subsections |
| Full Hijack | in-scope | `RACK-FULL-HIJACK` | — |
| Partial Hijack | in-scope | `RACK-PARTIAL-HIJACK` | — |
| Early Hints | in-scope | `RACK-EARLY-HINTS-PAYLOAD` | — |
| The Response | in-scope | `RACK-RESPONSE-DELIVERED` | — |
| The Status | unmodeled | — | Planned (`RACK-RESPONSE-STATUS-INTEGER`): Enforce Rack 3 response status integer >= 100 as a dedicated Rack requirement (currently only checked under security policy) |
| The Headers | in-scope | `RACK-RESPONSE-ARRAY-HEADERS`, `RACK-RESPONSE-RACK-HEADERS-HIDDEN` | — |
| The `content-type` Header | out-of-scope | — | Rack application response-tuple constraint (`Rack::Lint`); RFC 9110 does not forbid `Content-Type` on `204`/`304` |
| The `content-length` Header | in-scope | — | No-content `1xx`/`204` `Content-Length` prohibition enforced by `HTTP-NO-CONTENT-STATUS` (app-side `304` rule belongs to `Rack::Lint`; RFC 9110 §8.6 permits `Content-Length` on `304`) |
| The `rack.protocol` Header | in-scope | `RACK-RESPONSE-PROTOCOL-UPGRADE` | — |
| The Body | in-scope | `RACK-BODY-CLOSED`, `RACK-BODY-EACH-PREFERRED`, `RACK-BODY-NOT-CONSUMED-AFTER-CLOSE`, `RACK-BODY-TO-PATH` | — |
| Enumerable Body | in-scope | `RACK-BODY-EACH-ONCE` | — |
| Streaming Body | in-scope | `RACK-STREAMING-BODY-CALL`, `RACK-STREAMING-BODY-STREAM`, `RACK-STREAMING-BODY-WRITE` | — |
| Thanks | out-of-scope | — | Informative acknowledgements |

## RFC 3875 — The Common Gateway Interface (CGI) Version 1.1

The scope of "docs/rack/rfc3875.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 3875 — The Common Gateway Interface (CGI) Version 1.1 | out-of-scope | — | RFC header block and document metadata |
| Status of this Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| IESG Note | out-of-scope | — | Informative IESG note |
| Abstract | out-of-scope | — | Informative document abstract |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative CGI/1.1 introduction and terminology |
| 1.1. Purpose | out-of-scope | — | Informative CGI/1.1 introduction and terminology |
| 1.2. Requirements | out-of-scope | — | Informative CGI/1.1 introduction and terminology |
| 1.3. Specifications | out-of-scope | — | Informative CGI/1.1 introduction and terminology |
| 1.4. Terminology | out-of-scope | — | Informative CGI/1.1 introduction and terminology |
| 2. Notational Conventions and Generic Grammar | out-of-scope | — | CGI/1.1 ABNF notation and URL encoding conventions |
| 2.1. Augmented BNF | out-of-scope | — | CGI/1.1 ABNF notation and URL encoding conventions |
| 2.2. Basic Rules | out-of-scope | — | CGI/1.1 ABNF notation and URL encoding conventions |
| 2.3. URL Encoding | out-of-scope | — | CGI/1.1 ABNF notation and URL encoding conventions |
| 3. Invoking the Script | out-of-scope | — | CGI script selection, Script-URI, and process execution model not used by Rack |
| 3.1. Server Responsibilities | in-scope | — | Server translation and protocol conformance responsibility; quoted by `RACK-ENV-NO-HTTP-CONTENT` |
| 3.2. Script Selection | out-of-scope | — | CGI script selection, Script-URI, and process execution model not used by Rack |
| 3.3. The Script-URI | out-of-scope | — | CGI script selection, Script-URI, and process execution model not used by Rack |
| 3.4. Execution | out-of-scope | — | CGI script selection, Script-URI, and process execution model not used by Rack |
| 4. The CGI Request | out-of-scope | — | CGI request meta-variable model adopted by Rack SPEC |
| 4.1. Request Meta-Variables | unmodeled | — | Planned (`RACK-RFC3875-META-VAR-CASE`): Enforce case-insensitive uniqueness of CGI meta-variable names and case-sensitivity of their values |
| 4.1.1. AUTH_TYPE | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.2. CONTENT_LENGTH | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.3. CONTENT_TYPE | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.4. GATEWAY_INTERFACE | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.5. PATH_INFO | in-scope | `RACK-RFC3875-PATH-INFO-RESTRICTED` | — |
| 4.1.6. PATH_TRANSLATED | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.7. QUERY_STRING | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.8. REMOTE_ADDR | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.9. REMOTE_HOST | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.10. REMOTE_IDENT | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.11. REMOTE_USER | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.12. REQUEST_METHOD | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.13. SCRIPT_NAME | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.14. SERVER_NAME | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.15. SERVER_PORT | in-scope | `RACK-RFC3875-SERVER-PORT` | — |
| 4.1.16. SERVER_PROTOCOL | in-scope | — | CGI meta-variable adopted by Rack SPEC (modeled under corresponding `RACK-*` rules) |
| 4.1.17. SERVER_SOFTWARE | out-of-scope | — | CGI meta-variable not required or adopted by Rack 3 SPEC |
| 4.1.18. Protocol-Specific Meta-Variables | in-scope | `RACK-RFC3875-FIELD-REPEATED-SINGLETON` | — |
| 4.2. Request Message-Body | in-scope | — | Request body transfer-coding removal and length delivery; quoted by `RACK-INPUT-BODY`, `RACK-ENV-CONTENT-FIELDS`, and `HTTP-TRANSFER-CODING-UNKNOWN` |
| 4.3. Request Methods | out-of-scope | — | CGI method dispatch conventions and script command line not used by Rack |
| 4.3.1. GET | out-of-scope | — | CGI method dispatch conventions and script command line not used by Rack |
| 4.3.2. POST | out-of-scope | — | CGI method dispatch conventions and script command line not used by Rack |
| 4.3.3. HEAD | in-scope | — | Server discarding script body on `HEAD`; quoted by `HTTP-HEAD-NO-CONTENT` |
| 4.3.4. Protocol-Specific Methods | in-scope | — | Server handling of protocol-specific methods; quoted by `RACK-METHOD-FAITHFUL` |
| 4.4. The Script Command Line | out-of-scope | — | CGI method dispatch conventions and script command line not used by Rack |
| 5. NPH Scripts | out-of-scope | — | Non-Parsed Header (NPH) CGI scripts not used by Rack |
| 5.1. Identification | out-of-scope | — | Non-Parsed Header (NPH) CGI scripts not used by Rack |
| 5.2. NPH Response | out-of-scope | — | Non-Parsed Header (NPH) CGI scripts not used by Rack |
| 6. CGI Response | out-of-scope | — | CGI response framing context for server header translation and unmodified body delivery (§6.3.1, §6.3.4, §6.4) |
| 6.1. Response Handling | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.2. Response Types | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.2.1. Document Response | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.2.2. Local Redirect Response | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.2.3. Client Redirect Response | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.2.4. Client Redirect Response with Document | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.3. Response Header Fields | out-of-scope | — | CGI response framing context for server header translation and unmodified body delivery (§6.3.1, §6.3.4, §6.4) |
| 6.3.1. Content-Type | in-scope | `RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED` | — |
| 6.3.2. Location | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.3.3. Status | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.3.4. Protocol-Specific Header Fields | in-scope | — | Server resolution of script vs server header conflicts; quoted by `HTTP-RESPONSE-FIELD-NOT-REPEATED` and `RackProof.Rack.removableFields` |
| 6.3.5. Extension Header Fields | out-of-scope | — | CGI stdout response types (`Location`, `Status`, `X-CGI-*`, local/client redirects) superseded by Rack 3 response tuples |
| 6.4. Response Message-Body | in-scope | — | Unmodified full response body delivery until EOF; quoted by `RACK-RESPONSE-DELIVERED` |
| 7. System Specifications | out-of-scope | — | OS-specific CGI environment conventions (AmigaDOS, UNIX, EBCDIC/POSIX) |
| 7.1. AmigaDOS | out-of-scope | — | OS-specific CGI environment conventions (AmigaDOS, UNIX, EBCDIC/POSIX) |
| 7.2. UNIX | out-of-scope | — | OS-specific CGI environment conventions (AmigaDOS, UNIX, EBCDIC/POSIX) |
| 7.3. EBCDIC/POSIX | out-of-scope | — | OS-specific CGI environment conventions (AmigaDOS, UNIX, EBCDIC/POSIX) |
| 8. Implementation | out-of-scope | — | Informative CGI server and script implementation notes |
| 8.1. Recommendations for Servers | out-of-scope | — | Informative CGI server and script implementation notes |
| 8.2. Recommendations for Scripts | out-of-scope | — | Informative CGI server and script implementation notes |
| 9. Security Considerations | out-of-scope | — | Informative CGI security considerations |
| 9.1. Safe Methods | out-of-scope | — | Informative CGI security considerations |
| 9.2. Header Fields Containing Sensitive Information | out-of-scope | — | Informative CGI security considerations |
| 9.3. Data Privacy | out-of-scope | — | Informative CGI security considerations |
| 9.4. Information Security Model | out-of-scope | — | Informative CGI security considerations |
| 9.5. Script Interference with the Server | out-of-scope | — | Informative CGI security considerations |
| 9.6. Data Length and Buffering Considerations | out-of-scope | — | Informative CGI security considerations |
| 9.7. Stateless Processing | out-of-scope | — | Informative CGI security considerations |
| 9.8. Relative Paths | out-of-scope | — | Informative CGI security considerations |
| 9.9. Non-parsed Header Output | out-of-scope | — | Informative CGI security considerations |
| 10. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| 11. References | out-of-scope | — | Normative and informative references |
| 11.1. Normative References | out-of-scope | — | Normative and informative references |
| 11.2. Informative References | out-of-scope | — | Normative and informative references |
| 12. Authors' Addresses | out-of-scope | — | Author contact information |
| 13. Full Copyright Statement | out-of-scope | — | IETF copyright boilerplate |
| Acknowledgement | out-of-scope | — | Informative acknowledgements |

## RFC 9112 — HTTP/1.1

The scope of "docs/http/rfc9112.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 9112 — HTTP/1.1 | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative HTTP/1.1 introduction, requirements notation, and ABNF conventions |
| 1.1. Requirements Notation | out-of-scope | — | Informative HTTP/1.1 introduction, requirements notation, and ABNF conventions |
| 1.2. Syntax Notation | out-of-scope | — | Informative HTTP/1.1 introduction, requirements notation, and ABNF conventions |
| 2. Message | out-of-scope | — | HTTP/1.1 message grammar implemented by `RackProof.HTTP.Head` |
| 2.1. Message Format | in-scope | — | HTTP/1.1 message grammar implemented by `RackProof.HTTP.Head` |
| 2.2. Message Parsing | in-scope | `HTTP-LEADING-EMPTY-LINE`, `HTTP-LINE-TERMINATOR`, `HTTP-MALFORMED-CLOSE`, `HTTP-OCTET-PARSING`, `HTTP-WHITESPACE-BEFORE-FIELDS` | — |
| 2.3. HTTP Version | in-scope | `HTTP-VERSION-SYNTAX` | — |
| 3. Request Line | in-scope | `HTTP-REQUEST-LINE-WHITESPACE`, `HTTP-TARGET-TOO-LONG` | — |
| 3.1. Method | in-scope | — | Method token grammar implemented by `RackProof.HTTP.parseRequestLine` |
| 3.2. Request Target | in-scope | `HTTP-HOST-DUPLICATE`, `HTTP-HOST-INVALID`, `HTTP-HOST-MISSING`, `HTTP-REQUEST-TARGET-INVALID` | — |
| 3.2.1. origin-form | unmodeled | — | Planned (`HTTP-ORIGIN-FORM-SYNTAX`): Formalize origin-form request-target ABNF validation as a dedicated Lean requirement |
| 3.2.2. absolute-form | in-scope | `HTTP-TARGET-ABSOLUTE-FORM` | — |
| 3.2.3. authority-form | unmodeled | — | Planned (`HTTP-AUTHORITY-FORM-SYNTAX`): Formalize authority-form request-target ABNF and its restriction to CONNECT as a dedicated Lean requirement |
| 3.2.4. asterisk-form | in-scope | — | asterisk-form request-target grammar for `OPTIONS`, implemented by `RackProof.Rack.classifyTarget` |
| 3.3. Reconstructing the Target URI | in-scope | `HTTP-EMPTY-AUTHORITY` | — |
| 4. Status Line | in-scope | — | HTTP/1.1 response status-line syntax enforced by `HTTP-RESPONSE-SYNTAX` and `ResponseParser` |
| 5. Field Syntax | out-of-scope | — | HTTP/1.1 header field-line ABNF grammar implemented by `RackProof.HTTP.parseFieldLine` |
| 5.1. Field Line Parsing | in-scope | `HTTP-FIELD-WS-BEFORE-COLON` | — |
| 5.2. Obsolete Line Folding | in-scope | `HTTP-OBS-FOLD` | — |
| 6. Message Body | out-of-scope | — | HTTP/1.1 message body overview; normative framing rules in §6.1–§6.3 |
| 6.1. Transfer-Encoding | in-scope | `HTTP-NO-CHUNKED-TO-1.0`, `HTTP-RESPONSE-CHUNKED-ONCE`, `HTTP-RESPONSE-TRANSFER-CODING-FINAL`, `HTTP-TRANSFER-CODING-UNKNOWN`, `HTTP-TRANSFER-ENCODING-CLOSE`, `HTTP-TRANSFER-ENCODING-IN-1.0` | — |
| 6.2. Content-Length | in-scope | `HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE` | — |
| 6.3. Message Body Length | in-scope | `HTTP-BODY-INCOMPLETE`, `HTTP-CONTENT-LENGTH-INVALID`, `HTTP-FRAMING-ERROR-CLOSE`, `HTTP-LENGTH-REQUIRED`, `HTTP-NO-CONTENT-STATUS`, `HTTP-RESPONSE-LENGTH-DELIMITED`, `HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH`, `HTTP-TRANSFER-ENCODING-NOT-CHUNKED` | — |
| 7. Transfer Codings | out-of-scope | — | Transfer codings grammar; normative rules in §6.1 and §7.1 |
| 7.1. Chunked Transfer Coding | in-scope | `HTTP-CHUNK-SIZE-OVERFLOW`, `HTTP-CHUNKED-MALFORMED`, `HTTP-CHUNKED-PARAMETERS` | — |
| 7.1.1. Chunk Extensions | in-scope | `HTTP-CHUNK-EXT-IGNORED` | — |
| 7.1.2. Chunked Trailer Section | in-scope | — | Chunked trailer section syntax implemented by `RackProof.HTTP.trailerSection` |
| 7.1.3. Decoding Chunked | in-scope | — | Chunked decoding algorithm implemented by `RackProof.HTTP.decodeChunked` |
| 7.2. Transfer Codings for Compression | in-scope | `HTTP-COMPRESSION-CODING-PARAMS` | — |
| 7.3. Transfer Coding Registry | out-of-scope | — | IANA Transfer Coding Registry procedures |
| 7.4. Negotiating Transfer Codings | in-scope | — | Transfer coding negotiation covered by `HTTP-RESPONSE-TE-NEGOTIATED` |
| 8. Handling Incomplete Messages | in-scope | — | Incomplete message handling covered by `HTTP-BODY-INCOMPLETE`, `SEC-BODY-ERROR-NOT-COMPLETED`, and `SEC-RESPONSE-LENGTH-MISMATCH` |
| 9. Connection Management | out-of-scope | — | HTTP/1.1 connection management overview; normative rules in §9.3, §9.5, and §9.6 |
| 9.1. Establishment | out-of-scope | — | Informative transport-independence note (TCP connection establishment is outside HTTP/1.1) |
| 9.2. Associating a Response to a Request | out-of-scope | — | Client-side response-to-request correlation |
| 9.3. Persistence | in-scope | `HTTP-1.0-CLOSE`, `HTTP-NON-PERSISTENT-CLOSE`, `HTTP-PERSISTENT-CONNECTIONS`, `HTTP-READ-BODY-OR-CLOSE` | — |
| 9.3.1. Retrying Requests | out-of-scope | — | Client-only request retry behavior |
| 9.3.2. Pipelining | in-scope | `HTTP-PIPELINE-ORDER` | — |
| 9.4. Concurrency | out-of-scope | — | Client connection concurrency and pooling guidance (server connection isolation covered by `SEC-CONNECTION-ISOLATION`) |
| 9.5. Failures and Timeouts | partial | `HTTP-CLIENT-CLOSE-HONORED` | Graceful close (`FIN`) when timing out a connection (`SHOULD`) not modeled; wall-clock timeout durations excluded |
| 9.6. Tear-down | in-scope | `HTTP-CLOSE-AFTER-CLOSE-SENT`, `HTTP-CONNECTION-CLOSE`, `HTTP-CONNECTION-CLOSE-ANNOUNCED` | — |
| 9.7. TLS Connection Initiation | out-of-scope | — | TLS/HTTPS connection initiation and closure (plain-TCP scope only) |
| 9.8. TLS Connection Closure | out-of-scope | — | TLS/HTTPS connection initiation and closure (plain-TCP scope only) |
| 10. Enclosing Messages as Data | out-of-scope | — | Media type registrations (`message/http`, `application/http`) for encapsulating HTTP messages |
| 10.1. Media Type message/http | out-of-scope | — | Media type registrations (`message/http`, `application/http`) for encapsulating HTTP messages |
| 10.2. Media Type application/http | out-of-scope | — | Media type registrations (`message/http`, `application/http`) for encapsulating HTTP messages |
| 11. Security Considerations | out-of-scope | — | Informative security considerations (normative protections modeled in §2–§9 and `docs/security.md`) |
| 11.1. Response Splitting | out-of-scope | — | Informative security considerations (normative protections modeled in §2–§9 and `docs/security.md`) |
| 11.2. Request Smuggling | out-of-scope | — | Informative security considerations (normative protections modeled in §2–§9 and `docs/security.md`) |
| 11.3. Message Integrity | out-of-scope | — | Informative security considerations (normative protections modeled in §2–§9 and `docs/security.md`) |
| 11.4. Message Confidentiality | out-of-scope | — | Informative security considerations (normative protections modeled in §2–§9 and `docs/security.md`) |
| 12. IANA Considerations | out-of-scope | — | IANA registration tables and procedures |
| 12.1. Field Name Registration | out-of-scope | — | IANA registration tables and procedures |
| 12.2. Media Type Registration | out-of-scope | — | IANA registration tables and procedures |
| 12.3. Transfer Coding Registration | out-of-scope | — | IANA registration tables and procedures |
| 12.4. ALPN Protocol ID Registration | out-of-scope | — | IANA registration tables and procedures |
| 13. References | out-of-scope | — | Normative and informative references |
| 13.1. Normative References | out-of-scope | — | Normative and informative references |
| 13.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Collected ABNF | out-of-scope | — | Informative collected ABNF summary (normative rules defined inline in §2–§7) |
| Appendix B. Differences between HTTP and MIME | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.1. MIME-Version | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.2. Conversion to Canonical Form | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.3. Conversion of Date Formats | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.4. Conversion of Content-Encoding | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.5. Conversion of Content-Transfer-Encoding | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| B.6. MHTML and Line Length Limitations | out-of-scope | — | Informative comparison between HTTP/1.1 and MIME |
| Appendix C. Changes from Previous RFCs | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.1. Changes from HTTP/0.9 | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.2. Changes from HTTP/1.0 | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.2.1. Multihomed Web Servers | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.2.2. Keep-Alive Connections | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.2.3. Introduction of Transfer-Encoding | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| C.3. Changes from RFC 7230 | out-of-scope | — | Informative changelog from HTTP/0.9, HTTP/1.0, and RFC 7230 |
| Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Index | out-of-scope | — | Informative document index |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 9110 — HTTP Semantics

The scope of "docs/http/rfc9110.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 9110 — HTTP Semantics | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative HTTP semantics introduction, history, and obsoleted RFC list |
| 1.1. Purpose | out-of-scope | — | Informative HTTP semantics introduction, history, and obsoleted RFC list |
| 1.2. History and Evolution | out-of-scope | — | Informative HTTP semantics introduction, history, and obsoleted RFC list |
| 1.3. Core Semantics | out-of-scope | — | Informative HTTP semantics introduction, history, and obsoleted RFC list |
| 1.4. Specifications Obsoleted by This Document | out-of-scope | — | Informative HTTP semantics introduction, history, and obsoleted RFC list |
| 2. Conformance | out-of-scope | — | Conformance overview; normative rules in §2.2–§2.5 |
| 2.1. Syntax Notation | out-of-scope | — | ABNF syntax notation conventions |
| 2.2. Requirements Notation | in-scope | `HTTP-RESPONSE-ROLE-ELEMENTS`, `HTTP-RESPONSE-SYNTAX` | — |
| 2.3. Length Requirements | in-scope | — | Protocol element length limits covered by `HTTP-FIELDS-TOO-LARGE`, `HTTP-TARGET-TOO-LONG`, and `SEC-SIZE-LIMITS` |
| 2.4. Error Handling | in-scope | — | Error handling and recovery permissions referenced across lenient `HTTP-*` rules |
| 2.5. Protocol Version | in-scope | — | Protocol version semantics covered by `HTTP-VERSION-MAJOR`, `HTTP-VERSION-MINOR`, and `HTTP-RESPONSE-VERSION` |
| 3. Terminology and Core Concepts | out-of-scope | — | Core terminology; connection state rule in §3.3 |
| 3.1. Resources | out-of-scope | — | Informative terminology and architectural overview |
| 3.2. Representations | out-of-scope | — | Informative terminology and architectural overview |
| 3.3. Connections, Clients, and Servers | in-scope | `HTTP-CONNECTION-NO-CARRYOVER` | — |
| 3.4. Messages | out-of-scope | — | Informative terminology and architectural overview |
| 3.5. User Agents | out-of-scope | — | Client/user-agent role definition |
| 3.6. Origin Server | out-of-scope | — | Informative terminology and architectural overview |
| 3.7. Intermediaries | out-of-scope | — | Proxy and intermediary role definitions |
| 3.8. Caches | out-of-scope | — | HTTP caching terminology (RFC 9111 outside scope) |
| 3.9. Example Message Exchange | out-of-scope | — | Informative terminology and architectural overview |
| 4. Identifiers in HTTP | out-of-scope | — | HTTP URI identifier rules; normative rules in §4.1 and §4.2.1–§4.2.4 |
| 4.1. URI References | in-scope | `HTTP-REQUEST-LINE-8000` | — |
| 4.2. HTTP-Related URI Schemes | out-of-scope | — | HTTP URI identifier rules; normative rules in §4.1 and §4.2.1–§4.2.4 |
| 4.2.1. http URI Scheme | in-scope | `HTTP-URI-EMPTY-HOST` | — |
| 4.2.2. https URI Scheme | in-scope | — | `https` URI empty-host rejection quoted by `HTTP-URI-EMPTY-HOST` for `absolute-form` targets (TLS transport remains outside plain-TCP scope) |
| 4.2.3. http(s) Normalization and Comparison | in-scope | `HTTP-URI-NORMALIZATION` | — |
| 4.2.4. Deprecation of userinfo in http(s) URIs | in-scope | `HTTP-TARGET-USERINFO` | — |
| 4.2.5. http(s) References with Fragment Identifiers | out-of-scope | — | Client-side URI fragment identifier handling (not transmitted on the wire) |
| 4.3. Authoritative Access | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 4.3.1. URI Origin | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 4.3.2. http Origins | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 4.3.3. https Origins | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 4.3.4. https Certificate Verification | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 4.3.5. IP-ID Reference Identity | out-of-scope | — | Client origin determination and HTTPS certificate verification |
| 5. Fields | out-of-scope | — | HTTP fields overview; normative rules in §5.1–§5.6 |
| 5.1. Field Names | in-scope | — | Field name token grammar and case-insensitivity implemented by `RackProof.HTTP.parseFieldLine` |
| 5.2. Field Lines and Combined Field Value | in-scope | — | Field line combining semantics implemented by `RackProof.Rack.combined` and `RACK-ENV-HTTP-FIELDS` |
| 5.3. Field Order | in-scope | `HTTP-RESPONSE-FIELD-NOT-REPEATED` | — |
| 5.4. Field Limits | in-scope | `HTTP-FIELDS-TOO-LARGE` | — |
| 5.5. Field Values | in-scope | `HTTP-FIELD-VALUE-CONTROL`, `HTTP-FIELD-VALUE-NUL` | — |
| 5.6. Common Rules for Defining Field Values | out-of-scope | — | Common field value ABNF grammar (lists, tokens, quoted-strings, comments, parameters) |
| 5.6.1. Lists (#rule ABNF Extension) | out-of-scope | — | Common field value ABNF grammar (lists, tokens, quoted-strings, comments, parameters) |
| 5.6.1.1. Sender Requirements | in-scope | `HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT` | — |
| 5.6.1.2. Recipient Requirements | in-scope | `HTTP-LIST-EMPTY-ELEMENTS` | — |
| 5.6.2. Tokens | in-scope | — | Common field value ABNF grammar (lists, tokens, quoted-strings, comments, parameters) |
| 5.6.3. Whitespace | in-scope | `HTTP-FIELD-WHITESPACE-NORMALIZED`, `HTTP-RESPONSE-COMMON-FORM` | — |
| 5.6.4. Quoted Strings | in-scope | — | Common field value ABNF grammar (lists, tokens, quoted-strings, comments, parameters) |
| 5.6.5. Comments | unmodeled | — | Planned (`HTTP-FIELD-COMMENTS-SYNTAX`): Formalize HTTP field comment ABNF and restrict comments to fields whose grammar permits them |
| 5.6.6. Parameters | in-scope | — | Common field value ABNF grammar (lists, tokens, quoted-strings, comments, parameters) |
| 5.6.7. Date/Time Formats | in-scope | `HTTP-RESPONSE-DATE-FORMAT` | — |
| 6. Message Abstraction | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.1. Framing and Completeness | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.2. Control Data | in-scope | `HTTP-RESPONSE-VERSION`, `HTTP-RESPONSE-VERSION-CONFORMANT`, `HTTP-VERSION-MINOR` | — |
| 6.3. Header Fields | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.4. Content | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.4.1. Content Semantics | out-of-scope | — | Application-owned content semantics and resource identification |
| 6.4.2. Identifying Content | out-of-scope | — | Application-owned content semantics and resource identification |
| 6.5. Trailer Fields | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.5.1. Limitations on Use of Trailers | in-scope | `HTTP-RESPONSE-TRAILER-FIELDS`, `HTTP-TRAILER-NOT-MERGED` | — |
| 6.5.2. Processing Trailer Fields | in-scope | — | Trailer field processing covered by `HTTP-TRAILER-NOT-MERGED` |
| 6.6. Message Metadata | out-of-scope | — | HTTP message abstraction; normative framing and metadata rules in child sections |
| 6.6.1. Date | in-scope | `HTTP-DATE-ACCURATE`, `HTTP-DATE-ORIGIN` | — |
| 6.6.2. Trailer | in-scope | `HTTP-RESPONSE-TRAILER-DECLARED` | — |
| 7. Routing HTTP Messages | out-of-scope | — | Message routing overview; origin-server Host, Connection, and Upgrade rules in §7.2, §7.6.1, and §7.8 |
| 7.1. Determining the Target Resource | unmodeled | — | Planned (`HTTP-METHOD-SPECIFIC-TARGET-FORMS`): Require rejecting authority-form on non-CONNECT and asterisk-form on non-OPTIONS requests under RFC 9110 §7.1 |
| 7.2. Host and :authority | in-scope | — | `Host = uri-host [ ":" port ]` and non-digit port rejection (`port = *DIGIT`) enforced by `HTTP-HOST-INVALID` (`isHostValue`, `isHostValue_iff`, `isHostValue_port_digits`) |
| 7.3. Routing Inbound Requests | out-of-scope | — | Client, cache, and proxy request routing |
| 7.3.1. To a Cache | out-of-scope | — | Client, cache, and proxy request routing |
| 7.3.2. To a Proxy | out-of-scope | — | Client, cache, and proxy request routing |
| 7.3.3. To the Origin | out-of-scope | — | Client, cache, and proxy request routing |
| 7.4. Rejecting Misdirected Requests | in-scope | `HTTP-MISDIRECTED-HTTPS` | — |
| 7.5. Response Correlation | out-of-scope | — | Client-side response correlation |
| 7.6. Message Forwarding | out-of-scope | — | Proxy/intermediary message forwarding (origin-server `Connection` option rules in §7.6.1) |
| 7.6.1. Connection | in-scope | `HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY`, `HTTP-RESPONSE-HOP-FIELD-LISTED` | — |
| 7.6.2. Max-Forwards | out-of-scope | — | Proxy/intermediary forwarding headers (`Max-Forwards`, `Via`) |
| 7.6.3. Via | out-of-scope | — | Proxy/intermediary forwarding headers (`Max-Forwards`, `Via`) |
| 7.7. Message Transformations | out-of-scope | — | Proxy/intermediary message transformations |
| 7.8. Upgrade | in-scope | `HTTP-UPGRADE-101-HEADER`, `HTTP-UPGRADE-426`, `HTTP-UPGRADE-EXPECT-CONTINUE`, `HTTP-UPGRADE-IGNORED-IN-1.0`, `HTTP-UPGRADE-ONLY-OFFERED` | — |
| 8. Representation Data and Metadata | out-of-scope | — | Representation metadata overview; server framing rules in §8.3 and §8.6 |
| 8.1. Representation Data | out-of-scope | — | Application-owned representation data and metadata model |
| 8.2. Representation Metadata | out-of-scope | — | Application-owned representation data and metadata model |
| 8.3. Content-Type | in-scope | `HTTP-RESPONSE-CONTENT-TYPE` | — |
| 8.3.1. Media Type | in-scope | — | `media-type` ABNF grammar enforced on server-generated `Content-Type` by `RackProof.Rack.strictMediaType` under `HTTP-RESPONSE-SYNTAX` |
| 8.3.2. Charset | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.3.3. Multipart Types | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.4. Content-Encoding | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.4.1. Content Codings | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.4.1.1. Compress Coding | in-scope | — | `x-compress`/`compress` and `x-gzip`/`gzip` alias rules imported by RFC 9112 §7.2; quoted by `HTTP-TRANSFER-CODING-UNKNOWN` and `HTTP-TRANSFER-ENCODING-NOT-CHUNKED` |
| 8.4.1.2. Deflate Coding | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.4.1.3. Gzip Coding | in-scope | — | `x-compress`/`compress` and `x-gzip`/`gzip` alias rules imported by RFC 9112 §7.2; quoted by `HTTP-TRANSFER-CODING-UNKNOWN` and `HTTP-TRANSFER-ENCODING-NOT-CHUNKED` |
| 8.5. Content-Language | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.5.1. Language Tags | out-of-scope | — | Application-owned charsets, multipart media types, content encodings, and content languages |
| 8.6. Content-Length | in-scope | `HTTP-CONTENT-LENGTH-OVERFLOW`, `HTTP-CONTENT-LENGTH-REPEATED`, `HTTP-HEAD-CONTENT-LENGTH`, `HTTP-RESPONSE-CONTENT-LENGTH-304`, `HTTP-RESPONSE-CONTENT-LENGTH-KNOWN` | — |
| 8.7. Content-Location | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8. Validator Fields | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.1. Weak versus Strong | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.2. Last-Modified | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.2.1. Generation | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.2.2. Comparison | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.3. ETag | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.3.1. Generation | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.3.2. Comparison | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 8.8.3.3. Example: Entity Tags Varying on Content-Negotiated Resources | out-of-scope | — | Application-owned representation location and caching validator fields (`Content-Location`, `Last-Modified`, `ETag`) |
| 9. Methods | out-of-scope | — | HTTP methods overview; origin-server method rules in §9.1, §9.3.1, §9.3.2, §9.3.6–§9.3.8 |
| 9.1. Overview | in-scope | `HTTP-METHOD-NOT-IMPLEMENTED`, `HTTP-METHODS-GET-HEAD` | — |
| 9.2. Common Method Properties | out-of-scope | — | Application-owned method safety, idempotency, and caching properties |
| 9.2.1. Safe Methods | out-of-scope | — | Application-owned method safety, idempotency, and caching properties |
| 9.2.2. Idempotent Methods | out-of-scope | — | Application-owned method safety, idempotency, and caching properties |
| 9.2.3. Methods and Caching | out-of-scope | — | Application-owned method safety, idempotency, and caching properties |
| 9.3. Method Definitions | out-of-scope | — | HTTP methods overview; origin-server method rules in §9.1, §9.3.1, §9.3.2, §9.3.6–§9.3.8 |
| 9.3.1. GET | unmodeled | — | Planned (`HTTP-GET-CONTENT-FRAMING`): Formalize server handling of GET requests carrying framed content (preserve framing or reject and close) |
| 9.3.2. HEAD | in-scope | `HTTP-HEAD-NO-CONTENT`, `HTTP-HEAD-SAME-FIELDS` | — |
| 9.3.3. POST | out-of-scope | — | Application-owned resource mutation semantics for `POST`, `PUT`, and `DELETE` (wire delivery covered by `RACK-METHOD-FAITHFUL`) |
| 9.3.4. PUT | out-of-scope | — | Application-owned resource mutation semantics for `POST`, `PUT`, and `DELETE` (wire delivery covered by `RACK-METHOD-FAITHFUL`) |
| 9.3.5. DELETE | out-of-scope | — | Application-owned resource mutation semantics for `POST`, `PUT`, and `DELETE` (wire delivery covered by `RACK-METHOD-FAITHFUL`) |
| 9.3.6. CONNECT | in-scope | `HTTP-CONNECT-PORT`, `HTTP-CONNECT-RESPONSE` | — |
| 9.3.7. OPTIONS | in-scope | `HTTP-RESPONSE-OPTIONS-ALLOW` | — |
| 9.3.8. TRACE | in-scope | `HTTP-TRACE-LOOPBACK` | — |
| 10. Message Context | out-of-scope | — | Message context fields overview; server-enforced headers in §10.1.1, §10.1.4, §10.2.1, and §10.2.4 |
| 10.1. Request Context Fields | out-of-scope | — | Message context fields overview; server-enforced headers in §10.1.1, §10.1.4, §10.2.1, and §10.2.4 |
| 10.1.1. Expect | in-scope | `HTTP-CLOSE-ANNOUNCED`, `HTTP-EXPECT-CONTINUE`, `HTTP-EXPECT-UNKNOWN` | — |
| 10.1.2. From | out-of-scope | — | Client-generated informational headers (`From`, `Referer`, `User-Agent`) passed opaquely to Rack |
| 10.1.3. Referer | out-of-scope | — | Client-generated informational headers (`From`, `Referer`, `User-Agent`) passed opaquely to Rack |
| 10.1.4. TE | in-scope | `HTTP-RESPONSE-TE-NEGOTIATED` | — |
| 10.1.5. User-Agent | out-of-scope | — | Client-generated informational headers (`From`, `Referer`, `User-Agent`) passed opaquely to Rack |
| 10.2. Response Context Fields | out-of-scope | — | Message context fields overview; server-enforced headers in §10.1.1, §10.1.4, §10.2.1, and §10.2.4 |
| 10.2.1. Allow | in-scope | `HTTP-RESPONSE-405-ALLOW` | — |
| 10.2.2. Location | out-of-scope | — | Application-owned `Location` URI semantics (server-generated 301 presence and `URI-reference` syntax checked under `HTTP-RESPONSE-301-LOCATION`) |
| 10.2.3. Retry-After | out-of-scope | — | Application/operational retry policy (`Retry-After` singleton syntax enforced by `HTTP-RESPONSE-FIELD-NOT-REPEATED` and server-generated `HTTP-date / delay-seconds` syntax enforced by `HTTP-RESPONSE-SYNTAX`) |
| 10.2.4. Server | in-scope | — | Origin-server `Server` header field; quoted by `HTTP-RESPONSE-ROLE-ELEMENTS` and checked as singleton in `Response.lean` |
| 11. HTTP Authentication | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.1. Authentication Scheme | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.2. Authentication Parameters | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.3. Challenge and Response | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.4. Credentials | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.5. Establishing a Protection Space (Realm) | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.6. Authenticating Users to Origin Servers | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.6.1. WWW-Authenticate | in-scope | `HTTP-RESPONSE-401-CHALLENGE` | — |
| 11.6.2. Authorization | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.6.3. Authentication-Info | out-of-scope | — | Application-owned HTTP authentication framework and credential verification (401 `WWW-Authenticate` requirement in §11.6.1) |
| 11.7. Authenticating Clients to Proxies | out-of-scope | — | Proxy/intermediary authentication (`Proxy-Authenticate`, `Proxy-Authorization`) |
| 11.7.1. Proxy-Authenticate | out-of-scope | — | Proxy/intermediary authentication (`Proxy-Authenticate`, `Proxy-Authorization`) |
| 11.7.2. Proxy-Authorization | out-of-scope | — | Proxy/intermediary authentication (`Proxy-Authenticate`, `Proxy-Authorization`) |
| 11.7.3. Proxy-Authentication-Info | out-of-scope | — | Proxy/intermediary authentication (`Proxy-Authenticate`, `Proxy-Authorization`) |
| 12. Content Negotiation | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.1. Proactive Negotiation | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.2. Reactive Negotiation | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.3. Request Content Negotiation | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.4. Content Negotiation Field Features | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.4.1. Absence | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.4.2. Quality Values | in-scope | — | `qvalue` (`0` = not acceptable) grammar implemented by `RackProof.Rack.isZeroQvalue` for `TE` under `HTTP-RESPONSE-TE-NEGOTIATED` |
| 12.4.3. Wildcard Values | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5. Content Negotiation Fields | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5.1. Accept | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5.2. Accept-Charset | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5.3. Accept-Encoding | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5.4. Accept-Language | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 12.5.5. Vary | out-of-scope | — | Application-owned content negotiation semantics (`Accept*`, `Vary`) |
| 13. Conditional Requests | out-of-scope | — | Precondition header delivery context; delivery of `If-*` fields enforced under `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.1. Preconditions | out-of-scope | — | Precondition header delivery context; delivery of `If-*` fields enforced under `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.1.1. If-Match | in-scope | `HTTP-PRECONDITION-FIELDS-DELIVERED` | — |
| 13.1.2. If-None-Match | in-scope | — | Precondition request field delivery to Rack enforced by `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.1.3. If-Modified-Since | in-scope | — | Precondition request field delivery to Rack enforced by `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.1.4. If-Unmodified-Since | in-scope | — | Precondition request field delivery to Rack enforced by `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.1.5. If-Range | in-scope | — | Precondition request field delivery to Rack enforced by `HTTP-PRECONDITION-FIELDS-DELIVERED` (evaluation semantics are application-owned) |
| 13.2. Evaluation of Preconditions | out-of-scope | — | Application-owned conditional precondition evaluation order and status selection |
| 13.2.1. When to Evaluate | out-of-scope | — | Application-owned conditional precondition evaluation order and status selection |
| 13.2.2. Precedence of Preconditions | out-of-scope | — | Application-owned conditional precondition evaluation order and status selection |
| 14. Range Requests | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.1. Range Units | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.1.1. Range Specifiers | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.1.2. Byte Ranges | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.2. Range | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.3. Accept-Ranges | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.4. Content-Range | in-scope | — | `Content-Range` grammar (`unsatisfied-range` ABNF) quoted and enforced by `HTTP-RESPONSE-416-CONTENT-RANGE` |
| 14.5. Partial PUT | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 14.6. Media Type multipart/byteranges | out-of-scope | — | Application-owned range slicing and `Range` semantics (206/416 response framing enforced in §14.4, §15.3.7, and §15.5.17) |
| 15. Status Codes | unmodeled | — | Planned (`HTTP-RESPONSE-STATUS-RANGE`): Formalize the valid 100..599 status-code range and the 0+ interim 1xx followed by 1 final response invariant |
| 15.1. Overview of Status Codes | out-of-scope | — | Informative summary table of status codes |
| 15.2. Informational 1xx | in-scope | `HTTP-NO-1XX-TO-1.0` | — |
| 15.2.1. 100 Continue | in-scope | — | `100 Continue` interim response behavior covered by `HTTP-EXPECT-CONTINUE` and `HTTP-NO-1XX-TO-1.0` |
| 15.2.2. 101 Switching Protocols | in-scope | — | `101 Switching Protocols` no-body/upgrade enforcement covered by `HTTP-NO-CONTENT-STATUS`, `HTTP-UPGRADE-101-HEADER`, `HTTP-UPGRADE-ONLY-OFFERED`, and `RACK-RESPONSE-PROTOCOL-UPGRADE` |
| 15.3. Successful 2xx | out-of-scope | — | Status code classes and framing overview; per-status rules in child sections |
| 15.3.1. 200 OK | out-of-scope | — | Application-owned success status semantics (`200`, `201`, `202`) |
| 15.3.2. 201 Created | out-of-scope | — | Application-owned success status semantics (`200`, `201`, `202`) |
| 15.3.3. 202 Accepted | out-of-scope | — | Application-owned success status semantics (`200`, `201`, `202`) |
| 15.3.4. 203 Non-Authoritative Information | out-of-scope | — | Transforming proxy/intermediary status code (`203 Non-Authoritative Information`) |
| 15.3.5. 204 No Content | in-scope | — | `204 No Content` framing rules covered by `HTTP-NO-CONTENT-STATUS` |
| 15.3.6. 205 Reset Content | in-scope | `HTTP-RESPONSE-205-NO-CONTENT` | — |
| 15.3.7. 206 Partial Content | in-scope | `HTTP-RESPONSE-206-FIELDS`, `HTTP-RESPONSE-206-IF-RANGE` | — |
| 15.3.7.1. Single Part | in-scope | `HTTP-RESPONSE-206-CONTENT-RANGE` | — |
| 15.3.7.2. Multiple Parts | in-scope | `HTTP-RESPONSE-206-MULTIPART` | — |
| 15.3.7.3. Combining Parts | out-of-scope | — | Client-side byte-range part reassembly |
| 15.4. Redirection 3xx | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.4.1. 300 Multiple Choices | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.4.2. 301 Moved Permanently | in-scope | `HTTP-RESPONSE-301-LOCATION` | — |
| 15.4.3. 302 Found | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.4.4. 303 See Other | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.4.5. 304 Not Modified | in-scope | `HTTP-RESPONSE-304-FIELDS` | — |
| 15.4.6. 305 Use Proxy | out-of-scope | — | Deprecated/unused redirection status codes (`305 Use Proxy`, `306`) |
| 15.4.7. 306 (Unused) | out-of-scope | — | Deprecated/unused redirection status codes (`305 Use Proxy`, `306`) |
| 15.4.8. 307 Temporary Redirect | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.4.9. 308 Permanent Redirect | out-of-scope | — | Client redirection following and application-owned redirect selection (`301` server-redirect `Location` rule is in §15.4.2; `304` in §15.4.5) |
| 15.5. Client Error 4xx | in-scope | `HTTP-ERROR-RESPONSE-EXPLANATION` | — |
| 15.5.1. 400 Bad Request | in-scope | — | `400 Bad Request` framing/syntax rejection status enforced across `HTTP-*` request requirements |
| 15.5.2. 401 Unauthorized | in-scope | — | `401 Unauthorized` response challenge rule covered by `HTTP-RESPONSE-401-CHALLENGE` |
| 15.5.3. 402 Payment Required | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.4. 403 Forbidden | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.5. 404 Not Found | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.6. 405 Method Not Allowed | in-scope | — | `405 Method Not Allowed` `Allow` header rule covered by `HTTP-RESPONSE-405-ALLOW` |
| 15.5.7. 406 Not Acceptable | out-of-scope | — | Application-owned content negotiation error (`406 Not Acceptable`) |
| 15.5.8. 407 Proxy Authentication Required | out-of-scope | — | Proxy/intermediary-only status code (`407 Proxy Authentication Required`) |
| 15.5.9. 408 Request Timeout | in-scope | `HTTP-RESPONSE-408-CLOSE` | — |
| 15.5.10. 409 Conflict | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.11. 410 Gone | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.12. 411 Length Required | in-scope | — | `411 Length Required` covered by `HTTP-LENGTH-REQUIRED` |
| 15.5.13. 412 Precondition Failed | out-of-scope | — | Application-owned conditional request error (`412 Precondition Failed`) |
| 15.5.14. 413 Content Too Large | in-scope | `HTTP-CONTENT-TOO-LARGE` | — |
| 15.5.15. 414 URI Too Long | in-scope | — | `414 URI Too Long` covered by `HTTP-TARGET-TOO-LONG` |
| 15.5.16. 415 Unsupported Media Type | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.17. 416 Range Not Satisfiable | in-scope | `HTTP-RESPONSE-416-CONTENT-RANGE` | — |
| 15.5.18. 417 Expectation Failed | in-scope | — | `417 Expectation Failed` covered by `HTTP-EXPECT-UNKNOWN` |
| 15.5.19. 418 (Unused) | out-of-scope | — | Unused/reserved status code (`418`) |
| 15.5.20. 421 Misdirected Request | in-scope | — | `421 (Misdirected Request)` response status for misdirected requests (e.g., `https://` over plain TCP), paired with §7.4 (`HTTP-MISDIRECTED-HTTPS`) |
| 15.5.21. 422 Unprocessable Content | out-of-scope | — | Application-owned client error semantics (`402`, `403`, `404`, `409`, `410`, `415`, `422`) |
| 15.5.22. 426 Upgrade Required | in-scope | — | `426 Upgrade Required` covered by `HTTP-UPGRADE-426` |
| 15.6. Server Error 5xx | in-scope | — | Status code classes and framing overview; per-status rules in child sections |
| 15.6.1. 500 Internal Server Error | unmodeled | — | Planned (`HTTP-RESPONSE-500-FALLBACK`): Formalize the 500 Internal Server Error fallback response on application exceptions and invalid response tuples |
| 15.6.2. 501 Not Implemented | in-scope | — | `501 Not Implemented` covered by `HTTP-METHOD-NOT-IMPLEMENTED` and `HTTP-TRANSFER-CODING-UNKNOWN` |
| 15.6.3. 502 Bad Gateway | out-of-scope | — | Proxy/gateway-only status codes (`502 Bad Gateway`, `504 Gateway Timeout`) |
| 15.6.4. 503 Service Unavailable | out-of-scope | — | Operational overload/maintenance status (`503 Service Unavailable`) |
| 15.6.5. 504 Gateway Timeout | out-of-scope | — | Proxy/gateway-only status codes (`502 Bad Gateway`, `504 Gateway Timeout`) |
| 15.6.6. 505 HTTP Version Not Supported | in-scope | `HTTP-VERSION-MAJOR` | — |
| 16. Extending HTTP | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.1. Method Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.1.1. Method Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.1.2. Considerations for New Methods | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.2. Status Code Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.2.1. Status Code Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.2.2. Considerations for New Status Codes | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.3. Field Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.3.1. Field Name Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.3.2. Considerations for New Fields | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.3.2.1. Considerations for New Field Names | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.3.2.2. Considerations for New Field Values | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.4. Authentication Scheme Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.4.1. Authentication Scheme Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.4.2. Considerations for New Authentication Schemes | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.5. Range Unit Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.5.1. Range Unit Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.5.2. Considerations for New Range Units | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.6. Content Coding Extensibility | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.6.1. Content Coding Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.6.2. Considerations for New Content Codings | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 16.7. Upgrade Token Registry | out-of-scope | — | Protocol extensibility and IANA registry guidelines |
| 17. Security Considerations | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.1. Establishing Authority | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.2. Risks of Intermediaries | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.3. Attacks Based on File and Path Names | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.4. Attacks Based on Command, Code, or Query Injection | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.5. Attacks via Protocol Element Length | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.6. Attacks Using Shared-Dictionary Compression | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.7. Disclosure of Personal Information | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.8. Privacy of Server Log Information | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.9. Disclosure of Sensitive Information in URIs | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.10. Application Handling of Field Names | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.11. Disclosure of Fragment after Redirects | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.12. Disclosure of Product Information | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.13. Browser Fingerprinting | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.14. Validator Retention | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.15. Denial-of-Service Attacks Using Range | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.16. Authentication Considerations | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.16.1. Confidentiality of Credentials | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.16.2. Credentials and Idle Clients | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.16.3. Protection Spaces | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 17.16.4. Additional Response Fields | out-of-scope | — | Informative security considerations (normative protections modeled in RFC rules and `docs/security.md`) |
| 18. IANA Considerations | out-of-scope | — | IANA registration tables and procedures |
| 18.1. URI Scheme Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.2. Method Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.3. Status Code Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.4. Field Name Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.5. Authentication Scheme Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.6. Content Coding Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.7. Range Unit Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.8. Media Type Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.9. Port Registration | out-of-scope | — | IANA registration tables and procedures |
| 18.10. Upgrade Token Registration | out-of-scope | — | IANA registration tables and procedures |
| 19. References | out-of-scope | — | Normative and informative references |
| 19.1. Normative References | out-of-scope | — | Normative and informative references |
| 19.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Collected ABNF | out-of-scope | — | Informative collected ABNF summary (normative rules defined inline in §4–§14) |
| Appendix B. Changes from Previous RFCs | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.1. Changes from RFC 2818 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.2. Changes from RFC 7230 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.3. Changes from RFC 7231 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.4. Changes from RFC 7232 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.5. Changes from RFC 7233 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.6. Changes from RFC 7235 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.7. Changes from RFC 7538 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.8. Changes from RFC 7615 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| B.9. Changes from RFC 7694 | out-of-scope | — | Informative changelog from obsoleted RFCs (RFC 2818, 7230–7235, 7538, 7615, 7694) |
| Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Index | out-of-scope | — | Informative document index |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 1945 — Hypertext Transfer Protocol -- HTTP/1.0

The scope of "docs/http/rfc1945.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 1945 — Hypertext Transfer Protocol -- HTTP/1.0 | out-of-scope | — | RFC header block and document metadata |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| IESG Note | out-of-scope | — | Informative IESG note |
| Abstract | out-of-scope | — | Informative document abstract |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative HTTP/1.0 introduction, terminology, and MIME relationship |
| 1.1. Purpose | out-of-scope | — | Informative HTTP/1.0 introduction, terminology, and MIME relationship |
| 1.2. Terminology | out-of-scope | — | Informative HTTP/1.0 introduction, terminology, and MIME relationship |
| 1.3. Overall Operation | in-scope | — | HTTP/1.0 connection-per-request lifecycle and premature close; quoted by `HTTP-BODY-INCOMPLETE` and `SEC-INCOMPLETE-HEAD` |
| 1.4. HTTP and MIME | out-of-scope | — | Informative HTTP/1.0 introduction, terminology, and MIME relationship |
| 2. Notational Conventions and Generic Grammar | out-of-scope | — | HTTP/1.0 grammar conventions; list/folding/quoting rules in §2.1–§2.2 |
| 2.1. Augmented BNF | in-scope | — | HTTP/1.0 `#rule` list grammar; quoted by `HTTP-RESPONSE-COMMON-FORM` and `HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT` |
| 2.2. Basic Rules | in-scope | — | HTTP/1.0 header folding and backslash-quoting rules; quoted by `HTTP-OBS-FOLD` and `HTTP-RESPONSE-SYNTAX` |
| 3. Protocol Parameters | out-of-scope | — | HTTP/1.0 protocol parameters; version, date, and media-type syntax in §3.1, §3.3, and §3.6 |
| 3.1. HTTP Version | in-scope | — | HTTP/1.0 version syntax and interoperability rules modeled alongside RFC 9110 §6.2 and RFC 9112 §2.3 |
| 3.2. Uniform Resource Identifiers | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.2.1. General Syntax | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.2.2. http URL | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.3. Date/Time Formats | in-scope | — | HTTP/1.0 date format rules; quoted by `HTTP-RESPONSE-DATE-FORMAT` |
| 3.4. Character Sets | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.5. Content Codings | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.6. Media Types | in-scope | — | HTTP/1.0 media-type syntax and text defaults; quoted by `HTTP-RESPONSE-SYNTAX` |
| 3.6.1. Canonicalization and Text Defaults | in-scope | — | HTTP/1.0 media-type syntax and text defaults; quoted by `HTTP-RESPONSE-SYNTAX` |
| 3.6.2. Multipart Types | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 3.7. Product Tokens | out-of-scope | — | HTTP/1.0 URI, charset, content-coding, multipart, and product-token definitions superseded by RFC 9110 |
| 4. HTTP Message | out-of-scope | — | HTTP/1.0 Full-Request and Full-Response message framing (HTTP/0.9 Simple-Request/Simple-Response outside scope) |
| 4.1. Message Types | unmodeled | — | Planned (`HTTP-1.0-FULL-MESSAGE-FORMAT`): Formalize HTTP/1.0 Full-Request and Full-Response message framing structure |
| 4.2. Message Headers | in-scope | — | HTTP/1.0 Full-Request and Full-Response message framing (HTTP/0.9 Simple-Request/Simple-Response outside scope) |
| 4.3. General Header Fields | out-of-scope | — | HTTP/1.0 general header list superseded by RFC 9110 |
| 5. Request | out-of-scope | — | HTTP/1.0 Full-Request and Request-Line syntax (HTTP/0.9 Simple-Request excluded) |
| 5.1. Request-Line | out-of-scope | — | HTTP/1.0 Full-Request and Request-Line syntax (HTTP/0.9 Simple-Request excluded) |
| 5.1.1. Method | in-scope | — | HTTP/1.0 Full-Request and Request-Line syntax (HTTP/0.9 Simple-Request excluded) |
| 5.1.2. Request-URI | unmodeled | — | Planned (`HTTP-1.0-REQUEST-URI-ORIGIN`): Formalize HTTP/1.0 Request-URI syntax (abs_path vs proxy-only absoluteURI) |
| 5.2. Request Header Fields | out-of-scope | — | HTTP/1.0 request header list superseded by RFC 9110 |
| 6. Response | in-scope | — | HTTP/1.0 Full-Response and Status-Line syntax (HTTP/0.9 Simple-Response excluded) |
| 6.1. Status-Line | unmodeled | — | Planned (`HTTP-1.0-STATUS-LINE-FORMAT`): Formalize HTTP/1.0 Status-Line wire format and prohibition of embedded CR/LF |
| 6.1.1. Status Code and Reason Phrase | unmodeled | — | Planned (`HTTP-1.0-STATUS-CODE-CLASSES`): Formalize HTTP/1.0 3-digit Status-Code syntax and class semantics |
| 6.2. Response Header Fields | out-of-scope | — | HTTP/1.0 response header list superseded by RFC 9110 |
| 7. Entity | out-of-scope | — | HTTP/1.0 entity overview; rules in §7.1–§7.2.2 |
| 7.1. Entity Header Fields | in-scope | — | Unrecognized entity-header handling; quoted by `RACK-ENV-HTTP-CORRESPONDENCE` |
| 7.2. Entity Body | in-scope | `HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH` | — |
| 7.2.1. Type | in-scope | — | HTTP/1.0 entity media-type requirement; quoted by `HTTP-RESPONSE-CONTENT-TYPE` |
| 7.2.2. Length | in-scope | `HTTP-1.0-BODY-CONTENT-LENGTH` | — |
| 8. Method Definitions | out-of-scope | — | HTTP/1.0 method overview and `GET` definition superseded by RFC 9110 §9 |
| 8.1. GET | out-of-scope | — | HTTP/1.0 method overview and `GET` definition superseded by RFC 9110 §9 |
| 8.2. HEAD | in-scope | — | HTTP/1.0 `HEAD` no-body and header parity rules; quoted by `HTTP-HEAD-NO-CONTENT` and `HTTP-HEAD-SAME-FIELDS` |
| 8.3. POST | in-scope | `HTTP-1.0-POST-CONTENT-LENGTH` | — |
| 9. Status Code Definitions | out-of-scope | — | HTTP/1.0 1xx/2xx status definitions superseded by RFC 9110 §15 |
| 9.1. Informational 1xx | out-of-scope | — | HTTP/1.0 1xx/2xx status definitions superseded by RFC 9110 §15 |
| 9.2. Successful 2xx | out-of-scope | — | HTTP/1.0 1xx/2xx status definitions superseded by RFC 9110 §15 |
| 9.3. Redirection 3xx | in-scope | `HTTP-RESPONSE-304-NO-ADDED-METADATA` | — |
| 9.4. Client Error 4xx | in-scope | `HTTP-LINGERING-CLOSE` | — |
| 9.5. Server Error 5xx | in-scope | — | HTTP/1.0 5xx error response explanation; quoted by `HTTP-ERROR-RESPONSE-EXPLANATION` |
| 10. Header Field Definitions | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.1. Allow | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.2. Authorization | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.3. Content-Encoding | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.4. Content-Length | in-scope | — | HTTP/1.0 request `Content-Length` requirement quoted by `HTTP-CONTENT-LENGTH-INVALID` (missing-CL `POST` gap tracked in §7.2.2/§8.3) |
| 10.5. Content-Type | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.6. Date | in-scope | — | HTTP/1.0 `Date` header requirement; quoted by `HTTP-DATE-ACCURATE` and `HTTP-DATE-ORIGIN` |
| 10.7. Expires | out-of-scope | — | HTTP caching and intermediary headers (`Expires`, `Pragma`) superseded by RFC 9111 (HTTP caching outside scope) |
| 10.8. From | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.9. If-Modified-Since | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.10. Last-Modified | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.11. Location | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.12. Pragma | out-of-scope | — | HTTP caching and intermediary headers (`Expires`, `Pragma`) superseded by RFC 9111 (HTTP caching outside scope) |
| 10.13. Referer | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.14. Server | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.15. User-Agent | out-of-scope | — | HTTP/1.0 header field definitions superseded by RFC 9110 |
| 10.16. WWW-Authenticate | in-scope | — | HTTP/1.0 `WWW-Authenticate` on 401; quoted by `HTTP-RESPONSE-401-CHALLENGE` |
| 11. Access Authentication | in-scope | — | HTTP/1.0 401 `WWW-Authenticate` challenge requirement; quoted by `HTTP-RESPONSE-401-CHALLENGE` (credential verification is application-owned) |
| 11.1. Basic Authentication Scheme | out-of-scope | — | Application-owned HTTP Basic authentication scheme |
| 12. Security Considerations | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 12.1. Authentication of Clients | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 12.2. Safe Methods | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 12.3. Abuse of Server Log Information | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 12.4. Transfer of Sensitive Information | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 12.5. Attacks Based On File and Path Names | out-of-scope | — | Informative HTTP/1.0 security considerations |
| 13. Acknowledgments | out-of-scope | — | Informative acknowledgements |
| 14. References | out-of-scope | — | Informative references |
| 15. Authors' Addresses | out-of-scope | — | Author contact information |
| Appendices | out-of-scope | — | Informative appendices introduction |
| A. Internet Media Type message/http | out-of-scope | — | Informative `message/http` media type registration |
| B. Tolerant Applications | in-scope | `HTTP-1.0-REQUEST-LINE-TOLERANT` | — |
| C. Relationship to MIME | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| C.1. Conversion to Canonical Form | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| C.2. Conversion of Date Formats | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| C.3. Introduction of Content-Encoding | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| C.4. No Content-Transfer-Encoding | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| C.5. HTTP Header Fields in Multipart Body-Parts | out-of-scope | — | Informative comparison between HTTP/1.0 and MIME |
| D. Additional Features | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.1. Additional Request Methods | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.1.1. PUT | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.1.2. DELETE | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.1.3. LINK | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.1.4. UNLINK | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2. Additional Header Field Definitions | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.1. Accept | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.2. Accept-Charset | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.3. Accept-Encoding | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.4. Accept-Language | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.5. Content-Language | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.6. Link | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.7. MIME-Version | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.8. Retry-After | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.9. Title | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |
| D.2.10. URI | out-of-scope | — | Informative appendix of additional HTTP/1.0 methods and headers |

## RFC 6265 — HTTP State Management Mechanism

The scope of "docs/http/rfc6265.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 6265 — HTTP State Management Mechanism | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 2. Conventions | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 2.1. Conformance Criteria | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 2.2. Syntax Notation | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 2.3. Terminology | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 3. Overview | in-scope | `HTTP-SET-COOKIE-NOT-FOLDED` | — |
| 3.1. Examples | out-of-scope | — | Informative cookie specification introduction, conventions, and examples |
| 4. Server Requirements | out-of-scope | — | Server `Set-Cookie` wire header framing; outer header-line syntax in §4.1.1 |
| 4.1. Set-Cookie | out-of-scope | — | Server `Set-Cookie` wire header framing; outer header-line syntax in §4.1.1 |
| 4.1.1. Syntax | in-scope | — | `Set-Cookie:` wire common-form grammar quoted and enforced by `HTTP-RESPONSE-COMMON-FORM` (`set-cookie-string` attributes are application-owned) |
| 4.1.2. Semantics (Non-Normative) | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.1. The Expires Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.2. The Max-Age Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.3. The Domain Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.4. The Path Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.5. The Secure Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.1.2.6. The HttpOnly Attribute | out-of-scope | — | Application-owned `Set-Cookie` attribute semantics (`Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`) |
| 4.2. Cookie | out-of-scope | — | `Cookie` request header `"; "` delimiter grammar modeled in `RackProof.Rack.combinedFor` (`RACK-ENV-HTTP-FIELDS`) and `singletonFields` (`RACK-RFC3875-FIELD-REPEATED-SINGLETON`) |
| 4.2.1. Syntax | in-scope | — | `Cookie` request header `"; "` delimiter grammar modeled in `RackProof.Rack.combinedFor` (`RACK-ENV-HTTP-FIELDS`) and `singletonFields` (`RACK-RFC3875-FIELD-REPEATED-SINGLETON`) |
| 4.2.2. Semantics | out-of-scope | — | Application-owned `Cookie` value ordering and semantics |
| 5. User Agent Requirements | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.1. Subcomponent Algorithms | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.1.1. Dates | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.1.2. Canonicalized Host Names | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.1.3. Domain Matching | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.1.4. Paths and Path-Match | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2. The Set-Cookie Header | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.1. The Expires Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.2. The Max-Age Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.3. The Domain Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.4. The Path Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.5. The Secure Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.2.6. The HttpOnly Attribute | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.3. Storage Model | out-of-scope | — | Client/user-agent cookie parsing, storage model, and matching algorithms |
| 5.4. The Cookie Header | in-scope | — | `Cookie` `"; "` pair separator quoted by `RACK-ENV-HTTP-FIELDS` (user-agent cookie selection and storage remain client-only) |
| 6. Implementation Considerations | out-of-scope | — | Application-level cookie size limits and client/server programming APIs |
| 6.1. Limits | out-of-scope | — | Application-level cookie size limits and client/server programming APIs |
| 6.2. Application Programming Interfaces | out-of-scope | — | Application-level cookie size limits and client/server programming APIs |
| 6.3. IDNA Dependency and Migration | out-of-scope | — | Client/user-agent IDNA domain handling |
| 7. Privacy Considerations | out-of-scope | — | Informative cookie privacy considerations and third-party cookie policy |
| 7.1. Third-Party Cookies | out-of-scope | — | Informative cookie privacy considerations and third-party cookie policy |
| 7.2. User Controls | out-of-scope | — | Client/user-agent cookie privacy controls |
| 7.3. Expiration Dates | out-of-scope | — | Informative cookie privacy considerations and third-party cookie policy |
| 8. Security Considerations | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.1. Overview | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.2. Ambient Authority | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.3. Clear Text | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.4. Session Identifiers | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.5. Weak Confidentiality | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.6. Weak Integrity | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 8.7. Reliance on DNS | out-of-scope | — | Informative security considerations for cookies (ambient authority, TLS/cleartext, session tokens) |
| 9. IANA Considerations | out-of-scope | — | IANA header field registrations |
| 9.1. Cookie | out-of-scope | — | IANA header field registrations |
| 9.2. Set-Cookie | out-of-scope | — | IANA header field registrations |
| 9.3. Cookie2 | out-of-scope | — | IANA header field registrations |
| 9.4. Set-Cookie2 | out-of-scope | — | IANA header field registrations |
| 10. References | out-of-scope | — | Normative and informative references |
| 10.1. Normative References | out-of-scope | — | Normative and informative references |
| 10.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Author's Address | out-of-scope | — | Author contact information |

## RFC 6455 — The WebSocket Protocol

The scope of "docs/http/rfc6455.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 6455 — The WebSocket Protocol | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.1. Background | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.2. Protocol Overview | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.3. Opening Handshake | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.4. Closing Handshake | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.5. Design Philosophy | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.6. Security Model | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.7. Relationship to TCP and HTTP | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.8. Establishing a Connection | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 1.9. Subprotocols Using the WebSocket Protocol | out-of-scope | — | Informative WebSocket background, overview, and design philosophy |
| 2. Conformance Requirements | out-of-scope | — | WebSocket conformance conventions and terminology |
| 2.1. Terminology and Other Conventions | out-of-scope | — | WebSocket conformance conventions and terminology |
| 3. WebSocket URIs | out-of-scope | — | Client-side `ws:`/`wss:` WebSocket URI scheme and fragment rules |
| 4. Opening Handshake | out-of-scope | — | WebSocket opening handshake overview (server subprotocol/extension response rules in §4.2.2) |
| 4.1. Client Requirements | out-of-scope | — | Client-side WebSocket opening handshake requirements |
| 4.2. Server-Side Requirements | out-of-scope | — | Deployment note on offloading WebSocket connections to load balancers/reverse proxies |
| 4.2.1. Reading the Client's Opening Handshake | out-of-scope | — | Application/WebSocket-library handshake request validation and version negotiation (HTTP/1.1 `Upgrade` mechanics modeled in RFC 9110 §7.8) |
| 4.2.2. Sending the Server's Opening Handshake | in-scope | `HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED` | Also quoted by `HTTP-WEBSOCKET-EXTENSIONS-REQUESTED`; `Sec-WebSocket-Accept` derivation is app/WebSocket-library owned unless server-driven |
| 4.3. Collected ABNF for New Header Fields Used in Handshake | out-of-scope | — | Application/WebSocket-library handshake header value ABNF (`Sec-WebSocket-*`) |
| 4.4. Supporting Multiple Versions of WebSocket Protocol | out-of-scope | — | Application/WebSocket-library handshake request validation and version negotiation (HTTP/1.1 `Upgrade` mechanics modeled in RFC 9110 §7.8) |
| 5. Data Framing | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.1. Overview | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.2. Base Framing Protocol | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.3. Client-to-Server Masking | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.4. Fragmentation | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.5. Control Frames | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.5.1. Close | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.5.2. Ping | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.5.3. Pong | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.6. Data Frames | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.7. Examples | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 5.8. Extensibility | out-of-scope | — | Post-handshake WebSocket binary data framing (outside HTTP/1.x scope) |
| 6. Sending and Receiving Data | out-of-scope | — | Post-handshake WebSocket message sending and receiving (outside HTTP/1.x scope) |
| 6.1. Sending Data | out-of-scope | — | Post-handshake WebSocket message sending and receiving (outside HTTP/1.x scope) |
| 6.2. Receiving Data | out-of-scope | — | Post-handshake WebSocket message sending and receiving (outside HTTP/1.x scope) |
| 7. Closing the Connection | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1. Definitions | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.1. Close the WebSocket Connection | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.2. Start the WebSocket Closing Handshake | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.3. The WebSocket Closing Handshake is Started | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.4. The WebSocket Connection is Closed | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.5. The WebSocket Connection Close Code | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.6. The WebSocket Connection Close Reason | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.1.7. Fail the WebSocket Connection | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.2. Abnormal Closures | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.2.1. Client-Initiated Closure | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.2.2. Server-Initiated Closure | out-of-scope | — | WebSocket-library opening-handshake abort procedure (HTTP connection teardown modeled in RFC 9112 §9.6) |
| 7.2.3. Recovering from Abnormal Closure | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.3. Normal Closure of Connections | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.4. Status Codes | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.4.1. Defined Status Codes | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 7.4.2. Reserved Status Code Ranges | out-of-scope | — | Post-handshake WebSocket closing handshake and close status codes (outside HTTP/1.x scope) |
| 8. Error Handling | out-of-scope | — | WebSocket UTF-8 payload validation (handshake and post-handshake application/library concern) |
| 8.1. Handling Errors in UTF-8-Encoded Data | out-of-scope | — | WebSocket UTF-8 payload validation (handshake and post-handshake application/library concern) |
| 9. Extensions | in-scope | `HTTP-WEBSOCKET-EXTENSIONS-REQUESTED` | — |
| 9.1. Negotiating Extensions | out-of-scope | — | Application-owned WebSocket extension negotiation mechanics (unrequested extension prohibition enforced via §9) |
| 9.2. Known Extensions | out-of-scope | — | Application-owned WebSocket extension negotiation mechanics (unrequested extension prohibition enforced via §9) |
| 10. Security Considerations | out-of-scope | — | Informative WebSocket security considerations (non-browser clients, auth, SHA-1) |
| 10.1. Non-Browser Clients | out-of-scope | — | Informative WebSocket security considerations (non-browser clients, auth, SHA-1) |
| 10.2. Origin Considerations | out-of-scope | — | Application-owned WebSocket `Origin` verification policy |
| 10.3. Attacks On Infrastructure (Masking) | out-of-scope | — | Client-to-server WebSocket frame masking against proxy cache poisoning |
| 10.4. Implementation-Specific Limits | out-of-scope | — | Post-handshake WebSocket frame/message size limits |
| 10.5. WebSocket Client Authentication | out-of-scope | — | Informative WebSocket security considerations (non-browser clients, auth, SHA-1) |
| 10.6. Connection Confidentiality and Integrity | out-of-scope | — | TLS/WSS transport confidentiality and integrity (plain-TCP scope only) |
| 10.7. Handling of Invalid Data | in-scope | — | Invalid data during HTTP WebSocket handshake error response; quoted by `HTTP-MALFORMED-CLOSE` |
| 10.8. Use of SHA-1 by the WebSocket Handshake | out-of-scope | — | Informative WebSocket security considerations (non-browser clients, auth, SHA-1) |
| 11. IANA Considerations | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.1. Registration of New URI Schemes | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.1.1. Registration of "ws" Scheme | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.1.2. Registration of "wss" Scheme | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.2. Registration of the "WebSocket" HTTP Upgrade Keyword | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.3. Registration of New HTTP Header Fields | out-of-scope | — | HTTP WebSocket header multiplicity rules enforced in §11.3.1–§11.3.5 |
| 11.3.1. Sec-WebSocket-Key | in-scope | — | Single-occurrence request header `MUST NOT` rule; quoted and enforced by `RACK-RFC3875-FIELD-REPEATED-SINGLETON` |
| 11.3.2. Sec-WebSocket-Extensions | in-scope | — | Single-occurrence response header `MUST NOT` rule; quoted and enforced by `HTTP-RESPONSE-FIELD-NOT-REPEATED` |
| 11.3.3. Sec-WebSocket-Accept | in-scope | — | Single-occurrence response header `MUST NOT` rule; quoted and enforced by `HTTP-RESPONSE-FIELD-NOT-REPEATED` |
| 11.3.4. Sec-WebSocket-Protocol | in-scope | — | Single-occurrence response header `MUST NOT` rule; quoted and enforced by `HTTP-RESPONSE-FIELD-NOT-REPEATED` |
| 11.3.5. Sec-WebSocket-Version | in-scope | — | Single-occurrence request header `MUST NOT` rule; quoted and enforced by `RACK-RFC3875-FIELD-REPEATED-SINGLETON` |
| 11.4. WebSocket Extension Name Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.5. WebSocket Subprotocol Name Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.6. WebSocket Version Number Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.7. WebSocket Close Code Number Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.8. WebSocket Opcode Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 11.9. WebSocket Framing Header Bits Registry | out-of-scope | — | IANA WebSocket registry tables and procedures |
| 12. Using the WebSocket Protocol from Other Specifications | out-of-scope | — | Informative guidance for specifications building on WebSocket |
| 13. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| 14. References | out-of-scope | — | Normative and informative references |
| 14.1. Normative References | out-of-scope | — | Normative and informative references |
| 14.2. Informative References | out-of-scope | — | Normative and informative references |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 6585 — Additional HTTP Status Codes

The scope of "docs/http/rfc6585.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 6585 — Additional HTTP Status Codes | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative introduction and requirements notation |
| 2. Requirements | out-of-scope | — | Informative introduction and requirements notation |
| 3. 428 Precondition Required | out-of-scope | — | Application-owned precondition enforcement policy and caching exclusion (`428 Precondition Required`) |
| 4. 429 Too Many Requests | in-scope | — | Server-generated `429` error explanation `SHOULD` quoted and enforced by `HTTP-ERROR-RESPONSE-EXPLANATION` (rate-limiting policy and cache storage remain outside scope) |
| 5. 431 Request Header Fields Too Large | in-scope | `HTTP-RESPONSE-431-FIELD-NAMED` | — |
| 6. 511 Network Authentication Required | in-scope | `HTTP-RESPONSE-511-NOT-GENERATED` | — |
| 6.1. The 511 Status Code and Captive Portals | out-of-scope | — | Captive-portal proxy behavior for `511 Network Authentication Required` |
| 7. Security Considerations | out-of-scope | — | Informative security considerations |
| 7.1. 428 Precondition Required | out-of-scope | — | Informative security considerations |
| 7.2. 429 Too Many Requests | out-of-scope | — | Informative security considerations |
| 7.3. 431 Request Header Fields Too Large | out-of-scope | — | Informative security considerations |
| 7.4. 511 Network Authentication Required | out-of-scope | — | Informative security considerations |
| 8. IANA Considerations | out-of-scope | — | IANA status code registrations |
| 9. References | out-of-scope | — | Normative and informative references |
| 9.1. Normative References | out-of-scope | — | Normative and informative references |
| 9.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Appendix B. Issues Raised by Captive Portals | out-of-scope | — | Informative captive-portal operational discussion |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 9931 — Security Considerations for Optimistic Protocol Transitions in HTTP/1.1

The scope of "docs/http/rfc9931.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 9931 — Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Overview | out-of-scope | — | Informative overview, background, and optimistic-transition threat analysis |
| 2. Requirements Language | out-of-scope | — | BCP 14 requirements language notation |
| 3. Background | out-of-scope | — | Informative overview, background, and optimistic-transition threat analysis |
| 4. Possible Security Issues | out-of-scope | — | Informative overview, background, and optimistic-transition threat analysis |
| 4.1. Request Smuggling | out-of-scope | — | Informative overview, background, and optimistic-transition threat analysis |
| 4.2. Parser Exploits | out-of-scope | — | Informative overview, background, and optimistic-transition threat analysis |
| 5. Operational Issues | out-of-scope | — | Informative operational discussion of persistent connections after rejected upgrades |
| 6. Impact on HTTP Upgrade with Existing Upgrade Tokens | out-of-scope | — | Client-only optimistic-send restrictions (including normative RFC 9298 `connect-udp` client `MUST NOT`) |
| 6.1. "TLS" | out-of-scope | — | Client-only optimistic-send restrictions for `TLS` upgrade token |
| 6.2. "WebSocket"/"websocket" | out-of-scope | — | Client-only optimistic-send restrictions for `WebSocket`/`websocket` upgrade token |
| 6.3. "connect-udp" | out-of-scope | — | Client-only optimistic-send restrictions (RFC 9298 `connect-udp` client `MUST NOT`) |
| 6.4. "connect-ip" | out-of-scope | — | Client-only optimistic-send restrictions for `connect-ip` upgrade token |
| 7. Guidance for Future Upgrade Tokens | out-of-scope | — | Protocol-designer guidance for future HTTP Upgrade tokens |
| 7.1. Selection of Request Methods | out-of-scope | — | Protocol-designer guidance for future HTTP Upgrade tokens |
| 8. Requirements for HTTP CONNECT | in-scope | `HTTP-CONNECT-REJECT-CLOSE` | RFC 9112 update worded for proxy servers; enforced on Rack HTTP/1.1 servers rejecting `CONNECT` (client `MUST` excluded) |
| 9. Security Considerations | out-of-scope | — | Informative security considerations pointer |
| 10. IANA Considerations | out-of-scope | — | IANA considerations (no IANA actions) |
| 11. References | out-of-scope | — | Normative and informative references |
| 11.1. Normative References | out-of-scope | — | Normative and informative references |
| 11.2. Informative References | out-of-scope | — | Normative and informative references |
| Acknowledgments | out-of-scope | — | Informative acknowledgements |
| Author's Address | out-of-scope | — | Author contact information |

## RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax

The scope of "docs/http/rfc3986.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax | out-of-scope | — | RFC header block and document metadata |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Abstract | out-of-scope | — | Informative document abstract |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.1. Overview of URIs | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.1.1. Generic Syntax | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.1.2. Examples | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.1.3. URI, URL, and URN | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.2. Design Considerations | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.2.1. Transcription | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.2.2. Separating Identification from Interaction | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.2.3. Hierarchical Identifiers | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 1.3. Syntax Notation | out-of-scope | — | Informative URI introduction, overview, design considerations, and notation |
| 2. Characters | out-of-scope | — | URI character classes and encoding rules referenced by HTTP/1.1 grammar |
| 2.1. Percent-Encoding | in-scope | — | Percent-encoding grammar formalized by `RackProof.Rack.validPct` and `validPct_iff` |
| 2.2. Reserved Characters | in-scope | — | `sub-delims` and `gen-delims` formalized by `RackProof.isSubDelim` and `isSubDelim_abnf` |
| 2.3. Unreserved Characters | in-scope | — | `unreserved` formalized by `RackProof.isUnreserved` and `isUnreserved_abnf` |
| 2.4. When to Encode or Decode | out-of-scope | — | Informative URI encoding and data identification guidance |
| 2.5. Identifying Data | out-of-scope | — | Informative URI encoding and data identification guidance |
| 3. Syntax Components | in-scope | — | URI syntax components; quoted by `HTTP-REQUEST-TARGET-INVALID` and `HTTP-TARGET-ABSOLUTE-FORM` |
| 3.1. Scheme | in-scope | — | URI scheme syntax; quoted by `HTTP-TARGET-USERINFO` and `RACK-URL-SCHEME` |
| 3.2. Authority | in-scope | — | URI authority syntax; quoted by `HTTP-REQUEST-TARGET-INVALID` and `HTTP-TARGET-ABSOLUTE-FORM` |
| 3.2.1. User Information | in-scope | — | `userinfo` syntax and deprecation; quoted by `HTTP-TARGET-USERINFO` |
| 3.2.2. Host | in-scope | — | `IP-literal`, `IPv6address`, `IPvFuture`, `IPv4address`, `reg-name` formalized by `RackProof.Rack.isHostValue` and `Subparsers.lean`; quoted by `HTTP-HOST-INVALID`, `HTTP-HOST-IPV6-ZONE-ID`, `HTTP-REQUEST-TARGET-INVALID`, and `HTTP-URI-NORMALIZATION` |
| 3.2.3. Port | in-scope | — | `port = *DIGIT` formalized by `isHostValue_port_digits` and `authorityPort_digits`; quoted by `HTTP-HOST-INVALID`, `HTTP-REQUEST-TARGET-INVALID`, and `HTTP-URI-NORMALIZATION` |
| 3.3. Path | in-scope | — | `pchar` and path segment grammar formalized by `isPcharByte_abnf` and `originParts` |
| 3.4. Query | in-scope | — | `query = *( pchar / "/" / "?" )`; quoted by `RACK-ENV-QUERY-STRING` and `RACK-PATH-INFO-FORM` |
| 3.5. Fragment | in-scope | — | Fragment components are not transmitted in HTTP request-targets; enforced by `HTTP-REQUEST-TARGET-INVALID` and `autocorrect` |
| 4. Usage | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 4.1. URI Reference | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 4.2. Relative Reference | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 4.3. Absolute URI | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 4.4. Same-Document Reference | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 4.5. Suffix Reference | out-of-scope | — | General URI reference forms (relative, same-document, suffix); HTTP request-target forms are governed by RFC 9112 §3.2 |
| 5. Reference Resolution | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.1. Establishing a Base URI | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.1.1. Base URI Embedded in Content | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.1.2. Base URI from the Encapsulating Entity | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.1.3. Base URI from the Retrieval URI | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.1.4. Default Base URI | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.2. Relative Resolution | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.2.1. Pre-parse the Base URI | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.2.2. Transform References | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.2.3. Merge Paths | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.2.4. Remove Dot Segments | in-scope | — | `remove_dot_segments` algorithm formalized by `RackProof.Rack.removeDotSegments`, `removeDotSegments_sound`, and `removeDotSegments_idempotent` |
| 5.3. Component Recomposition | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.4. Reference Resolution Examples | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.4.1. Normal Examples | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 5.4.2. Abnormal Examples | out-of-scope | — | Client-side base URI establishment, relative reference resolution, recomposition, and examples |
| 6. Normalization and Comparison | out-of-scope | — | General URI equivalence discussion and comparison ladder |
| 6.1. Equivalence | out-of-scope | — | General URI equivalence discussion and comparison ladder |
| 6.2. Comparison Ladder | out-of-scope | — | General URI equivalence discussion and comparison ladder |
| 6.2.1. Simple String Comparison | out-of-scope | — | General URI equivalence discussion and comparison ladder |
| 6.2.2. Syntax-Based Normalization | in-scope | — | Syntax-based URI normalization; quoted by `HTTP-URI-NORMALIZATION` |
| 6.2.2.1. Case Normalization | in-scope | — | Percent-encoding and host case normalization; quoted by `HTTP-URI-NORMALIZATION` |
| 6.2.2.2. Percent-Encoding Normalization | in-scope | — | Unreserved octet percent-encoding normalization; quoted by `HTTP-URI-NORMALIZATION` |
| 6.2.2.3. Path Segment Normalization | in-scope | — | Dot-segment normalization; quoted by `HTTP-URI-NORMALIZATION` |
| 6.2.3. Scheme-Based Normalization | in-scope | — | Empty and default port elision; quoted by `HTTP-URI-NORMALIZATION` |
| 6.2.4. Protocol-Based Normalization | out-of-scope | — | General URI equivalence discussion and comparison ladder |
| 7. Security Considerations | out-of-scope | — | Informative URI security considerations |
| 7.1. Reliability and Consistency | out-of-scope | — | Informative URI security considerations |
| 7.2. Malicious Construction | out-of-scope | — | Informative URI security considerations |
| 7.3. Back-End Transcoding | in-scope | — | `%00` (NUL) percent-encoding rejection; quoted by `RACK-RFC3875-PATH-INFO-RESTRICTED` |
| 7.4. Rare IP Address Formats | out-of-scope | — | Informative URI security considerations |
| 7.5. Sensitive Information | in-scope | — | Deprecated userinfo password handling; quoted by `HTTP-TARGET-USERINFO` |
| 7.6. Semantic Attacks | out-of-scope | — | Informative URI security considerations |
| 8. IANA Considerations | out-of-scope | — | IANA registry considerations |
| 9. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| 10. References | out-of-scope | — | Normative and informative references |
| 10.1. Normative References | out-of-scope | — | Normative and informative references |
| 10.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Collected ABNF for URI | out-of-scope | — | Collected URI ABNF grammar reference implemented across `RackProof.Rack.Interpret` and `Subparsers.lean` |
| Appendix B. Parsing a URI Reference with a Regular Expression | out-of-scope | — | Informative regex appendix, URI delimiting in text, and RFC 2396 changelog |
| Appendix C. Delimiting a URI in Context | out-of-scope | — | Informative regex appendix, URI delimiting in text, and RFC 2396 changelog |
| Appendix D. Changes from RFC 2396 | out-of-scope | — | Informative regex appendix, URI delimiting in text, and RFC 2396 changelog |
| D.1. Additions | out-of-scope | — | Informative regex appendix, URI delimiting in text, and RFC 2396 changelog |
| D.2. Modifications | out-of-scope | — | Informative regex appendix, URI delimiting in text, and RFC 2396 changelog |
| Index | out-of-scope | — | Document index |
| Authors' Addresses | out-of-scope | — | Author contact information |
| Acknowledgement | out-of-scope | — | Informative acknowledgements |

## RFC 5234 — Augmented BNF for Syntax Specifications: ABNF

The scope of "docs/http/rfc5234.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 5234 — Augmented BNF for Syntax Specifications: ABNF | out-of-scope | — | RFC header block and document metadata |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Abstract | out-of-scope | — | Informative document abstract |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative ABNF introduction |
| 2. Rule Definition | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 2.1. Rule Naming | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 2.2. Rule Form | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 2.3. Terminal Values | in-scope | — | Case-insensitive ASCII literal string semantics formalized across `RackProof.Proofs.Grammar` and `Subparsers.lean` |
| 2.4. External Encodings | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3. Operators | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.1. Concatenation:  Rule1 Rule2 | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.2. Alternatives:  Rule1 / Rule2 | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.3. Incremental Alternatives: Rule1 =/ Rule2 | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.4. Value Range Alternatives:  %c##-## | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.5. Sequence Group:  (Rule1 Rule2) | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.6. Variable Repetition:  *Rule | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.7. Specific Repetition:  nRule | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.8. Optional Sequence:  [RULE] | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.9. Comment:  ; Comment | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 3.10. Operator Precedence | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 4. ABNF Definition of ABNF | out-of-scope | — | ABNF meta-syntax notation and self-definition |
| 5. Security Considerations | out-of-scope | — | Informative ABNF security considerations |
| 6. References | out-of-scope | — | Normative and informative references |
| 6.1. Normative References | out-of-scope | — | Normative and informative references |
| 6.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Appendix B. Core ABNF of ABNF | out-of-scope | — | Core ABNF rule definitions imported by HTTP/1.1 and URI grammars |
| B.1. Core Rules | in-scope | — | `ALPHA`, `DIGIT`, `HEXDIG`, `CR`, `LF`, `CRLF`, `SP`, `HTAB`, `VCHAR`, `CTL`, `OCTET` formalized and proved in `RackProof.Proofs.Grammar` |
| B.2. Common Encoding | out-of-scope | — | Informative note on US-ASCII encoding |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 5789 — PATCH Method for HTTP

The scope of "docs/http/rfc5789.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 5789 — PATCH Method for HTTP | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative PATCH method introduction |
| 2. The PATCH Method | out-of-scope | — | `PATCH` is a standard HTTP method delivered faithfully to Rack applications (`RACK-METHOD-FAITHFUL`, `HTTP-METHOD-NOT-IMPLEMENTED`); patch application and resource semantics belong to the Rack application |
| 2.1. A Simple PATCH Example | out-of-scope | — | Informative PATCH example |
| 2.2. Error Handling | out-of-scope | — | Application-owned patch document validation, conflict detection, and error status selection |
| 3. Advertising Support in OPTIONS | out-of-scope | — | Application-owned `Accept-Patch` response header advertisement |
| 3.1. The Accept-Patch Header | out-of-scope | — | Application-owned `Accept-Patch` response header advertisement |
| 3.2. Example OPTIONS Request and Response | out-of-scope | — | Application-owned `Accept-Patch` response header advertisement |
| 4. IANA Considerations | out-of-scope | — | IANA registry considerations |
| 4.1. The Accept-Patch Response Header | out-of-scope | — | IANA registry considerations |
| 5. Security Considerations | out-of-scope | — | Informative PATCH security considerations |
| 6. References | out-of-scope | — | Normative and informative references |
| 6.1. Normative References | out-of-scope | — | Normative and informative references |
| 6.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 6874 — Representing IPv6 Zone Identifiers in Address Literals and Uniform Resource Identifiers

The scope of "docs/http/rfc6874.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 6874 — Representing IPv6 Zone Identifiers in Address Literals and Uniform Resource Identifiers | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative IPv6 zone identifier introduction |
| 2. Specification | in-scope | `HTTP-HOST-IPV6-ZONE-ID` | — |
| 3. Web Browsers | out-of-scope | — | Client and browser UI handling of IPv6 zone identifiers |
| 4. Security Considerations | out-of-scope | — | Client and intermediary outgoing ZoneID stripping and link-local usage |
| 5. Acknowledgements | out-of-scope | — | Informative acknowledgements |
| 6. References | out-of-scope | — | Normative and informative references |
| 6.1. Normative References | out-of-scope | — | Normative and informative references |
| 6.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Options Considered | out-of-scope | — | Informative design alternatives considered during standardization |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 7239 — Forwarded HTTP Extension

The scope of "docs/http/rfc7239.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 7239 — Forwarded HTTP Extension | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative `Forwarded` extension introduction and notation |
| 2. Notational Conventions | out-of-scope | — | Informative `Forwarded` extension introduction and notation |
| 3. Syntax Notations | out-of-scope | — | Informative `Forwarded` extension introduction and notation |
| 4. Forwarded HTTP Header Field | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5. Parameters | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5.1. Forwarded By | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5.2. Forwarded For | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5.3. Forwarded Host | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5.4. Forwarded Proto | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 5.5. Extensions | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 6. Node Identifiers | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 6.1. IPv4 and IPv6 Identifiers | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 6.2. The "unknown" Identifier | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 6.3. Obfuscated Identifier | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7. Implementation Considerations | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7.1. HTTP Lists | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7.2. Header Field Preservation | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7.3. Relation to Via | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7.4. Transition | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 7.5. Example Usage | out-of-scope | — | Proxy and intermediary `Forwarded` header generation and forwarding rules (proxies are outside origin-server scope; incoming `Forwarded` fields are delivered via `HTTP_FORWARDED` under `RACK-ENV-HTTP-FIELDS`) |
| 8. Security Considerations | out-of-scope | — | Informative `Forwarded` security and privacy considerations |
| 8.1. Header Validity and Integrity | out-of-scope | — | Informative `Forwarded` security and privacy considerations |
| 8.2. Information Leak | out-of-scope | — | Informative `Forwarded` security and privacy considerations |
| 8.3. Privacy Considerations | out-of-scope | — | Informative `Forwarded` security and privacy considerations |
| 9. IANA Considerations | out-of-scope | — | IANA registry considerations |
| 10. References | out-of-scope | — | Normative and informative references |
| 10.1. Normative References | out-of-scope | — | Normative and informative references |
| 10.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Acknowledgments | out-of-scope | — | Informative acknowledgements |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 7405 — Case-Sensitive String Support in ABNF

The scope of "docs/http/rfc7405.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 7405 — Case-Sensitive String Support in ABNF | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative introduction to case-sensitive ABNF strings |
| 2. Updates to RFC 5234 | out-of-scope | — | Case-sensitive `%s"..."` literal syntax used by RFC 9110 and RFC 9112 ABNF |
| 2.1. Terminal Values - Literal Text Strings | in-scope | — | `%s` and `%i` terminal string semantics referenced by RFC 9110 and RFC 9112 ABNF |
| 2.2. ABNF Definition of ABNF - char-val | out-of-scope | — | ABNF self-grammar for `char-val` |
| 3. Security Considerations | out-of-scope | — | Informative security considerations |
| 4. Normative References | out-of-scope | — | Normative and informative references |
| Author's Address | out-of-scope | — | Author contact information |

## RFC 8297 — An HTTP Status Code for Indicating Hints

The scope of "docs/http/rfc8297.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 8297 — An HTTP Status Code for Indicating Hints | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative `103 Early Hints` introduction and notational conventions |
| 1.1. Notational Conventions | out-of-scope | — | Informative `103 Early Hints` introduction and notational conventions |
| 2. HTTP Status Code 103: Early Hints | in-scope | — | `103 Early Hints` interim response syntax and payload delivery; quoted by `RACK-EARLY-HINTS-PAYLOAD` and checked by `HTTP-NO-1XX-TO-1.0` and `HTTP-RESPONSE-SYNTAX` |
| 3. Security Considerations | out-of-scope | — | Client and intermediary speculative preload security considerations |
| 4. IANA Considerations | out-of-scope | — | IANA registry considerations |
| 5. References | out-of-scope | — | Normative and informative references |
| 5.1. Normative References | out-of-scope | — | Normative and informative references |
| 5.2. Informative References | out-of-scope | — | Normative and informative references |
| Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Author's Address | out-of-scope | — | Author contact information |

## RFC 9111 — HTTP Caching

The scope of "docs/http/rfc9111.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 9111 — HTTP Caching | out-of-scope | — | RFC header block and document metadata |
| Abstract | out-of-scope | — | Informative document abstract |
| Status of This Memo | out-of-scope | — | IETF document status boilerplate |
| Copyright Notice | out-of-scope | — | IETF copyright boilerplate |
| Table of Contents | out-of-scope | — | Document table of contents |
| 1. Introduction | out-of-scope | — | Informative HTTP caching introduction and notation (HTTP caching is outside origin-server scope) |
| 1.1. Requirements Notation | out-of-scope | — | Informative HTTP caching introduction and notation (HTTP caching is outside origin-server scope) |
| 1.2. Syntax Notation | out-of-scope | — | Informative HTTP caching introduction and notation (HTTP caching is outside origin-server scope) |
| 1.2.1. Imported Rules | out-of-scope | — | Informative HTTP caching introduction and notation (HTTP caching is outside origin-server scope) |
| 1.2.2. Delta Seconds | out-of-scope | — | Informative HTTP caching introduction and notation (HTTP caching is outside origin-server scope) |
| 2. Overview of Cache Operation | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3. Storing Responses in Caches | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3.1. Storing Header and Trailer Fields | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3.2. Updating Stored Header Fields | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3.3. Storing Incomplete Responses | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3.4. Combining Partial Content | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 3.5. Storing Responses to Authenticated Requests | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4. Constructing Responses from Caches | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.1. Calculating Cache Keys with the Vary Header Field | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.2. Freshness | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.2.1. Calculating Freshness Lifetime | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.2.2. Calculating Heuristic Freshness | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.2.3. Calculating Age | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.2.4. Serving Stale Responses | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3. Validation | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3.1. Sending a Validation Request | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3.2. Handling a Received Validation Request | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3.3. Handling a Validation Response | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3.4. Freshening Stored Responses upon Validation | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.3.5. Freshening Responses with HEAD | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 4.4. Invalidating Stored Responses | out-of-scope | — | HTTP cache storage, freshness, validation, and invalidation (outside plain-TCP origin-server scope) |
| 5. Field Definitions | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.1. Age | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2. Cache-Control | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1. Request Directives | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.1. max-age | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.2. max-stale | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.3. min-fresh | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.4. no-cache | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.5. no-store | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.6. no-transform | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.1.7. only-if-cached | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2. Response Directives | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.1. max-age | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.2. must-revalidate | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.3. must-understand | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.4. no-cache | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.5. no-store | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.6. no-transform | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.7. private | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.8. proxy-revalidate | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.9. public | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.2.10. s-maxage | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.3. Extension Directives | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.2.4. Cache Directive Registry | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.3. Expires | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.4. Pragma | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 5.5. Warning | out-of-scope | — | HTTP caching header fields (`Age`, `Cache-Control`, `Expires`, `Pragma`, `Warning`); cache behavior is outside origin-server scope and application-emitted headers are passed through verbatim |
| 6. Relationship to Applications and Other Caches | out-of-scope | — | Informative cache-to-application relationship guidance |
| 7. Security Considerations | out-of-scope | — | Informative HTTP caching security considerations |
| 7.1. Cache Poisoning | out-of-scope | — | Informative HTTP caching security considerations |
| 7.2. Timing Attacks | out-of-scope | — | Informative HTTP caching security considerations |
| 7.3. Caching of Sensitive Information | out-of-scope | — | Informative HTTP caching security considerations |
| 8. IANA Considerations | out-of-scope | — | IANA registry considerations |
| 8.1. Field Name Registration | out-of-scope | — | IANA registry considerations |
| 8.2. Cache Directive Registration | out-of-scope | — | IANA registry considerations |
| 8.3. Warn Code Registry | out-of-scope | — | IANA registry considerations |
| 9. References | out-of-scope | — | Normative and informative references |
| 9.1. Normative References | out-of-scope | — | Normative and informative references |
| 9.2. Informative References | out-of-scope | — | Normative and informative references |
| Appendix A. Collected ABNF | out-of-scope | — | HTTP caching ABNF appendix and RFC 7234 changelog (outside origin-server scope) |
| Appendix B. Changes from RFC 7234 | out-of-scope | — | HTTP caching ABNF appendix and RFC 7234 changelog (outside origin-server scope) |
| Acknowledgements | out-of-scope | — | Informative acknowledgements |
| Index | out-of-scope | — | Document index |
| Authors' Addresses | out-of-scope | — | Author contact information |

## RFC 2119 — Key words for use in RFCs to Indicate Requirement Levels

The scope of "docs/http/rfc2119.md" is:

| Section | Scope | Requirements | Rationale / Notes |
| --- | --- | --- | --- |
| RFC 2119 — Key words for use in RFCs to Indicate Requirement Levels | out-of-scope | — | Document header block |
| Status of this Memo | out-of-scope | — | IETF boilerplate |
| Abstract | out-of-scope | — | Informative abstract |
| 1. MUST   This word, or the terms "REQUIRED" or "SHALL", mean that the | out-of-scope | — | Core normative requirement keyword definition |
| 2. MUST NOT   This phrase, or the phrase "SHALL NOT", mean that the | out-of-scope | — | Core normative prohibition keyword definition |
| 3. SHOULD   This word, or the adjective "RECOMMENDED", mean that there | out-of-scope | — | Core recommendation keyword definition |
| 4. SHOULD NOT   This phrase, or the phrase "NOT RECOMMENDED" mean that | out-of-scope | — | Core discouragement keyword definition |
| 5. MAY   This word, or the adjective "OPTIONAL", mean that an item is | in-scope | — | Interoperability requirements for optional features (cited via `extra_specs` by `HTTP-CHUNK-EXT-IGNORED`, `HTTP-1.0-CLOSE-BY-DEFAULT`, `HTTP-PIPELINING-ORDER`) |
| 6. Guidance in the use of these Imperatives | out-of-scope | — | Authoring guidance for RFC writers |
| 7. Security Considerations | out-of-scope | — | Informative security considerations |
| 8. Acknowledgments | out-of-scope | — | Informative acknowledgements |
| 9. Author's Address | out-of-scope | — | Author contact information |
