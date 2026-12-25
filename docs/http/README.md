# HTTP Specification

Rack Proof models HTTP/1.0 (RFC 1945) and HTTP/1.1 (RFC 9110, RFC 9112, and supporting RFCs) directly against the **unedited, verbatim** full RFC documents imported from `rfc-editor.org`.

Rather than pulling quotes out of context, individual sentences in those verbatim documents are bound directly to their stable `HTTP-*` requirement IDs and Lean formalizations in [test/varar/http_spec.steps.rb](../../test/varar/http_spec.steps.rb). Every section of every imported RFC is classified as `in-scope`, `unmodeled`, or `out-of-scope` in the [Specification Scope Manifest](../scope.md). Every time the test suite runs, Varar executes each bound sentence against the Lean oracle, checks that the listed Lean definitions and theorems exist and are machine-checked, and verifies 100% character coverage of the scope manifest.

## Verbatim RFC Documents

| RFC | Title | Document |
| --- | --- | --- |
| RFC 1945 | Hypertext Transfer Protocol -- HTTP/1.0 | [rfc1945.md](rfc1945.md) |
| RFC 3986 | Uniform Resource Identifier (URI): Generic Syntax | [rfc3986.md](rfc3986.md) |
| RFC 5234 | Augmented BNF for Syntax Specifications: ABNF | [rfc5234.md](rfc5234.md) |
| RFC 5789 | PATCH Method for HTTP | [rfc5789.md](rfc5789.md) |
| RFC 6265 | HTTP State Management Mechanism | [rfc6265.md](rfc6265.md) |
| RFC 6455 | The WebSocket Protocol | [rfc6455.md](rfc6455.md) |
| RFC 6585 | Additional HTTP Status Codes | [rfc6585.md](rfc6585.md) |
| RFC 6874 | Representing IPv6 Zone Identifiers in Address Literals and Uniform Resource Identifiers | [rfc6874.md](rfc6874.md) |
| RFC 7239 | Forwarded HTTP Extension | [rfc7239.md](rfc7239.md) |
| RFC 7405 | Case-Sensitive String Support in ABNF | [rfc7405.md](rfc7405.md) |
| RFC 8297 | An HTTP Status Code for Indicating Hints | [rfc8297.md](rfc8297.md) |
| RFC 9110 | HTTP Semantics | [rfc9110.md](rfc9110.md) |
| RFC 9111 | HTTP Caching | [rfc9111.md](rfc9111.md) |
| RFC 9112 | HTTP/1.1 | [rfc9112.md](rfc9112.md) |
| RFC 9931 | Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | [rfc9931.md](rfc9931.md) |

## Requirement & Proof Index

| Requirement ID | Spec section | Lean formalization & proofs |
| --- | --- | --- |
| `HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH` | [RFC 1945 §7.2 — Entity Body](rfc1945.md#72-entity-body) | `RackProof.Rack.judgeWritten` |
| `HTTP-1.0-BODY-CONTENT-LENGTH` | [RFC 1945 §7.2.2 — Length](rfc1945.md#722-length) | `RackProof.Rack.decide` |
| `HTTP-1.0-POST-CONTENT-LENGTH` | [RFC 1945 §8.3 — POST](rfc1945.md#83-post) | `RackProof.Rack.decide` |
| `HTTP-RESPONSE-304-NO-ADDED-METADATA` | [RFC 1945 §9.3 — Redirection 3xx](rfc1945.md#93-redirection-3xx) | `RackProof.Rack.judgeWritten` |
| `HTTP-LINGERING-CLOSE` | [RFC 1945 §9.4 — Client Error 4xx](rfc1945.md#94-client-error-4xx) | `RackProof.Rack.resetRule` |
| `HTTP-1.0-REQUEST-LINE-TOLERANT` | [RFC 1945 §B — Tolerant Applications](rfc1945.md#b-tolerant-applications) | `RackProof.Rack.lenientOutcome` |
| `HTTP-SET-COOKIE-NOT-FOLDED` | [RFC 6265 §3 — Overview](rfc6265.md#3-overview) | `RackProof.Rack.judgeWritten` |
| `HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED` | [RFC 6455 §4.2.2 — Sending the Server's Opening Handshake](rfc6455.md#422-sending-the-servers-opening-handshake) | `RackProof.Rack.judgeWritten` |
| `HTTP-WEBSOCKET-EXTENSIONS-REQUESTED` | [RFC 6455 §9 — Extensions](rfc6455.md#9-extensions) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-431-FIELD-NAMED` | [RFC 6585 §5 — 431 Request Header Fields Too Large](rfc6585.md#5-431-request-header-fields-too-large) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-511-NOT-GENERATED` | [RFC 6585 §6 — 511 Network Authentication Required](rfc6585.md#6-511-network-authentication-required) | `RackProof.Rack.judgeWritten` |
| `HTTP-HOST-IPV6-ZONE-ID` | [RFC 6874 §2 — Specification](rfc6874.md#2-specification) | `RackProof.Rack.isIPv6addrz`, `RackProof.Rack.isIPLiteral`, `RackProof.Rack.isHostWithZoneId`, `RackProof.Rack.decide`, `RackProof.Rack.isIPv6addrz_iff`, `RackProof.Rack.isIPLiteral_iff` |
| `HTTP-RESPONSE-ROLE-ELEMENTS` | [RFC 9110 §2.2 — Requirements Notation](rfc9110.md#22-requirements-notation) | `RackProof.Rack.otherRoleFields`, `RackProof.Rack.otherRoleStatuses`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_own_other_role_status` |
| `HTTP-RESPONSE-SYNTAX` | [RFC 9110 §2.2 — Requirements Notation](rfc9110.md#22-requirements-notation) | `RackProof.Rack.isRetryAfter`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_retry_after_invalid` |
| `HTTP-CONNECTION-NO-CARRYOVER` | [RFC 9110 §3.3 — Connections, Clients, and Servers](rfc9110.md#33-connections-clients-and-servers) | `RackProof.Rack.noCarryover`, `RackProof.Rack.judgeConnectionGo` |
| `HTTP-REQUEST-LINE-8000` | [RFC 9110 §4.1 — URI References](rfc9110.md#41-uri-references) | `RackProof.Rack.decide` |
| `HTTP-URI-EMPTY-HOST` | [RFC 9110 §4.2.1 — http URI Scheme](rfc9110.md#421-http-uri-scheme) | `RackProof.Rack.hasEmptyHost`, `RackProof.Rack.decide` |
| `HTTP-URI-NORMALIZATION` | [RFC 9110 §4.2.3 — http(s) Normalization and Comparison](rfc9110.md#423-https-normalization-and-comparison) | `RackProof.Rack.pathVariants`, `RackProof.Rack.queryVariants`, `RackProof.Rack.removeDotSegments` |
| `HTTP-TARGET-USERINFO` | [RFC 9110 §4.2.4 — Deprecation of userinfo in http(s) URIs](rfc9110.md#424-deprecation-of-userinfo-in-https-uris) | `RackProof.Rack.hasUserinfo`, `RackProof.Rack.decide` |
| `HTTP-RESPONSE-FIELD-NOT-REPEATED` | [RFC 9110 §5.3 — Field Order](rfc9110.md#53-field-order) | `RackProof.Rack.judgeWritten` |
| `HTTP-FIELDS-TOO-LARGE` | [RFC 9110 §5.4 — Field Limits](rfc9110.md#54-field-limits) | `RackProof.Rack.sizeRefusals` |
| `HTTP-FIELD-VALUE-CONTROL` | [RFC 9110 §5.5 — Field Values](rfc9110.md#55-field-values) | `RackProof.Rack.cleanValue` |
| `HTTP-FIELD-VALUE-NUL` | [RFC 9110 §5.5 — Field Values](rfc9110.md#55-field-values) | `RackProof.Rack.cleanValue` |
| `HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT` | [RFC 9110 §5.6.1.1 — Sender Requirements](rfc9110.md#5611-sender-requirements) | `RackProof.Rack.judgeWritten` |
| `HTTP-LIST-EMPTY-ELEMENTS` | [RFC 9110 §5.6.1.2 — Recipient Requirements](rfc9110.md#5612-recipient-requirements) | `RackProof.Rack.decide`, `RackProof.Rack.frame` |
| `HTTP-FIELD-WHITESPACE-NORMALIZED` | [RFC 9110 §5.6.3 — Whitespace](rfc9110.md#563-whitespace) | `RackProof.Rack.normalizedPattern`, `RackProof.Rack.expectations` |
| `HTTP-RESPONSE-COMMON-FORM` | [RFC 9110 §5.6.3 — Whitespace](rfc9110.md#563-whitespace) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-DATE-FORMAT` | [RFC 9110 §5.6.7 — Date/Time Formats](rfc9110.md#567-datetime-formats) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-VERSION` | [RFC 9110 §6.2 — Control Data](rfc9110.md#62-control-data) | `RackProof.Rack.responseFor` |
| `HTTP-RESPONSE-VERSION-CONFORMANT` | [RFC 9110 §6.2 — Control Data](rfc9110.md#62-control-data) | `RackProof.Rack.judgeWritten` |
| `HTTP-VERSION-MINOR` | [RFC 9110 §6.2 — Control Data](rfc9110.md#62-control-data) | `RackProof.Rack.decide` |
| `HTTP-RESPONSE-TRAILER-FIELDS` | [RFC 9110 §6.5.1 — Limitations on Use of Trailers](rfc9110.md#651-limitations-on-use-of-trailers) | `RackProof.Rack.judgeWritten` |
| `HTTP-TRAILER-NOT-MERGED` | [RFC 9110 §6.5.1 — Limitations on Use of Trailers](rfc9110.md#651-limitations-on-use-of-trailers) | `RackProof.HTTP.trailerSection`, `RackProof.Rack.expectations` |
| `HTTP-DATE-ACCURATE` | [RFC 9110 §6.6.1 — Date](rfc9110.md#661-date) | `RackProof.Rack.judgeWritten` |
| `HTTP-DATE-ORIGIN` | [RFC 9110 §6.6.1 — Date](rfc9110.md#661-date) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-TRAILER-DECLARED` | [RFC 9110 §6.6.2 — Trailer](rfc9110.md#662-trailer) | `RackProof.Rack.judgeWritten` |
| `HTTP-MISDIRECTED-HTTPS` | [RFC 9110 §7.4 — Rejecting Misdirected Requests](rfc9110.md#74-rejecting-misdirected-requests) | `RackProof.Rack.isHttpsTarget`, `RackProof.Rack.decide` |
| `HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY` | [RFC 9110 §7.6.1 — Connection](rfc9110.md#761-connection) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-HOP-FIELD-LISTED` | [RFC 9110 §7.6.1 — Connection](rfc9110.md#761-connection) | `RackProof.Rack.judgeWritten` |
| `HTTP-UPGRADE-101-HEADER` | [RFC 9110 §7.8 — Upgrade](rfc9110.md#78-upgrade) | `RackProof.Rack.judgeWritten` |
| `HTTP-UPGRADE-426` | [RFC 9110 §7.8 — Upgrade](rfc9110.md#78-upgrade) | `RackProof.Rack.judgeWritten` |
| `HTTP-UPGRADE-EXPECT-CONTINUE` | [RFC 9110 §7.8 — Upgrade](rfc9110.md#78-upgrade) | `RackProof.Rack.judgeWritten` |
| `HTTP-UPGRADE-IGNORED-IN-1.0` | [RFC 9110 §7.8 — Upgrade](rfc9110.md#78-upgrade) | `RackProof.Rack.environmentFacts` |
| `HTTP-UPGRADE-ONLY-OFFERED` | [RFC 9110 §7.8 — Upgrade](rfc9110.md#78-upgrade) | `RackProof.Rack.upgradeProtocols`, `RackProof.Rack.environmentFacts`, `RackProof.Rack.respond`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_101_without_connection_upgrade` |
| `HTTP-RESPONSE-CONTENT-TYPE` | [RFC 9110 §8.3 — Content-Type](rfc9110.md#83-content-type) | `RackProof.Rack.judgeWritten` |
| `HTTP-CONTENT-LENGTH-OVERFLOW` | [RFC 9110 §8.6 — Content-Length](rfc9110.md#86-content-length) | `RackProof.Rack.frame`, `RackProof.Rack.decimal?` |
| `HTTP-CONTENT-LENGTH-REPEATED` | [RFC 9110 §8.6 — Content-Length](rfc9110.md#86-content-length) | `RackProof.Rack.frame` |
| `HTTP-HEAD-CONTENT-LENGTH` | [RFC 9110 §8.6 — Content-Length](rfc9110.md#86-content-length) | `RackProof.Rack.responseFor` |
| `HTTP-RESPONSE-CONTENT-LENGTH-304` | [RFC 9110 §8.6 — Content-Length](rfc9110.md#86-content-length) | `RackProof.Rack.responseFor` |
| `HTTP-RESPONSE-CONTENT-LENGTH-KNOWN` | [RFC 9110 §8.6 — Content-Length](rfc9110.md#86-content-length) | `RackProof.Rack.judgeWritten` |
| `HTTP-METHOD-NOT-IMPLEMENTED` | [RFC 9110 §9.1 — Overview](rfc9110.md#91-overview) | `RackProof.Rack.decide` |
| `HTTP-METHODS-GET-HEAD` | [RFC 9110 §9.1 — Overview](rfc9110.md#91-overview) | `RackProof.Rack.mandatoryMethods`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_own_get_head_501` |
| `HTTP-HEAD-NO-CONTENT` | [RFC 9110 §9.3.2 — HEAD](rfc9110.md#932-head) | `RackProof.Rack.responseFor` |
| `HTTP-HEAD-SAME-FIELDS` | [RFC 9110 §9.3.2 — HEAD](rfc9110.md#932-head) | `RackProof.Rack.sameFields`, `RackProof.Rack.judgeConnectionGo` |
| `HTTP-CONNECT-PORT` | [RFC 9110 §9.3.6 — CONNECT](rfc9110.md#936-connect) | `RackProof.Rack.decide` |
| `HTTP-CONNECT-RESPONSE` | [RFC 9110 §9.3.6 — CONNECT](rfc9110.md#936-connect) | `RackProof.Rack.responseFor`, `RackProof.Rack.respond` |
| `HTTP-RESPONSE-OPTIONS-ALLOW` | [RFC 9110 §9.3.7 — OPTIONS](rfc9110.md#937-options) | `RackProof.Rack.optionsFeatureFields`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_own_options_2xx_allow` |
| `HTTP-TRACE-LOOPBACK` | [RFC 9110 §9.3.8 — TRACE](rfc9110.md#938-trace) | `RackProof.Rack.decide`, `RackProof.Rack.judgeWritten` |
| `HTTP-CLOSE-ANNOUNCED` | [RFC 9110 §10.1.1 — Expect](rfc9110.md#1011-expect) | `RackProof.Rack.afterRules` |
| `HTTP-EXPECT-CONTINUE` | [RFC 9110 §10.1.1 — Expect](rfc9110.md#1011-expect) | `RackProof.Rack.respond` |
| `HTTP-EXPECT-UNKNOWN` | [RFC 9110 §10.1.1 — Expect](rfc9110.md#1011-expect) | `RackProof.Rack.decide` |
| `HTTP-RESPONSE-TE-NEGOTIATED` | [RFC 9110 §10.1.4 — TE](rfc9110.md#1014-te) | `RackProof.Rack.teAccepts`, `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-405-ALLOW` | [RFC 9110 §10.2.1 — Allow](rfc9110.md#1021-allow) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-401-CHALLENGE` | [RFC 9110 §11.6.1 — WWW-Authenticate](rfc9110.md#1161-www-authenticate) | `RackProof.Rack.isChallengeList`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_own_401_challenge` |
| `HTTP-PRECONDITION-FIELDS-DELIVERED` | [RFC 9110 §13.1.1 — If-Match](rfc9110.md#1311-if-match) | `RackProof.Rack.preconditionFields`, `RackProof.Rack.expectations` |
| `HTTP-NO-1XX-TO-1.0` | [RFC 9110 §15.2 — Informational 1xx](rfc9110.md#152-informational-1xx) | `RackProof.Rack.responseFor`, `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-205-NO-CONTENT` | [RFC 9110 §15.3.6 — 205 Reset Content](rfc9110.md#1536-205-reset-content) | `RackProof.Rack.responseFor`, `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-206-FIELDS` | [RFC 9110 §15.3.7 — 206 Partial Content](rfc9110.md#1537-206-partial-content) | `RackProof.Rack.partialContentFields`, `RackProof.Rack.partialContent`, `RackProof.Rack.responseFor` |
| `HTTP-RESPONSE-206-IF-RANGE` | [RFC 9110 §15.3.7 — 206 Partial Content](rfc9110.md#1537-206-partial-content) | `RackProof.Rack.representationFields`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_206_if_range_extra_rep` |
| `HTTP-RESPONSE-206-CONTENT-RANGE` | [RFC 9110 §15.3.7.1 — Single Part](rfc9110.md#15371-single-part) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-206-MULTIPART` | [RFC 9110 §15.3.7.2 — Multiple Parts](rfc9110.md#15372-multiple-parts) | `RackProof.Rack.hasBoundaryParam`, `RackProof.Rack.isSingleRangeRequest`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_206_multipart_boundary`, `RackProof.Rack.judgeWritten_206_multipart_single_range` |
| `HTTP-RESPONSE-301-LOCATION` | [RFC 9110 §15.4.2 — 301 Moved Permanently](rfc9110.md#1542-301-moved-permanently) | `RackProof.Rack.isUriReference`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeWritten_own_301_location_syntax` |
| `HTTP-RESPONSE-304-FIELDS` | [RFC 9110 §15.4.5 — 304 Not Modified](rfc9110.md#1545-304-not-modified) | `RackProof.Rack.responseFor` |
| `HTTP-ERROR-RESPONSE-EXPLANATION` | [RFC 9110 §15.5 — Client Error 4xx](rfc9110.md#155-client-error-4xx) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-408-CLOSE` | [RFC 9110 §15.5.9 — 408 Request Timeout](rfc9110.md#1559-408-request-timeout) | `RackProof.Rack.judgeWritten` |
| `HTTP-CONTENT-TOO-LARGE` | [RFC 9110 §15.5.14 — 413 Content Too Large](rfc9110.md#15514-413-content-too-large) | `RackProof.Rack.frame` |
| `HTTP-RESPONSE-416-CONTENT-RANGE` | [RFC 9110 §15.5.17 — 416 Range Not Satisfiable](rfc9110.md#15517-416-range-not-satisfiable) | `RackProof.Rack.isUnsatisfiedByteRange`, `RackProof.Rack.judgeWritten` |
| `HTTP-VERSION-MAJOR` | [RFC 9110 §15.6.6 — 505 HTTP Version Not Supported](rfc9110.md#1566-505-http-version-not-supported) | `RackProof.Rack.decide` |
| `HTTP-LEADING-EMPTY-LINE` | [RFC 9112 §2.2 — Message Parsing](rfc9112.md#22-message-parsing) | `RackProof.Rack.lenientScan` |
| `HTTP-LINE-TERMINATOR` | [RFC 9112 §2.2 — Message Parsing](rfc9112.md#22-message-parsing) | `RackProof.HTTP.scan`, `RackProof.HTTP.scan_sound`, `RackProof.Rack.lenientScan`, `RackProof.Rack.lenientOutcome` |
| `HTTP-MALFORMED-CLOSE` | [RFC 9112 §2.2 — Message Parsing](rfc9112.md#22-message-parsing) | `RackProof.Rack.lenientOutcome` |
| `HTTP-OCTET-PARSING` | [RFC 9112 §2.2 — Message Parsing](rfc9112.md#22-message-parsing) | `RackProof.Rack.hasObsText`, `RackProof.Rack.expectations`, `RackProof.Rack.decide` |
| `HTTP-WHITESPACE-BEFORE-FIELDS` | [RFC 9112 §2.2 — Message Parsing](rfc9112.md#22-message-parsing) | `RackProof.Rack.lenientFields` |
| `HTTP-VERSION-SYNTAX` | [RFC 9112 §2.3 — HTTP Version](rfc9112.md#23-http-version) | `RackProof.Rack.isHttpVersion`, `RackProof.Rack.isBadHttpVersionLine`, `RackProof.Rack.lenient`, `RackProof.Rack.isHttpVersion_iff` |
| `HTTP-REQUEST-LINE-WHITESPACE` | [RFC 9112 §3 — Request Line](rfc9112.md#3-request-line) | `RackProof.Rack.lenientRequestLine` |
| `HTTP-TARGET-TOO-LONG` | [RFC 9112 §3 — Request Line](rfc9112.md#3-request-line) | `RackProof.Rack.sizeRefusals` |
| `HTTP-HOST-DUPLICATE` | [RFC 9112 §3.2 — Request Target](rfc9112.md#32-request-target) | `RackProof.Rack.decide` |
| `HTTP-HOST-INVALID` | [RFC 9112 §3.2 — Request Target](rfc9112.md#32-request-target) | `RackProof.Rack.isHostValue`, `RackProof.Rack.decide` |
| `HTTP-HOST-MISSING` | [RFC 9112 §3.2 — Request Target](rfc9112.md#32-request-target) | `RackProof.Rack.decide` |
| `HTTP-REQUEST-TARGET-INVALID` | [RFC 9112 §3.2 — Request Target](rfc9112.md#32-request-target) | `RackProof.Rack.classifyTarget`, `RackProof.Rack.decide` |
| `HTTP-TARGET-ABSOLUTE-FORM` | [RFC 9112 §3.2.2 — absolute-form](rfc9112.md#322-absolute-form) | `RackProof.Rack.classifyTarget`, `RackProof.Rack.targetParts` |
| `HTTP-EMPTY-AUTHORITY` | [RFC 9112 §3.3 — Reconstructing the Target URI](rfc9112.md#33-reconstructing-the-target-uri) | `RackProof.Rack.decide` |
| `HTTP-FIELD-WS-BEFORE-COLON` | [RFC 9112 §5.1 — Field Line Parsing](rfc9112.md#51-field-line-parsing) | `RackProof.HTTP.parseFieldLine`, `RackProof.HTTP.parseFieldLine_some`, `RackProof.Rack.lenientFields` |
| `HTTP-OBS-FOLD` | [RFC 9112 §5.2 — Obsolete Line Folding](rfc9112.md#52-obsolete-line-folding) | `RackProof.Rack.lenientFields`, `RackProof.Rack.foldedField` |
| `HTTP-NO-CHUNKED-TO-1.0` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.responseFor` |
| `HTTP-RESPONSE-CHUNKED-ONCE` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.judgeWritten` |
| `HTTP-RESPONSE-TRANSFER-CODING-FINAL` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.judgeWritten` |
| `HTTP-TRANSFER-CODING-UNKNOWN` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.frame` |
| `HTTP-TRANSFER-ENCODING-CLOSE` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.frame`, `RackProof.Rack.decide` |
| `HTTP-TRANSFER-ENCODING-IN-1.0` | [RFC 9112 §6.1 — Transfer-Encoding](rfc9112.md#61-transfer-encoding) | `RackProof.Rack.frame` |
| `HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE` | [RFC 9112 §6.2 — Content-Length](rfc9112.md#62-content-length) | `RackProof.Rack.judgeWritten` |
| `HTTP-BODY-INCOMPLETE` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame` |
| `HTTP-CONTENT-LENGTH-INVALID` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame`, `RackProof.Rack.decimal?` |
| `HTTP-FRAMING-ERROR-CLOSE` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame` |
| `HTTP-LENGTH-REQUIRED` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame` |
| `HTTP-NO-CONTENT-STATUS` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.responseFor`, `RackProof.Rack.isNoContentStatus` |
| `HTTP-RESPONSE-LENGTH-DELIMITED` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.judgeWritten` |
| `HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame` |
| `HTTP-TRANSFER-ENCODING-NOT-CHUNKED` | [RFC 9112 §6.3 — Message Body Length](rfc9112.md#63-message-body-length) | `RackProof.Rack.frame` |
| `HTTP-CHUNK-SIZE-OVERFLOW` | [RFC 9112 §7.1 — Chunked Transfer Coding](rfc9112.md#71-chunked-transfer-coding) | `RackProof.HTTP.decodeChunked` |
| `HTTP-CHUNKED-MALFORMED` | [RFC 9112 §7.1 — Chunked Transfer Coding](rfc9112.md#71-chunked-transfer-coding) | `RackProof.HTTP.decodeChunked`, `RackProof.HTTP.chunkSizeLine`, `RackProof.HTTP.chunkExt` |
| `HTTP-CHUNKED-PARAMETERS` | [RFC 9112 §7.1 — Chunked Transfer Coding](rfc9112.md#71-chunked-transfer-coding) | `RackProof.Rack.frame`, `RackProof.Rack.decide` |
| `HTTP-CHUNK-EXT-IGNORED` | [RFC 9112 §7.1.1 — Chunk Extensions](rfc9112.md#711-chunk-extensions) | `RackProof.HTTP.chunkExt`, `RackProof.Rack.frame` |
| `HTTP-COMPRESSION-CODING-PARAMS` | [RFC 9112 §7.2 — Transfer Codings for Compression](rfc9112.md#72-transfer-codings-for-compression) | `RackProof.Rack.frame`, `RackProof.Rack.judgeWritten`, `RackProof.Rack.interpret_compression_coding_params_no_accept` |
| `HTTP-1.0-CLOSE` | [RFC 9112 §9.3 — Persistence](rfc9112.md#93-persistence) | `RackProof.Rack.decide`, `RackProof.Rack.judgeConnection` |
| `HTTP-1.0-KEEP-ALIVE-LENGTH` | [RFC 9112 §9.3 — Persistence](rfc9112.md#93-persistence) | `RackProof.Rack.judgeWritten` |
| `HTTP-NON-PERSISTENT-CLOSE` | [RFC 9112 §9.3 — Persistence](rfc9112.md#93-persistence) | `RackProof.Rack.afterRules` |
| `HTTP-PERSISTENT-CONNECTIONS` | [RFC 9112 §9.3 — Persistence](rfc9112.md#93-persistence) | `RackProof.Rack.afterRules`, `RackProof.Rack.judgeConnectionGo` |
| `HTTP-READ-BODY-OR-CLOSE` | [RFC 9112 §9.3 — Persistence](rfc9112.md#93-persistence) | `RackProof.Rack.judgeConnectionGo`, `RackProof.Rack.relabel` |
| `HTTP-PIPELINE-ORDER` | [RFC 9112 §9.3.2 — Pipelining](rfc9112.md#932-pipelining) | `RackProof.Rack.inOrder`, `RackProof.Rack.judgeConnection` |
| `HTTP-CLIENT-CLOSE-HONORED` | [RFC 9112 §9.5 — Failures and Timeouts](rfc9112.md#95-failures-and-timeouts) | `RackProof.Rack.clientCloseRule` |
| `HTTP-CLOSE-AFTER-CLOSE-SENT` | [RFC 9112 §9.6 — Tear-down](rfc9112.md#96-tear-down) | `RackProof.Rack.afterRules` |
| `HTTP-CONNECTION-CLOSE` | [RFC 9112 §9.6 — Tear-down](rfc9112.md#96-tear-down) | `RackProof.Rack.decide`, `RackProof.Rack.judgeConnection` |
| `HTTP-CONNECTION-CLOSE-ANNOUNCED` | [RFC 9112 §9.6 — Tear-down](rfc9112.md#96-tear-down) | `RackProof.Rack.responseFor` |
| `HTTP-CONNECT-REJECT-CLOSE` | [RFC 9931 §8 — Requirements for HTTP CONNECT](rfc9931.md#8-requirements-for-http-connect) | `RackProof.Rack.decide`, `RackProof.Rack.respond` |
| `HTTP-ORIGIN-FORM-SYNTAX` | [RFC 9112 §3.2.1 — origin-form](rfc9112.md#321-origin-form) | `RackProof.Rack.originParts`, `RackProof.Rack.decide`, `RackProof.Rack.originParts_sound` |
| `HTTP-AUTHORITY-FORM-SYNTAX` | [RFC 9112 §3.2.3 — authority-form](rfc9112.md#323-authority-form) | `RackProof.Rack.isAuthorityForm`, `RackProof.Rack.decide` |
| `HTTP-FIELD-COMMENTS-SYNTAX` | [RFC 9110 §5.6.5 — Comments](rfc9110.md#565-comments) | `RackProof.Rack.isComment`, `RackProof.Rack.isServerHeader`, `RackProof.Rack.judgeWritten` |
| `HTTP-METHOD-SPECIFIC-TARGET-FORMS` | [RFC 9110 §7.1 — Determining the Target Resource](rfc9110.md#71-determining-the-target-resource) | `RackProof.Rack.isMethodSpecificTarget`, `RackProof.Rack.decide` |
| `HTTP-GET-CONTENT-FRAMING` | [RFC 9110 §9.3.1 — GET](rfc9110.md#931-get) | `RackProof.Rack.decide` |
| `HTTP-RESPONSE-STATUS-RANGE` | [RFC 9110 §15 — Status Codes](rfc9110.md#15-status-codes) | `RackProof.Rack.judgeWritten`, `RackProof.Rack.judgeResponse` |
| `HTTP-RESPONSE-500-FALLBACK` | [RFC 9110 §15.6.1 — 500 Internal Server Error](rfc9110.md#1561-500-internal-server-error) | `RackProof.Rack.respond` |
| `HTTP-1.0-FULL-MESSAGE-FORMAT` | [RFC 1945 §4.1 — Message Types](rfc1945.md#41-message-types) | `RackProof.Rack.judgeResponse` |
| `HTTP-1.0-REQUEST-URI-ORIGIN` | [RFC 1945 §5.1.2 — Request-URI](rfc1945.md#512-request-uri) | `RackProof.Rack.decide` |
| `HTTP-1.0-STATUS-LINE-FORMAT` | [RFC 1945 §6.1 — Status-Line](rfc1945.md#61-status-line) | `RackProof.Rack.parseStatusLine`, `RackProof.Rack.judgeWritten` |
| `HTTP-1.0-STATUS-CODE-CLASSES` | [RFC 1945 §6.1.1 — Status Code and Reason Phrase](rfc1945.md#611-status-code-and-reason-phrase) | `RackProof.Rack.judgeWritten` |

## Scope & Boundaries

Rack Proof specifies and tests **plain-TCP HTTP/1.0 and HTTP/1.1 origin servers implementing Rack 3**: how a server parses one or more requests on a connection (under arbitrary TCP fragmentation), translates each delivered request into a Rack 3 environment and input stream, invokes the application, and frames and serializes every interim and final response it writes.

The following areas are **intentionally outside scope**:

- **HTTP clients**: client-only requirements (such as retrying requests, redirect following, or client-side header generation) are not evaluated.
- **Proxies and intermediaries**: gateway, forward-proxy, and reverse-proxy roles — including `Via`, `Max-Forwards`, `407 Proxy Authentication Required`, `502 Bad Gateway`, `504 Gateway Timeout`, and hop-by-hop forwarding rules — are excluded; origin servers are instead checked not to emit intermediary-only elements.
- **HTTP caching (RFC 9111)**: shared and private cache storage, freshness calculation, `Age`, `Cache-Control` storage directives, and cache invalidation.
- **TLS/HTTPS and SNI**: TLS handshakes, ALPN, SNI-vs-`Host` matching, and TLS closure alerts (RFC 9112 §9.7–§9.8); Rack Proof speaks plain TCP directly to the server.
- **HTTP/0.9 `Simple-Request`**: single-line requests without an HTTP version (`GET /path\r\n`) and headerless `Simple-Response` messages; modern origin servers treat them as malformed HTTP/1.x requests.
- **HTTP/2 and HTTP/3**: binary framing, HPACK/QPACK, multiplexing, QUIC, and h2c/h2 stream semantics (only the HTTP/1.1 `Upgrade` handshake mechanics are modeled).
- **Compression transfer-coding body decoding**: decompressing `gzip`, `deflate`, or `compress` transfer codings on request bodies before delivery to Rack (requests carrying a known compression transfer coding before `chunked` yield `501` or `unsupported`, never a false pass).
- **Wall-clock idle and slowloris timeouts**: RFC 9112 §9.5 imposes no required duration for server timeouts; Rack Proof tests incomplete-message framing and `408` response behavior without prescribing timeout lengths.
- **Post-handshake tunnel and WebSocket frame data**: after a `2xx` response to `CONNECT` or a `101 Switching Protocols` response, the wire protocol is no longer HTTP/1.x; Rack Proof checks only that the server stops reading HTTP requests on the connection.
- **Application-owned RFC 9110 resource semantics**: content negotiation (`Accept*`), conditional evaluation (`If-*` status selection), range slicing, authentication verification, and representation generation belong to the Rack application; Rack Proof verifies that the server faithfully passes request fields to Rack and preserves required response semantics (such as `206`, `304`, `416`, and `HEAD` rules).
