import RackProof.Bytes

/-!
# Protocol and policy constants

This module separates **standards-derived constants** (`RackProof.Standards`),
whose values come directly from the pinned HTTP RFCs or Rack specification,
from **project-policy constants** (`RackProof.Policy`), whose values are
chosen by Rack Proof where the standards leave limits to a server's discretion.

All constants are defined as `abbrev` so they unfold transparently in proofs
while keeping provenance explicit at every use site.
-/

namespace RackProof

/-! ## Standards-derived constants -/

namespace Standards

/-! ### HTTP status codes and status-code class bounds (RFC 9110 §15, RFC 6585,
RFC 8297, RFC 9112 §4, Rack SPEC). -/
namespace Status

/-- Minimum valid three-digit HTTP status code (RFC 9110 §15.1, Rack SPEC). -/
@[simp] abbrev validMin : Nat := 100
/-- Maximum valid three-digit HTTP status code (`3DIGIT`, RFC 9112 §4). -/
@[simp] abbrev validMax : Nat := 999

/-- Lower bound of 1xx Informational status codes (RFC 9110 §15.2). -/
@[simp] abbrev infoMin : Nat := 100
/-- Upper bound of 1xx Informational status codes (RFC 9110 §15.2). -/
@[simp] abbrev infoMax : Nat := 199
/-- `100 Continue` (RFC 9110 §15.2.1). -/
@[simp] abbrev continue_ : Nat := 100
/-- `101 Switching Protocols` (RFC 9110 §15.2.2). -/
@[simp] abbrev switchingProtocols : Nat := 101
/-- `103 Early Hints` (RFC 8297 §2). -/
@[simp] abbrev earlyHints : Nat := 103

/-- Lower bound of 2xx Successful status codes (RFC 9110 §15.3). -/
@[simp] abbrev successMin : Nat := 200
/-- Upper bound of 2xx Successful status codes (RFC 9110 §15.3). -/
@[simp] abbrev successMax : Nat := 299
/-- `200 OK` (RFC 9110 §15.3.1). -/
@[simp] abbrev ok : Nat := 200
/-- `204 No Content` (RFC 9110 §15.3.5). -/
@[simp] abbrev noContent : Nat := 204
/-- `205 Reset Content` (RFC 9110 §15.3.6). -/
@[simp] abbrev resetContent : Nat := 205
/-- `206 Partial Content` (RFC 9110 §15.3.7). -/
@[simp] abbrev partialContent : Nat := 206

/-- Lower bound of 3xx Redirection status codes (RFC 9110 §15.4). -/
@[simp] abbrev redirectMin : Nat := 300
/-- `301 Moved Permanently` (RFC 9110 §15.4.2). -/
@[simp] abbrev movedPermanently : Nat := 301
/-- `304 Not Modified` (RFC 9110 §15.4.5). -/
@[simp] abbrev notModified : Nat := 304

/-- Lower bound of 4xx Client Error status codes (RFC 9110 §15.5). -/
@[simp] abbrev clientErrorMin : Nat := 400
/-- Upper bound of 4xx Client Error status codes (RFC 9110 §15.5). -/
@[simp] abbrev clientErrorMax : Nat := 499
/-- `400 Bad Request` (RFC 9110 §15.5.1). -/
@[simp] abbrev badRequest : Nat := 400
/-- `401 Unauthorized` (RFC 9110 §15.5.2). -/
@[simp] abbrev unauthorized : Nat := 401
/-- `405 Method Not Allowed` (RFC 9110 §15.5.6). -/
@[simp] abbrev methodNotAllowed : Nat := 405
/-- `408 Request Timeout` (RFC 9110 §15.5.9). -/
@[simp] abbrev requestTimeout : Nat := 408
/-- `411 Length Required` (RFC 9110 §15.5.12). -/
@[simp] abbrev lengthRequired : Nat := 411
/-- `413 Content Too Large` (RFC 9110 §15.5.14). -/
@[simp] abbrev contentTooLarge : Nat := 413
/-- `414 URI Too Long` (RFC 9110 §15.5.15). -/
@[simp] abbrev uriTooLong : Nat := 414
/-- `416 Range Not Satisfiable` (RFC 9110 §15.5.17). -/
@[simp] abbrev rangeNotSatisfiable : Nat := 416
/-- `417 Expectation Failed` (RFC 9110 §15.5.18). -/
@[simp] abbrev expectationFailed : Nat := 417
/-- `426 Upgrade Required` (RFC 9110 §15.5.22). -/
@[simp] abbrev upgradeRequired : Nat := 426
/-- `431 Request Header Fields Too Large` (RFC 6585 §5). -/
@[simp] abbrev requestHeaderFieldsTooLarge : Nat := 431

/-- Lower bound of 5xx Server Error status codes (RFC 9110 §15.6). -/
@[simp] abbrev serverErrorMin : Nat := 500
/-- Upper bound of 5xx Server Error status codes (RFC 9110 §15.6). -/
@[simp] abbrev serverErrorMax : Nat := 599
/-- `500 Internal Server Error` (RFC 9110 §15.6.1). -/
@[simp] abbrev internalServerError : Nat := 500
/-- `501 Not Implemented` (RFC 9110 §15.6.2). -/
@[simp] abbrev notImplemented : Nat := 501
/-- `505 HTTP Version Not Supported` (RFC 9110 §15.6.6). -/
@[simp] abbrev httpVersionNotSupported : Nat := 505
/-- `511 Network Authentication Required` (RFC 6585 §6). -/
@[simp] abbrev networkAuthenticationRequired : Nat := 511

end Status

/-! ### Protocol-mandated or RFC-recommended numeric limits and bounds. -/
namespace Limits

/-- Recommended minimum supported request-line / URI length in octets
(RFC 9110 §4.1, RFC 9112 §3). -/
@[simp] abbrev recommendedRequestLineMin : Nat := 8000

/-- Maximum decimal value of an IPv4 `dec-octet` (RFC 3986 §3.2.2). -/
@[simp] abbrev ipv4OctetMax : Nat := 255

end Limits

/-! ### Standard default ports for HTTP schemes (RFC 9110 §4.2). -/
namespace Ports

/-- Default port for `http` URIs (RFC 9110 §4.2.1). -/
@[simp] abbrev http : Nat := 80
/-- Default port for `https` URIs (RFC 9110 §4.2.2). -/
@[simp] abbrev https : Nat := 443

end Ports

/-! ### HTTP/1.x protocol version digit octets (RFC 9112 §2.3, RFC 5234 B.1). -/
namespace Protocol

/-- ASCII `'1'` (`0x31`) for HTTP major version 1 (RFC 9112 §2.3). -/
@[simp] abbrev httpMajor1 : Byte := 49
/-- ASCII `'0'` (`0x30`) for HTTP/1.0 minor version 0 (RFC 9112 §2.3). -/
@[simp] abbrev httpMinor0 : Byte := 48
/-- ASCII `'1'` (`0x31`) for HTTP/1.1 minor version 1 (RFC 9112 §2.3). -/
@[simp] abbrev httpMinor1 : Byte := 49

end Protocol

end Standards

/-! ## Project-policy constants -/

/-! Project-specific thresholds chosen by Rack Proof where the HTTP RFCs and
Rack specification leave limits to a server's discretion. Documented in
`docs/security.md` (`SEC-SIZE-LIMITS`) unless noted as an internal oracle
classification threshold. -/
namespace Policy

/-- Maximum request-line length in octets that a server must accept before
refusing for size (`docs/security.md` §`SEC-SIZE-LIMITS`, aligned with the
RFC 9112 §3 / RFC 9110 §4.1 recommended minimum of 8000 octets). -/
@[simp] abbrev limitRequestLine : Nat := Standards.Limits.recommendedRequestLineMin

/-- Lower request-line length threshold in octets above which a server may
refuse a request line against the `HTTP-REQUEST-LINE-8000` recommendation
(`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitRequestLineMin : Nat := 1024

/-- Maximum field-name length in octets (`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitFieldName : Nat := 256

/-- Maximum single field-line length in octets (`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitFieldLine : Nat := 8000

/-- Maximum number of field lines in a request head (`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitFieldCount : Nat := 100

/-- Maximum total octets across all field lines in a request head
(`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitFieldSection : Nat := 16000

/-- Maximum total octets of chunk extensions per chunked body
(`docs/security.md` §`SEC-SIZE-LIMITS`). -/
@[simp] abbrev limitChunkExt : Nat := 4096

/-- Maximum request-method token length in octets permitted before size refusal
(project policy folded into `SEC-SIZE-LIMITS` in `sizeRefusals`). -/
@[simp] abbrev limitMethod : Nat := 64

/-- Signed 32-bit integer overflow boundary (`2^31`) used by the oracle to
classify oversized `Content-Length` / chunk-size values under
`HTTP-CONTENT-LENGTH-OVERFLOW` / `HTTP-CHUNK-SIZE-OVERFLOW` rather than
`HTTP-BODY-INCOMPLETE`. -/
@[simp] abbrev int32OverflowThreshold : Nat := 2147483648

end Policy

end RackProof
