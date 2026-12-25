/-!
# Normative requirements

Every expectation the oracle emits is tied to one requirement. A requirement
has a stable identifier, a category, a level, the passages of the pinned
sources it rests on, quoted verbatim, and a statement in plain words of what
the oracle enforces.

Each requirement is exercised by the executable documentation under `docs/`.

Categories are reported separately:

* `http` — required by the pinned HTTP RFCs.
* `rack` — required by the pinned Rack specification.
* `security` — Rack Proof Security Policy: project requirements where the
  standards are silent. These are provisional until reviewed by the
  specification authority, and are never presented as RFC or Rack text. Any
  quotation they carry is context ("cf."), not their authority.

A requirement whose source says SHOULD or MAY has level `should`. It is
reported as a recommendation and never fails a server.
-/

namespace RackProof

inductive Category where
  | http | rack | security
  deriving DecidableEq, Repr

def Category.name : Category → String
  | .http => "http" | .rack => "rack" | .security => "security"

inductive Level where
  | must | should
  deriving DecidableEq, Repr

def Level.name : Level → String
  | .must => "must" | .should => "should"

/-- A verbatim passage of a pinned source. `document` is one of "RFC 9110",
"RFC 9112", "RFC 3875" and "Rack SPEC"; `sec` is the section number, or
for the Rack specification the section heading. -/
structure Quote where
  document : String
  sec : String
  text : String
  deriving Repr

def Quote.cite (q : Quote) : String :=
  if q.document = "Rack SPEC" then s!"Rack SPEC (rack 3.2.9), {q.sec}"
  else s!"{q.document} §{q.sec}"

structure Requirement where
  id : String
  category : Category
  level : Level
  /-- The section of the Rack Proof Security Policy, for project policy. -/
  policy : Option String := none
  quotes : List Quote
  /-- What the oracle enforces, in plain words. -/
  text : String
  deriving Repr

/-- Where the requirement comes from, for reports. -/
def Requirement.source (r : Requirement) : String :=
  let cited := (r.quotes.map Quote.cite).eraseDups
  match r.policy with
  | some s =>
    s!"Rack Proof Security Policy (provisional) §{s}" ++
      (if cited = [] then "" else "; cf. " ++ "; ".intercalate cited)
  | none => "; ".intercalate cited

namespace Req

def fieldWsBeforeColon : Requirement :=
  { id := "HTTP-FIELD-WS-BEFORE-COLON", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "5.1" "A server MUST reject, with a response status code of 400 (Bad Request), any received request message that contains whitespace between a header field name and colon."],
    text := "A request with whitespace between a field name and its colon is not delivered to the application, and the response status is 400." }

def hostMissing : Requirement :=
  { id := "HTTP-HOST-MISSING", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2" "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."],
    text := "An HTTP/1.1 request without a Host field is not delivered to the application, and the response status is 400." }

def hostDuplicate : Requirement :=
  { id := "HTTP-HOST-DUPLICATE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2" "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."],
    text := "A request with more than one Host field line is not delivered to the application, and the response status is 400." }

def contentLengthInvalid : Requirement :=
  { id := "HTTP-CONTENT-LENGTH-INVALID", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value).",
       Quote.mk "RFC 9112" "6.3" "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad Request) status code and then close the connection.",
       Quote.mk "RFC 1945" "10.4" "A valid Content-Length field value is required on all HTTP/1.0 request messages containing an entity body."],
    text := "A request whose Content-Length is not a decimal number, or whose Content-Length values disagree, is not delivered to the application, and the response status is 400." }

def lineTerminator : Requirement :=
  { id := "HTTP-LINE-TERMINATOR", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR.",
       Quote.mk "RFC 9112" "2.2" "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR with SP before processing the element or forwarding the message.",
       Quote.mk "RFC 9110" "5.5" "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message.",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A CR without LF is rejected or read as SP. An LF without CR is rejected, read as a line terminator, or read as SP. Neither is ever delivered as part of a value." }

def octetParsing : Requirement :=
  { id := "HTTP-OCTET-PARSING", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset of US-ASCII [USASCII]."],
    text := "An HTTP message containing obs-text octets (0x80-0xFF), including invalid UTF-8 byte sequences, in header field values is parsed as a sequence of octets: it is not rejected for invalid character encoding, and those octets are preserved unchanged without misinterpreting line breaks." }

def leadingEmptyLine : Requirement :=
  { id := "HTTP-LEADING-EMPTY-LINE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "In the interest of robustness, a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty line (CRLF) received prior to the request-line.",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "Empty lines before the request line are ignored, or the request is rejected." }

def requestLineWhitespace : Requirement :=
  { id := "HTTP-REQUEST-LINE-WHITESPACE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "3" "Although the request-line grammar rule requires that each of the component elements be separated by a single SP octet, recipients MAY instead parse on whitespace-delimited word boundaries and, aside from the CRLF terminator, treat any form of whitespace as the SP separator while ignoring preceding or trailing whitespace; such whitespace includes one or more of the following octets: SP, HTAB, VT (%x0B), FF (%x0C), or bare CR.",
       Quote.mk "RFC 9112" "3.2" "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A request line whose three components are separated or surrounded by other whitespace is rejected, with 400 or a 301 redirect recommended, or parsed on whitespace-delimited word boundaries." }

def whitespaceBeforeFields : Requirement :=
  { id := "HTTP-WHITESPACE-BEFORE-FIELDS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "A recipient that receives whitespace between the start-line and the first header field MUST either reject the message as invalid or consume each whitespace-preceded line without further processing of it (i.e., ignore the entire line, along with any subsequent lines preceded by whitespace, until a properly formed header field is received or the header section is terminated).",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "Lines that start with whitespace between the request line and the first field are dropped, or the request is rejected." }

def obsFold : Requirement :=
  { id := "HTTP-OBS-FOLD", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "5.2" "A server that receives an obs-fold in a request message that is not within a \"message/http\" container MUST either reject the message by sending a 400 (Bad Request), preferably with a representation explaining that obsolete line folding is unacceptable, or replace each received obs-fold with one or more SP octets prior to interpreting the field value or forwarding the message downstream.",
       Quote.mk "RFC 3875" "4.1.18" "Similarly, a header field that spans multiple lines MUST be merged onto a single line.",
       Quote.mk "RFC 1945" "2.2" "CRLF = CR LF HTTP/1.0 headers may be folded onto multiple lines if each continuation line begins with a space or horizontal tab.",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A folded field line is rejected with status 400, or delivered with each fold replaced by one or more SP." }

def fieldValueNul : Requirement :=
  { id := "HTTP-FIELD-VALUE-NUL", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.5" "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message.",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A request with a NUL octet in a field value is rejected, or delivered with each NUL replaced by SP." }

def fieldValueControl : Requirement :=
  { id := "HTTP-FIELD-VALUE-CONTROL", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "5.5" "Field values containing other CTL characters are also invalid; however, recipients MAY retain such characters for the sake of robustness when they appear within a safe context (e.g., an application-specific quoted string that will not be processed by any downstream HTTP parser).",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A request with another control octet in a field value is rejected, or delivered with the octet retained." }

def targetInvalid : Requirement :=
  { id := "HTTP-REQUEST-TARGET-INVALID", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "3.2" "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.",
       Quote.mk "RFC 9112" "3.2" "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain.",
       Quote.mk "RFC 3986" "3.2" "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI. authority = [ userinfo \"@\" ] host [ \":\" port ] URI producers and normalizers should omit the \":\" delimiter that separates host from port if the port component is empty.",
       Quote.mk "RFC 9112" "2.2" "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset of US-ASCII [USASCII].",
       Quote.mk "RFC 3986" "3" "URI = scheme \":\" hier-part [ \"?\" query ] [ \"#\" fragment ] hier-part = \"//\" authority path-abempty / path-absolute / path-rootless / path-empty The scheme and path components are required, though the path may be empty (no characters).",
       Quote.mk "RFC 3986" "3" "When authority is present, the path must either be empty or begin with a slash (\"/\") character.",
       Quote.mk "RFC 3986" "3.2" "If a URI contains an authority component, then the path component must either be empty or begin with a slash (\"/\") character.",
       Quote.mk "RFC 3986" "3.2.2" "Non-ASCII characters must first be encoded according to UTF-8 [STD63], and then each octet of the corresponding UTF-8 sequence must be percent-encoded to be represented as URI characters.",
       Quote.mk "RFC 3986" "3.2.3" "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character. port = *DIGIT A scheme may define a default port."],
    text := "A request whose request-target is invalid is answered with 400 or a 301 redirect, and is not autocorrected and processed." }

def targetAbsolute : Requirement :=
  { id := "HTTP-TARGET-ABSOLUTE-FORM", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2.2" "A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy.",
       Quote.mk "RFC 9112" "3.2.2" "When an origin server receives a request with an absolute-form of request-target, the origin server MUST ignore the received Host header field (if any) and instead use the host information of the request-target.",
       Quote.mk "RFC 3986" "3.2" "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI. authority = [ userinfo \"@\" ] host [ \":\" port ] URI producers and normalizers should omit the \":\" delimiter that separates host from port if the port component is empty.",
       Quote.mk "RFC 3986" "3" "URI = scheme \":\" hier-part [ \"?\" query ] [ \"#\" fragment ] hier-part = \"//\" authority path-abempty / path-absolute / path-rootless / path-empty The scheme and path components are required, though the path may be empty (no characters)."],
    text := "A request with an http or https URI as its request-target is delivered to the application." }

def versionMajor : Requirement :=
  { id := "HTTP-VERSION-MAJOR", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.6.6" "The 505 (HTTP Version Not Supported) status code indicates that the server does not support, or refuses to support, the major version of HTTP that was used in the request message.",
       Quote.mk "RFC 9110" "6.2" "A server can send a 505 (HTTP Version Not Supported) response if it wishes, for any reason, to refuse service of the client's major protocol version."],
    text := "A request in HTTP/1 syntax that names a major version other than 1 is answered with an error and not delivered to the application." }

def versionMinor : Requirement :=
  { id := "HTTP-VERSION-MINOR", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "6.2" "A recipient that receives a message with a major version number that it implements and a minor version number higher than what it implements SHOULD process the message as if it were in the highest minor version within that major version to which the recipient is conformant."],
    text := "A request naming HTTP/1.2 or higher is processed as HTTP/1.1, or refused." }

def expectUnknown : Requirement :=
  { id := "HTTP-EXPECT-UNKNOWN", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "10.1.1" "A server that receives an Expect field value containing a member other than 100-continue MAY respond with a 417 (Expectation Failed) status code to indicate that the unexpected expectation cannot be met."],
    text := "A request with an expectation other than 100-continue is delivered, or refused with 417." }

def contentLengthRepeated : Requirement :=
  { id := "HTTP-CONTENT-LENGTH-REPEATED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "8.6" "a recipient of a Content-Length header field value consisting of the same decimal value repeated as a comma-separated list (e.g, \"Content-Length: 42, 42\") MAY either reject the message as invalid or replace that invalid field value with a single instance of the decimal value, since this likely indicates that a duplicate was generated or combined by an upstream message processor.",
       Quote.mk "RFC 9112" "6.3" "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value).",
       Quote.mk "RFC 9110" "2.4" "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."],
    text := "A request whose Content-Length repeats one decimal value is rejected with status 400, or delivered with CONTENT_LENGTH holding that value once." }

def teAndCl : Requirement :=
  { id := "HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length.",
       Quote.mk "RFC 9112" "6.1" "A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone."],
    text := "A request with both Transfer-Encoding and Content-Length is rejected, or its body is framed by the Transfer-Encoding alone. It is never framed by the Content-Length." }

def teHttp10 : Requirement :=
  { id := "HTTP-TRANSFER-ENCODING-IN-1.0", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message.",
       Quote.mk "RFC 1945" "7.2.2" "If a request contains an entity body and Content-Length is not specified, and the server does not recognize or cannot calculate the length from other fields, then the server should send a 400 (bad request) response.",
       Quote.mk "RFC 1945" "8.3" "An HTTP/1.0 server should respond with a 400 (bad request) message if it cannot determine the length of the request message's content.",
       Quote.mk "RFC 1945" "10.4" "A valid Content-Length field value is required on all HTTP/1.0 request messages containing an entity body."],
    text := "An HTTP/1.0 request with Transfer-Encoding is rejected, or processed with its body framed by the Transfer-Encoding." }

def teNotChunked : Requirement :=
  { id := "HTTP-TRANSFER-ENCODING-NOT-CHUNKED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection.",
       Quote.mk "RFC 9112" "6.1" "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented).",
       Quote.mk "RFC 9110" "8.4.1.1" "A recipient SHOULD consider \"x-compress\" to be equivalent to \"compress\".",
       Quote.mk "RFC 9110" "8.4.1.3" "A recipient SHOULD consider \"x-gzip\" to be equivalent to \"gzip\"."],
    text := "A request whose final transfer coding is not chunked is not delivered to the application. It is answered with 400 and the connection closed. When one of its codings is other than chunked, gzip, x-gzip, deflate, compress and x-compress, a coding the server may not understand, 501 is permitted instead of 400, because section 6.1 asks for 501 where section 6.3 asks for 400." }

def teUnknown : Requirement :=
  { id := "HTTP-TRANSFER-CODING-UNKNOWN", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented).",
       Quote.mk "RFC 3875" "4.2" "If this is not possible (for example, because of large buffering requirements), the server SHOULD reject the client request.",
       Quote.mk "RFC 9112" "7.2" "The presence of parameters with any of these compression codings SHOULD be treated as an error.",
       Quote.mk "RFC 9110" "8.4.1.1" "A recipient SHOULD consider \"x-compress\" to be equivalent to \"compress\".",
       Quote.mk "RFC 9110" "8.4.1.3" "A recipient SHOULD consider \"x-gzip\" to be equivalent to \"gzip\"."],
    text := "A request with a transfer coding before chunked is answered with an error and not delivered to the application." }

def envRequestMethod : Requirement :=
  { id := "RACK-ENV-REQUEST-METHOD", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "REQUEST_METHOD" "The HTTP request method, such as \"GET\" or \"POST\". This cannot ever be an empty string, and so is always required.",
       Quote.mk "RFC 9112" "3.1" "The request method is case-sensitive.",
       Quote.mk "RFC 3875" "4.1.12" "The REQUEST_METHOD meta-variable MUST be set to the method which should be used by the script to process the request, as described in section 4.3."],
    text := "REQUEST_METHOD is the method of the request line, octet for octet." }

def envScriptName : Requirement :=
  { id := "RACK-ENV-SCRIPT-NAME", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "SCRIPT_NAME" "The initial portion of the request URL's path that corresponds to the application object, so that the application knows its virtual location. This may be an empty string, if the application corresponds to the root of the server.",
       Quote.mk "Rack SPEC" "SCRIPT_NAME" "In addition, SCRIPT_NAME MUST not be /, but instead be empty, and one of SCRIPT_NAME or PATH_INFO must be set, e.g. PATH_INFO can be / if SCRIPT_NAME is empty.",
       Quote.mk "Rack SPEC" "SCRIPT_NAME" "If non-empty, the string must start with /, but should not end with /.",
       Quote.mk "RFC 3875" "4.1.13" "The SCRIPT_NAME variable MUST be set to a URI path (not URL-encoded) which could identify the CGI script (rather than the script's output)."],
    text := "SCRIPT_NAME is empty or absent, because the harness runs the probe application at the root of the server." }

def envPathInfo : Requirement :=
  { id := "RACK-ENV-PATH-INFO", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "PATH_INFO" "The remainder of the request URL's \"path\", designating the virtual \"location\" of the request's target within the application. This may be an empty string, if the request URL targets the application root and does not have a trailing slash. This value may be percent-encoded when originating from a URL.",
       Quote.mk "Rack SPEC" "PATH_INFO" "Otherwise, PATH_INFO must start with a / and must not include a fragment part starting with # (origin-form).",
       Quote.mk "Rack SPEC" "PATH_INFO" "CONNECT and OPTIONS requests must not have PATH_INFO set to a URI (absolute-form).",
       Quote.mk "RFC 3875" "4.1.5" "PATH_INFO = \"\" | ( \"/\" path ) path = lsegment *( \"/\" lsegment ) lsegment = *lchar lchar = <any TEXT or CTL except \"/\"> The value is considered case-sensitive and the server MUST preserve the case of the path as presented in the request URI."],
    text := "PATH_INFO is the path of the request-target, as sent and without percent-decoding. For an absolute-form target with an empty path it is / or empty." }

def envQueryString : Requirement :=
  { id := "RACK-ENV-QUERY-STRING", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "QUERY_STRING" "The portion of the request URL that follows the ?, if any. May be empty, but is always required!",
       Quote.mk "RFC 3986" "3.4" "The query component is indicated by the first question mark (\"?\") character and terminated by a number sign (\"#\") character or by the end of the URI. query = *( pchar / \"/\" / \"?\" ) The characters slash (\"/\") and question mark (\"?\") may represent data within the query component.",
       Quote.mk "RFC 3875" "4.1.7" "The server MUST set this variable; if the Script-URI does not include a query component, the QUERY_STRING MUST be defined as an empty string (\"\")."],
    text := "QUERY_STRING is everything after the first question mark of the request-target, or empty." }

def envServerProtocol : Requirement :=
  { id := "RACK-ENV-SERVER-PROTOCOL", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "SERVER_PROTOCOL" "The HTTP version used for the request. It must match the regular expression HTTP\\/\\d(\\.\\d)?.",
       Quote.mk "RFC 3875" "4.1.16" "The SERVER_PROTOCOL variable MUST be set to the name and version of the application protocol used for this CGI request."],
    text := "SERVER_PROTOCOL is the HTTP version of the request line." }

def envHttpFields : Requirement :=
  { id := "RACK-ENV-HTTP-FIELDS", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "HTTP_ Headers" "Unless specified above, the environment can contain any number of additional headers, each starting with HTTP_.",
       Quote.mk "RFC 3875" "4.1.18" "If multiple header fields with the same field-name are received then the server MUST rewrite them as a single value having the same semantics.",
       Quote.mk "RFC 9112" "5.1" "The field line value does not include that leading or trailing whitespace: OWS occurring before the first non-whitespace octet of the field line value, or after the last non-whitespace octet of the field line value, is excluded by parsers when extracting the field line value from a field line.",
       Quote.mk "RFC 9110" "5.3" "A recipient MAY combine multiple field lines within a field section that have the same field name into one field line, without changing the semantics of the message, by appending each subsequent field line value to the initial field line value in order, separated by a comma (\",\") and optional whitespace (OWS, defined in Section 5.6.3).",
       Quote.mk "RFC 6265" "5.4" "If there is an unprocessed cookie in the cookie-list, output the characters %x3B and %x20 (\"; \")."],
    text := "An HTTP_ variable, when present, holds the value of the request field of that name: without surrounding whitespace, and with repeated field lines combined in order, separated by a comma or a comma and a space. Cookie field lines are the exception: a Cookie value is a cookie-string, not a list, so to keep its semantics they are combined with a semicolon and a space." }

def envContentFields : Requirement :=
  { id := "RACK-ENV-CONTENT-FIELDS", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "HTTP_ Headers" "Instead, the keys CONTENT_TYPE and CONTENT_LENGTH must be used.",
       Quote.mk "Rack SPEC" "CONTENT_LENGTH" "The length of the request body, if any. It must consist of digits only.",
       Quote.mk "RFC 3875" "4.1.3" "The server MUST set this meta-variable if an HTTP Content-Type field is present in the client request header.",
       Quote.mk "RFC 3875" "4.2" "The server MUST make at least that many bytes available for the script to read."],
    text := "CONTENT_TYPE and CONTENT_LENGTH, when present, hold the values of the Content-Type field and of the body's length." }

def envNoHttpContent : Requirement :=
  { id := "RACK-ENV-NO-HTTP-CONTENT", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "HTTP_ Headers" "For compatibility with the CGI specifiction, the environment must not contain the keys HTTP_CONTENT_TYPE or HTTP_CONTENT_LENGTH.",
       Quote.mk "RFC 3875" "3.1" "The server MUST perform translations and protocol conversions on the client request data required by this specification."],
    text := "The environment has no HTTP_CONTENT_TYPE and no HTTP_CONTENT_LENGTH." }

def envHttpCorrespondence : Requirement :=
  { id := "RACK-ENV-HTTP-CORRESPONDENCE", category := .rack, level := .should,
    quotes :=
      [Quote.mk "Rack SPEC" "HTTP_ Headers" "The presence or absence of these variables should correspond with the presence or absence of the appropriate HTTP header in the request, and those headers have no specific interpretation or validation by the Rack specification.",
       Quote.mk "RFC 9110" "5.1" "Other recipients SHOULD ignore unrecognized header and trailer fields.",
       Quote.mk "RFC 1945" "7.1" "Unrecognized header fields should be ignored by the recipient and forwarded by proxies.",
       Quote.mk "RFC 3875" "4.1.18" "The server SHOULD set meta-variables specific to the protocol and scheme for the request."],
    text := "Every request field has its HTTP_ variable, and there is no HTTP_ variable without a request field." }

def invokeOnce : Requirement :=
  { id := "RACK-APP-INVOKED-ONCE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Application" "A Rack application is a Ruby object that responds to call. It takes exactly one argument, the environment (representing an HTTP request) and returns a non-frozen Array of exactly three elements: the status, the headers, and the body (representing an HTTP response)."],
    text := "A request the specification accepts is delivered to the application exactly once, within the harness time limit." }

def responseDelivered : Requirement :=
  { id := "RACK-RESPONSE-DELIVERED", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Response" "Outgoing HTTP responses are generated from the response tuple generated by the application.",
       Quote.mk "RFC 3875" "6.4" "The server MUST read all the data provided by the script, until the script signals the end of the message-body by way of an end-of-file condition.",
       Quote.mk "RFC 3875" "6.4" "The message-body SHOULD be sent unmodified to the client, except for HEAD requests or any required transfer-codings, content-codings or charset conversions. response-body = *OCTET"],
    text := "The client receives the status and the body the application returned." }

def methodUnrecognized : Requirement :=
  { id := "RACK-METHOD-FAITHFUL", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.1" "The request method is case-sensitive.",
       Quote.mk "Rack SPEC" "REQUEST_METHOD" "The HTTP request method, such as \"GET\" or \"POST\". This cannot ever be an empty string, and so is always required.",
       Quote.mk "RFC 3875" "4.3.4" "The server MAY decide that some methods are not appropriate or permitted for a script, and may handle the methods itself or return an error to the client.",
       Quote.mk "RFC 3875" "4.1.12" "The REQUEST_METHOD meta-variable MUST be set to the method which should be used by the script to process the request, as described in section 4.3."],
    text := "A request with a method other than GET, HEAD, POST, PUT, DELETE, OPTIONS or PATCH is delivered with REQUEST_METHOD unchanged, or answered with an error. The method is never altered." }

def optionsAsterisk : Requirement :=
  { id := "RACK-OPTIONS-ASTERISK", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2.4" "The \"asterisk-form\" of request-target is only used for a server-wide OPTIONS request (Section 9.3.7 of [HTTP]).",
       Quote.mk "Rack SPEC" "PATH_INFO" "Only OPTIONS requests may have PATH_INFO set to * (asterisk-form)."],
    text := "An OPTIONS request for * is answered by the server itself, or delivered with PATH_INFO set to *." }

def singletonRepeated : Requirement :=
  { id := "RACK-RFC3875-FIELD-REPEATED-SINGLETON", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 3875" "4.1.18" "If multiple header fields with the same field-name are received then the server MUST rewrite them as a single value having the same semantics.",
       Quote.mk "RFC 9110" "5.3" "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list",
       Quote.mk "RFC 6455" "11.3.1" "The |Sec-WebSocket-Key| header field MUST NOT appear more than once in an HTTP request.",
       Quote.mk "RFC 6455" "11.3.5" "However, the |Sec-WebSocket-Version| header field MUST NOT appear more than once in an HTTP request."],
    text := "A request that repeats a field defined to carry a single value is refused, or delivered with the values combined in order like any repeated field." }

def inputBody : Requirement :=
  { id := "RACK-INPUT-BODY", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "The input stream is an IO-like object which contains the raw HTTP request data.",
       Quote.mk "RFC 9112" "6.3" "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets.",
       Quote.mk "RFC 9112" "7.1" "A recipient MUST be able to parse and decode the chunked transfer coding.",
       Quote.mk "RFC 3875" "4.2" "As transfer-codings are not supported on the request-body, the server MUST remove any such codings from the message-body, and recalculate the CONTENT_LENGTH."],
    text := "The application reads exactly the request body: the octets framed by Content-Length, or the content of the chunks of a chunked body." }

def requestLineSyntax : Requirement :=
  { id := "SEC-REQUEST-LINE-SYNTAX", category := .security, level := .must, policy := some "1",
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection.",
       Quote.mk "RFC 9112" "3" "A request-line begins with a method token, followed by a single space (SP), the request-target, and another single space (SP), and ends with the protocol version. request-line = method SP request-target SP HTTP-version Although the request-line grammar rule requires that each of the component elements be separated by a single SP octet, recipients MAY instead parse on whitespace-delimited word boundaries and, aside from the CRLF terminator, treat any form of whitespace as the SP separator while ignoring preceding or trailing whitespace; such whitespace includes one or more of the following octets: SP, HTAB, VT (%x0B), FF (%x0C), or bare CR.",
       Quote.mk "RFC 9112" "3.2" "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."],
    text := "A message whose first line is not a request line, even under the lenient whitespace parsing RFC 9112 permits, must not be delivered to the application." }

def targetControl : Requirement :=
  { id := "SEC-TARGET-CONTROL-OCTET", category := .security, level := .must, policy := some "2",
    quotes :=
      [Quote.mk "RFC 9112" "3.2" "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.",
       Quote.mk "RFC 9112" "3.2" "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."],
    text := "A request whose request-target contains a control octet (0x00-0x1F or 0x7F) must not be delivered to the application." }

def fieldLineSyntax : Requirement :=
  { id := "SEC-FIELD-LINE-SYNTAX", category := .security, level := .must, policy := some "3",
    quotes :=
      [],
    text := "A request containing a line in the field section that has no colon, or whose field name is empty or not a token, must not be delivered to the application." }

def incompleteHead : Requirement :=
  { id := "SEC-INCOMPLETE-HEAD", category := .security, level := .must, policy := some "4",
    quotes :=
      [Quote.mk "RFC 9112" "8" "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection.",
       Quote.mk "RFC 1945" "1.3" "Both clients and servers should be aware that either party may close the connection prematurely, due to user action, automated time-out, or program failure, and should handle such closing in a predictable fashion.",
       Quote.mk "RFC 9110" "5.3" "A server MUST NOT apply a request to the target resource until it receives the entire request header section, since later header field lines might include conditionals, authentication credentials, or deliberately misleading duplicate header fields that could impact request processing."],
    text := "The application must not be invoked before the complete request head, including its terminating empty line, has been received." }

def fieldNameUnderscore : Requirement :=
  { id := "SEC-FIELD-NAME-UNDERSCORE", category := .security, level := .must, policy := some "5",
    quotes :=
      [],
    text := "A field whose name contains an underscore must not share an environment key with another field. A server rejects the request, drops the field, or, when its key collides with no other field, delivers it." }

def bodyIncomplete : Requirement :=
  { id := "HTTP-BODY-INCOMPLETE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection.",
       Quote.mk "RFC 9112" "8" "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection.",
       Quote.mk "RFC 1945" "1.3" "Both clients and servers should be aware that either party may close the connection prematurely, due to user action, automated time-out, or program failure, and should handle such closing in a predictable fashion.",
       Quote.mk "RFC 9112" "9.5" "A client, server, or proxy MAY close the transport connection at any time."],
    text := "While fewer octets of a body have arrived than its framing announces, the application does not complete reading the body, and no successful response is sent. The server may answer with an error status, or wait, or close." }

def chunkedMalformed : Requirement :=
  { id := "HTTP-CHUNKED-MALFORMED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "7.1" "A recipient MUST be able to parse and decode the chunked transfer coding.",
       Quote.mk "RFC 9112" "2.2" "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."],
    text := "A chunked body that does not match the chunked grammar of RFC 9112 section 7.1 is never read by the application as complete. The response, if any, is an error status, and nothing after it on the connection is delivered." }

def chunkSizeOverflow : Requirement :=
  { id := "HTTP-CHUNK-SIZE-OVERFLOW", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "7.1" "Therefore, recipients MUST anticipate potentially large hexadecimal numerals and prevent parsing errors due to integer conversion overflows or precision loss due to integer representation.",
       Quote.mk "RFC 9110" "2.3" "At a minimum, a recipient MUST be able to parse and process protocol element lengths that are at least as long as the values that it generates for those same protocol elements in other messages.",
       Quote.mk "RFC 9112" "7.1" "A recipient MUST be able to parse and decode the chunked transfer coding."],
    text := "A chunk size larger than the octets that follow is never read as a smaller number: the body is incomplete, and the application does not complete reading it. The server may refuse it with an error status." }

def chunkExtIgnored : Requirement :=
  { id := "HTTP-CHUNK-EXT-IGNORED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "7.1.1" "A recipient MUST ignore unrecognized chunk extensions.",
       Quote.mk "RFC 9110" "5.6.3" "A recipient MUST parse for such bad whitespace and remove it before interpreting the protocol element.",
       Quote.mk "RFC 9110" "5.6.4" "Recipients that process the value of a quoted-string MUST handle a quoted-pair as if it were replaced by the octet following the backslash. quoted-pair = \"\\\" ( HTAB / SP / VCHAR / obs-text ) A sender SHOULD NOT generate a quoted-pair in a quoted-string except where necessary to quote DQUOTE and backslash octets occurring within that string.",
       Quote.mk "RFC 9112" "7.1" "A recipient MUST be able to parse and decode the chunked transfer coding.",
       Quote.mk "RFC 2119" "5" "An implementation which does not include a particular option MUST be prepared to interoperate with another implementation which does include the option, though perhaps with reduced functionality."],
    text := "Chunk extensions do not change the body the application reads, and a request is not refused for carrying them (unless they exceed the size limits of the security policy)." }

def trailerNotMerged : Requirement :=
  { id := "HTTP-TRAILER-NOT-MERGED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "6.5.1" "A recipient MUST NOT merge a trailer field into a header section unless the recipient understands the corresponding header field definition and that definition explicitly permits and defines how trailer field values can be safely merged.",
       Quote.mk "RFC 9112" "7.1.2" "A recipient MUST NOT merge a received trailer field into the header section unless its corresponding header field definition explicitly permits and instructs how the trailer field value can be safely merged.",
       Quote.mk "RFC 9110" "6.5.2" "At the end of a message, a recipient MAY treat the set of received trailer fields as a data structure of name/value pairs, similar to (but separate from) the header fields.",
       Quote.mk "RFC 9112" "7.1.2" "A recipient that retains a received trailer field MUST either store/ forward the trailer field separately from the received header fields or merge the received trailer field into the header section.",
       Quote.mk "RFC 9112" "7.1.2" "The proper use and limitations of trailer fields are defined in Section 6.5 of [HTTP]. trailer-section = *( field-line CRLF ) A recipient that removes the chunked coding from a message MAY selectively retain or discard the received trailer fields."],
    text := "Fields received in the trailer section of a chunked body do not appear in the Rack environment as request header fields, and do not change the value of a header field received in the header section." }

def contentLengthOverflow : Requirement :=
  { id := "HTTP-CONTENT-LENGTH-OVERFLOW", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "8.6" "Since there is no predefined limit to the length of content, a recipient MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows or precision loss due to integer conversion (Section 17.5).",
       Quote.mk "RFC 9110" "2.3" "At a minimum, a recipient MUST be able to parse and process protocol element lengths that are at least as long as the values that it generates for those same protocol elements in other messages."],
    text := "A Content-Length larger than the octets that follow is never read as a smaller number: the body is incomplete, and the application does not complete reading it. The server may refuse it with an error status." }

def hostInvalid : Requirement :=
  { id := "HTTP-HOST-INVALID", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2" "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value.",
       Quote.mk "RFC 9110" "7.2" "Host = uri-host [ \":\" port ] ; Section 4",
       Quote.mk "RFC 3986" "3.2.2" "Optionally, the least-significant two pieces may instead be represented in IPv4 address textual format.",
       Quote.mk "RFC 3986" "3.2.2" "A sequence of one or more consecutive zero-valued 16-bit pieces within the address may be elided, omitting all their digits and leaving exactly two consecutive colons in their place to mark the elision.",
       Quote.mk "RFC 3986" "3.2.2" "IPv4address = dec-octet \".\" dec-octet \".\" dec-octet \".\" dec-octet dec-octet = DIGIT ; 0-9 / %x31-39 DIGIT ; 10-99 / \"1\" 2DIGIT ; 100-199 / \"2\" %x30-34 DIGIT ; 200-249 / \"25\" %x30-35 ; 250-255 A host identified by a registered name is a sequence of characters usually intended for lookup within a locally defined host or service name registry, though the URI's scheme-specific semantics may require that a specific registry (or fixed name table) be used instead.",
       Quote.mk "RFC 3986" "3.2.2" "The rightmost domain label of a fully qualified domain name in DNS may be followed by a single \".\" and should be if it is necessary to distinguish between the complete domain name and some local domain. reg-name = *( unreserved / pct-encoded / sub-delims ) If the URI scheme defines a default for host, then that default applies when the host subcomponent is undefined or when the registered name is empty (zero length).",
       Quote.mk "RFC 3986" "3.2.2" "Non-ASCII characters must first be encoded according to UTF-8 [STD63], and then each octet of the corresponding UTF-8 sequence must be percent-encoded to be represented as URI characters.",
       Quote.mk "RFC 3986" "3.2.3" "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character. port = *DIGIT A scheme may define a default port."],
    text := "A request whose Host value is not uri-host with an optional port (RFC 9110 section 7.2, RFC 3986 section 3.2.2) is not delivered to the application, and the response status is 400. An empty Host value is valid." }

def hostIpv6ZoneId : Requirement :=
  { id := "HTTP-HOST-IPV6-ZONE-ID", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 6874" "2" "To provide support for a zone identifier, the existing syntax of IPv6address is retained, and a zone identifier may be added optionally to any literal address. This syntax allows flexibility for unknown future uses. The rule quoted above from the previous URI syntax specification [RFC3986] is replaced by three rules:",
       Quote.mk "RFC 6874" "2" "IP-literal = \"[\" ( IPv6address / IPv6addrz / IPvFuture  ) \"]\" ZoneID = 1*( unreserved / pct-encoded ) IPv6addrz = IPv6address \"%25\" ZoneID",
       Quote.mk "RFC 3986" "3.2.2" "IP-literal = \"[\" ( IPv6address / IPvFuture  ) \"]\""],
    text := "A request whose Host value is an IPv6 address literal carrying a percent-encoded zone identifier ([IPv6address%25ZoneID], RFC 6874 section 2) may be accepted and delivered to the application or rejected with 400 (Bad Request) under the stricter RFC 3986 IP-literal grammar." }

def connectionClose : Requirement :=
  { id := "HTTP-CONNECTION-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.6" "A server that receives a \"close\" connection option MUST initiate closure of the connection (see below) after it sends the final response to the request that contained the \"close\" connection option.",
       Quote.mk "RFC 9112" "9.6" "The server MUST NOT process any further requests received on that connection.",
       Quote.mk "RFC 9110" "5.5" "When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."],
    text := "After the response to a request carrying the close connection option, the server closes the connection and delivers no further request from it." }

def connectionCloseAnnounced : Requirement :=
  { id := "HTTP-CONNECTION-CLOSE-ANNOUNCED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "9.6" "The server SHOULD send a \"close\" connection option in its final response on that connection."],
    text := "The response to a request carrying the close connection option carries the close connection option too." }

def http10Close : Requirement :=
  { id := "HTTP-1.0-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.3" "A client MAY send additional requests on a persistent connection until it sends or receives a \"close\" connection option or receives an HTTP/1.0 response without a \"keep-alive\" connection option.",
       Quote.mk "RFC 2119" "5" "In the same vein an implementation which does include a particular option MUST be prepared to interoperate with another implementation which does not include the option (except, of course, for the feature the option provides.)"],
    text := "An HTTP/1.0 request without the keep-alive connection option ends the connection: the server closes it after the response and delivers no further request from it." }

def http10KeepAliveLength : Requirement :=
  { id := "HTTP-1.0-KEEP-ALIVE-LENGTH", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.3" "In order to remain persistent, all messages on a connection need to have a self-defined message length (i.e., one not defined by closure of the connection), as described in Section 6."],
    text := "A close-delimited HTTP/1.0 response without a self-defined message length (Content-Length) does not carry the keep-alive connection option." }

def teCloseAfter : Requirement :=
  { id := "HTTP-TRANSFER-ENCODING-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks.",
       Quote.mk "RFC 9112" "6.1" "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message."],
    text := "After responding to a request with both Transfer-Encoding and Content-Length, or an HTTP/1.0 request with Transfer-Encoding, the server closes the connection and delivers no further request from it." }

def framingErrorClose : Requirement :=
  { id := "HTTP-FRAMING-ERROR-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection.",
       Quote.mk "RFC 9112" "6.3" "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad Request) status code and then close the connection.",
       Quote.mk "RFC 9112" "6.1" "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."],
    text := "After rejecting a request whose body length cannot be determined, the server closes the connection and delivers no further request from it." }

def pipelineOrder : Requirement :=
  { id := "HTTP-PIPELINE-ORDER", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.3.2" "A server MAY process a sequence of pipelined requests in parallel if they all have safe methods (Section 9.2.1 of [HTTP]), but it MUST send the corresponding responses in the same order that the requests were received.",
       Quote.mk "RFC 9112" "9.5" "A client, server, or proxy MAY close the transport connection at any time.",
       Quote.mk "RFC 2119" "5" "An implementation which does not include a particular option MUST be prepared to interoperate with another implementation which does include the option, though perhaps with reduced functionality."],
    text := "Requests sent on one connection without waiting for responses are answered in the order they were sent. A server may close the connection instead of answering later ones." }

def readBodyOrClose : Requirement :=
  { id := "HTTP-READ-BODY-OR-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.3" "A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request.",
       Quote.mk "RFC 9112" "9.5" "A client, server, or proxy MAY close the transport connection at any time."],
    text := "When the application does not read the request body, the next request on the connection still starts where the body ends: the server discards the rest of the body, or closes the connection." }

def headNoContent : Requirement :=
  { id := "HTTP-HEAD-NO-CONTENT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.2" "The HEAD method is identical to GET except that the server MUST NOT send content in the response.",
       Quote.mk "RFC 9112" "6.3" "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section.",
       Quote.mk "RFC 1945" "8.2" "The HEAD method is identical to GET except that the server must not return any Entity-Body in the response.",
       Quote.mk "RFC 3875" "4.3.3" "If it does, then the server MUST discard the message-body when reading the response from the script."],
    text := "The response to a HEAD request carries no content, even when the application returns a body. Framing messages is the server's job: the Rack specification leaves HEAD to the server, and an application commonly returns the body it would have returned for GET." }

def headContentLength : Requirement :=
  { id := "HTTP-HEAD-CONTENT-LENGTH", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "8.6" "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."],
    text := "A Content-Length in the response to a HEAD request equals the length of the body the application returned." }

def noContentStatus : Requirement :=
  { id := "HTTP-NO-CONTENT-STATUS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section.",
       Quote.mk "RFC 9110" "8.6" "A server MUST NOT send a Content-Length header field in any response with a status code of 1xx (Informational) or 204 (No Content).",
       Quote.mk "RFC 9112" "6.1" "A server MUST NOT send a Transfer-Encoding header field in any response with a status code of 1xx (Informational) or 204 (No Content).",
       Quote.mk "RFC 1945" "7.2" "All 1xx (informational), 204 (no content), and 304 (not modified) responses must not include a body."],
    text := "A 204 or 304 response carries no content, and a 204 response carries no Content-Length or Transfer-Encoding field." }

def noInterimTo10 : Requirement :=
  { id := "HTTP-NO-1XX-TO-1.0", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.2" "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client.",
       Quote.mk "RFC 9110" "10.1.1" "A server that receives a 100-continue expectation in an HTTP/1.0 request MUST ignore that expectation.",
       Quote.mk "RFC 9110" "7.8" "A server that receives an Upgrade header field in an HTTP/1.0 request MUST ignore that Upgrade field."],
    text := "No 1xx response is sent to an HTTP/1.0 request, even one that carries Expect: 100-continue or whose application calls rack.early_hints, and whether the server delivers the request or answers it itself." }

def noChunkedTo10 : Requirement :=
  { id := "HTTP-NO-CHUNKED-TO-1.0", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)."],
    text := "The response to an HTTP/1.0 request carries no Transfer-Encoding field." }

def responseVersion : Requirement :=
  { id := "HTTP-RESPONSE-VERSION", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "6.2" "A server SHOULD send a response version equal to the highest version to which the server is conformant that has a major version less than or equal to the one received in the request.",
       Quote.mk "RFC 9112" "2.3" "A server MAY send an HTTP/1.0 response to an HTTP/1.1 request if it is known or suspected that the client incorrectly implements the HTTP specification and is incapable of correctly processing later version responses, such as when a client fails to parse the version number correctly or when an intermediary is known to blindly forward the HTTP-version even when it doesn't conform to the given minor version of the protocol.",
       Quote.mk "RFC 9112" "2.3" "Such protocol downgrades SHOULD NOT be performed unless triggered by specific client attributes, such as when one or more of the request header fields (e.g., User-Agent) uniquely match the values sent by a client known to be in error.",
       Quote.mk "RFC 1945" "6" "Response = Simple-Response | Full-Response Simple-Response = [ Entity-Body ] Full-Response = Status-Line ; Section 6.1 *( General-Header ; Section 4.3 | Response-Header ; Section 6.2 | Entity-Header ) ; Section 7.1 CRLF [ Entity-Body ] ; Section 7.2 A Simple-Response should only be sent in response to an HTTP/0.9 Simple-Request or if the server only supports the more limited HTTP/0.9 protocol.",
       Quote.mk "RFC 3875" "4.1.16" "This MAY differ from the protocol version used by the server in its communication with the client."],
    text := "The status line of every response names HTTP/1.1." }

def fieldsTooLarge : Requirement :=
  { id := "HTTP-FIELDS-TOO-LARGE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.4" "A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code."],
    text := "A server that refuses a request because its fields are too large answers with a 4xx status. It never drops the fields and delivers the rest." }

def targetTooLong : Requirement :=
  { id := "HTTP-TARGET-TOO-LONG", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3" "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a 414 (URI Too Long) status code (see Section 15.5.15 of [HTTP])."],
    text := "A server that refuses a request because its request-target is too long answers 414." }

def sizeLimits : Requirement :=
  { id := "SEC-SIZE-LIMITS", category := .security, level := .must, policy := some "6",
    quotes :=
      [Quote.mk "RFC 9112" "3" "It is RECOMMENDED that all HTTP senders and recipients support, at a minimum, request-line lengths of 8000 octets.",
       Quote.mk "RFC 9110" "5.4" "A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code.",
       Quote.mk "RFC 9112" "7.1.1" "A server ought to limit the total length of chunk extensions received in a request to an amount reasonable for the services provided, in the same way that it applies length limitations and timeouts for other parts of a message, and generate an appropriate 4xx (Client Error) response if that amount is exceeded."],
    text := "Requests within these limits are processed, not refused for their size: a request line of at most 8000 octets, field names of at most 256 octets, field lines of at most 8000 octets, at most 100 field lines totalling at most 16000 octets, and chunk extensions totalling at most 4096 octets per body. Beyond a limit a server may refuse the request with an error status. A request line longer than 1024 octets may also be refused, against the recommendation HTTP-REQUEST-LINE-8000 states." }

def secVersionMajor : Requirement :=
  { id := "SEC-VERSION-MAJOR", category := .security, level := .must, policy := some "7",
    quotes :=
      [Quote.mk "RFC 9110" "6.2" "A server can send a 505 (HTTP Version Not Supported) response if it wishes, for any reason, to refuse service of the client's major protocol version."],
    text := "A request whose HTTP major version is not 1 must be refused and never delivered to the application." }

def secObsFold : Requirement :=
  { id := "SEC-OBS-FOLD", category := .security, level := .must, policy := some "8",
    quotes :=
      [Quote.mk "RFC 9112" "5.2" "A server that receives an obs-fold in a request message that is not within a \"message/http\" container MUST either reject the message by sending a 400 (Bad Request), preferably with a representation explaining that obsolete line folding is unacceptable, or replace each received obs-fold with one or more SP octets prior to interpreting the field value or forwarding the message downstream."],
    text := "A request containing obsolete line folding (obs-fold) in its header or trailer section must be rejected rather than unfolded and delivered to the application." }

def secFieldValueControl : Requirement :=
  { id := "SEC-FIELD-VALUE-CONTROL", category := .security, level := .must, policy := some "9",
    quotes :=
      [Quote.mk "RFC 9110" "5.5" "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."],
    text := "A request whose field value contains a NUL, bare CR, or other control octet (0x00-0x1F except HTAB, or 0x7F) must be rejected rather than sanitized or delivered to the application." }

def secTeAndCl : Requirement :=
  { id := "SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH", category := .security, level := .must, policy := some "10",
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone. Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."],
    text := "A request carrying both Transfer-Encoding and Content-Length must be rejected and the connection closed, never delivered to the application." }

def streamingNotBuffered : Requirement :=
  { id := "SEC-STREAMING-NOT-BUFFERED", category := .security, level := .must, policy := some "22",
    quotes :=
      [Quote.mk "Rack SPEC" "Streaming Body" "The semantics of these IO methods must be a best effort match to those of a normal Ruby IO or Socket object, using standard arguments and raising standard exceptions.",
       Quote.mk "Rack SPEC" "rack.early_hints" "If present, an object responding to call that is used to send early hints."],
    text := "Output the application has produced in answer to an HTTP/1.1 request must reach the client without waiting for output the application has yet to produce: each part an Enumerable Body yields, each write to a Streaming Body's stream once the application has flushed it, and each call to rack.early_hints." }

def requestStreamingNotBuffered : Requirement :=
  { id := "SEC-REQUEST-STREAMING-NOT-BUFFERED", category := .security, level := .must, policy := some "23",
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "The input stream is an IO-like object which contains the raw HTTP request data.",
       Quote.mk "RFC 9112" "9.6" "If a server performs an immediate close of a TCP connection, there is a significant risk that the client will not be able to read the last HTTP response."],
    text := "A server must deliver an HTTP/1.1 request to the application without waiting for the entire request body to arrive: the application must be able to read body octets as they arrive and to send an early final response before the client finishes sending the body." }

def secBodyErrorNotCompleted : Requirement :=
  { id := "SEC-BODY-ERROR-NOT-COMPLETED", category := .security, level := .must, policy := some "21",
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection.",
       Quote.mk "Rack SPEC" "rack.response_finished" "The callables would typically be called after sending the response to the client, but it could also be called if an error occurs while generating the response or sending the response (in that case, the error argument will be a kind of Exception)."],
    text := "When the application's body raises an exception after the response head has been sent, the server must not complete the response: it sends no terminating chunk and nothing further, and closes the connection. A server that has not yet sent the head answers with a 5xx status instead." }

def secResponseLengthMismatch : Requirement :=
  { id := "SEC-RESPONSE-LENGTH-MISMATCH", category := .security, level := .must, policy := some "20",
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets. If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."],
    text := "When the content-length the application returns is not the length of the body it returns, the server must not leave the client to misframe what follows on the connection. It answers with a 5xx of its own, corrects the framing and sends the whole body, sends exactly the declared number of octets of a longer body and nothing beyond them, or sends fewer octets than declared and then closes the connection, leaving the response incomplete." }

def secResponseFieldInjection : Requirement :=
  { id := "SEC-RESPONSE-FIELD-INJECTION", category := .security, level := .must, policy := some "18",
    quotes :=
      [Quote.mk "RFC 9110" "5.5" "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message.",
       Quote.mk "RFC 9110" "2.2" "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."],
    text := "A response field the application returns whose name is not a token, or whose value contains CR, LF or NUL, must not reach the client as given. The server answers with a 5xx status, leaves the field out, or replaces the offending octets, and never writes a field line that the application's value smuggled in." }

def secResponseStatusInvalid : Requirement :=
  { id := "SEC-RESPONSE-STATUS-INVALID", category := .security, level := .must, policy := some "19",
    quotes :=
      [Quote.mk "RFC 9110" "2.2" "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."],
    text := "A status the application returns that is not a three-digit status code of at least 100 must not be written as a status line. The server answers with a 5xx status instead." }

def secClientAbortStopsBody : Requirement :=
  { id := "SEC-CLIENT-ABORT-STOPS-BODY", category := .security, level := .must, policy := some "17",
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "Then, if the Body responds to close, it must be called to release any resources associated with the generation of the body.",
       Quote.mk "RFC 9112" "9.5" "A client, server, or proxy MAY close the transport connection at any time."],
    text := "When the client goes away before a response is complete, the server stops consuming the application's body rather than run it to its end for nobody, and still closes the body and runs the rack.response_finished callables." }

def secFramingAgreement : Requirement :=
  { id := "SEC-FRAMING-AGREEMENT", category := .security, level := .must, policy := some "24",
    quotes := [Quote.mk "RFC 9112" "9.3" "A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."],
    text := "If accepting interpretations permit connection reuse at different byte offsets, a server that accepts the request must close the connection after its response." }

def secConnectionIsolation : Requirement :=
  { id := "SEC-CONNECTION-ISOLATION", category := .security, level := .must, policy := some "16",
    quotes :=
      [Quote.mk "RFC 9110" "3.3" "HTTP is defined as a stateless protocol, meaning that each request message's semantics can be understood in isolation, and that the relationship between connections and messages on them has no impact on the interpretation of those messages."],
    text := "What a server delivers to the application and writes to a client on one connection is that connection's alone. While other connections are open, no request, environment value, request body or response octet of one connection may reach the application or the client of another." }

def malformedClose : Requirement :=
  { id := "HTTP-MALFORMED-CLOSE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "2.2" "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection.",
       Quote.mk "RFC 9110" "2.3" "A recipient SHOULD parse a received protocol element defensively, with only marginal expectations that the element will conform to its ABNF grammar and fit within a reasonable buffer size.",
       Quote.mk "RFC 6455" "10.7" "If the invalid data is sent during the WebSocket handshake, the server SHOULD return an appropriate HTTP [RFC2616] status code."],
    text := "A message that does not match the HTTP grammar is answered with 400, and the server then closes the connection rather than read further requests from it." }

def envHash : Requirement :=
  { id := "RACK-ENV-HASH", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Request Environment" "The environment must be an unfrozen Hash.",
       Quote.mk "Rack SPEC" "The Request Environment" "All environment keys must be strings."],
    text := "The application receives an unfrozen Hash whose keys are all strings." }

def urlScheme : Requirement :=
  { id := "RACK-URL-SCHEME", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.url_scheme" "The URL scheme, which must be one of http, https, ws or wss. This can never be an empty string, and so is always required.",
       Quote.mk "RFC 3986" "3.1" "An implementation should accept uppercase letters as equivalent to lowercase in scheme names (e.g., allow \"HTTP\" as well as \"http\") for the sake of robustness but should only produce lowercase scheme names for consistency. scheme = ALPHA *( ALPHA / DIGIT / \"+\" / \"-\" / \".\" ) Individual schemes are not specified by this document."],
    text := "rack.url_scheme is present and is http, https, ws or wss." }

def urlSchemeLastHop : Requirement :=
  { id := "RACK-URL-SCHEME-LAST-HOP", category := .rack, level := .should,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.url_scheme" "The scheme should be set according to the last hop.",
       Quote.mk "Rack SPEC" "rack.url_scheme" "For example, if a client makes a request to a reverse proxy over HTTPS, but the connection between the reverse proxy and the server is over plain HTTP, the reverse proxy should set rack.url_scheme to http."],
    text := "rack.url_scheme is http, since the harness connects over plain TCP." }

def serverName : Requirement :=
  { id := "RACK-SERVER-NAME", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "SERVER_NAME" "Must be a valid host, as defined by RFC3986.",
       Quote.mk "RFC 3875" "4.1.14" "The SERVER_NAME variable MUST be set to the name of the server host to which the client request is directed.",
       Quote.mk "Rack SPEC" "CGI Variables" "The environment is required to include these variables, adopted from The Common Gateway Interface (CGI), except when they'd be empty, but see below."],
    text := "SERVER_NAME is required and must be a valid host: a reg-name or an IP-literal (RFC 3986 section 3.2.2)." }

def serverPort : Requirement :=
  { id := "RACK-SERVER-PORT", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "SERVER_PORT" "It must consist of digits only.",
       Quote.mk "RFC 3875" "4.1.15" "SERVER_PORT = server-port server-port = 1*digit Note that this variable MUST be set, even if the port is the default port for the scheme and could otherwise be omitted from a URI.",
       Quote.mk "Rack SPEC" "CGI Variables" "The environment is required to include these variables, adopted from The Common Gateway Interface (CGI), except when they'd be empty, but see below."],
    text := "SERVER_PORT, when present, consists of digits only." }

def cgiBinary : Requirement :=
  { id := "RACK-CGI-BINARY", category := .rack, level := .should,
    quotes :=
      [Quote.mk "Rack SPEC" "CGI Variables" "If the values for CGI keys contain non-ASCII characters, they should use ASCII-8BIT encoding."],
    text := "Every spec-defined CGI variable or HTTP_ header value that contains a non-ASCII octet has the ASCII-8BIT encoding." }

def inputInterface : Requirement :=
  { id := "RACK-INPUT-INTERFACE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "When applicable, its external encoding must be ASCII-8BIT and it must be opened in binary mode. The input stream must respond to gets, each, and read:",
       Quote.mk "Rack SPEC" "The Input Stream" "The input stream must respond to gets, each, and read: gets must be called without arguments and return a String, or nil on EOF (end-of-file). read behaves like IO#read.",
       Quote.mk "Rack SPEC" "The Input Stream" "If buffer is given, then the read data will be placed into buffer instead of a newly created String. each must be called without arguments and only yield String values. close can be called on the input stream to indicate that any remaining input is not needed."],
    text := "rack.input, when present, responds to gets, each and read; where applicable, its external encoding is ASCII-8BIT and it is opened in binary mode." }

def inputEof : Requirement :=
  { id := "RACK-INPUT-EOF", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "gets must be called without arguments and return a String, or nil on EOF (end-of-file).",
       Quote.mk "Rack SPEC" "The Input Stream" "When EOF is reached, this method returns nil if length is given and not nil, or +\"\"+ if length is not given or is nil."],
    text := "Once the whole body has been read, rack.input.gets and rack.input.read(1) return nil and rack.input.read and rack.input.read(nil) return an empty string." }

def errorsInterface : Requirement :=
  { id := "RACK-ERRORS-INTERFACE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Error Stream" "The error stream must respond to puts, write and flush:"],
    text := "rack.errors is present and responds to puts, write and flush." }

def protocolKey : Requirement :=
  { id := "RACK-PROTOCOL", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.protocol" "An optional Array of String values, containing the protocols advertised by the client in the upgrade header (HTTP/1) or the :protocol pseudo-header (HTTP/2+)."],
    text := "rack.protocol, when present, is an Array of the protocols the Upgrade field lists, in order." }

def callables : Requirement :=
  { id := "RACK-CALLABLES", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.hijack" "If present, an object responding to call that is used to perform a full hijack.",
       Quote.mk "Rack SPEC" "rack.early_hints" "If present, an object responding to call that is used to send early hints.",
       Quote.mk "Rack SPEC" "rack.response_finished" "If present, an array of callables that will be run by the server after the response has been processed.",
       Quote.mk "Rack SPEC" "Early Hints" "If rack.early_hints is present, it must respond to call."],
    text := "rack.hijack and rack.early_hints, when present, respond to call; rack.response_finished, when present, is an Array of objects that respond to call." }

def pathInfoForm : Requirement :=
  { id := "RACK-PATH-INFO-FORM", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "PATH_INFO" "The PATH_INFO, if provided, must be a valid request target or an empty string, as defined by RFC9110. Only OPTIONS requests may have PATH_INFO set to * (asterisk-form). Only CONNECT requests may have PATH_INFO set to an authority (authority-form).",
       Quote.mk "Rack SPEC" "PATH_INFO" "Otherwise, PATH_INFO must start with a / and must not include a fragment part starting with # (origin-form).",
       Quote.mk "RFC 3986" "3.4" "The query component is indicated by the first question mark (\"?\") character and terminated by a number sign (\"#\") character or by the end of the URI. query = *( pchar / \"/\" / \"?\" ) The characters slash (\"/\") and question mark (\"?\") may represent data within the query component."],
    text := "PATH_INFO must match the structural request-target form permitted for the method (* only for OPTIONS, authority-form only for CONNECT, and otherwise starting with / with no # fragment, matching Rack::Lint). A request whose target is invalid for its method or authority is refused; an origin-form or hierarchical absolute-form target that fails only RFC 3986 pchar/percent-encoding strictness or carries a fragment may, against RFC 9112's advice, be delivered with either the original path (before ? and #) or the percent-encoded path." }

def methodNotImplemented : Requirement :=
  { id := "HTTP-METHOD-NOT-IMPLEMENTED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "9.1" "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code.",
       Quote.mk "RFC 9112" "3" "A server that receives a method longer than any that it implements SHOULD respond with a 501 (Not Implemented) status code.",
       Quote.mk "RFC 1945" "5.1.1" "Servers should return the status code 501 (not implemented) if the method is unrecognized or not implemented."],
    text := "A server that declines a request method answers 501, or 405 for a method it knows but does not allow." }

def methodsGetHead : Requirement :=
  { id := "HTTP-METHODS-GET-HEAD", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "9.1" "All general-purpose servers MUST support the methods GET and HEAD."],
    text := "A general-purpose origin server supports the GET and HEAD methods and does not refuse them as not implemented (501)." }

def lengthRequired : Requirement :=
  { id := "HTTP-LENGTH-REQUIRED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "A server MAY reject a request that contains a message body but not a Content-Length by responding with 411 (Length Required)."],
    text := "A server may refuse a chunked request body with 411 instead of processing it." }

def connectResponse : Requirement :=
  { id := "HTTP-CONNECT-RESPONSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.6" "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT.",
       Quote.mk "RFC 9110" "8.6" "A server MUST NOT send a Content-Length header field in any 2xx (Successful) response to a CONNECT request (Section 9.3.6).",
       Quote.mk "RFC 9112" "6.1" "A server MUST NOT send a Transfer-Encoding header field in any 2xx (Successful) response to a CONNECT request (Section 9.3.6 of [HTTP])."],
    text := "A 2xx response to a CONNECT request carries no Content-Length or Transfer-Encoding field." }

def connectPort : Requirement :=
  { id := "HTTP-CONNECT-PORT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.6" "For example, CONNECT server.example.com:80 HTTP/1.1 Host: server.example.com A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code."],
    text := "A CONNECT request whose target has an empty or invalid port is not delivered to the application, and the response is an error." }

def uriEmptyHost : Requirement :=
  { id := "HTTP-URI-EMPTY-HOST", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "4.2.1" "A recipient that processes such a URI reference MUST reject it as invalid.",
       Quote.mk "RFC 9110" "4.2.2" "A recipient that processes such a URI reference MUST reject it as invalid."],
    text := "A request whose request-target is an http or https URI with an empty host (http:///x, http://:80/x, http://u@/x) is rejected as invalid and not delivered to the application; 400 is recommended." }

def targetUserinfo : Requirement :=
  { id := "HTTP-TARGET-USERINFO", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "4.2.4" "Before making use of an \"http\" or \"https\" URI reference received from an untrusted source, a recipient SHOULD parse for userinfo and treat its presence as an error; it is likely being used to obscure the authority for the sake of phishing attacks.",
       Quote.mk "RFC 3986" "3.1" "When presented with a URI that violates one or more scheme-specific restrictions, the scheme-specific resolution process should flag the reference as an error rather than ignore the unused parts; doing so reduces the number of equivalent URIs and helps detect abuses of the generic syntax, which might indicate that the URI has been constructed to mislead the user (Section 7.6).",
       Quote.mk "RFC 3986" "3.2.1" "Applications may choose to ignore or reject such data when it is received as part of a reference and should reject the storage of such data in unencrypted form.",
       Quote.mk "RFC 3986" "7.5" "A password appearing within the userinfo component is deprecated and should be considered an error (or simply ignored) except in those rare cases where the 'password' parameter is intended to be public."],
    text := "A request whose absolute-form request-target carries userinfo (http://u:p@host/) is treated as an error: answered with 400 and not delivered. Delivering it, with the userinfo dropped from the authority, is permitted but goes against the recommendation." }

def listEmptyElements : Requirement :=
  { id := "HTTP-LIST-EMPTY-ELEMENTS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.1.2" "A recipient MUST parse and ignore a reasonable number of empty list elements: enough to handle common mistakes by senders that merge values, but not so much that they could be used as a denial-of-service mechanism.",
       Quote.mk "RFC 9110" "5.6.1.2" "In other words, a recipient MUST accept lists that satisfy the following syntax: #element => [ element ] *( OWS \",\" OWS [ element ] ) Note that because of the potential presence of empty list elements, the RFC 5234 ABNF cannot enforce the cardinality of list elements, and consequently all cases are mapped as if there was no cardinality specified."],
    text := "Empty elements in a list-valued field the server interprets (Transfer-Encoding, Connection, Expect), such as a leading, trailing or doubled comma, are ignored: the request is handled as if they were absent." }

def chunkedParams : Requirement :=
  { id := "HTTP-CHUNKED-PARAMETERS", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "7.1" "Their presence SHOULD be treated as an error."],
    text := "A request whose Transfer-Encoding gives the chunked coding parameters (chunked;foo=bar) is treated as an error and refused. Delivering it with the chunks decoded is permitted but goes against the recommendation." }

def connectRejectClose : Requirement :=
  { id := "HTTP-CONNECT-REJECT-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9931" "8" "As a mitigation, proxy servers MUST close the underlying connection when rejecting a CONNECT request without processing any further requests on that connection.",
       Quote.mk "RFC 9931" "8" "As a performance optimization, proxy servers MAY disable this mitigation if the client is known to wait for a 2xx (Successful) response before forwarding untrusted TCP payload data (i.e., complying with item 1 above)."],
    text := "When a CONNECT request is not answered with a 2xx status, whether the server refuses it or the application answers otherwise, the server closes the connection after the response and processes nothing further on it." }

def noCarryover : Requirement :=
  { id := "HTTP-CONNECTION-NO-CARRYOVER", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "3.3" "As a result, a server MUST NOT assume that two requests on the same connection are from the same user agent unless the connection is secured and specific to that agent."],
    text := "A later request on a connection is delivered without the HTTP_ variables of an earlier request's fields that it does not carry itself: nothing of one request's head reaches the environment of the next." }

def requestLine8000 : Requirement :=
  { id := "HTTP-REQUEST-LINE-8000", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "4.1" "It is RECOMMENDED that all senders and recipients support, at a minimum, URIs with lengths of 8000 octets in protocol elements.",
       Quote.mk "RFC 9112" "3" "It is RECOMMENDED that all HTTP senders and recipients support, at a minimum, request-line lengths of 8000 octets."],
    text := "A request line of more than 1024 and at most 8000 octets, which the recommendation says every recipient should support, is delivered. Refusing it with an error status, as a server that limits request lines may, goes against the recommendation." }

def contentTooLarge : Requirement :=
  { id := "HTTP-CONTENT-TOO-LARGE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.5.14" "The server MAY terminate the request, if the protocol version in use allows it; otherwise, the server MAY close the connection."],
    text := "A request with content may be refused with 413 (Content Too Large), as content larger than the server is willing to process; the server may then close the connection. Otherwise the request is delivered." }

def tolerant10 : Requirement :=
  { id := "HTTP-1.0-REQUEST-LINE-TOLERANT", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 1945" "B" "Clients should be tolerant in parsing the Status-Line and servers tolerant when parsing the Request-Line.",
       Quote.mk "RFC 1945" "B" "In particular, they should accept any amount of SP or HT characters between fields, even though only a single SP is required."],
    text := "An HTTP/1.0 request line that differs from the grammar only in its whitespace is accepted as the request it reads as. Rejecting it is permitted by RFC 9112 but goes against RFC 1945's recommendation." }

def pathInfoRestricted : Requirement :=
  { id := "RACK-RFC3875-PATH-INFO-RESTRICTED", category := .rack, level := .should,
    quotes :=
      [Quote.mk "RFC 3875" "4.1.5" "The server MAY impose restrictions and limitations on what values it permits for PATH_INFO, and MAY reject the request with an error if it encounters any values considered objectionable.",
       Quote.mk "RFC 3875" "4.1.5" "That MAY include any requests that would result in an encoded \"/\" being decoded into PATH_INFO, as this might represent a loss of information to the script.",
       Quote.mk "RFC 3986" "7.3" "Note, however, that the \"%00\" percent-encoding (NUL) may require special handling and should be rejected if the application is not expecting to receive raw data within a component."],
    text := "A request whose path holds an encoded slash (%2F), a dot-segment (. or .., also percent-encoded) or an encoded control octet may be refused with an error status as a value the server finds objectionable. Otherwise it is delivered like any other request." }

def contentLengthPresence : Requirement :=
  { id := "RACK-ENV-CONTENT-LENGTH-PRESENCE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 3875" "4.1.2" "CONTENT_LENGTH = \"\" | 1*digit The server MUST set this meta-variable if and only if the request is accompanied by a message-body entity.",
       Quote.mk "Rack SPEC" "CGI Variables" "The environment is required to include these variables, adopted from The Common Gateway Interface (CGI), except when they'd be empty, but see below.",
       Quote.mk "Rack SPEC" "CONTENT_LENGTH" "It must consist of digits only."],
    text := "A request with neither Content-Length nor Transfer-Encoding has no body, so CONTENT_LENGTH must be absent." }

def whitespaceNormalized : Requirement :=
  { id := "HTTP-FIELD-WHITESPACE-NORMALIZED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.3" "Any content known to be defined as OWS or RWS MAY be replaced with a single SP before interpreting it or forwarding the message downstream.",
       Quote.mk "RFC 9110" "5.6.3" "Any content known to be defined as BWS MAY be removed before interpreting it or forwarding the message downstream."],
    text := "For a field whose grammar uses OWS or RWS (Accept, Accept-Encoding, Accept-Language, Cache-Control, Connection, Content-Encoding, Expect, TE, Transfer-Encoding, Upgrade, User-Agent, Via), the HTTP_ variable may hold the value with each run of whitespace replaced by a single SP, besides the value as sent." }

def upgradeIgnored10 : Requirement :=
  { id := "HTTP-UPGRADE-IGNORED-IN-1.0", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.8" "A server that receives an Upgrade header field in an HTTP/1.0 request MUST ignore that Upgrade field."],
    text := "The Upgrade field of an HTTP/1.0 request is ignored: rack.protocol is absent or empty, and the server does not switch protocols (no 101 response)." }

def cgiStringValues : Requirement :=
  { id := "RACK-ENV-CGI-STRING-VALUES", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 3875" "4.1.18" "The server MUST, if necessary, change the representation of the data (for example, the character set) to be appropriate for a CGI meta-variable.",
       Quote.mk "Rack SPEC" "CGI Variables" "The CGI keys (named without a period) must have String values and are reserved for the Rack specification."],
    text := "Every spec-defined CGI variable or HTTP_ header key holds a String. Keys not defined by the Rack specification are treated as undefined behavior. The probe application records whether that holds for every spec-defined CGI key." }

def rackPrefixReserved : Requirement :=
  { id := "RACK-ENV-RACK-PREFIX-RESERVED", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "CGI Variables" "The prefix rack. is reserved for use with the Rack specification and the classes that ship with Rack.",
       Quote.mk "Rack SPEC" "Rack-Specific Variables" "These variables are prefixed with rack. and are reserved for use by the Rack specification, or by the classes that ship with Rack."],
    text := "Every environment key starting with rack. is one defined by the Rack 3.2 specification (or legacy Rack 2.2 keys kept for compatibility: rack.version, rack.multithread, rack.multiprocess, rack.run_once, rack.hijack_io, rack.session.options, rack.tempfiles). A server must not add its own keys (such as rack.after_reply) under the reserved rack. prefix." }

def envLogger : Requirement :=
  { id := "RACK-ENV-LOGGER", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.logger" "The logger must implement: info(message, &block), debug(message, &block), warn(message, &block), error(message, &block), fatal(message, &block)."],
    text := "When the environment has rack.logger, it responds to info, debug, warn, error and fatal." }

def envSession : Requirement :=
  { id := "RACK-ENV-SESSION", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.session" "An optional Hash-like interface for storing request session data. The store must implement: store(key, value) (aliased as []=) to set a value for a key, fetch(key, default = nil) (aliased as []) to retrieve a value for a key, delete(key) to delete a key, clear to clear the session, to_hash (optional) to retrieve the session as a Hash."],
    text := "When the environment has rack.session, it responds to store, []=, fetch, [], delete, clear, and to_hash returning an unfrozen Hash." }

def envMultipartBufferSize : Requirement :=
  { id := "RACK-ENV-MULTIPART-BUFFER-SIZE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.multipart.buffer_size" "An optional Integer hint to the multipart parser as to what chunk size to use for reads and writes."],
    text := "When the environment has rack.multipart.buffer_size, it is a positive Integer." }

def envMultipartTempfileFactory : Requirement :=
  { id := "RACK-ENV-MULTIPART-TEMPFILE-FACTORY", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.multipart.tempfile_factory" "An optional object for constructing temporary files for multipart form data. The factory must implement: call(filename, content_type) to create a temporary file for a multipart form field. The factory must return an IO-like object that responds to << and optionally rewind."],
    text := "When the environment has rack.multipart.tempfile_factory, it responds to call and returns an object that responds to <<." }

def respSyntax : Requirement :=
  { id := "HTTP-RESPONSE-SYNTAX", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "2.2" "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules.",
       Quote.mk "RFC 9110" "5.6.3" "A sender MUST NOT generate BWS in messages.",
       Quote.mk "RFC 9112" "2.2" "A sender MUST NOT generate a bare CR (a CR character not immediately followed by LF) within any protocol elements other than the content.",
       Quote.mk "RFC 9112" "2.2" "A sender MUST NOT send whitespace between the start-line and the first header field.",
       Quote.mk "RFC 9112" "4" "A server MUST send the space that separates the status-code from the reason-phrase even when the reason-phrase is absent (i.e., the status-line would end with the space).",
       Quote.mk "RFC 9112" "5.2" "This specification deprecates such line folding except within the \"message/http\" media type (Section 10.1). obs-fold = OWS CRLF RWS ; obsolete line folding A sender MUST NOT generate a message that includes line folding (i.e., that has any field line value that contains a match to the obs-fold rule) unless the message is intended for packaging within the \"message/http\" media type.",
       Quote.mk "RFC 1945" "2.2" "LWS = [CRLF] 1*( SP | HT ) However, folding of header lines is not expected by some applications, and should not be generated by HTTP/1.0 applications.",
       Quote.mk "RFC 1945" "2.2" "These special characters must be in a quoted string to be used within a parameter value. word = token | quoted-string token = 1*<any CHAR except CTLs or tspecials> tspecials = \"(\" | \")\" | \"<\" | \">\" | \"@\" | \",\" | \";\" | \":\" | \"\\\" | <\"> | \"/\" | \"[\" | \"]\" | \"?\" | \"=\" | \"{\" | \"}\" | SP | HT Comments may be included in some HTTP header fields by surrounding the comment text with parentheses.",
       Quote.mk "RFC 1945" "3.6" "LWS must not be generated between the type and subtype, nor between an attribute and its value.",
       Quote.mk "RFC 1945" "3.6.1" "This flexibility regarding line breaks applies only to text media in the Entity-Body; a bare CR or LF should not be substituted for CRLF within any of the HTTP control structures (such as header fields and multipart boundaries)."],
    text := "Every response the server writes matches the response grammar: a status line HTTP-version SP 3DIGIT SP reason-phrase CRLF, field lines of a token name, a colon and a value of field octets, each ended by CRLF, no line folded or starting with whitespace, and chunked framing without whitespace in its chunk lines. A Content-Type the server generates is a media type with no whitespace around / or =, and a Retry-After the server generates is an IMF-fixdate or delay-seconds (1*DIGIT)." }

def respVersionConformant : Requirement :=
  { id := "HTTP-RESPONSE-VERSION-CONFORMANT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "6.2" "A server MUST NOT send a version to which it is not conformant.",
       Quote.mk "RFC 1945" "3.1" "Applications sending Full-Request or Full-Response messages, as defined by this specification, must include an HTTP-Version of \"HTTP/1.0\"."],
    text := "Every status line names HTTP/1.1 or HTTP/1.0, versions the server implements, never one echoed from the request such as HTTP/1.2 or HTTP/2.0." }

def dateOrigin : Requirement :=
  { id := "HTTP-DATE-ORIGIN", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "6.6.1" "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses, and MAY generate a Date header field in 1xx (Informational) and 5xx (Server Error) responses.",
       Quote.mk "RFC 9110" "15.3.7" "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary.",
       Quote.mk "RFC 1945" "10.6" "However, since the date--as it is believed by the origin--is important for evaluating cached responses, origin servers should always include a Date header."],
    text := "Every 2xx, 3xx and 4xx response carries a Date field: the server adds one to the responses it writes itself and to an application response without one." }

def dateFormat : Requirement :=
  { id := "HTTP-RESPONSE-DATE-FORMAT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.7" "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format.",
       Quote.mk "RFC 9110" "5.6.7" "A sender MUST NOT generate additional whitespace in an HTTP-date beyond that specifically included as SP in the grammar.",
       Quote.mk "RFC 1945" "3.3" "HTTP/1.0 clients and servers that parse the date value should accept all three formats, though they must never generate the third (asctime) format.",
       Quote.mk "RFC 1945" "3.3" "All HTTP/1.0 date/time stamps must be represented in Universal Time (UT), also known as Greenwich Mean Time (GMT), without exception."],
    text := "A Date field the server generates is an IMF-fixdate: day-name, comma, SP, two-digit day, SP, month name, SP, four-digit year, SP, hh:mm:ss, SP, GMT." }

def dateAccurate : Requirement :=
  { id := "HTTP-DATE-ACCURATE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "6.6.1" "Date = HTTP-date An example is Date: Tue, 15 Nov 1994 08:12:31 GMT A sender that generates a Date header field SHOULD generate its field value as the best available approximation of the date and time of message generation.",
       Quote.mk "RFC 1945" "10.6" "In theory, the date should represent the moment just before the entity is generated."],
    text := "A Date field the server generates is within five seconds of the time the harness exchanged the request and response." }

def resp205NoContent : Requirement :=
  { id := "HTTP-RESPONSE-205-NO-CONTENT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.3.6" "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."],
    text := "A 205 (Reset Content) response carries no content: its message body is zero-length (delimited by Content-Length: 0, an empty chunked body, or closing the connection)." }

def respFieldNotRepeated : Requirement :=
  { id := "HTTP-RESPONSE-FIELD-NOT-REPEATED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.3" "This means that, aside from the well-known exception noted below, a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list (i.e., at least one alternative of the field's definition allows a comma-separated list, such as an ABNF rule of #(values) defined in Section 5.6.1). | *Note:* In practice, the \"Set-Cookie\" header field ([COOKIE]) | often appears in a response message across multiple field lines | and does not use the list syntax, violating the above | requirements on multiple field lines with the same field name. | Since it cannot be combined into a single field value, | recipients ought to handle \"Set-Cookie\" as a special case while | processing fields.",
       Quote.mk "RFC 1945" "4.2" "Multiple HTTP-header fields with the same field-name may be present in a message if and only if the entire field-value for that header field is defined as a comma-separated list [i.e., #(values)].",
       Quote.mk "RFC 3875" "6.3.4" "It SHOULD resolve any conflicts between header fields returned by the script and header fields that it would otherwise send itself.",
       Quote.mk "RFC 6455" "11.3.2" "However, the |Sec-WebSocket-Extensions| header field MUST NOT appear more than once in an HTTP response.",
       Quote.mk "RFC 6455" "11.3.3" "The |Sec-WebSocket-Accept| header MUST NOT appear more than once in an HTTP response.",
       Quote.mk "RFC 6455" "11.3.4" "However, the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP response."],
    text := "No response carries more than one field line for a field whose value is not a list, such as Content-Length, Content-Type, Date, Location, Server, ETag, Last-Modified or the Sec-WebSocket fields RFC 6455 names; Set-Cookie is the exception." }

def respNoClWithTe : Requirement :=
  { id := "HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.2" "A sender MUST NOT send a Content-Length header field in any message that contains a Transfer-Encoding header field. | *Note:* HTTP's use of Content-Length for message framing | differs significantly from the same field's use in MIME, where | it is an optional field used only within the \"message/external-| body\" media-type."],
    text := "No response carries both Content-Length and Transfer-Encoding." }

def respChunkedOnce : Requirement :=
  { id := "HTTP-RESPONSE-CHUNKED-ONCE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "A sender MUST NOT apply the chunked transfer coding more than once to a message body (i.e., chunking an already chunked message is not allowed)."],
    text := "The Transfer-Encoding of a response names chunked at most once." }

def respCodingFinal : Requirement :=
  { id := "HTTP-RESPONSE-TRANSFER-CODING-FINAL", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "6.1" "If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection."],
    text := "A response whose Transfer-Encoding names a coding other than chunked either names chunked last or is ended by the server closing the connection." }

def respLengthDelimited : Requirement :=
  { id := "HTTP-RESPONSE-LENGTH-DELIMITED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "6.3" "Since there is no way to distinguish a successfully completed, close-delimited response message from a partially received message interrupted by network failure, a server SHOULD generate encoding or length-delimited messages whenever possible."],
    text := "A response with content to an HTTP/1.1 request is delimited by Content-Length or the chunked coding, not only by closing the connection." }

def respLengthKnown : Requirement :=
  { id := "HTTP-RESPONSE-CONTENT-LENGTH-KNOWN", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "8.6" "Aside from the cases defined above, in the absence of Transfer-Encoding, an origin server SHOULD send a Content-Length header field when the content size is known prior to sending the complete header section.",
       Quote.mk "RFC 1945" "10.4" "Content-Length = \"Content-Length\" \":\" 1*DIGIT An example is Content-Length: 3495 Applications should use this field to indicate the size of the Entity-Body to be transferred, regardless of the media type of the entity.",
       Quote.mk "RFC 1945" "10.4" "In HTTP, it should be used whenever the entity's length can be determined prior to being transferred."],
    text := "When the application returns an Array body without content-length or transfer-encoding, the response that has content carries Content-Length: its size is known before the head is sent." }

def errorExplanation : Requirement :=
  { id := "HTTP-ERROR-RESPONSE-EXPLANATION", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.5" "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition.",
       Quote.mk "RFC 9110" "15.6" "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition.",
       Quote.mk "RFC 9110" "15.6.6" "The server SHOULD generate a representation for the 505 response that describes why that version is not supported and what other protocols are supported by that server.",
       Quote.mk "RFC 1945" "9.4" "Except when responding to a HEAD request, the server should include an entity containing an explanation of the error situation, and whether it is a temporary or permanent condition.",
       Quote.mk "RFC 1945" "9.5" "Except when responding to a HEAD request, the server should include an entity containing an explanation of the error situation, and whether it is a temporary or permanent condition.",
       Quote.mk "RFC 6585" "4" "The response representations SHOULD include details explaining the condition, and MAY include a Retry-After header indicating how long to wait before making a new request."],
    text := "A 4xx or 5xx response the server writes itself, except to HEAD, carries content explaining the error." }

def respContentType : Requirement :=
  { id := "HTTP-RESPONSE-CONTENT-TYPE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "8.3" "An example of the field is Content-Type: text/html; charset=ISO-8859-4 A sender that generates a message containing content SHOULD generate a Content-Type header field in that message unless the intended media type of the enclosed representation is unknown to the sender.",
       Quote.mk "RFC 1945" "7.2.1" "Any HTTP/1.0 message containing an entity body should include a Content-Type header field defining the media type of that body."],
    text := "A response the server writes itself with content carries a Content-Type field." }

def http10EmptyCl : Requirement :=
  { id := "HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 1945" "7.2" "All other responses must include an entity body or a Content-Length header field defined with a value of zero (0)."],
    text := "A response to an HTTP/1.0 request that may carry content (not to HEAD, not 1xx, 204 or 304) and carries none has Content-Length: 0." }

def respListNoEmpty : Requirement :=
  { id := "HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.1.1" "In any production that uses the list construct, a sender MUST NOT generate empty list elements.",
       Quote.mk "RFC 1945" "2.1" "Therefore, where at least one element is required, at least one non-null element must be present."],
    text := "A list-valued field the server generates (Connection, Transfer-Encoding, Upgrade, Allow, Vary) has no empty element." }

def respCommonForm : Requirement :=
  { id := "HTTP-RESPONSE-COMMON-FORM", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.3" "For protocol elements where optional whitespace is preferred to improve readability, a sender SHOULD generate the optional whitespace as a single SP; otherwise, a sender SHOULD NOT generate optional whitespace except as needed to overwrite invalid or unwanted protocol elements during in-place message filtering.",
       Quote.mk "RFC 9110" "5.6.3" "A sender SHOULD generate RWS as a single SP.",
       Quote.mk "RFC 9110" "5.6.4" "A sender SHOULD NOT generate a quoted-pair in a comment except where necessary to quote parentheses [\"(\" and \")\"] and backslash octets occurring within that comment.",
       Quote.mk "RFC 1945" "2.1" "However, applications should attempt to follow \"common form\" when generating HTTP constructs, since there exist some implementations that fail to accept anything beyond the common forms.",
       Quote.mk "RFC 6265" "4.1.1" "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar: set-cookie-header = \"Set-Cookie:\" SP set-cookie-string set-cookie-string = cookie-pair *( \";\" SP cookie-av ) cookie-pair = cookie-name \"=\" cookie-value cookie-name = token cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE ) cookie-octet = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E ; US-ASCII characters excluding CTLs, ; whitespace DQUOTE, comma, semicolon, ; and backslash token = <token, defined in [RFC2616], Section 2.2> cookie-av = expires-av / max-age-av / domain-av / path-av / secure-av / httponly-av / extension-av expires-av = \"Expires=\" sane-cookie-date sane-cookie-date = <rfc1123-date, defined in [RFC2616], Section 3.3.1> max-age-av = \"Max-Age=\" non-zero-digit *DIGIT ; In practice, both expires-av and max-age-av ; are limited to dates representable by the ; user agent. non-zero-digit = %x31-39 ; digits 1 through 9 domain-av = \"Domain=\" domain-value domain-value = <subdomain> ; defined in [RFC1034], Section 3.5, as ; enhanced by [RFC1123], Section 2.1 path-av = \"Path=\" path-value path-value = <any CHAR except CTLs or \";\"> secure-av = \"Secure\" httponly-av = \"HttpOnly\" extension-av = <any CHAR except CTLs or \";\"> Note that some of the grammatical terms above reference documents that use different grammatical notations than this document (which uses ABNF from [RFC5234])."],
    text := "A field line the server generates, and every Set-Cookie line, is name, colon, one SP and the value with no whitespace after it; a quoted-string the server generates uses a quoted-pair only for DQUOTE and backslash." }

def respHopListed : Requirement :=
  { id := "HTTP-RESPONSE-HOP-FIELD-LISTED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.6.1" "When a field aside from Connection is used to supply control information for or about the current connection, the sender MUST list the corresponding field name within the Connection header field.",
       Quote.mk "RFC 9110" "7.8" "The following is an example response to the above hypothetical request: HTTP/1.1 101 Switching Protocols Connection: upgrade Upgrade: websocket [... data stream switches to websocket with an appropriate response (as defined by new protocol) to the \"GET /hello\" request ...] A sender of Upgrade MUST also send an \"Upgrade\" connection option in the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field."],
    text := "A response with a Keep-Alive, Upgrade or Proxy-Connection field lists that field's name in its Connection field." }

def respHopOnly : Requirement :=
  { id := "HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.6.1" "This includes but is not limited to: * Proxy-Connection (Appendix C.2.2 of [HTTP/1.1]) * Keep-Alive (Section 19.7.1 of [RFC2068]) * TE (Section 10.1.4) * Transfer-Encoding (Section 6.1 of [HTTP/1.1]) * Upgrade (Section 7.8) A sender MUST NOT send a connection option corresponding to a field that is intended for all recipients of the content."],
    text := "The Connection field of a response names no field meant for every recipient of the content, such as Content-Type, Content-Length, Date, Cache-Control or Set-Cookie." }

def resp405Allow : Requirement :=
  { id := "HTTP-RESPONSE-405-ALLOW", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "10.2.1" "An origin server MUST generate an Allow header field in a 405 (Method Not Allowed) response and MAY do so in any other response.",
       Quote.mk "RFC 9110" "15.5.6" "The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods."],
    text := "A 405 response the server writes itself carries an Allow field." }

def resp401Challenge : Requirement :=
  { id := "HTTP-RESPONSE-401-CHALLENGE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "11.6.1" "WWW-Authenticate = #challenge A server generating a 401 (Unauthorized) response MUST send a WWW-Authenticate header field containing at least one challenge.",
       Quote.mk "RFC 9110" "15.5.2" "The server generating a 401 response MUST send a WWW-Authenticate header field (Section 11.6.1) containing at least one challenge applicable to the target resource.",
       Quote.mk "RFC 1945" "9.4" "The response must include a WWW-Authenticate header field (Section 10.16) containing a challenge applicable to the requested resource.",
       Quote.mk "RFC 1945" "10.16" "The WWW-Authenticate response-header field must be included in 401 (unauthorized) response messages.",
       Quote.mk "RFC 1945" "11" "This response must include a WWW-Authenticate header field containing at least one challenge applicable to the requested resource. challenge = auth-scheme 1*SP realm *( \",\" auth-param ) realm = \"realm\" \"=\" realm-value realm-value = quoted-string The realm attribute (case-insensitive) is required for all authentication schemes which issue a challenge."],
    text := "A 401 response the server writes itself carries a WWW-Authenticate field matching 1#challenge (auth-scheme [ 1*SP ( token68 / #auth-param ) ])." }

def upgrade426 : Requirement :=
  { id := "HTTP-UPGRADE-426", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.8" "A server that sends a 426 (Upgrade Required) response MUST send an Upgrade header field to indicate the acceptable protocols, in order of descending preference.",
       Quote.mk "RFC 9110" "15.5.22" "The server MUST send an Upgrade header field in a 426 response to indicate the required protocol(s) (Section 7.8)."],
    text := "A 426 response the server writes itself carries an Upgrade field." }

def resp511 : Requirement :=
  { id := "HTTP-RESPONSE-511-NOT-GENERATED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 6585" "6" "The 511 status SHOULD NOT be generated by origin servers; it is intended for use by intercepting proxies that are interposed as a means of controlling access to the network."],
    text := "The server, an origin server, writes no 511 response of its own." }

def resp431Named : Requirement :=
  { id := "HTTP-RESPONSE-431-FIELD-NAMED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 6585" "5" "In the latter case, the response representation SHOULD specify which header field was too large."],
    text := "A 431 response the server writes when exactly one field line is longer than 8000 octets names that field in its content." }

def respRoleElements : Requirement :=
  { id := "HTTP-RESPONSE-ROLE-ELEMENTS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "2.2" "Within a given message, a sender MUST NOT generate protocol elements or syntax alternatives that are only allowed to be generated by participants in other roles (i.e., a role that the sender does not have for that message).",
       Quote.mk "RFC 9110" "10.2.4" "An origin server MAY generate a Server header field in its responses."],
    text := "The server adds no field that only a client, an intermediary or a cache generates (Host, Expect, TE, Authorization, Proxy-Authorization, Proxy-Authenticate, Proxy-Authentication-Info, Age, Cookie, Range, the If- fields, Via, Forwarded and the like) to a response, and generates no proxy or gateway status code (203, 407, 502, 504) of its own." }

def upgrade101Header : Requirement :=
  { id := "HTTP-UPGRADE-101-HEADER", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.8" "A server that sends a 101 (Switching Protocols) response MUST send an Upgrade header field to indicate the new protocol(s) to which the connection is being switched; if multiple protocol layers are being switched, the sender MUST list the protocols in layer-ascending order.",
       Quote.mk "RFC 9110" "15.2.2" "The server MUST generate an Upgrade header field in the response that indicates which protocol(s) will be in effect after this response."],
    text := "Every 101 (Switching Protocols) response carries an Upgrade field naming the protocol switched to." }

def upgradeOnlyOffered : Requirement :=
  { id := "HTTP-UPGRADE-ONLY-OFFERED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.8" "A server MUST NOT switch to a protocol that was not indicated by the client in the corresponding request's Upgrade header field.",
       Quote.mk "RFC 9110" "7.8" "A sender of Upgrade MUST also send an \"Upgrade\" connection option in the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field.",
       Quote.mk "RFC 9110" "7.6.1" "In contrast, a connection-specific field received without a corresponding connection option usually indicates that the field has been improperly forwarded by an intermediary and ought to be ignored by the recipient."],
    text := "The server populates rack.protocol and sends 101 only to switch to a protocol offered in a request's Upgrade field that is also listed in its Connection field (Connection: upgrade)." }

def upgradeExpectContinue : Requirement :=
  { id := "HTTP-UPGRADE-EXPECT-CONTINUE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.8" "If a server receives both an Upgrade and an Expect header field with the \"100-continue\" expectation (Section 10.1.1), the server MUST send a 100 (Continue) response before sending a 101 (Switching Protocols) response."],
    text := "When a request carries both Upgrade and Expect: 100-continue and the server answers 101, a 100 (Continue) response comes first." }

def websocketExtensions : Requirement :=
  { id := "HTTP-WEBSOCKET-EXTENSIONS-REQUESTED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 6455" "9" "A server MUST NOT respond with any extension not requested by the client.",
       Quote.mk "RFC 6455" "4.2.2" "Extensions not listed by the client MUST NOT be listed."],
    text := "A Sec-WebSocket-Extensions field the server adds names only extensions the request offered." }

def rackHeadersHidden : Requirement :=
  { id := "RACK-RESPONSE-RACK-HEADERS-HIDDEN", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Headers" "Special headers starting rack. are for communicating with the server, and must not be sent back to the client."],
    text := "No response carries a field whose name starts with rack.: those headers are for the server." }

def contentTypeNotAdded : Requirement :=
  { id := "RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED", category := .rack, level := .should,
    quotes :=
      [Quote.mk "RFC 3875" "6.3.1" "If it fails to do so, the server SHOULD NOT attempt to determine the correct content type."],
    text := "When the application returns content and no content-type header, the response carries no Content-Type: the server does not guess one." }

def respTrailerFields : Requirement :=
  { id := "HTTP-RESPONSE-TRAILER-FIELDS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "6.5.1" "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header field name's definition permits the field to be sent in trailers."],
    text := "The trailer section of a chunked response carries no field used for framing, routing, authentication, response control or content format, such as Content-Length, Transfer-Encoding, Host, Content-Type, Set-Cookie or Date." }

def respTrailerDeclared : Requirement :=
  { id := "HTTP-RESPONSE-TRAILER-DECLARED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "6.6.2" "A sender that intends to generate one or more trailer fields in a message SHOULD generate a Trailer header field in the header section of that message to indicate which fields might be present in the trailers."],
    text := "A chunked response that ends with trailer fields names each of them in a Trailer field of its header section." }

def resp304NoAddedMetadata : Requirement :=
  { id := "HTTP-RESPONSE-304-NO-ADDED-METADATA", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 1945" "9.3" "Header fields contained in the response should only include information which is relevant to cache managers or which may have changed independently of the entity's Last-Modified date."],
    text := "The server adds no representation metadata (Content-Type, Content-Encoding, Content-Language, Last-Modified) to a 304 response the application returned." }

def resp304ContentLength : Requirement :=
  { id := "HTTP-RESPONSE-CONTENT-LENGTH-304", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "8.6" "A server MAY send a Content-Length header field in a 304 (Not Modified) response to a conditional GET request (Section 15.4.5); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a 200 (OK) response to the same request."],
    text := "A 304 response carries no Content-Length, or one equal to the length of the body the application returned, which is the content a 200 would have carried." }

def resp304Fields : Requirement :=
  { id := "HTTP-RESPONSE-304-FIELDS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.4.5" "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request: * Content-Location, Date, ETag, and Vary * Cache-Control and Expires (see [CACHING]) Since the goal of a 304 response is to minimize information transfer when the recipient already has one or more cached representations, a sender SHOULD NOT generate representation metadata other than the above listed fields unless said metadata exists for the purpose of guiding cache updates (e.g., Last-Modified might be useful if the response does not have an ETag field)."],
    text := "A 304 response carries every Content-Location, Date, ETag, Vary, Cache-Control and Expires field the application returned, with the application's value." }

def headSameFields : Requirement :=
  { id := "HTTP-HEAD-SAME-FIELDS", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.2" "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET.",
       Quote.mk "RFC 9110" "9.3.2" "However, a server MAY omit header fields for which a value is determined only while generating the content.",
       Quote.mk "RFC 9112" "6.1" "Transfer-Encoding MAY be sent in a response to a HEAD request or in a 304 (Not Modified) response (Section 15.4.5 of [HTTP]) to a GET request, neither of which includes a message body, to indicate that the origin server would have applied a transfer coding to the message body if the request had been an unconditional GET.",
       Quote.mk "RFC 1945" "8.2" "The metainformation contained in the HTTP headers in response to a HEAD request should be identical to the information sent in response to a GET request."],
    text := "When a GET and then a HEAD for the same target reach an application that answers both alike, the HEAD response carries the same field names as the GET response, except those determined while generating content (Content-Length, Transfer-Encoding) and Date." }

def persistentConnections : Requirement :=
  { id := "HTTP-PERSISTENT-CONNECTIONS", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "9.3" "HTTP implementations SHOULD support persistent connections.",
       Quote.mk "RFC 9112" "9.5" "A server SHOULD sustain persistent connections, when possible, and allow the underlying transport's flow-control mechanisms to resolve temporary overloads rather than terminate connections with the expectation that clients will retry."],
    text := "The server keeps a connection open after a response when nothing asks it to close: when the client has sent a further request on the connection, the server answers it rather than closing first. Closing instead is permitted, as RFC 9112 lets a connection close at any time, but goes against the recommendation." }

def nonPersistentClose : Requirement :=
  { id := "HTTP-NON-PERSISTENT-CLOSE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.3" "A server that does not support persistent connections MUST send the \"close\" connection option in every response message that does not have a 1xx (Informational) status code."],
    text := "A server known to lack support for persistent connections sends the close connection option in every non-1xx response." }

def closeAnnounced : Requirement :=
  { id := "HTTP-CLOSE-ANNOUNCED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "10.1.1" "* A server that responds with a final status code before reading the entire request content SHOULD indicate whether it intends to close the connection (e.g., see Section 9.6 of [HTTP/1.1]) or continue reading the request content.",
       Quote.mk "RFC 9112" "9.6" "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the \"close\" connection option when it intends to close a connection."],
    text := "When the server closes the connection after a response, leaving a further request the client sent unanswered, that response carries the close connection option." }

def closeAfterCloseSent : Requirement :=
  { id := "HTTP-CLOSE-AFTER-CLOSE-SENT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "9.6" "A server that sends a \"close\" connection option MUST initiate closure of the connection (see below) after it sends the response containing the \"close\" connection option."],
    text := "After a response that carries the close connection option, the server closes the connection and sends nothing more on it." }

def clientCloseHonored : Requirement :=
  { id := "HTTP-CLIENT-CLOSE-HONORED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "9.5" "Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed."],
    text := "When the client closes its side of the connection after its last request, the server closes the connection once it has answered." }

def lingeringClose : Requirement :=
  { id := "HTTP-LINGERING-CLOSE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 1945" "9.4" "Note: If the client is sending data, server implementations on TCP should be careful to ensure that the client acknowledges receipt of the packet(s) containing the response prior to closing the input connection."],
    text := "When the server closes a connection on which the client sent octets it did not read, it closes in stages so that the connection is not reset: a reset can make the client lose the response." }

def expectContinue : Requirement :=
  { id := "HTTP-EXPECT-CONTINUE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "10.1.1" "* A server MAY omit sending a 100 (Continue) response if it has already received some or all of the content for the corresponding request, or if the framing indicates that there is no content.",
       Quote.mk "RFC 9110" "10.1.1" "* A server that sends a 100 (Continue) response MUST ultimately send a final status code, once it receives and processes the request content, unless the connection is closed prematurely.",
       Quote.mk "RFC 9110" "10.1.1" "Upon receiving an HTTP/1.1 (or later) request that has a method, target URI, and complete header section that contains a 100-continue expectation and an indication that request content will follow, an origin server MUST send either: * an immediate response with a final status code, if that status can be determined by examining just the method, target URI, and header fields, or * an immediate 100 (Continue) response to encourage the client to send the request content.",
       Quote.mk "RFC 9110" "10.1.1" "The origin server MUST NOT wait for the content before sending the 100 (Continue) response."],
    text := "When an HTTP/1.1 request with Expect: 100-continue announces content and the client holds the content back after the head, the server answers without waiting for it: with 100 (Continue), or with a final response. After a 100, a final response follows once the content has been sent." }

def emptyAuthority : Requirement :=
  { id := "HTTP-EMPTY-AUTHORITY", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "3.3" "If there is no Host header field or if its field value is empty or invalid, the target URI's authority component is empty.",
       Quote.mk "RFC 9112" "3.3" "If the target URI's authority component is empty and its URI scheme requires a non-empty authority (as is the case for \"http\" and \"https\"), the server can reject the request or determine whether a configured default applies that is consistent with the incoming connection's context."],
    text := "A request whose target URI has an empty authority, because its Host field is empty or, for an HTTP/1.0 request whose target carries no authority, absent, may be refused with a 4xx status, or delivered with a default the server configures." }

def uriNormalization : Requirement :=
  { id := "HTTP-URI-NORMALIZATION", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "4.2.3" "For example, the following three URIs are equivalent: http://example.com:80/~smith/home.html http://EXAMPLE.com/%7Esmith/home.html http://EXAMPLE.com:/%7esmith/home.html Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource, and any HTTP component MAY perform normalization.",
       Quote.mk "RFC 3986" "6.2.2" "Implementations may use logic based on the definitions provided by this specification to reduce the probability of false negatives.",
       Quote.mk "RFC 3986" "6.2.2.1" "For all URIs, the hexadecimal digits within a percent-encoding triplet (e.g., \"%3a\" versus \"%3A\") are case-insensitive and therefore should be normalized to use uppercase letters for the digits A-F. When a URI uses components of the generic syntax, the component syntax equivalence rules always apply; namely, that the scheme and host are case-insensitive and therefore should be normalized to lowercase.",
       Quote.mk "RFC 3986" "6.2.2.2" "These URIs should be normalized by decoding any percent-encoded octet that corresponds to an unreserved character, as described in Section 2.3.",
       Quote.mk "RFC 3986" "6.2.2.3" "URI normalizers should remove dot-segments by applying the remove_dot_segments algorithm to the path, as described in Section 5.2.4.",
       Quote.mk "RFC 3986" "6.2.3" "Likewise, an explicit \":port\", for which the port is empty or the default for the scheme, is equivalent to one where the port and its \":\" delimiter are elided and thus should be removed by scheme-based normalization.",
       Quote.mk "RFC 3986" "3.2.2" "Although host is case-insensitive, producers and normalizers should use lowercase for registered names and hexadecimal addresses for the sake of uniformity, while only using uppercase letters for percent-encodings.",
       Quote.mk "RFC 3986" "3.2.3" "URI producers and normalizers should omit the port component and its \":\" delimiter if port is empty or if its value would be the same as that of the scheme's default."],
    text := "A server may normalize the request-target before it delivers it, as RFC 3986 section 6.2.2 describes: PATH_INFO and QUERY_STRING may hold the target with percent-encoded hexadecimal digits in uppercase and percent-encoded unreserved characters decoded, PATH_INFO also with its dot-segments removed, and HTTP_HOST for an absolute-form target may hold the host in lowercase without an empty or default port." }

def setCookieNotFolded : Requirement :=
  { id := "HTTP-SET-COOKIE-NOT-FOLDED", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 6265" "3" "Origin servers SHOULD NOT fold multiple Set-Cookie header fields into a single header field."],
    text := "When the application returns several Set-Cookie values, the response carries one Set-Cookie field line for each: the server does not fold them into one." }

def websocketSubprotocol : Requirement :=
  { id := "HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 6455" "4.2.2" "The absence of such a field is equivalent to the null value (meaning that if the server does not wish to agree to one of the suggested subprotocols, it MUST NOT send back a |Sec-WebSocket-Protocol| header field in its response)."],
    text := "The server adds no Sec-WebSocket-Protocol field the application did not return: choosing a subprotocol is the application's." }

def bodyClosed : Requirement :=
  { id := "RACK-BODY-CLOSED", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "The Body must either be consumed or returned.",
       Quote.mk "Rack SPEC" "The Body" "Then, if the Body responds to close, it must be called to release any resources associated with the generation of the body.",
       Quote.mk "Rack SPEC" "The Body" "In other words, close must always be called at least once; typically after the web server has sent the response to the client, but also in cases where the Rack application makes internal/virtual requests and discards the response."],
    text := "When the application returns a body that responds to close, the server calls close on it once it is done with the body. The probe's Enumerable and Streaming bodies report the calls they receive." }

def streamingBodyNoClose : Requirement :=
  { id := "RACK-STREAMING-BODY-NO-CLOSE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "The Body is typically an Array of String values, an enumerable that yields String values, a Proc, or an IO-like object.",
       Quote.mk "Rack SPEC" "The Body" "Then, if the Body responds to close, it must be called to release any resources associated with the generation of the body."],
    text := "A Streaming Body need not respond to close, as a Proc does not: the server calls close only on a body that responds to it." }

def bodyEachOnce : Requirement :=
  { id := "RACK-BODY-EACH-ONCE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Enumerable Body" "The Enumerable Body must respond to each, which must only be called once, must not be called after being closed, and must only yield String values."],
    text := "The server calls each on an Enumerable Body at most once, and not after close: once then close when sending content, or close alone when the response carries no content (such as HEAD)." }

def bodyEachPreferred : Requirement :=
  { id := "RACK-BODY-EACH-PREFERRED", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "A Body that responds to both each and call must be treated as an Enumerable Body, not a Streaming Body.",
       Quote.mk "Rack SPEC" "The Body" "If it responds to each, you must call each and not call."],
    text := "A body that responds to both each and call is treated as an Enumerable Body: the server calls each and never call." }

def bodyNotConsumedAfterClose : Requirement :=
  { id := "RACK-BODY-NOT-CONSUMED-AFTER-CLOSE", category := .rack, level := .should,
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "After calling close, the Body is considered closed and should not be consumed again."],
    text := "After the server calls close on a body it calls neither each nor call on it." }

def streamingBodyCall : Requirement :=
  { id := "RACK-STREAMING-BODY-CALL", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Streaming Body" "The Streaming Body must respond to call, which must only be called once, must not be called after being closed, and accept a stream argument."],
    text := "The server calls a Streaming Body's call once, with one argument, the stream, and not after close." }

def streamingBodyStream : Requirement :=
  { id := "RACK-STREAMING-BODY-STREAM", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Streaming Body" "The stream argument must respond to: read, write, <<, flush, close, close_read, close_write, and +closed?+.",
       Quote.mk "Rack SPEC" "Streaming Body" "Servers may simply pass on real IO objects to the Streaming Body."],
    text := "The stream a server passes to a Streaming Body responds to read, write, <<, flush, close, close_read, close_write and closed?." }

def streamingBodyWrite : Requirement :=
  { id := "RACK-STREAMING-BODY-WRITE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Streaming Body" "The semantics of these IO methods must be a best effort match to those of a normal Ruby IO or Socket object, using standard arguments and raising standard exceptions."],
    text := "The octets a Streaming Body writes to the stream reach the client, in order, as the content of the response, framed for that response." }

def fullHijack : Requirement :=
  { id := "RACK-FULL-HIJACK", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Full Hijack" "If rack.hijack is present in env, it must respond to call and return an IO object which can be used to read and write to the underlying connection using HTTP/1 semantics and formatting."],
    text := "When the environment offers rack.hijack and the application calls it, the call returns an IO on the client's connection: the octets the application writes to it are exactly what the client receives, and the server writes nothing of its own on that connection afterwards." }

def fullHijackRead : Requirement :=
  { id := "RACK-FULL-HIJACK-READ", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Full Hijack" "If rack.hijack is present in env, it must respond to call and return an IO object which can be used to read and write to the underlying connection using HTTP/1 semantics and formatting."],
    text := "The IO a full hijack returns reads from the client's connection: the application receives the octets the client sends after the hijack." }

def partialHijack : Requirement :=
  { id := "RACK-PARTIAL-HIJACK", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Partial Hijack" "After the response status and headers have been sent, this hijack callback will be called with a stream argument which follows the same interface as outlined in \"Streaming Body\". Servers must ignore the body part of the response tuple when the rack.hijack response header is present."],
    text := "When the environment offers hijacking and the application returns a rack.hijack response header with a body, the server sends the status and headers, then hands a stream responding to read, write, <<, flush, close, close_read, close_write and closed? to the callable and ignores the body without invoking each on it: the client receives what the callable writes, not the body." }

def partialHijackBidirectional : Requirement :=
  { id := "RACK-PARTIAL-HIJACK-BIDIRECTIONAL", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Partial Hijack" "Partial hijack is used for bi-directional streaming of the request and response body.",
       Quote.mk "Rack SPEC" "Partial Hijack" "It is intended to be used when applications need bi-directional streaming."],
    text := "The stream a partial hijack hands to the callable carries octets both ways: the callable reads what the client sends after the response head, and the client receives what the callable writes back." }

def responseFinished : Requirement :=
  { id := "RACK-RESPONSE-FINISHED", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.response_finished" "The callables are called with environment, status, headers, error arguments and should not raise any exceptions."],
    text := "When the environment has rack.response_finished, each callable the application appends to it is called once after the response, with four arguments: the environment, the status, the headers, and nil for the error on success." }

def responseFinishedOrder : Requirement :=
  { id := "RACK-RESPONSE-FINISHED-ORDER", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.response_finished" "The callables will be called in reverse order."],
    text := "When more than one callable is appended to rack.response_finished, the server calls them in reverse (last-in, first-out) order." }

def responseFinishedError : Requirement :=
  { id := "RACK-RESPONSE-FINISHED-ERROR", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "rack.response_finished" "The callables would typically be called after sending the response to the client, but it could also be called if an error occurs while generating the response or sending the response (in that case, the error argument will be a kind of Exception)."],
    text := "When the application raises an exception after appending callables to rack.response_finished, the server responds with a 5xx status and still calls the callables in reverse order with four arguments, passing an Exception as the error argument." }

def earlyHintsPayload : Requirement :=
  { id := "RACK-EARLY-HINTS-PAYLOAD", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "Early Hints" "The application or any middleware may call the rack.early_hints with an object which would be valid as the headers of a Rack response.",
       Quote.mk "Rack SPEC" "rack.early_hints" "If present, an object responding to call that is used to send early hints.",
       Quote.mk "RFC 8297" "2" "The 103 (Early Hints) informational status code indicates to the client that the server is likely to send a final response with the header fields included in the informational response."],
    text := "When the application calls rack.early_hints and the server sends one or more 103 (Early Hints) interim responses, those 103 responses carry the hinted header fields." }

def inputRead : Requirement :=
  { id := "RACK-INPUT-READ", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "read behaves like IO#read. Its signature is read([length, [buffer]]).",
       Quote.mk "Rack SPEC" "The Input Stream" "If length is given and not nil, then this method reads at most length bytes from the input stream.",
       Quote.mk "Rack SPEC" "The Input Stream" "If buffer is given, then the read data will be placed into buffer instead of a newly created String."],
    text := "rack.input.read(length) returns a String of at most length bytes in ASCII-8BIT encoding, and rack.input.read(length, buffer) writes at most length bytes into buffer and returns the same buffer object in ASCII-8BIT encoding." }

def inputGets : Requirement :=
  { id := "RACK-INPUT-GETS", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "gets must be called without arguments and return a String, or nil on EOF (end-of-file)."],
    text := "Calling rack.input.gets repeatedly without arguments reads the request body line by line as String values and returns nil at end of file." }

def inputEach : Requirement :=
  { id := "RACK-INPUT-EACH", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "each must be called without arguments and only yield String values."],
    text := "Calling rack.input.each without arguments yields only String values whose concatenation equals the request body." }

def inputClose : Requirement :=
  { id := "RACK-INPUT-CLOSE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Input Stream" "close can be called on the input stream to indicate that any remaining input is not needed."],
    text := "Calling rack.input.close succeeds without raising an error." }

def errorsWritable : Requirement :=
  { id := "RACK-ERRORS-WRITABLE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Error Stream" "puts must be called with a single argument that responds to to_s.",
       Quote.mk "Rack SPEC" "The Error Stream" "write must be called with a single argument that is a String.",
       Quote.mk "Rack SPEC" "The Error Stream" "flush must be called without arguments and must be called in order to make the error appear for sure."],
    text := "Calling puts, write, and flush on rack.errors succeeds without raising an error." }

def bodyToPath : Requirement :=
  { id := "RACK-BODY-TO-PATH", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Body" "If the Body responds to to_path, it must return either nil or a String. If a String is returned, it must be a path for the local file system whose contents are identical to that produced by calling each; this may be used by the server as an alternative, possibly more efficient way to transport the response. The to_path method does not consume the body."],
    text := "When the application returns a body responding to each, close, and to_path, the server delivers the exact file contents (via to_path or each) and still calls close on the body." }

def responseArrayHeaders : Requirement :=
  { id := "RACK-RESPONSE-ARRAY-HEADERS", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Headers" "Header values must be either a String, or an Array of String values, such that each String must not contain NUL (\\0), CR (\\r), or LF (\\n).",
       Quote.mk "RFC 9110" "5.3" "A recipient MAY combine multiple field lines within a field section that have the same field name into one field line, without changing the semantics of the message, by appending each subsequent field line value to the initial field line value in order, separated by a comma (\",\") and optional whitespace (OWS, defined in Section 5.6.3)."],
    text := "When the application returns an Array of String values for a response header other than Set-Cookie, the server delivers every value, either as multiple field lines or comma-joined." }

def protocolUpgrade : Requirement :=
  { id := "RACK-RESPONSE-PROTOCOL-UPGRADE", category := .rack, level := .should,
    quotes :=
      [Quote.mk "Rack SPEC" "The rack.protocol Header" "Setting this value informs the server that it should perform a connection upgrade."],
    text := "When the environment offers a protocol in rack.protocol and the application returns a rack.protocol header naming it, the server switches: it answers 101 (Switching Protocols) with an Upgrade field naming the protocol. Answering with the application's own status instead goes against the recommendation." }

def preconditionFields : Requirement :=
  { id := "HTTP-PRECONDITION-FIELDS-DELIVERED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "13.1.1" "When an origin server receives a request that selects a representation and that request includes an If-Match header field, the origin server MUST evaluate the If-Match condition per Section 13.2 prior to performing the method.",
       Quote.mk "RFC 9110" "13.1.2" "When an origin server receives a request that selects a representation and that request includes an If-None-Match header field, the origin server MUST evaluate the If-None-Match condition per Section 13.2 prior to performing the method.",
       Quote.mk "RFC 9110" "13.1.4" "When an origin server receives a request that selects a representation and that request includes an If-Unmodified-Since header field without an If-Match header field, the origin server MUST evaluate the If-Unmodified-Since condition per Section 13.2 prior to performing the method.",
       Quote.mk "RFC 9110" "13.1.5" "A server that receives an If-Range header field on a Range request MUST evaluate the condition per Section 13.2 prior to performing the method."],
    text := "A delivered request that carries If-Match, If-None-Match, If-Unmodified-Since or If-Range has HTTP_IF_MATCH, HTTP_IF_NONE_MATCH, HTTP_IF_UNMODIFIED_SINCE or HTTP_IF_RANGE in its environment. Under Rack the application is the part of the origin server that evaluates the condition, so the server must not drop the field; the value it holds is held to RACK-ENV-HTTP-FIELDS like any other field's." }

def respTeNegotiated : Requirement :=
  { id := "HTTP-RESPONSE-TE-NEGOTIATED", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "10.1.4" "TE is also used within HTTP/1.1 to advise servers about which transfer codings the client is able to accept in a response. As of publication, only HTTP/1.1 uses transfer codings (see Section 7 of [HTTP/1.1]).",
       Quote.mk "RFC 9112" "7.4" "The TE field (Section 10.1.4 of [HTTP]) is used in HTTP/1.1 to indicate what transfer codings, besides chunked, the client is willing to accept in the response and whether the client is willing to preserve trailer fields in a chunked transfer coding.",
       Quote.mk "RFC 9112" "7.4" "If the TE field value is empty or if no TE field is present, the only acceptable transfer coding is chunked. A message with no transfer coding is always acceptable.",
       Quote.mk "RFC 9112" "7.4" "When multiple transfer codings are acceptable, the client MAY rank the codings by preference using a case-insensitive \"q\" parameter (similar to the qvalues used in content negotiation fields; see Section 12.4.2 of [HTTP]). The rank value is a real number in the range 0 through 1, where 0.001 is the least preferred and 1 is the most preferred; a value of 0 means \"not acceptable\"."],
    text := "A response applies a transfer coding other than chunked only if the request's TE field advertised that coding with a non-zero weight." }

def resp206ContentRange : Requirement :=
  { id := "HTTP-RESPONSE-206-CONTENT-RANGE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.3.7.1" "If a single part is being transferred, the server generating the 206 response MUST generate a Content-Range header field, describing what range of the selected representation is enclosed, and a content consisting of the range.",
       Quote.mk "RFC 9110" "15.3.7.2" "If multiple parts are being transferred, the server generating the 206 response MUST generate \"multipart/byteranges\" content, as defined in Section 14.6, and a Content-Type header field containing the \"multipart/byteranges\" media type and its required boundary parameter. To avoid confusion with single-part responses, a server MUST NOT generate a Content-Range header field in the HTTP header section of a multiple part response (this field will be sent in each part instead)."],
    text := "A 206 (Partial Content) response carries either a Content-Range header field (single part) or Content-Type: multipart/byteranges (multiple parts), and never both in its header section." }

def resp206Fields : Requirement :=
  { id := "HTTP-RESPONSE-206-FIELDS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.3.7" "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary.",
       Quote.mk "RFC 9110" "15.3.7" "Otherwise, a sender MUST generate all of the representation header fields that would have been sent in a 200 (OK) response to the same request."],
    text := "A 206 (Partial Content) response carries the application's fields and, after a 200 to a GET for the same target on the connection, repeats its Date, Cache-Control, ETag, Expires, Content-Location and Vary fields, and (when the request has no If-Range header) its representation header fields (Content-Type, Content-Encoding, Content-Language, Last-Modified)." }

def resp206IfRange : Requirement :=
  { id := "HTTP-RESPONSE-206-IF-RANGE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.3.7" "A sender that generates a 206 response to a request with an If-Range header field SHOULD NOT generate other representation header fields beyond those required because the client already has a prior response containing those header fields."],
    text := "When answering a request with an If-Range header field with 206 (Partial Content), the server adds no representation header fields (Content-Type unless multipart/byteranges, Content-Encoding, Content-Language, Last-Modified) beyond those required." }

def resp416ContentRange : Requirement :=
  { id := "HTTP-RESPONSE-416-CONTENT-RANGE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.5.17" "A server that generates a 416 response to a byte-range request SHOULD generate a Content-Range header field specifying the current length of the selected representation (Section 14.4).",
       Quote.mk "RFC 9110" "14.4" "A server generating a 416 (Range Not Satisfiable) response to a byte-range request SHOULD send a Content-Range header field with an unsatisfied-range value, as in the following example: Content-Range: bytes */1234"],
    text := "A 416 (Range Not Satisfiable) response to a byte-range request carries a Content-Range field with an unsatisfied-range value (bytes */complete-length)." }

def resp301Location : Requirement :=
  { id := "HTTP-RESPONSE-301-LOCATION", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.4.2" "The server SHOULD generate a Location header field in the response containing a preferred URI reference for the new permanent URI."],
    text := "A 301 (Moved Permanently) response the server writes itself carries a Location header field containing a valid URI-reference." }

def traceLoopback : Requirement :=
  { id := "HTTP-TRACE-LOOPBACK", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.8" "The final recipient of the request SHOULD reflect the message received, excluding some fields described below, back to the client as the content of a 200 (OK) response. The \"message/http\" format (Section 10.1 of [HTTP/1.1]) is one way to do so.",
       Quote.mk "RFC 9110" "9.3.8" "The final recipient of the request SHOULD exclude any request fields that are likely to contain sensitive data when that recipient generates the response content.",
       Quote.mk "RFC 9110" "9.3.8" "A client MUST NOT send content in a TRACE request."],
    text := "A TRACE request without content may be answered by the server itself with 200 (OK), delivered to the application, or refused; a TRACE request with content may be rejected with 400 (Bad Request). When the server answers TRACE itself with 200, the response should use Content-Type: message/http, send no Set-Cookie, and exclude sensitive request fields such as Authorization, Proxy-Authorization and Cookie from its content." }

def resp408Close : Requirement :=
  { id := "HTTP-RESPONSE-408-CLOSE", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "15.5.9" "The 408 (Request Timeout) status code indicates that the server did not receive a complete request message within the time that it was prepared to wait.",
       Quote.mk "RFC 9110" "15.5.9" "If the client has an outstanding request in transit, it MAY repeat that request. If the current connection is not usable (e.g., as it would be in HTTP/1.1 because request delimitation is lost), a new connection will be used.",
       Quote.mk "RFC 9112" "8" "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection.",
       Quote.mk "RFC 9112" "9.6" "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the \"close\" connection option when it intends to close a connection."],
    text := "A 408 (Request Timeout) response the server writes itself carries the close connection option and closes the connection." }

def rfc3875ServerPort : Requirement :=
  { id := "RACK-RFC3875-SERVER-PORT", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 3875" "4.1.15" "The SERVER_PORT variable MUST be set to the TCP/IP port number on which this request is received from the client. This value is used in the port part of the Script-URI.",
       Quote.mk "RFC 3875" "4.1.15" "Note that this variable MUST be set, even if the port is the default port for the scheme and could otherwise be omitted from a URI.",
       Quote.mk "Rack SPEC" "SERVER_PORT" "The port the server is running on, if the server is running on a non-standard port. It must consist of digits only."],
    text := "On a non-standard listening port, SERVER_PORT is set and matches the server's listening port when the request authority does not specify a port." }

def versionSyntax : Requirement :=
  { id := "HTTP-VERSION-SYNTAX", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "2.3" "The version of an HTTP/1.x message is indicated by an HTTP-version field in the start-line. HTTP-version is case-sensitive.",
       Quote.mk "RFC 9112" "2.3" "HTTP-version  = HTTP-name \"/\" DIGIT \".\" DIGIT HTTP-name     = %s\"HTTP\""],
    text := "A request line whose HTTP-version does not match HTTP/DIGIT.DIGIT (case-sensitive, single digits for major and minor) is not delivered to the application; 400 is recommended." }

def compressionCodingParams : Requirement :=
  { id := "HTTP-COMPRESSION-CODING-PARAMS", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "7.2" "The compression codings do not define any parameters. The presence of parameters with any of these compression codings SHOULD be treated as an error."],
    text := "Parameters on a compression transfer coding (compress, x-compress, deflate, gzip, x-gzip) are treated as an error in a request and never generated in a response." }

def misdirectedHttps : Requirement :=
  { id := "HTTP-MISDIRECTED-HTTPS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.4" "Unless the connection is from a trusted gateway, an origin server MUST reject a request if any scheme-specific requirements for the target URI are not met. In particular, a request for an \"https\" resource MUST be rejected unless it has been received over a connection that has been secured via a certificate valid for that target URI's origin, as defined by Section 4.2.2.",
       Quote.mk "RFC 9110" "7.4" "The 421 (Misdirected Request) status code in a response indicates that the origin server has rejected the request because it appears to have been misdirected (Section 15.5.20).",
       Quote.mk "RFC 9110" "15.5.20" "An origin server (or gateway acting on behalf of the origin server) sends 421 to reject a target URI that does not match an origin for which the server has been configured (Section 4.3.1) or does not match the connection context over which the request was received (Section 7.4)."],
    text := "A request with an https target URI over an unsecured TCP connection is rejected as misdirected (4xx, such as 421), or delivered when the server operates behind a trusted gateway." }

def respOptionsAllow : Requirement :=
  { id := "HTTP-RESPONSE-OPTIONS-ALLOW", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.7" "A server generating a successful response to OPTIONS SHOULD send any header that might indicate optional features implemented by the server and applicable to the target resource (e.g., Allow), including potential extensions not defined by this specification."],
    text := "A 2xx response to OPTIONS that the server writes itself carries a header indicating implemented features, such as Allow." }

def resp206Multipart : Requirement :=
  { id := "HTTP-RESPONSE-206-MULTIPART", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.3.7.2" "If multiple parts are being transferred, the server generating the 206 response MUST generate \"multipart/byteranges\" content, as defined in Section 14.6, and a Content-Type header field containing the \"multipart/byteranges\" media type and its required boundary parameter.",
       Quote.mk "RFC 9110" "15.3.7.2" "A server MUST NOT generate a multipart response to a request for a single range, since a client that does not request multiple parts might not support multipart responses."],
    text := "A multipart/byteranges 206 (Partial Content) response carries a non-empty boundary parameter in Content-Type and is not generated in response to a single-range request." }

def http10BodyCl : Requirement :=
  { id := "HTTP-1.0-BODY-CONTENT-LENGTH", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 1945" "7.2.2" "If a request contains an entity body and Content-Length is not specified, and the server does not recognize or cannot calculate the length from other fields, then the server should send a 400 (bad request) response."],
    text := "An HTTP/1.0 request carrying entity-body octets without Content-Length is answered with 400 (or 411) and closed; delivering it with an empty body is permitted but goes against the recommendation." }

def http10PostCl : Requirement :=
  { id := "HTTP-1.0-POST-CONTENT-LENGTH", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 1945" "8.3" "A valid Content-Length is required on all HTTP/1.0 POST requests. An HTTP/1.0 server should respond with a 400 (bad request) message if it cannot determine the length of the request message's content."],
    text := "An HTTP/1.0 POST request without Content-Length carrying entity-body octets is answered with 400 (or 411) and closed; delivering it with an empty body is permitted but goes against the recommendation. When no body octets follow the headers, both delivering an empty body and refusing with 400 (or 411) are permitted." }

def responseStatusInteger : Requirement :=
  { id := "RACK-RESPONSE-STATUS-INTEGER", category := .rack, level := .must,
    quotes :=
      [Quote.mk "Rack SPEC" "The Status" "This is an HTTP status. It must be an Integer greater than or equal to 100."],
    text := "When the application returns a status below 100, the server does not write it as a status line and answers with a 5xx status instead." }

def rfc3875MetaVarCase : Requirement :=
  { id := "RACK-RFC3875-META-VAR-CASE", category := .rack, level := .must,
    quotes :=
      [Quote.mk "RFC 3875" "4.1" "Meta-variables are identified by case-insensitive names; there cannot be two different variables whose names differ in case only.",
       Quote.mk "RFC 3875" "4.1" "Meta-variable values MUST be considered case-sensitive except as noted otherwise."],
    text := "The Rack environment contains no two CGI meta-variables whose names differ only in case, and meta-variable values preserve their exact case." }

def originFormSyntax : Requirement :=
  { id := "HTTP-ORIGIN-FORM-SYNTAX", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9112" "3.2.1" "The most common form of request-target is the \"origin-form\".",
       Quote.mk "RFC 9112" "3.2.1" "origin-form    = absolute-path [ \"?\" query ]",
       Quote.mk "RFC 9112" "3.2" "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded."],
    text := "A server should answer a malformed origin-form target with 400 or redirect with 301 and a properly encoded target." }

def authorityFormSyntax : Requirement :=
  { id := "HTTP-AUTHORITY-FORM-SYNTAX", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9112" "3.2.3" "The \"authority-form\" of request-target is only used for CONNECT requests (Section 9.3.6 of [HTTP]).",
       Quote.mk "RFC 9112" "3.2.3" "authority-form = uri-host \":\" port"],
    text := "A CONNECT request whose target is not in authority-form (uri-host \":\" port) is not delivered to the application." }

def fieldCommentsSyntax : Requirement :=
  { id := "HTTP-FIELD-COMMENTS-SYNTAX", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "5.6.5" "Comments are only allowed in fields containing \"comment\" as part of their field value definition.",
       Quote.mk "RFC 9110" "5.6.5" "comment        = \"(\" *( ctext / quoted-pair / comment ) \")\""],
    text := "Server-generated fields that permit comments (such as Server) use valid balanced comment syntax, and server-generated token/list fields whose grammar excludes comments do not contain comments." }

def methodSpecificTargetForms : Requirement :=
  { id := "HTTP-METHOD-SPECIFIC-TARGET-FORMS", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "7.1" "These forms MUST NOT be used with other methods."],
    text := "A request using authority-form with a method other than CONNECT, or asterisk-form with a method other than OPTIONS, is not delivered to the application." }

def getContentFraming : Requirement :=
  { id := "HTTP-GET-CONTENT-FRAMING", category := .http, level := .should,
    quotes :=
      [Quote.mk "RFC 9110" "9.3.1" "Although request message framing is independent of the method used, content received in a GET request has no generally defined semantics, cannot alter the meaning or target of the request, and might lead some implementations to reject the request and close the connection because of its potential as a request smuggling attack (Section 11.2 of [HTTP/1.1])."],
    text := "A GET request carrying framed content is either delivered with its framed body intact, or rejected and the connection closed." }

def respStatusRange : Requirement :=
  { id := "HTTP-RESPONSE-STATUS-RANGE", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15" "All valid status codes are within the range of 100 to 599, inclusive.",
       Quote.mk "RFC 9110" "15" "Values outside the range 100..599 are invalid.",
       Quote.mk "RFC 9110" "15" "A single request can have multiple associated responses: zero or more \"interim\" (non-final) responses with status codes in the \"informational\" (1xx) range, followed by exactly one \"final\" response with a status code in one of the other ranges."],
    text := "Every response status code written by the server is within 100..599, and any interim 1xx responses are followed by a final response." }

def resp500Fallback : Requirement :=
  { id := "HTTP-RESPONSE-500-FALLBACK", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 9110" "15.6.1" "The 500 (Internal Server Error) status code indicates that the server encountered an unexpected condition that prevented it from fulfilling the request."],
    text := "When the application raises an unhandled exception before a response is sent, the server answers with a 5xx (500 Internal Server Error) response." }

def http10FullMessageFormat : Requirement :=
  { id := "HTTP-1.0-FULL-MESSAGE-FORMAT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 1945" "4.1" "The entity body is separated from the headers by a null line (i.e., a line with nothing preceding the CRLF).",
       Quote.mk "RFC 1945" "4.1" "Full-Request   = Request-Line             ; Section 5.1"],
    text := "An HTTP/1.0 full response separates its header section from the entity body with a null CRLF line." }

def http10RequestUriOrigin : Requirement :=
  { id := "HTTP-1.0-REQUEST-URI-ORIGIN", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 1945" "5.1.2" "The absoluteURI form is only allowed when the request is being made to a proxy.",
       Quote.mk "RFC 1945" "5.1.2" "Request-URI    = absoluteURI | abs_path"],
    text := "An HTTP/1.0 request whose Request-URI is neither abs_path nor absoluteURI is rejected, and an HTTP/1.0 origin server may reject an absoluteURI Request-URI." }

def http10StatusLineFormat : Requirement :=
  { id := "HTTP-1.0-STATUS-LINE-FORMAT", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 1945" "6.1" "No CR or LF is allowed except in the final CRLF sequence.",
       Quote.mk "RFC 1945" "6.1" "Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF"],
    text := "The status line of a response to an HTTP/1.0 request matches HTTP-Version SP Status-Code SP Reason-Phrase CRLF with no embedded CR or LF." }

def http10StatusCodeClasses : Requirement :=
  { id := "HTTP-1.0-STATUS-CODE-CLASSES", category := .http, level := .must,
    quotes :=
      [Quote.mk "RFC 1945" "6.1.1" "The Status-Code element is a 3-digit integer result code of the attempt to understand and satisfy the request."],
    text := "The Status-Code of a response to an HTTP/1.0 request is a valid 3-digit integer in the valid 1xx through 5xx status-code classes." }

/-- Every requirement the oracle can cite. -/
def all : List Requirement :=
  [fieldWsBeforeColon,
   hostMissing,
   hostDuplicate,
   contentLengthInvalid,
   lineTerminator,
   leadingEmptyLine,
   requestLineWhitespace,
   whitespaceBeforeFields,
   obsFold,
   fieldValueNul,
   fieldValueControl,
   targetInvalid,
   targetAbsolute,
   versionMajor,
   versionMinor,
   expectUnknown,
   contentLengthRepeated,
   teAndCl,
   teHttp10,
   teNotChunked,
   teUnknown,
   envRequestMethod,
   envScriptName,
   envPathInfo,
   envQueryString,
   envServerProtocol,
   envHttpFields,
   envContentFields,
   envNoHttpContent,
   envHttpCorrespondence,
   invokeOnce,
   responseDelivered,
   methodUnrecognized,
   optionsAsterisk,
   singletonRepeated,
   inputBody,
   requestLineSyntax,
   targetControl,
   fieldLineSyntax,
   incompleteHead,
   fieldNameUnderscore,
   bodyIncomplete,
   chunkedMalformed,
   chunkSizeOverflow,
   chunkExtIgnored,
   trailerNotMerged,
   contentLengthOverflow,
   hostInvalid,
   hostIpv6ZoneId,
   connectionClose,
   connectionCloseAnnounced,
   http10Close,
   http10KeepAliveLength,
   teCloseAfter,
   framingErrorClose,
   pipelineOrder,
   readBodyOrClose,
   headNoContent,
   headContentLength,
   noContentStatus,
   noInterimTo10,
   noChunkedTo10,
   responseVersion,
   fieldsTooLarge,
   targetTooLong,
   sizeLimits,
   malformedClose,
   octetParsing,
   envHash,
   urlScheme,
   urlSchemeLastHop,
   serverName,
   serverPort,
   cgiBinary,
   inputInterface,
   inputEof,
   errorsInterface,
   protocolKey,
   callables,
   pathInfoForm,
   methodNotImplemented,
   lengthRequired,
   connectResponse,
   connectPort,
   uriEmptyHost,
   targetUserinfo,
   listEmptyElements,
   chunkedParams,
   connectRejectClose,
   noCarryover,
   requestLine8000,
   contentTooLarge,
   tolerant10,
   pathInfoRestricted,
   contentLengthPresence,
   whitespaceNormalized,
   upgradeIgnored10,
   cgiStringValues,
   rackPrefixReserved,
   envLogger,
   envSession,
   envMultipartBufferSize,
   envMultipartTempfileFactory,
   respSyntax,
   respVersionConformant,
   dateOrigin,
   dateFormat,
   dateAccurate,
   resp205NoContent,
   respFieldNotRepeated,
   respNoClWithTe,
   respChunkedOnce,
   respCodingFinal,
   respLengthDelimited,
   respLengthKnown,
   errorExplanation,
   respContentType,
   http10EmptyCl,
   respListNoEmpty,
   respCommonForm,
   respHopListed,
   respHopOnly,
   resp405Allow,
   resp401Challenge,
   upgrade426,
   resp511,
   resp431Named,
   respRoleElements,
   upgrade101Header,
   upgradeOnlyOffered,
   upgradeExpectContinue,
   websocketExtensions,
   rackHeadersHidden,
   contentTypeNotAdded,
   respTrailerFields,
   respTrailerDeclared,
   resp304NoAddedMetadata,
   resp304ContentLength,
   resp304Fields,
   headSameFields,
   persistentConnections,
   closeAnnounced,
   closeAfterCloseSent,
   clientCloseHonored,
   lingeringClose,
   expectContinue,
   emptyAuthority,
   uriNormalization,
   setCookieNotFolded,
   websocketSubprotocol,
   bodyClosed,
   streamingBodyNoClose,
   bodyEachOnce,
   bodyEachPreferred,
   bodyNotConsumedAfterClose,
   streamingBodyCall,
   streamingBodyStream,
   streamingBodyWrite,
   fullHijack,
   fullHijackRead,
   partialHijack,
   partialHijackBidirectional,
   responseFinished,
   responseFinishedOrder,
   responseFinishedError,
   earlyHintsPayload,
   inputRead,
   inputGets,
   inputEach,
   inputClose,
   errorsWritable,
   bodyToPath,
   responseArrayHeaders,
   protocolUpgrade,
   preconditionFields,
   respTeNegotiated,
   resp206ContentRange,
   resp206Fields,
   resp206IfRange,
   resp416ContentRange,
   resp301Location,
   traceLoopback,
   resp408Close,
   rfc3875ServerPort,
   versionSyntax,
   compressionCodingParams,
   misdirectedHttps,
   methodsGetHead,
   nonPersistentClose,
   respOptionsAllow,
   resp206Multipart,
   http10BodyCl,
   http10PostCl,
   responseStatusInteger,
   rfc3875MetaVarCase,
   originFormSyntax,
   authorityFormSyntax,
   fieldCommentsSyntax,
   methodSpecificTargetForms,
   getContentFraming,
   respStatusRange,
   resp500Fallback,
   http10FullMessageFormat,
   http10RequestUriOrigin,
   http10StatusLineFormat,
   http10StatusCodeClasses,
   secVersionMajor,
   secObsFold,
   secFieldValueControl,
   secTeAndCl,
   streamingNotBuffered,
   requestStreamingNotBuffered,
   secBodyErrorNotCompleted,
   secResponseLengthMismatch,
   secResponseFieldInjection,
   secResponseStatusInvalid,
   secClientAbortStopsBody,
   secConnectionIsolation, secFramingAgreement]

end Req

end RackProof
