# frozen_string_literal: true

require_relative "spec_rules"

# Wires verbatim sentences in docs/rack/SPEC.md (Rack 3.2.9) and
# docs/rack/rfc3875/*.md (CGI 1.1) directly to their stable requirement IDs,
# Lean formalizations/proofs, and executable oracle checks.
#
# Each entry below is a single traceability link:
#   - id:        stable requirement identifier reported by the Lean oracle
#   - spec:      exact file & heading in docs/rack/
#   - sentences: verbatim sentence(s) from that spec file (matched by Varar)
#   - lean:      Lean definitions and machine-checked theorems in formal/
#   - input:     raw HTTP wire bytes checked against the Lean oracle
#   - respond:   optional application response behavior
module RackSpecSteps
  Rule = SpecRules::Rule

  def self.verify!(id) = SpecRules.verify!(RULES, id)

  RULES = [
    # -------------------------------------------------------------------------
    # Rack 3.2.9 Specification — docs/rack/SPEC.md
    # -------------------------------------------------------------------------

    # ## The Application
    Rule.new(
      id: "RACK-APP-INVOKED-ONCE",
      spec: "rack/SPEC.md#the-application",
      sentences: [
        "A Rack application is a Ruby object that responds to `call`.",
        "It takes exactly one argument, the `environment` (representing an HTTP request) and returns a non-frozen `Array` of exactly three elements: the `status`, the `headers`, and the `body` (representing an HTTP response)."
      ],
      lean: [["definition", "RackProof.Rack.judge"], ["theorem", "RackProof.Rack.judge_accept_sound"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # ## The Request Environment
    Rule.new(
      id: "RACK-ENV-HASH",
      spec: "rack/SPEC.md#the-request-environment",
      sentences: [
        "The environment must be an unfrozen `Hash`.",
        "All environment keys must be strings."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # ### CGI Variables
    Rule.new(
      id: "RACK-ENV-CGI-STRING-VALUES",
      spec: "rack/SPEC.md#cgi-variables",
      sentences: [
        "The CGI keys (named without a period) must have `String` values and are reserved for the Rack specification."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-CGI-BINARY",
      spec: "rack/SPEC.md#cgi-variables",
      sentences: [
        "If the values for CGI keys contain non-ASCII characters, they should use `ASCII-8BIT` encoding."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET /caf%C3%A9 HTTP/1.1\r\nHost: example.com\r\nX-Name: caf\xc3\xa9\r\n\r\n".b
    ),
    Rule.new(
      id: "RACK-ENV-RACK-PREFIX-RESERVED",
      spec: "rack/SPEC.md#cgi-variables",
      sentences: [
        "The prefix `rack.` is reserved for use with the Rack specification and the classes that ship with Rack."
      ],
      lean: [["definition", "RackProof.Rack.rackVariables"], ["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `REQUEST_METHOD`
    Rule.new(
      id: "RACK-ENV-REQUEST-METHOD",
      spec: "rack/SPEC.md#request_method",
      sentences: [
        "The HTTP request method, such as \"GET\" or \"POST\".",
        "This cannot ever be an empty string, and so is always required."
      ],
      lean: [["definition", "RackProof.Rack.expectations"], ["theorem", "RackProof.HTTP.parseRequestLine_some"]],
      input: "GET /hello?name=world HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-METHOD-FAITHFUL",
      spec: "rack/SPEC.md#request_method",
      sentences: [
        "The HTTP request method, such as \"GET\" or \"POST\"."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.supportedMethods"]],
      input: "get / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `SCRIPT_NAME`
    Rule.new(
      id: "RACK-ENV-SCRIPT-NAME",
      spec: "rack/SPEC.md#script_name",
      sentences: [
        "The initial portion of the request URL's path that corresponds to the application object, so that the application knows its virtual location.",
        "If non-empty, the string must start with `/`, but should not end with `/`.",
        "In addition, `SCRIPT_NAME` MUST not be `/`, but instead be empty, and one of `SCRIPT_NAME` or `PATH_INFO` must be set, e.g. `PATH_INFO` can be `/` if `SCRIPT_NAME` is empty."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET /hello?name=world HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `PATH_INFO`
    Rule.new(
      id: "RACK-ENV-PATH-INFO",
      spec: "rack/SPEC.md#path_info",
      sentences: [
        "The remainder of the request URL's \"path\", designating the virtual \"location\" of the request's target within the application.",
        "This may be an empty string, if the request URL targets the application root and does not have a trailing slash.",
        "This value may be percent-encoded when originating from a URL.",
        "Otherwise, `PATH_INFO` must start with a `/` and must not include a fragment part starting with `#` (origin-form)."
      ],
      lean: [["definition", "RackProof.Rack.originParts"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET /a%2Fb?c HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-OPTIONS-ASTERISK",
      spec: "rack/SPEC.md#path_info",
      sentences: [
        "Only `OPTIONS` requests may have `PATH_INFO` set to `*` (asterisk-form)."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-PATH-INFO-FORM",
      spec: "rack/SPEC.md#path_info",
      sentences: [
        "Only `CONNECT` requests may have `PATH_INFO` set to an authority (authority-form).",
        "`CONNECT` and `OPTIONS` requests must not have `PATH_INFO` set to a URI (absolute-form)."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.decideCorrecting"]],
      input: "GET * HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `QUERY_STRING`
    Rule.new(
      id: "RACK-ENV-QUERY-STRING",
      spec: "rack/SPEC.md#query_string",
      sentences: [
        "The portion of the request URL that follows the `?`, if any.",
        "May be empty, but is always required!"
      ],
      lean: [["definition", "RackProof.Rack.originParts"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET /search?q=a?b HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `SERVER_NAME`
    Rule.new(
      id: "RACK-SERVER-NAME",
      spec: "rack/SPEC.md#server_name",
      sentences: [
        "The environment is required to include these variables, adopted from [The Common Gateway Interface](https://datatracker.ietf.org/doc/html/rfc3875) (CGI), except when they'd be empty, but see below.",
        "Must be a valid host, as defined by [RFC3986](https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.2)."
      ],
      lean: [["definition", "RackProof.Rack.hostRegex"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"
    ),

    # #### `SERVER_PROTOCOL`
    Rule.new(
      id: "RACK-ENV-SERVER-PROTOCOL",
      spec: "rack/SPEC.md#server_protocol",
      sentences: [
        "The HTTP version used for the request.",
        "It must match the regular expression `HTTP\\/\\d(\\.\\d)?`."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.0\r\n\r\n"
    ),

    # #### `SERVER_PORT`
    Rule.new(
      id: "RACK-SERVER-PORT",
      spec: "rack/SPEC.md#server_port",
      sentences: [
        "The environment is required to include these variables, adopted from [The Common Gateway Interface](https://datatracker.ietf.org/doc/html/rfc3875) (CGI), except when they'd be empty, but see below.",
        "The port the server is running on, if the server is running on a non-standard port.",
        "It must consist of digits only."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n"
    ),

    # #### `CONTENT_TYPE` & `CONTENT_LENGTH`
    Rule.new(
      id: "RACK-ENV-CONTENT-FIELDS",
      spec: "rack/SPEC.md#content_type",
      sentences: [
        "The optional MIME type of the request body, if any.",
        "Instead, the keys `CONTENT_TYPE` and `CONTENT_LENGTH` must be used."
      ],
      lean: [["definition", "RackProof.Rack.envKey"], ["definition", "RackProof.Rack.expectations"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    ),
    Rule.new(
      id: "RACK-ENV-CONTENT-LENGTH-PRESENCE",
      spec: "rack/SPEC.md#content_length",
      sentences: [
        "The environment is required to include these variables, adopted from [The Common Gateway Interface](https://datatracker.ietf.org/doc/html/rfc3875) (CGI), except when they'd be empty, but see below.",
        "The length of the request body, if any."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `HTTP_` Headers
    Rule.new(
      id: "RACK-ENV-HTTP-FIELDS",
      spec: "rack/SPEC.md#http_-headers",
      sentences: [
        "Unless specified above, the environment can contain any number of additional headers, each starting with `HTTP_`."
      ],
      lean: [
        ["definition", "RackProof.Rack.expectations"],
        ["definition", "RackProof.Rack.combined"],
        ["definition", "RackProof.Rack.combinedFor"],
        ["definition", "RackProof.Rack.envKey"],
        ["theorem", "RackProof.HTTP.parseFieldLine_complete"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nAccept:  text/html \r\naccept: */*\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-ENV-HTTP-CORRESPONDENCE",
      spec: "rack/SPEC.md#http_-headers",
      sentences: [
        "The presence or absence of these variables should correspond with the presence or absence of the appropriate HTTP header in the request, and those headers have no specific interpretation or validation by the Rack specification."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Present: 1\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-ENV-NO-HTTP-CONTENT",
      spec: "rack/SPEC.md#http_-headers",
      sentences: [
        "For compatibility with the CGI specifiction, the environment must not contain the keys `HTTP_CONTENT_TYPE` or `HTTP_CONTENT_LENGTH`."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n\r\n"
    ),

    # #### `rack.url_scheme`
    Rule.new(
      id: "RACK-URL-SCHEME",
      spec: "rack/SPEC.md#rackurl_scheme",
      sentences: [
        "The URL scheme, which must be one of `http`, `https`, `ws` or `wss`."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-URL-SCHEME-LAST-HOP",
      spec: "rack/SPEC.md#rackurl_scheme",
      sentences: [
        "The scheme should be set according to the last hop."
      ],
      lean: [["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `rack.protocol`
    Rule.new(
      id: "RACK-PROTOCOL",
      spec: "rack/SPEC.md#rackprotocol",
      sentences: [
        "An optional `Array` of `String` values, containing the protocols advertised by the client in the `upgrade` header (HTTP/1) or the `:protocol` pseudo-header (HTTP/2+)."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    ),

    # #### `rack.logger`
    Rule.new(
      id: "RACK-ENV-LOGGER",
      spec: "rack/SPEC.md#racklogger",
      sentences: [
        "An optional `Logger`-like interface for logging messages."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `rack.session`
    Rule.new(
      id: "RACK-ENV-SESSION",
      spec: "rack/SPEC.md#racksession",
      sentences: [
        "An optional `Hash`-like interface for storing request session data."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `rack.multipart.buffer_size`
    Rule.new(
      id: "RACK-ENV-MULTIPART-BUFFER-SIZE",
      spec: "rack/SPEC.md#rackmultipartbuffer_size",
      sentences: [
        "An optional `Integer` hint to the multipart parser as to what chunk size to use for reads and writes."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `rack.multipart.tempfile_factory`
    Rule.new(
      id: "RACK-ENV-MULTIPART-TEMPFILE-FACTORY",
      spec: "rack/SPEC.md#rackmultiparttempfile_factory",
      sentences: [
        "An optional object for constructing temporary files for multipart form data.",
        "The factory must return an `IO`-like object that responds to `<<` and optionally `rewind`."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### `rack.hijack`, `rack.early_hints`, `rack.response_finished`
    Rule.new(
      id: "RACK-CALLABLES",
      spec: "rack/SPEC.md#rackhijack-2",
      sentences: [
        "If present, an object responding to `call` that is used to perform a full hijack.",
        "If present, an object responding to `call` that is used to send early hints.",
        "If `rack.early_hints` is present, it must respond to `call`."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-RESPONSE-FINISHED",
      spec: "rack/SPEC.md#rackresponse_finished",
      sentences: [
        "If present, an array of callables that will be run by the server after the response has been processed.",
        "The callables will be called in reverse order."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application appends a callable to rack.response_finished."
    ),

    # ### The Input Stream
    Rule.new(
      id: "RACK-INPUT-BODY",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "The input stream is an `IO`-like object which contains the raw HTTP request data."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.HTTP.decodeChunked"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-INPUT-INTERFACE",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "When applicable, its external encoding must be `ASCII-8BIT` and it must be opened in binary mode.",
        "The input stream must respond to `gets`, `each`, and `read`:"
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
    ),
    Rule.new(
      id: "RACK-INPUT-EOF",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "When EOF is reached, this method returns `nil` if `length` is given and not `nil`, or `\"\"` if `length` is not given or is `nil`."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
    ),

    # ### The Error Stream
    Rule.new(
      id: "RACK-ERRORS-INTERFACE",
      spec: "rack/SPEC.md#the-error-stream",
      sentences: [
        "The error stream must respond to `puts`, `write` and `flush`:"
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # ### Hijacking
    Rule.new(
      id: "RACK-FULL-HIJACK",
      spec: "rack/SPEC.md#full-hijack",
      sentences: [
        "If `rack.hijack` is present in `env`, it must respond to `call` and return an `IO` object which can be used to read and write to the underlying connection using HTTP/1 semantics and formatting."
      ],
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"hijack_full\" body."
    ),
    Rule.new(
      id: "RACK-PARTIAL-HIJACK",
      spec: "rack/SPEC.md#partial-hijack",
      sentences: [
        "Servers must ignore the `body` part of the response tuple when the `rack.hijack` response header is present."
      ],
      lean: [["definition", "RackProof.Rack.respond"], ["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"hijack_partial\" body."
    ),

    # ## The Response
    Rule.new(
      id: "RACK-RESPONSE-DELIVERED",
      spec: "rack/SPEC.md#the-response",
      sentences: [
        "Outgoing HTTP responses are generated from the response tuple generated by the application."
      ],
      lean: [["definition", "RackProof.Rack.judge"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # ### The Headers
    Rule.new(
      id: "RACK-RESPONSE-RACK-HEADERS-HIDDEN",
      spec: "rack/SPEC.md#the-headers",
      sentences: [
        "Special headers starting `rack.` are for communicating with the server, and must not be sent back to the client."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # #### The `rack.protocol` Header
    Rule.new(
      id: "RACK-RESPONSE-PROTOCOL-UPGRADE",
      spec: "rack/SPEC.md#the-rackprotocol-header",
      sentences: [
        "Setting this value informs the server that it should perform a connection upgrade."
      ],
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
      respond: "The application asks to switch to \"websocket\"."
    ),

    # ### The Body
    Rule.new(
      id: "RACK-BODY-EACH-PREFERRED",
      spec: "rack/SPEC.md#the-body",
      sentences: [
        "A Body that responds to both `each` and `call` must be treated as an Enumerable Body, not a Streaming Body.",
        "If it responds to `each`, you must call `each` and not `call`."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"each_and_call\" body."
    ),
    Rule.new(
      id: "RACK-BODY-CLOSED",
      spec: "rack/SPEC.md#the-body",
      sentences: [
        "Then, if the Body responds to `close`, it must be called to release any resources associated with the generation of the body."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"enumerable\" body."
    ),
    Rule.new(
      id: "RACK-BODY-NOT-CONSUMED-AFTER-CLOSE",
      spec: "rack/SPEC.md#the-body",
      sentences: [
        "After calling `close`, the Body is considered closed and should not be consumed again."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"enumerable\" body."
    ),

    # #### Enumerable Body
    Rule.new(
      id: "RACK-BODY-EACH-ONCE",
      spec: "rack/SPEC.md#enumerable-body",
      sentences: [
        "The Enumerable Body must respond to `each`, which must only be called once, must not be called after being closed, and must only yield `String` values."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"enumerable\" body."
    ),

    # #### Streaming Body
    Rule.new(
      id: "RACK-STREAMING-BODY-CALL",
      spec: "rack/SPEC.md#streaming-body",
      sentences: [
        "The Streaming Body must respond to `call`, which must only be called once, must not be called after being closed, and accept a `stream` argument."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"streaming\" body."
    ),
    Rule.new(
      id: "RACK-STREAMING-BODY-STREAM",
      spec: "rack/SPEC.md#streaming-body",
      sentences: [
        "The `stream` argument must respond to: `read`, `write`, `<<`, `flush`, `close`, `close_read`, `close_write`, and `closed?`."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"streaming\" body."
    ),
    Rule.new(
      id: "RACK-STREAMING-BODY-WRITE",
      spec: "rack/SPEC.md#streaming-body",
      sentences: [
        "The semantics of these `IO` methods must be a best effort match to those of a normal Ruby `IO` or `Socket` object, using standard arguments and raising standard exceptions."
      ],
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"streaming\" body."
    ),
    Rule.new(
      id: "RACK-RESPONSE-FINISHED-ORDER",
      spec: "rack/SPEC.md#rackresponse_finished",
      sentences: [
        "The callables will be called in reverse order."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application appends a callable to rack.response_finished."
    ),
    Rule.new(
      id: "RACK-RESPONSE-FINISHED-ERROR",
      spec: "rack/SPEC.md#rackresponse_finished",
      sentences: [
        "The callables would typically be called after sending the response to the client, but it could also be called if an error occurs while generating the response or sending the response (in that case, the `error` argument will be a kind of `Exception`)."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"], ["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application raises an error after appending to rack.response_finished."
    ),
    Rule.new(
      id: "RACK-EARLY-HINTS-PAYLOAD",
      spec: "rack/SPEC.md#early-hints",
      sentences: [
        "The application or any middleware may call the `rack.early_hints` with an object which would be valid as the headers of a Rack response."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application sends early hints."
    ),
    Rule.new(
      id: "RACK-INPUT-READ",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "`read` behaves like `IO#read`.",
        "Its signature is `read([length, [buffer]])`."
      ],
      lean: [["definition", "RackProof.Rack.inputFacts"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\nhello world!",
      respond: "The application reads rack.input with \"read_length\"."
    ),
    Rule.new(
      id: "RACK-INPUT-GETS",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "`gets` must be called without arguments and return a `String`, or `nil` on EOF (end-of-file)."
      ],
      lean: [["definition", "RackProof.Rack.inputFacts"], ["definition", "RackProof.Rack.lineCount"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 18\r\n\r\nline1\nline2\r\nline3",
      respond: "The application reads rack.input with \"gets\"."
    ),
    Rule.new(
      id: "RACK-INPUT-EACH",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "`each` must be called without arguments and only yield `String` values."
      ],
      lean: [["definition", "RackProof.Rack.inputFacts"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
      respond: "The application reads rack.input with \"each\"."
    ),
    Rule.new(
      id: "RACK-INPUT-CLOSE",
      spec: "rack/SPEC.md#the-input-stream",
      sentences: [
        "`close` can be called on the input stream to indicate that any remaining input is not needed."
      ],
      lean: [["definition", "RackProof.Rack.inputFacts"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
      respond: "The application reads rack.input with \"close\"."
    ),
    Rule.new(
      id: "RACK-ERRORS-WRITABLE",
      spec: "rack/SPEC.md#the-error-stream",
      sentences: [
        "`puts` must be called with a single argument that responds to `to_s`."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application writes to rack.errors."
    ),
    Rule.new(
      id: "RACK-BODY-TO-PATH",
      spec: "rack/SPEC.md#the-body",
      sentences: [
        "If the Body responds to `to_path`, it must return either `nil` or a `String`.",
        "If a `String` is returned, it must be a path for the local file system whose contents are identical to that produced by calling `each`; this may be used by the server as an alternative, possibly more efficient way to transport the response.",
        "The `to_path` method does not consume the body."
      ],
      lean: [["definition", "RackProof.Rack.bodyFacts"], ["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"to_path\" body."
    ),
    Rule.new(
      id: "RACK-RESPONSE-ARRAY-HEADERS",
      spec: "rack/SPEC.md#the-headers",
      sentences: [
        "Header values must be either a `String`, or an `Array` of `String` values, such that each `String` must not contain `NUL` (`\\0`), `CR` (`\\r`), or `LF` (`\\n`)."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a multi-value header."
    ),

    # -------------------------------------------------------------------------
    # RFC 3875 (CGI 1.1) sections adopted by Rack — docs/rack/rfc3875/
    # -------------------------------------------------------------------------

    Rule.new(
      id: "RACK-RFC3875-PATH-INFO-RESTRICTED",
      spec: "rack/rfc3875.md#415-path_info",
      sentences: [
        "The server MAY impose restrictions and limitations on what values it permits for PATH_INFO, and MAY reject the request with an error if it encounters any values considered objectionable.",
        "That MAY include any requests that would result in an encoded \"/\" being decoded into PATH_INFO, as this might represent a loss of information to the script."
      ],
      lean: [["definition", "RackProof.Rack.objectionablePath"], ["definition", "RackProof.Rack.decide"]],
      input: "GET /a/../b HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-RFC3875-SERVER-PORT",
      spec: "rack/rfc3875.md#4115-server_port",
      sentences: [
        "The SERVER_PORT variable MUST be set to the TCP/IP port number on which this request is received from the client.",
        "Note that this variable MUST be set, even if the port is the default port for the scheme and could otherwise be omitted from a URI."
      ],
      lean: [
        ["definition", "RackProof.Rack.authorityPort"],
        ["definition", "RackProof.Rack.expectations"],
        ["definition", "RackProof.Rack.environmentFacts"],
        ["theorem", "RackProof.Rack.authorityPort_digits"],
        ["theorem", "RackProof.Rack.judge_server_port_required"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-RFC3875-FIELD-REPEATED-SINGLETON",
      spec: "rack/rfc3875.md#4118-protocol-specific-meta-variables",
      sentences: [
        "If multiple header fields with the same field-name are received then the server MUST rewrite them as a single value having the same semantics."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.singletonFields"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: a\r\nUser-Agent: b\r\n\r\n"
    ),
    Rule.new(
      id: "RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED",
      spec: "rack/rfc3875.md#631-content-type",
      sentences: [
        "If it fails to do so, the server SHOULD NOT attempt to determine the correct content type."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
  ].each_with_object({}) { |rule, map| map[rule.id] = rule }.freeze
end

# Register one Varar sensor per unique verbatim sentence so shared sentences
# verify every requirement linked to them without step ambiguity.
by_sentence = Hash.new { |h, k| h[k] = [] }
RackSpecSteps::RULES.each_value do |rule|
  rule.sentences.each { |sentence| by_sentence[sentence] << rule.id }
end

steps(-> { {} }) do
  by_sentence.each do |sentence, ids|
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      ids.each { |id| RackSpecSteps.verify!(id) }
      slots.empty? ? nil : (slots.size == 1 ? slots.first : slots)
    end
  end
end
