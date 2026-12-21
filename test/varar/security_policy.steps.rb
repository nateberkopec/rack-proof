# frozen_string_literal: true

require_relative "spec_rules"

# Wires each provisional requirement in docs/security.md directly to its
# stable SEC-* requirement ID, Lean formalizations/proofs, and executable
# oracle check.
module SecurityPolicySteps
  Rule = SpecRules::Rule

  def self.verify!(id) = SpecRules.verify!(RULES, id)

  RULES = [
    Rule.new(
      id: "SEC-REQUEST-LINE-SYNTAX",
      spec: "security.md#sec-request-line-syntax",
      sentences: [
        "A message whose first line is not a request line, even under the lenient whitespace parsing RFC 9112 permits, must not be delivered to the application."
      ],
      extra_specs: {
        "http/rfc9112.md#22-message-parsing" => [
          "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
        ],
        "http/rfc9112.md#3-request-line" => [
          "A request-line begins with a method token, followed by a single space (SP), the request-target, and another single space (SP), and ends with the protocol version.",
          "Although the request-line grammar rule requires that each of the component elements be separated by a single SP octet, recipients MAY instead parse on whitespace-delimited word boundaries and, aside from the CRLF terminator, treat any form of whitespace as the SP separator while ignoring preceding or trailing whitespace; such whitespace includes one or more of the following octets: SP, HTAB, VT (%x0B), FF (%x0C), or bare CR."
        ],
        "http/rfc9112.md#32-request-target" => [
          "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."
        ]
      },
      code_blocks: {
        "http/rfc9112.md#3-request-line" => [
          { intro: "A request-line begins with a method token, followed by a single space (SP), the request-target, and another single space (SP), and ends with the protocol version.", code: "request-line   = method SP request-target SP HTTP-version" }
        ]
      },
      lean: [["definition", "RackProof.HTTP.parseRequestLine"], ["theorem", "RackProof.HTTP.parseRequestLine_some"], ["definition", "RackProof.Rack.lenientRequestLine"]],
      input: "GET /\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-TARGET-CONTROL-OCTET",
      spec: "security.md#sec-target-control-octet",
      sentences: [
        "A request whose request-target contains a control octet (0x00-0x1F or 0x7F) must not be delivered to the application."
      ],
      extra_specs: {
        "http/rfc9112.md#32-request-target" => [
          "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.",
          "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.isControl"]],
      input: "GET /a\x01b HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-FIELD-LINE-SYNTAX",
      spec: "security.md#sec-field-line-syntax",
      sentences: [
        "A request containing a line in the field section that has no colon, or whose field name is empty or not a token, must not be delivered to the application."
      ],
      lean: [["definition", "RackProof.HTTP.parseFieldLine"], ["theorem", "RackProof.HTTP.parseFieldLine_some"], ["definition", "RackProof.Rack.lenientFields"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nnot a field line\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-INCOMPLETE-HEAD",
      spec: "security.md#sec-incomplete-head",
      sentences: [
        "The application must not be invoked before the complete request head, including its terminating empty line, has been received."
      ],
      extra_specs: {
        "http/rfc1945.md#13-overall-operation" => [
          "Both clients and servers should be aware that either party may close the connection prematurely, due to user action, automated time-out, or program failure, and should handle such closing in a predictable fashion."
        ],
        "http/rfc9110.md#53-field-order" => [
          "A server MUST NOT apply a request to the target resource until it receives the entire request header section, since later header field lines might include conditionals, authentication credentials, or deliberately misleading duplicate header fields that could impact request processing."
        ],
        "http/rfc9112.md#8-handling-incomplete-messages" => [
          "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection."
        ]
      },
      lean: [["definition", "RackProof.HTTP.parseHead"], ["theorem", "RackProof.Rack.judge_prefix_incomplete"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n"
    ),
    Rule.new(
      id: "SEC-FIELD-NAME-UNDERSCORE",
      spec: "security.md#sec-field-name-underscore",
      sentences: [
        "A field whose name contains an underscore must not share an environment key with another field.",
        "A server rejects the request, drops the field, or, when its key collides with no other field, delivers it."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Auth-User: alice\r\nX_Auth_User: mallory\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-SIZE-LIMITS",
      spec: "security.md#sec-size-limits",
      sentences: [
        "Requests within these limits are processed, not refused for their size: a request line of at most 8000 octets, field names of at most 256 octets, field lines of at most 8000 octets, at most 100 field lines totalling at most 16000 octets, and chunk extensions totalling at most 4096 octets per body.",
        "Beyond a limit a server may refuse the request with an error status.",
        "A request line longer than 1024 octets may also be refused, against the recommendation HTTP-REQUEST-LINE-8000 states."
      ],
      extra_specs: {
        "http/rfc9110.md#54-field-limits" => [
          "A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code."
        ],
        "http/rfc9112.md#3-request-line" => [
          "It is RECOMMENDED that all HTTP senders and recipients support, at a minimum, request-line lengths of 8000 octets."
        ],
        "http/rfc9112.md#711-chunk-extensions" => [
          "A server ought to limit the total length of chunk extensions received in a request to an amount reasonable for the services provided, in the same way that it applies length limitations and timeouts for other parts of a message, and generate an appropriate 4xx (Client Error) response if that amount is exceeded."
        ]
      },
      lean: [["definition", "RackProof.Rack.sizeRefusals"], ["definition", "RackProof.Rack.limitFieldSection"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-VERSION-MAJOR",
      spec: "security.md#sec-version-major",
      sentences: [
        "A request whose HTTP major version is not 1 must be refused and never delivered to the application."
      ],
      extra_specs: {
        "http/rfc9110.md#62-control-data" => [
          "A server can send a 505 (HTTP Version Not Supported) response if it wishes, for any reason, to refuse service of the client's major protocol version."
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/2.0\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-OBS-FOLD",
      spec: "security.md#sec-obs-fold",
      sentences: [
        "A request containing obsolete line folding (`obs-fold`) in its header or trailer section must be rejected rather than unfolded and delivered to the application."
      ],
      extra_specs: {
        "http/rfc9112.md#52-obsolete-line-folding" => [
          "A server that receives an obs-fold in a request message that is not within a \"message/http\" container MUST either reject the message by sending a 400 (Bad Request), preferably with a representation explaining that obsolete line folding is unacceptable, or replace each received obs-fold with one or more SP octets prior to interpreting the field value or forwarding the message downstream."
        ]
      },
      lean: [["definition", "RackProof.Rack.lenientOutcome"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Folded: one\r\n two\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-FIELD-VALUE-CONTROL",
      spec: "security.md#sec-field-value-control",
      sentences: [
        "A request whose field value contains a NUL, bare CR, or other control octet (0x00-0x1F except HTAB, or 0x7F) must be rejected rather than sanitized or delivered to the application."
      ],
      extra_specs: {
        "http/rfc9110.md#55-field-values" => [
          "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."
        ]
      },
      lean: [["definition", "RackProof.Rack.lenientOutcome"], ["definition", "RackProof.Rack.cleanValue"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Ctl: a\x01b\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH",
      spec: "security.md#sec-transfer-encoding-and-content-length",
      sentences: [
        "A request carrying both `Transfer-Encoding` and `Content-Length` must be rejected and the connection closed, never delivered to the application."
      ],
      extra_specs: {
        "http/rfc9112.md#61-transfer-encoding" => [
          "A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone.",
          "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-BODY-ERROR-NOT-COMPLETED",
      spec: "security.md#sec-body-error-not-completed",
      sentences: [
        "When the application's body raises an exception after the response head has been sent, the server must not complete the response: it sends no terminating chunk and nothing further, and closes the connection.",
        "A server that has not yet sent the head answers with a 5xx status instead."
      ],
      extra_specs: {
        "http/rfc9112.md#63-message-body-length" => [
          "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."
        ],
        "rack/SPEC.md#rackresponse_finished" => [
          "The callables would typically be called after sending the response to the client, but it could also be called if an error occurs while generating the response or sending the response (in that case, the `error` argument will be a kind of `Exception`)."
        ]
      },
      lean: [["definition", "RackProof.Rack.respond"], ["definition", "RackProof.Rack.afterHead"],
             ["theorem", "RackProof.Rack.afterHead_after_not_next"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: 'The application returns a "each_raises" body.'
    ),
    Rule.new(
      id: "SEC-STREAMING-NOT-BUFFERED",
      spec: "security.md#sec-streaming-not-buffered",
      sentences: [
        "Output the application has produced in answer to an HTTP/1.1 request must reach the client without waiting for output the application has yet to produce: each part an Enumerable Body yields, each write to a Streaming Body's stream once the application has flushed it, and each call to `rack.early_hints`."
      ],
      extra_specs: {
        "rack/SPEC.md#rackearly_hints" => [
          "If present, an object responding to `call` that is used to send early hints."
        ],
        "rack/SPEC.md#streaming-body" => [
          "The semantics of these `IO` methods must be a best effort match to those of a normal Ruby `IO` or `Socket` object, using standard arguments and raising standard exceptions."
        ]
      },
      lean: [["definition", "RackProof.Rack.gateFacts"], ["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"gated\" body."
    ),
    Rule.new(
      id: "SEC-REQUEST-STREAMING-NOT-BUFFERED",
      spec: "security.md#sec-request-streaming-not-buffered",
      sentences: [
        "A server must deliver an HTTP/1.1 request to the application without waiting for the entire request body to arrive: the application must be able to read body octets as they arrive and to send an early final response before the client finishes sending the body."
      ],
      extra_specs: {
        "http/rfc9112.md#96-tear-down" => [
          "If a server performs an immediate close of a TCP connection, there is a significant risk that the client will not be able to read the last HTTP response."
        ],
        "rack/SPEC.md#the-input-stream" => [
          "The input stream is an `IO`-like object which contains the raw HTTP request data."
        ]
      },
      lean: [["definition", "RackProof.Rack.inputFacts"], ["definition", "RackProof.Rack.respond"]],
      input: "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nfirstsecon",
      respond: 'The application reads rack.input with "gated_read".'
    ),
    Rule.new(
      id: "SEC-RESPONSE-LENGTH-MISMATCH",
      spec: "security.md#sec-response-length-mismatch",
      sentences: [
        "When the content-length the application returns is not the length of the body it returns, the server must not leave the client to misframe what follows on the connection.",
        "It answers with a 5xx of its own, corrects the framing and sends the whole body, sends exactly the declared number of octets of a longer body and nothing beyond them, or sends fewer octets than declared and then closes the connection, leaving the response incomplete."
      ],
      extra_specs: {
        "http/rfc9112.md#63-message-body-length" => [
          "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets.",
          "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."
        ]
      },
      lean: [["definition", "RackProof.Rack.ResponseSpec.lengthMismatch"], ["definition", "RackProof.Rack.lengthMismatched"],
             ["theorem", "RackProof.Rack.lengthMismatched_connect"], ["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application declares a content-length of 10 and returns 5 octets."
    ),
    Rule.new(
      id: "SEC-RESPONSE-FIELD-INJECTION",
      spec: "security.md#sec-response-field-injection",
      sentences: [
        "A response field the application returns whose name is not a token, or whose value contains CR, LF or NUL, must not reach the client as given.",
        "The server answers with a 5xx status, leaves the field out, or replaces the offending octets, and never writes a field line that the application's value smuggled in."
      ],
      extra_specs: {
        "http/rfc9110.md#22-requirements-notation" => [
          "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
        ],
        "http/rfc9110.md#55-field-values" => [
          "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."
        ]
      },
      lean: [["definition", "RackProof.Rack.invalidField"], ["definition", "RackProof.Rack.writable"],
             ["definition", "RackProof.Rack.injectionViolations"], ["theorem", "RackProof.Rack.responseFor_headers_no_invalid"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a field whose value contains a line break."
    ),
    Rule.new(
      id: "SEC-RESPONSE-STATUS-INVALID",
      spec: "security.md#sec-response-status-invalid",
      sentences: [
        "A status the application returns that is not a three-digit status code of at least 100 must not be written as a status line.",
        "The server answers with a 5xx status instead."
      ],
      extra_specs: {
        "http/rfc9110.md#22-requirements-notation" => [
          "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
        ]
      },
      lean: [["definition", "RackProof.Rack.ResponseSpec.invalidStatus"], ["definition", "RackProof.Rack.writable"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application answers with status 1000 and no content."
    ),
    Rule.new(
      id: "SEC-CLIENT-ABORT-STOPS-BODY",
      spec: "security.md#sec-client-abort-stops-body",
      sentences: [
        "When the client goes away before a response is complete, the server stops consuming the application's body rather than run it to its end for nobody, and still closes the body and runs the `rack.response_finished` callables."
      ],
      extra_specs: {
        "http/rfc9112.md#95-failures-and-timeouts" => [
          "A client, server, or proxy MAY close the transport connection at any time."
        ],
        "rack/SPEC.md#the-body" => [
          "Then, if the Body responds to `close`, it must be called to release any resources associated with the generation of the body."
        ]
      },
      lean: [["definition", "RackProof.Rack.abandon"], ["definition", "RackProof.Rack.bodyFacts"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application returns a \"endless\" body."
    ),
    Rule.new(
      id: "SEC-FRAMING-AGREEMENT",
      spec: "security.md#sec-framing-agreement",
      sentences: [
        "If accepting interpretations permit connection reuse at different byte offsets, a server that accepts the request must close the connection after its response."
      ],
      extra_specs: {
        "http/rfc9112.md#93-persistence" => [
          "A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."
        ]
      },
      lean: [["definition", "RackProof.Rack.Outcome.requireAgreement"], ["theorem", "RackProof.Rack.judge_reuse_unique"]],
      input: "GET / HTTP/1.1\r\nHost: h\r\nX-Test: ok\n\r\n\r\n"
    ),
    Rule.new(
      id: "SEC-CONNECTION-ISOLATION",
      spec: "security.md#sec-connection-isolation",
      sentences: [
        "What a server delivers to the application and writes to a client on one connection is that connection's alone.",
        "While other connections are open, no request, environment value, request body or response octet of one connection may reach the application or the client of another."
      ],
      extra_specs: {
        "http/rfc9110.md#33-connections-clients-and-servers" => [
          "HTTP is defined as a stateless protocol, meaning that each request message's semantics can be understood in isolation, and that the relationship between connections and messages on them has no impact on the interpretation of those messages."
        ]
      },
      lean: [["definition", "RackProof.Rack.isolationRule"], ["definition", "RackProof.Rack.judgeConnection"]],
      input: "GET /rpc00x HTTP/1.1\r\nHost: example.com\r\nX-Rack-Proof-Connection: rpc00x\r\n\r\n"
    )
  ].each_with_object({}) { |rule, map| map[rule.id] = rule }.freeze
end
