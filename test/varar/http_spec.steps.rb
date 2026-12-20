# frozen_string_literal: true

require_relative "spec_rules"

# Wires verbatim sentences in docs/http/rfc*/section-*.md directly to their
# stable HTTP-* requirement IDs, Lean formalizations/proofs, and executable
# oracle checks.
module HttpSpecSteps
  Rule = SpecRules::Rule

  def self.verify!(id) = SpecRules.verify!(RULES, id)

  RULES = [
    # RFC 1945 §7.2 — docs/http/rfc1945.md#72-entity-body
    Rule.new(
      id: "HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH",
      spec: "http/rfc1945.md#72-entity-body",
      sentences: [
        "All other responses must include an entity body or a Content-Length header field defined with a value of zero (0)."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §7.2.2 — docs/http/rfc1945.md#722-length
    Rule.new(
      id: "HTTP-1.0-BODY-CONTENT-LENGTH",
      spec: "http/rfc1945.md#722-length",
      sentences: [
        "If a request contains an entity body and Content-Length is not specified, and the server does not recognize or cannot calculate the length from other fields, then the server should send a 400 (bad request) response."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "PUT /item HTTP/1.0\r\nHost: example.com\r\n\r\nhello"
    ),

    # RFC 1945 §8.3 — docs/http/rfc1945.md#83-post
    Rule.new(
      id: "HTTP-1.0-POST-CONTENT-LENGTH",
      spec: "http/rfc1945.md#83-post",
      sentences: [
        "A valid Content-Length is required on all HTTP/1.0 POST requests.",
        "An HTTP/1.0 server should respond with a 400 (bad request) message if it cannot determine the length of the request message's content."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "POST /submit HTTP/1.0\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §9.3 — docs/http/rfc1945.md#93-redirection-3xx
    Rule.new(
      id: "HTTP-RESPONSE-304-NO-ADDED-METADATA",
      spec: "http/rfc1945.md#93-redirection-3xx",
      sentences: [
        "Header fields contained in the response should only include information which is relevant to cache managers or which may have changed independently of the entity's Last-Modified date."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §9.4 — docs/http/rfc1945.md#94-client-error-4xx
    Rule.new(
      id: "HTTP-LINGERING-CLOSE",
      spec: "http/rfc1945.md#94-client-error-4xx",
      sentences: [
        "Note: If the client is sending data, server implementations on TCP should be careful to ensure that the client acknowledges receipt of the packet(s) containing the response prior to closing the input connection."
      ],
      lean: [["definition", "RackProof.Rack.resetRule"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §B — docs/http/rfc1945.md#b-tolerant-applications
    Rule.new(
      id: "HTTP-1.0-REQUEST-LINE-TOLERANT",
      spec: "http/rfc1945.md#b-tolerant-applications",
      sentences: [
        "Clients should be tolerant in parsing the Status-Line and servers tolerant when parsing the Request-Line."
      ],
      lean: [["definition", "RackProof.Rack.lenientOutcome"]],
      input: "GET  /path HTTP/1.0\r\n\r\n"
    ),

    # RFC 6265 §3 — docs/http/rfc6265.md#3-overview
    Rule.new(
      id: "HTTP-SET-COOKIE-NOT-FOLDED",
      spec: "http/rfc6265.md#3-overview",
      sentences: [
        "Origin servers SHOULD NOT fold multiple Set-Cookie header fields into a single header field."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 6455 §4.2.2 — docs/http/rfc6455.md#422-sending-the-servers-opening-handshake
    Rule.new(
      id: "HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED",
      spec: "http/rfc6455.md#422-sending-the-servers-opening-handshake",
      sentences: [
        "The absence of such a field is equivalent to the null value (meaning that if the server does not wish to agree to one of the suggested subprotocols, it MUST NOT send back a |Sec-WebSocket-Protocol| header field in its response)."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 6455 §9 — docs/http/rfc6455.md#9-extensions
    Rule.new(
      id: "HTTP-WEBSOCKET-EXTENSIONS-REQUESTED",
      spec: "http/rfc6455.md#9-extensions",
      sentences: [
        "A server MUST NOT respond with any extension not requested by the client."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 6585 §5 — docs/http/rfc6585.md#5-431-request-header-fields-too-large
    Rule.new(
      id: "HTTP-RESPONSE-431-FIELD-NAMED",
      spec: "http/rfc6585.md#5-431-request-header-fields-too-large",
      sentences: [
        "In the latter case, the response representation SHOULD specify which header field was too large."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 6585 §6 — docs/http/rfc6585.md#6-511-network-authentication-required
    Rule.new(
      id: "HTTP-RESPONSE-511-NOT-GENERATED",
      spec: "http/rfc6585.md#6-511-network-authentication-required",
      sentences: [
        "The 511 status SHOULD NOT be generated by origin servers; it is intended for use by intercepting proxies that are interposed as a means of controlling access to the network."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 6874 §2 — docs/http/rfc6874.md#2-specification
    Rule.new(
      id: "HTTP-HOST-IPV6-ZONE-ID",
      spec: "http/rfc6874.md#2-specification",
      sentences: [
        "To provide support for a zone identifier, the existing syntax of IPv6address is retained, and a zone identifier may be added optionally to any literal address."
      ],
      lean: [
        ["definition", "RackProof.Rack.isIPv6addrz"],
        ["definition", "RackProof.Rack.isIPLiteral"],
        ["definition", "RackProof.Rack.isHostWithZoneId"],
        ["definition", "RackProof.Rack.decide"],
        ["theorem", "RackProof.Rack.isIPv6addrz_iff"],
        ["theorem", "RackProof.Rack.isIPLiteral_iff"]
      ],
      input: "GET / HTTP/1.1\r\nHost: [fe80::1%25eth0]\r\n\r\n"
    ),

    # RFC 9110 §2.2 — docs/http/rfc9110.md#22-requirements-notation
    Rule.new(
      id: "HTTP-RESPONSE-ROLE-ELEMENTS",
      spec: "http/rfc9110.md#22-requirements-notation",
      sentences: [
        "Within a given message, a sender MUST NOT generate protocol elements or syntax alternatives that are only allowed to be generated by participants in other roles (i.e., a role that the sender does not have for that message)."
      ],
      lean: [
        ["definition", "RackProof.Rack.otherRoleFields"],
        ["definition", "RackProof.Rack.otherRoleStatuses"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_own_other_role_status"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-SYNTAX",
      spec: "http/rfc9110.md#22-requirements-notation",
      sentences: [
        "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
      ],
      lean: [
        ["definition", "RackProof.Rack.isRetryAfter"],
        ["definition", "RackProof.Rack.strictMediaType"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_retry_after_invalid"],
        ["theorem", "RackProof.Rack.strictMediaType_sound"],
        ["theorem", "RackProof.Rack.strictMediaType_empty_param"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §3.3 — docs/http/rfc9110.md#33-connections-clients-and-servers
    Rule.new(
      id: "HTTP-CONNECTION-NO-CARRYOVER",
      spec: "http/rfc9110.md#33-connections-clients-and-servers",
      sentences: [
        "As a result, a server MUST NOT assume that two requests on the same connection are from the same user agent unless the connection is secured and specific to that agent."
      ],
      lean: [["definition", "RackProof.Rack.noCarryover"], ["definition", "RackProof.Rack.judgeConnectionGo"], ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\nX-First: one\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §4.1 — docs/http/rfc9110.md#41-uri-references
    Rule.new(
      id: "HTTP-REQUEST-LINE-8000",
      spec: "http/rfc9110.md#41-uri-references",
      sentences: [
        "It is RECOMMENDED that all senders and recipients support, at a minimum, URIs with lengths of 8000 octets in protocol elements."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §4.2.1 — docs/http/rfc9110.md#421-http-uri-scheme
    Rule.new(
      id: "HTTP-URI-EMPTY-HOST",
      spec: "http/rfc9110.md#421-http-uri-scheme",
      sentences: [
        "A recipient that processes such a URI reference MUST reject it as invalid."
      ],
      lean: [["definition", "RackProof.Rack.hasEmptyHost"], ["definition", "RackProof.Rack.decide"]],
      input: "GET http://:80/x HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §4.2.3 — docs/http/rfc9110.md#423-https-normalization-and-comparison
    Rule.new(
      id: "HTTP-URI-NORMALIZATION",
      spec: "http/rfc9110.md#423-https-normalization-and-comparison",
      sentences: [
        "For example, the following three URIs are equivalent:",
        "Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource, and any HTTP component MAY perform normalization."
      ],
      lean: [["definition", "RackProof.Rack.pathVariants"], ["definition", "RackProof.Rack.queryVariants"], ["definition", "RackProof.Rack.removeDotSegments"]],
      input: "GET /a/./%7euser HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §4.2.4 — docs/http/rfc9110.md#424-deprecation-of-userinfo-in-https-uris
    Rule.new(
      id: "HTTP-TARGET-USERINFO",
      spec: "http/rfc9110.md#424-deprecation-of-userinfo-in-https-uris",
      sentences: [
        "Before making use of an \"http\" or \"https\" URI reference received from an untrusted source, a recipient SHOULD parse for userinfo and treat its presence as an error; it is likely being used to obscure the authority for the sake of phishing attacks."
      ],
      lean: [["definition", "RackProof.Rack.hasUserinfo"], ["definition", "RackProof.Rack.decide"]],
      input: "GET http://user:pass@example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.3 — docs/http/rfc9110.md#53-field-order
    Rule.new(
      id: "HTTP-RESPONSE-FIELD-NOT-REPEATED",
      spec: "http/rfc9110.md#53-field-order",
      sentences: [
        "This means that, aside from the well-known exception noted below, a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list (i.e., at least one alternative of the field's definition allows a comma-separated list, such as an ABNF rule of #(values) defined in Section 5.6.1)."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.4 — docs/http/rfc9110.md#54-field-limits
    Rule.new(
      id: "HTTP-FIELDS-TOO-LARGE",
      spec: "http/rfc9110.md#54-field-limits",
      sentences: [
        "A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code."
      ],
      lean: [["definition", "RackProof.Rack.sizeRefusals"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Long: vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv\r\n\r\n"
    ),

    # RFC 9110 §5.5 — docs/http/rfc9110.md#55-field-values
    Rule.new(
      id: "HTTP-FIELD-VALUE-CONTROL",
      spec: "http/rfc9110.md#55-field-values",
      sentences: [
        "Field values containing other CTL characters are also invalid; however, recipients MAY retain such characters for the sake of robustness when they appear within a safe context (e.g., an application-specific quoted string that will not be processed by any downstream HTTP parser)."
      ],
      lean: [["definition", "RackProof.Rack.cleanValue"], ["definition", "RackProof.HTTP.trailerSection"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Ctl: a\x01b\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-FIELD-VALUE-NUL",
      spec: "http/rfc9110.md#55-field-values",
      sentences: [
        "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."
      ],
      lean: [["definition", "RackProof.Rack.cleanValue"], ["definition", "RackProof.HTTP.trailerSection"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Nul: a\x00b\r\n\r\n"
    ),

    # RFC 9110 §5.6.1.1 — docs/http/rfc9110.md#5611-sender-requirements
    Rule.new(
      id: "HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT",
      spec: "http/rfc9110.md#5611-sender-requirements",
      sentences: [
        "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.6.1.2 — docs/http/rfc9110.md#5612-recipient-requirements
    Rule.new(
      id: "HTTP-LIST-EMPTY-ELEMENTS",
      spec: "http/rfc9110.md#5612-recipient-requirements",
      sentences: [
        "A recipient MUST parse and ignore a reasonable number of empty list elements: enough to handle common mistakes by senders that merge values, but not so much that they could be used as a denial-of-service mechanism."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: , chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),

    # RFC 9110 §5.6.3 — docs/http/rfc9110.md#563-whitespace
    Rule.new(
      id: "HTTP-FIELD-WHITESPACE-NORMALIZED",
      spec: "http/rfc9110.md#563-whitespace",
      sentences: [
        "Any content known to be defined as OWS or RWS MAY be replaced with a single SP before interpreting it or forwarding the message downstream."
      ],
      lean: [["definition", "RackProof.Rack.normalizedPattern"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nAccept: text/html,  application/json\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-COMMON-FORM",
      spec: "http/rfc9110.md#563-whitespace",
      sentences: [
        "For protocol elements where optional whitespace is preferred to improve readability, a sender SHOULD generate the optional whitespace as a single SP; otherwise, a sender SHOULD NOT generate optional whitespace except as needed to overwrite invalid or unwanted protocol elements during in-place message filtering."
      ],
      lean: [
        ["definition", "RackProof.Rack.quotedStringResponseFields"],
        ["definition", "RackProof.Rack.quotedPairsNecessary"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_quotedPairs_scoped"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.6.7 — docs/http/rfc9110.md#567-datetime-formats
    Rule.new(
      id: "HTTP-RESPONSE-DATE-FORMAT",
      spec: "http/rfc9110.md#567-datetime-formats",
      sentences: [
        "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §6.2 — docs/http/rfc9110.md#62-control-data
    Rule.new(
      id: "HTTP-RESPONSE-VERSION",
      spec: "http/rfc9110.md#62-control-data",
      sentences: [
        "A server SHOULD send a response version equal to the highest version to which the server is conformant that has a major version less than or equal to the one received in the request."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-VERSION-CONFORMANT",
      spec: "http/rfc9110.md#62-control-data",
      sentences: [
        "A server MUST NOT send a version to which it is not conformant."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-VERSION-MINOR",
      spec: "http/rfc9110.md#62-control-data",
      sentences: [
        "A recipient that receives a message with a major version number that it implements and a minor version number higher than what it implements SHOULD process the message as if it were in the highest minor version within that major version to which the recipient is conformant."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.2\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §6.5.1 — docs/http/rfc9110.md#651-limitations-on-use-of-trailers
    Rule.new(
      id: "HTTP-RESPONSE-TRAILER-FIELDS",
      spec: "http/rfc9110.md#651-limitations-on-use-of-trailers",
      sentences: [
        "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header field name's definition permits the field to be sent in trailers."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRAILER-NOT-MERGED",
      spec: "http/rfc9110.md#651-limitations-on-use-of-trailers",
      sentences: [
        "A recipient MUST NOT merge a trailer field into a header section unless the recipient understands the corresponding header field definition and that definition explicitly permits and defines how trailer field values can be safely merged."
      ],
      lean: [["definition", "RackProof.HTTP.trailerSection"], ["definition", "RackProof.Rack.expectations"], ["theorem", "RackProof.Rack.judge_trailers_not_merged"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: t\r\nHost: evil.example\r\n\r\n"
    ),

    # RFC 9110 §6.6.1 — docs/http/rfc9110.md#661-date
    Rule.new(
      id: "HTTP-DATE-ACCURATE",
      spec: "http/rfc9110.md#661-date",
      sentences: [
        "Date: Tue, 15 Nov 1994 08:12:31 GMT",
        "A sender that generates a Date header field SHOULD generate its field value as the best available approximation of the date and time of message generation."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-DATE-ORIGIN",
      spec: "http/rfc9110.md#661-date",
      sentences: [
        "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses, and MAY generate a Date header field in 1xx (Informational) and 5xx (Server Error) responses."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §6.6.2 — docs/http/rfc9110.md#662-trailer
    Rule.new(
      id: "HTTP-RESPONSE-TRAILER-DECLARED",
      spec: "http/rfc9110.md#662-trailer",
      sentences: [
        "A sender that intends to generate one or more trailer fields in a message SHOULD generate a Trailer header field in the header section of that message to indicate which fields might be present in the trailers."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §7.4 & §15.5.20 — docs/http/rfc9110.md#74-rejecting-misdirected-requests
    Rule.new(
      id: "HTTP-MISDIRECTED-HTTPS",
      spec: "http/rfc9110.md#74-rejecting-misdirected-requests",
      sentences: [
        "Unless the connection is from a trusted gateway, an origin server MUST reject a request if any scheme-specific requirements for the target URI are not met.",
        "In particular, a request for an \"https\" resource MUST be rejected unless it has been received over a connection that has been secured via a certificate valid for that target URI's origin, as defined by Section 4.2.2.",
        "An origin server (or gateway acting on behalf of the origin server) sends 421 to reject a target URI that does not match an origin for which the server has been configured (Section 4.3.1) or does not match the connection context over which the request was received (Section 7.4)."
      ],
      lean: [["definition", "RackProof.Rack.isHttpsTarget"], ["definition", "RackProof.Rack.decide"]],
      input: "GET https://example.org/x HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §7.6.1 — docs/http/rfc9110.md#761-connection
    Rule.new(
      id: "HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY",
      spec: "http/rfc9110.md#761-connection",
      sentences: [
        "This includes but is not limited to:",
        "Proxy-Connection (Appendix C.",
        "Keep-Alive (Section 19.7.1 of [RFC2068])",
        "Transfer-Encoding (Section 6.1 of [HTTP/1.1])",
        "Upgrade (Section 7.8)",
        "A sender MUST NOT send a connection option corresponding to a field that is intended for all recipients of the content."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-HOP-FIELD-LISTED",
      spec: "http/rfc9110.md#761-connection",
      sentences: [
        "When a field aside from Connection is used to supply control information for or about the current connection, the sender MUST list the corresponding field name within the Connection header field."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §7.8 — docs/http/rfc9110.md#78-upgrade
    Rule.new(
      id: "HTTP-UPGRADE-101-HEADER",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "A server that sends a 101 (Switching Protocols) response MUST send an Upgrade header field to indicate the new protocol(s) to which the connection is being switched; if multiple protocol layers are being switched, the sender MUST list the protocols in layer-ascending order."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-UPGRADE-426",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "A server that sends a 426 (Upgrade Required) response MUST send an Upgrade header field to indicate the acceptable protocols, in order of descending preference."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-UPGRADE-EXPECT-CONTINUE",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "If a server receives both an Upgrade and an Expect header field with the \"100-continue\" expectation (Section 10.1.1), the server MUST send a 100 (Continue) response before sending a 101 (Switching Protocols) response."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-UPGRADE-IGNORED-IN-1.0",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "A server that receives an Upgrade header field in an HTTP/1.0 request MUST ignore that Upgrade field."
      ],
      lean: [["definition", "RackProof.Rack.environmentFacts"]],
      input: "GET /chat HTTP/1.0\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-UPGRADE-ONLY-OFFERED",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "A server MUST NOT switch to a protocol that was not indicated by the client in the corresponding request's Upgrade header field.",
        "A sender of Upgrade MUST also send an \"Upgrade\" connection option in the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field."
      ],
      lean: [
        ["definition", "RackProof.Rack.upgradeProtocols"],
        ["definition", "RackProof.Rack.environmentFacts"],
        ["definition", "RackProof.Rack.respond"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_101_without_connection_upgrade"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §8.3 — docs/http/rfc9110.md#83-content-type
    Rule.new(
      id: "HTTP-RESPONSE-CONTENT-TYPE",
      spec: "http/rfc9110.md#83-content-type",
      sentences: [
        "An example of the field is",
        "Content-Type: text/html; charset=ISO-8859-4",
        "A sender that generates a message containing content SHOULD generate a Content-Type header field in that message unless the intended media type of the enclosed representation is unknown to the sender."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §8.6 — docs/http/rfc9110.md#86-content-length
    Rule.new(
      id: "HTTP-CONTENT-LENGTH-OVERFLOW",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "Since there is no predefined limit to the length of content, a recipient MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows or precision loss due to integer conversion (Section 17.5)."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decimal?"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 18446744073709551621\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-CONTENT-LENGTH-REPEATED",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "Likewise, a sender MUST NOT forward a message with a Content-Length header field value that does not match the ABNF above, with one exception: a recipient of a Content-Length header field value consisting of the same decimal value repeated as a comma-separated list (e.g, \"Content-Length: 42, 42\") MAY either reject the message as invalid or replace that invalid field value with a single instance of the decimal value, since this likely indicates that a duplicate was generated or combined by an upstream message processor."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 5\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-HEAD-CONTENT-LENGTH",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-CONTENT-LENGTH-304",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "A server MAY send a Content-Length header field in a 304 (Not Modified) response to a conditional GET request (Section 15.4.5); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a 200 (OK) response to the same request."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: *\r\n\r\n",
      respond: "The application answers with status 200 and then with status 304."
    ),
    Rule.new(
      id: "HTTP-RESPONSE-CONTENT-LENGTH-KNOWN",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "Aside from the cases defined above, in the absence of Transfer-Encoding, an origin server SHOULD send a Content-Length header field when the content size is known prior to sending the complete header section."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.1 — docs/http/rfc9110.md#91-overview
    Rule.new(
      id: "HTTP-METHOD-NOT-IMPLEMENTED",
      spec: "http/rfc9110.md#91-overview",
      sentences: [
        "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "BREW / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-METHODS-GET-HEAD",
      spec: "http/rfc9110.md#91-overview",
      sentences: [
        "All general-purpose servers MUST support the methods GET and HEAD."
      ],
      lean: [
        ["definition", "RackProof.Rack.mandatoryMethods"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_own_get_head_501"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.3.2 — docs/http/rfc9110.md#932-head
    Rule.new(
      id: "HTTP-HEAD-NO-CONTENT",
      spec: "http/rfc9110.md#932-head",
      sentences: [
        "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
      ],
      lean: [
        ["definition", "RackProof.Rack.responseFor"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["definition", "RackProof.Rack.judgeResponse"],
        ["theorem", "RackProof.Rack.judgeResponse_head_unexpected_body"]
      ],
      input: "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-HEAD-SAME-FIELDS",
      spec: "http/rfc9110.md#932-head",
      sentences: [
        "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET."
      ],
      lean: [["definition", "RackProof.Rack.sameFields"], ["definition", "RackProof.Rack.judgeConnectionGo"], ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]],
      input: "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\nHEAD /page HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.3.6 — docs/http/rfc9110.md#936-connect
    Rule.new(
      id: "HTTP-CONNECT-PORT",
      spec: "http/rfc9110.md#936-connect",
      sentences: [
        "CONNECT uses a special form of request target, unique to this method, consisting of only the host and port number of the tunnel destination, separated by a colon.",
        "CONNECT server.example.com:80 HTTP/1.1 Host: server.example.com",
        "A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "CONNECT example.com: HTTP/1.1\r\nHost: example.com:\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CONNECT-RESPONSE",
      spec: "http/rfc9110.md#936-connect",
      sentences: [
        "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT."
      ],
      lean: [
        ["definition", "RackProof.Rack.responseFor"],
        ["definition", "RackProof.Rack.respond"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_connect_2xx_no_framing"]
      ],
      input: "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
    ),

    # RFC 9110 §9.3.7 — docs/http/rfc9110.md#937-options
    Rule.new(
      id: "HTTP-RESPONSE-OPTIONS-ALLOW",
      spec: "http/rfc9110.md#937-options",
      sentences: [
        "A server generating a successful response to OPTIONS SHOULD send any header that might indicate optional features implemented by the server and applicable to the target resource (e.g., Allow), including potential extensions not defined by this specification."
      ],
      lean: [
        ["definition", "RackProof.Rack.optionsFeatureFields"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_own_options_2xx_allow"]
      ],
      input: "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.3.8 — docs/http/rfc9110.md#938-trace
    Rule.new(
      id: "HTTP-TRACE-LOOPBACK",
      spec: "http/rfc9110.md#938-trace",
      sentences: [
        "The final recipient of the request SHOULD reflect the message received, excluding some fields described below, back to the client as the content of a 200 (OK) response.",
        "The \"message/http\" format (Section 10.1 of [HTTP/1.1]) is one way to do so.",
        "A client MUST NOT send content in a TRACE request."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §10.1.1 — docs/http/rfc9110.md#1011-expect
    Rule.new(
      id: "HTTP-CLOSE-ANNOUNCED",
      spec: "http/rfc9110.md#1011-expect",
      sentences: [
        "A server that responds with a final status code before reading the entire request content SHOULD indicate whether it intends to close the connection (e.g., see Section 9.6 of [HTTP/1.1]) or continue reading the request content."
      ],
      lean: [["definition", "RackProof.Rack.afterRules"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-EXPECT-CONTINUE",
      spec: "http/rfc9110.md#1011-expect",
      sentences: [
        "A server MAY omit sending a 100 (Continue) response if it has already received some or all of the content for the corresponding request, or if the framing indicates that there is no content."
      ],
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-EXPECT-UNKNOWN",
      spec: "http/rfc9110.md#1011-expect",
      sentences: [
        "A server that receives an Expect field value containing a member other than 100-continue MAY respond with a 417 (Expectation Failed) status code to indicate that the unexpected expectation cannot be met."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nExpect: something-else\r\n\r\n"
    ),

    # RFC 9110 §10.1.4 — docs/http/rfc9110.md#1014-te
    Rule.new(
      id: "HTTP-RESPONSE-TE-NEGOTIATED",
      spec: "http/rfc9110.md#1014-te",
      sentences: [
        "TE is also used within HTTP/1.1 to advise servers about which transfer codings the client is able to accept in a response.",
        "As of publication, only HTTP/1.1 uses transfer codings (see Section 7 of [HTTP/1.1])."
      ],
      lean: [
        ["definition", "RackProof.Rack.isZeroQvalue"],
        ["definition", "RackProof.Rack.teMemberAcceptable"],
        ["definition", "RackProof.Rack.teAccepts"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.isZeroQvalue_max_3_digits"],
        ["theorem", "RackProof.Rack.teMemberAcceptable_quoted_param"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: TE\r\nTE: trailers\r\n\r\n"
    ),

    # RFC 9110 §10.2.1 — docs/http/rfc9110.md#1021-allow
    Rule.new(
      id: "HTTP-RESPONSE-405-ALLOW",
      spec: "http/rfc9110.md#1021-allow",
      sentences: [
        "An origin server MUST generate an Allow header field in a 405 (Method Not Allowed) response and MAY do so in any other response."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §11.6.1 — docs/http/rfc9110.md#1161-www-authenticate
    Rule.new(
      id: "HTTP-RESPONSE-401-CHALLENGE",
      spec: "http/rfc9110.md#1161-www-authenticate",
      sentences: [
        "A server generating a 401 (Unauthorized) response MUST send a WWW-Authenticate header field containing at least one challenge."
      ],
      lean: [
        ["definition", "RackProof.Rack.isChallengeList"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_own_401_challenge"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §13.1.1 — docs/http/rfc9110.md#1311-if-match
    Rule.new(
      id: "HTTP-PRECONDITION-FIELDS-DELIVERED",
      spec: "http/rfc9110.md#1311-if-match",
      sentences: [
        "When an origin server receives a request that selects a representation and that request includes an If-Match header field, the origin server MUST evaluate the If-Match condition per Section 13.2 prior to performing the method."
      ],
      lean: [["definition", "RackProof.Rack.preconditionFields"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: *\r\n\r\n"
    ),

    # RFC 9110 §15.2 — docs/http/rfc9110.md#152-informational-1xx
    Rule.new(
      id: "HTTP-NO-1XX-TO-1.0",
      spec: "http/rfc9110.md#152-informational-1xx",
      sentences: [
        "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nok"
    ),

    # RFC 9110 §15.3.6 — docs/http/rfc9110.md (§15.3.6)
    Rule.new(
      id: "HTTP-RESPONSE-205-NO-CONTENT",
      spec: "http/rfc9110.md#1536-205-reset-content",
      sentences: [
        "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application answers with status 205 and no content."
    ),

    # RFC 9110 §15.3.7 — docs/http/rfc9110.md (§15.3.7)
    Rule.new(
      id: "HTTP-RESPONSE-206-FIELDS",
      spec: "http/rfc9110.md#1537-206-partial-content",
      sentences: [
        "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary.",
        "Otherwise, a sender MUST generate all of the representation header fields that would have been sent in a 200 (OK) response to the same request."
      ],
      lean: [
        ["definition", "RackProof.Rack.partialContentFields"],
        ["definition", "RackProof.Rack.partialContent"],
        ["definition", "RackProof.Rack.responseFor"],
        ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\nRange: bytes=0-1\r\n\r\n",
      respond: "The application answers with status 200 and then with status 206."
    ),
    Rule.new(
      id: "HTTP-RESPONSE-206-IF-RANGE",
      spec: "http/rfc9110.md#1537-206-partial-content",
      sentences: [
        "A sender that generates a 206 response to a request with an If-Range header field SHOULD NOT generate other representation header fields beyond those required because the client already has a prior response containing those header fields."
      ],
      lean: [
        ["definition", "RackProof.Rack.representationFields"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_206_if_range_extra_rep"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.3.7.1 — docs/http/rfc9110.md#15371-single-part
    Rule.new(
      id: "HTTP-RESPONSE-206-CONTENT-RANGE",
      spec: "http/rfc9110.md#15371-single-part",
      sentences: [
        "If a single part is being transferred, the server generating the 206 response MUST generate a Content-Range header field, describing what range of the selected representation is enclosed, and a content consisting of the range."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nRange: bytes=0-4\r\n\r\n"
    ),

    # RFC 9110 §15.3.7.2 — docs/http/rfc9110.md#15372-multiple-parts
    Rule.new(
      id: "HTTP-RESPONSE-206-MULTIPART",
      spec: "http/rfc9110.md#15372-multiple-parts",
      sentences: [
        "If multiple parts are being transferred, the server generating the 206 response MUST generate \"multipart/byteranges\" content, as defined in Section 14.6, and a Content-Type header field containing the \"multipart/byteranges\" media type and its required boundary parameter.",
        "A server MUST NOT generate a multipart response to a request for a single range, since a client that does not request multiple parts might not support multipart responses."
      ],
      lean: [
        ["definition", "RackProof.Rack.hasBoundaryParam"],
        ["definition", "RackProof.Rack.isSingleRangeRequest"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_206_multipart_boundary"],
        ["theorem", "RackProof.Rack.judgeWritten_206_multipart_single_range"]
      ],
      input: "GET /page HTTP/1.1\r\nHost: example.com\r\nRange: bytes=0-1, 3-4\r\n\r\n"
    ),

    # RFC 9110 §15.4.2 — docs/http/rfc9110.md#1542-301-moved-permanently
    Rule.new(
      id: "HTTP-RESPONSE-301-LOCATION",
      spec: "http/rfc9110.md#1542-301-moved-permanently",
      sentences: [
        "The server SHOULD generate a Location header field in the response containing a preferred URI reference for the new permanent URI."
      ],
      lean: [
        ["definition", "RackProof.Rack.isUriReference"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.judgeWritten_own_301_location_syntax"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.4.5 — docs/http/rfc9110.md#1545-304-not-modified
    Rule.new(
      id: "HTTP-RESPONSE-304-FIELDS",
      spec: "http/rfc9110.md#1545-304-not-modified",
      sentences: [
        "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request:",
        "Content-Location, Date, ETag, and Vary",
        "Cache-Control and Expires (see [CACHING])",
        "Since the goal of a 304 response is to minimize information transfer when the recipient already has one or more cached representations, a sender SHOULD NOT generate representation metadata other than the above listed fields unless said metadata exists for the purpose of guiding cache updates (e.g., Last-Modified might be useful if the response does not have an ETag field)."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application answers with status 304 and no content."
    ),

    # RFC 9110 §15.5 — docs/http/rfc9110.md#155-client-error-4xx
    Rule.new(
      id: "HTTP-ERROR-RESPONSE-EXPLANATION",
      spec: "http/rfc9110.md#155-client-error-4xx",
      sentences: [
        "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.5.9 — docs/http/rfc9110.md#1559-408-request-timeout
    Rule.new(
      id: "HTTP-RESPONSE-408-CLOSE",
      spec: "http/rfc9110.md#1559-408-request-timeout",
      sentences: [
        "The 408 (Request Timeout) status code indicates that the server did not receive a complete request message within the time that it was prepared to wait."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.5.14 — docs/http/rfc9110.md#15514-413-content-too-large
    Rule.new(
      id: "HTTP-CONTENT-TOO-LARGE",
      spec: "http/rfc9110.md#15514-413-content-too-large",
      sentences: [
        "The server MAY terminate the request, if the protocol version in use allows it; otherwise, the server MAY close the connection."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
    ),

    # RFC 9110 §15.5.17 — docs/http/rfc9110.md#15517-416-range-not-satisfiable
    Rule.new(
      id: "HTTP-RESPONSE-416-CONTENT-RANGE",
      spec: "http/rfc9110.md#15517-416-range-not-satisfiable",
      sentences: [
        "A server that generates a 416 response to a byte-range request SHOULD generate a Content-Range header field specifying the current length of the selected representation (Section 14.4)."
      ],
      lean: [["definition", "RackProof.Rack.isUnsatisfiedByteRange"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nRange: bytes=500-999\r\n\r\n"
    ),

    # RFC 9110 §15.6.6 — docs/http/rfc9110.md#1566-505-http-version-not-supported
    Rule.new(
      id: "HTTP-VERSION-MAJOR",
      spec: "http/rfc9110.md#1566-505-http-version-not-supported",
      sentences: [
        "The 505 (HTTP Version Not Supported) status code indicates that the server does not support, or refuses to support, the major version of HTTP that was used in the request message."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/2.0\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §2.2 — docs/http/rfc9112.md#22-message-parsing
    Rule.new(
      id: "HTTP-LEADING-EMPTY-LINE",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "In the interest of robustness, a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty line (CRLF) received prior to the request-line."
      ],
      lean: [["definition", "RackProof.Rack.lenientScan"]],
      input: "\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-LINE-TERMINATOR",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR."
      ],
      lean: [["definition", "RackProof.HTTP.scan"], ["theorem", "RackProof.HTTP.scan_sound"], ["definition", "RackProof.Rack.lenientScan"], ["definition", "RackProof.Rack.lenientOutcome"]],
      input: "GET / HTTP/1.1\nHost: example.com\n\n"
    ),
    Rule.new(
      id: "HTTP-MALFORMED-CLOSE",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
      ],
      lean: [["definition", "RackProof.Rack.lenientOutcome"]],
      input: "GET / HTTP/1.1\nHost: example.com\n\n"
    ),
    Rule.new(
      id: "HTTP-OCTET-PARSING",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset of US-ASCII [USASCII]."
      ],
      lean: [
        ["definition", "RackProof.Rack.hasObsText"],
        ["definition", "RackProof.Rack.expectations"],
        ["definition", "RackProof.Rack.decide"]
      ],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Bin: \xe9\xff\x80\xa0\r\n\r\n".b
    ),
    Rule.new(
      id: "HTTP-WHITESPACE-BEFORE-FIELDS",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "A recipient that receives whitespace between the start-line and the first header field MUST either reject the message as invalid or consume each whitespace-preceded line without further processing of it (i.e., ignore the entire line, along with any subsequent lines preceded by whitespace, until a properly formed header field is received or the header section is terminated)."
      ],
      lean: [["definition", "RackProof.Rack.lenientFields"]],
      input: "GET / HTTP/1.1\r\n not a field\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §2.3 — docs/http/rfc9112.md#23-http-version
    Rule.new(
      id: "HTTP-VERSION-SYNTAX",
      spec: "http/rfc9112.md#23-http-version",
      sentences: [
        "The version of an HTTP/1.x message is indicated by an HTTP-version field in the start-line.",
        "HTTP-version is case-sensitive."
      ],
      lean: [
        ["definition", "RackProof.Rack.isHttpVersion"],
        ["definition", "RackProof.Rack.isBadHttpVersionLine"],
        ["definition", "RackProof.Rack.lenient"],
        ["theorem", "RackProof.Rack.isHttpVersion_iff"]
      ],
      input: "GET / HTTP/1.10\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3 — docs/http/rfc9112.md#3-request-line
    Rule.new(
      id: "HTTP-REQUEST-LINE-WHITESPACE",
      spec: "http/rfc9112.md#3-request-line",
      sentences: [
        "Although the request-line grammar rule requires that each of the component elements be separated by a single SP octet, recipients MAY instead parse on whitespace-delimited word boundaries and, aside from the CRLF terminator, treat any form of whitespace as the SP separator while ignoring preceding or trailing whitespace; such whitespace includes one or more of the following octets: SP, HTAB, VT (%x0B), FF (%x0C), or bare CR."
      ],
      lean: [["definition", "RackProof.Rack.lenientRequestLine"]],
      input: "GET  /  HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TARGET-TOO-LONG",
      spec: "http/rfc9112.md#3-request-line",
      sentences: [
        "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a 414 (URI Too Long) status code (see Section 15.5.15 of [HTTP])."
      ],
      lean: [["definition", "RackProof.Rack.sizeRefusals"]],
      input: "GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3.2 — docs/http/rfc9112.md#32-request-target
    Rule.new(
      id: "HTTP-HOST-DUPLICATE",
      spec: "http/rfc9112.md#32-request-target",
      sentences: [
        "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.org\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-HOST-INVALID",
      spec: "http/rfc9112.md#32-request-target",
      sentences: [
        "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."
      ],
      lean: [["definition", "RackProof.Rack.isHostValue"], ["definition", "RackProof.Rack.hasHostPortOverflow"], ["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-HOST-MISSING",
      spec: "http/rfc9112.md#32-request-target",
      sentences: [
        "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-REQUEST-TARGET-INVALID",
      spec: "http/rfc9112.md#32-request-target",
      sentences: [
        "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.",
        "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."
      ],
      lean: [
        ["definition", "RackProof.Rack.classifyTarget"],
        ["definition", "RackProof.Rack.decide"],
        ["definition", "RackProof.Rack.autocorrectTarget"],
        ["definition", "RackProof.Rack.decideCorrecting"]
      ],
      input: "GET /page#fragment HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3.2.2 — docs/http/rfc9112.md#322-absolute-form
    Rule.new(
      id: "HTTP-TARGET-ABSOLUTE-FORM",
      spec: "http/rfc9112.md#322-absolute-form",
      sentences: [
        "A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy."
      ],
      lean: [
        ["definition", "RackProof.Rack.stripHierarchicalScheme"],
        ["definition", "RackProof.Rack.classifyTarget"],
        ["definition", "RackProof.Rack.targetParts"]
      ],
      input: "GET http://example.org/a?b HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3.3 — docs/http/rfc9112.md#33-reconstructing-the-target-uri
    Rule.new(
      id: "HTTP-EMPTY-AUTHORITY",
      spec: "http/rfc9112.md#33-reconstructing-the-target-uri",
      sentences: [
        "If there is no Host header field or if its field value is empty or invalid, the target URI's authority component is empty.",
        "If the target URI's authority component is empty and its URI scheme requires a non-empty authority (as is the case for \"http\" and \"https\"), the server can reject the request or determine whether a configured default applies that is consistent with the incoming connection's context."
      ],
      lean: [["definition", "RackProof.Rack.hasEmptyHostValue"], ["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: \r\n\r\n"
    ),

    # RFC 9112 §5.1 — docs/http/rfc9112.md#51-field-line-parsing
    Rule.new(
      id: "HTTP-FIELD-WS-BEFORE-COLON",
      spec: "http/rfc9112.md#51-field-line-parsing",
      sentences: [
        "A server MUST reject, with a response status code of 400 (Bad Request), any received request message that contains whitespace between a header field name and colon."
      ],
      lean: [["definition", "RackProof.HTTP.parseFieldLine"], ["theorem", "RackProof.HTTP.parseFieldLine_some"], ["definition", "RackProof.Rack.lenientFields"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Spaced : value\r\n\r\n"
    ),

    # RFC 9112 §5.2 — docs/http/rfc9112.md#52-obsolete-line-folding
    Rule.new(
      id: "HTTP-OBS-FOLD",
      spec: "http/rfc9112.md#52-obsolete-line-folding",
      sentences: [
        "A server that receives an obs-fold in a request message that is not within a \"message/http\" container MUST either reject the message by sending a 400 (Bad Request), preferably with a representation explaining that obsolete line folding is unacceptable, or replace each received obs-fold with one or more SP octets prior to interpreting the field value or forwarding the message downstream."
      ],
      lean: [["definition", "RackProof.Rack.lenientFields"], ["definition", "RackProof.Rack.foldedField"], ["definition", "RackProof.HTTP.trailerSection"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Folded: one\r\n two\r\n\r\n"
    ),

    # RFC 9112 §6.1 — docs/http/rfc9112.md#61-transfer-encoding
    Rule.new(
      id: "HTTP-NO-CHUNKED-TO-1.0",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-CHUNKED-ONCE",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "A sender MUST NOT apply the chunked transfer coding more than once to a message body (i.e., chunking an already chunked message is not allowed)."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-TRANSFER-CODING-FINAL",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-CODING-UNKNOWN",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "Any recipient along the request/response chain MAY decode the received transfer coding(s) or apply additional transfer coding(s) to the message body, assuming that corresponding changes are made to the Transfer-Encoding field value.",
        "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decide"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-CLOSE",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decide"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-IN-1.0",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n"
    ),

    # RFC 9112 §6.2 — docs/http/rfc9112.md#62-content-length
    Rule.new(
      id: "HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE",
      spec: "http/rfc9112.md#62-content-length",
      sentences: [
        "A sender MUST NOT send a Content-Length header field in any message that contains a Transfer-Encoding header field."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §6.3 — docs/http/rfc9112.md#63-message-body-length
    Rule.new(
      id: "HTTP-BODY-INCOMPLETE",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-CONTENT-LENGTH-INVALID",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value)."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decimal?"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-FRAMING-ERROR-CLOSE",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-LENGTH-REQUIRED",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "A server MAY reject a request that contains a message body but not a Content-Length by responding with 411 (Length Required)."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-NO-CONTENT-STATUS",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
      ],
      lean: [
        ["definition", "RackProof.Rack.responseFor"],
        ["definition", "RackProof.Rack.isNoContentStatus"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["definition", "RackProof.Rack.judgeResponse"],
        ["theorem", "RackProof.Rack.judgeWritten_204_no_framing"],
        ["theorem", "RackProof.Rack.judgeWritten_101_no_framing"],
        ["theorem", "RackProof.Rack.judgeResponse_204_unexpected_body"]
      ],
      input: "DELETE / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application answers with status 204 and no content."
    ),
    Rule.new(
      id: "HTTP-RESPONSE-LENGTH-DELIMITED",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "Since there is no way to distinguish a successfully completed, close-delimited response message from a partially received message interrupted by network failure, a server SHOULD generate encoding or length-delimited messages whenever possible."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-NOT-CHUNKED",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection."
      ],
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n"
    ),

    # RFC 9112 §7.1 — docs/http/rfc9112.md#71-chunked-transfer-coding
    Rule.new(
      id: "HTTP-CHUNK-SIZE-OVERFLOW",
      spec: "http/rfc9112.md#71-chunked-transfer-coding",
      sentences: [
        "Therefore, recipients MUST anticipate potentially large hexadecimal numerals and prevent parsing errors due to integer conversion overflows or precision loss due to integer representation."
      ],
      lean: [["definition", "RackProof.HTTP.decodeChunked"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n100000005\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CHUNKED-MALFORMED",
      spec: "http/rfc9112.md#71-chunked-transfer-coding",
      sentences: [
        "A recipient MUST be able to parse and decode the chunked transfer coding."
      ],
      lean: [["definition", "RackProof.HTTP.decodeChunked"], ["definition", "RackProof.HTTP.decodeChunks"], ["definition", "RackProof.HTTP.chunkSizeLine"], ["definition", "RackProof.HTTP.chunkExt"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CHUNKED-PARAMETERS",
      spec: "http/rfc9112.md#71-chunked-transfer-coding",
      sentences: [
        "Their presence SHOULD be treated as an error."
      ],
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decide"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked;foo=bar\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),

    # RFC 9112 §7.1.1 — docs/http/rfc9112.md#711-chunk-extensions
    Rule.new(
      id: "HTTP-CHUNK-EXT-IGNORED",
      spec: "http/rfc9112.md#711-chunk-extensions",
      sentences: [
        "A recipient MUST ignore unrecognized chunk extensions."
      ],
      lean: [["definition", "RackProof.HTTP.chunkExt"], ["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.parseChunkSizeLine"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5 ; name = value\r\nhello\r\n0\r\n\r\n"
    ),

    # RFC 9112 §7.2 — docs/http/rfc9112.md#72-transfer-codings-for-compression
    Rule.new(
      id: "HTTP-COMPRESSION-CODING-PARAMS",
      spec: "http/rfc9112.md#72-transfer-codings-for-compression",
      sentences: [
        "The compression codings do not define any parameters.",
        "The presence of parameters with any of these compression codings SHOULD be treated as an error."
      ],
      lean: [
        ["definition", "RackProof.Rack.frame"],
        ["definition", "RackProof.Rack.judgeWritten"],
        ["theorem", "RackProof.Rack.interpret_compression_coding_params_no_accept"]
      ],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip; level=1, chunked\r\n\r\n0\r\n\r\n"
    ),

    # RFC 9112 §9.3 — docs/http/rfc9112.md#93-persistence
    Rule.new(
      id: "HTTP-1.0-CLOSE",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "A client MAY send additional requests on a persistent connection until it sends or receives a \"close\" connection option or receives an HTTP/1.0 response without a \"keep-alive\" connection option."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.judgeConnection"]],
      input: "GET / HTTP/1.0\r\n\r\nGET /second HTTP/1.0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-NON-PERSISTENT-CLOSE",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "A server that does not support persistent connections MUST send the \"close\" connection option in every response message that does not have a 1xx (Informational) status code."
      ],
      lean: [["definition", "RackProof.Rack.afterRules"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-PERSISTENT-CONNECTIONS",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "HTTP implementations SHOULD support persistent connections."
      ],
      lean: [["definition", "RackProof.Rack.afterRules"], ["definition", "RackProof.Rack.judgeConnectionGo"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-READ-BODY-OR-CLOSE",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."
      ],
      lean: [["definition", "RackProof.Rack.judgeConnectionGo"], ["definition", "RackProof.Rack.relabel"], ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhelloGET /next HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application does not read the request body."
    ),

    # RFC 9112 §9.3.2 — docs/http/rfc9112.md#932-pipelining
    Rule.new(
      id: "HTTP-PIPELINE-ORDER",
      spec: "http/rfc9112.md#932-pipelining",
      sentences: [
        "A server MAY process a sequence of pipelined requests in parallel if they all have safe methods (Section 9.2.1 of [HTTP]), but it MUST send the corresponding responses in the same order that the requests were received."
      ],
      lean: [["definition", "RackProof.Rack.inOrder"], ["definition", "RackProof.Rack.judgeConnection"], ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §9.5 — docs/http/rfc9112.md#95-failures-and-timeouts
    Rule.new(
      id: "HTTP-CLIENT-CLOSE-HONORED",
      spec: "http/rfc9112.md#95-failures-and-timeouts",
      sentences: [
        "Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed."
      ],
      lean: [["definition", "RackProof.Rack.clientCloseRule"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §9.6 — docs/http/rfc9112.md#96-tear-down
    Rule.new(
      id: "HTTP-CLOSE-AFTER-CLOSE-SENT",
      spec: "http/rfc9112.md#96-tear-down",
      sentences: [
        "A server that sends a \"close\" connection option MUST initiate closure of the connection (see below) after it sends the response containing the \"close\" connection option."
      ],
      lean: [["definition", "RackProof.Rack.afterRules"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CONNECTION-CLOSE",
      spec: "http/rfc9112.md#96-tear-down",
      sentences: [
        "A server that receives a \"close\" connection option MUST initiate closure of the connection (see below) after it sends the final response to the request that contained the \"close\" connection option."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.judgeConnection"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\nGET /after HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CONNECTION-CLOSE-ANNOUNCED",
      spec: "http/rfc9112.md#96-tear-down",
      sentences: [
        "The server SHOULD send a \"close\" connection option in its final response on that connection."
      ],
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    ),

    # RFC 9931 §8 — docs/http/rfc9931.md#8-requirements-for-http-connect
    Rule.new(
      id: "HTTP-CONNECT-REJECT-CLOSE",
      spec: "http/rfc9931.md#8-requirements-for-http-connect",
      sentences: [
        "As a mitigation, proxy servers MUST close the underlying connection when rejecting a CONNECT request without processing any further requests on that connection."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.respond"]],
      input: "CONNECT example.com: HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
  ].each_with_object({}) { |rule, map| map[rule.id] = rule }.freeze
end

by_sentence = Hash.new { |h, k| h[k] = [] }
HttpSpecSteps::RULES.each_value do |rule|
  rule.sentences.each { |sentence| by_sentence[sentence] << rule.id }
end

steps(-> { {} }) do
  by_sentence.each do |sentence, ids|
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      ids.each { |id| HttpSpecSteps.verify!(id) }
      slots.empty? ? nil : (slots.size == 1 ? slots.first : slots)
    end
  end
end
