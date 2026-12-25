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
      input: "POST /submit HTTP/1.0\r\nHost: example.com\r\n\r\nhello"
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
        "Clients should be tolerant in parsing the Status-Line and servers tolerant when parsing the Request-Line.",
        "In particular, they should accept any amount of SP or HT characters between fields, even though only a single SP is required."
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
      extra_specs: {
        "http/rfc6455.md#422-sending-the-servers-opening-handshake" => [
          "Extensions not listed by the client MUST NOT be listed."
        ]
      },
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
        "To provide support for a zone identifier, the existing syntax of IPv6address is retained, and a zone identifier may be added optionally to any literal address.",
        "This syntax allows flexibility for unknown future uses.",
        "The rule quoted above from the previous URI syntax specification [RFC3986] is replaced by three rules:"
      ],
      code_blocks: {
        "http/rfc3986.md#322-host" => [
          { intro: "In anticipation of future, as-yet-undefined IP literal address formats, an implementation may use an optional version flag to indicate such a format explicitly rather than rely on heuristic determination.", code: "IP-literal = \"[\" ( IPv6address / IPvFuture  ) \"]\"" }
        ],
        "http/rfc6874.md#2-specification" => [
          { intro: "The rule quoted above from the previous URI syntax specification [RFC3986] is replaced by three rules:", code: "IP-literal = \"[\" ( IPv6address / IPv6addrz / IPvFuture  ) \"]\"" },
          { intro: "The rule quoted above from the previous URI syntax specification [RFC3986] is replaced by three rules:", code: "ZoneID = 1*( unreserved / pct-encoded )" },
          { intro: "The rule quoted above from the previous URI syntax specification [RFC3986] is replaced by three rules:", code: "IPv6addrz = IPv6address \"%25\" ZoneID" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1024-server" => [
          "An origin server MAY generate a Server header field in its responses."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#22-basic-rules" => [
          "However, folding of header lines is not expected by some applications, and should not be generated by HTTP/1.0 applications.",
          "These special characters must be in a quoted string to be used within a parameter value.",
          "Comments may be included in some HTTP header fields by surrounding the comment text with parentheses."
        ],
        "http/rfc1945.md#36-media-types" => [
          "LWS must not be generated between the type and subtype, nor between an attribute and its value."
        ],
        "http/rfc1945.md#361-canonicalization-and-text-defaults" => [
          "This flexibility regarding line breaks applies only to text media in the Entity-Body; a bare CR or LF should not be substituted for CRLF within any of the HTTP control structures (such as header fields and multipart boundaries)."
        ],
        "http/rfc9110.md#563-whitespace" => [
          "A sender MUST NOT generate BWS in messages."
        ],
        "http/rfc9112.md#22-message-parsing" => [
          "A sender MUST NOT generate a bare CR (a CR character not immediately followed by LF) within any protocol elements other than the content.",
          "A sender MUST NOT send whitespace between the start-line and the first header field."
        ],
        "http/rfc9112.md#4-status-line" => [
          "A server MUST send the space that separates the status-code from the reason-phrase even when the reason-phrase is absent (i.e., the status-line would end with the space)."
        ],
        "http/rfc9112.md#52-obsolete-line-folding" => [
          "This specification deprecates such line folding except within the \"message/http\" media type (Section 10.1).",
          "A sender MUST NOT generate a message that includes line folding (i.e., that has any field line value that contains a match to the obs-fold rule) unless the message is intended for packaging within the \"message/http\" media type."
        ]
      },
      code_blocks: {
        "http/rfc1945.md#22-basic-rules" => [
          { intro: "All linear whitespace, including folding, has the same semantics as SP.", code: "LWS            = [CRLF] 1*( SP | HT )" },
          { intro: "These special characters must be in a quoted string to be used within a parameter value.", code: "word           = token | quoted-string" },
          { intro: "These special characters must be in a quoted string to be used within a parameter value.", code: "token          = 1*<any CHAR except CTLs or tspecials>" },
          { intro: "These special characters must be in a quoted string to be used within a parameter value.", code: "tspecials      = \"(\" | \")\" | \"<\" | \">\" | \"@\"\n               | \",\" | \";\" | \":\" | \"\\\" | <\">\n               | \"/\" | \"[\" | \"]\" | \"?\" | \"=\"\n               | \"{\" | \"}\" | SP | HT" }
        ],
        "http/rfc9110.md#566-parameters" => [
          { intro: "Each parameter is usually delimited by an immediately preceding semicolon.", code: "parameters      = *( OWS \";\" OWS [ parameter ] )\nparameter       = parameter-name \"=\" parameter-value\nparameter-name  = token\nparameter-value = ( token / quoted-string )" }
        ],
        "http/rfc9110.md#831-media-type" => [
          { intro: "Media types define both a data format and various processing models: how to process that data in accordance with the message context.", code: "media-type = type \"/\" subtype parameters\ntype       = token\nsubtype    = token" }
        ],
        "http/rfc9112.md#52-obsolete-line-folding" => [
          { intro: "This specification deprecates such line folding except within the \"message/http\" media type (Section 10.1).", code: "obs-fold     = OWS CRLF RWS\n             ; obsolete line folding" }
        ]
      },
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
      extra_specs: {
        "http/rfc9112.md#3-request-line" => [
          "It is RECOMMENDED that all HTTP senders and recipients support, at a minimum, request-line lengths of 8000 octets."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#422-https-uri-scheme" => [
          "A recipient that processes such a URI reference MUST reject it as invalid."
        ]
      },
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
      extra_specs: {
        "http/rfc3986.md#322-host" => [
          "Although host is case-insensitive, producers and normalizers should use lowercase for registered names and hexadecimal addresses for the sake of uniformity, while only using uppercase letters for percent-encodings."
        ],
        "http/rfc3986.md#323-port" => [
          "URI producers and normalizers should omit the port component and its \":\" delimiter if port is empty or if its value would be the same as that of the scheme's default."
        ],
        "http/rfc3986.md#622-syntax-based-normalization" => [
          "Implementations may use logic based on the definitions provided by this specification to reduce the probability of false negatives."
        ],
        "http/rfc3986.md#6221-case-normalization" => [
          "For all URIs, the hexadecimal digits within a percent-encoding triplet (e.g., \"%3a\" versus \"%3A\") are case-insensitive and therefore should be normalized to use uppercase letters for the digits A-F.",
          "When a URI uses components of the generic syntax, the component syntax equivalence rules always apply; namely, that the scheme and host are case-insensitive and therefore should be normalized to lowercase."
        ],
        "http/rfc3986.md#6222-percent-encoding-normalization" => [
          "These URIs should be normalized by decoding any percent-encoded octet that corresponds to an unreserved character, as described in Section 2.3."
        ],
        "http/rfc3986.md#6223-path-segment-normalization" => [
          "URI normalizers should remove dot-segments by applying the remove_dot_segments algorithm to the path, as described in Section 5.2.4."
        ],
        "http/rfc3986.md#623-scheme-based-normalization" => [
          "Likewise, an explicit \":port\", for which the port is empty or the default for the scheme, is equivalent to one where the port and its \":\" delimiter are elided and thus should be removed by scheme-based normalization."
        ]
      },
      code_blocks: {
        "http/rfc9110.md#423-https-normalization-and-comparison" => [
          { intro: "For example, the following three URIs are equivalent:", code: "http://example.com:80/~smith/home.html\nhttp://EXAMPLE.com/%7Esmith/home.html\nhttp://EXAMPLE.com:/%7esmith/home.html" }
        ]
      },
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
      extra_specs: {
        "http/rfc3986.md#31-scheme" => [
          "When presented with a URI that violates one or more scheme-specific restrictions, the scheme-specific resolution process should flag the reference as an error rather than ignore the unused parts; doing so reduces the number of equivalent URIs and helps detect abuses of the generic syntax, which might indicate that the URI has been constructed to mislead the user (Section 7.6)."
        ],
        "http/rfc3986.md#321-user-information" => [
          "Applications may choose to ignore or reject such data when it is received as part of a reference and should reject the storage of such data in unencrypted form."
        ],
        "http/rfc3986.md#75-sensitive-information" => [
          "A password appearing within the userinfo component is deprecated and should be considered an error (or simply ignored) except in those rare cases where the 'password' parameter is intended to be public."
        ]
      },
      lean: [["definition", "RackProof.Rack.hasUserinfo"], ["definition", "RackProof.Rack.decide"]],
      input: "GET http://user:pass@example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.3 — docs/http/rfc9110.md#53-field-order
    Rule.new(
      id: "HTTP-RESPONSE-FIELD-NOT-REPEATED",
      spec: "http/rfc9110.md#53-field-order",
      sentences: [
        "This means that, aside from the well-known exception noted below, a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list (i.e., at least one alternative of the field's definition allows a comma-separated list, such as an ABNF rule of #(values) defined in Section 5.6.1).",
        "**Note:** In practice, the \"Set-Cookie\" header field ([COOKIE]) often appears in a response message across multiple field lines and does not use the list syntax, violating the above requirements on multiple field lines with the same field name.",
        "Since it cannot be combined into a single field value, recipients ought to handle \"Set-Cookie\" as a special case while processing fields."
      ],
      extra_specs: {
        "http/rfc1945.md#42-message-headers" => [
          "Multiple HTTP-header fields with the same field-name may be present in a message if and only if the entire field-value for that header field is defined as a comma-separated list [i.e., #(values)]."
        ],
        "http/rfc6455.md#1132-sec-websocket-extensions" => [
          "However, the |Sec-WebSocket-Extensions| header field MUST NOT appear more than once in an HTTP response."
        ],
        "http/rfc6455.md#1133-sec-websocket-accept" => [
          "The |Sec-WebSocket-Accept| header MUST NOT appear more than once in an HTTP response."
        ],
        "http/rfc6455.md#1134-sec-websocket-protocol" => [
          "However, the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP response."
        ],
        "rack/rfc3875.md#634-protocol-specific-header-fields" => [
          "It SHOULD resolve any conflicts between header fields returned by the script and header fields that it would otherwise send itself."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ]
      },
      lean: [["definition", "RackProof.Rack.cleanValue"], ["definition", "RackProof.HTTP.trailerSection"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Ctl: a\x01b\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-FIELD-VALUE-NUL",
      spec: "http/rfc9110.md#55-field-values",
      sentences: [
        "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."
      ],
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#21-augmented-bnf" => [
          "Therefore, where at least one element is required, at least one non-null element must be present."
        ]
      },
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.6.1.2 — docs/http/rfc9110.md#5612-recipient-requirements
    Rule.new(
      id: "HTTP-LIST-EMPTY-ELEMENTS",
      spec: "http/rfc9110.md#5612-recipient-requirements",
      sentences: [
        "A recipient MUST parse and ignore a reasonable number of empty list elements: enough to handle common mistakes by senders that merge values, but not so much that they could be used as a denial-of-service mechanism.",
        "In other words, a recipient MUST accept lists that satisfy the following syntax:",
        "Note that because of the potential presence of empty list elements, the RFC 5234 ABNF cannot enforce the cardinality of list elements, and consequently all cases are mapped as if there was no cardinality specified."
      ],
      code_blocks: {
        "http/rfc9110.md#5612-recipient-requirements" => [
          { intro: "In other words, a recipient MUST accept lists that satisfy the following syntax:", code: "#element => [ element ] *( OWS \",\" OWS [ element ] )" }
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: , chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),

    # RFC 9110 §5.6.3 — docs/http/rfc9110.md#563-whitespace
    Rule.new(
      id: "HTTP-FIELD-WHITESPACE-NORMALIZED",
      spec: "http/rfc9110.md#563-whitespace",
      sentences: [
        "Any content known to be defined as OWS or RWS MAY be replaced with a single SP before interpreting it or forwarding the message downstream.",
        "Any content known to be defined as BWS MAY be removed before interpreting it or forwarding the message downstream."
      ],
      lean: [["definition", "RackProof.Rack.normalizedPattern"], ["definition", "RackProof.Rack.expectations"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nAccept: text/html,  application/json\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-COMMON-FORM",
      spec: "http/rfc9110.md#563-whitespace",
      sentences: [
        "For protocol elements where optional whitespace is preferred to improve readability, a sender SHOULD generate the optional whitespace as a single SP; otherwise, a sender SHOULD NOT generate optional whitespace except as needed to overwrite invalid or unwanted protocol elements during in-place message filtering.",
        "A sender SHOULD generate RWS as a single SP."
      ],
      extra_specs: {
        "http/rfc1945.md#21-augmented-bnf" => [
          "However, applications should attempt to follow \"common form\" when generating HTTP constructs, since there exist some implementations that fail to accept anything beyond the common forms."
        ],
        "http/rfc6265.md#411-syntax" => [
          "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:",
          "Note that some of the grammatical terms above reference documents that use different grammatical notations than this document (which uses ABNF from [RFC5234])."
        ],
        "http/rfc9110.md#564-quoted-strings" => [
          "A sender SHOULD NOT generate a quoted-pair in a comment except where necessary to quote parentheses [\"(\" and \")\"] and backslash octets occurring within that comment."
        ]
      },
      code_blocks: {
        "http/rfc6265.md#411-syntax" => [
          { intro: "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:", code: "set-cookie-header = \"Set-Cookie:\" SP set-cookie-string\nset-cookie-string = cookie-pair *( \";\" SP cookie-av )\ncookie-pair       = cookie-name \"=\" cookie-value\ncookie-name       = token\ncookie-value      = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )\ncookie-octet      = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E\n                      ; US-ASCII characters excluding CTLs,\n                      ; whitespace DQUOTE, comma, semicolon,\n                      ; and backslash\ntoken             = <token, defined in [RFC2616], Section 2.2>" },
          { intro: "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:", code: "cookie-av         = expires-av / max-age-av / domain-av /\n                    path-av / secure-av / httponly-av /\n                    extension-av\nexpires-av        = \"Expires=\" sane-cookie-date\nsane-cookie-date  = <rfc1123-date, defined in [RFC2616], Section 3.3.1>\nmax-age-av        = \"Max-Age=\" non-zero-digit *DIGIT\n                      ; In practice, both expires-av and max-age-av\n                      ; are limited to dates representable by the\n                      ; user agent.\nnon-zero-digit    = %x31-39\n                      ; digits 1 through 9\ndomain-av         = \"Domain=\" domain-value\ndomain-value      = <subdomain>\n                      ; defined in [RFC1034], Section 3.5, as\n                      ; enhanced by [RFC1123], Section 2.1\npath-av           = \"Path=\" path-value\npath-value        = <any CHAR except CTLs or \";\">\nsecure-av         = \"Secure\"\nhttponly-av       = \"HttpOnly\"\nextension-av      = <any CHAR except CTLs or \";\">" }
        ]
      },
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
        "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format.",
        "A sender MUST NOT generate additional whitespace in an HTTP-date beyond that specifically included as SP in the grammar."
      ],
      extra_specs: {
        "http/rfc1945.md#33-datetime-formats" => [
          "HTTP/1.0 clients and servers that parse the date value should accept all three formats, though they must never generate the third (asctime) format.",
          "All HTTP/1.0 date/time stamps must be represented in Universal Time (UT), also known as Greenwich Mean Time (GMT), without exception."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#6-response" => [
          "A Simple-Response should only be sent in response to an HTTP/0.9 Simple-Request or if the server only supports the more limited HTTP/0.9 protocol."
        ],
        "http/rfc9112.md#23-http-version" => [
          "A server MAY send an HTTP/1.0 response to an HTTP/1.1 request if it is known or suspected that the client incorrectly implements the HTTP specification and is incapable of correctly processing later version responses, such as when a client fails to parse the version number correctly or when an intermediary is known to blindly forward the HTTP-version even when it doesn't conform to the given minor version of the protocol.",
          "Such protocol downgrades SHOULD NOT be performed unless triggered by specific client attributes, such as when one or more of the request header fields (e.g., User-Agent) uniquely match the values sent by a client known to be in error."
        ],
        "rack/rfc3875.md#4116-server_protocol" => [
          "This MAY differ from the protocol version used by the server in its communication with the client."
        ]
      },
      code_blocks: {
        "http/rfc1945.md#6-response" => [
          { intro: "After receiving and interpreting a request message, a server responds in the form of an HTTP response message.", code: "Response        = Simple-Response | Full-Response" },
          { intro: "After receiving and interpreting a request message, a server responds in the form of an HTTP response message.", code: "Simple-Response = [ Entity-Body ]" },
          { intro: "After receiving and interpreting a request message, a server responds in the form of an HTTP response message.", code: "Full-Response   = Status-Line             ; Section 6.1\n                  *( General-Header       ; Section 4.3\n                   | Response-Header      ; Section 6.2\n                   | Entity-Header )      ; Section 7.1\n                  CRLF\n                  [ Entity-Body ]         ; Section 7.2" }
        ]
      },
      lean: [["definition", "RackProof.Rack.responseFor"]],
      input: "GET / HTTP/1.0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-RESPONSE-VERSION-CONFORMANT",
      spec: "http/rfc9110.md#62-control-data",
      sentences: [
        "A server MUST NOT send a version to which it is not conformant."
      ],
      extra_specs: {
        "http/rfc1945.md#31-http-version" => [
          "Applications sending Full-Request or Full-Response messages, as defined by this specification, must include an HTTP-Version of \"HTTP/1.0\"."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#652-processing-trailer-fields" => [
          "At the end of a message, a recipient MAY treat the set of received trailer fields as a data structure of name/value pairs, similar to (but separate from) the header fields."
        ],
        "http/rfc9112.md#712-chunked-trailer-section" => [
          "A recipient MUST NOT merge a received trailer field into the header section unless its corresponding header field definition explicitly permits and instructs how the trailer field value can be safely merged.",
          "A recipient that retains a received trailer field MUST either store/forward the trailer field separately from the received header fields or merge the received trailer field into the header section.",
          "The proper use and limitations of trailer fields are defined in Section 6.5 of [HTTP].",
          "A recipient that removes the chunked coding from a message MAY selectively retain or discard the received trailer fields."
        ]
      },
      code_blocks: {
        "http/rfc9112.md#712-chunked-trailer-section" => [
          { intro: "The proper use and limitations of trailer fields are defined in Section 6.5 of [HTTP].", code: "trailer-section   = *( field-line CRLF )" }
        ]
      },
      lean: [["definition", "RackProof.HTTP.trailerSection"], ["definition", "RackProof.Rack.expectations"], ["theorem", "RackProof.Rack.judge_trailers_not_merged"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: t\r\nHost: evil.example\r\n\r\n"
    ),

    # RFC 9110 §6.6.1 — docs/http/rfc9110.md#661-date
    Rule.new(
      id: "HTTP-DATE-ACCURATE",
      spec: "http/rfc9110.md#661-date",
      sentences: [
        "Date: Tue, 15 Nov 1994 08:12:31 GMT",
        "A sender that generates a Date header field SHOULD generate its field value as the best available approximation of the date and time of message generation.",
        "An example is"
      ],
      extra_specs: {
        "http/rfc1945.md#106-date" => [
          "In theory, the date should represent the moment just before the entity is generated."
        ]
      },
      code_blocks: {
        "http/rfc9110.md#661-date" => [
          { intro: "The field value is an HTTP-date, as defined in Section 5.6.7.", code: "Date = HTTP-date" }
        ]
      },
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-DATE-ORIGIN",
      spec: "http/rfc9110.md#661-date",
      sentences: [
        "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses, and MAY generate a Date header field in 1xx (Informational) and 5xx (Server Error) responses."
      ],
      extra_specs: {
        "http/rfc1945.md#106-date" => [
          "However, since the date--as it is believed by the origin--is important for evaluating cached responses, origin servers should always include a Date header."
        ],
        "http/rfc9110.md#1537-206-partial-content" => [
          "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary."
        ]
      },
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
        "The 421 (Misdirected Request) status code in a response indicates that the origin server has rejected the request because it appears to have been misdirected (Section 15.5.20)."
      ],
      extra_specs: {
        "http/rfc9110.md#15520-421-misdirected-request" => [
          "An origin server (or gateway acting on behalf of the origin server) sends 421 to reject a target URI that does not match an origin for which the server has been configured (Section 4.3.1) or does not match the connection context over which the request was received (Section 7.4)."
        ]
      },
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
        "A sender MUST NOT send a connection option corresponding to a field that is intended for all recipients of the content.",
        "2.2 of [HTTP/1.1])",
        "TE (Section 10.1.4)"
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
      extra_specs: {
        "http/rfc9110.md#78-upgrade" => [
          "The following is an example response to the above hypothetical request:",
          "A sender of Upgrade MUST also send an \"Upgrade\" connection option in the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field."
        ]
      },
      code_blocks: {
        "http/rfc9110.md#78-upgrade" => [
          { intro: "The following is an example response to the above hypothetical request:", code: "HTTP/1.1 101 Switching Protocols\nConnection: upgrade\nUpgrade: websocket\n\n[... data stream switches to websocket with an appropriate response\n(as defined by new protocol) to the \"GET /hello\" request ...]" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1522-101-switching-protocols" => [
          "The server MUST generate an Upgrade header field in the response that indicates which protocol(s) will be in effect after this response."
        ]
      },
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-UPGRADE-426",
      spec: "http/rfc9110.md#78-upgrade",
      sentences: [
        "A server that sends a 426 (Upgrade Required) response MUST send an Upgrade header field to indicate the acceptable protocols, in order of descending preference."
      ],
      extra_specs: {
        "http/rfc9110.md#15522-426-upgrade-required" => [
          "The server MUST send an Upgrade header field in a 426 response to indicate the required protocol(s) (Section 7.8)."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#761-connection" => [
          "In contrast, a connection-specific field received without a corresponding connection option usually indicates that the field has been improperly forwarded by an intermediary and ought to be ignored by the recipient."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#721-type" => [
          "Any HTTP/1.0 message containing an entity body should include a Content-Type header field defining the media type of that body."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#23-length-requirements" => [
          "At a minimum, a recipient MUST be able to parse and process protocol element lengths that are at least as long as the values that it generates for those same protocol elements in other messages."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decimal?"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 18446744073709551621\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-CONTENT-LENGTH-REPEATED",
      spec: "http/rfc9110.md#86-content-length",
      sentences: [
        "Likewise, a sender MUST NOT forward a message with a Content-Length header field value that does not match the ABNF above, with one exception: a recipient of a Content-Length header field value consisting of the same decimal value repeated as a comma-separated list (e.g, \"Content-Length: 42, 42\") MAY either reject the message as invalid or replace that invalid field value with a single instance of the decimal value, since this likely indicates that a duplicate was generated or combined by an upstream message processor."
      ],
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ],
        "http/rfc9112.md#63-message-body-length" => [
          "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value)."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#104-content-length" => [
          "An example is",
          "Applications should use this field to indicate the size of the Entity-Body to be transferred, regardless of the media type of the entity.",
          "In HTTP, it should be used whenever the entity's length can be determined prior to being transferred."
        ]
      },
      code_blocks: {
        "http/rfc1945.md#104-content-length" => [
          { intro: "The Content-Length entity-header field indicates the size of the Entity-Body, in decimal number of octets, sent to the recipient or, in the case of the HEAD method, the size of the Entity-Body that would have been sent had the request been a GET.", code: "Content-Length = \"Content-Length\" \":\" 1*DIGIT" },
          { code: "Content-Length: 3495" }
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#511-method" => [
          "Servers should return the status code 501 (not implemented) if the method is unrecognized or not implemented."
        ],
        "http/rfc9110.md#1562-501-not-implemented" => [
          "This is the appropriate response when the server does not recognize the request method and is not capable of supporting it for any resource."
        ],
        "http/rfc9112.md#3-request-line" => [
          "A server that receives a method longer than any that it implements SHOULD respond with a 501 (Not Implemented) status code."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#82-head" => [
          "The HEAD method is identical to GET except that the server must not return any Entity-Body in the response."
        ],
        "http/rfc9112.md#63-message-body-length" => [
          "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
        ],
        "rack/rfc3875.md#433-head" => [
          "If it does, then the server MUST discard the message-body when reading the response from the script."
        ]
      },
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
        "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET.",
        "However, a server MAY omit header fields for which a value is determined only while generating the content."
      ],
      extra_specs: {
        "http/rfc1945.md#82-head" => [
          "The metainformation contained in the HTTP headers in response to a HEAD request should be identical to the information sent in response to a GET request."
        ],
        "http/rfc9112.md#61-transfer-encoding" => [
          "Transfer-Encoding MAY be sent in a response to a HEAD request or in a 304 (Not Modified) response (Section 15.4.5 of [HTTP]) to a GET request, neither of which includes a message body, to indicate that the origin server would have applied a transfer coding to the message body if the request had been an unconditional GET."
        ]
      },
      lean: [["definition", "RackProof.Rack.sameFields"], ["definition", "RackProof.Rack.judgeConnectionGo"], ["theorem", "RackProof.Rack.judgeConnection_crossRequest"]],
      input: "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\nHEAD /page HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.3.6 — docs/http/rfc9110.md#936-connect
    Rule.new(
      id: "HTTP-CONNECT-PORT",
      spec: "http/rfc9110.md#936-connect",
      sentences: [
        "CONNECT uses a special form of request target, unique to this method, consisting of only the host and port number of the tunnel destination, separated by a colon.",
        "A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code.",
        "For example,"
      ],
      code_blocks: {
        "http/rfc9110.md#936-connect" => [
          "CONNECT server.example.com:80 HTTP/1.1\nHost: server.example.com"
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "CONNECT example.com: HTTP/1.1\r\nHost: example.com:\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CONNECT-RESPONSE",
      spec: "http/rfc9110.md#936-connect",
      sentences: [
        "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT."
      ],
      extra_specs: {
        "http/rfc9110.md#86-content-length" => [
          "A server MUST NOT send a Content-Length header field in any 2xx (Successful) response to a CONNECT request (Section 9.3.6)."
        ],
        "http/rfc9112.md#61-transfer-encoding" => [
          "A server MUST NOT send a Transfer-Encoding header field in any 2xx (Successful) response to a CONNECT request (Section 9.3.6 of [HTTP])."
        ]
      },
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
        "A client MUST NOT send content in a TRACE request.",
        "The final recipient of the request SHOULD exclude any request fields that are likely to contain sensitive data when that recipient generates the response content."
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
      extra_specs: {
        "http/rfc9112.md#96-tear-down" => [
          "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the \"close\" connection option when it intends to close a connection."
        ]
      },
      lean: [["definition", "RackProof.Rack.afterRules"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-EXPECT-CONTINUE",
      spec: "http/rfc9110.md#1011-expect",
      sentences: [
        "A server MAY omit sending a 100 (Continue) response if it has already received some or all of the content for the corresponding request, or if the framing indicates that there is no content.",
        "A server that sends a 100 (Continue) response MUST ultimately send a final status code, once it receives and processes the request content, unless the connection is closed prematurely.",
        "Upon receiving an HTTP/1.1 (or later) request that has a method, target URI, and complete header section that contains a 100-continue expectation and an indication that request content will follow, an origin server MUST send either:",
        "an immediate response with a final status code, if that status can be determined by examining just the method, target URI, and header fields, or",
        "an immediate 100 (Continue) response to encourage the client to send the request content.",
        "The origin server MUST NOT wait for the content before sending the 100 (Continue) response."
      ],
      extra_specs: {
        "http/rfc9110.md#1521-100-continue" => [
          "The 100 (Continue) status code indicates that the initial part of a request has been received and has not yet been rejected by the server."
        ]
      },
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-EXPECT-UNKNOWN",
      spec: "http/rfc9110.md#1011-expect",
      sentences: [
        "A server that receives an Expect field value containing a member other than 100-continue MAY respond with a 417 (Expectation Failed) status code to indicate that the unexpected expectation cannot be met."
      ],
      extra_specs: {
        "http/rfc9110.md#15518-417-expectation-failed" => [
          "The 417 (Expectation Failed) status code indicates that the expectation given in the request's Expect header field (Section 10.1.1) could not be met by at least one of the inbound servers."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1242-quality-values" => [
          "The weight is normalized to a real number in the range 0 through 1, where 0.001 is the least preferred and 1 is the most preferred; a value of 0 means \"not acceptable\".",
          "A sender of qvalue MUST NOT generate more than three digits after the decimal point."
        ],
        "http/rfc9112.md#74-negotiating-transfer-codings" => [
          "The TE field (Section 10.1.4 of [HTTP]) is used in HTTP/1.1 to indicate what transfer codings, besides chunked, the client is willing to accept in the response and whether the client is willing to preserve trailer fields in a chunked transfer coding.",
          "If the TE field value is empty or if no TE field is present, the only acceptable transfer coding is chunked.",
          "A message with no transfer coding is always acceptable.",
          "When multiple transfer codings are acceptable, the client MAY rank the codings by preference using a case-insensitive \"q\" parameter (similar to the qvalues used in content negotiation fields; see Section 12.4.2 of [HTTP]).",
          "The rank value is a real number in the range 0 through 1, where 0.001 is the least preferred and 1 is the most preferred; a value of 0 means \"not acceptable\"."
        ]
      },
      code_blocks: {
        "http/rfc9110.md#1242-quality-values" => [
          { intro: "If no \"q\" parameter is present, the default weight is 1.", code: "weight = OWS \";\" OWS \"q=\" qvalue\nqvalue = ( \"0\" [ \".\" 0*3DIGIT ] )\n       / ( \"1\" [ \".\" 0*3(\"0\") ] )" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1556-405-method-not-allowed" => [
          "The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#1016-www-authenticate" => [
          "The WWW-Authenticate response-header field must be included in 401 (unauthorized) response messages."
        ],
        "http/rfc1945.md#11-access-authentication" => [
          "This response must include a WWW-Authenticate header field containing at least one challenge applicable to the requested resource.",
          "The realm attribute (case-insensitive) is required for all authentication schemes which issue a challenge."
        ],
        "http/rfc1945.md#94-client-error-4xx" => [
          "The response must include a WWW-Authenticate header field (Section 10.16) containing a challenge applicable to the requested resource."
        ],
        "http/rfc9110.md#1552-401-unauthorized" => [
          "The server generating a 401 response MUST send a WWW-Authenticate header field (Section 11.6.1) containing at least one challenge applicable to the target resource."
        ]
      },
      code_blocks: {
        "http/rfc1945.md#11-access-authentication" => [
          { intro: "This response must include a WWW-Authenticate header field containing at least one challenge applicable to the requested resource.", code: "challenge      = auth-scheme 1*SP realm *( \",\" auth-param )" },
          { intro: "This response must include a WWW-Authenticate header field containing at least one challenge applicable to the requested resource.", code: "realm          = \"realm\" \"=\" realm-value\nrealm-value    = quoted-string" }
        ],
        "http/rfc9110.md#1161-www-authenticate" => [
          { intro: "The \"WWW-Authenticate\" response header field indicates the authentication scheme(s) and parameters applicable to the target resource.", code: "WWW-Authenticate = #challenge" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1312-if-none-match" => [
          "When an origin server receives a request that selects a representation and that request includes an If-None-Match header field, the origin server MUST evaluate the If-None-Match condition per Section 13.2 prior to performing the method."
        ],
        "http/rfc9110.md#1313-if-modified-since" => [
          "The \"If-Modified-Since\" header field makes a GET or HEAD request method conditional on the selected representation's modification date being more recent than the date provided in the field value."
        ],
        "http/rfc9110.md#1314-if-unmodified-since" => [
          "When an origin server receives a request that selects a representation and that request includes an If-Unmodified-Since header field without an If-Match header field, the origin server MUST evaluate the If-Unmodified-Since condition per Section 13.2 prior to performing the method."
        ],
        "http/rfc9110.md#1315-if-range" => [
          "A server that receives an If-Range header field on a Range request MUST evaluate the condition per Section 13.2 prior to performing the method."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#1011-expect" => [
          "A server that receives a 100-continue expectation in an HTTP/1.0 request MUST ignore that expectation."
        ],
        "http/rfc9110.md#78-upgrade" => [
          "A server that receives an Upgrade header field in an HTTP/1.0 request MUST ignore that Upgrade field."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#15372-multiple-parts" => [
          "If multiple parts are being transferred, the server generating the 206 response MUST generate \"multipart/byteranges\" content, as defined in Section 14.6, and a Content-Type header field containing the \"multipart/byteranges\" media type and its required boundary parameter.",
          "To avoid confusion with single-part responses, a server MUST NOT generate a Content-Range header field in the HTTP header section of a multiple part response (this field will be sent in each part instead)."
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#94-client-error-4xx" => [
          "Except when responding to a HEAD request, the server should include an entity containing an explanation of the error situation, and whether it is a temporary or permanent condition."
        ],
        "http/rfc1945.md#95-server-error-5xx" => [
          "Except when responding to a HEAD request, the server should include an entity containing an explanation of the error situation, and whether it is a temporary or permanent condition."
        ],
        "http/rfc6585.md#4-429-too-many-requests" => [
          "The response representations SHOULD include details explaining the condition, and MAY include a Retry-After header indicating how long to wait before making a new request."
        ],
        "http/rfc9110.md#156-server-error-5xx" => [
          "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition."
        ],
        "http/rfc9110.md#1566-505-http-version-not-supported" => [
          "The server SHOULD generate a representation for the 505 response that describes why that version is not supported and what other protocols are supported by that server."
        ]
      },
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.5.9 — docs/http/rfc9110.md#1559-408-request-timeout
    Rule.new(
      id: "HTTP-RESPONSE-408-CLOSE",
      spec: "http/rfc9110.md#1559-408-request-timeout",
      sentences: [
        "The 408 (Request Timeout) status code indicates that the server did not receive a complete request message within the time that it was prepared to wait.",
        "If the client has an outstanding request in transit, it MAY repeat that request.",
        "If the current connection is not usable (e.g., as it would be in HTTP/1.1 because request delimitation is lost), a new connection will be used."
      ],
      extra_specs: {
        "http/rfc9112.md#8-handling-incomplete-messages" => [
          "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection."
        ],
        "http/rfc9112.md#96-tear-down" => [
          "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the \"close\" connection option when it intends to close a connection."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#144-content-range" => [
          "A server generating a 416 (Range Not Satisfiable) response to a byte-range request SHOULD send a Content-Range header field with an unsatisfied-range value, as in the following example:",
          "Content-Range: bytes */1234"
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#25-protocol-version" => [
          "HTTP's version number consists of two decimal digits separated by a \".\" (period or decimal point)."
        ],
        "http/rfc9110.md#62-control-data" => [
          "A server can send a 505 (HTTP Version Not Supported) response if it wishes, for any reason, to refuse service of the client's major protocol version."
        ]
      },
      code_blocks: {
        "http/rfc7405.md#21-terminal-values---literal-text-strings" => [
          { intro: "The following prefixes are allowed:", code: "%s          =  case-sensitive\n%i          =  case-insensitive" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ]
      },
      lean: [["definition", "RackProof.Rack.lenientScan"]],
      input: "\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-LINE-TERMINATOR",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR.",
        "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR with SP before processing the element or forwarding the message."
      ],
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ],
        "http/rfc9110.md#55-field-values" => [
          "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters; a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP before further processing or forwarding of that message."
        ]
      },
      lean: [["definition", "RackProof.HTTP.scan"], ["theorem", "RackProof.HTTP.scan_sound"], ["definition", "RackProof.Rack.lenientScan"], ["definition", "RackProof.Rack.lenientOutcome"]],
      input: "GET / HTTP/1.1\nHost: example.com\n\n"
    ),
    Rule.new(
      id: "HTTP-MALFORMED-CLOSE",
      spec: "http/rfc9112.md#22-message-parsing",
      sentences: [
        "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
      ],
      extra_specs: {
        "http/rfc6455.md#107-handling-of-invalid-data" => [
          "If the invalid data is sent during the WebSocket handshake, the server SHOULD return an appropriate HTTP [RFC2616] status code."
        ],
        "http/rfc9110.md#23-length-requirements" => [
          "A recipient SHOULD parse a received protocol element defensively, with only marginal expectations that the element will conform to its ABNF grammar and fit within a reasonable buffer size."
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ]
      },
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
      code_blocks: {
        "http/rfc9112.md#23-http-version" => [
          { intro: "HTTP-version is case-sensitive.", code: "HTTP-version  = HTTP-name \"/\" DIGIT \".\" DIGIT\nHTTP-name     = %s\"HTTP\"" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ],
        "http/rfc9110.md#1551-400-bad-request" => [
          "The 400 (Bad Request) status code indicates that the server cannot or will not process the request due to something that is perceived to be a client error (e.g., malformed request syntax, invalid request message framing, or deceptive request routing)."
        ],
        "http/rfc9112.md#32-request-target" => [
          "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded."
        ]
      },
      code_blocks: {
        "http/rfc9112.md#21-message-format" => [
          { intro: "An HTTP/1.1 message consists of a start-line followed by a CRLF and a sequence of octets in a format similar to the Internet Message Format [RFC5322]: zero or more header field lines (collectively referred to as the \"headers\" or the \"header section\"), an empty line indicating the end of the header section, and an optional message body.", code: "HTTP-message   = start-line CRLF\n                 *( field-line CRLF )\n                 CRLF\n                 [ message-body ]" }
        ]
      },
      lean: [["definition", "RackProof.Rack.lenientRequestLine"]],
      input: "GET  /  HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TARGET-TOO-LONG",
      spec: "http/rfc9112.md#3-request-line",
      sentences: [
        "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a 414 (URI Too Long) status code (see Section 15.5.15 of [HTTP])."
      ],
      extra_specs: {
        "http/rfc9110.md#15515-414-uri-too-long" => [
          "The 414 (URI Too Long) status code indicates that the server is refusing to service the request because the target URI is longer than the server is willing to interpret."
        ]
      },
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
      extra_specs: {
        "http/rfc3986.md#322-host" => [
          "Optionally, the least-significant two pieces may instead be represented in IPv4 address textual format.",
          "A sequence of one or more consecutive zero-valued 16-bit pieces within the address may be elided, omitting all their digits and leaving exactly two consecutive colons in their place to mark the elision.",
          "A host identified by a registered name is a sequence of characters usually intended for lookup within a locally defined host or service name registry, though the URI's scheme-specific semantics may require that a specific registry (or fixed name table) be used instead.",
          "The rightmost domain label of a fully qualified domain name in DNS may be followed by a single \".\" and should be if it is necessary to distinguish between the complete domain name and some local domain.",
          "If the URI scheme defines a default for host, then that default applies when the host subcomponent is undefined or when the registered name is empty (zero length).",
          "Non-ASCII characters must first be encoded according to UTF-8 [STD63], and then each octet of the corresponding UTF-8 sequence must be percent-encoded to be represented as URI characters."
        ],
        "http/rfc3986.md#323-port" => [
          "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character.",
          "A scheme may define a default port."
        ]
      },
      code_blocks: {
        "http/rfc3986.md#322-host" => [
          { intro: "Note that other forms of dotted notation may be interpreted on some platforms, as described in Section 7.4, but only the dotted-decimal form of four octets is allowed by this grammar.", code: "IPv4address = dec-octet \".\" dec-octet \".\" dec-octet \".\" dec-octet" },
          { intro: "Note that other forms of dotted notation may be interpreted on some platforms, as described in Section 7.4, but only the dotted-decimal form of four octets is allowed by this grammar.", code: "dec-octet   = DIGIT                 ; 0-9\n            / %x31-39 DIGIT         ; 10-99\n            / \"1\" 2DIGIT            ; 100-199\n            / \"2\" %x30-34 DIGIT     ; 200-249\n            / \"25\" %x30-35          ; 250-255" },
          { intro: "The rightmost domain label of a fully qualified domain name in DNS may be followed by a single \".\" and should be if it is necessary to distinguish between the complete domain name and some local domain.", code: "reg-name    = *( unreserved / pct-encoded / sub-delims )" }
        ],
        "http/rfc3986.md#323-port" => [
          { intro: "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character.", code: "port        = *DIGIT" }
        ],
        "http/rfc9110.md#72-host-and-authority" => [
          { intro: "In HTTP/2 [HTTP/2] and HTTP/3 [HTTP/3], the Host header field is, in some cases, supplanted by the \":authority\" pseudo-header field of a request's control data.", code: "Host = uri-host [ \":\" port ] ; Section 4" }
        ]
      },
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
      extra_specs: {
        "http/rfc3986.md#3-syntax-components" => [
          "The scheme and path components are required, though the path may be empty (no characters).",
          "When authority is present, the path must either be empty or begin with a slash (\"/\") character."
        ],
        "http/rfc3986.md#32-authority" => [
          "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI.",
          "URI producers and normalizers should omit the \":\" delimiter that separates host from port if the port component is empty.",
          "If a URI contains an authority component, then the path component must either be empty or begin with a slash (\"/\") character."
        ],
        "http/rfc3986.md#322-host" => [
          "Non-ASCII characters must first be encoded according to UTF-8 [STD63], and then each octet of the corresponding UTF-8 sequence must be percent-encoded to be represented as URI characters."
        ],
        "http/rfc3986.md#323-port" => [
          "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character.",
          "A scheme may define a default port."
        ],
        "http/rfc9112.md#22-message-parsing" => [
          "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset of US-ASCII [USASCII]."
        ]
      },
      code_blocks: {
        "http/rfc3986.md#21-percent-encoding" => [
          { intro: "Section 2.4 describes when percent-encoding and decoding is applied.", code: "pct-encoded = \"%\" HEXDIG HEXDIG" }
        ],
        "http/rfc3986.md#22-reserved-characters" => [
          { intro: "If data for a URI component would conflict with a reserved character's purpose as a delimiter, then the conflicting data must be percent-encoded before the URI is formed.", code: "reserved    = gen-delims / sub-delims" },
          "sub-delims  = \"!\" / \"$\" / \"&\" / \"'\" / \"(\" / \")\"\n            / \"*\" / \"+\" / \",\" / \";\" / \"=\""
        ],
        "http/rfc3986.md#23-unreserved-characters" => [
          { intro: "These include uppercase and lowercase letters, decimal digits, hyphen, period, underscore, and tilde.", code: "unreserved  = ALPHA / DIGIT / \"-\" / \".\" / \"_\" / \"~\"" }
        ],
        "http/rfc3986.md#3-syntax-components" => [
          { intro: "The generic URI syntax consists of a hierarchical sequence of components referred to as the scheme, authority, path, query, and fragment.", code: "URI         = scheme \":\" hier-part [ \"?\" query ] [ \"#\" fragment ]" },
          { intro: "The generic URI syntax consists of a hierarchical sequence of components referred to as the scheme, authority, path, query, and fragment.", code: "hier-part   = \"//\" authority path-abempty\n            / path-absolute\n            / path-rootless\n            / path-empty" }
        ],
        "http/rfc3986.md#32-authority" => [
          { intro: "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI.", code: "authority   = [ userinfo \"@\" ] host [ \":\" port ]" }
        ],
        "http/rfc3986.md#323-port" => [
          { intro: "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (\":\") character.", code: "port        = *DIGIT" }
        ],
        "http/rfc3986.md#35-fragment" => [
          { intro: "A fragment identifier component is indicated by the presence of a number sign (\"#\") character and terminated by the end of the URI.", code: "fragment    = *( pchar / \"/\" / \"?\" )" }
        ]
      },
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
        "A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy.",
        "When an origin server receives a request with an absolute-form of request-target, the origin server MUST ignore the received Host header field (if any) and instead use the host information of the request-target."
      ],
      extra_specs: {
        "http/rfc3986.md#3-syntax-components" => [
          "The scheme and path components are required, though the path may be empty (no characters)."
        ],
        "http/rfc3986.md#32-authority" => [
          "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI.",
          "URI producers and normalizers should omit the \":\" delimiter that separates host from port if the port component is empty."
        ]
      },
      code_blocks: {
        "http/rfc3986.md#3-syntax-components" => [
          { intro: "The generic URI syntax consists of a hierarchical sequence of components referred to as the scheme, authority, path, query, and fragment.", code: "URI         = scheme \":\" hier-part [ \"?\" query ] [ \"#\" fragment ]" },
          { intro: "The generic URI syntax consists of a hierarchical sequence of components referred to as the scheme, authority, path, query, and fragment.", code: "hier-part   = \"//\" authority path-abempty\n            / path-absolute\n            / path-rootless\n            / path-empty" }
        ],
        "http/rfc3986.md#32-authority" => [
          { intro: "The authority component is preceded by a double slash (\"//\") and is terminated by the next slash (\"/\"), question mark (\"?\"), or number sign (\"#\") character, or by the end of the URI.", code: "authority   = [ userinfo \"@\" ] host [ \":\" port ]" }
        ]
      },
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
      extra_specs: {
        "http/rfc5234.md#23-terminal-values" => [
          "ABNF strings are case insensitive and the character set for these strings is US-ASCII."
        ]
      },
      code_blocks: {
        "http/rfc5234.md#b1-core-rules" => [
          { intro: "Certain basic rules are in uppercase, such as SP, HTAB, CRLF, DIGIT, ALPHA, etc.", code: "ALPHA          =  %x41-5A / %x61-7A   ; A-Z / a-z" }
        ],
        "http/rfc9110.md#562-tokens" => [
          { intro: "Tokens are short textual identifiers that do not include whitespace or delimiters.", code: "token          = 1*tchar" }
        ]
      },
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
      extra_specs: {
        "http/rfc1945.md#22-basic-rules" => [
          "HTTP/1.0 headers may be folded onto multiple lines if each continuation line begins with a space or horizontal tab."
        ],
        "http/rfc9110.md#24-error-handling" => [
          "Unless noted otherwise, a recipient MAY attempt to recover a usable protocol element from an invalid construct."
        ],
        "rack/rfc3875.md#4118-protocol-specific-meta-variables" => [
          "Similarly, a header field that spans multiple lines MUST be merged onto a single line."
        ]
      },
      code_blocks: {
        "http/rfc1945.md#22-basic-rules" => [
          { intro: "The end-of-line marker within an Entity-Body is defined by its associated media type, as described in Section 3.6.", code: "CRLF           = CR LF" }
        ]
      },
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
      extra_specs: {
        "http/rfc9110.md#8411-compress-coding" => [
          "A recipient SHOULD consider \"x-compress\" to be equivalent to \"compress\"."
        ],
        "http/rfc9110.md#8413-gzip-coding" => [
          "A recipient SHOULD consider \"x-gzip\" to be equivalent to \"gzip\"."
        ],
        "http/rfc9112.md#72-transfer-codings-for-compression" => [
          "The presence of parameters with any of these compression codings SHOULD be treated as an error."
        ],
        "rack/rfc3875.md#42-request-message-body" => [
          "If this is not possible (for example, because of large buffering requirements), the server SHOULD reject the client request."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decide"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-CLOSE",
      spec: "http/rfc9112.md#61-transfer-encoding",
      sentences: [
        "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks.",
        "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message."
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
      extra_specs: {
        "http/rfc1945.md#104-content-length" => [
          "A valid Content-Length field value is required on all HTTP/1.0 request messages containing an entity body."
        ],
        "http/rfc1945.md#722-length" => [
          "If a request contains an entity body and Content-Length is not specified, and the server does not recognize or cannot calculate the length from other fields, then the server should send a 400 (bad request) response."
        ],
        "http/rfc1945.md#83-post" => [
          "An HTTP/1.0 server should respond with a 400 (bad request) message if it cannot determine the length of the request message's content."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n"
    ),

    # RFC 9112 §6.2 — docs/http/rfc9112.md#62-content-length
    Rule.new(
      id: "HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE",
      spec: "http/rfc9112.md#62-content-length",
      sentences: [
        "A sender MUST NOT send a Content-Length header field in any message that contains a Transfer-Encoding header field.",
        "**Note:** HTTP's use of Content-Length for message framing differs significantly from the same field's use in MIME, where it is an optional field used only within the \"message/external-body\" media-type."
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
      extra_specs: {
        "http/rfc1945.md#13-overall-operation" => [
          "Both clients and servers should be aware that either party may close the connection prematurely, due to user action, automated time-out, or program failure, and should handle such closing in a predictable fashion."
        ],
        "http/rfc9112.md#8-handling-incomplete-messages" => [
          "A server that receives an incomplete request message, usually due to a canceled request or a triggered timeout exception, MAY send an error response prior to closing the connection."
        ],
        "http/rfc9112.md#95-failures-and-timeouts" => [
          "A client, server, or proxy MAY close the transport connection at any time."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-CONTENT-LENGTH-INVALID",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value).",
        "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad Request) status code and then close the connection."
      ],
      extra_specs: {
        "http/rfc1945.md#104-content-length" => [
          "A valid Content-Length field value is required on all HTTP/1.0 request messages containing an entity body."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"], ["definition", "RackProof.Rack.decimal?"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-FRAMING-ERROR-CLOSE",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection.",
        "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad Request) status code and then close the connection."
      ],
      extra_specs: {
        "http/rfc9112.md#61-transfer-encoding" => [
          "Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\nhello"
    ),
    Rule.new(
      id: "HTTP-LENGTH-REQUIRED",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "A server MAY reject a request that contains a message body but not a Content-Length by responding with 411 (Length Required)."
      ],
      extra_specs: {
        "http/rfc9110.md#15512-411-length-required" => [
          "The 411 (Length Required) status code indicates that the server refuses to accept the request without a defined Content-Length (Section 8.6)."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-NO-CONTENT-STATUS",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
      ],
      extra_specs: {
        "http/rfc1945.md#72-entity-body" => [
          "All 1xx (informational), 204 (no content), and 304 (not modified) responses must not include a body."
        ],
        "http/rfc9110.md#1535-204-no-content" => [
          "The 204 (No Content) status code indicates that the server has successfully fulfilled the request and that there is no additional content to send in the response content."
        ],
        "http/rfc9110.md#86-content-length" => [
          "A server MUST NOT send a Content-Length header field in any response with a status code of 1xx (Informational) or 204 (No Content)."
        ],
        "http/rfc9112.md#61-transfer-encoding" => [
          "A server MUST NOT send a Transfer-Encoding header field in any response with a status code of 1xx (Informational) or 204 (No Content)."
        ],
        "rack/SPEC.md#the-content-length-header" => [
          "There must not be a `content-length` header key when the status is `1xx`, `204`, or `304`."
        ]
      },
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
      extra_specs: {
        "http/rfc9112.md#61-transfer-encoding" => [
          "A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-TRANSFER-ENCODING-NOT-CHUNKED",
      spec: "http/rfc9112.md#63-message-body-length",
      sentences: [
        "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection."
      ],
      extra_specs: {
        "http/rfc9110.md#8411-compress-coding" => [
          "A recipient SHOULD consider \"x-compress\" to be equivalent to \"compress\"."
        ],
        "http/rfc9110.md#8413-gzip-coding" => [
          "A recipient SHOULD consider \"x-gzip\" to be equivalent to \"gzip\"."
        ],
        "http/rfc9112.md#61-transfer-encoding" => [
          "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)."
        ]
      },
      lean: [["definition", "RackProof.Rack.frame"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n"
    ),

    # RFC 9112 §7.1 — docs/http/rfc9112.md#71-chunked-transfer-coding
    Rule.new(
      id: "HTTP-CHUNK-SIZE-OVERFLOW",
      spec: "http/rfc9112.md#71-chunked-transfer-coding",
      sentences: [
        "Therefore, recipients MUST anticipate potentially large hexadecimal numerals and prevent parsing errors due to integer conversion overflows or precision loss due to integer representation.",
        "A recipient MUST be able to parse and decode the chunked transfer coding."
      ],
      extra_specs: {
        "http/rfc9110.md#23-length-requirements" => [
          "At a minimum, a recipient MUST be able to parse and process protocol element lengths that are at least as long as the values that it generates for those same protocol elements in other messages."
        ]
      },
      lean: [["definition", "RackProof.HTTP.decodeChunked"]],
      input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n100000005\r\nhello\r\n0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-CHUNKED-MALFORMED",
      spec: "http/rfc9112.md#71-chunked-transfer-coding",
      sentences: [
        "A recipient MUST be able to parse and decode the chunked transfer coding."
      ],
      extra_specs: {
        "http/rfc9112.md#22-message-parsing" => [
          "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
        ]
      },
      code_blocks: {
        "http/rfc9112.md#713-decoding-chunked" => [
          { intro: "A process for decoding the chunked transfer coding can be represented in pseudo-code as:", code: "while (chunk-size > 0) {" }
        ]
      },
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
      extra_specs: {
        "http/rfc2119.md#5-may---this-word-or-the-adjective-optional-mean-that-an-item-is" => [
          "An implementation which does not include a particular option MUST be prepared to interoperate with another implementation which does include the option, though perhaps with reduced functionality."
        ],
        "http/rfc9110.md#563-whitespace" => [
          "A recipient MUST parse for such bad whitespace and remove it before interpreting the protocol element."
        ],
        "http/rfc9110.md#564-quoted-strings" => [
          "Recipients that process the value of a quoted-string MUST handle a quoted-pair as if it were replaced by the octet following the backslash.",
          "A sender SHOULD NOT generate a quoted-pair in a quoted-string except where necessary to quote DQUOTE and backslash octets occurring within that string."
        ],
        "http/rfc9112.md#71-chunked-transfer-coding" => [
          "A recipient MUST be able to parse and decode the chunked transfer coding."
        ]
      },
      code_blocks: {
        "http/rfc9110.md#564-quoted-strings" => [
          { intro: "Recipients that process the value of a quoted-string MUST handle a quoted-pair as if it were replaced by the octet following the backslash.", code: "quoted-pair    = \"\\\" ( HTAB / SP / VCHAR / obs-text )" }
        ]
      },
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
      extra_specs: {
        "http/rfc2119.md#5-may---this-word-or-the-adjective-optional-mean-that-an-item-is" => [
          "In the same vein an implementation which does include a particular option MUST be prepared to interoperate with another implementation which does not include the option (except, of course, for the feature the option provides."
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.judgeConnection"]],
      input: "GET / HTTP/1.0\r\n\r\nGET /second HTTP/1.0\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-1.0-KEEP-ALIVE-LENGTH",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "In order to remain persistent, all messages on a connection need to have a self-defined message length (i.e., one not defined by closure of the connection), as described in Section 6."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"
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
      extra_specs: {
        "http/rfc9112.md#95-failures-and-timeouts" => [
          "A server SHOULD sustain persistent connections, when possible, and allow the underlying transport's flow-control mechanisms to resolve temporary overloads rather than terminate connections with the expectation that clients will retry."
        ]
      },
      lean: [["definition", "RackProof.Rack.afterRules"], ["definition", "RackProof.Rack.judgeConnectionGo"]],
      input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),
    Rule.new(
      id: "HTTP-READ-BODY-OR-CLOSE",
      spec: "http/rfc9112.md#93-persistence",
      sentences: [
        "A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."
      ],
      extra_specs: {
        "http/rfc9112.md#95-failures-and-timeouts" => [
          "A client, server, or proxy MAY close the transport connection at any time."
        ]
      },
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
      extra_specs: {
        "http/rfc2119.md#5-may---this-word-or-the-adjective-optional-mean-that-an-item-is" => [
          "An implementation which does not include a particular option MUST be prepared to interoperate with another implementation which does include the option, though perhaps with reduced functionality."
        ],
        "http/rfc9112.md#95-failures-and-timeouts" => [
          "A client, server, or proxy MAY close the transport connection at any time."
        ]
      },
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
        "A server that receives a \"close\" connection option MUST initiate closure of the connection (see below) after it sends the final response to the request that contained the \"close\" connection option.",
        "The server MUST NOT process any further requests received on that connection."
      ],
      extra_specs: {
        "http/rfc9110.md#55-field-values" => [
          "When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
        ]
      },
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
        "As a mitigation, proxy servers MUST close the underlying connection when rejecting a CONNECT request without processing any further requests on that connection.",
        "As a performance optimization, proxy servers MAY disable this mitigation if the client is known to wait for a 2xx (Successful) response before forwarding untrusted TCP payload data (i.e., complying with item 1 above)."
      ],
      lean: [["definition", "RackProof.Rack.decide"], ["definition", "RackProof.Rack.respond"]],
      input: "CONNECT example.com: HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3.2.1 — docs/http/rfc9112.md#321-origin-form
    Rule.new(
      id: "HTTP-ORIGIN-FORM-SYNTAX",
      spec: "http/rfc9112.md#321-origin-form",
      sentences: [
        "The most common form of request-target is the \"origin-form\"."
      ],
      extra_specs: {
        "http/rfc9112.md#32-request-target" => [
          "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded."
        ]
      },
      code_blocks: {
        "http/rfc9112.md#321-origin-form" => [
          { intro: "The most common form of request-target is the \"origin-form\".", code: "origin-form    = absolute-path [ \"?\" query ]" }
        ]
      },
      lean: [["definition", "RackProof.Rack.originParts"], ["definition", "RackProof.Rack.decide"], ["theorem", "RackProof.Rack.originParts_sound"]],
      input: "GET /bad%ZZ HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9112 §3.2.3 — docs/http/rfc9112.md#323-authority-form
    Rule.new(
      id: "HTTP-AUTHORITY-FORM-SYNTAX",
      spec: "http/rfc9112.md#323-authority-form",
      sentences: [
        "The \"authority-form\" of request-target is only used for CONNECT requests (Section 9.3.6 of [HTTP])."
      ],
      code_blocks: {
        "http/rfc9112.md#323-authority-form" => [
          { intro: "It consists of only the uri-host and port number of the tunnel destination, separated by a colon (\":\").", code: "authority-form = uri-host \":\" port" }
        ]
      },
      lean: [["definition", "RackProof.Rack.isAuthorityForm"], ["definition", "RackProof.Rack.decide"]],
      input: "CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §5.6.5 — docs/http/rfc9110.md#565-comments
    Rule.new(
      id: "HTTP-FIELD-COMMENTS-SYNTAX",
      spec: "http/rfc9110.md#565-comments",
      sentences: [
        "Comments are only allowed in fields containing \"comment\" as part of their field value definition."
      ],
      code_blocks: {
        "http/rfc9110.md#565-comments" => [
          { intro: "Comments are only allowed in fields containing \"comment\" as part of their field value definition.", code: "comment        = \"(\" *( ctext / quoted-pair / comment ) \")\"" }
        ],
        "http/rfc1945.md#22-basic-rules" => [
          { intro: "Comments are only allowed in fields containing \"comment\" as part of their field value definition.", code: "comment        = \"(\" *( ctext | comment ) \")\"" }
        ]
      },
      lean: [["definition", "RackProof.Rack.isComment"], ["definition", "RackProof.Rack.isServerHeader"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §7.1 — docs/http/rfc9110.md#71-determining-the-target-resource
    Rule.new(
      id: "HTTP-METHOD-SPECIFIC-TARGET-FORMS",
      spec: "http/rfc9110.md#71-determining-the-target-resource",
      sentences: [
        "These forms MUST NOT be used with other methods."
      ],
      lean: [["definition", "RackProof.Rack.isMethodSpecificTarget"], ["definition", "RackProof.Rack.decide"]],
      input: "GET example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §9.3.1 — docs/http/rfc9110.md#931-get
    Rule.new(
      id: "HTTP-GET-CONTENT-FRAMING",
      spec: "http/rfc9110.md#931-get",
      sentences: [
        "Although request message framing is independent of the method used, content received in a GET request has no generally defined semantics, cannot alter the meaning or target of the request, and might lead some implementations to reject the request and close the connection because of its potential as a request smuggling attack (Section 11.2 of [HTTP/1.1])."
      ],
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
    ),

    # RFC 9110 §15 — docs/http/rfc9110.md#15-status-codes
    Rule.new(
      id: "HTTP-RESPONSE-STATUS-RANGE",
      spec: "http/rfc9110.md#15-status-codes",
      sentences: [
        "All valid status codes are within the range of 100 to 599, inclusive.",
        "Values outside the range 100..599 are invalid.",
        "A single request can have multiple associated responses: zero or more \"interim\" (non-final) responses with status codes in the \"informational\" (1xx) range, followed by exactly one \"final\" response with a status code in one of the other ranges."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"], ["definition", "RackProof.Rack.judgeResponse"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 9110 §15.6.1 — docs/http/rfc9110.md#1561-500-internal-server-error
    Rule.new(
      id: "HTTP-RESPONSE-500-FALLBACK",
      spec: "http/rfc9110.md#1561-500-internal-server-error",
      sentences: [
        "The 500 (Internal Server Error) status code indicates that the server encountered an unexpected condition that prevented it from fulfilling the request."
      ],
      lean: [["definition", "RackProof.Rack.respond"]],
      input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      respond: "The application raises an error."
    ),

    # RFC 1945 §4.1 — docs/http/rfc1945.md#41-message-types
    Rule.new(
      id: "HTTP-1.0-FULL-MESSAGE-FORMAT",
      spec: "http/rfc1945.md#41-message-types",
      sentences: [
        "The entity body is separated from the headers by a null line (i.e., a line with nothing preceding the CRLF)."
      ],
      code_blocks: {
        "http/rfc1945.md#41-message-types" => [
          { intro: "The entity body is separated from the headers by a null line (i.e., a line with nothing preceding the CRLF).", code: "Full-Request   = Request-Line             ; Section 5.1" }
        ]
      },
      lean: [["definition", "RackProof.Rack.judgeResponse"]],
      input: "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §5.1.2 — docs/http/rfc1945.md#512-request-uri
    Rule.new(
      id: "HTTP-1.0-REQUEST-URI-ORIGIN",
      spec: "http/rfc1945.md#512-request-uri",
      sentences: [
        "The absoluteURI form is only allowed when the request is being made to a proxy."
      ],
      code_blocks: {
        "http/rfc1945.md#512-request-uri" => [
          { intro: "The Request-URI is a Uniform Resource Identifier (Section 3.2) and identifies the resource upon which to apply the request.", code: "Request-URI    = absoluteURI | abs_path" }
        ]
      },
      lean: [["definition", "RackProof.Rack.decide"]],
      input: "GET http://example.com/ HTTP/1.0\r\n\r\n"
    ),

    # RFC 1945 §6.1 — docs/http/rfc1945.md#61-status-line
    Rule.new(
      id: "HTTP-1.0-STATUS-LINE-FORMAT",
      spec: "http/rfc1945.md#61-status-line",
      sentences: [
        "No CR or LF is allowed except in the final CRLF sequence."
      ],
      code_blocks: {
        "http/rfc1945.md#61-status-line" => [
          { intro: "No CR or LF is allowed except in the final CRLF sequence.", code: "Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF" }
        ]
      },
      lean: [["definition", "RackProof.Rack.parseStatusLine"], ["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
    ),

    # RFC 1945 §6.1.1 — docs/http/rfc1945.md#611-status-code-and-reason-phrase
    Rule.new(
      id: "HTTP-1.0-STATUS-CODE-CLASSES",
      spec: "http/rfc1945.md#611-status-code-and-reason-phrase",
      sentences: [
        "The Status-Code element is a 3-digit integer result code of the attempt to understand and satisfy the request."
      ],
      lean: [["definition", "RackProof.Rack.judgeWritten"]],
      input: "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
    )
  ].each_with_object({}) { |rule, map| map[rule.id] = rule }.freeze
end
