# frozen_string_literal: true

require_relative "spec_rules"

# Planned (unmodeled) specification requirements.
#
# Each entry identifies the exact verbatim sentence(s) and/or ABNF code blocks
# in an `unmodeled` (or `partial`) section of docs/ that should be formalized
# in Lean in a future change. No Lean implementation exists for these IDs yet.
#
# Enforced by RackProof::ScopeManifest.verify_all:
#   - Every `unmodeled` section in docs/scope.md must have at least one entry here.
#   - Every sentence/code block must match verbatim inside its target section.
#   - Once formalized in Lean, its ID must be removed from here and promoted to
#     http_spec.steps.rb or rack_spec.steps.rb.
module UnmodeledSpecSteps
  RULES = [
    # Rack 3.2.9 SPEC — The Status
    SpecRules::UnmodeledRule.new(
      id: "RACK-RESPONSE-STATUS-INTEGER",
      spec: "rack/SPEC.md#the-status",
      level: :must,
      sentences: [
        "This is an HTTP status. It must be an Integer greater than or equal to 100."
      ],
      rationale: "Enforce Rack 3 response status integer >= 100 as a dedicated Rack requirement (currently only checked under security policy)"
    ),

    # RFC 3875 §4.1 — Request Meta-Variables
    SpecRules::UnmodeledRule.new(
      id: "RACK-RFC3875-META-VAR-CASE",
      spec: "rack/rfc3875.md#41-request-meta-variables",
      level: :must,
      sentences: [
        "Meta-variables are identified by case-insensitive names; there cannot be two different variables whose names differ in case only.",
        "Meta-variable values MUST be considered case-sensitive except as noted otherwise."
      ],
      rationale: "Enforce case-insensitive uniqueness of CGI meta-variable names and case-sensitivity of their values"
    ),

    # RFC 9112 §3.2.1 — origin-form
    SpecRules::UnmodeledRule.new(
      id: "HTTP-ORIGIN-FORM-SYNTAX",
      spec: "http/rfc9112.md#321-origin-form",
      level: :must,
      sentences: [
        "The most common form of request-target is the \"origin-form\"."
      ],
      code_blocks: {
        "http/rfc9112.md#321-origin-form" => [
          { intro: "The most common form of request-target is the \"origin-form\".", code: "origin-form    = absolute-path [ \"?\" query ]" }
        ]
      },
      rationale: "Formalize origin-form request-target ABNF validation as a dedicated Lean requirement"
    ),

    # RFC 9112 §3.2.3 — authority-form
    SpecRules::UnmodeledRule.new(
      id: "HTTP-AUTHORITY-FORM-SYNTAX",
      spec: "http/rfc9112.md#323-authority-form",
      level: :must,
      sentences: [
        "The \"authority-form\" of request-target is only used for CONNECT requests (Section 9.3.6 of [HTTP])."
      ],
      code_blocks: {
        "http/rfc9112.md#323-authority-form" => [
          { intro: "It consists of only the uri-host and port number of the tunnel destination, separated by a colon (\":\").", code: "authority-form = uri-host \":\" port" }
        ]
      },
      rationale: "Formalize authority-form request-target ABNF and its restriction to CONNECT as a dedicated Lean requirement"
    ),

    # RFC 9110 §5.6.5 — Comments
    SpecRules::UnmodeledRule.new(
      id: "HTTP-FIELD-COMMENTS-SYNTAX",
      spec: "http/rfc9110.md#565-comments",
      level: :must,
      sentences: [
        "Comments are only allowed in fields containing \"comment\" as part of their field value definition."
      ],
      code_blocks: {
        "http/rfc9110.md#565-comments" => [
          { intro: "Comments are only allowed in fields containing \"comment\" as part of their field value definition.", code: "comment        = \"(\" *( ctext / quoted-pair / comment ) \")\"" }
        ]
      },
      rationale: "Formalize HTTP field comment ABNF and restrict comments to fields whose grammar permits them"
    ),

    # RFC 9110 §7.1 — Determining the Target Resource
    SpecRules::UnmodeledRule.new(
      id: "HTTP-METHOD-SPECIFIC-TARGET-FORMS",
      spec: "http/rfc9110.md#71-determining-the-target-resource",
      level: :must,
      sentences: [
        "These forms MUST NOT be used with other methods."
      ],
      rationale: "Require rejecting authority-form on non-CONNECT and asterisk-form on non-OPTIONS requests under RFC 9110 §7.1"
    ),

    # RFC 9110 §9.3.1 — GET
    SpecRules::UnmodeledRule.new(
      id: "HTTP-GET-CONTENT-FRAMING",
      spec: "http/rfc9110.md#931-get",
      level: :should,
      sentences: [
        "Although request message framing is independent of the method used, content received in a GET request has no generally defined semantics, cannot alter the meaning or target of the request, and might lead some implementations to reject the request and close the connection because of its potential as a request smuggling attack (Section 11.2 of [HTTP/1.1])."
      ],
      rationale: "Formalize server handling of GET requests carrying framed content (preserve framing or reject and close)"
    ),

    # RFC 9110 §15 — Status Codes
    SpecRules::UnmodeledRule.new(
      id: "HTTP-RESPONSE-STATUS-RANGE",
      spec: "http/rfc9110.md#15-status-codes",
      level: :must,
      sentences: [
        "All valid status codes are within the range of 100 to 599, inclusive.",
        "Values outside the range 100..599 are invalid.",
        "A single request can have multiple associated responses: zero or more \"interim\" (non-final) responses with status codes in the \"informational\" (1xx) range, followed by exactly one \"final\" response with a status code in one of the other ranges."
      ],
      rationale: "Formalize the valid 100..599 status-code range and the 0+ interim 1xx followed by 1 final response invariant"
    ),

    # RFC 9110 §15.6.1 — 500 Internal Server Error
    SpecRules::UnmodeledRule.new(
      id: "HTTP-RESPONSE-500-FALLBACK",
      spec: "http/rfc9110.md#1561-500-internal-server-error",
      level: :must,
      sentences: [
        "The 500 (Internal Server Error) status code indicates that the server encountered an unexpected condition that prevented it from fulfilling the request."
      ],
      rationale: "Formalize the 500 Internal Server Error fallback response on application exceptions and invalid response tuples"
    ),

    # RFC 1945 §4.1 — Message Types
    SpecRules::UnmodeledRule.new(
      id: "HTTP-1.0-FULL-MESSAGE-FORMAT",
      spec: "http/rfc1945.md#41-message-types",
      level: :must,
      sentences: [
        "The entity body is separated from the headers by a null line (i.e., a line with nothing preceding the CRLF)."
      ],
      code_blocks: {
        "http/rfc1945.md#41-message-types" => [
          { intro: "The entity body is separated from the headers by a null line (i.e., a line with nothing preceding the CRLF).", code: "Full-Request   = Request-Line             ; Section 5.1" }
        ]
      },
      rationale: "Formalize HTTP/1.0 Full-Request and Full-Response message framing structure"
    ),

    # RFC 1945 §5.1.2 — Request-URI
    SpecRules::UnmodeledRule.new(
      id: "HTTP-1.0-REQUEST-URI-ORIGIN",
      spec: "http/rfc1945.md#512-request-uri",
      level: :must,
      sentences: [
        "The absoluteURI form is only allowed when the request is being made to a proxy."
      ],
      code_blocks: {
        "http/rfc1945.md#512-request-uri" => [
          { intro: "The Request-URI is a Uniform Resource Identifier (Section 3.2) and identifies the resource upon which to apply the request.", code: "Request-URI    = absoluteURI | abs_path" }
        ]
      },
      rationale: "Formalize HTTP/1.0 Request-URI syntax (abs_path vs proxy-only absoluteURI)"
    ),

    # RFC 1945 §6.1 — Status-Line
    SpecRules::UnmodeledRule.new(
      id: "HTTP-1.0-STATUS-LINE-FORMAT",
      spec: "http/rfc1945.md#61-status-line",
      level: :must,
      sentences: [
        "No CR or LF is allowed except in the final CRLF sequence."
      ],
      code_blocks: {
        "http/rfc1945.md#61-status-line" => [
          { intro: "No CR or LF is allowed except in the final CRLF sequence.", code: "Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF" }
        ]
      },
      rationale: "Formalize HTTP/1.0 Status-Line wire format and prohibition of embedded CR/LF"
    ),

    # RFC 1945 §6.1.1 — Status Code and Reason Phrase
    SpecRules::UnmodeledRule.new(
      id: "HTTP-1.0-STATUS-CODE-CLASSES",
      spec: "http/rfc1945.md#611-status-code-and-reason-phrase",
      level: :must,
      sentences: [
        "The Status-Code element is a 3-digit integer result code of the attempt to understand and satisfy the request."
      ],
      rationale: "Formalize HTTP/1.0 3-digit Status-Code syntax and class semantics"
    )
  ].each_with_object({}) { |r, h| h[r.id] = r }.freeze
end
