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
    # Rack 3.2.9 SPEC — Full Hijack (partial gap)
    SpecRules::UnmodeledRule.new(
      id: "RACK-FULL-HIJACK-READ",
      spec: "rack/SPEC.md#full-hijack",
      level: :must,
      sentences: [
        "If `rack.hijack` is present in `env`, it must respond to `call` and return an `IO` object which can be used to read and write to the underlying connection using HTTP/1 semantics and formatting."
      ],
      rationale: "Exercise reading from the full-hijack IO on a bidirectional connection takeover rather than only writing a response"
    ),

    # Rack 3.2.9 SPEC — Partial Hijack (partial gap)
    SpecRules::UnmodeledRule.new(
      id: "RACK-PARTIAL-HIJACK-BIDIRECTIONAL",
      spec: "rack/SPEC.md#partial-hijack",
      level: :must,
      sentences: [
        "Partial hijack is used for bi-directional streaming of the request and response body.",
        "It is intended to be used when applications need bi-directional streaming."
      ],
      rationale: "Exercise bidirectional read+write (e.g. post-upgrade echo) on the partial-hijack stream rather than only one-way writes and respond_to?(:read)"
    ),

    # Rack 3.2.9 SPEC — The Body (partial gap)
    SpecRules::UnmodeledRule.new(
      id: "RACK-STREAMING-BODY-NO-CLOSE",
      spec: "rack/SPEC.md#the-body",
      level: :must,
      sentences: [
        "The Body is typically an `Array` of `String` values, an enumerable that yields `String` values, a `Proc`, or an `IO`-like object.",
        "Then, if the Body responds to `close`, it must be called to release any resources associated with the generation of the body."
      ],
      rationale: "Consume a Streaming Body that does not respond to #close (e.g. a plain Proc) without calling close or raising"
    )
  ].each_with_object({}) { |r, h| h[r.id] = r }.freeze
end
