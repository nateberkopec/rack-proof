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
  RULES = [].each_with_object({}) { |r, h| h[r.id] = r }.freeze
end
