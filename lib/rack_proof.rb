# frozen_string_literal: true

require_relative "rack_proof/version"
require_relative "rack_proof/bytes"
require_relative "rack_proof/oracle"
require_relative "rack_proof/scenario"
require_relative "rack_proof/grammar"
require_relative "rack_proof/generator"
require_relative "rack_proof/fuzzer"
require_relative "rack_proof/client"
require_relative "rack_proof/server"
require_relative "rack_proof/adapters"
require_relative "rack_proof/checker"
require_relative "rack_proof/harness"
require_relative "rack_proof/shrinker"
require_relative "rack_proof/baseline"
require_relative "rack_proof/doc_sources"
require_relative "rack_proof/interpretations"
require_relative "rack_proof/scope_manifest"
require_relative "rack_proof/site_nav"
require_relative "rack_proof/report"
require_relative "rack_proof/spec_viewer"
require_relative "rack_proof/oracle_viewer"
require_relative "rack_proof/oracle_server"
require_relative "rack_proof/oracle_coverage"

# Rack Proof: conformance checking of Ruby web servers against a Lean
# specification.
#
# Nothing in this library decides what correct behavior is. Every expectation
# comes from the Lean oracle (see RackProof::Oracle); Ruby generates inputs,
# drives servers, records what happened and compares.
module RackProof
  ROOT = File.expand_path("..", __dir__)
end
