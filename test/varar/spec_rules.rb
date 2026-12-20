# frozen_string_literal: true

require "json"
require "rack_proof"
require_relative "../witnesses"

# Shared infrastructure for wiring verbatim specification documents under docs/
# (Rack 3.2.9 SPEC, RFC sections, and the Rack Proof Security Policy) to their
# stable requirement IDs, Lean formalizations/proofs, and executable oracle
# checks via Varar steps.
#
# Each entry is a single traceability link:
#   - id:        stable requirement identifier reported by the Lean oracle
#   - spec:      path relative to docs/ (with optional #anchor)
#   - sentences: verbatim sentence(s) from that spec file (matched by Varar)
#   - lean:      Lean definitions and machine-checked theorems in formal/
#   - input:     raw HTTP wire bytes checked against the Lean oracle
#   - respond:   optional application response behavior
module SpecRules
  Rule = Data.define(:id, :spec, :sentences, :lean, :input, :respond) do
    def initialize(id:, spec:, sentences:, lean:, input:, respond: nil)
      super
    end
  end

  module_function

  def response_for(spec)
    case spec
    when nil then nil
    when /\AThe application answers with status (\d+) and no content\.\z/
      RackProof::Response.new(status: Regexp.last_match(1).to_i, headers: [], body: "")
    when /\AThe application answers with status (\d+) and then with status (\d+)\.\z/
      [RackProof::Response.new(status: Regexp.last_match(1).to_i, headers: [%w[content-type text/plain]], body: "hello"),
       RackProof::Response.new(status: Regexp.last_match(2).to_i, headers: [], body: "")]
    when /\AThe application returns a "([^"]+)" body\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: Regexp.last_match(1))
    when /\AThe application asks to switch to "([^"]+)"\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "", protocol: Regexp.last_match(1))
    when /\AThe application appends a callable to rack\.response_finished\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", response_finished: true)
    when /\AThe application raises an error after appending to rack\.response_finished\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", response_finished: true, raise_error: true)
    when /\AThe application sends early hints\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/html]], body: "ok", early_hints: [[["link", "</style.css>; rel=preload; as=style"]]])
    when /\AThe application reads rack\.input with "([^"]+)"\.\z/
      mode = Regexp.last_match(1)
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: mode, reads_body: mode != "close")
    when /\AThe application writes to rack\.errors\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", write_errors: true)
    when /\AThe application returns a multi-value header\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[x-multi one], %w[x-multi two]], body: "ok")
    when /\AThe application does not read the request body\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-length 2]], body: "ok", reads_body: false)
    when /\AThe application declares a content-length of (\d+) and returns (\d+) octets\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], ["content-length", Regexp.last_match(1)]],
                              body: "x" * Regexp.last_match(2).to_i)
    when /\AThe application returns a field whose value contains a line break\.\z/
      RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], ["x-test", "a\r\nx-injected: 1"]], body: "ok")
    else raise "unknown response spec: #{spec}"
    end
  end

  # Escape Cucumber-expression metacharacters so plain verbatim sentences from
  # spec documents match literally.
  def escape_cucumber(sentence)
    sentence.gsub(/([\\(){}\/])/, '\\\\\1')
  end

  def verify!(rules, id)
    @verified ||= {}
    return if @verified[id]

    rule = rules.fetch(id)
    raise "the Lean registry has no requirement #{id}" unless RackProofTest::ORACLE.requirements.key?(id)

    rule.lean.each do |kind, decl|
      actual = RackProofTest::Formal.kind(decl)
      raise "Lean #{kind} #{decl} missing (got #{actual.inspect})" unless actual == kind
    end

    verdict = RackProofTest::ORACLE.judge(rule.input, respond: response_for(rule.respond))
    unless JSON.generate(verdict.raw).include?("\"#{id}\"")
      raise "the oracle's #{verdict.kind} verdict does not cite #{id}"
    end

    # Prove bi-directional non-vacuity: the oracle must accept a conforming
    # transcript and reject a violating one citing this exact requirement ID
    # (or, for audited pure-permission :should rules, accept the permitted
    # behavior while rejecting the same behavior on a control request).
    RackProofTest::Witnesses.verify!(RackProofTest::ORACLE, id)

    @verified[id] = true
  end
end
