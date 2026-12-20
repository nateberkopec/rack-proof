# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "minitest/autorun"
require "rack_proof"

module RackProofTest
  ORACLE = RackProof::Oracle.new
  ORACLE.requirements
  Minitest.after_run { ORACLE.close }

  AUTHORED = RackProof::Scenario.load_dir(File.join(RackProof::ROOT, "scenarios")).freeze
  GRAMMAR = RackProof::Grammar.scenarios.freeze
  SEED = 20_261_202
  GENERATED = RackProof::Generator.new(seed: SEED).take(600).freeze

  def oracle = ORACLE

  # The declarations of the Lean specification, as listed by
  # formal/Declarations.lean: name => { kind:, axioms: }.
  module Formal
    LOCK = Mutex.new

    module_function

    def declarations
      LOCK.synchronize do
        @declarations ||= begin
          output = IO.popen(%w[lake env lean Declarations.lean], chdir: File.join(RackProof::ROOT, "formal"),
                                                                 err: %i[child out], &:read)
          raise "formal/Declarations.lean failed:\n#{output}" unless $?.success?

          output.each_line.to_h do |line|
            kind, name, axioms = line.chomp.split(" ", 3)
            [name, { kind: kind, axioms: axioms.to_s.split(",") }]
          end
        end
      end
    end

    # The kind of a declaration ("theorem", "definition", "inductive"), or nil.
    def kind(name) = declarations.dig(name, :kind)
  end

  def crlf(text)
    text.gsub("\n", "\r\n")
  end

  # Run scenarios against a freshly started server and return the results.
  # With +until_violated+, stop as soon as that requirement has been violated.
  # With +jobs+, that many servers share the scenarios.
  def run_against(server_spec, scenarios, quiet: 0.1, until_violated: nil, jobs: 1)
    timeouts = RackProof::Harness::Timeouts.new(accept: 2.0, reject: 1.0, quiet: quiet)
    servers = []
    jobs.times { servers << RackProof::Server.new(RackProof::Adapters.fetch(server_spec)).start }
    harnesses = servers.map { |server| RackProof::Harness.new(oracle: ORACLE, server: server, timeouts: timeouts) }
    return RackProof::Harness.side_by_side(harnesses, scenarios) unless until_violated

    results = []
    scenarios.each do |scenario|
      results << harnesses.first.run_one(scenario)
      break if (results.last.failures + results.last.recommendations).any? { |f| f.requirement == until_violated }
    end
    results
  ensure
    servers&.each(&:stop)
  end

  def describe_failures(results)
    report = RackProof::Report.new(results: results, requirements: ORACLE.requirements, server: "test")
    report.to_text
  end
end
