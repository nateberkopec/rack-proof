# frozen_string_literal: true

require_relative "test_helper"

# Mechanically enforces architectural invariants that were previously stated
# only in README prose.
class ArchitectureTest < Minitest::Test
  ROOT = RackProof::ROOT

  # "Lean decides, Ruby asks": normative requirement identifiers come from the
  # Lean oracle, never hardcoded in Ruby harness/adapter code.
  def test_ruby_library_does_not_hardcode_requirement_ids
    req_pattern = /\b(?:HTTP|RACK|SEC)-[A-Z0-9.-]+\b/
    allowed = {}

    Dir.glob(File.join(ROOT, "lib/**/*.rb")).sort.each do |path|
      rel = path.delete_prefix("#{ROOT}/")
      found = File.read(path, encoding: "UTF-8").scan(req_pattern).uniq
      expected = allowed.fetch(rel, [])

      assert_equal expected, found,
                   "#{rel} hardcodes requirement IDs #{(found - expected).inspect}; " \
                   "normative decisions belong in formal/"
    end
  end

  # "Adapters: Start and configure servers; never decide correctness."
  def test_adapters_never_reference_oracle_or_conformance_checking
    forbidden = /\b(?:Oracle|Verdict|Checker|Finding|Baseline)\b/

    Dir.glob(File.join(ROOT, "lib/rack_proof/adapters/*.rb")).sort.each do |path|
      rel = path.delete_prefix("#{ROOT}/")
      matches = File.read(path, encoding: "UTF-8").scan(forbidden).uniq

      assert_empty matches, "#{rel} references #{matches.inspect}; adapters only start/configure servers"
    end
  end

  # "Dependencies: prefer no native extensions in Rack Proof."
  def test_gemspec_has_no_native_extensions_or_runtime_dependencies
    spec = Gem::Specification.load(File.join(ROOT, "rack-proof.gemspec"))

    assert_empty spec.extensions, "rack-proof.gemspec should not build native extensions"
    assert_empty spec.runtime_dependencies, "rack-proof.gemspec should have no runtime gem dependencies"
  end

  # Follow current Ruby releases while keeping the specification's Lean version fixed.
  def test_mise_tracks_ruby_releases_and_pins_lean
    mise = File.read(File.join(ROOT, "mise.toml"), encoding: "UTF-8")

    assert_match(/^ruby\s*=\s*"latest"/, mise)
    assert_match(%r{^\[tools\."github:leanprover/lean4"\]}, mise, "mise.toml must configure Lean 4")
    assert_match(/^version\s*=\s*"\d+\.\d+\.\d+"/, mise, "mise.toml must pin an exact Lean version")
  end
end
