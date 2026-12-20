# frozen_string_literal: true

require "rack_proof"
require_relative "spec_rules"

# Varar step definitions enforcing docs/scope.md — the forward specification
# coverage manifest covering 100% of characters across every imported source in
# docs/sources.json and 100% of HTTP/Rack requirements in Lean.
module ScopeSteps
  module_function

  def wired_rules
    @wired_rules ||= RackProof::ScopeManifest.load_wired_rules(RackProof::ROOT)
  end

  def unmodeled_rules
    @unmodeled_rules ||= RackProof::ScopeManifest.load_unmodeled_rules(RackProof::ROOT)
  end

  def verified_all
    @verified_all ||= RackProof::ScopeManifest.verify_all(
      RackProof::ROOT,
      oracle: RackProofTest::ORACLE,
      wired_rules: wired_rules,
      unmodeled_rules: unmodeled_rules
    )
  end
end

steps(-> { {} }) do
  sensor(SpecRules.escape_cucumber("Every imported specification in docs/sources.json has a scope table in this manifest.")) do |_state|
    sources = RackProof::DocSources.load_manifest(RackProof::ROOT).fetch("documents").map { |d| d.fetch("path") }.sort
    manifest = RackProof::ScopeManifest.parse_manifest(RackProof::ROOT).keys.sort
    unless sources == manifest
      missing = sources - manifest
      extra = manifest - sources
      raise "scope manifest documents differ from docs/sources.json " \
            "(missing: #{missing.join(", ")}; extra: #{extra.join(", ")})"
    end
    nil
  end

  sensor("Every character of every imported specification is classified as in-scope, partial, unmodeled, or out-of-scope.") do |_state|
    result = ScopeSteps.verified_all
    unless result[:errors].empty?
      raise "scope manifest verification failed:\n#{result[:errors].first(20).join("\n")}"
    end
    unless result[:covered_chars] == result[:total_chars] && result[:total_chars].positive?
      raise "expected 100% character coverage, got #{result[:covered_chars]}/#{result[:total_chars]}"
    end
    nil
  end

  sensor("Every HTTP and Rack requirement in the Lean specification is mapped in this manifest.") do |_state|
    expected = RackProofTest::ORACLE.requirements.values
                       .select { |r| %i[http rack].include?(r.category) }
                       .map(&:id).sort
    mapped = RackProof::ScopeManifest.parse_manifest(RackProof::ROOT)
                                     .values.flatten.flat_map(&:requirements).sort
    unless expected == mapped
      missing = expected - mapped
      extra = mapped - expected
      raise "scope manifest requirements differ from Lean specification " \
            "(missing: #{missing.join(", ")}; extra: #{extra.join(", ")})"
    end
    nil
  end

  sensor("No section quoted as normative authority in Lean is marked out-of-scope.") do |_state|
    manifest = RackProof::ScopeManifest.parse_manifest(RackProof::ROOT)
    violations = RackProof::ScopeManifest.verify_lean_quotes_not_out_of_scope(manifest, RackProofTest::ORACLE.requirements)
    raise violations.join("\n") unless violations.empty?

    nil
  end

  sensor("The scope inventory across all imported specifications is:") do |_state, _table|
    RackProof::ScopeManifest.inventory_rows(ScopeSteps.verified_all)
  end

  sensor("The scope of {string} is:") do |_state, doc_path, table|
    entries = RackProof::ScopeManifest.entries_from_table(table)
    result = RackProof::ScopeManifest.verify_document(
      doc_path,
      entries,
      root: RackProof::ROOT,
      oracle_reqs: RackProofTest::ORACLE.requirements,
      wired_rules: ScopeSteps.wired_rules,
      unmodeled_rules: ScopeSteps.unmodeled_rules
    )
    unless result[:errors].empty?
      raise "scope errors in #{doc_path}:\n#{result[:errors].first(20).join("\n")}"
    end
    unless result[:covered_chars] == result[:total_chars]
      raise "#{doc_path}: covered #{result[:covered_chars]}/#{result[:total_chars]} chars"
    end

    [doc_path, table.drop(1)]
  end
end
