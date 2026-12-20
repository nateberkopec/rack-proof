# frozen_string_literal: true

require "json"

module RackProof
  # Loads and verifies docs/interpretations.json — the explicit Level-4 registry
  # of known RFC errata, genuine specification ambiguities, and universal
  # ecosystem divergences tied to formal requirement IDs.
  module Interpretations
    MANIFEST_REL = "docs/interpretations.json"
    SCHEMA_VERSION = 1
    VALID_KINDS = %w[rfc_erratum spec_ambiguity ecosystem_divergence].freeze

    KIND_LABELS = {
      "rfc_erratum" => "RFC erratum",
      "spec_ambiguity" => "Spec ambiguity",
      "ecosystem_divergence" => "Ecosystem divergence"
    }.freeze

    Entry = Data.define(:requirement, :kind, :skip_unanimous_audit, :summary, :rationale, :references) do
      def skip_unanimous_audit? = skip_unanimous_audit
      def kind_label = KIND_LABELS.fetch(kind, kind)

      def to_h
        {
          "requirement" => requirement,
          "kind" => kind,
          "kind_label" => kind_label,
          "skip_unanimous_audit" => skip_unanimous_audit,
          "summary" => summary,
          "rationale" => rationale,
          "references" => references
        }
      end
    end

    module_function

    def manifest_path(root = RackProof::ROOT)
      File.join(root, MANIFEST_REL)
    end

    def load_manifest(root = RackProof::ROOT)
      path = manifest_path(root)
      raise "missing #{MANIFEST_REL}" unless File.exist?(path)

      JSON.parse(File.read(path, encoding: "UTF-8"))
    end

    # Parse docs/interpretations.json into an array of Entry objects.
    # Returns an empty array if the registry file is absent.
    def load(root = RackProof::ROOT)
      path = manifest_path(root)
      return [] unless File.exist?(path)

      raw = JSON.parse(File.read(path, encoding: "UTF-8"))
      Array(raw["interpretations"]).map do |item|
        Entry.new(
          requirement: item["requirement"].to_s,
          kind: item["kind"].to_s,
          skip_unanimous_audit: item["skip_unanimous_audit"] == true,
          summary: item["summary"].to_s,
          rationale: item["rationale"].to_s,
          references: Array(item["references"]).map(&:to_s)
        )
      end
    end

    # Map requirement ID => Entry.
    def by_requirement(root = RackProof::ROOT)
      load(root).each_with_object({}) { |entry, map| map[entry.requirement] = entry }
    end

    # Requirement IDs skipped by default in script/audit-unanimous.
    def unanimous_audit_skips(root = RackProof::ROOT)
      load(root).select(&:skip_unanimous_audit?).map(&:requirement).sort
    end

    # JSON-friendly map of requirement ID => annotation metadata.
    def summary_hash(root = RackProof::ROOT, only: nil)
      entries = load(root)
      if only
        allowed = only.to_h { |id| [id.to_s, true] }
        entries = entries.select { |e| allowed.key?(e.requirement) }
      end
      entries.sort_by(&:requirement).to_h do |entry|
        [
          entry.requirement,
          {
            "kind" => entry.kind,
            "skip_unanimous_audit" => entry.skip_unanimous_audit?,
            "summary" => entry.summary,
            "rationale" => entry.rationale,
            "references" => entry.references
          }
        ]
      end
    end

    # Validate docs/interpretations.json schema, uniqueness, and requirement IDs
    # against the Lean oracle (when provided).
    def verify(root = RackProof::ROOT, oracle_reqs: nil)
      errors = []
      path = manifest_path(root)
      unless File.exist?(path)
        return ["missing #{MANIFEST_REL}"]
      end

      raw = JSON.parse(File.read(path, encoding: "UTF-8"))
      unless raw.is_a?(Hash)
        return ["#{MANIFEST_REL}: root must be a JSON object"]
      end

      if raw["schema_version"] != SCHEMA_VERSION
        errors << "#{MANIFEST_REL}: schema_version must be #{SCHEMA_VERSION}, got #{raw["schema_version"].inspect}"
      end

      items = raw["interpretations"]
      unless items.is_a?(Array)
        errors << "#{MANIFEST_REL}: interpretations must be a JSON array"
        return errors
      end

      seen = {}
      items.each_with_index do |item, idx|
        label = "#{MANIFEST_REL}[#{idx}]"
        unless item.is_a?(Hash)
          errors << "#{label}: entry must be a JSON object"
          next
        end

        req = item["requirement"]
        if !req.is_a?(String) || req.strip.empty?
          errors << "#{label}: requirement must be a non-empty string"
        else
          errors << "#{label}: duplicate requirement #{req}" if seen[req]
          seen[req] = true
          if oracle_reqs && !oracle_reqs.key?(req)
            errors << "#{label}: unknown Lean requirement #{req}"
          end
        end

        kind = item["kind"]
        unless VALID_KINDS.include?(kind)
          errors << "#{label} (#{req}): invalid kind #{kind.inspect} (must be #{VALID_KINDS.join(", ")})"
        end

        unless [true, false].include?(item["skip_unanimous_audit"])
          errors << "#{label} (#{req}): skip_unanimous_audit must be a boolean"
        end

        %w[summary rationale].each do |field|
          val = item[field]
          if !val.is_a?(String) || val.strip.empty?
            errors << "#{label} (#{req}): #{field} must be a non-empty string"
          end
        end

        refs = item["references"]
        if !refs.is_a?(Array) || refs.empty? || refs.any? { |r| !r.is_a?(String) || r.strip.empty? }
          errors << "#{label} (#{req}): references must be a non-empty array of strings"
        end
      end

      errors
    rescue JSON::ParserError => e
      ["#{MANIFEST_REL}: invalid JSON (#{e.message})"]
    end
  end
end
