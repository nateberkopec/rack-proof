# frozen_string_literal: true

require "fileutils"
require "json"
require "tmpdir"
require_relative "test_helper"

# Checks that every requirement in the Lean specification is documented under
# docs/, that every requirement is wired to its verbatim spec sentence via
# Varar steps, and that checked-in verbatim spec files match docs/sources.json
# and the pinned Rack gem.
class DocumentationTest < Minitest::Test
  include RackProofTest

  DOCS = File.join(RackProof::ROOT, "docs")

  def test_every_standards_requirement_quotes_its_source
    oracle.requirements.each_value do |requirement|
      if requirement.category == :security
        refute_nil requirement.policy, "#{requirement.id} names no section of the security policy"
      else
        refute_empty requirement.quotes, "#{requirement.id} quotes nothing"
        assert_nil requirement.policy, requirement.id
      end
      refute_empty requirement.text, requirement.id
    end
  end

  def test_every_http_requirement_is_wired_to_verbatim_spec
    expected = oracle.requirements.values.select { |r| r.category == :http }.map(&:id).sort

    readme = File.read(File.join(DOCS, "http/README.md"), encoding: "UTF-8")
    indexed = readme.scan(/^\| `(HTTP-[A-Z0-9.-]+)` \|/).flatten.sort
    assert_equal expected, indexed, "docs/http/README.md index must match Lean http requirements"

    steps_source = File.read(File.join(RackProof::ROOT, "test/varar/http_spec.steps.rb"), encoding: "UTF-8")
    wired = steps_source.scan(/id:\s*"(HTTP-[A-Z0-9.-]+)"/).flatten.sort
    assert_equal expected, wired, "test/varar/http_spec.steps.rb must wire every Lean http requirement"
  end

  def test_every_rack_requirement_is_wired_to_verbatim_spec
    expected = oracle.requirements.values.select { |r| r.category == :rack }.map(&:id).sort

    readme = File.read(File.join(DOCS, "rack/README.md"), encoding: "UTF-8")
    indexed = readme.scan(/^\| `(RACK-[A-Z0-9.-]+)` \|/).flatten.sort
    assert_equal expected, indexed, "docs/rack/README.md index must match Lean rack requirements"

    steps_source = File.read(File.join(RackProof::ROOT, "test/varar/rack_spec.steps.rb"), encoding: "UTF-8")
    wired = steps_source.scan(/id:\s*"(RACK-[A-Z0-9.-]+)"/).flatten.sort
    assert_equal expected, wired, "test/varar/rack_spec.steps.rb must wire every Lean rack requirement"
  end

  def test_every_security_requirement_is_documented_and_wired
    expected = oracle.requirements.values.select { |r| r.category == :security }.map(&:id).sort

    page = File.read(File.join(DOCS, "security.md"), encoding: "UTF-8")
    documented = page.scan(/^## (SEC-[A-Z0-9.-]+)(?:\s|\z)/).flatten.sort
    assert_equal expected, documented, "docs/security.md must document every Lean security requirement"

    steps_source = File.read(File.join(RackProof::ROOT, "test/varar/security_policy.steps.rb"), encoding: "UTF-8")
    wired = steps_source.scan(/id:\s*"(SEC-[A-Z0-9.-]+)"/).flatten.sort
    assert_equal expected, wired, "test/varar/security_policy.steps.rb must wire every Lean security requirement"
  end

  def test_verbatim_sources_manifest_and_hashes
    errors = RackProof::DocSources.verify_local(RackProof::ROOT)
    assert_empty errors, "Verbatim spec drift detected:\n#{errors.join("\n")}"
  end

  def test_every_character_of_every_imported_source_is_classified_in_scope_manifest
    result = RackProof::ScopeManifest.verify_all(RackProof::ROOT, oracle: oracle)
    assert_empty result[:errors], "Scope manifest errors:\n#{result[:errors].join("\n")}"
    assert_operator result[:total_chars], :>, 0
    assert_equal result[:total_chars], result[:covered_chars],
                 "every single character of every imported source must be classified"
    assert_equal result[:total_chars],
                 result[:in_scope_chars] + result[:partial_chars] + result[:unmodeled_chars] + result[:out_of_scope_chars]
    assert_equal result[:partial_sections] + result[:unmodeled_sections], result[:open_gaps].size
    assert_operator result[:partial_sections], :>, 0,
                    "partial gaps must be tracked explicitly as partial sections"
  end

  def test_rack_spec_has_no_open_gaps
    result = RackProof::ScopeManifest.verify_all(RackProof::ROOT, oracle: oracle)
    assert_empty result[:errors], "Scope manifest errors:\n#{result[:errors].join("\n")}"

    rack = result[:documents].fetch("docs/rack/SPEC.md")
    assert_equal 0, rack[:partial_sections], "open Rack SPEC gaps: #{rack[:partial_items].inspect}"
    assert_equal 0, rack[:unmodeled_sections], "open Rack SPEC gaps: #{rack[:unmodeled_items].inspect}"
  end

  def test_unbound_normative_clauses_detects_missing_bidirectional_clause_when_untracked
    # With the rule that binds it present, the Partial Hijack bidirectional
    # sentence is accounted for and not flagged as silently unbound.
    clauses = RackProof::ScopeManifest.unbound_normative_clauses("docs/rack/SPEC.md", root: RackProof::ROOT)
    refute clauses.any? { |c| c[:anchor] == "partial-hijack" && c[:sentence].include?("bi-directional") },
           "Partial Hijack bi-directional clause should be bound in rack_spec.steps.rb"

    # Without that rule, the audit must flag that exact sentence.
    wired = RackProof::ScopeManifest.load_wired_rules(RackProof::ROOT)
                                    .reject { |id, _| id == "RACK-PARTIAL-HIJACK-BIDIRECTIONAL" }
    without_rule = RackProof::ScopeManifest.unbound_normative_clauses(
      "docs/rack/SPEC.md", root: RackProof::ROOT, wired_rules: wired
    )
    assert without_rule.any? { |c| c[:anchor] == "partial-hijack" && c[:sentence].include?("bi-directional") },
           "expected unbound_normative_clauses to flag Partial Hijack bi-directional sentence when untracked"
  end

  def test_scope_manifest_catches_unclassified_characters_and_invalid_entries
    # Missing the final section leaves trailing characters unclassified.
    entries = RackProof::ScopeManifest.parse_manifest(RackProof::ROOT).fetch("docs/rack/SPEC.md")
    truncated = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", entries[0...-1], root: RackProof::ROOT)
    refute_empty truncated[:errors]
    assert_operator truncated[:covered_chars], :<, truncated[:total_chars]

    # Marking a section with a wired requirement out-of-scope must fail.
    bad_entries = entries.map do |e|
      if e.section == "The Application"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "out-of-scope", requirements: [], rationale: "bogus", raw_requirements: "—"
        )
      else
        e
      end
    end
    wired = RackProof::ScopeManifest.load_wired_rules(RackProof::ROOT)
    bad = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", bad_entries, root: RackProof::ROOT, wired_rules: wired)
    assert bad[:errors].any? { |msg| msg.include?("out-of-scope section has wired requirements") },
           "expected wired-requirement violation, got: #{bad[:errors].inspect}"

    # Marking a section with a wired requirement unmodeled must fail (must promote to in-scope).
    stale_unmodeled = entries.map do |e|
      if e.section == "The Application"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "unmodeled", requirements: [], rationale: "stale gap", raw_requirements: "—"
        )
      else
        e
      end
    end
    stale = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", stale_unmodeled, root: RackProof::ROOT, wired_rules: wired)
    assert stale[:errors].any? { |msg| msg.include?("unmodeled section has wired requirements") },
           "expected unmodeled promotion error, got: #{stale[:errors].inspect}"

    # Out-of-scope without rationale must fail.
    no_reason = entries.map do |e|
      if e.out_of_scope?
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "out-of-scope", requirements: [], rationale: "", raw_requirements: "—"
        )
      else
        e
      end
    end
    missing_rationale = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", no_reason, root: RackProof::ROOT)
    assert missing_rationale[:errors].any? { |msg| msg.include?("must state a rationale") },
           "expected rationale violation, got: #{missing_rationale[:errors].inspect}"

    # Marking a section quoted in Requirements.lean as out-of-scope must fail.
    manifest_copy = RackProof::ScopeManifest.parse_manifest(RackProof::ROOT)
    manifest_copy["docs/http/rfc6585.md"] = manifest_copy["docs/http/rfc6585.md"].map do |e|
      if e.section == "4. 429 Too Many Requests"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "out-of-scope", requirements: [], rationale: "test", raw_requirements: "—"
        )
      else
        e
      end
    end
    quote_violations = RackProof::ScopeManifest.verify_lean_quotes_not_out_of_scope(manifest_copy, oracle.requirements)
    assert quote_violations.any? { |msg| msg.include?("4. 429 Too Many Requests") },
           "expected Lean quote cross-check failure, got: #{quote_violations.inspect}"

    # Partial section without rationale must fail.
    partial_no_reason = entries.map do |e|
      if e.section == "The Application"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "partial", requirements: e.requirements, rationale: "", raw_requirements: e.raw_requirements
        )
      else
        e
      end
    end
    missing_partial_reason = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", partial_no_reason, root: RackProof::ROOT)
    assert missing_partial_reason[:errors].any? { |msg| msg.include?("partial section must describe the unmodeled gap") },
           "expected partial rationale violation, got: #{missing_partial_reason[:errors].inspect}"

    # Partial section without wired requirements must fail (classify as unmodeled).
    partial_no_reqs = entries.map do |e|
      if e.section == "The Application"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "partial", requirements: [], rationale: "Missing some requirement", raw_requirements: "—"
        )
      else
        e
      end
    end
    missing_partial_reqs = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", partial_no_reqs, root: RackProof::ROOT)
    assert missing_partial_reqs[:errors].any? { |msg| msg.include?("partial section has no wired requirements") },
           "expected partial requirement violation, got: #{missing_partial_reqs[:errors].inspect}"

    # Hiding a partial gap inside in-scope prose must fail.
    hidden_partial = entries.map do |e|
      if e.section == "The Application"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "in-scope", requirements: e.requirements,
          rationale: "Partial gap: hidden prose note", raw_requirements: e.raw_requirements
        )
      else
        e
      end
    end
    hidden_res = RackProof::ScopeManifest.verify_document("docs/rack/SPEC.md", hidden_partial, root: RackProof::ROOT)
    assert hidden_res[:errors].any? { |msg| msg.include?("in-scope section notes a partial gap; classify it as partial instead") },
           "expected hidden partial-gap violation, got: #{hidden_res[:errors].inspect}"

    # An in-scope section with zero linked sentences or code blocks must fail.
    unlinked_in_scope = entries.map do |e|
      if e.section == "Thanks"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "in-scope", requirements: [],
          rationale: "Unlinked section", raw_requirements: "—"
        )
      else
        e
      end
    end
    unlinked_res = RackProof::ScopeManifest.verify_document(
      "docs/rack/SPEC.md", unlinked_in_scope, root: RackProof::ROOT, wired_rules: wired
    )
    assert unlinked_res[:errors].any? { |msg| msg.include?("in-scope section has no linked sentences or code blocks") },
           "expected zero-binding in-scope violation, got: #{unlinked_res[:errors].inspect}"

    # An unmodeled section with no planned requirement sentences must fail.
    unmodeled_rules = RackProof::ScopeManifest.load_unmodeled_rules(RackProof::ROOT)
    unmodeled_no_plan = entries.map do |e|
      if e.section == "Thanks"
        RackProof::ScopeManifest::ScopeEntry.new(
          section: e.section, scope: "unmodeled", requirements: [],
          rationale: "Missing requirement", raw_requirements: "—"
        )
      else
        e
      end
    end
    no_plan_res = RackProof::ScopeManifest.verify_document(
      "docs/rack/SPEC.md", unmodeled_no_plan, root: RackProof::ROOT,
      wired_rules: wired, unmodeled_rules: unmodeled_rules
    )
    assert no_plan_res[:errors].any? { |msg| msg.include?("unmodeled section has no planned requirement sentences") },
           "expected missing planned requirement error, got: #{no_plan_res[:errors].inspect}"

    # An unmodeled rule whose ID already exists in Lean must fail verify_all.
    dup_unmodeled = unmodeled_rules.merge(
      "RACK-APP-INVOKED-ONCE" => SpecRules::UnmodeledRule.new(
        id: "RACK-APP-INVOKED-ONCE",
        spec: "rack/SPEC.md#the-status",
        sentences: ["This is an HTTP status. It must be an Integer greater than or equal to 100."],
        rationale: "Duplicate of existing Lean requirement"
      )
    )
    dup_res = RackProof::ScopeManifest.verify_all(
      RackProof::ROOT, oracle: oracle, wired_rules: wired, unmodeled_rules: dup_unmodeled
    )
    assert dup_res[:errors].any? { |msg| msg.include?("unmodeled rule RACK-APP-INVOKED-ONCE is already formalized") },
           "expected duplicate unmodeled ID error, got: #{dup_res[:errors].inspect}"
  end

  def test_interpretations_registry_is_valid_and_catches_invalid_entries
    errors = RackProof::Interpretations.verify(RackProof::ROOT, oracle_reqs: oracle.requirements)
    assert_empty errors, "Interpretations registry errors:\n#{errors.join("\n")}"

    skips = RackProof::Interpretations.unanimous_audit_skips(RackProof::ROOT)
    assert_includes skips, "HTTP-DATE-ORIGIN"

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "docs"))
      File.write(File.join(dir, "docs/interpretations.json"), JSON.pretty_generate(
        "schema_version" => 1,
        "interpretations" => [
          {
            "requirement" => "HTTP-DOES-NOT-EXIST",
            "kind" => "bogus_kind",
            "skip_unanimous_audit" => "yes",
            "summary" => "",
            "rationale" => "Some rationale",
            "references" => []
          }
        ]
      ))
      bad = RackProof::Interpretations.verify(dir, oracle_reqs: oracle.requirements)
      assert bad.any? { |m| m.include?("unknown Lean requirement HTTP-DOES-NOT-EXIST") }, bad.inspect
      assert bad.any? { |m| m.include?("invalid kind") }, bad.inspect
      assert bad.any? { |m| m.include?("skip_unanimous_audit must be a boolean") }, bad.inspect
      assert bad.any? { |m| m.include?("summary must be a non-empty string") }, bad.inspect
      assert bad.any? { |m| m.include?("references must be a non-empty array") }, bad.inspect
    end
  end

  def test_verify_rack_spec_latest
    manifest = RackProof::DocSources.load_manifest(RackProof::ROOT)
    rack_entry = manifest.fetch("documents").find { |e| e.dig("source", "gem") == "rack" }
    committed = rack_entry.dig("source", "version")
    spec = Gem::Specification.find_by_name("rack")
    current_rdoc = File.read(File.join(spec.full_gem_path, rack_entry.dig("source", "file")), encoding: "UTF-8")

    # Same version: passes without fetching raw SPEC.rdoc.
    same = RackProof::DocSources.verify_rack_spec_latest(
      RackProof::ROOT,
      fetch: ->(url) { url.include?("rubygems.org") ? JSON.generate("version" => committed) : raise("unexpected #{url}") }
    )
    assert_empty same

    # Newer version with unchanged SPEC.rdoc: passes.
    unchanged = RackProof::DocSources.verify_rack_spec_latest(
      RackProof::ROOT,
      fetch: ->(url) { url.include?("rubygems.org") ? JSON.generate("version" => "99.0.0") : current_rdoc }
    )
    assert_empty unchanged

    # Newer version with updated SPEC.rdoc: fails with clear message.
    updated = RackProof::DocSources.verify_rack_spec_latest(
      RackProof::ROOT,
      fetch: ->(url) { url.include?("rubygems.org") ? JSON.generate("version" => "99.0.0") : "#{current_rdoc}\nNew rule\n" }
    )
    assert_equal 1, updated.size
    assert_match(/Rack 99\.0\.0 has an updated SPEC\.rdoc/, updated.first)
  end

  # Every Quote.mk in formal/RackProof/Requirements.lean must be 100% covered
  # by its own requirement's Varar / SpecViewer bindings at the exact
  # doc#anchor it cites (covering prose sentences and fenced ABNF/code blocks).
  def test_every_lean_quote_is_bound_in_varar_for_its_requirement
    rules = RackProof::SpecViewer.new(oracle: oracle).send(:load_rules)
    doc_paths = RackProof::ScopeManifest::QUOTE_DOC_PATHS

    normalize = lambda do |s|
      s.gsub(/\[([^\]]+)\]\([^)]+\)/, "\\1")
       .gsub(/`([^`]*)`/, "\\1")
       .gsub(/\*\*([^*]+)\*\*/, "\\1")
       .gsub(/(?<=\A|\s)\*([^*]+)\*(?=\s|[.,;:)]|\z)/, "\\1")
       .gsub(/\+([A-Za-z_][A-Za-z0-9_?!:.\-\/]*|""|<<)\+/, "\\1")
       .gsub(/^\|\s?/, "")
       .gsub(/\s*\|\s*/, " ")
       .gsub(/external-\s+body/, "external-body")
       .gsub(/store\/\s+forward/, "store/forward")
       .gsub(/\s+/, " ")
       .strip
    end

    sections_by_doc = {}
    doc_paths.each do |doc_name, doc_path|
      md = File.read(File.join(RackProof::ROOT, doc_path), encoding: "UTF-8")
      sections_by_doc[doc_name] = RackProof::ScopeManifest.parse_document_sections(md)
    end

    find_section = lambda do |doc_name, sec_label|
      secs = sections_by_doc[doc_name] || []
      secs.find { |s| s.title.gsub("`", "") == sec_label } ||
        secs.find { |s| s.title =~ /\A(?:Appendix\s+)?#{Regexp.escape(sec_label)}\.(?:\s|\z)/ } ||
        secs.find { |s| s.title.gsub("`", "").start_with?(sec_label) }
    end

    missing = []
    oracle.requirements.keys.sort.each do |id|
      req = oracle.requirements.fetch(id)
      rule = rules.fetch(id)
      bindings = rule.all_bindings

      req.quotes.each do |q|
        doc_path = doc_paths[q.document]
        unless doc_path
          missing << "#{id}: unimported document #{q.document.inspect} (§#{q.section})"
          next
        end

        sec = find_section.call(q.document, q.section)
        unless sec
          missing << "#{id}: unknown section #{q.document} §#{q.section}"
          next
        end

        sp = "#{doc_path.delete_prefix("docs/")}##{sec.anchor}"
        bound_norms = (bindings[sp] || []).map { |b| normalize.call(b) }.reject(&:empty?)
        qn = normalize.call(q.text)

        rem = qn.dup
        unless bound_norms.any? { |b| b.include?(qn) }
          bound_norms.sort_by { |b| -b.length }.each do |b|
            rem = rem.sub(b, " ")
          end
        else
          rem = ""
        end

        leftover = rem.gsub(/[\s.,;:()\[\]"'*-]+/, "")
        unless leftover.empty?
          missing << "#{id} (#{sp}): unbound quote text -> #{rem.gsub(/\s+/, " ").strip[0, 140].inspect}"
        end
      end
    end

    assert_empty missing,
                 "Every Quote.mk in formal/RackProof/Requirements.lean must be bound in its rule's " \
                 "sentences/extra_specs/code_blocks at its exact doc#anchor:\n#{missing.join("\n")}"
  end

  # Every relative Markdown link in README.md and docs/ must resolve to an
  # existing file or directory so prose cannot drift into dead references.
  def test_markdown_links_resolve
    pages = [File.join(RackProof::ROOT, "README.md")] + Dir.glob(File.join(DOCS, "**/*.md")).sort

    pages.each do |page_path|
      dir = File.dirname(page_path)
      content = File.read(page_path, encoding: "UTF-8")
      content.scan(/\[[^\]]+\]\(([^)]+)\)/).flatten.each do |target|
        next if target.start_with?("http://", "https://", "mailto:", "#")

        path = target.split("#", 2).first
        next if path.empty?

        resolved = File.expand_path(path, dir)
        assert File.exist?(resolved),
               "broken link #{target.inspect} in #{page_path.delete_prefix("#{RackProof::ROOT}/")}"
      end
    end
  end
end
