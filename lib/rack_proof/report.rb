# frozen_string_literal: true

require "erb"
require "json"
require "time"
require_relative "bytes"
require_relative "interpretations"
require_relative "scope_manifest"
require_relative "site_nav"
require_relative "version"

module RackProof
  # Summarizes a run. Conformance is reported separately for HTTP, Rack and
  # project security requirements; all three must hold for an overall pass.
  # Unsupported scenarios are counted on their own and never as passes.
  class Report
    CATEGORIES = { http: "HTTP", rack: "Rack", security: "Security policy" }.freeze
    REPO_URL = "https://github.com/nateberkopec/rack-proof"
    DOCS_ROOT = File.expand_path("../../docs", __dir__)
    DOC_GLOBS = %w[http/*.md rack/*.md security.md].freeze

    attr_reader :results, :server, :server_version, :seed, :scope

    def initialize(results:, requirements:, server:, server_version: nil, seed: nil, baseline: nil, scope: :rack)
      @results = results
      @requirements = requirements
      @server = server
      @server_version = server_version
      @seed = seed
      @baseline = baseline
      @scope = scope.to_sym
    end

    def applicable_categories
      @scope == :http ? %i[http security] : CATEGORIES.keys
    end

    def failed = @results.select(&:fail?)
    def known_failures = failed.select { |r| @baseline&.covers?(r) }
    def new_failures = failed - known_failures
    def passed = @results.select(&:pass?)
    def unsupported = @results.select(&:unsupported?)

    # A run passes when it has no failure outside the baseline.
    def pass? = new_failures.empty?

    # Per category: scenarios with a failure in that category, new and known.
    def categories
      CATEGORIES.keys.to_h do |category|
        hit = ->(r) { r.failures.any? { |f| @requirements.fetch(f.requirement).category == category } }
        [category, { new: new_failures.count(&hit), known: known_failures.count(&hit) }]
      end
    end

    def reproduce(scenario)
      command = "bundle exec rack-proof run --server #{@server} --input-hex #{Bytes.hex(scenario.input)}"
      command += " --splits #{scenario.splits.join(",")}" unless scenario.splits.empty?
      command += " --connections #{scenario.connections}" if scenario.concurrent?
      command
    end

    def to_text(shrunk: {})
      out = []
      out << "Rack Proof #{VERSION} — #{@server}#{" — seed #{@seed}" if @seed}"
      out << ""
      out << format("%-28s %d", "Scenarios", @results.length)
      out << format("%-28s %d", "  passed", passed.length)
      out << format("%-28s %d", "  failed", failed.length) +
             (@baseline ? "  (#{new_failures.length} new, #{known_failures.length} in baseline)" : "")
      out << format("%-28s %d  (outside the specification's domain; not counted as passing)",
                    "  unsupported", unsupported.length)
      out << ""
      out << "Conformance (mandatory requirements)"
      reqs = requirement_summary
      categories.each do |category, counts|
        cat_reqs = reqs.fetch(:categories).fetch(category)
        if cat_reqs[:total].nil?
          out << format("  %-18s n/a", CATEGORIES.fetch(category))
          next
        end
        ratio = "#{cat_reqs[:passed]}/#{cat_reqs[:total]}"
        status =
          if counts[:new].positive?
            label = @baseline ? "new failing scenario" : "failing scenario"
            "FAIL  #{ratio}  (#{cat_reqs[:violated]} violated across #{counts[:new]} #{label}#{"s" unless counts[:new] == 1})"
          elsif counts[:known].positive?
            "pass  #{ratio}  (#{cat_reqs[:violated]} violated in baseline; #{counts[:known]} known failure#{"s" unless counts[:known] == 1})"
          else
            "pass  #{ratio}"
          end
        out << format("  %-18s %s", CATEGORIES.fetch(category), status)
      end
      out << format("  %-18s %s  %d/%d", "Overall", pass? ? "pass" : "FAIL", reqs[:passed], reqs[:total])
      out.concat(recommendation_lines)
      out.concat(unsupported_lines)
      failures_by_requirement.each do |requirement, group|
        out << ""
        out.concat(requirement_lines(requirement, group, shrunk))
      end
      out.join("\n")
    end

    # Requirements violated by failures, new or known, with scenario counts.
    def violated
      failed.flat_map { |r| r.failures.map(&:requirement).uniq }.tally.sort.to_h
    end

    # Map each violated requirement ID to the list of failing scenario IDs.
    def failing_scenarios_by_requirement
      by_req = Hash.new { |h, k| h[k] = [] }
      failed.each do |result|
        result.failures.map(&:requirement).uniq.each do |req|
          by_req[req] << result.scenario.id
        end
      end
      by_req
    end

    # Extract { requirement_id => [scenario_id, ...] } from a parsed JSON report.
    def self.failing_scenarios_by_requirement(report_data)
      by_req = Hash.new { |h, k| h[k] = [] }
      (report_data["failures"] || []).each do |failure|
        scenario = failure["scenario"]
        next unless scenario

        (failure["findings"] || []).map { |f| f["requirement"] }.compact.uniq.each do |req|
          by_req[req] << scenario
        end
      end
      by_req
    end

    # Map each unfollowed recommendation ID to the list of scenario IDs.
    def recommendation_scenarios_by_requirement
      by_req = Hash.new { |h, k| h[k] = [] }
      @results.each do |result|
        result.recommendations.map(&:requirement).uniq.each do |req|
          by_req[req] << result.scenario.id
        end
      end
      by_req.sort.to_h
    end

    # Extract { requirement_id => [scenario_id, ...] } for recommendations from a parsed JSON report.
    def self.recommendation_scenarios_by_requirement(report_data)
      raw = report_data["recommendation_scenarios"]
      return {} unless raw.is_a?(Hash)

      raw.transform_values { |v| Array(v) }
    end

    # Scenario IDs marked unsupported in this run.
    def unsupported_scenarios
      unsupported.map { |r| r.scenario.id }.uniq.sort
    end

    # Extract [scenario_id, ...] marked unsupported from a parsed JSON report.
    def self.unsupported_scenarios(report_data)
      Array(report_data["unsupported_scenarios"]).map(&:to_s)
    end

    # Requirement IDs for which every applicable server failed at least one
    # shared scenario. A server is applicable when its scope includes the
    # requirement's category (HTTP-only servers cannot fail RACK-* requirements)
    # and the scenario is not in its unsupported_scenarios list. Requires at
    # least 2 applicable servers.
    def self.unanimous_requirements(scenario_maps, scopes: nil, unsupported_scenarios: nil, categories: nil)
      return [] if scenario_maps.size < 2

      server_count = scenario_maps.size
      scope_list = scopes || Array.new(server_count, nil)
      unsupported_sets = (unsupported_scenarios || Array.new(server_count, [])).map { |list| list.to_h { |id| [id, true] } }
      all_reqs = scenario_maps.flat_map(&:keys).uniq

      all_reqs.select do |req|
        req_category = categories&.dig(req)&.to_s || (req.start_with?("RACK-") ? "rack" : nil)
        category_servers = (0...server_count).select do |i|
          !(scope_list[i].to_s == "http" && req_category == "rack")
        end
        next false if category_servers.size < 2

        candidate_scenarios = category_servers.flat_map { |i| scenario_maps[i][req] || [] }.uniq
        candidate_scenarios.any? do |scenario|
          applicable = category_servers.reject { |i| unsupported_sets[i].key?(scenario) }
          applicable.size >= 2 && applicable.all? { |i| (scenario_maps[i][req] || []).include?(scenario) }
        end
      end.sort
    end

    # Mandatory requirements passed and violated, overall and per category.
    def requirement_summary
      violated_ids = violated
      per_category = CATEGORIES.keys.to_h do |c|
        if applicable_categories.include?(c)
          total = @requirements.values.count { |r| r.level == :must && r.category == c }
          vio = violated_ids.count { |id, _| @requirements.fetch(id).category == c }
          [c, { total: total, passed: total - vio, violated: vio }]
        else
          [c, { total: nil, passed: nil, violated: 0 }]
        end
      end
      applicable = per_category.values.reject { |v| v[:total].nil? }
      total = applicable.sum { |v| v[:total] }
      vio = applicable.sum { |v| v[:violated] }
      { total: total, passed: total - vio, violated: vio, categories: per_category }
    end

    # What a comparison of servers needs from this run, as JSON values: the
    # counts, the mandatory requirements passed/violated overall and per
    # category, the failing scenarios per category, the scenarios violating
    # each requirement (with its category), and the scenarios not following
    # each recommendation. Every failure counts, whatever the baseline.
    def summary
      in_category = ->(category) { failed.count { |r| r.failures.any? { |f| @requirements.fetch(f.requirement).category == category } } }
      reqs = requirement_summary
      { "server" => @server, "server_version" => @server_version,
        "scope" => (@scope == :rack ? nil : @scope.to_s),
        "scenarios" => @results.length,
        "passed" => passed.length, "failed" => failed.length,
        "unsupported" => unsupported.length,
        "requirements" => {
          "total" => reqs[:total], "passed" => reqs[:passed], "violated" => reqs[:violated],
          "categories" => reqs[:categories].to_h do |c, v|
            [c.to_s, { "total" => v[:total], "passed" => v[:passed], "violated" => v[:violated] }]
          end
        },
        "category_failures" => CATEGORIES.keys.to_h { |c| [c.to_s, in_category.call(c)] },
        "violated" => violated.to_h { |id, count| [id, { "count" => count, "category" => @requirements.fetch(id).category.to_s }] },
        "recommended" => @results.flat_map { |x| x.recommendations.map(&:requirement).uniq }.tally.sort.to_h }.compact
    end

    # Requirement-level stats for a server summary, falling back to counting
    # violated requirements from +violated+ if +requirements+ is absent.
    def self.requirement_stats(summary)
      return summary["requirements"] if summary["requirements"]

      violated_map = summary.fetch("violated")
      cats = CATEGORIES.keys.to_h do |c|
        key = c.to_s
        v = violated_map.count { |_, info| info.fetch("category") == key }
        [key, { "total" => nil, "passed" => nil, "violated" => v }]
      end
      { "total" => nil, "passed" => nil, "violated" => violated_map.size, "categories" => cats }
    end

    # Map each documented requirement identifier to its repository-relative path
    # (and optional #anchor) under docs/.
    def self.requirement_doc_paths(docs_root = DOCS_ROOT)
      paths = {}
      DOC_GLOBS.each do |glob|
        Dir.glob(File.join(docs_root, glob)).sort.each do |file|
          next if File.basename(file) == "README.md"

          rel = "docs/#{file.delete_prefix("#{docs_root}/")}"
          File.read(file, encoding: "UTF-8").scan(/^## ([A-Z][A-Z0-9.-]*)(?:\s|\z)/) do |match|
            id = match.first
            anchor = id.downcase.gsub(/[^a-z0-9_-]/, "")
            paths[id] = "#{rel}##{anchor}"
          end
        end
      end

      # Verbatim spec indices (docs/http/README.md, docs/rack/README.md) map
      # requirement IDs directly to their section in the verbatim spec document.
      Dir.glob(File.join(docs_root, "*/README.md")).sort.each do |file|
        dir_rel = "docs/#{File.dirname(file).delete_prefix("#{docs_root}/")}"
        File.read(file, encoding: "UTF-8").scan(/^\| `([A-Z][A-Z0-9.-]+)` \| \[[^\]]+\]\(([^)]+)\) \|/) do |id, target|
          paths[id] = "#{dir_rel}/#{target}"
        end
      end

      paths
    end

    # GitHub permalink to a requirement's section in docs/, or nil if unknown.
    def self.requirement_url(id, commit: nil, doc_paths: requirement_doc_paths)
      rel = doc_paths[id]
      return nil unless rel

      ref = commit && !commit.empty? ? ERB::Util.url_encode(commit) : "main"
      "#{REPO_URL}/blob/#{ref}/#{rel}"
    end

    # Comparative results for several servers as a Markdown document, from
    # their summaries.
    def self.comparison(summaries, versions:, seed:, commit: nil)
      doc_paths = requirement_doc_paths
      md_req = lambda do |id|
        url = requirement_url(id, commit: commit, doc_paths: doc_paths)
        url ? "[`#{id}`](#{url})" : "`#{id}`"
      end

      req_cell = lambda do |s|
        reqs = requirement_stats(s)
        if reqs["total"]
          pct = reqs["total"].positive? ? format(" (%.0f%%)", reqs["passed"] * 100.0 / reqs["total"]) : ""
          "#{reqs["passed"]} / #{reqs["total"]}#{pct}"
        else
          "#{reqs["violated"]} violated"
        end
      end
      status = lambda do |s, category|
        cat = requirement_stats(s).fetch("categories").fetch(category)
        return "n/a" if s["scope"] == "http" && category == "rack"

        if cat["violated"].zero?
          cat["total"] ? "pass (#{cat["passed"]}/#{cat["total"]})" : "pass"
        elsif cat["total"]
          "**fail** (#{cat["passed"]}/#{cat["total"]})"
        else
          "**fail** (#{cat["violated"]})"
        end
      end
      lines = ["| Server | Version | Requirements | HTTP | Rack | Security policy | Scenarios | Unsupported |",
               "| --- | --- | ---: | --- | --- | --- | ---: | ---: |"]
      summaries.each do |s|
        lines << "| #{s["server"]} | #{versions.fetch(s["server"])} | #{req_cell.call(s)} | " \
                 "#{status.call(s, "http")} | #{status.call(s, "rack")} | #{status.call(s, "security")} | " \
                 "#{s["scenarios"]} | #{s["unsupported"]} |"
      end
      lines << "" << "## Requirements violated" << ""
      lines << "| Requirement | Category | #{summaries.map { |s| s["server"] }.join(" | ")} |"
      lines << "| --- | --- | #{summaries.map { "---:" }.join(" | ")} |"
      violated = summaries.map { |s| s.fetch("violated") }
      violated.flat_map(&:keys).uniq.sort.each do |id|
        category = violated.find { |v| v.key?(id) }.fetch(id).fetch("category").to_sym
        cells = summaries.map do |s|
          if s["scope"] == "http" && category == :rack
            "n/a"
          else
            s.fetch("violated").dig(id, "count") || 0
          end
        end
        lines << "| #{md_req.call(id)} | #{CATEGORIES.fetch(category)} | #{cells.join(" | ")} |"
      end
      na_note = summaries.any? { |s| s["scope"] == "http" } ? " `n/a` indicates Rack requirements that do not apply to HTTP-only servers." : ""
      lines << "" << "Numbers are failing scenarios for each violated requirement; a single invariant can fail many scenarios.#{na_note} Each requirement's text and citation is printed by `rack-proof requirements`."
      unless summaries.all? { |s| s.fetch("recommended").empty? }
        lines << "" << "## Recommendations not followed" << ""
        lines << "These are \"should\"-level requirements. They do not affect a server's result."
        lines << ""
        lines << "| Recommendation | #{summaries.map { |s| s["server"] }.join(" | ")} |"
        lines << "| --- | #{summaries.map { "---:" }.join(" | ")} |"
        recommended = summaries.map { |s| s.fetch("recommended") }
        recommended.flat_map(&:keys).uniq.sort.each do |id|
          cells = summaries.map do |s|
            if s["scope"] == "http" && id.start_with?("RACK-")
              "n/a"
            else
              s.fetch("recommended")[id] || 0
            end
          end
          lines << "| #{md_req.call(id)} | #{cells.join(" | ")} |"
        end
      end
      lines.join("\n")
    end

    # Comparative results for several servers as pretty-printed JSON.
    def self.comparison_json(summaries, versions:, seed:, commit: nil, generated_at: nil,
                             scope_summary: :default, interpretations: :default)
      doc_paths = requirement_doc_paths
      violated_ids = summaries.flat_map { |s| s.fetch("violated").keys }.uniq.sort
      requirements = violated_ids.to_h do |id|
        category = summaries.find { |s| s.fetch("violated").key?(id) }.fetch("violated").fetch(id).fetch("category")
        counts = summaries.to_h do |s|
          val = (s["scope"] == "http" && category == "rack") ? nil : (s.fetch("violated").dig(id, "count") || 0)
          [s["server"], val]
        end
        [id, { "category" => category, "doc_url" => requirement_url(id, commit: commit, doc_paths: doc_paths), "counts" => counts }]
      end

      recommended_ids = summaries.flat_map { |s| s.fetch("recommended").keys }.uniq.sort
      recommendations = recommended_ids.to_h do |id|
        counts = summaries.to_h do |s|
          val = (s["scope"] == "http" && id.start_with?("RACK-")) ? nil : (s.fetch("recommended")[id] || 0)
          [s["server"], val]
        end
        [id, { "doc_url" => requirement_url(id, commit: commit, doc_paths: doc_paths), "counts" => counts }]
      end

      resolved_scope = scope_summary == :default ? ScopeManifest.coverage_summary(RackProof::ROOT) : scope_summary
      resolved_interpretations =
        if interpretations == :default
          Interpretations.summary_hash(RackProof::ROOT)
        else
          interpretations
        end

      payload = {
        "rack_proof_version" => VERSION,
        "commit" => commit,
        "generated_at" => generated_at || Time.now.utc.iso8601,
        "seed" => seed,
        "servers" => summaries.map do |s|
          { "server" => s["server"], "version" => versions.fetch(s["server"]) }.merge(s)
        end,
        "requirements" => requirements,
        "recommendations" => recommendations
      }
      payload["scope"] = resolved_scope if resolved_scope
      payload["interpretations"] = resolved_interpretations if resolved_interpretations

      JSON.pretty_generate(payload)
    end

    # Comparative results for several servers as a self-contained HTML5 page.
    def self.comparison_html(summaries, versions:, seed:, commit: nil, generated_at: nil, unanimous: nil)
      h = ->(value) { ERB::Util.html_escape(value.to_s) }
      timestamp = generated_at || Time.now.utc.iso8601
      html_req = lambda do |id|
        href = "spec.html##{ERB::Util.url_encode(id)}"
        "<a href=\"#{h.call(href)}\"><code>#{h.call(id)}</code></a>"
      end

      req_cell = lambda do |summary|
        reqs = requirement_stats(summary)
        if reqs["total"]
          pct = reqs["total"].positive? ? format("%.0f%%", reqs["passed"] * 100.0 / reqs["total"]) : "0%"
          "<strong>#{h.call(reqs["passed"])} / #{h.call(reqs["total"])}</strong> <span class=\"pct\">(#{h.call(pct)})</span>"
        else
          "#{h.call(reqs["violated"])} violated"
        end
      end

      status_cell = lambda do |summary, category|
        cat = requirement_stats(summary).fetch("categories").fetch(category)
        if summary["scope"] == "http" && category == "rack"
          return '<span class="badge na" title="HTTP-only server (not a Rack server)">n/a</span>'
        end

        if cat["violated"].zero?
          label = cat["total"] ? "#{cat["passed"]} / #{cat["total"]}" : "pass"
          "<span class=\"badge pass\">#{h.call(label)}</span>"
        elsif cat["total"]
          title = "#{cat["violated"]} of #{cat["total"]} #{CATEGORIES.fetch(category.to_sym)} requirements violated"
          "<span class=\"badge fail\" title=\"#{h.call(title)}\">#{h.call(cat["passed"])} / #{h.call(cat["total"])}</span>"
        else
          "<span class=\"badge fail\">fail (#{h.call(cat["violated"])})</span>"
        end
      end

      meta_parts = ["Rack Proof #{h.call(VERSION)}"]
      meta_parts << "commit <code>#{h.call(commit[0, 12])}</code>" if commit && !commit.empty?
      meta_parts << "seed <code>#{h.call(seed)}</code>" if seed
      meta_parts << "generated #{h.call(timestamp)}"

      report_links = [
        '<a href="RESULTS.md">RESULTS.md</a>',
        '<a href="results.json">results.json</a>'
      ] + summaries.map do |s|
        name = s["server"]
        href = "reports/#{ERB::Util.url_encode(name)}.json"
        "<a href=\"#{h.call(href)}\">#{h.call(name)}.json</a>"
      end

      server_rows = summaries.map do |s|
        <<~HTML.chomp
          <tr>
            <td><strong>#{h.call(s["server"])}</strong></td>
            <td><code>#{h.call(versions.fetch(s["server"]))}</code></td>
            <td class="num">#{req_cell.call(s)}</td>
            <td>#{status_cell.call(s, "http")}</td>
            <td>#{status_cell.call(s, "rack")}</td>
            <td>#{status_cell.call(s, "security")}</td>
            <td class="num">#{h.call(s["scenarios"])}</td>
            <td class="num">#{h.call(s["unsupported"])}</td>
          </tr>
        HTML
      end.join("\n")

      violated_maps = summaries.map { |s| s.fetch("violated") }
      violated_ids = violated_maps.flat_map(&:keys).uniq.sort
      requirement_headers = summaries.map { |s| "<th class=\"num\">#{h.call(s["server"])}</th>" }.join
      unanimous_set = unanimous ? unanimous.to_h { |id| [id, true] } : {}
      interpretations_map = Interpretations.by_requirement(RackProof::ROOT)
      interp_tag = lambda do |id|
        entry = interpretations_map[id]
        return "" unless entry

        " <span class=\"level4-tag\" title=\"#{h.call(entry.summary)}\">#{h.call(entry.kind_label.downcase)}</span>"
      end
      requirement_rows = violated_ids.map do |id|
        category = violated_maps.find { |v| v.key?(id) }.fetch(id).fetch("category").to_sym
        all_fail = summaries.size >= 2 && unanimous_set.key?(id)
        tag = all_fail ? ' <span class="all-fail" title="Every applicable server failed at least one shared scenario for this requirement">all fail</span>' : ""
        cells = summaries.map do |s|
          if s["scope"] == "http" && category == :rack
            '<td class="num na" title="HTTP-only server (Rack requirements do not apply)">n/a</td>'
          else
            count = s.fetch("violated").dig(id, "count") || 0
            cls = count.positive? ? "num nonzero" : "num zero"
            "<td class=\"#{cls}\">#{h.call(count)}</td>"
          end
        end.join
        "<tr id=\"req-#{h.call(id)}\"><td>#{html_req.call(id)}#{tag}#{interp_tag.call(id)}</td><td>#{h.call(CATEGORIES.fetch(category))}</td>#{cells}</tr>"
      end.join("\n")

      recommendations_html =
        if summaries.all? { |s| s.fetch("recommended").empty? }
          ""
        else
          recommended_maps = summaries.map { |s| s.fetch("recommended") }
          recommended_ids = recommended_maps.flat_map(&:keys).uniq.sort
          rec_rows = recommended_ids.map do |id|
            all_fail = summaries.size >= 2 && unanimous_set.key?(id)
            tag = all_fail ? ' <span class="all-fail" title="Every applicable server failed at least one shared scenario for this recommendation">all fail</span>' : ""
            cells = summaries.map do |s|
              if s["scope"] == "http" && id.start_with?("RACK-")
                '<td class="num na" title="HTTP-only server (Rack requirements do not apply)">n/a</td>'
              else
                count = s.fetch("recommended")[id] || 0
                cls = count.positive? ? "num nonzero" : "num zero"
                "<td class=\"#{cls}\">#{h.call(count)}</td>"
              end
            end.join
            "<tr id=\"req-#{h.call(id)}\"><td>#{html_req.call(id)}#{tag}#{interp_tag.call(id)}</td>#{cells}</tr>"
          end.join("\n")
          <<~HTML
            <section>
              <h2>Recommendations not followed</h2>
              <p class="note">These are "should"-level requirements. They do not affect a server's result.</p>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recommendation</th>
                      #{requirement_headers}
                    </tr>
                  </thead>
                  <tbody>
                    #{rec_rows}
                  </tbody>
                </table>
              </div>
            </section>
          HTML
        end

      <<~HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Rack Proof — Conformance results</title>
          <style>
            :root {
              color-scheme: light dark;
              --bg: #ffffff;
              --fg: #1f2328;
              --muted: #59636e;
              --border: #d1d9e0;
              --surface: #f6f8fa;
              --pass-bg: #dafbe1;
              --pass-fg: #116329;
              --fail-bg: #ffebe9;
              --fail-fg: #82071e;
              --link: #0969da;
              --target-bg: #ddf4ff;
            }
            @media (prefers-color-scheme: dark) {
              :root {
                --bg: #0d1117;
                --fg: #e6edf3;
                --muted: #8b949e;
                --border: #30363d;
                --surface: #161b22;
                --pass-bg: #12261e;
                --pass-fg: #3fb950;
                --fail-bg: #2c1619;
                --fail-fg: #f85149;
                --link: #58a6ff;
                --target-bg: rgba(56, 139, 253, 0.16);
              }
            }
            * { box-sizing: border-box; }
            body {
              font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
              line-height: 1.5;
              color: var(--fg);
              background: var(--bg);
              margin: 0;
              padding: 0;
            }
            #{SiteNav.css}
            .page {
              max-width: 1040px;
              margin: 0 auto;
              padding: 2rem 1.25rem 4rem;
            }
            tr[id] { scroll-margin-top: 1.5rem; }
            tr:target td { background: var(--target-bg); }
            h1, h2 { margin-top: 2rem; margin-bottom: 0.75rem; }
            h1 { margin-top: 0; font-size: 1.75rem; }
            h2 { font-size: 1.25rem; border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }
            a { color: var(--link); }
            code {
              font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
              font-size: 0.9em;
              background: var(--surface);
              padding: 0.1em 0.35em;
              border-radius: 4px;
            }
            .meta {
              display: flex;
              flex-wrap: wrap;
              gap: 0.25rem 1.25rem;
              color: var(--muted);
              font-size: 0.88rem;
              margin: 0.35rem 0 1.25rem;
            }
            .links {
              display: flex;
              flex-wrap: wrap;
              align-items: baseline;
              gap: 0.4rem 1rem;
              padding: 0.6rem 0;
              border-top: 1px solid var(--border);
              border-bottom: 1px solid var(--border);
              margin: 1rem 0 1.5rem;
              font-size: 0.88rem;
            }
            .links span { color: var(--muted); font-weight: 500; }
            .table-wrap { overflow-x: auto; }
            table {
              width: 100%;
              border-collapse: collapse;
              margin: 0.75rem 0 1rem;
              font-size: 0.92rem;
            }
            th, td {
              padding: 0.5rem 0.65rem;
              border-bottom: 1px solid var(--border);
              text-align: left;
              white-space: nowrap;
            }
            th { background: var(--surface); font-weight: 600; }
            .num { text-align: right; font-variant-numeric: tabular-nums; }
            .zero { color: var(--muted); }
            .nonzero { font-weight: 600; }
            td.na { color: var(--muted); font-style: italic; }
            .pct { color: var(--muted); font-weight: 400; font-size: 0.85em; }
            .badge {
              display: inline-block;
              font-size: 0.86rem;
              font-variant-numeric: tabular-nums;
            }
            .badge.pass { color: var(--pass-fg); font-weight: 500; }
            .badge.fail {
              background: var(--fail-bg);
              color: var(--fail-fg);
              padding: 0.08rem 0.4rem;
              border-radius: 3px;
              font-weight: 600;
            }
            .badge.na { color: var(--muted); font-weight: 400; }
            .all-fail,
            .level4-tag {
              display: inline-block;
              margin-left: 0.45rem;
              font-size: 0.76rem;
              font-weight: 400;
              color: var(--muted);
            }
            .all-fail::before,
            .level4-tag::before { content: "("; }
            .all-fail::after,
            .level4-tag::after { content: ")"; }
            .note { color: var(--muted); font-size: 0.9rem; }
          </style>
        </head>
        <body>
          #{SiteNav.render(active: :results)}
          <main class="page">
          <header>
            <h1>Rack Proof conformance results</h1>
            <div class="meta">#{meta_parts.map { |p| "<span>#{p}</span>" }.join}</div>
            <nav class="links" aria-label="Reports and downloads">
              <span>Files:</span>
              #{report_links.join("\n      ")}
            </nav>
          </header>

          <section>
            <h2>Server overview</h2>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Server</th>
                    <th>Version</th>
                    <th class="num">Requirements</th>
                    <th>HTTP</th>
                    <th>Rack</th>
                    <th>Security policy</th>
                    <th class="num">Scenarios</th>
                    <th class="num">Unsupported</th>
                  </tr>
                </thead>
                <tbody>
                  #{server_rows}
                </tbody>
              </table>
            </div>
          </section>

          <section>
            <h2>Requirements violated</h2>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Requirement</th>
                    <th>Category</th>
                    #{requirement_headers}
                  </tr>
                </thead>
                <tbody>
                  #{requirement_rows}
                </tbody>
              </table>
            </div>
            <p class="note">Numbers are failing scenarios for each violated requirement; a single invariant can fail many scenarios.#{summaries.any? { |s| s["scope"] == "http" } ? " <code>n/a</code> indicates Rack requirements that do not apply to HTTP-only servers." : ""} Each requirement's text and citation is printed by <code>rack-proof requirements</code>.</p>
          </section>

          #{recommendations_html}
          </main>
        </body>
        </html>
      HTML
    end

    def to_json(*)
      payload = {
        "rack_proof" => VERSION, "server" => @server, "seed" => @seed, "pass" => pass?,
        "counts" => { "scenarios" => @results.length, "passed" => passed.length,
                      "failed" => failed.length, "new_failures" => new_failures.length,
                      "known_failures" => known_failures.length, "unsupported" => unsupported.length },
        "categories" => categories,
        "failures" => failed.map do |r|
          { "scenario" => r.scenario.id, "input_hex" => Bytes.hex(r.scenario.input),
            "splits" => r.scenario.splits, "connections" => r.scenario.connections, "known" => @baseline&.covers?(r) || false,
            "reproduce" => reproduce(r.scenario),
            "findings" => r.failures.map { |f| finding_hash(f) } }
        end,
        "recommendations" => @results.flat_map { |r| r.recommendations.map(&:requirement) }.tally,
        "recommendation_scenarios" => recommendation_scenarios_by_requirement,
        "unsupported" => unsupported.map { |r| r.verdict.reason }.tally,
        "unsupported_scenarios" => unsupported_scenarios,
        "summary" => summary
      }
      scope_summary = ScopeManifest.coverage_summary(RackProof::ROOT)
      payload["scope"] = scope_summary if scope_summary
      interp_map = Interpretations.summary_hash(RackProof::ROOT)
      payload["interpretations"] = interp_map unless interp_map.empty?
      JSON.pretty_generate(payload)
    end

    private

    def finding_hash(finding)
      requirement = @requirements.fetch(finding.requirement)
      { "requirement" => requirement.id, "category" => requirement.category, "level" => requirement.level,
        "source" => requirement.source, "message" => finding.message,
        "expected" => finding.expected, "observed" => finding.observed }
    end

    def recommendation_lines
      tally = @results.flat_map { |r| r.recommendations.map(&:requirement).uniq }.tally
      return [] if tally.empty?

      ["", "Recommendations not followed (do not affect the result)"] +
        tally.sort.map do |id, count|
          "  #{id}: #{count} scenario#{"s" unless count == 1} — #{@requirements.fetch(id).text}"
        end
    end

    def unsupported_lines
      tally = unsupported.map { |r| r.verdict.reason }.tally
      return [] if tally.empty?

      ["", "Unsupported"] + tally.sort_by { |reason, count| [-count, reason] }.map { |reason, count| format("  %4d  %s", count, reason) }
    end

    public

    # New failures grouped by the first requirement each one violates.
    def failures_by_requirement
      new_failures.group_by { |r| r.failures.first.requirement }
                  .sort_by { |id, _| id }
                  .map { |id, group| [@requirements.fetch(id), group] }
    end

    private

    def requirement_lines(requirement, group, shrunk)
      lines = ["#{requirement.id} [#{requirement.category}, #{requirement.level}] — " \
               "#{group.length} failing scenario#{"s" unless group.length == 1}"]
      lines << "  #{requirement.source}"
      lines << "  #{requirement.text}"
      original = group.first
      shown = shrunk.fetch(original, original)
      scenario = shown.scenario
      lines << ""
      lines << "  #{original.scenario.id}#{" — #{original.scenario.description}" if original.scenario.description}"
      unless shown.equal?(original)
        lines << "    minimized from #{original.scenario.input.bytesize} to #{scenario.input.bytesize} octets"
      end
      lines << "    input:     \"#{Bytes.show(scenario.input)}\""
      if scenario.chunks.length > 1
        lines << "    fragments: #{scenario.chunks.map { |c| "\"#{Bytes.show(c)}\"" }.join(" | ")}"
      end
      shown.failures.each do |finding|
        other = finding.requirement == requirement.id ? "" : " (#{finding.requirement})"
        lines << "    #{finding.message}#{other}"
        lines << "      permitted: #{finding.expected}"
        lines << "      observed:  #{finding.observed}"
      end
      lines << "    reproduce: #{reproduce(scenario)}"
      rest = group.drop(1)
      unless rest.empty?
        lines << ""
        lines << "  also failing: #{rest.first(8).map { |r| r.scenario.id }.join(", ")}" \
                 "#{" and #{rest.length - 8} more" if rest.length > 8}"
      end
      lines
    end
  end
end
