# frozen_string_literal: true

require "cgi"
require "fileutils"
require "json"

module RackProof
  # Generates a self-contained static HTML workbench (tmp/site/spec.html)
  # linking every verbatim specification document under docs/ to its stable
  # requirement IDs, Lean 4 definitions/theorems, executable HTTP probes,
  # and optional per-server conformance results from tmp/reports/*.json.
  class SpecViewer
    REPO_URL = "https://github.com/nateberkopec/rack-proof"
    DEFAULT_OUT_REL = "tmp/site/spec.html"
    DEFAULT_REPORTS_REL = "tmp/reports"
    SECURITY_DOC_REL = "docs/security.md"
    PREFERRED_SERVER_ORDER = %w[puma falcon pitchfork raptor nginx go hyper node].freeze

    ORACLE_PRESETS = [
      {
        id: "accept-get",
        label: "Simple GET request",
        description: "Minimal valid HTTP/1.1 GET with Host and query string.",
        input: "GET /hello?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
      },
      {
        id: "accept-post",
        label: "POST with Content-Length body",
        description: "POST carrying an 11-byte plain-text body and Content-Type.",
        input: "POST /items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\nhello world"
      },
      {
        id: "reject-dup-host",
        label: "Duplicate Host header",
        description: "Two Host header fields in one HTTP/1.1 request (must reject 400).",
        input: "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"
      },
      {
        id: "reject-missing-host",
        label: "Missing Host in HTTP/1.1",
        description: "HTTP/1.1 request with no Host field (must reject 400).",
        input: "GET / HTTP/1.1\r\n\r\n"
      },
      {
        id: "choice-obs-fold",
        label: "Line folding (obs-fold)",
        description: "Obsolete header continuation line: reject 400 or unfold with SP (discouraged).",
        input: "GET / HTTP/1.1\r\nHost: example.com\r\nX-Note: line1\r\n line2\r\n\r\n"
      },
      {
        id: "choice-te-cl",
        label: "Transfer-Encoding + Content-Length",
        description: "Conflicting framing headers: security policy prefers rejecting 400 and closing.",
        input: "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
      },
      {
        id: "choice-bare-lf",
        label: "Bare LF line terminators",
        description: "LF without CR: server may reject, accept, or treat as incomplete.",
        input: "GET / HTTP/1.1\nHost: example.com\n\n"
      },
      {
        id: "choice-chunked",
        label: "Chunked transfer body",
        description: "POST with Transfer-Encoding: chunked decoded by the server.",
        input: "POST /stream HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      },
      {
        id: "incomplete-head",
        label: "Incomplete request head",
        description: "Missing final blank line (CRLF): server waits for more bytes or closes.",
        input: "GET / HTTP/1.1\r\nHost: example.com\r\n"
      },
      {
        id: "accept-pipelined",
        label: "Pipelined requests (2 on connection)",
        description: "Two back-to-back GET requests on one persistent HTTP/1.1 connection.",
        input: "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
      },
      {
        id: "accept-head-200",
        label: "HEAD request (no response body)",
        description: "HEAD /status where app returns 200 with a body that must not be sent on the wire.",
        input: "HEAD /status HTTP/1.1\r\nHost: example.com\r\n\r\n",
        respond: { "status" => 200, "body" => "hello" }
      }
    ].freeze

    RFC_LABELS = {
      1945 => "HTTP/1.0",
      2119 => "Requirement Levels",
      3875 => "CGI/1.1",
      3986 => "URI Syntax",
      5234 => "ABNF",
      5789 => "PATCH Method",
      6265 => "HTTP Cookies",
      6455 => "WebSocket",
      6585 => "Status Codes",
      6874 => "IPv6 Zone IDs",
      7239 => "Forwarded Header",
      7405 => "Case-Sensitive ABNF",
      8297 => "103 Early Hints",
      9110 => "HTTP Semantics",
      9111 => "HTTP Caching",
      9112 => "HTTP/1.1",
      9931 => "Optimistic Transitions"
    }.freeze

    PREFERRED_HTTP_RFC_ORDER = [9112, 9110].freeze

    attr_reader :root, :reports_dir, :repo_url, :ref

    def initialize(root: RackProof::ROOT, oracle: nil, reports_dir: nil, repo_url: REPO_URL, ref: "main")
      @root = File.expand_path(root)
      @oracle = oracle
      @reports_dir = reports_dir ? File.expand_path(reports_dir) : File.join(@root, DEFAULT_REPORTS_REL)
      @repo_url = repo_url
      @ref = ref
    end

    # Build the structured dataset used to render the viewer. Useful both for
    # rendering and for automated coverage assertions in tests.
    def build_data
      rules = load_rules
      curated = load_curated_scenarios
      scenario_meta = curated.each_with_object({}) { |s, h| h[s[:id]] ||= { url: s[:url], description: s[:description] } }
      oracle_reqs, verdicts, verdicts_raw, oracle_presets, examples_by_req = with_oracle do |o|
        reqs = o.requirements
        vmap = {}
        vraw = {}
        rules.each do |id, rule|
          verdict = o.judge(rule.input, respond: SpecRules.response_for(rule.respond))
          vmap[id] = summarize_verdict(verdict)
          vraw[id] = compact_verdict_raw(verdict.raw)
        end
        presets = build_oracle_presets(o)
        ex_map = index_boundary_examples(o, curated, rules)
        [reqs, vmap, vraw, presets, ex_map]
      end
      documents = load_documents
      lean_names = rules.values.flat_map { |r| r.lean.map(&:last) }.uniq
      lean_decls = extract_lean_declarations(lean_names)
      conformance = load_conformance_reports(scenario_meta)

      # Scope bound sentences to each document and section so matches are exact
      # and never highlight inside out-of-scope sections.
      manifest_docs = File.exist?(File.join(@root, ScopeManifest::MANIFEST_REL)) ? ScopeManifest.parse_manifest(@root) : {}
      interpretations = Interpretations.by_requirement(@root)
      rules_by_doc = Hash.new { |h, k| h[k] = [] }
      bindings_by_doc_anchor = Hash.new { |h, k| h[k] = Hash.new { |h2, k2| h2[k2] = [] } }
      rules.each do |id, rule|
        primary_file = rule.spec.split("#", 2).first
        rules_by_doc["docs/#{primary_file}"] << id
        rule.all_bindings.each do |sp, texts|
          spec_file, anchor = sp.split("#", 2)
          doc_path = "docs/#{spec_file}"
          texts.each { |text| bindings_by_doc_anchor[doc_path][anchor] << [id, text] }
        end
      end

      matched_sentences = {}
      rendered_docs = documents.map do |doc|
        full_path = File.join(@root, doc[:path])
        md = File.read(full_path, encoding: "UTF-8")
        scope_map = ScopeManifest.classifications_for(doc[:path], root: @root, manifest_docs: manifest_docs)
        html, toc, doc_matched, scope_counts = render_markdown_doc(
          doc[:id], md, bindings_by_doc_anchor[doc[:path]], oracle_reqs, scope_map
        )
        matched_sentences[doc[:path]] = doc_matched

        doc_rule_ids = rules_by_doc[doc[:path]]
        must_n = doc_rule_ids.count { |id| (oracle_reqs[id]&.level || :must) == :must }
        should_n = doc_rule_ids.length - must_n

        doc.merge(
          html: html,
          toc: toc,
          rule_ids: doc_rule_ids,
          rule_count: doc_rule_ids.length,
          must_count: must_n,
          should_count: should_n,
          in_scope_sections: scope_counts[:in_scope],
          partial_sections: scope_counts[:partial],
          unmodeled_sections: scope_counts[:unmodeled],
          out_of_scope_sections: scope_counts[:out_of_scope]
        )
      end

      doc_by_path = rendered_docs.each_with_object({}) { |d, h| h[d[:path]] = d }
      ordered_rule_ids = rendered_docs.flat_map { |d| d[:rule_ids] } + (rules.keys - rendered_docs.flat_map { |d| d[:rule_ids] })

      rules_payload = {}
      ordered_rule_ids.each do |id|
        rule = rules.fetch(id)
        req = oracle_reqs[id]
        doc_path = "docs/#{rule.spec.split("#", 2).first}"
        doc_entry = doc_by_path[doc_path]
        level = (req&.level || :must).to_s

        entry = {
          id: id,
          doc_id: doc_entry ? doc_entry[:id] : nil,
          doc_title: doc_entry ? doc_entry[:title] : doc_path,
          category: (req&.category || :http).to_s,
          spec: rule.spec,
          level: level,
          source: req&.source || "",
          text: req&.text || "",
          quotes: (req&.quotes || []).map { |q| { document: q.document, section: q.section, text: q.text } },
          sentences: rule.all_bindings.values.flatten.uniq,
          input: format_wire(rule.input),
          input_hex: RackProof::Bytes.hex(rule.input),
          respond: rule.respond,
          verdict: verdicts[id],
          verdict_raw: verdicts_raw[id],
          examples: examples_by_req[id] || [],
          lean: rule.lean.map do |kind, name|
            decl = lean_decls[name]
            {
              kind: kind,
              name: name,
              file: decl&.dig(:file),
              start_line: decl&.dig(:start_line),
              end_line: decl&.dig(:end_line),
              url: decl&.dig(:url),
              code: decl&.dig(:code) || "-- Declaration not found in formal/RackProof/"
            }
          end
        }

        if (interp = interpretations[id])
          entry[:interpretation] = interp.to_h
        end

        unless conformance[:servers].empty?
          entry[:unanimous_fail] = conformance[:unanimous].include?(id)
          entry[:conformance] = conformance[:servers].each_with_object({}) do |server, map|
            srv = conformance[:by_server].fetch(server)
            not_applicable = srv[:scope].to_s == "http" && entry[:category] == "rack"
            violated_count = srv[:violated].dig(id, "count") || 0
            recommended_count = srv[:recommended][id] || 0
            samples = srv[:samples][id] || []
            res =
              if not_applicable
                { status: "na", count: 0 }
              elsif violated_count.positive?
                { status: "fail", count: violated_count }
              elsif recommended_count.positive?
                { status: "warn", count: recommended_count }
              else
                { status: "pass", count: 0 }
              end
            if !samples.empty? && res[:status] != "pass" && res[:status] != "na"
              res[:sample] = samples.first
              res[:samples] = samples
            end
            map[server] = res
          end
        end

        rules_payload[id] = entry
      end

      groups = group_documents(rendered_docs)
      total_sentences = rules.values.sum { |r| r.all_bindings.values.sum(&:length) }
      unmatched = []
      anchor_mismatches = []
      rules.each do |id, rule|
        rule.all_bindings.each do |sp, texts|
          spec_file, anchor = sp.split("#", 2)
          doc_path = "docs/#{spec_file}"
          hit_set = matched_sentences[doc_path] || {}
          texts.each do |s|
            if !hit_set[s]
              unmatched << [id, sp, s]
            elsif !hit_set[[anchor, s]]
              anchor_mismatches << [id, sp, s]
            end
          end
        end
      end

      missing_lean = lean_names.reject { |n| lean_decls.key?(n) }
      partial_section_count = rendered_docs.sum { |d| d[:partial_sections].to_i }
      unmodeled_section_count = rendered_docs.sum { |d| d[:unmodeled_sections].to_i }

      {
        documents: rendered_docs,
        groups: groups,
        rules: rules_payload,
        oracle_presets: oracle_presets,
        lean_declarations: lean_decls,
        conformance: conformance,
        interpretations: interpretations.transform_values(&:to_h),
        stats: {
          document_count: rendered_docs.length,
          rule_count: rules_payload.length,
          must_count: rules_payload.values.count { |r| r[:level] == "must" },
          should_count: rules_payload.values.count { |r| r[:level] == "should" },
          bound_sentence_count: total_sentences,
          unmatched_sentences: unmatched,
          anchor_mismatches: anchor_mismatches,
          lean_symbol_count: lean_names.length,
          missing_lean_symbols: missing_lean,
          partial_section_count: partial_section_count,
          unmodeled_section_count: unmodeled_section_count,
          open_gap_count: partial_section_count + unmodeled_section_count,
          interpretation_count: interpretations.size,
          server_count: conformance[:servers].length
        }
      }
    end

    def render_html(data = build_data)
      docs = data[:documents]
      groups = data[:groups]
      rules_payload = data[:rules]
      oracle_presets = data[:oracle_presets] || []
      conformance = data[:conformance]

      first_doc_id = docs.first ? docs.first[:id] : ""
      groups_html = render_nav_groups(groups, first_doc_id)
      toc_panels_html = render_toc_panels(docs, first_doc_id)
      doc_panels_html = render_doc_panels(docs, first_doc_id)

      results_link_html =
        if conformance[:servers].empty?
          ""
        else
          '<a class="results-link" href="index.html">Conformance results</a>'
        end

      rules_json = safe_json_for_script(rules_payload)
      presets_json = safe_json_for_script(oracle_presets)
      docs_meta_json = safe_json_for_script(
        docs.each_with_object({}) do |d, h|
          h[d[:id]] = {
            id: d[:id],
            title: d[:title],
            short_title: d[:short_title],
            group_id: d[:group_id],
            group_title: d[:group_title],
            has_toc: d[:toc].length > 1
          }
        end
      )
      totals = conformance[:servers].each_with_object({}) do |s, h|
        total = conformance[:by_server].dig(s, :scenarios)
        h[s] = total if total
      end
      conformance_json = safe_json_for_script(servers: conformance[:servers], totals: totals)
      repo_url_json = safe_json_for_script(@repo_url)

      <<~HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Rack Proof — Specification</title>
          <style>
            :root {
              color-scheme: light dark;
              --bg: #ffffff;
              --surface: #f6f8fa;
              --fg: #1f2328;
              --muted: #59636e;
              --faint: #6e7781;
              --border: #d1d9e0;
              --border-subtle: #e5e9ee;
              --must: #0969da;
              --must-bg: #ddf4ff;
              --must-underline: rgba(9, 105, 218, 0.45);
              --should: #9a6700;
              --should-bg: #fff8c5;
              --should-underline: rgba(154, 103, 0, 0.45);
              --pass-fg: #116329;
              --accept-bg: #dafbe1;
              --accept-border: rgba(17, 99, 41, 0.28);
              --fail-fg: #82071e;
              --fail-bg: #ffebe9;
              --reject-border: rgba(130, 7, 30, 0.25);
              --choice-fg: #1f2328;
              --choice-bg: #f6f8fa;
              --choice-border: #d1d9e0;
              --warn-fg: #9a6700;
              --warn-bg: #fff8c5;
              --incomplete-border: rgba(154, 103, 0, 0.3);
              --hl-kw: #cf222e;
              --hl-comment: #6e7781;
              --hl-str: #0a3069;
              --hl-num: #0550ae;
              --hl-type: #953800;
              --hl-ctor: #0550ae;
              --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
              --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            }

            @media (prefers-color-scheme: dark) {
              :root {
                --bg: #0d1117;
                --surface: #161b22;
                --fg: #e6edf3;
                --muted: #8b949e;
                --faint: #6e7681;
                --border: #30363d;
                --border-subtle: #21262d;
                --must: #58a6ff;
                --must-bg: rgba(56, 139, 253, 0.16);
                --must-underline: rgba(88, 166, 255, 0.5);
                --should: #d29922;
                --should-bg: rgba(187, 128, 9, 0.16);
                --should-underline: rgba(210, 153, 34, 0.5);
                --pass-fg: #3fb950;
                --accept-bg: rgba(46, 160, 67, 0.16);
                --accept-border: rgba(63, 185, 80, 0.35);
                --fail-fg: #f85149;
                --fail-bg: #2c1619;
                --reject-border: rgba(248, 81, 73, 0.35);
                --choice-fg: #e6edf3;
                --choice-bg: #161b22;
                --choice-border: #30363d;
                --warn-fg: #d29922;
                --warn-bg: rgba(187, 128, 9, 0.16);
                --incomplete-border: rgba(210, 153, 34, 0.35);
                --hl-kw: #ff7b72;
                --hl-comment: #8b949e;
                --hl-str: #a5d6ff;
                --hl-num: #79c0ff;
                --hl-type: #ffa657;
                --hl-ctor: #79c0ff;
              }
            }

            * { box-sizing: border-box; }

            html, body {
              margin: 0;
              padding: 0;
              height: 100%;
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-sans);
              -webkit-font-smoothing: antialiased;
            }

            body {
              display: grid;
              grid-template-rows: auto 1fr;
              overflow: hidden;
            }

            /* Top bar */
            .topbar {
              display: flex;
              align-items: center;
              gap: 1rem;
              padding: 0.6rem 1.15rem;
              background: var(--bg);
              border-bottom: 1px solid var(--border);
              flex-wrap: wrap;
              z-index: 20;
            }

            .brand {
              display: flex;
              align-items: baseline;
              gap: 0.5rem;
              flex-shrink: 0;
            }

            .brand-name {
              font-weight: 600;
              font-size: 0.95rem;
              color: var(--fg);
            }

            .brand-sub {
              font-size: 0.82rem;
              color: var(--muted);
            }

            .mobile-nav-btn {
              display: none;
              appearance: none;
              border: 1px solid var(--border);
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-sans);
              font-size: 0.8rem;
              font-weight: 500;
              padding: 0.28rem 0.6rem;
              border-radius: 5px;
              cursor: pointer;
            }

            .results-link {
              font-size: 0.82rem;
              color: var(--must);
              text-decoration: none;
              white-space: nowrap;
            }

            .results-link:hover {
              text-decoration: underline;
            }

            .topbar-right {
              margin-left: auto;
              display: flex;
              align-items: center;
              gap: 0.75rem;
            }

            .search-box {
              position: relative;
            }

            .search-input {
              width: 240px;
              font-family: var(--font-sans);
              font-size: 0.82rem;
              padding: 0.34rem 0.6rem;
              border: 1px solid var(--border);
              border-radius: 5px;
              background: var(--bg);
              color: var(--fg);
            }

            .search-input:focus {
              outline: 2px solid var(--must);
              outline-offset: -1px;
              border-color: var(--must);
            }

            .search-results {
              position: absolute;
              top: calc(100% + 4px);
              right: 0;
              width: 400px;
              max-width: 92vw;
              max-height: 380px;
              overflow-y: auto;
              background: var(--bg);
              border: 1px solid var(--border);
              border-radius: 6px;
              box-shadow: 0 8px 24px rgba(0, 0, 0, 0.14);
              z-index: 40;
            }

            .search-item {
              display: block;
              width: 100%;
              text-align: left;
              border: 0;
              background: transparent;
              padding: 0.55rem 0.75rem;
              border-bottom: 1px solid var(--border-subtle);
              cursor: pointer;
              font-family: var(--font-sans);
            }

            .search-item:last-child { border-bottom: 0; }
            .search-item:hover,
            .search-item.is-focused { background: var(--surface); }

            .search-item-head {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
            }

            .search-item-id {
              font-family: var(--font-mono);
              font-size: 0.78rem;
              font-weight: 500;
              color: var(--must);
            }

            .search-item-doc {
              font-size: 0.72rem;
              color: var(--faint);
              white-space: nowrap;
              overflow: hidden;
              text-overflow: ellipsis;
            }

            .search-item-text {
              display: block;
              font-size: 0.78rem;
              color: var(--muted);
              margin-top: 0.15rem;
              white-space: nowrap;
              overflow: hidden;
              text-overflow: ellipsis;
            }

            /* Three-pane workbench */
            .workbench {
              display: grid;
              grid-template-columns: 240px minmax(0, 1fr) 5px var(--inspector-w, clamp(480px, 44vw, 680px));
              min-height: 0;
              height: 100%;
            }

            .splitter {
              position: relative;
              cursor: col-resize;
              background: transparent;
              touch-action: none;
              user-select: none;
            }

            .splitter::before {
              content: "";
              position: absolute;
              top: 0;
              bottom: 0;
              left: 2px;
              width: 1px;
              background: var(--border);
              transition: background 120ms ease, width 120ms ease, left 120ms ease;
            }

            .splitter:hover::before,
            .splitter.is-dragging::before {
              left: 1px;
              width: 3px;
              background: var(--must);
            }

            body.is-resizing {
              cursor: col-resize;
              user-select: none;
            }

            /* Left outline */
            .outline {
              background: var(--surface);
              border-right: 1px solid var(--border);
              overflow-y: auto;
              padding: 0.85rem 0.7rem 2.5rem;
            }

            .outline-heading {
              font-size: 0.75rem;
              font-weight: 600;
              color: var(--muted);
              padding: 0.25rem 0.45rem 0.3rem;
            }

            .nav-section {
              margin-bottom: 0.75rem;
            }

            .nav-section:last-child {
              margin-bottom: 0;
            }

            .nav-section-heading {
              font-size: 0.73rem;
              font-weight: 600;
              color: var(--muted);
              padding: 0.15rem 0.48rem 0.25rem;
            }

            .nav-group {
              margin-top: 0.25rem;
              margin-bottom: 0.15rem;
            }

            .nav-group-summary {
              list-style: none;
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.4rem;
              padding: 0.28rem 0.48rem;
              border-radius: 5px;
              cursor: pointer;
              font-size: 0.78rem;
              font-weight: 500;
              color: var(--muted);
              user-select: none;
            }

            .nav-group-summary::-webkit-details-marker { display: none; }

            .nav-group-summary:hover {
              background: rgba(128, 128, 128, 0.1);
              color: var(--fg);
            }

            .nav-group-title {
              display: inline-flex;
              align-items: center;
              gap: 0.35rem;
              min-width: 0;
              overflow: hidden;
              text-overflow: ellipsis;
              white-space: nowrap;
            }

            .nav-caret {
              display: inline-block;
              font-size: 0.65rem;
              color: var(--faint);
              transition: transform 120ms ease;
              width: 0.7rem;
              flex-shrink: 0;
            }

            .nav-group[open] .nav-caret {
              transform: rotate(90deg);
            }

            .nav-group-sub {
              font-weight: 400;
              font-size: 0.74rem;
              color: var(--muted);
              overflow: hidden;
              text-overflow: ellipsis;
            }

            .nav-count {
              font-size: 0.72rem;
              font-weight: 400;
              font-variant-numeric: tabular-nums;
              color: var(--faint);
              flex-shrink: 0;
            }

            .nav-group-list {
              padding: 0.1rem 0 0.2rem 0.55rem;
            }

            .nav-doc-btn {
              appearance: none;
              width: 100%;
              border: 0;
              background: transparent;
              display: flex;
              align-items: baseline;
              justify-content: space-between;
              gap: 0.45rem;
              text-align: left;
              font-family: var(--font-sans);
              font-size: 0.79rem;
              color: var(--fg);
              padding: 0.28rem 0.48rem;
              border-radius: 5px;
              cursor: pointer;
              line-height: 1.35;
            }

            .nav-doc-btn:hover {
              background: rgba(128, 128, 128, 0.1);
            }

            .nav-doc-btn.is-active {
              background: var(--must-bg);
              color: var(--must);
              font-weight: 600;
            }

            .nav-doc-btn.is-active .nav-doc-sub,
            .nav-doc-btn.is-active .nav-count {
              color: var(--must);
            }

            .nav-doc-label {
              display: inline-flex;
              align-items: baseline;
              gap: 0.35rem;
              min-width: 0;
              overflow: hidden;
              text-overflow: ellipsis;
              white-space: nowrap;
            }

            .nav-doc-title {
              flex-shrink: 0;
            }

            .nav-doc-sub {
              font-weight: 400;
              font-size: 0.73rem;
              color: var(--muted);
              overflow: hidden;
              text-overflow: ellipsis;
            }

            .toc-block {
              margin-top: 0.85rem;
              padding-top: 0.7rem;
              border-top: 1px solid var(--border-subtle);
            }

            .toc-link {
              display: block;
              text-decoration: none;
              color: var(--muted);
              font-size: 0.78rem;
              padding: 0.2rem 0.48rem;
              border-radius: 5px;
              line-height: 1.35;
              overflow: hidden;
              text-overflow: ellipsis;
              white-space: nowrap;
            }

            .toc-link:hover {
              background: rgba(128, 128, 128, 0.1);
              color: var(--fg);
            }

            .toc-l1 { font-weight: 600; color: var(--fg); margin-bottom: 0.2rem; }
            .toc-l2 { font-weight: 600; margin-top: 0.45rem; color: var(--fg); }
            .toc-l3 { padding-left: 0.95rem; margin-top: 0.15rem; }
            .toc-l4 { padding-left: 1.45rem; font-size: 0.74rem; }
            .toc-l5 { padding-left: 1.9rem; font-size: 0.72rem; }
            .toc-l6 { padding-left: 2.3rem; font-size: 0.7rem; }
            .toc-link.is-code { font-family: var(--font-mono); font-size: 0.73rem; }
            .toc-link.is-out-of-scope { opacity: 0.55; font-weight: 400; }
            .toc-link.is-out-of-scope:hover { opacity: 0.95; }
            .toc-link.is-unmodeled,
            .toc-link.is-partial { color: var(--warn-fg); }
            .toc-link.is-unmodeled::before,
            .toc-link.is-partial::before {
              content: "";
              display: inline-block;
              width: 6px;
              height: 6px;
              border-radius: 50%;
              background: var(--warn-fg);
              margin-right: 0.4rem;
              vertical-align: middle;
            }
            .toc-link.is-partial::before {
              background: transparent;
              border: 1.5px solid var(--warn-fg);
            }

            /* Center reading pane */
            .reader {
              overflow-y: auto;
              padding: 1.75rem 2.5rem 5rem;
              background: var(--bg);
            }

            .spec-doc {
              max-width: 70ch;
              margin: 0 auto;
              font-family: var(--font-sans);
              font-size: 0.97rem;
              line-height: 1.65;
              color: var(--fg);
            }

            .doc-meta-bar {
              display: flex;
              align-items: center;
              flex-wrap: wrap;
              gap: 0.35rem 1rem;
              font-size: 0.8rem;
              color: var(--muted);
              margin: -0.35rem 0 1.25rem;
            }

            .doc-meta-link {
              color: var(--must);
              text-decoration: none;
            }

            .doc-meta-link:hover { text-decoration: underline; }

            .spec-doc h1 {
              font-size: 1.65rem;
              font-weight: 600;
              letter-spacing: -0.015em;
              line-height: 1.25;
              margin: 0 0 0.85rem;
            }

            .spec-doc h2 {
              font-size: 1.25rem;
              font-weight: 600;
              margin: 2rem 0 0.7rem;
              padding-bottom: 0.3rem;
              border-bottom: 1px solid var(--border-subtle);
            }

            .spec-doc h3 {
              font-size: 1.05rem;
              font-weight: 600;
              margin: 1.6rem 0 0.45rem;
            }

            .spec-doc h4 {
              font-size: 0.95rem;
              font-weight: 600;
              margin: 1.35rem 0 0.35rem;
              color: var(--fg);
            }

            .spec-doc h5,
            .spec-doc h6 {
              font-size: 0.9rem;
              font-weight: 600;
              margin: 1.15rem 0 0.3rem;
              color: var(--fg);
            }

            /* Collapsible out-of-scope sections */
            details.scope-out {
              margin: 0.75rem 0;
              border-top: 1px solid var(--border-subtle);
              border-bottom: 1px solid var(--border-subtle);
            }

            details.scope-out-intro {
              margin: 0.5rem 0 1rem;
            }

            details.scope-out > summary.scope-out-summary {
              list-style: none;
              cursor: pointer;
              display: flex;
              align-items: baseline;
              flex-wrap: wrap;
              gap: 0.35rem 0.55rem;
              padding: 0.5rem 0.25rem;
              color: var(--muted);
              user-select: none;
            }

            details.scope-out > summary.scope-out-summary::-webkit-details-marker {
              display: none;
            }

            details.scope-out > summary.scope-out-summary:hover {
              color: var(--fg);
            }

            details.scope-out[open] > summary.scope-out-summary {
              border-bottom: 1px solid var(--border-subtle);
            }

            .scope-caret {
              display: inline-block;
              font-size: 0.72rem;
              width: 0.85em;
              flex-shrink: 0;
              transition: transform 0.12s ease;
              color: var(--faint);
            }

            details.scope-out[open] > summary .scope-caret {
              transform: rotate(90deg);
            }

            .scope-heading {
              font-weight: 600;
              color: var(--fg);
            }

            .scope-out-summary.scope-l2 .scope-heading { font-size: 1rem; }
            .scope-out-summary.scope-l3 .scope-heading { font-size: 0.93rem; }
            .scope-out-summary.scope-l4 .scope-heading,
            .scope-out-summary.scope-l5 .scope-heading,
            .scope-out-summary.scope-l6 .scope-heading { font-size: 0.88rem; }

            .scope-badge {
              font-size: 0.78rem;
              font-weight: 500;
              color: var(--muted);
              flex-shrink: 0;
            }

            .scope-reason {
              font-size: 0.8rem;
              color: var(--faint);
            }

            .scope-out-body {
              padding: 0.85rem 0.5rem 0.35rem 1.2rem;
              font-size: 0.93rem;
            }

            .scope-child-reason {
              font-size: 0.78rem;
              color: var(--muted);
              margin: -0.2rem 0 0.6rem;
            }

            .scope-unmodeled-banner,
            .scope-partial-banner {
              display: flex;
              align-items: baseline;
              flex-wrap: wrap;
              gap: 0.35rem 0.55rem;
              font-size: 0.82rem;
              color: var(--muted);
              background: var(--surface);
              border-left: 3px solid var(--warn-fg);
              padding: 0.4rem 0.75rem;
              margin: 0.35rem 0 0.9rem;
            }

            .scope-unmodeled-badge,
            .scope-partial-badge {
              font-size: 0.78rem;
              font-weight: 600;
              color: var(--warn-fg);
              flex-shrink: 0;
            }

            .doc-meta-unmodeled,
            .doc-meta-partial {
              color: var(--warn-fg);
              font-weight: 500;
            }

            .spec-doc p { margin: 0 0 0.95rem; }

            .spec-doc ul,
            .spec-doc ol {
              margin: 0 0 0.95rem;
              padding-left: 1.4rem;
            }

            .spec-doc li { margin-bottom: 0.35rem; }

            .spec-doc blockquote {
              margin: 0 0 0.95rem;
              padding: 0.25rem 0 0.25rem 0.95rem;
              border-left: 3px solid var(--border);
              color: var(--muted);
            }

            .spec-doc code {
              font-family: var(--font-mono);
              font-size: 0.86em;
              background: var(--surface);
              padding: 0.1em 0.32em;
              border-radius: 4px;
            }

            .spec-doc a {
              color: var(--must);
              text-decoration-thickness: 1px;
              text-underline-offset: 2px;
            }

            .spec-code {
              background: var(--surface);
              border: 1px solid var(--border-subtle);
              border-radius: 6px;
              padding: 0.8rem 1rem;
              overflow-x: auto;
              font-family: var(--font-mono);
              font-size: 0.82rem;
              line-height: 1.5;
              margin: 1rem 0;
            }

            .spec-code code {
              background: transparent;
              padding: 0;
            }

            .spec-code .spec-code-sentence {
              white-space: pre;
              display: inline;
              padding: 0.02em 0.08em;
              margin: 0 -0.08em;
            }

            /* Inline interactive spec sentences */
            .spec-sentence {
              appearance: none;
              display: inline;
              border: 0;
              padding: 0.05em 0.12em;
              margin: 0 -0.12em;
              background: transparent;
              font: inherit;
              color: inherit;
              text-align: inherit;
              cursor: pointer;
              border-radius: 3px;
              text-decoration-line: underline;
              text-decoration-thickness: 2px;
              text-underline-offset: 3px;
            }

            .spec-sentence.level-must {
              text-decoration-color: var(--must-underline);
            }

            .spec-sentence.level-must:hover,
            .spec-sentence.level-must.is-selected {
              background: var(--must-bg);
              text-decoration-color: var(--must);
            }

            .spec-sentence.level-should {
              text-decoration-color: var(--should-underline);
              text-decoration-style: dashed;
            }

            .spec-sentence.level-should:hover,
            .spec-sentence.level-should.is-selected {
              background: var(--should-bg);
              text-decoration-color: var(--should);
            }

            .spec-sentence:focus-visible {
              outline: 2px solid var(--must);
              outline-offset: 2px;
            }

            /* Right inspector */
            .inspector {
              background: var(--bg);
              overflow-y: auto;
              padding: 1.25rem 1.35rem 3rem;
            }

            .inspector-empty {
              padding: 1.5rem 0;
              color: var(--muted);
              font-size: 0.88rem;
              line-height: 1.55;
            }

            .inspector-empty h2 {
              font-size: 0.98rem;
              font-weight: 600;
              color: var(--fg);
              margin: 0 0 0.4rem;
            }

            .rule-switcher {
              display: flex;
              flex-wrap: wrap;
              gap: 0.35rem;
              margin-bottom: 0.9rem;
            }

            .rule-chip {
              appearance: none;
              border: 1px solid var(--border);
              background: var(--bg);
              color: var(--muted);
              font-family: var(--font-mono);
              font-size: 0.73rem;
              padding: 0.22rem 0.48rem;
              border-radius: 4px;
              cursor: pointer;
            }

            .rule-chip.is-active {
              background: var(--must);
              border-color: var(--must);
              color: #ffffff;
            }

            .inspector-header {
              display: flex;
              align-items: baseline;
              justify-content: space-between;
              gap: 0.5rem;
              margin-bottom: 0.5rem;
            }

            .req-id {
              font-family: var(--font-mono);
              font-size: 0.9rem;
              font-weight: 600;
              color: var(--fg);
              word-break: break-word;
            }

            .req-anchor {
              color: var(--faint);
              text-decoration: none;
              margin-left: 0.35rem;
              font-weight: 400;
            }

            .req-anchor:hover {
              color: var(--must);
              text-decoration: underline;
            }

            .header-meta {
              display: inline-flex;
              align-items: baseline;
              gap: 0.6rem;
              flex-shrink: 0;
            }

            .dispute-link {
              font-size: 0.74rem;
              color: var(--muted);
              text-decoration: none;
            }

            .dispute-link:hover {
              color: var(--fg);
              text-decoration: underline;
            }

            .level-tag {
              font-size: 0.74rem;
              font-weight: 600;
              flex-shrink: 0;
            }

            .level-tag.must { color: var(--must); }
            .level-tag.should { color: var(--should); }

            .req-summary {
              font-size: 0.88rem;
              line-height: 1.55;
              color: var(--fg);
              margin: 0 0 1.05rem;
            }

            .interpretation-box {
              font-size: 0.82rem;
              line-height: 1.5;
              background: var(--surface);
              border-left: 3px solid var(--warn-fg);
              padding: 0.55rem 0.8rem;
              margin: 0 0 1rem;
              color: var(--fg);
            }

            .interpretation-head {
              display: flex;
              align-items: baseline;
              flex-wrap: wrap;
              gap: 0.35rem 0.5rem;
              margin-bottom: 0.25rem;
            }

            .interpretation-badge {
              font-size: 0.76rem;
              font-weight: 600;
              color: var(--warn-fg);
            }

            .interpretation-summary {
              font-weight: 600;
              color: var(--fg);
            }

            .interpretation-rationale {
              margin: 0;
              color: var(--muted);
            }

            .interpretation-refs {
              margin: 0.35rem 0 0;
              font-size: 0.75rem;
              color: var(--faint);
            }

            .inspector-section {
              padding-top: 0.95rem;
              margin-top: 0.95rem;
              border-top: 1px solid var(--border-subtle);
            }

            .section-title {
              font-size: 0.8rem;
              font-weight: 600;
              color: var(--fg);
              margin: 0 0 0.55rem;
            }

            .conformance-list {
              display: flex;
              flex-wrap: wrap;
              gap: 0.45rem 0.9rem;
              font-size: 0.8rem;
            }

            .server-result {
              display: inline-flex;
              align-items: baseline;
              gap: 0.3rem;
            }

            .server-name {
              font-weight: 600;
              color: var(--fg);
            }

            .server-status.pass {
              color: var(--muted);
            }

            .server-status.fail {
              color: var(--fail-fg);
              background: var(--fail-bg);
              padding: 0.08rem 0.38rem;
              border-radius: 4px;
              font-weight: 500;
            }

            .server-status.warn {
              color: var(--warn-fg);
              background: var(--warn-bg);
              padding: 0.08rem 0.38rem;
              border-radius: 4px;
              font-weight: 500;
            }

            .server-result.is-na {
              opacity: 0.65;
            }

            .server-result.is-na .server-name {
              font-weight: 500;
              color: var(--muted);
            }

            .server-status.na {
              color: var(--faint);
              font-style: italic;
            }

            .conformance-note {
              margin: 0.45rem 0 0;
              font-size: 0.76rem;
              color: var(--muted);
            }

            .lean-decl {
              margin-bottom: 0.95rem;
            }

            .lean-decl:last-child {
              margin-bottom: 0;
            }

            .lean-decl-head {
              display: flex;
              align-items: baseline;
              justify-content: space-between;
              gap: 0.5rem;
              margin-bottom: 0.35rem;
              font-size: 0.76rem;
            }

            .lean-symbol {
              font-family: var(--font-mono);
              font-weight: 500;
              color: var(--fg);
              overflow: hidden;
              text-overflow: ellipsis;
              white-space: nowrap;
            }

            .lean-kind {
              color: var(--muted);
              font-weight: 400;
              margin-right: 0.35rem;
            }

            .lean-link {
              color: var(--must);
              text-decoration: none;
              font-family: var(--font-mono);
              font-size: 0.72rem;
              flex-shrink: 0;
            }

            .lean-link:hover { text-decoration: underline; }

            .lean-code {
              margin: 0;
              padding: 0.65rem 0.75rem;
              overflow-x: auto;
              font-family: var(--font-mono);
              font-size: 0.75rem;
              line-height: 1.5;
              color: var(--fg);
              background: var(--surface);
              border-radius: 5px;
            }

            .hl-kw { color: var(--hl-kw); }
            .hl-comment { color: var(--hl-comment); font-style: italic; }
            .hl-str { color: var(--hl-str); }
            .hl-num { color: var(--hl-num); }
            .hl-type { color: var(--hl-type); }
            .hl-ctor { color: var(--hl-ctor); }

            .wire-box {
              background: var(--surface);
              border-radius: 5px;
              padding: 0.65rem 0.75rem;
              font-family: var(--font-mono);
              font-size: 0.75rem;
              line-height: 1.55;
              white-space: pre-wrap;
              word-break: break-all;
              color: var(--fg);
              margin: 0;
            }

            .respond-note,
            .verdict-note {
              font-size: 0.79rem;
              color: var(--muted);
              margin: 0.45rem 0 0;
              line-height: 1.45;
            }

            .verdict-note strong {
              color: var(--fg);
              font-weight: 600;
            }

            .failure-samples {
              margin-top: 0.65rem;
              display: flex;
              flex-direction: column;
              gap: 0.65rem;
            }

            .failure-sample {
              border-left: 2px solid var(--fail-fg);
              padding-left: 0.65rem;
              font-size: 0.79rem;
              line-height: 1.45;
            }

            .failure-sample.warn {
              border-left-color: var(--warn-fg);
            }

            .failure-meta {
              color: var(--muted);
              font-size: 0.75rem;
              margin-bottom: 0.2rem;
            }

            .failure-meta strong {
              color: var(--fg);
              font-weight: 600;
            }

            .failure-meta a {
              color: var(--must);
              text-decoration: none;
              font-family: var(--font-mono);
              font-size: 0.72rem;
            }

            .failure-meta a:hover { text-decoration: underline; }

            .failure-msg {
              margin: 0 0 0.3rem;
              color: var(--fg);
            }

            .failure-wire {
              margin: 0.3rem 0 0.4rem;
              font-size: 0.72rem;
            }

            .failure-diff {
              margin: 0.15rem 0;
              font-family: var(--font-mono);
              font-size: 0.72rem;
              color: var(--muted);
              word-break: break-word;
            }

            .failure-diff-label {
              font-family: var(--font-sans);
              font-weight: 500;
              color: var(--fg);
            }

            .examples-details {
              margin-top: 0.65rem;
            }

            .examples-details summary {
              cursor: pointer;
              font-size: 0.77rem;
              color: var(--must);
              user-select: none;
            }

            .example-list {
              margin-top: 0.55rem;
              display: flex;
              flex-direction: column;
              gap: 0.65rem;
            }

            .example-item {
              padding-left: 0.65rem;
              border-left: 2px solid var(--border);
              font-size: 0.77rem;
              line-height: 1.45;
            }

            .example-head {
              margin-bottom: 0.25rem;
            }

            .example-head a {
              color: var(--must);
              text-decoration: none;
              font-family: var(--font-mono);
              font-size: 0.72rem;
            }

            .example-head a:hover { text-decoration: underline; }

            .example-desc {
              color: var(--muted);
              margin: 0 0 0.3rem;
            }

            .example-item .wire-box {
              font-size: 0.72rem;
              margin-bottom: 0.25rem;
            }

            .example-verdict {
              margin: 0;
              color: var(--muted);
              font-size: 0.74rem;
            }

            .more-failures {
              margin-top: 0.45rem;
            }

            .more-failures summary {
              cursor: pointer;
              font-size: 0.75rem;
              color: var(--must);
              user-select: none;
            }

            .more-failures-list {
              margin-top: 0.5rem;
              display: flex;
              flex-direction: column;
              gap: 0.6rem;
            }

            .repro-details {
              margin-top: 0.35rem;
            }

            .repro-details summary {
              cursor: pointer;
              font-size: 0.75rem;
              color: var(--must);
              user-select: none;
            }

            .repro-details .wire-box {
              margin-top: 0.35rem;
              font-size: 0.72rem;
            }

            /* Inspector pane shell with pinned Rule / Oracle tabs */
            .inspector {
              display: flex;
              flex-direction: column;
              padding: 0;
              overflow: hidden;
            }

            .inspector-tabs {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
              padding: 0 1.25rem;
              background: var(--bg);
              border-bottom: 1px solid var(--border);
              flex-shrink: 0;
            }

            .tab-group {
              display: inline-flex;
              gap: 1.1rem;
            }

            .inspector-tab {
              appearance: none;
              border: 0;
              border-bottom: 2px solid transparent;
              background: transparent;
              color: var(--muted);
              font-family: var(--font-sans);
              font-size: 0.82rem;
              font-weight: 500;
              padding: 0.55rem 0.1rem;
              margin-bottom: -1px;
              cursor: pointer;
            }

            .inspector-tab:hover {
              color: var(--fg);
            }

            .inspector-tab.is-active {
              color: var(--fg);
              font-weight: 600;
              border-bottom-color: var(--must);
            }

            .engine-status {
              font-size: 0.74rem;
              color: var(--pass-fg);
              font-weight: 500;
              white-space: nowrap;
            }

            .inspector-scroll {
              flex: 1 1 auto;
              min-height: 0;
              overflow-y: auto;
              padding: 1.15rem 1.3rem 3rem;
            }

            .section-head-row {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
              margin-bottom: 0.55rem;
            }

            .section-head-row .section-title {
              margin: 0;
            }

            .try-oracle-btn {
              appearance: none;
              border: 1px solid var(--border);
              background: var(--bg);
              color: var(--must);
              font-family: var(--font-sans);
              font-size: 0.74rem;
              font-weight: 500;
              padding: 0.2rem 0.55rem;
              border-radius: 4px;
              cursor: pointer;
            }

            .try-oracle-btn:hover {
              background: var(--must-bg);
              border-color: var(--must);
            }

            /* Oracle Verdict Viewer / Live Explorer */
            .oracle-panel {
              display: flex;
              flex-direction: column;
              gap: 0.9rem;
            }

            .oracle-panel[hidden] {
              display: none;
            }

            .oracle-panel.is-static .oracle-live-only,
            .oracle-panel.is-live .oracle-static-only {
              display: none;
            }

            .oracle-bar-title {
              font-size: 0.72rem;
              font-weight: 500;
              color: var(--muted);
              font-variant-numeric: tabular-nums;
            }

            .oracle-wire-preview {
              margin: 0;
              padding: 0.65rem 0.75rem;
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-mono);
              font-size: 0.78rem;
              line-height: 1.55;
              white-space: pre-wrap;
              word-break: break-all;
              overflow-x: auto;
            }

            .oracle-static-resp {
              font-size: 0.75rem;
              color: var(--muted);
              background: var(--surface);
              border: 1px solid var(--border-subtle);
              border-radius: 6px;
              padding: 0.4rem 0.65rem;
            }

            .oracle-static-resp strong {
              color: var(--fg);
              font-weight: 600;
            }

            .oracle-static-footer {
              margin: 0.25rem 0 0;
              padding-top: 0.65rem;
              border-top: 1px solid var(--border-subtle);
              font-size: 0.73rem;
              line-height: 1.5;
              color: var(--muted);
            }

            .oracle-static-footer code {
              font-family: var(--font-mono);
              font-size: 0.7rem;
              background: var(--surface);
              border: 1px solid var(--border-subtle);
              border-radius: 3px;
              padding: 0.05rem 0.3rem;
              color: var(--fg);
            }

            .oracle-preset-row {
              display: flex;
              flex-direction: column;
              gap: 0.45rem;
            }

            .oracle-label {
              font-size: 0.76rem;
              font-weight: 600;
              color: var(--fg);
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
            }

            .oracle-label-hint {
              font-weight: 400;
              color: var(--muted);
              font-size: 0.72rem;
            }

            .oracle-select {
              width: 100%;
              font-family: var(--font-sans);
              font-size: 0.8rem;
              padding: 0.38rem 0.55rem;
              border: 1px solid var(--border);
              border-radius: 5px;
              background: var(--bg);
              color: var(--fg);
            }

            .oracle-select:focus {
              outline: 2px solid var(--must);
              outline-offset: -1px;
              border-color: var(--must);
            }

            .oracle-editor-wrap {
              border: 1px solid var(--border);
              border-radius: 6px;
              overflow: hidden;
              background: var(--bg);
            }

            .oracle-editor-bar {
              display: flex;
              align-items: center;
              justify-content: space-between;
              flex-wrap: wrap;
              gap: 0.35rem;
              padding: 0.35rem 0.55rem;
              background: var(--surface);
              border-bottom: 1px solid var(--border-subtle);
            }

            .oracle-tool-group {
              display: inline-flex;
              align-items: center;
              flex-wrap: wrap;
              gap: 0.3rem;
            }

            .oracle-tool-btn {
              appearance: none;
              border: 1px solid var(--border);
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-sans);
              font-size: 0.72rem;
              padding: 0.18rem 0.48rem;
              border-radius: 4px;
              cursor: pointer;
            }

            .oracle-tool-btn:hover {
              border-color: var(--must);
              color: var(--must);
            }

            .oracle-tool-btn.is-active {
              background: var(--must-bg);
              border-color: var(--must);
              color: var(--must);
            }

            .oracle-run-btn {
              appearance: none;
              border: 1px solid var(--must);
              background: var(--must);
              color: #ffffff;
              font-family: var(--font-sans);
              font-size: 0.74rem;
              font-weight: 600;
              padding: 0.22rem 0.65rem;
              border-radius: 4px;
              cursor: pointer;
            }

            .oracle-run-btn:hover {
              filter: brightness(1.06);
            }

            .oracle-run-btn:disabled {
              opacity: 0.55;
              cursor: wait;
            }

            .oracle-wire-input {
              display: block;
              width: 100%;
              min-height: 112px;
              resize: vertical;
              border: 0;
              padding: 0.65rem 0.75rem;
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-mono);
              font-size: 0.78rem;
              line-height: 1.55;
              tab-size: 4;
            }

            .oracle-wire-input:focus {
              outline: none;
            }

            .oracle-editor-footer {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
              padding: 0.3rem 0.6rem;
              background: var(--surface);
              border-top: 1px solid var(--border-subtle);
              font-size: 0.72rem;
              color: var(--muted);
              font-variant-numeric: tabular-nums;
            }

            .oracle-crlf-toggle {
              display: inline-flex;
              align-items: center;
              gap: 0.3rem;
              cursor: pointer;
              user-select: none;
            }

            /* Hex dump view */
            .oracle-hex-dump {
              margin: 0;
              padding: 0.55rem 0.7rem;
              background: var(--surface);
              border-top: 1px solid var(--border-subtle);
              font-family: var(--font-mono);
              font-size: 0.69rem;
              line-height: 1.5;
              white-space: pre;
              overflow-x: auto;
              font-variant-numeric: tabular-nums;
            }

            .hex-off { color: var(--faint); margin-right: 0.6rem; }
            .hex-head { color: var(--must); }
            .hex-body { color: var(--pass-fg); }
            .hex-crlf { font-weight: 600; text-decoration: underline; }
            .hex-ascii { color: var(--muted); margin-left: 0.75rem; }

            /* App response config */
            .oracle-app-config {
              border-top: 1px solid var(--border-subtle);
              padding-top: 0.35rem;
            }

            .oracle-app-config > summary {
              cursor: pointer;
              padding: 0.2rem 0;
              font-size: 0.78rem;
              font-weight: 500;
              color: var(--muted);
              user-select: none;
            }

            .oracle-app-config[open] > summary {
              color: var(--fg);
              margin-bottom: 0.35rem;
            }

            .oracle-app-grid {
              display: grid;
              grid-template-columns: 110px 1fr;
              gap: 0.45rem 0.65rem;
              padding: 0.35rem 0 0.25rem;
              font-size: 0.76rem;
              align-items: center;
            }

            .oracle-app-grid label {
              color: var(--muted);
            }

            .oracle-app-grid input[type="number"],
            .oracle-app-grid input[type="text"] {
              width: 100%;
              font-family: var(--font-mono);
              font-size: 0.75rem;
              padding: 0.25rem 0.45rem;
              border: 1px solid var(--border);
              border-radius: 4px;
              background: var(--bg);
              color: var(--fg);
            }

            /* Verdict presentation */
            .oracle-notice {
              padding: 0.55rem 0.75rem;
              font-size: 0.79rem;
              line-height: 1.5;
              border-left: 3px solid var(--border);
              background: var(--surface);
              color: var(--muted);
            }

            .oracle-notice code {
              font-family: var(--font-mono);
              font-size: 0.74rem;
              color: var(--fg);
            }

            .verdict-banner {
              padding: 0.55rem 0.8rem;
              border-left: 3px solid var(--border);
              background: var(--surface);
            }

            .verdict-banner.v-accept {
              border-left-color: var(--pass-fg);
            }

            .verdict-banner.v-reject {
              border-left-color: var(--fail-fg);
            }

            .verdict-banner.v-choice {
              border-left-color: var(--must);
            }

            .verdict-banner.v-discouraged,
            .verdict-banner.v-incomplete {
              border-left-color: var(--warn-fg);
            }

            .verdict-banner-top {
              display: flex;
              align-items: baseline;
              justify-content: space-between;
              flex-wrap: wrap;
              gap: 0.45rem;
            }

            .verdict-badge {
              display: inline-flex;
              align-items: center;
              font-family: var(--font-mono);
              font-size: 0.8rem;
              font-weight: 600;
            }

            .verdict-badge.v-accept { color: var(--pass-fg); }
            .verdict-badge.v-reject { color: var(--fail-fg); }
            .verdict-badge.v-choice { color: var(--must); }
            .verdict-badge.v-discouraged,
            .verdict-badge.v-incomplete { color: var(--warn-fg); }
            .verdict-badge.v-unsupported { color: var(--muted); }

            .verdict-metrics {
              display: flex;
              flex-wrap: wrap;
              gap: 0.35rem 0.8rem;
              font-size: 0.75rem;
              color: var(--muted);
              font-variant-numeric: tabular-nums;
            }

            .verdict-metrics strong {
              color: var(--fg);
              font-weight: 600;
            }

            .verdict-headline {
              margin: 0.42rem 0 0;
              font-size: 0.82rem;
              line-height: 1.45;
              color: var(--fg);
            }

            .oracle-block {
              border-top: 1px solid var(--border-subtle);
              padding-top: 0.8rem;
            }

            .oracle-block-title {
              font-size: 0.78rem;
              font-weight: 600;
              color: var(--fg);
              margin: 0 0 0.48rem;
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.4rem;
            }

            .oracle-block-count {
              font-weight: 400;
              color: var(--muted);
              font-size: 0.73rem;
              font-variant-numeric: tabular-nums;
            }

            .env-table {
              width: 100%;
              border-collapse: collapse;
              font-size: 0.74rem;
              font-variant-numeric: tabular-nums;
            }

            .env-table th {
              text-align: left;
              font-weight: 600;
              color: var(--muted);
              padding: 0.32rem 0.45rem;
              border-bottom: 1px solid var(--border);
              background: var(--surface);
            }

            .env-table td {
              padding: 0.34rem 0.45rem;
              border-bottom: 1px solid var(--border-subtle);
              vertical-align: top;
              word-break: break-word;
            }

            .env-table td:last-child {
              white-space: nowrap;
            }

            .env-key {
              font-family: var(--font-mono);
              font-weight: 600;
              color: var(--fg);
              white-space: nowrap;
            }

            .env-val {
              font-family: var(--font-mono);
              color: var(--fg);
            }

            .env-presence {
              font-size: 0.72rem;
              color: var(--muted);
              white-space: nowrap;
            }

            .env-presence.is-required {
              color: var(--fg);
              font-weight: 500;
            }

            .env-presence.is-recommended {
              color: var(--should);
            }

            .absent-list {
              display: flex;
              flex-wrap: wrap;
              gap: 0.4rem 0.9rem;
            }

            .absent-pill {
              display: inline-flex;
              align-items: baseline;
              gap: 0.35rem;
              font-family: var(--font-mono);
              font-size: 0.73rem;
              color: var(--fg);
            }

            .rule-link-btn {
              appearance: none;
              border: 0;
              background: transparent;
              padding: 0;
              color: var(--must);
              font-family: var(--font-mono);
              font-size: 0.71rem;
              cursor: pointer;
              text-align: left;
            }

            .rule-link-btn:hover {
              text-decoration: underline;
            }

            /* Choice alternatives */
            .alt-list {
              display: flex;
              flex-direction: column;
              gap: 0.75rem;
            }

            .alt-card {
              border-left: 2px solid var(--border);
              padding: 0.15rem 0 0.15rem 0.75rem;
            }

            .alt-card .alt-card {
              margin-top: 0.45rem;
              border-left-color: var(--border-subtle);
            }

            .alt-card-head {
              display: flex;
              align-items: center;
              gap: 0.45rem;
              flex-wrap: wrap;
              margin-bottom: 0.32rem;
            }

            .alt-index {
              font-size: 0.72rem;
              font-weight: 600;
              color: var(--muted);
            }

            .alt-detail {
              font-size: 0.78rem;
              color: var(--fg);
              margin: 0.25rem 0 0;
              line-height: 1.45;
            }

            .alt-nested-details {
              margin-top: 0.45rem;
            }

            .alt-nested-details > summary {
              cursor: pointer;
              font-size: 0.74rem;
              color: var(--must);
              user-select: none;
            }

            /* Cited requirements with verbatim quotes */
            .cited-list {
              display: flex;
              flex-direction: column;
              gap: 0.65rem;
            }

            .cited-card {
              border-left: 3px solid var(--must);
              padding: 0.2rem 0 0.2rem 0.72rem;
            }

            .cited-card.level-should {
              border-left-color: var(--should);
            }

            .cited-head {
              display: flex;
              align-items: baseline;
              justify-content: space-between;
              flex-wrap: wrap;
              gap: 0.35rem 0.6rem;
              margin-bottom: 0.25rem;
            }

            .cited-actions {
              display: inline-flex;
              align-items: center;
              gap: 0.5rem;
            }

            .cited-action-btn {
              appearance: none;
              border: 1px solid var(--border);
              background: var(--surface);
              color: var(--fg);
              font-family: var(--font-sans);
              font-size: 0.7rem;
              padding: 0.12rem 0.42rem;
              border-radius: 4px;
              cursor: pointer;
            }

            .cited-action-btn:hover {
              border-color: var(--must);
              color: var(--must);
            }

            .cited-text {
              margin: 0 0 0.35rem;
              font-size: 0.79rem;
              line-height: 1.48;
              color: var(--fg);
            }

            .cited-quote {
              margin: 0.32rem 0;
              padding: 0.38rem 0.6rem;
              background: var(--surface);
              border-left: 2px solid var(--border);
              border-radius: 0 4px 4px 0;
              font-size: 0.75rem;
              line-height: 1.48;
              color: var(--muted);
            }

            .cited-quote-src {
              display: block;
              font-size: 0.7rem;
              font-weight: 600;
              color: var(--fg);
              margin-bottom: 0.18rem;
            }

            .cited-conformance {
              margin-top: 0.4rem;
              display: flex;
              flex-wrap: wrap;
              gap: 0.32rem 0.65rem;
              font-size: 0.74rem;
            }

            .parsed-kv {
              display: grid;
              grid-template-columns: auto 1fr;
              gap: 0.25rem 0.7rem;
              font-size: 0.76rem;
              margin: 0;
            }

            .parsed-kv dt {
              color: var(--muted);
              font-weight: 500;
            }

            .parsed-kv dd {
              margin: 0;
              font-family: var(--font-mono);
              color: var(--fg);
              word-break: break-word;
            }

            @media (max-width: 1160px) {
              .mobile-nav-btn { display: inline-flex; }
              .workbench {
                grid-template-columns: minmax(0, 1fr) 5px var(--inspector-w, clamp(400px, 44vw, 560px));
                position: relative;
              }
              .outline {
                display: none;
                position: fixed;
                top: 0;
                left: 0;
                bottom: 0;
                width: min(320px, 86vw);
                z-index: 50;
                box-shadow: 8px 0 30px rgba(0, 0, 0, 0.22);
              }
              .outline.is-open { display: block; }
            }

            @media (max-width: 840px) {
              body { overflow: auto; height: auto; }
              .workbench {
                grid-template-columns: 1fr;
                height: auto;
              }
              .splitter { display: none; }
              .search-input { width: 180px; }
              .reader { padding: 1.4rem 1.15rem 2rem; }
              .inspector {
                border-top: 1px solid var(--border);
              }
            }
          </style>
        </head>
        <body>
          <header class="topbar">
            <button type="button" class="mobile-nav-btn" id="toggle-outline" aria-expanded="false" aria-controls="outline">Specs</button>

            <div class="brand">
              <span class="brand-name">Rack Proof</span>
              <span class="brand-sub">Specification</span>
            </div>

            #{results_link_html}

            <div class="topbar-right">
              <div class="search-box">
                <input type="search" id="rule-search" class="search-input" placeholder="Search (/)" autocomplete="off">
                <div id="search-results" class="search-results" hidden></div>
              </div>
            </div>
          </header>

          <div class="workbench">
            <aside class="outline" id="outline" aria-label="Specification documents">
              <nav class="doc-tree" aria-label="Specification documents">
                #{groups_html}
              </nav>

              <div class="toc-block" id="toc-block">
                <div class="outline-heading">On this page</div>
                #{toc_panels_html}
              </div>
            </aside>

            <main class="reader" id="reader">
              #{doc_panels_html}
            </main>

            <div class="splitter" id="splitter" role="separator" aria-orientation="vertical" aria-label="Resize inspector" title="Drag to resize (double-click to reset)"></div>

            <aside class="inspector" id="inspector" aria-live="polite">
              <div class="inspector-tabs">
                <div class="tab-group" role="tablist" aria-label="Inspector mode">
                  <button type="button" role="tab" class="inspector-tab is-active" id="tab-rule" aria-selected="true" aria-controls="panel-rule">Rule</button>
                  <button type="button" role="tab" class="inspector-tab" id="tab-oracle" aria-selected="false" aria-controls="panel-oracle">Verdicts</button>
                </div>
                <span class="engine-status" id="oracle-engine-status" title="Pre-computed Lean 4 oracle verdicts. Run bundle exec script/serve-spec-viewer locally for live evaluation.">Pre-computed</span>
              </div>

              <div class="inspector-scroll">
                <div id="panel-rule" role="tabpanel" aria-labelledby="tab-rule">
                  <div class="inspector-empty">
                    <h2>Select an underlined sentence</h2>
                    <p>Click any underlined sentence in the specification to see its Lean 4 definition and test request.</p>
                  </div>
                </div>

                <div id="panel-oracle" class="oracle-panel is-static" role="tabpanel" aria-labelledby="tab-oracle" hidden>
                  <div class="oracle-preset-row">
                    <label class="oracle-label" for="oracle-preset">
                      <span>Preset</span>
                      <span class="oracle-label-hint" id="oracle-preset-desc"></span>
                    </label>
                    <select id="oracle-preset" class="oracle-select"></select>
                  </div>

                  <div class="oracle-editor-wrap">
                    <div class="oracle-editor-bar">
                      <span class="oracle-bar-title oracle-static-only">Wire bytes &middot; <span id="oracle-static-byte-count">0 bytes</span></span>
                      <div class="oracle-tool-group">
                        <button type="button" class="oracle-tool-btn oracle-live-only" id="oracle-insert-crlf" title="Insert CRLF at cursor">+ CRLF</button>
                        <button type="button" class="oracle-tool-btn oracle-live-only" id="oracle-append-blank" title="Terminate request head with blank CRLF line">+ End head</button>
                        <button type="button" class="oracle-tool-btn" id="oracle-toggle-hex" aria-pressed="false">Hex dump</button>
                      </div>
                      <button type="button" class="oracle-run-btn oracle-live-only" id="oracle-run-btn">Run</button>
                    </div>
                    <pre id="oracle-wire-preview" class="oracle-wire-preview oracle-static-only"></pre>
                    <textarea id="oracle-wire" class="oracle-wire-input oracle-live-only" spellcheck="false" aria-label="Raw HTTP wire bytes"></textarea>
                    <pre id="oracle-hex-dump" class="oracle-hex-dump" hidden></pre>
                    <div class="oracle-editor-footer oracle-live-only">
                      <label class="oracle-crlf-toggle" title="Encode line breaks as CRLF (\\r\\n); supports \\r, \\n, \\t, \\xNN escapes">
                        <input type="checkbox" id="oracle-crlf-mode" checked>
                        <span>CRLF line endings</span>
                      </label>
                      <span id="oracle-byte-count">0 bytes</span>
                    </div>
                  </div>

                  <div id="oracle-static-resp" class="oracle-static-resp oracle-static-only" hidden></div>

                  <details class="oracle-app-config oracle-live-only" id="oracle-app-config">
                    <summary>App response</summary>
                    <div class="oracle-app-grid">
                      <label for="oracle-resp-status">Status</label>
                      <input type="number" id="oracle-resp-status" min="100" max="599" placeholder="200 (default)">
                      <label for="oracle-resp-body">Body</label>
                      <input type="text" id="oracle-resp-body" placeholder="Probe default body">
                      <label for="oracle-resp-header">Header</label>
                      <input type="text" id="oracle-resp-header" placeholder="e.g. content-type: text/plain">
                      <label for="oracle-resp-reads">Reads body</label>
                      <input type="checkbox" id="oracle-resp-reads" checked>
                    </div>
                  </details>

                  <div id="oracle-result"></div>

                  <p class="oracle-static-footer oracle-static-only" id="oracle-static-footer"></p>
                </div>
              </div>
            </aside>
          </div>

          <script>
            const RULES = #{rules_json};
            const ORACLE_PRESETS = #{presets_json};
            const DOCS = #{docs_meta_json};
            const CONFORMANCE = #{conformance_json};
            const REPO_URL = #{repo_url_json};
            const RULE_ORDER = Object.keys(RULES);

            let activeDoc = #{safe_json_for_script(first_doc_id)};
            let activeRuleId = null;
            let activeInspectorTab = "rule";
            let oracleLive = false;
            let oracleLastVerdict = null;
            let oracleLastBytes = new Uint8Array(0);
            let oracleDebounce = null;
            let searchFocusIdx = -1;

            function escapeHtml(str) {
              return String(str)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;");
            }

            const LEAN_KEYWORDS = new Set([
              "def", "theorem", "lemma", "abbrev", "structure", "inductive", "class",
              "instance", "where", "match", "with", "if", "then", "else", "let", "in",
              "fun", "by", "do", "return", "for", "have", "show", "from", "private",
              "protected", "partial", "noncomputable", "namespace", "end", "open",
              "import", "variable", "section", "deriving", "extends", "forall", "exists",
              "Prop", "Type", "Sort", "simp", "rfl", "intro", "intros", "cases",
              "induction", "apply", "rw", "rcases", "obtain", "constructor", "omega",
              "decide", "native_decide", "exact", "split", "contradiction", "assumption",
              "unfold", "dsimp", "refine", "use", "left", "right"
            ]);

            const LEAN_LITERALS = new Set(["true", "false", "some", "none"]);

            function highlightLean(code) {
              const s = String(code);
              let out = "";
              let i = 0;
              const n = s.length;

              while (i < n) {
                const ch = s[i];

                // Nested block / doc comments: /- ... -/ and /-- ... -/
                if (ch === "/" && s[i + 1] === "-") {
                  const start = i;
                  i += 2;
                  let depth = 1;
                  while (i < n && depth > 0) {
                    if (s[i] === "/" && s[i + 1] === "-") { depth++; i += 2; }
                    else if (s[i] === "-" && s[i + 1] === "/") { depth--; i += 2; }
                    else { i++; }
                  }
                  out += `<span class="hl-comment">${escapeHtml(s.slice(start, i))}</span>`;
                  continue;
                }

                // Line comment: -- ...
                if (ch === "-" && s[i + 1] === "-") {
                  const start = i;
                  while (i < n && s[i] !== "\\n") i++;
                  out += `<span class="hl-comment">${escapeHtml(s.slice(start, i))}</span>`;
                  continue;
                }

                // String literal
                if (ch === '"') {
                  const start = i++;
                  while (i < n && s[i] !== '"') {
                    if (s[i] === "\\\\" && i + 1 < n) i += 2;
                    else i++;
                  }
                  if (i < n) i++;
                  out += `<span class="hl-str">${escapeHtml(s.slice(start, i))}</span>`;
                  continue;
                }

                // Char literal: 'x' or '\\n'
                if (ch === "'" && (s[i + 1] === "\\\\" ? s[i + 3] === "'" : s[i + 2] === "'")) {
                  const len = s[i + 1] === "\\\\" ? 4 : 3;
                  out += `<span class="hl-str">${escapeHtml(s.slice(i, i + len))}</span>`;
                  i += len;
                  continue;
                }

                // Dotted constructor / enum: .incomplete, .must
                if (ch === "." && (i === 0 || !/[A-Za-z0-9_')\\]]/.test(s[i - 1])) && i + 1 < n && /[A-Za-z_]/.test(s[i + 1])) {
                  const start = i++;
                  while (i < n && /[A-Za-z0-9_']/.test(s[i])) i++;
                  out += `<span class="hl-ctor">${escapeHtml(s.slice(start, i))}</span>`;
                  continue;
                }

                // Number literal (decimal or 0x hex)
                if (/[0-9]/.test(ch) && (i === 0 || !/[A-Za-z0-9_']/.test(s[i - 1]))) {
                  const start = i;
                  if (ch === "0" && (s[i + 1] === "x" || s[i + 1] === "X")) {
                    i += 2;
                    while (i < n && /[0-9a-fA-F_]/.test(s[i])) i++;
                  } else {
                    while (i < n && /[0-9_]/.test(s[i])) i++;
                  }
                  out += `<span class="hl-num">${escapeHtml(s.slice(start, i))}</span>`;
                  continue;
                }

                // Identifier / keyword / type
                if (/[A-Za-z_]/.test(ch)) {
                  const start = i++;
                  while (i < n && /[A-Za-z0-9_'?!]/.test(s[i])) i++;
                  const word = s.slice(start, i);
                  if (LEAN_KEYWORDS.has(word)) {
                    out += `<span class="hl-kw">${escapeHtml(word)}</span>`;
                  } else if (LEAN_LITERALS.has(word)) {
                    out += `<span class="hl-num">${escapeHtml(word)}</span>`;
                  } else if (/^[A-Z]/.test(word)) {
                    out += `<span class="hl-type">${escapeHtml(word)}</span>`;
                  } else {
                    out += escapeHtml(word);
                  }
                  continue;
                }

                // Unicode logic/type operators
                if ("→×∀∃¬∧∨↔≤≥≠".includes(ch)) {
                  out += `<span class="hl-kw">${ch}</span>`;
                  i++;
                  continue;
                }

                out += escapeHtml(ch);
                i++;
              }
              return out;
            }

            function closeMobileOutline() {
              const outline = document.getElementById("outline");
              const btn = document.getElementById("toggle-outline");
              outline.classList.remove("is-open");
              if (btn) btn.setAttribute("aria-expanded", "false");
            }

            function switchDoc(docId, scrollTop = true) {
              const meta = DOCS[docId];
              if (!meta) return;
              activeDoc = docId;

              document.querySelectorAll(".nav-doc-btn").forEach((btn) => {
                const isActive = btn.dataset.doc === docId;
                btn.classList.toggle("is-active", isActive);
                if (isActive) {
                  const group = btn.closest("details.nav-group");
                  if (group) group.open = true;
                }
              });

              document.querySelectorAll("[data-doc-panel]").forEach((el) => {
                el.hidden = el.dataset.docPanel !== docId;
              });

              const tocBlock = document.getElementById("toc-block");
              if (tocBlock) tocBlock.hidden = !meta.has_toc;

              if (scrollTop) {
                const reader = document.getElementById("reader");
                if (reader) reader.scrollTop = 0;
              }
            }

            function isAllServersFail(rule) {
              return Boolean(rule.unanimous_fail);
            }

            function buildDisputeUrl(rule) {
              const title = `Dispute expectation: ${rule.id}`;
              const leanLinks = rule.lean.map((d) => `- ${d.name}${d.url ? ` (${d.url})` : ""}`).join("\\n");
              const failLines = (CONFORMANCE.servers || []).map((s) => {
                const res = rule.conformance && rule.conformance[s];
                if (!res || res.status === "pass" || res.status === "na") return null;
                const sc = res.sample && res.sample.scenario ? ` (${res.sample.scenario})` : "";
                return `- ${s}: ${res.status} x${res.count}${sc}`;
              }).filter(Boolean).join("\\n");
              const body = [
                "Requirement: `" + rule.id + "` (" + rule.level + ")",
                `Spec: ${rule.doc_title}`,
                "",
                rule.text,
                "",
                "Probe request:",
                "```",
                rule.input,
                "```",
                rule.verdict ? `Oracle verdict: ${rule.verdict}` : "",
                "",
                "Lean declarations:",
                leanLinks,
                failLines ? `\\nServer failures:\\n${failLines}` : "",
                "",
                "Why this expectation seems wrong:"
              ].filter((l) => l !== null).join("\\n");
              return `${REPO_URL}/issues/new?title=${encodeURIComponent(title)}&body=${encodeURIComponent(body)}`;
            }

            function renderFailureEntry(s, labelHtml) {
              const inputHtml = s.input
                ? (s.input.split("\\n").length <= 8 && s.input.length <= 400
                    ? `<pre class="wire-box failure-wire">${escapeHtml(s.input)}</pre>`
                    : `<details class="repro-details"><summary>Failing request</summary><pre class="wire-box">${escapeHtml(s.input)}</pre></details>`)
                : "";
              const expHtml = s.expected
                ? `<div class="failure-diff"><span class="failure-diff-label">Expected:</span> ${escapeHtml(s.expected)}</div>`
                : "";
              const obsHtml = s.observed
                ? `<div class="failure-diff"><span class="failure-diff-label">Observed:</span> ${escapeHtml(s.observed)}</div>`
                : "";
              const reproHtml = s.reproduce
                ? `<details class="repro-details"><summary>Reproduce</summary><pre class="wire-box">${escapeHtml(s.reproduce)}</pre></details>`
                : "";
              const scenarioHtml = s.scenario
                ? (s.scenario_url
                    ? ` &middot; <a href="${escapeHtml(s.scenario_url)}" target="_blank" rel="noopener" title="View test case JSON">${escapeHtml(s.scenario)}</a>`
                    : ` &middot; ${escapeHtml(s.scenario)}`)
                : "";
              const descHtml = s.description
                ? `<p class="example-desc">${escapeHtml(s.description)}</p>`
                : "";
              return `
                <div class="failure-meta">${labelHtml}${scenarioHtml}${s.connections > 1 ? ` &middot; ${s.connections} connections` : ""}</div>
                ${descHtml}
                ${s.message ? `<p class="failure-msg">${escapeHtml(s.message)}</p>` : ""}
                ${inputHtml}
                ${expHtml}
                ${obsHtml}
                ${reproHtml}
              `;
            }

            function renderConformanceHtml(rule) {
              if (!CONFORMANCE.servers || CONFORMANCE.servers.length === 0 || !rule.conformance) {
                return "";
              }
              const totals = CONFORMANCE.totals || {};
              const items = CONFORMANCE.servers.map((server) => {
                const res = rule.conformance[server];
                if (!res) return "";
                const total = totals[server];
                let label = "pass";
                let extraClass = "";
                let titleAttr = "";
                if (res.status === "na") {
                  label = "n/a";
                  extraClass = " is-na";
                  titleAttr = ' title="HTTP-only server (Rack requirements do not apply)"';
                } else if (res.status === "fail") {
                  label = total ? `${res.count} / ${total} failed` : `${res.count} failed`;
                } else if (res.status === "warn") {
                  label = total ? `${res.count} / ${total} not followed` : `${res.count} not followed`;
                }
                return `<span class="server-result${extraClass}"${titleAttr}><span class="server-name">${escapeHtml(server)}</span><span class="server-status ${escapeHtml(res.status)}">${escapeHtml(label)}</span></span>`;
              }).join("");

              const naServers = CONFORMANCE.servers.filter((server) => {
                const res = rule.conformance[server];
                return res && res.status === "na";
              });
              const naNoteHtml = naServers.length > 0
                ? `<p class="conformance-note">Rack-only requirement — not applicable to HTTP-only servers (${escapeHtml(naServers.join(", "))}).</p>`
                : "";

              const samples = CONFORMANCE.servers.map((server) => {
                const res = rule.conformance[server];
                const list = (res && res.samples && res.samples.length > 0)
                  ? res.samples
                  : (res && res.sample ? [res.sample] : []);
                if (list.length === 0) return "";

                const first = list[0];
                const firstLabel = res.count > 1
                  ? `<strong>${escapeHtml(server)}</strong> &middot; Simplest failing test (1 of ${res.count})`
                  : `<strong>${escapeHtml(server)}</strong>`;

                let moreHtml = "";
                if (list.length > 1) {
                  const rest = list.slice(1);
                  const moreCount = rest.length;
                  const summaryLabel = res.count > list.length
                    ? `${moreCount} more failing test${moreCount === 1 ? "" : "s"} (showing ${list.length} of ${res.count})`
                    : `${moreCount} more failing test${moreCount === 1 ? "" : "s"}`;
                  const restEntries = rest.map((s, idx) =>
                    `<div>${renderFailureEntry(s, `<strong>${escapeHtml(server)}</strong> &middot; Test ${idx + 2} of ${res.count}`)}</div>`
                  ).join("");
                  moreHtml = `
                    <details class="more-failures">
                      <summary>${summaryLabel}</summary>
                      <div class="more-failures-list">${restEntries}</div>
                    </details>
                  `;
                }

                return `
                  <div class="failure-sample ${escapeHtml(res.status)}">
                    ${renderFailureEntry(first, firstLabel)}
                    ${moreHtml}
                  </div>
                `;
              }).filter(Boolean).join("");

              return `
                <div class="inspector-section">
                  <div class="section-title">Conformance</div>
                  <div class="conformance-list">${items}</div>
                  ${naNoteHtml}
                  ${samples ? `<div class="failure-samples">${samples}</div>` : ""}
                </div>
              `;
            }

            function renderInspector(ruleId, groupIds) {
              const rule = RULES[ruleId];
              if (!rule) return;
              activeRuleId = ruleId;

              document.querySelectorAll(".spec-sentence").forEach((el) => {
                const ids = el.dataset.rules.split(",");
                el.classList.toggle("is-selected", ids.includes(ruleId));
              });

              const ids = groupIds && groupIds.length > 1 ? groupIds : [ruleId];
              const switcherHtml = ids.length > 1
                ? `<div class="rule-switcher">${ids.map((id) =>
                    `<button type="button" class="rule-chip ${id === ruleId ? "is-active" : ""}" data-pick-rule="${escapeHtml(id)}">${escapeHtml(id)}</button>`
                  ).join("")}</div>`
                : "";

              const leanHtml = rule.lean.map((d) => {
                const loc = d.file ? `${d.file.replace("formal/", "")}:${d.start_line}` : "";
                const kindLabel = d.kind === "theorem" ? "theorem" : "def";
                return `
                  <div class="lean-decl">
                    <div class="lean-decl-head">
                      <span class="lean-symbol"><span class="lean-kind">${kindLabel}</span>${escapeHtml(d.name)}</span>
                      ${d.url ? `<a class="lean-link" href="${escapeHtml(d.url)}" target="_blank" rel="noopener">${escapeHtml(loc)}</a>` : ""}
                    </div>
                    <pre class="lean-code"><code>${highlightLean(d.code)}</code></pre>
                  </div>
                `;
              }).join("");

              const respondHtml = rule.respond
                ? `<p class="respond-note">App returns: ${escapeHtml(rule.respond)}</p>`
                : "";

              const verdictHtml = rule.verdict
                ? `<p class="verdict-note"><strong>Oracle:</strong> ${escapeHtml(rule.verdict)}</p>`
                : "";

              const examplesHtml = rule.examples && rule.examples.length > 0
                ? `<details class="examples-details">
                    <summary>Boundary examples (${rule.examples.length})</summary>
                    <div class="example-list">${rule.examples.map((ex) => `
                      <div class="example-item">
                        <div class="example-head"><a href="${escapeHtml(ex.url)}" target="_blank" rel="noopener">${escapeHtml(ex.id)}</a></div>
                        ${ex.description ? `<p class="example-desc">${escapeHtml(ex.description)}</p>` : ""}
                        <pre class="wire-box">${escapeHtml(ex.input)}</pre>
                        <p class="example-verdict"><strong>Oracle:</strong> ${escapeHtml(ex.verdict)}</p>
                      </div>
                    `).join("")}</div>
                  </details>`
                : "";

              const conformanceHtml = renderConformanceHtml(rule);
              const interpretationHtml = rule.interpretation
                ? `<div class="interpretation-box" data-interpretation-kind="${escapeHtml(rule.interpretation.kind)}">
                    <div class="interpretation-head">
                      <span class="interpretation-badge">${escapeHtml(rule.interpretation.kind_label || rule.interpretation.kind)}</span>
                      <span class="interpretation-summary">${escapeHtml(rule.interpretation.summary)}</span>
                    </div>
                    <p class="interpretation-rationale">${escapeHtml(rule.interpretation.rationale)}</p>
                    ${rule.interpretation.references && rule.interpretation.references.length > 0
                      ? `<p class="interpretation-refs">References: ${escapeHtml(rule.interpretation.references.join(", "))}</p>`
                      : ""}
                  </div>`
                : "";
              const disputeUrl = buildDisputeUrl(rule);

              document.getElementById("panel-rule").innerHTML = `
                ${switcherHtml}
                <div class="inspector-header">
                  <span class="req-id">${escapeHtml(rule.id)}<a class="req-anchor" href="#${escapeHtml(rule.id)}" aria-label="Permalink">#</a></span>
                  <span class="header-meta">
                    <span class="level-tag ${escapeHtml(rule.level)}">${rule.level === "must" ? "Must" : "Should"}</span>
                    <a class="dispute-link" href="${escapeHtml(disputeUrl)}" target="_blank" rel="noopener" title="Report a suspected oracle or formalization bug">Dispute</a>
                  </span>
                </div>
                <p class="req-summary">${escapeHtml(rule.text)}</p>
                ${interpretationHtml}

                ${conformanceHtml}

                <div class="inspector-section">
                  <div class="section-title">Lean 4</div>
                  ${leanHtml}
                </div>

                <div class="inspector-section">
                  <div class="section-head-row">
                    <div class="section-title">HTTP request</div>
                    <button type="button" class="try-oracle-btn" data-try-rule="${escapeHtml(rule.id)}">${oracleLive ? "Try in Oracle" : "Inspect verdict"}</button>
                  </div>
                  <pre class="wire-box">${escapeHtml(rule.input)}</pre>
                  ${respondHtml}
                  ${verdictHtml}
                  ${examplesHtml}
                </div>
              `;

              document.querySelectorAll("[data-pick-rule]").forEach((btn) => {
                btn.addEventListener("click", () => selectRule(btn.dataset.pickRule, ids, false));
              });
              document.querySelectorAll("[data-try-rule]").forEach((btn) => {
                btn.addEventListener("click", () => openRuleInOracle(btn.dataset.tryRule));
              });

              if (window.location.hash !== `#${ruleId}`) {
                history.replaceState(null, "", `#${ruleId}`);
              }
            }

            function findSentenceForRule(docId, ruleId) {
              const container = document.querySelector(`.spec-doc[data-doc-panel="${CSS.escape(docId)}"]`);
              if (!container) return null;
              const nodes = container.querySelectorAll(".spec-sentence");
              for (const node of nodes) {
                if (node.dataset.rules.split(",").includes(ruleId)) return node;
              }
              return null;
            }

            function selectRule(ruleId, groupIds = null, scrollSpec = true) {
              const rule = RULES[ruleId];
              if (!rule) return;
              if (rule.doc_id && activeDoc !== rule.doc_id) {
                switchDoc(rule.doc_id, false);
              }
              renderInspector(ruleId, groupIds);
              closeMobileOutline();

              if (scrollSpec && rule.doc_id) {
                const first = findSentenceForRule(rule.doc_id, ruleId);
                if (first) first.scrollIntoView({ behavior: "smooth", block: "center" });
              }
            }

            // Wire sentence clicks
            document.querySelectorAll(".spec-sentence").forEach((el) => {
              el.addEventListener("click", () => {
                const ids = el.dataset.rules.split(",");
                setInspectorTab("rule");
                renderInspector(ids[0], ids);
              });
            });

            // Wire TOC clicks so jumping to a heading inside a collapsed
            // out-of-scope section expands it automatically.
            function revealSectionTarget(el) {
              if (!el) return;
              let cur = el;
              while (cur) {
                if (cur.tagName === "DETAILS" && cur.classList.contains("scope-out")) {
                  cur.open = true;
                }
                cur = cur.parentElement;
              }
            }

            document.querySelectorAll(".toc-link").forEach((link) => {
              link.addEventListener("click", (e) => {
                const href = link.getAttribute("href");
                if (!href || !href.startsWith("#")) return;
                const target = document.getElementById(href.slice(1));
                if (!target) return;
                e.preventDefault();
                revealSectionTarget(target);
                target.scrollIntoView({ behavior: "smooth", block: "start" });
                closeMobileOutline();
              });
            });

            // Wire document tree navigation
            document.querySelectorAll(".nav-doc-btn").forEach((btn) => {
              btn.addEventListener("click", () => {
                switchDoc(btn.dataset.doc, true);
                closeMobileOutline();
              });
            });

            // Mobile outline toggle
            const toggleOutlineBtn = document.getElementById("toggle-outline");
            if (toggleOutlineBtn) {
              toggleOutlineBtn.addEventListener("click", () => {
                const outline = document.getElementById("outline");
                const open = outline.classList.toggle("is-open");
                toggleOutlineBtn.setAttribute("aria-expanded", String(open));
              });
            }

            // Keyboard stepping (j / k)
            function stepRule(delta) {
              if (RULE_ORDER.length === 0) return;
              const cur = activeRuleId ? RULE_ORDER.indexOf(activeRuleId) : -1;
              const next = (cur + delta + RULE_ORDER.length) % RULE_ORDER.length;
              selectRule(RULE_ORDER[next], null, true);
            }

            const searchInput = document.getElementById("rule-search");
            const searchResults = document.getElementById("search-results");

            function closeSearch(clear = false) {
              searchResults.hidden = true;
              searchFocusIdx = -1;
              if (clear) searchInput.value = "";
            }

            function renderSearchResults(q) {
              const hits = RULE_ORDER.map((id) => RULES[id]).filter((r) =>
                (q === "all-fail" && isAllServersFail(r)) ||
                r.id.toLowerCase().includes(q) ||
                r.text.toLowerCase().includes(q) ||
                r.doc_title.toLowerCase().includes(q) ||
                r.sentences.some((s) => s.toLowerCase().includes(q)) ||
                r.lean.some((d) => d.name.toLowerCase().includes(q))
              ).slice(0, 15);

              searchFocusIdx = -1;
              if (hits.length === 0) {
                searchResults.innerHTML = `<div class="search-item"><span class="search-item-text">No matches.</span></div>`;
              } else {
                searchResults.innerHTML = hits.map((r) => `
                  <button type="button" class="search-item" data-jump="${escapeHtml(r.id)}">
                    <span class="search-item-head">
                      <span class="search-item-id">${escapeHtml(r.id)}</span>
                      <span class="search-item-doc">${escapeHtml(r.doc_title)}</span>
                    </span>
                    <span class="search-item-text">${escapeHtml(r.text)}</span>
                  </button>
                `).join("");
                searchResults.querySelectorAll("[data-jump]").forEach((btn) => {
                  btn.addEventListener("click", () => {
                    selectRule(btn.dataset.jump, null, true);
                    closeSearch(true);
                  });
                });
              }
              searchResults.hidden = false;
            }

            searchInput.addEventListener("input", () => {
              const q = searchInput.value.trim().toLowerCase();
              if (!q) {
                closeSearch(false);
                return;
              }
              renderSearchResults(q);
            });

            searchInput.addEventListener("keydown", (e) => {
              const items = Array.from(searchResults.querySelectorAll("[data-jump]"));
              if (e.key === "Escape") {
                closeSearch(true);
                searchInput.blur();
                return;
              }
              if (items.length === 0) return;
              if (e.key === "ArrowDown") {
                e.preventDefault();
                searchFocusIdx = (searchFocusIdx + 1) % items.length;
                items.forEach((el, i) => el.classList.toggle("is-focused", i === searchFocusIdx));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                searchFocusIdx = (searchFocusIdx - 1 + items.length) % items.length;
                items.forEach((el, i) => el.classList.toggle("is-focused", i === searchFocusIdx));
              } else if (e.key === "Enter") {
                e.preventDefault();
                const target = items[searchFocusIdx >= 0 ? searchFocusIdx : 0];
                if (target) target.click();
              }
            });

            document.addEventListener("keydown", (e) => {
              if (e.key === "Escape") {
                closeSearch(true);
                closeMobileOutline();
                if (document.activeElement === searchInput) searchInput.blur();
                return;
              }
              if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
              if (e.metaKey || e.ctrlKey || e.altKey) return;
              if (e.key === "/") {
                e.preventDefault();
                searchInput.focus();
                searchInput.select();
              } else if (e.key === "j") {
                stepRule(1);
              } else if (e.key === "k") {
                stepRule(-1);
              }
            });

            document.addEventListener("click", (e) => {
              if (!e.target.closest(".search-box")) closeSearch(false);
            });

            function applyHash(scrollSpec) {
              const hash = decodeURIComponent(window.location.hash.slice(1));
              if (hash && RULES[hash]) {
                selectRule(hash, null, scrollSpec);
                return true;
              }
              if (hash && DOCS[hash]) {
                switchDoc(hash, true);
                return true;
              }
              if (hash) {
                const target = document.getElementById(hash);
                if (target) {
                  const panel = target.closest(".spec-doc");
                  if (panel && panel.dataset.docPanel && activeDoc !== panel.dataset.docPanel) {
                    switchDoc(panel.dataset.docPanel, false);
                  }
                  revealSectionTarget(target);
                  if (scrollSpec) target.scrollIntoView({ behavior: "smooth", block: "start" });
                  return true;
                }
              }
              return false;
            }

            window.addEventListener("hashchange", () => applyHash(true));

            // Draggable inspector resize handle
            const splitter = document.getElementById("splitter");
            if (splitter) {
              const savedWidth = (() => {
                try { return localStorage.getItem("rack-proof-inspector-w"); } catch (_) { return null; }
              })();
              if (savedWidth) {
                document.documentElement.style.setProperty("--inspector-w", savedWidth);
              }

              let dragging = false;
              splitter.addEventListener("pointerdown", (e) => {
                dragging = true;
                splitter.classList.add("is-dragging");
                document.body.classList.add("is-resizing");
                splitter.setPointerCapture(e.pointerId);
              });
              splitter.addEventListener("pointermove", (e) => {
                if (!dragging) return;
                const minW = 340;
                const maxW = Math.max(minW, Math.min(window.innerWidth - 360, 960));
                const nextW = Math.round(Math.min(maxW, Math.max(minW, window.innerWidth - e.clientX)));
                document.documentElement.style.setProperty("--inspector-w", `${nextW}px`);
              });
              const stopDrag = (e) => {
                if (!dragging) return;
                dragging = false;
                splitter.classList.remove("is-dragging");
                document.body.classList.remove("is-resizing");
                try {
                  const val = document.documentElement.style.getPropertyValue("--inspector-w");
                  if (val) localStorage.setItem("rack-proof-inspector-w", val);
                } catch (_) {}
                if (e && splitter.hasPointerCapture(e.pointerId)) {
                  splitter.releasePointerCapture(e.pointerId);
                }
              };
              splitter.addEventListener("pointerup", stopDrag);
              splitter.addEventListener("pointercancel", stopDrag);
              splitter.addEventListener("dblclick", () => {
                document.documentElement.style.removeProperty("--inspector-w");
                try { localStorage.removeItem("rack-proof-inspector-w"); } catch (_) {}
              });
            }

            // ---- Interactive Live Lean 4 Oracle Explorer ----
            const STATIC_VERDICTS = new Map();
            ORACLE_PRESETS.forEach((p) => {
              if (p.input_hex && p.verdict_raw && !p.respond) {
                STATIC_VERDICTS.set(p.input_hex.toLowerCase(), p.verdict_raw);
              }
            });
            RULE_ORDER.forEach((id) => {
              const r = RULES[id];
              if (r && r.input_hex && r.verdict_raw && !r.respond && !STATIC_VERDICTS.has(r.input_hex.toLowerCase())) {
                STATIC_VERDICTS.set(r.input_hex.toLowerCase(), r.verdict_raw);
              }
            });

            function setInspectorTab(tab) {
              activeInspectorTab = tab === "oracle" ? "oracle" : "rule";
              const isOracle = activeInspectorTab === "oracle";
              const tabRule = document.getElementById("tab-rule");
              const tabOracle = document.getElementById("tab-oracle");
              const panelRule = document.getElementById("panel-rule");
              const panelOracle = document.getElementById("panel-oracle");
              if (tabRule) {
                tabRule.classList.toggle("is-active", !isOracle);
                tabRule.setAttribute("aria-selected", String(!isOracle));
              }
              if (tabOracle) {
                tabOracle.classList.toggle("is-active", isOracle);
                tabOracle.setAttribute("aria-selected", String(isOracle));
              }
              if (panelRule) panelRule.hidden = isOracle;
              if (panelOracle) panelOracle.hidden = !isOracle;
            }

            function hexToBytes(hex) {
              const clean = String(hex || "").replace(/[^0-9a-fA-F]/g, "");
              const out = new Uint8Array(Math.floor(clean.length / 2));
              for (let i = 0; i < out.length; i++) {
                out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
              }
              return out;
            }

            function bytesToHex(bytes) {
              let out = "";
              for (let i = 0; i < bytes.length; i++) {
                out += bytes[i].toString(16).padStart(2, "0");
              }
              return out;
            }

            function decodeHexUtf8(hex) {
              const bytes = hexToBytes(hex);
              let out = "";
              for (let i = 0; i < bytes.length; i++) {
                const b = bytes[i];
                if (b === 0x0d) out += "\\\\r";
                else if (b === 0x0a) out += "\\\\n";
                else if (b === 0x09) out += "\\\\t";
                else if (b >= 0x20 && b <= 0x7e) out += String.fromCharCode(b);
                else out += "\\\\x" + b.toString(16).padStart(2, "0");
              }
              return out;
            }

            function bytesToEditorText(bytes) {
              let usesBareLf = false;
              for (let i = 0; i < bytes.length; i++) {
                if (bytes[i] === 0x0a && (i === 0 || bytes[i - 1] !== 0x0d)) {
                  usesBareLf = true;
                  break;
                }
              }
              let text = "";
              for (let i = 0; i < bytes.length; i++) {
                const b = bytes[i];
                if (b === 0x0d && i + 1 < bytes.length && bytes[i + 1] === 0x0a) {
                  text += usesBareLf ? "\\\\r\\\\n\\n" : "\\n";
                  i++;
                } else if (b === 0x0d) {
                  text += "\\\\r";
                } else if (b === 0x0a) {
                  text += "\\n";
                } else if (b === 0x09) {
                  text += "\\\\t";
                } else if (b === 0x5c) {
                  text += "\\\\\\\\";
                } else if (b >= 0x20 && b <= 0x7e) {
                  text += String.fromCharCode(b);
                } else {
                  text += "\\\\x" + b.toString(16).padStart(2, "0");
                }
              }
              return { text, crlfMode: !usesBareLf };
            }

            function encodeWireInput(text, crlfMode) {
              const bytes = [];
              const s = String(text || "");
              for (let i = 0; i < s.length; i++) {
                const ch = s[i];
                if (ch === "\\\\" && i + 1 < s.length) {
                  const nxt = s[i + 1];
                  if (nxt === "r") { bytes.push(0x0d); i++; continue; }
                  if (nxt === "n") { bytes.push(0x0a); i++; continue; }
                  if (nxt === "t") { bytes.push(0x09); i++; continue; }
                  if (nxt === "\\\\") { bytes.push(0x5c); i++; continue; }
                  if (nxt === "x" && i + 3 < s.length && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 2, i + 4))) {
                    bytes.push(parseInt(s.slice(i + 2, i + 4), 16));
                    i += 3;
                    continue;
                  }
                }
                if (ch === "\\r") {
                  bytes.push(0x0d);
                } else if (ch === "\\n") {
                  if (crlfMode) bytes.push(0x0d, 0x0a);
                  else bytes.push(0x0a);
                } else {
                  const enc = new TextEncoder().encode(ch);
                  for (let j = 0; j < enc.length; j++) bytes.push(enc[j]);
                }
              }
              return new Uint8Array(bytes);
            }

            function renderHexDump(bytes, headLength) {
              const dump = document.getElementById("oracle-hex-dump");
              if (!dump) return;
              if (bytes.length === 0) {
                dump.innerHTML = `<span class="hex-off">0000</span> (empty)`;
                return;
              }
              const lines = [];
              const cols = 12;
              for (let off = 0; off < bytes.length; off += cols) {
                const offHex = off.toString(16).padStart(4, "0");
                let hexParts = "";
                let asciiPart = "";
                for (let j = 0; j < cols; j++) {
                  const idx = off + j;
                  if (idx < bytes.length) {
                    const b = bytes[idx];
                    const bHex = b.toString(16).padStart(2, "0");
                    const regionCls = typeof headLength === "number"
                      ? (idx < headLength ? "hex-head" : "hex-body")
                      : "";
                    const crlfCls = (b === 0x0d || b === 0x0a) ? " hex-crlf" : "";
                    hexParts += `<span class="${regionCls}${crlfCls}">${bHex}</span> `;
                    asciiPart += (b >= 0x20 && b <= 0x7e) ? escapeHtml(String.fromCharCode(b)) : ".";
                  } else {
                    hexParts += "   ";
                  }
                }
                lines.push(`<span class="hex-off">${offHex}</span>${hexParts}<span class="hex-ascii">${asciiPart}</span>`);
              }
              dump.innerHTML = lines.join("\\n");
            }

            function formatResponseKind(verdict) {
              const resp = verdict.response;
              if (resp === "status-400") return "400 Bad Request";
              if (resp === "statuses" && verdict.statuses && verdict.statuses.length > 0) {
                return verdict.statuses.join(" or ");
              }
              if (resp === "client-error") return "4xx client error";
              if (resp === "error-or-close") return "4xx/5xx or close";
              if (resp === "any-response") return "server error response (app not invoked)";
              return String(resp || "reject");
            }

            function formatAfter(after) {
              if (!after) return "";
              if (after.kind === "next") return `Keep-alive (next request at byte ${after.offset})`;
              if (after.kind === "close") return "Close connection";
              if (after.kind === "stop") return "Stop reading further requests";
              return String(after.kind);
            }

            function formatPermitted(envItem) {
              const vals = (envItem.permitted || []).map((pat) =>
                pat.map((segHex) => decodeHexUtf8(segHex)).join(" ")
              );
              if (envItem.regex) vals.push(`/${envItem.regex}/`);
              if (vals.length === 0) return "(empty)";
              return vals.map((v) => v === "" ? '""' : v).join(" or ");
            }

            function collectCitedRequirements(node, set = new Set()) {
              if (!node || typeof node !== "object") return set;
              const push = (id) => { if (id && typeof id === "string") set.add(id); };
              push(node.requirement);
              push(node.invoke_requirement);
              push(node.response_requirement);
              push(node.body_requirement);
              push(node.http_keys_requirement);
              push(node.close_on_eof);
              push(node.announce_close);
              if (node.after) {
                push(node.after.requirement);
              }
              if (node.response) {
                push(node.response.content_requirement);
                push(node.response.headers_requirement);
                push(node.response.no_interim);
                push(node.response.announce_close);
                (node.response.forbidden || []).forEach((f) => push(f.requirement));
              }
              (node.env || []).forEach((e) => {
                push(e.requirement);
                push(e.presence_requirement);
              });
              (node.absent || []).forEach((a) => push(a.requirement));
              (node.alternatives || []).forEach((alt) => collectCitedRequirements(alt, set));
              if (node.outcome) collectCitedRequirements(node.outcome, set);
              (node.continuations || []).forEach((c) => collectCitedRequirements(c.next, set));
              return set;
            }

            function ruleButtonHtml(reqId) {
              if (!reqId) return "";
              return `<button type="button" class="rule-link-btn" data-jump-spec="${escapeHtml(reqId)}" title="Jump to this requirement in the specification">${escapeHtml(reqId)}</button>`;
            }

            function renderAcceptDetails(v, compact = false) {
              const req = v.request || {};
              const method = decodeHexUtf8(req.method || "");
              const target = decodeHexUtf8(req.target || "");
              const version = req.version || "";
              const bodyBytes = hexToBytes(v.body || "");
              const bodyPreview = bodyBytes.length > 0 ? decodeHexUtf8(v.body) : "(empty)";
              const resp = v.response || {};

              const envRows = (v.env || []).map((e) => {
                const presCls = e.presence === "required" ? "is-required" : (e.presence === "recommended" ? "is-recommended" : "");
                return `
                  <tr>
                    <td class="env-key">${escapeHtml(e.key)}</td>
                    <td class="env-val">${escapeHtml(formatPermitted(e))}</td>
                    <td><span class="env-presence ${presCls}">${escapeHtml(e.presence || "required")}</span></td>
                    <td>${ruleButtonHtml(e.requirement)}</td>
                  </tr>
                `;
              }).join("");

              const absentHtml = (v.absent && v.absent.length > 0)
                ? `<div class="oracle-block">
                    <div class="oracle-block-title">Absent Rack keys <span class="oracle-block-count">${v.absent.length}</span></div>
                    <div class="absent-list">${v.absent.map((a) =>
                      `<span class="absent-pill"><span>${escapeHtml(a.key)}</span>${ruleButtonHtml(a.requirement)}</span>`
                    ).join("")}</div>
                  </div>`
                : "";

              const envTableHtml = `
                <div class="oracle-block">
                  <div class="oracle-block-title">Prescribed Rack env <span class="oracle-block-count">${(v.env || []).length} keys</span></div>
                  <table class="env-table">
                    <thead><tr><th>Key</th><th>Permitted</th><th>Mode</th><th>Rule</th></tr></thead>
                    <tbody>${envRows}</tbody>
                  </table>
                </div>
              `;

              if (compact) {
                return `
                  <dl class="parsed-kv">
                    <dt>Request</dt><dd>${escapeHtml(method)} ${escapeHtml(target)} ${escapeHtml(version)}</dd>
                    <dt>Head</dt><dd>${v.head_length} bytes (consumed ${v.consumed})</dd>
                    <dt>Body</dt><dd>${bodyBytes.length} bytes: ${escapeHtml(bodyPreview)}</dd>
                    <dt>After</dt><dd>${escapeHtml(formatAfter(v.after))}</dd>
                  </dl>
                  <details class="alt-nested-details">
                    <summary>Inspect prescribed Rack env (${(v.env || []).length} keys${v.absent && v.absent.length ? `, ${v.absent.length} absent` : ""})</summary>
                    ${envTableHtml}
                    ${absentHtml}
                  </details>
                `;
              }

              return `
                <div class="oracle-block">
                  <div class="oracle-block-title">Parsed request</div>
                  <dl class="parsed-kv">
                    <dt>Request</dt><dd>${escapeHtml(method)} ${escapeHtml(target)} ${escapeHtml(version)}</dd>
                    <dt>Head length</dt><dd>${v.head_length} bytes (total consumed: ${v.consumed} bytes)</dd>
                    <dt>Request body</dt><dd>${bodyBytes.length} bytes${bodyBytes.length ? ` — ${escapeHtml(bodyPreview)}` : ""}</dd>
                    <dt>Connection</dt><dd>${escapeHtml(formatAfter(v.after))}</dd>
                    <dt>App response</dt><dd>HTTP ${resp.status || 200}, body: ${escapeHtml(resp.content || "application")}</dd>
                  </dl>
                </div>
                ${envTableHtml}
                ${absentHtml}
              `;
            }

            function renderOutcomeBranch(o, label) {
              const kind = o.verdict || "unknown";
              let body = "";
              if (kind === "reject") {
                body = `<p class="alt-detail">Respond with <strong>${escapeHtml(formatResponseKind(o))}</strong>${o.after ? ` &middot; ${escapeHtml(formatAfter(o.after))}` : ""}${o.detail ? ` — ${escapeHtml(o.detail)}` : ""}</p>`;
              } else if (kind === "accept") {
                body = renderAcceptDetails(o, true);
              } else if (kind === "discouraged") {
                body = `
                  <p class="alt-detail">Discouraged (${ruleButtonHtml(o.requirement)}): ${escapeHtml(o.detail || "permitted, against recommendation")}</p>
                  ${o.outcome ? renderOutcomeBranch(o.outcome, "Permitted outcome") : ""}
                `;
              } else if (kind === "choice") {
                body = `
                  <p class="alt-detail">${escapeHtml(o.detail || "")}</p>
                  <div class="alt-list">${(o.alternatives || []).map((sub, i) => renderOutcomeBranch(sub, `Option ${i + 1}`)).join("")}</div>
                `;
              } else if (kind === "incomplete") {
                body = `<p class="alt-detail">Wait for more bytes, return error, or close (${ruleButtonHtml(o.requirement)}).</p>`;
              } else if (kind === "unsupported") {
                body = `<p class="alt-detail">${escapeHtml(o.reason || "Outside oracle scope")}</p>`;
              }

              return `
                <div class="alt-card">
                  <div class="alt-card-head">
                    <span class="alt-index">${escapeHtml(label)}</span>
                    <span class="verdict-badge v-${escapeHtml(kind)}">${escapeHtml(kind)}</span>
                    ${o.requirement ? ruleButtonHtml(o.requirement) : ""}
                  </div>
                  ${body}
                </div>
              `;
            }

            function renderCitedRequirementsHtml(reqIds) {
              const known = Array.from(reqIds).filter((id) => RULES[id]);
              if (known.length === 0) return "";
              const cards = known.map((id) => {
                const r = RULES[id];
                const quotesHtml = (r.quotes || []).map((q) => `
                  <blockquote class="cited-quote">
                    <span class="cited-quote-src">${escapeHtml(q.document)}${q.section ? ` §${escapeHtml(q.section)}` : ""}</span>
                    ${escapeHtml(q.text)}
                  </blockquote>
                `).join("");

                let confHtml = "";
                if (CONFORMANCE.servers && CONFORMANCE.servers.length > 0 && r.conformance) {
                  const items = CONFORMANCE.servers.map((srv) => {
                    const res = r.conformance[srv];
                    if (!res) return "";
                    const lbl = res.status === "pass" ? "pass" : (res.status === "fail" ? `${res.count} fail` : `${res.count} warn`);
                    return `<span class="server-result"><span class="server-name">${escapeHtml(srv)}</span><span class="server-status ${escapeHtml(res.status)}">${escapeHtml(lbl)}</span></span>`;
                  }).join("");
                  if (items) confHtml = `<div class="cited-conformance">${items}</div>`;
                }

                return `
                  <div class="cited-card level-${escapeHtml(r.level)}">
                    <div class="cited-head">
                      <span>${ruleButtonHtml(r.id)} <span class="level-tag ${escapeHtml(r.level)}">${r.level === "must" ? "Must" : "Should"}</span></span>
                      <span class="cited-actions">
                        <button type="button" class="cited-action-btn" data-jump-spec="${escapeHtml(r.id)}">Jump to spec</button>
                        <button type="button" class="cited-action-btn" data-open-rule="${escapeHtml(r.id)}">Lean 4</button>
                      </span>
                    </div>
                    <p class="cited-text">${escapeHtml(r.text)}</p>
                    ${quotesHtml}
                    ${confHtml}
                  </div>
                `;
              }).join("");

              return `
                <div class="oracle-block">
                  <div class="oracle-block-title">Cited requirements <span class="oracle-block-count">${known.length}</span></div>
                  <div class="cited-list">${cards}</div>
                </div>
              `;
            }

            function renderVerdict(v) {
              oracleLastVerdict = v;
              const container = document.getElementById("oracle-result");
              if (!container) return;

              const kind = v.verdict || "unknown";
              const headLen = typeof v.head_length === "number" ? v.head_length : null;
              renderHexDump(oracleLastBytes, headLen);

              const metrics = [];
              if (headLen !== null) metrics.push(`<span>Head <strong>${headLen} B</strong></span>`);
              if (typeof v.consumed === "number") metrics.push(`<span>Consumed <strong>${v.consumed} B</strong></span>`);
              if (v.verdict === "accept") {
                const bodyLen = hexToBytes(v.body || "").length;
                metrics.push(`<span>Body <strong>${bodyLen} B</strong></span>`);
              }
              if (v.verdict === "reject") {
                metrics.push(`<span>Response <strong>${escapeHtml(formatResponseKind(v))}</strong></span>`);
              }
              if (v.verdict === "choice") {
                metrics.push(`<span><strong>${(v.alternatives || []).length}</strong> permitted paths</span>`);
              }

              let headline = "";
              if (kind === "accept") {
                const req = v.request || {};
                headline = `Deliver ${decodeHexUtf8(req.method || "")} ${decodeHexUtf8(req.target || "")} (${req.version || "HTTP/1.1"}) to the application.`;
              } else if (kind === "reject") {
                headline = `Reject with ${formatResponseKind(v)}${v.after ? ` (${formatAfter(v.after)})` : ""}${v.detail ? ` — ${v.detail}` : ""}.`;
              } else if (kind === "choice") {
                headline = `Server may choose among ${(v.alternatives || []).length} conforming outcomes${v.detail ? ` (${v.detail})` : ""}.`;
              } else if (kind === "discouraged") {
                headline = `Permitted, but against recommendation${v.detail ? ` (${v.detail})` : ""}.`;
              } else if (kind === "incomplete") {
                headline = "Request is incomplete: wait for more bytes, return an error, or close the connection.";
              } else if (kind === "unsupported") {
                headline = v.reason || "Outside the oracle's modeled scope.";
              }

              let detailHtml = "";
              if (kind === "accept") {
                detailHtml = renderAcceptDetails(v, false);
              } else if (kind === "reject") {
                detailHtml = `
                  <div class="oracle-block">
                    <div class="oracle-block-title">Rejection contract</div>
                    <dl class="parsed-kv">
                      <dt>Requirement</dt><dd>${ruleButtonHtml(v.requirement)}</dd>
                      <dt>HTTP response</dt><dd>${escapeHtml(formatResponseKind(v))}</dd>
                      <dt>After</dt><dd>${escapeHtml(formatAfter(v.after))}</dd>
                      ${v.detail ? `<dt>Reason</dt><dd>${escapeHtml(v.detail)}</dd>` : ""}
                    </dl>
                  </div>
                `;
              } else if (kind === "choice") {
                detailHtml = `
                  <div class="oracle-block">
                    <div class="oracle-block-title">Permitted alternatives <span class="oracle-block-count">${(v.alternatives || []).length}</span></div>
                    <div class="alt-list">${(v.alternatives || []).map((alt, i) => renderOutcomeBranch(alt, `Alternative ${i + 1}`)).join("")}</div>
                  </div>
                `;
              } else if (kind === "discouraged" && v.outcome) {
                detailHtml = `
                  <div class="oracle-block">
                    <div class="oracle-block-title">Discouraged outcome</div>
                    ${renderOutcomeBranch(v.outcome, "Outcome")}
                  </div>
                `;
              } else if (kind === "incomplete") {
                detailHtml = `
                  <div class="oracle-block">
                    <div class="oracle-block-title">Incomplete stream contract</div>
                    <dl class="parsed-kv">
                      <dt>Requirement</dt><dd>${ruleButtonHtml(v.requirement)}</dd>
                      ${v.close_on_eof ? `<dt>On client EOF</dt><dd>Must close connection (${ruleButtonHtml(v.close_on_eof)})</dd>` : ""}
                    </dl>
                  </div>
                `;
              }

              let contHtml = "";
              const realConts = (v.continuations || []).filter((c) => c.offset < oracleLastBytes.length);
              if (realConts.length > 0) {
                contHtml = `
                  <div class="oracle-block">
                    <div class="oracle-block-title">Pipelined continuations <span class="oracle-block-count">${realConts.length}</span></div>
                    <div class="alt-list">${realConts.map((c) => renderOutcomeBranch(c.next, `Next at byte ${c.offset}`)).join("")}</div>
                  </div>
                `;
              }

              const citedIds = collectCitedRequirements(v);
              const citedHtml = renderCitedRequirementsHtml(citedIds);

              container.innerHTML = `
                <div class="verdict-banner v-${escapeHtml(kind)}">
                  <div class="verdict-banner-top">
                    <span class="verdict-badge v-${escapeHtml(kind)}">${escapeHtml(kind)}</span>
                    <div class="verdict-metrics">${metrics.join("")}</div>
                  </div>
                  <p class="verdict-headline">${escapeHtml(headline)}</p>
                </div>
                ${detailHtml}
                ${contHtml}
                ${citedHtml}
              `;

              container.querySelectorAll("[data-jump-spec]").forEach((btn) => {
                btn.addEventListener("click", () => {
                  const id = btn.dataset.jumpSpec;
                  const rule = RULES[id];
                  if (!rule || !rule.doc_id) return;
                  if (activeDoc !== rule.doc_id) switchDoc(rule.doc_id, false);
                  document.querySelectorAll(".spec-sentence").forEach((el) => {
                    el.classList.toggle("is-selected", el.dataset.rules.split(",").includes(id));
                  });
                  const first = findSentenceForRule(rule.doc_id, id);
                  if (first) first.scrollIntoView({ behavior: "smooth", block: "center" });
                });
              });

              container.querySelectorAll("[data-open-rule]").forEach((btn) => {
                btn.addEventListener("click", () => {
                  setInspectorTab("rule");
                  selectRule(btn.dataset.openRule, null, true);
                });
              });
            }

            function readAppResponseConfig() {
              const statusRaw = (document.getElementById("oracle-resp-status")?.value || "").trim();
              const bodyRaw = document.getElementById("oracle-resp-body")?.value || "";
              const headerRaw = (document.getElementById("oracle-resp-header")?.value || "").trim();
              const readsBody = document.getElementById("oracle-resp-reads")?.checked !== false;
              if (!statusRaw && !bodyRaw && !headerRaw && readsBody) return null;

              const resp = { reads_body: readsBody };
              if (statusRaw) resp.status = parseInt(statusRaw, 10) || 200;
              if (bodyRaw) resp.body = bodyRaw;
              if (headerRaw && headerRaw.includes(":")) {
                const idx = headerRaw.indexOf(":");
                resp.headers = [[headerRaw.slice(0, idx).trim(), headerRaw.slice(idx + 1).trim()]];
              }
              return resp;
            }

            async function runOracle() {
              const wireEl = document.getElementById("oracle-wire");
              const crlfEl = document.getElementById("oracle-crlf-mode");
              const countEl = document.getElementById("oracle-byte-count");
              const runBtn = document.getElementById("oracle-run-btn");
              const resultEl = document.getElementById("oracle-result");
              if (!wireEl || !resultEl) return;

              const bytes = encodeWireInput(wireEl.value, crlfEl ? crlfEl.checked : true);
              oracleLastBytes = bytes;
              const inputHex = bytesToHex(bytes);
              if (countEl) countEl.textContent = `${bytes.length} byte${bytes.length === 1 ? "" : "s"}`;

              const respond = readAppResponseConfig();

              if (oracleLive) {
                if (runBtn) runBtn.disabled = true;
                try {
                  const res = await fetch("/api/oracle/judge", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(respond ? { input_hex: inputHex, respond } : { input_hex: inputHex })
                  });
                  const data = await res.json();
                  if (!res.ok || data.error) {
                    renderHexDump(bytes, null);
                    resultEl.innerHTML = `<div class="oracle-notice">${escapeHtml(data.error || "Oracle request failed")}</div>`;
                  } else {
                    renderVerdict(data);
                  }
                } catch (err) {
                  renderHexDump(bytes, null);
                  resultEl.innerHTML = `<div class="oracle-notice">Could not reach local Lean 4 oracle server: ${escapeHtml(err.message)}</div>`;
                } finally {
                  if (runBtn) runBtn.disabled = false;
                }
                return;
              }

              // Static preset fallback when opened without script/serve-spec-viewer
              const presetVal = document.getElementById("oracle-preset")?.value || "";
              let staticVerdict = null;
              if (presetVal.startsWith("preset:")) {
                const p = ORACLE_PRESETS.find((x) => x.id === presetVal.slice(7));
                if (p && p.input_hex && p.input_hex.toLowerCase() === inputHex) staticVerdict = p.verdict_raw;
              } else if (presetVal.startsWith("rule:")) {
                const r = RULES[presetVal.slice(5)];
                if (r && r.input_hex && r.input_hex.toLowerCase() === inputHex) staticVerdict = r.verdict_raw;
              }
              if (!staticVerdict && !respond) {
                staticVerdict = STATIC_VERDICTS.get(inputHex) || null;
              }

              if (staticVerdict) {
                renderVerdict(staticVerdict);
              } else {
                renderHexDump(bytes, null);
                resultEl.innerHTML = `
                  <div class="oracle-notice">
                    Evaluating custom input requires the local server: run <code>bundle exec script/serve-spec-viewer</code>.
                    Choose a preset above to inspect pre-computed verdicts.
                  </div>
                `;
              }
            }

            function formatBytesDisplay(bytes) {
              let out = "";
              for (let i = 0; i < bytes.length; i++) {
                const b = bytes[i];
                if (b === 0x0d) out += "\\\\r";
                else if (b === 0x0a) out += "\\\\n\\n";
                else if (b === 0x09) out += "\\\\t";
                else if (b >= 0x20 && b <= 0x7e) out += String.fromCharCode(b);
                else out += "\\\\x" + b.toString(16).padStart(2, "0");
              }
              return out.replace(/\\n$/, "");
            }

            function loadWireIntoOracle(inputHex, respondSpec, selectValue, descText) {
              const wireEl = document.getElementById("oracle-wire");
              const previewEl = document.getElementById("oracle-wire-preview");
              const staticCountEl = document.getElementById("oracle-static-byte-count");
              const staticRespEl = document.getElementById("oracle-static-resp");
              const crlfEl = document.getElementById("oracle-crlf-mode");
              const presetEl = document.getElementById("oracle-preset");
              const descEl = document.getElementById("oracle-preset-desc");
              const statusEl = document.getElementById("oracle-resp-status");
              const bodyEl = document.getElementById("oracle-resp-body");
              const headerEl = document.getElementById("oracle-resp-header");
              const readsEl = document.getElementById("oracle-resp-reads");
              if (!wireEl) return;

              const bytes = hexToBytes(inputHex);
              const { text, crlfMode } = bytesToEditorText(bytes);
              wireEl.value = text;
              if (previewEl) previewEl.textContent = formatBytesDisplay(bytes);
              if (staticCountEl) staticCountEl.textContent = `${bytes.length} byte${bytes.length === 1 ? "" : "s"}`;
              if (staticRespEl) {
                if (respondSpec) {
                  const parts = [];
                  if (respondSpec.status) parts.push(`HTTP ${respondSpec.status}`);
                  if (respondSpec.body !== undefined && respondSpec.body !== null) parts.push(`body ${JSON.stringify(String(respondSpec.body))}`);
                  if (respondSpec.reads_body === false) parts.push("does not read body");
                  staticRespEl.innerHTML = `<strong>App response:</strong> ${escapeHtml(parts.join(" · "))}`;
                  staticRespEl.hidden = false;
                } else {
                  staticRespEl.hidden = true;
                  staticRespEl.innerHTML = "";
                }
              }
              if (crlfEl) crlfEl.checked = crlfMode;
              if (presetEl && selectValue) presetEl.value = selectValue;
              if (descEl) descEl.textContent = descText || "";

              if (statusEl) statusEl.value = (respondSpec && respondSpec.status) ? String(respondSpec.status) : "";
              if (bodyEl) bodyEl.value = (respondSpec && respondSpec.body) ? String(respondSpec.body) : "";
              if (headerEl) headerEl.value = "";
              if (readsEl) readsEl.checked = respondSpec && respondSpec.reads_body === false ? false : true;

              runOracle();
            }

            function openRuleInOracle(ruleId) {
              const rule = RULES[ruleId];
              if (!rule || !rule.input_hex) return;
              setInspectorTab("oracle");
              loadWireIntoOracle(rule.input_hex, null, `rule:${rule.id}`, rule.doc_title);
            }

            function initOracleExplorer() {
              const presetSelect = document.getElementById("oracle-preset");
              if (!presetSelect) return;

              const curatedGroup = document.createElement("optgroup");
              curatedGroup.label = "Curated scenarios";
              ORACLE_PRESETS.forEach((p) => {
                const opt = document.createElement("option");
                opt.value = `preset:${p.id}`;
                opt.textContent = `[${p.verdict_kind}] ${p.label}`;
                curatedGroup.appendChild(opt);
              });
              presetSelect.appendChild(curatedGroup);

              const rulesGroup = document.createElement("optgroup");
              rulesGroup.label = `Rule probes (${RULE_ORDER.length})`;
              RULE_ORDER.forEach((id) => {
                const r = RULES[id];
                const opt = document.createElement("option");
                opt.value = `rule:${id}`;
                opt.textContent = `${id} — ${r.doc_title}`;
                rulesGroup.appendChild(opt);
              });
              presetSelect.appendChild(rulesGroup);

              presetSelect.addEventListener("change", () => {
                const val = presetSelect.value;
                if (val.startsWith("preset:")) {
                  const p = ORACLE_PRESETS.find((x) => x.id === val.slice(7));
                  if (p) loadWireIntoOracle(p.input_hex, p.respond, val, p.description);
                } else if (val.startsWith("rule:")) {
                  const r = RULES[val.slice(5)];
                  if (r) loadWireIntoOracle(r.input_hex, null, val, r.doc_title);
                }
              });

              document.getElementById("tab-rule")?.addEventListener("click", () => setInspectorTab("rule"));
              document.getElementById("tab-oracle")?.addEventListener("click", () => setInspectorTab("oracle"));

              const wireEl = document.getElementById("oracle-wire");
              const scheduleRun = () => {
                clearTimeout(oracleDebounce);
                oracleDebounce = setTimeout(runOracle, 220);
              };
              wireEl?.addEventListener("input", scheduleRun);
              wireEl?.addEventListener("keydown", (e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  runOracle();
                }
              });
              document.getElementById("oracle-crlf-mode")?.addEventListener("change", runOracle);
              document.getElementById("oracle-run-btn")?.addEventListener("click", runOracle);
              ["oracle-resp-status", "oracle-resp-body", "oracle-resp-header", "oracle-resp-reads"].forEach((id) => {
                document.getElementById(id)?.addEventListener("change", runOracle);
              });

              document.getElementById("oracle-insert-crlf")?.addEventListener("click", () => {
                if (!wireEl) return;
                const s = wireEl.selectionStart;
                const e = wireEl.selectionEnd;
                const ins = document.getElementById("oracle-crlf-mode")?.checked ? "\\n" : "\\\\r\\\\n";
                wireEl.setRangeText(ins, s, e, "end");
                wireEl.focus();
                runOracle();
              });

              document.getElementById("oracle-append-blank")?.addEventListener("click", () => {
                if (!wireEl) return;
                const crlf = document.getElementById("oracle-crlf-mode")?.checked;
                if (crlf) {
                  if (!wireEl.value.endsWith("\\n\\n")) {
                    wireEl.value += wireEl.value.endsWith("\\n") ? "\\n" : "\\n\\n";
                  }
                } else if (!wireEl.value.endsWith("\\\\r\\\\n\\\\r\\\\n")) {
                  wireEl.value += "\\\\r\\\\n\\\\r\\\\n";
                }
                wireEl.focus();
                runOracle();
              });

              document.getElementById("oracle-toggle-hex")?.addEventListener("click", (e) => {
                const dump = document.getElementById("oracle-hex-dump");
                if (!dump) return;
                dump.hidden = !dump.hidden;
                e.currentTarget.classList.toggle("is-active", !dump.hidden);
                e.currentTarget.setAttribute("aria-pressed", String(!dump.hidden));
                if (!dump.hidden) renderHexDump(oracleLastBytes, oracleLastVerdict?.head_length ?? null);
              });

              const staticFooter = document.getElementById("oracle-static-footer");
              if (staticFooter) {
                staticFooter.innerHTML = `Pre-computed Lean 4 verdicts for ${ORACLE_PRESETS.length} scenarios and ${RULE_ORDER.length} rule probes. Run <code>bundle exec script/serve-spec-viewer</code> locally to evaluate custom wire bytes live.`;
              }

              // Load first curated preset by default
              if (ORACLE_PRESETS.length > 0) {
                const first = ORACLE_PRESETS[0];
                loadWireIntoOracle(first.input_hex, first.respond, `preset:${first.id}`, first.description);
              }

              // Probe local live Lean 4 oracle server if served over HTTP
              if (window.location.protocol === "http:" || window.location.protocol === "https:") {
                fetch("/api/oracle/health", { cache: "no-store" })
                  .then((r) => r.ok ? r.json() : null)
                  .then((info) => {
                    if (info && info.status === "ok") {
                      oracleLive = true;
                      const panelEl = document.getElementById("panel-oracle");
                      const tabOracle = document.getElementById("tab-oracle");
                      const statusEl = document.getElementById("oracle-engine-status");
                      panelEl?.classList.remove("is-static");
                      panelEl?.classList.add("is-live");
                      if (tabOracle) tabOracle.textContent = "Live Oracle";
                      if (statusEl) {
                        statusEl.textContent = "Local oracle";
                        statusEl.title = `Connected to ${info.engine} (protocol ${info.protocol})`;
                        statusEl.hidden = false;
                      }
                      document.querySelectorAll(".try-oracle-btn").forEach((btn) => {
                        btn.textContent = "Try in Oracle";
                      });
                      runOracle();
                    }
                  })
                  .catch(() => {});
              }
            }

            initOracleExplorer();

            // Initial selection: URL hash or first rule
            if (!applyHash(true)) {
              switchDoc(activeDoc, false);
              if (RULE_ORDER.length > 0) selectRule(RULE_ORDER[0], null, false);
            }
          </script>
        </body>
        </html>
      HTML
    end

    def write(out_path = File.join(@root, DEFAULT_OUT_REL))
      data = build_data
      html = render_html(data)
      FileUtils.mkdir_p(File.dirname(out_path))
      File.write(out_path, html)
      data
    end

    private

    def with_oracle
      if @oracle
        yield @oracle
      else
        oracle = RackProof::Oracle.new
        begin
          yield oracle
        ensure
          oracle.close
        end
      end
    end

    def build_oracle_presets(oracle)
      ORACLE_PRESETS.map do |preset|
        raw_input = preset.fetch(:input).b
        resp_cfg = preset[:respond]
        respond = resp_cfg ? RackProof::Response.new(status: resp_cfg["status"] || 200, body: resp_cfg["body"]) : nil
        verdict = oracle.judge(raw_input, respond: respond)
        {
          id: preset.fetch(:id),
          label: preset.fetch(:label),
          description: preset.fetch(:description),
          input_hex: RackProof::Bytes.hex(raw_input),
          respond: resp_cfg,
          verdict_kind: verdict.kind.to_s,
          verdict_raw: compact_verdict_raw(verdict.raw)
        }.compact
      end
    end

    def compact_verdict_raw(raw)
      return nil unless raw.is_a?(Hash)

      out = {}
      %w[
        verdict requirement detail response statuses reason head_length consumed
        body body_requirement invoke_requirement response_requirement http_keys_requirement
        close_on_eof announce_close after request env absent
      ].each do |k|
        out[k] = raw[k] if raw.key?(k) && !raw[k].nil?
      end
      if raw["response"].is_a?(Hash)
        r = raw["response"]
        out["response"] = {
          "status" => r["status"],
          "content" => r["content"],
          "content_requirement" => r["content_requirement"],
          "headers_requirement" => r["headers_requirement"],
          "no_interim" => r["no_interim"],
          "announce_close" => r["announce_close"],
          "forbidden" => r["forbidden"]
        }.compact
      end
      if raw["alternatives"].is_a?(Array)
        out["alternatives"] = raw["alternatives"].map { |a| compact_verdict_raw(a) }
      end
      if raw["outcome"].is_a?(Hash)
        out["outcome"] = compact_verdict_raw(raw["outcome"])
      end
      if raw["continuations"].is_a?(Array) && !raw["continuations"].empty?
        out["continuations"] = raw["continuations"].map do |c|
          { "offset" => c["offset"], "next" => compact_verdict_raw(c["next"]) }
        end
      end
      out
    end

    def summarize_verdict(verdict)
      leaves = verdict.leaves
      return "Incomplete request (wait, error, or close)" if leaves.all?(&:incomplete?)

      parts = leaves.map { |l| summarize_leaf(l) }.uniq
      parts.join("; or ")
    end

    def summarize_leaf(leaf)
      case leaf.kind
      when :accept
        env = leaf.env.each_with_object({}) { |e, h| h[e.key] = e }
        method = env["REQUEST_METHOD"]&.values&.first
        path = env["PATH_INFO"]&.values&.first
        query = env["QUERY_STRING"]&.values&.first
        target = if path
                   query && !query.empty? ? "#{path}?#{query}" : path
                 end
        req_desc = [method, target].compact.join(" ")
        notes = []
        notes << req_desc unless req_desc.empty?
        notes << "body #{leaf.body.bytesize}B" unless leaf.body.empty?
        notes << "no response body" if leaf.expected_response.content == :none
        notes << "close connection" if leaf.after&.kind == :close
        notes.empty? ? "Deliver to app" : "Deliver to app (#{notes.join(", ")})"
      when :reject
        resp =
          case leaf.response
          when "status-400" then "400"
          when "statuses" then leaf.statuses.join(" or ")
          when "client-error" then "4xx"
          when "error-or-close" then "4xx/5xx or close"
          when "any-response" then "server response (not delivered)"
          else leaf.response.to_s
          end
        suffix =
          case leaf.after&.kind
          when :close then ", close connection"
          when :stop then ", stop reading"
          else ""
          end
        "Reject with #{resp}#{suffix}"
      when :incomplete
        "Incomplete (wait, error, or close)"
      else
        leaf.kind.to_s
      end
    end

    # Load all Varar step registries that define RULES in an isolated anonymous
    # module so calling this never pollutes top-level `steps` or $LOADED_FEATURES.
    def load_rules
      spec_rules_path = File.join(@root, "test/varar/spec_rules.rb")
      require spec_rules_path

      rules = {}
      step_files = Dir.glob(File.join(@root, "test/varar/*.steps.rb")).sort
      step_files.each do |path|
        source = File.read(path, encoding: "UTF-8")
        next unless source.match?(/\bRULES\s*=/)

        sandbox = Module.new do
          def self.steps(*, &); end
          def self.require_relative(*); end
        end
        sandbox.module_eval(source, path)
        sandbox.constants(false).each do |const_name|
          mod = sandbox.const_get(const_name)
          next unless mod.is_a?(Module) && mod.const_defined?(:RULES, false)

          mod::RULES.each do |k, v|
            rules[k] = v if v.is_a?(SpecRules::Rule)
          end
        end
      end
      rules
    end

    def load_documents
      manifest = RackProof::DocSources.load_manifest(@root)
      entries = manifest.fetch("documents").map do |entry|
        path = entry.fetch("path")
        category = entry.fetch("category")
        source = entry.fetch("source")
        title = entry.fetch("title")
        doc_metadata(path: path, title: title, category: category, source: source)
      end

      security_full = File.join(@root, SECURITY_DOC_REL)
      if File.exist?(security_full)
        entries << doc_metadata(
          path: SECURITY_DOC_REL,
          title: "Rack Proof Security Policy",
          category: "security",
          source: { "type" => "policy" }
        )
      end

      sort_documents(entries)
    end

    def doc_metadata(path:, title:, category:, source:)
      rel = path.delete_prefix("docs/")
      doc_id = rel.sub(/\.md\z/, "").downcase.gsub(/[^a-z0-9]+/, "-")

      group_id, group_title, group_sub, short_title, section_key =
        if category == "security"
          ["security", "Security Policy", "Provisional", "Security Policy", [0]]
        elsif source["type"] == "gem"
          ["rack-spec", "Rack Specification", "Rack #{source["version"]}", "Rack #{source["version"]} Spec", [0]]
        elsif source["type"] == "rfc"
          rfc = source.fetch("rfc").to_i
          section = source["section"]
          if section
            short = title.sub(/\ARFC\s+\d+\s+/, "").sub(/\s+—\s+/, " ")
            ["rfc-#{rfc}", "RFC #{rfc}", RFC_LABELS[rfc] || "", short, section_sort_key(section.to_s)]
          else
            label = RFC_LABELS[rfc] || title.sub(/\ARFC\s+\d+\s+—\s+/, "")
            ["rfc-#{rfc}", "RFC #{rfc}", label, "RFC #{rfc} — #{label}", [0]]
          end
        else
          [category, category.capitalize, "", title, [0]]
        end

      {
        id: doc_id,
        path: path,
        title: title,
        short_title: short_title,
        category: category,
        source: source,
        source_url: source["url"],
        group_id: group_id,
        group_title: group_title,
        group_sub: group_sub,
        section_key: section_key
      }
    end

    def section_sort_key(section)
      section.split(".").map do |part|
        if part.match?(/\A\d+\z/)
          [0, part.to_i, ""]
        else
          [1, 0, part]
        end
      end
    end

    def sort_documents(entries)
      entries.sort_by do |d|
        group_rank =
          if d[:group_id] == "rack-spec"
            [0, 0]
          elsif d[:category] == "rack" && d[:source]["type"] == "rfc"
            [1, d[:source]["rfc"].to_i]
          elsif d[:category] == "http" && d[:source]["type"] == "rfc"
            rfc = d[:source]["rfc"].to_i
            pref = PREFERRED_HTTP_RFC_ORDER.index(rfc)
            pref ? [2, pref] : [3, rfc]
          elsif d[:category] == "security"
            [4, 0]
          else
            [5, 0]
          end
        [group_rank, d[:section_key], d[:path]]
      end
    end

    def group_documents(docs)
      groups = []
      by_id = {}
      docs.each do |d|
        group = by_id[d[:group_id]]
        unless group
          group = {
            id: d[:group_id],
            title: d[:group_title],
            sub: d[:group_sub],
            docs: [],
            rule_count: 0
          }
          by_id[d[:group_id]] = group
          groups << group
        end
        group[:docs] << d
        group[:rule_count] += d[:rule_count]
      end
      groups
    end

    def extract_lean_declarations(names)
      target_set = names.each_with_object({}) { |n, h| h[n] = true }
      files = Dir.glob(File.join(@root, "formal/RackProof/**/*.lean")).sort
      found = {}

      files.each do |path|
        rel = path.delete_prefix("#{@root}/")
        lines = File.readlines(path, chomp: true, encoding: "UTF-8")
        namespace = []

        lines.each_with_index do |line, idx|
          if line =~ /\Anamespace\s+([A-Za-z0-9_.]+)/
            namespace.concat(Regexp.last_match(1).split("."))
          elsif line =~ /\Aend\s+([A-Za-z0-9_.]+)/
            parts = Regexp.last_match(1).split(".")
            namespace.pop(parts.size) if namespace.last(parts.size) == parts
          end

          next unless line =~ /\A(?:(?:private|protected|partial|noncomputable)\s+)*(def|theorem|lemma|abbrev|structure|inductive)\s+([A-Za-z0-9_'.?!]+)/

          kind = Regexp.last_match(1)
          short = Regexp.last_match(2)
          full = (namespace + [short]).join(".")
          next unless target_set[full]

          start_idx = idx
          if idx.positive? && lines[idx - 1].strip.end_with?("-/")
            j = idx - 1
            j -= 1 while j.positive? && !lines[j].lstrip.start_with?("/--", "/-")
            start_idx = j if lines[j].lstrip.start_with?("/--")
          end

          end_idx = idx
          limit = [lines.length - 1, idx + 55].min
          ((idx + 1)..limit).each do |k|
            l = lines[k]
            if k > idx + 1 && l =~ /\A(?:\/--|\/-!|(?:(?:private|protected|partial|noncomputable)\s+)*(?:def|theorem|lemma|structure|inductive|abbrev)\s|end\s|namespace\s|#)/
              break
            end

            end_idx = k
          end
          end_idx -= 1 while end_idx > idx && lines[end_idx].strip.empty?

          snippet_lines = lines[start_idx..end_idx]
          truncated = end_idx == limit && end_idx + 1 < lines.length && !lines[end_idx + 1].strip.empty?
          snippet = snippet_lines.join("\n")
          snippet += "\n  -- … (see full declaration in #{rel})" if truncated

          found[full] = {
            name: full,
            kind: %w[theorem lemma].include?(kind) ? "theorem" : "definition",
            file: rel,
            start_line: start_idx + 1,
            end_line: end_idx + 1,
            url: "#{@repo_url}/blob/#{@ref}/#{rel}#L#{start_idx + 1}-L#{end_idx + 1}",
            code: snippet
          }
        end
      end

      found
    end

    def load_conformance_reports(scenario_meta = {})
      return { servers: [], by_server: {}, unanimous: [] } unless Dir.exist?(@reports_dir)

      by_server = {}
      Dir.glob(File.join(@reports_dir, "*.json")).sort.each do |path|
        data = JSON.parse(File.read(path, encoding: "UTF-8"))
        summary = data.is_a?(Hash) && data["summary"].is_a?(Hash) ? data["summary"] : data
        next unless summary.is_a?(Hash) && summary["server"]

        server = summary["server"].to_s
        samples = extract_failure_samples(data, scenario_meta)
        by_server[server] = {
          scope: summary["scope"],
          scenarios: summary["scenarios"],
          violated: summary["violated"] || {},
          recommended: summary["recommended"] || {},
          samples: samples,
          failing_scenarios: Report.failing_scenarios_by_requirement(data),
          recommendation_scenarios: Report.recommendation_scenarios_by_requirement(data),
          unsupported_scenarios: Report.unsupported_scenarios(data)
        }
      rescue JSON::ParserError
        next
      end

      servers = by_server.keys.sort_by do |s|
        pref = PREFERRED_SERVER_ORDER.index(s)
        [pref ? 0 : 1, pref || 0, s]
      end
      scopes = servers.map { |s| by_server[s][:scope] }
      unsupported_maps = servers.map { |s| by_server[s][:unsupported_scenarios] }
      categories = servers.each_with_object({}) do |s, map|
        by_server[s][:violated].each { |id, info| map[id] ||= info["category"] }
      end
      unanimous = (Report.unanimous_requirements(servers.map { |s| by_server[s][:failing_scenarios] },
                                                 scopes: scopes, unsupported_scenarios: unsupported_maps,
                                                 categories: categories) +
                   Report.unanimous_requirements(servers.map { |s| by_server[s][:recommendation_scenarios] },
                                                 scopes: scopes, unsupported_scenarios: unsupported_maps,
                                                 categories: categories)).uniq.sort

      { servers: servers, by_server: by_server, unanimous: unanimous }
    end

    def load_curated_scenarios
      list = []
      Dir.glob(File.join(@root, "scenarios/**/*.json")).sort.each do |path|
        rel = path.delete_prefix("#{@root}/")
        line_by_id = {}
        File.readlines(path, chomp: true, encoding: "UTF-8").each_with_index do |line, idx|
          line_by_id[Regexp.last_match(1)] ||= idx + 1 if line =~ /"id"\s*:\s*"([^"]+)"/
        end

        data = JSON.parse(File.read(path, encoding: "UTF-8"))
        (data["scenarios"] || []).each do |sc|
          next unless sc.is_a?(Hash) && sc["id"]

          id = sc["id"].to_s
          raw_input =
            if sc["input_hex"]
              RackProof::Bytes.unhex(sc["input_hex"])
            elsif sc["input"]
              sc["input"].b
            end
          line_no = line_by_id[id]
          list << {
            id: id,
            url: line_no ? "#{@repo_url}/blob/#{@ref}/#{rel}#L#{line_no}" : "#{@repo_url}/blob/#{@ref}/#{rel}",
            description: sc["description"],
            raw_input: raw_input,
            skip_judge: sc["connections"].to_i > 1 || sc["respond"] || sc["client_abort"] || sc["streaming"]
          }
        end
      rescue JSON::ParserError, ArgumentError
        next
      end
      list
    end

    def index_boundary_examples(oracle, curated, rules)
      by_req = Hash.new { |h, k| h[k] = [] }
      rule_inputs = rules.transform_values { |r| format_wire(r.input) }

      curated.each do |sc|
        next if sc[:skip_judge] || sc[:raw_input].nil? || sc[:raw_input].bytesize > 1024

        verdict = oracle.judge(sc[:raw_input])
        req_ids = extract_verdict_req_ids(verdict)
        next if req_ids.empty?

        formatted_input = truncate_sample(format_wire(sc[:raw_input]), 400)
        summary = summarize_verdict(verdict)

        req_ids.each do |req_id|
          next unless rules.key?(req_id)
          next if formatted_input == rule_inputs[req_id]

          bucket = by_req[req_id]
          next if bucket.size >= 3
          next if bucket.any? { |e| e[:id] == sc[:id] }

          bucket << {
            id: sc[:id],
            url: sc[:url],
            description: sc[:description],
            input: formatted_input,
            verdict: summary,
            kind: verdict.kind.to_s
          }.compact
        end
      end

      by_req
    end

    def extract_verdict_req_ids(verdict)
      ids = []
      verdict.flatten.each do |v|
        ids << v.requirement if v.requirement
        ids << v.invoke_requirement if v.accept? && v.invoke_requirement
        ids << v.response_requirement if v.accept? && v.response_requirement
        ids << v.body_requirement if v.accept? && v.body_requirement
        ids << v.http_keys_requirement if v.accept? && v.http_keys_requirement
        if v.accept?
          v.env.each { |e| ids << e.requirement if e.requirement }
          v.facts.each { |e| ids << e.requirement if e.requirement }
        end
      end
      ids.compact.uniq
    end

    def extract_failure_samples(data, scenario_meta)
      return {} unless data.is_a?(Hash) && data["failures"].is_a?(Array)

      candidates = Hash.new { |h, k| h[k] = {} }
      data["failures"].each do |failure|
        next unless failure.is_a?(Hash) && failure["findings"].is_a?(Array)

        scenario_id = failure["scenario"].to_s
        conns = failure["connections"].to_i
        raw_wire = decode_failure_wire(failure["input_hex"])
        meta = scenario_meta[scenario_id] || {}

        failure["findings"].each do |finding|
          next unless finding.is_a?(Hash)

          req_id = finding["requirement"]
          next if req_id.nil? || candidates[req_id].key?(scenario_id)

          candidates[req_id][scenario_id] = {
            sort_key: [conns > 1 ? 1 : 0, meta[:url] ? 0 : 1, (raw_wire || "").length, scenario_id],
            entry: {
              scenario: scenario_id,
              scenario_url: meta[:url],
              description: meta[:description],
              connections: conns > 1 ? conns : nil,
              input: truncate_sample(raw_wire, 1200),
              message: truncate_sample(finding["message"], 220),
              expected: truncate_sample(finding["expected"], 220),
              observed: truncate_sample(finding["observed"], 220),
              reproduce: failure["reproduce"]
            }.compact
          }
        end
      end

      candidates.transform_values do |by_scenario|
        by_scenario.values.sort_by { |c| c[:sort_key] }.first(5).map { |c| c[:entry] }
      end
    end

    def decode_failure_wire(hex)
      return nil if hex.nil? || hex.to_s.empty?

      format_wire(RackProof::Bytes.unhex(hex.to_s))
    rescue ArgumentError
      nil
    end

    def truncate_sample(str, max)
      return nil if str.nil? || str.to_s.empty?

      s = str.to_s
      s.length > max ? "#{s[0, max - 1]}…" : s
    end

    def slugify(text)
      text.gsub(/`([^`]*)`/, '\1')
          .gsub(/\*\*([^*]*)\*\*/, '\1')
          .gsub(/\*([^*]*)\*/, '\1')
          .strip.downcase.gsub(/[^a-z0-9_ -]/, "").tr(" ", "-")
    end

    def render_inline_md(text, allow_links: true)
      out = CGI.escapeHTML(text)
      if allow_links
        out = out.gsub(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/) do
          label = Regexp.last_match(1)
          url = Regexp.last_match(2)
          %(<a href="#{url}" target="_blank" rel="noopener">#{label}</a>)
        end
      end
      out = out.gsub(/\*\*([^*]+)\*\*/) { "<strong>#{Regexp.last_match(1)}</strong>" }
      out.gsub(/`([^`]+)`/) { "<code>#{Regexp.last_match(1)}</code>" }
    end

    def annotate_paragraph(text, sentence_to_rules, oracle_reqs, matched_tracker, anchor = nil)
      return render_inline_md(text) if sentence_to_rules.empty?

      matches = []
      sentence_to_rules.each do |sentence, rule_ids|
        pos = 0
        while (idx = text.index(sentence, pos))
          matches << [idx, idx + sentence.length, sentence, rule_ids]
          pos = idx + sentence.length
        end
      end

      return render_inline_md(text) if matches.empty?

      matches.sort_by! { |s, e, _, _| [s, -(e - s)] }
      filtered = []
      last_end = 0
      matches.each do |m|
        next if m[0] < last_end

        filtered << m
        last_end = m[1]
      end

      buf = +""
      cursor = 0
      filtered.each do |s, e, sentence, rule_ids|
        buf << render_inline_md(text[cursor...s]) if s > cursor
        matched_tracker[sentence] = true
        matched_tracker[[anchor, sentence]] = true if anchor
        levels = rule_ids.map { |id| oracle_reqs[id]&.level || :must }.uniq
        level_cls = levels.include?(:must) ? "level-must" : "level-should"
        ids_attr = CGI.escapeHTML(rule_ids.join(","))
        title_attr = CGI.escapeHTML(rule_ids.join(", "))
        buf << %(<button type="button" class="spec-sentence #{level_cls}" data-rules="#{ids_attr}" title="#{title_attr}">#{render_inline_md(sentence, allow_links: false)}</button>)
        cursor = e
      end
      buf << render_inline_md(text[cursor..]) if cursor < text.length
      buf
    end

    def annotate_code_block(code_text, sentence_to_rules, oracle_reqs, matched_tracker, anchor = nil)
      return CGI.escapeHTML(code_text) if sentence_to_rules.empty?

      matches = []
      sentence_to_rules.each do |snippet, rule_ids|
        pos = 0
        while (idx = code_text.index(snippet, pos))
          matches << [idx, idx + snippet.length, snippet, rule_ids]
          pos = idx + snippet.length
        end
      end

      return CGI.escapeHTML(code_text) if matches.empty?

      matches.sort_by! { |s, e, _, _| [s, -(e - s)] }
      filtered = []
      last_end = 0
      matches.each do |m|
        next if m[0] < last_end

        filtered << m
        last_end = m[1]
      end

      buf = +""
      cursor = 0
      filtered.each do |s, e, snippet, rule_ids|
        buf << CGI.escapeHTML(code_text[cursor...s]) if s > cursor
        matched_tracker[snippet] = true
        matched_tracker[[anchor, snippet]] = true if anchor
        levels = rule_ids.map { |id| oracle_reqs[id]&.level || :must }.uniq
        level_cls = levels.include?(:must) ? "level-must" : "level-should"
        ids_attr = CGI.escapeHTML(rule_ids.join(","))
        title_attr = CGI.escapeHTML(rule_ids.join(", "))
        buf << %(<button type="button" class="spec-sentence spec-code-sentence #{level_cls}" data-rules="#{ids_attr}" title="#{title_attr}">#{CGI.escapeHTML(snippet)}</button>)
        cursor = e
      end
      buf << CGI.escapeHTML(code_text[cursor..]) if cursor < code_text.length
      buf
    end

    SectionNode = Struct.new(:level, :title, :anchor, :full_anchor, :body_lines, :scope_entry, :children, keyword_init: true) do
      def out_of_scope? = scope_entry&.out_of_scope? || false
      def unmodeled? = scope_entry&.unmodeled? || false
      def partial? = scope_entry&.partial? || false
      def in_scope? = !out_of_scope? && !unmodeled? && !partial?
      def rationale = scope_entry&.rationale.to_s
      def subtree_out_of_scope? = out_of_scope? && children.all?(&:subtree_out_of_scope?)
    end

    def build_section_tree(doc_id, md, scope_map)
      spans = ScopeManifest.parse_document_sections(md)
      nodes = spans.map do |span|
        slice = md[span.start_char...span.end_char]
        lines = slice.lines(chomp: true)
        body_lines = span.level.positive? ? lines.drop(1) : lines
        SectionNode.new(
          level: span.level,
          title: span.title,
          anchor: span.anchor,
          full_anchor: "#{doc_id}--#{span.anchor}",
          body_lines: body_lines,
          scope_entry: scope_map[span.anchor],
          children: []
        )
      end

      roots = []
      stack = []
      nodes.each do |node|
        stack.pop while !stack.empty? && stack.last.level >= node.level
        if stack.empty?
          roots << node
        else
          stack.last.children << node
        end
        stack << node
      end
      [roots, nodes]
    end

    def render_markdown_doc(doc_id, md, bindings_by_anchor, oracle_reqs, scope_map = {})
      roots, all_nodes = build_section_tree(doc_id, md, scope_map)
      toc = []
      matched_tracker = {}

      # Map each section anchor to the sentences/code snippets of rules targeting
      # that section, plus any cross-section sentences for in-scope sections only.
      sentences_by_anchor = Hash.new { |h, k| h[k] = Hash.new { |h2, k2| h2[k2] = [] } }
      cross_section_sentences = Hash.new { |h, k| h[k] = [] }
      text_by_anchor = all_nodes.each_with_object({}) { |n, h| h[n.anchor] = n.body_lines.join("\n") }

      (bindings_by_anchor || {}).each do |anchor, pairs|
        target_text = text_by_anchor[anchor] || ""
        pairs.each do |rule_id, sentence|
          if target_text.include?(sentence)
            sentences_by_anchor[anchor][sentence] << rule_id
          else
            cross_section_sentences[sentence] << rule_id
          end
        end
      end

      html = +""
      roots.each do |root|
        render_section_node(root, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                            inside_collapsed: false, parent_reason: nil)
      end

      scope_counts = {
        in_scope: all_nodes.count(&:in_scope?),
        partial: all_nodes.count(&:partial?),
        unmodeled: all_nodes.count(&:unmodeled?),
        out_of_scope: all_nodes.count(&:out_of_scope?)
      }
      [html, toc, matched_tracker, scope_counts]
    end

    def render_section_node(node, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                            inside_collapsed:, parent_reason:)
      if node.level.positive?
        toc << {
          level: node.level,
          title: node.title.gsub("`", ""),
          anchor: node.full_anchor,
          code: node.title.include?("`"),
          partial: node.partial?,
          unmodeled: node.unmodeled?,
          out_of_scope: node.out_of_scope?,
          reason: (node.out_of_scope? || node.unmodeled? || node.partial?) ? node.rationale : nil
        }
      end

      sentence_map =
        if node.out_of_scope?
          {}
        else
          combined = Hash.new { |h, k| h[k] = [] }
          sentences_by_anchor[node.anchor].each { |s, ids| combined[s].concat(ids) }
          cross_section_sentences.each { |s, ids| combined[s].concat(ids) }
          combined.transform_values(&:uniq)
        end

      body_html = render_markdown_lines(node.body_lines, sentence_map, oracle_reqs, matched_tracker, node.anchor)

      # Document title (H1): always render heading visibly, collapsing only its
      # own out-of-scope header/intro block if non-empty.
      if node.level == 1
        html << %(<h1 id="#{node.full_anchor}">#{render_inline_md(node.title)}</h1>\n)
        if !body_html.empty?
          if node.out_of_scope?
            reason_html = render_inline_md(node.rationale)
            html << %(<details class="scope-out scope-out-intro" data-scope="out-of-scope">\n)
            html << %(<summary class="scope-out-summary"><span class="scope-caret" aria-hidden="true">&#9656;</span><span class="scope-badge">Out of scope</span><span class="scope-reason">#{reason_html}</span></summary>\n)
            html << %(<div class="scope-out-body">\n#{body_html}</div>\n</details>\n)
          else
            html << body_html
          end
        end
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        return
      end

      # Inside an already-collapsed out-of-scope ancestor: render verbatim so
      # expanding the parent reveals the whole subtree without extra clicks.
      if inside_collapsed
        if node.level.positive?
          html << %(<h#{node.level} id="#{node.full_anchor}">#{render_inline_md(node.title)}</h#{node.level}>\n)
          if node.out_of_scope? && !node.rationale.empty? && node.rationale != parent_reason
            html << %(<p class="scope-child-reason">Out of scope: #{render_inline_md(node.rationale)}</p>\n)
          end
        end
        html << body_html
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: true, parent_reason: node.rationale.empty? ? parent_reason : node.rationale)
        end
        return
      end

      # Whole subtree is out of scope -> single collapsed <details> with rationale.
      if node.subtree_out_of_scope?
        reason_html = render_inline_md(node.rationale)
        html << %(<details class="scope-out" data-scope="out-of-scope" data-anchor="#{CGI.escapeHTML(node.full_anchor)}">\n)
        html << %(<summary class="scope-out-summary scope-l#{node.level}" id="#{node.full_anchor}">)
        html << %(<span class="scope-caret" aria-hidden="true">&#9656;</span>)
        html << %(<span class="scope-heading">#{render_inline_md(node.title)}</span>)
        html << %(<span class="scope-badge">Out of scope</span>)
        html << %(<span class="scope-reason">#{reason_html}</span>) unless reason_html.empty?
        html << %(</summary>\n<div class="scope-out-body">\n)
        html << body_html
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: true, parent_reason: node.rationale)
        end
        html << %(</div>\n</details>\n)
        return
      end

      # Parent section itself is out of scope, while one or more children are in scope:
      # keep the heading for structure, collapse the parent's own intro body if any.
      if node.out_of_scope?
        html << %(<h#{node.level} id="#{node.full_anchor}">#{render_inline_md(node.title)}</h#{node.level}>\n) if node.level.positive?
        unless body_html.empty?
          reason_html = render_inline_md(node.rationale)
          html << %(<details class="scope-out scope-out-intro" data-scope="out-of-scope">\n)
          html << %(<summary class="scope-out-summary"><span class="scope-caret" aria-hidden="true">&#9656;</span><span class="scope-badge">Out of scope</span><span class="scope-reason">#{reason_html}</span></summary>\n)
          html << %(<div class="scope-out-body">\n#{body_html}</div>\n</details>\n)
        end
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        return
      end

      # Unmodeled section (in scope, not yet formalized — expanded with amber banner).
      if node.unmodeled?
        html << %(<section class="scope-unmodeled" data-scope="unmodeled">\n)
        html << %(<h#{node.level} id="#{node.full_anchor}">#{render_inline_md(node.title)}</h#{node.level}>\n) if node.level.positive?
        html << %(<div class="scope-unmodeled-banner"><span class="scope-unmodeled-badge">Unmodeled</span><span>#{render_inline_md(node.rationale)}</span></div>\n)
        html << body_html
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        html << %(</section>\n)
        return
      end

      # Partially modeled section (in scope with wired rules, plus explicit open gap).
      if node.partial?
        html << %(<section class="scope-partial" data-scope="partial">\n)
        html << %(<h#{node.level} id="#{node.full_anchor}">#{render_inline_md(node.title)}</h#{node.level}>\n) if node.level.positive?
        html << %(<div class="scope-partial-banner"><span class="scope-partial-badge">Partial</span><span>#{render_inline_md(node.rationale)}</span></div>\n)
        html << body_html
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        html << %(</section>\n)
        return
      end

      # In-scope section (expanded by default).
      html << %(<section class="scope-in" data-scope="in-scope">\n)
      html << %(<h#{node.level} id="#{node.full_anchor}">#{render_inline_md(node.title)}</h#{node.level}>\n) if node.level.positive?
      html << body_html
      node.children.each do |child|
        render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                            inside_collapsed: false, parent_reason: nil)
      end
      html << %(</section>\n)
    end

    def render_markdown_lines(lines, sentence_to_rules, oracle_reqs, matched_tracker, anchor = nil)
      html = +""
      in_ul = false
      in_nested_ul = false
      in_ol = false
      in_blockquote = false
      in_code = false
      code_buf = []
      code_lang = ""

      close_blocks = lambda do
        if in_nested_ul
          html << "</ul></li>\n"
          in_nested_ul = false
        end
        if in_ul
          html << "</ul>\n"
          in_ul = false
        end
        if in_ol
          html << "</ol>\n"
          in_ol = false
        end
        if in_blockquote
          html << "</blockquote>\n"
          in_blockquote = false
        end
      end

      lines.each do |line|
        if in_code
          if line.start_with?("```")
            rendered_code = annotate_code_block(code_buf.join("\n"), sentence_to_rules, oracle_reqs, matched_tracker, anchor)
            html << %(<pre class="spec-code"><code class="lang-#{CGI.escapeHTML(code_lang)}">#{rendered_code}</code></pre>\n)
            in_code = false
            code_buf = []
          else
            code_buf << line
          end
          next
        end

        if line =~ /\A```(\S*)/
          close_blocks.call
          in_code = true
          code_lang = Regexp.last_match(1)
          code_buf = []
          next
        end

        if line.strip.empty?
          close_blocks.call
          next
        end

        if line =~ /\A  [*-]\s+(.*)\z/
          item_text = Regexp.last_match(1)
          if in_ol || in_blockquote
            close_blocks.call
          end
          unless in_ul
            html << "<ul>\n"
            in_ul = true
          end
          unless in_nested_ul
            if html.end_with?("</li>\n")
              html.sub!(/<\/li>\n\z/, "\n<ul class=\"nested\">\n")
            else
              html << "<li><ul class=\"nested\">\n"
            end
            in_nested_ul = true
          end
          html << "<li>#{annotate_paragraph(item_text, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</li>\n"
          next
        end

        if line =~ /\A[*-]\s+(.*)\z/
          item_text = Regexp.last_match(1)
          if in_ol || in_blockquote
            close_blocks.call
          end
          if in_nested_ul
            html << "</ul></li>\n"
            in_nested_ul = false
          end
          unless in_ul
            html << "<ul>\n"
            in_ul = true
          end
          html << "<li>#{annotate_paragraph(item_text, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</li>\n"
          next
        end

        if line =~ /\A\s*\d+\.\s+(.*)\z/
          item_text = Regexp.last_match(1)
          if in_ul || in_blockquote
            close_blocks.call
          end
          unless in_ol
            html << "<ol>\n"
            in_ol = true
          end
          html << "<li>#{annotate_paragraph(item_text, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</li>\n"
          next
        end

        if line =~ /\A>\s?(.*)\z/
          quote_text = Regexp.last_match(1)
          if in_ul || in_ol
            close_blocks.call
          end
          unless in_blockquote
            html << "<blockquote>\n"
            in_blockquote = true
          end
          html << "<p>#{annotate_paragraph(quote_text, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</p>\n"
          next
        end

        close_blocks.call
        html << "<p>#{annotate_paragraph(line, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</p>\n"
      end

      close_blocks.call
      html
    end

    def render_nav_doc_button(doc, first_doc_id, title: nil, sub: nil)
      active = doc[:id] == first_doc_id ? " is-active" : ""
      label_title = title || doc[:short_title]
      sub_html = sub && !sub.empty? ? %(<span class="nav-doc-sub">#{CGI.escapeHTML(sub)}</span>) : ""
      count_html = doc[:rule_count].positive? ? %(<span class="nav-count">#{doc[:rule_count]}</span>) : ""
      <<~ITEM.chomp
        <button type="button" class="nav-doc-btn#{active}" data-doc="#{CGI.escapeHTML(doc[:id])}" title="#{CGI.escapeHTML(doc[:title])}">
          <span class="nav-doc-label"><span class="nav-doc-title">#{CGI.escapeHTML(label_title)}</span>#{sub_html}</span>
          #{count_html}
        </button>
      ITEM
    end

    def render_nav_entry(group, first_doc_id)
      if group[:docs].length == 1
        d = group[:docs].first
        title = group[:id] == "rack-spec" ? "Rack #{d[:source]["version"]}" : group[:title]
        sub = group[:id] == "rack-spec" ? "" : group[:sub]
        return render_nav_doc_button(d, first_doc_id, title: title, sub: sub)
      end

      is_open = group[:docs].any? { |d| d[:id] == first_doc_id }
      open_attr = is_open ? " open" : ""
      sub_html = group[:sub].empty? ? "" : %(<span class="nav-group-sub">#{CGI.escapeHTML(group[:sub])}</span>)
      items_html = group[:docs].map { |d| render_nav_doc_button(d, first_doc_id) }.join("\n")

      <<~GROUP.chomp
        <details class="nav-group" data-group="#{CGI.escapeHTML(group[:id])}"#{open_attr}>
          <summary class="nav-group-summary">
            <span class="nav-group-title"><span class="nav-caret">&#9656;</span>#{CGI.escapeHTML(group[:title])} #{sub_html}</span>
            <span class="nav-count">#{group[:rule_count]}</span>
          </summary>
          <div class="nav-group-list">
            #{items_html}
          </div>
        </details>
      GROUP
    end

    def render_nav_groups(groups, first_doc_id)
      sections = [
        ["Rack", groups.select { |g| g[:docs].first[:category] == "rack" }],
        ["HTTP", groups.select { |g| g[:docs].first[:category] == "http" }],
        ["Security policy", groups.select { |g| g[:docs].first[:category] == "security" }]
      ]

      sections.filter_map do |heading, sec_groups|
        next if sec_groups.empty?

        primary, reference =
          if heading == "HTTP"
            sec_groups.partition { |g| g[:rule_count].positive? }
          else
            [sec_groups, []]
          end

        items = primary.map { |g| render_nav_entry(g, first_doc_id) }

        if reference.length > 1
          ref_open = reference.any? { |g| g[:docs].any? { |d| d[:id] == first_doc_id } } ? " open" : ""
          ref_items = reference.map { |g| render_nav_entry(g, first_doc_id) }.join("\n")
          items << <<~REF.chomp
            <details class="nav-group" data-group="http-reference"#{ref_open}>
              <summary class="nav-group-summary">
                <span class="nav-group-title"><span class="nav-caret">&#9656;</span>Reference RFCs</span>
                <span class="nav-count">#{reference.length}</span>
              </summary>
              <div class="nav-group-list">
                #{ref_items}
              </div>
            </details>
          REF
        else
          reference.each { |g| items << render_nav_entry(g, first_doc_id) }
        end

        <<~SEC.chomp
          <div class="nav-section">
            <div class="nav-section-heading">#{CGI.escapeHTML(heading)}</div>
            #{items.join("\n")}
          </div>
        SEC
      end.join("\n")
    end

    def render_toc_panels(docs, first_doc_id)
      docs.map do |d|
        hidden = d[:id] == first_doc_id ? "" : " hidden"
        items = d[:toc].map do |t|
          scope_cls =
            if t[:out_of_scope]
              " is-out-of-scope"
            elsif t[:unmodeled]
              " is-unmodeled"
            elsif t[:partial]
              " is-partial"
            else
              ""
            end
          cls = "toc-link toc-l#{t[:level]}#{t[:code] ? " is-code" : ""}#{scope_cls}"
          title_attr =
            if t[:out_of_scope] && t[:reason]
              %( title="Out of scope: #{CGI.escapeHTML(t[:reason])}")
            elsif t[:unmodeled] && t[:reason]
              %( title="Unmodeled: #{CGI.escapeHTML(t[:reason])}")
            elsif t[:partial] && t[:reason]
              %( title="Partial: #{CGI.escapeHTML(t[:reason])}")
            else
              ""
            end
          %(<a class="#{cls}" href="##{CGI.escapeHTML(t[:anchor])}"#{title_attr}>#{CGI.escapeHTML(t[:title])}</a>)
        end.join("\n")
        %(<nav class="toc-panel" data-doc-panel="#{CGI.escapeHTML(d[:id])}"#{hidden}>\n#{items}\n</nav>)
      end.join("\n")
    end

    def render_doc_panels(docs, first_doc_id)
      docs.map do |d|
        hidden = d[:id] == first_doc_id ? "" : " hidden"
        source_link =
          if d[:source_url]
            %(<a class="doc-meta-link" href="#{CGI.escapeHTML(d[:source_url])}" target="_blank" rel="noopener">Upstream source</a>)
          else
            ""
          end

        meta_parts = []
        meta_parts << "#{d[:rule_count]} requirement#{"s" unless d[:rule_count] == 1}" if d[:rule_count].positive?
        if d[:out_of_scope_sections].to_i.positive? || d[:unmodeled_sections].to_i.positive? || d[:partial_sections].to_i.positive?
          scope_bits = ["#{d[:in_scope_sections]} in-scope"]
          if d[:partial_sections].to_i.positive?
            scope_bits << %(<span class="doc-meta-partial">#{d[:partial_sections]} partial</span>)
          end
          if d[:unmodeled_sections].to_i.positive?
            scope_bits << %(<span class="doc-meta-unmodeled">#{d[:unmodeled_sections]} unmodeled</span>)
          end
          scope_bits << "#{d[:out_of_scope_sections]} out-of-scope"
          meta_parts << "#{scope_bits.join(", ")} sections"
        end
        meta_parts << source_link unless source_link.empty?
        meta_bar =
          if meta_parts.empty?
            ""
          else
            %(<div class="doc-meta-bar">#{meta_parts.map { |p| "<span>#{p}</span>" }.join}</div>)
          end

        body_with_meta =
          if !meta_bar.empty? && d[:html].include?("</h1>\n")
            d[:html].sub("</h1>\n", "</h1>\n#{meta_bar}\n")
          elsif !meta_bar.empty?
            "#{meta_bar}\n#{d[:html]}"
          else
            d[:html]
          end

        %(<article class="spec-doc" data-doc-panel="#{CGI.escapeHTML(d[:id])}"#{hidden}>\n#{body_with_meta}\n</article>)
      end.join("\n")
    end

    def format_wire(str)
      str.b.bytes.map do |b|
        case b
        when 0x0d then "\\r"
        when 0x0a then "\\n\n"
        when 0x09 then "\\t"
        when 0x20..0x7e then b.chr
        else format("\\x%02x", b)
        end
      end.join.chomp
    end

    def safe_json_for_script(obj)
      JSON.generate(obj).gsub("</", "<\\/").gsub("\u2028", "\\u2028").gsub("\u2029", "\\u2029")
    end
  end
end
