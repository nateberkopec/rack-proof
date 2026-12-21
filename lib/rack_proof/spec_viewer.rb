# frozen_string_literal: true

require "cgi"
require "fileutils"
require "json"
require "time"

module RackProof
  # Builds and exports the structured dataset (tmp/site/data/*.json) powering
  # the Rack Proof web workbench SPA (Results, Specification, and Oracle).
  class SpecViewer
    REPO_URL = "https://github.com/nateberkopec/rack-proof"
    DEFAULT_SITE_DIR_REL = "tmp/site"
    DEFAULT_REPORTS_REL = "tmp/reports"
    SECURITY_DOC_REL = "docs/security.md"
    PREFERRED_SERVER_ORDER = %w[puma falcon pitchfork raptor nginx go hyper node verilith].freeze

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


    # Export the static JSON dataset consumed by the Preact SPA into <site_dir>/data/.
    def write_data(site_dir = File.join(@root, DEFAULT_SITE_DIR_REL), data: nil, commit: nil, generated_at: nil)
      data ||= build_data
      data_dir = File.join(site_dir, "data")
      docs_dir = File.join(data_dir, "docs")
      FileUtils.rm_rf(data_dir)
      FileUtils.mkdir_p(docs_dir)

      docs = data[:documents]
      groups = data[:groups]
      rules = data[:rules]
      conformance = data[:conformance]
      timestamp = generated_at || Time.now.utc.iso8601

      manifest = {
        repo_url: @repo_url,
        ref: @ref,
        rack_proof_version: RackProof::VERSION,
        generated_at: timestamp,
        stats: {
          document_count: data[:stats][:document_count],
          rule_count: data[:stats][:rule_count],
          must_count: data[:stats][:must_count],
          should_count: data[:stats][:should_count],
          partial_section_count: data[:stats][:partial_section_count],
          unmodeled_section_count: data[:stats][:unmodeled_section_count],
          open_gap_count: data[:stats][:open_gap_count],
          interpretation_count: data[:stats][:interpretation_count],
          server_count: data[:stats][:server_count]
        },
        groups: groups.map do |g|
          {
            id: g[:id],
            title: g[:title],
            sub: g[:sub],
            category: g[:docs].first[:category],
            rule_count: g[:rule_count],
            docs: g[:docs].map do |d|
              {
                id: d[:id],
                path: d[:path],
                title: d[:title],
                short_title: d[:short_title],
                category: d[:category],
                rack_version: d[:source]["version"],
                source_url: d[:source_url],
                group_id: d[:group_id],
                group_title: d[:group_title],
                rule_count: d[:rule_count],
                must_count: d[:must_count],
                should_count: d[:should_count],
                in_scope_sections: d[:in_scope_sections],
                partial_sections: d[:partial_sections],
                unmodeled_sections: d[:unmodeled_sections],
                out_of_scope_sections: d[:out_of_scope_sections],
                has_toc: d[:toc].length > 1
              }
            end
          }
        end,
        rule_order: rules.keys,
        servers: conformance[:servers],
        server_totals: conformance[:servers].each_with_object({}) do |s, h|
          total = conformance[:by_server].dig(s, :scenarios)
          h[s] = total if total
        end
      }
      File.write(File.join(data_dir, "manifest.json"), JSON.generate(manifest))

      rules_out = rules.transform_values { |r| r.reject { |k, _| k == :verdict_raw } }
      File.write(File.join(data_dir, "rules.json"), JSON.generate(rules_out))

      oracle_out = {
        presets: data[:oracle_presets] || [],
        rule_verdicts: rules.each_with_object({}) do |(id, r), h|
          h[id] = r[:verdict_raw] if r[:verdict_raw]
        end
      }
      File.write(File.join(data_dir, "oracle.json"), JSON.generate(oracle_out))

      seeds = conformance[:servers].map { |s| conformance[:by_server].dig(s, :seed) }.compact.uniq
      conformance_out = {
        rack_proof_version: RackProof::VERSION,
        commit: commit || (@ref == "main" ? nil : @ref),
        generated_at: timestamp,
        seed: seeds.size == 1 ? seeds.first : nil,
        unanimous: conformance[:unanimous] || [],
        interpretations: data[:interpretations] || {},
        servers: conformance[:servers].map do |server|
          srv = conformance[:by_server].fetch(server)
          {
            server: server,
            version: srv[:version],
            scope: srv[:scope],
            scenarios: srv[:scenarios],
            passed: srv[:passed],
            failed: srv[:failed],
            unsupported: srv[:unsupported],
            requirements: srv[:requirements],
            violated: srv[:violated],
            recommended: srv[:recommended]
          }
        end
      }
      File.write(File.join(data_dir, "conformance.json"), JSON.generate(conformance_out))

      docs.each do |d|
        gaps = {}
        d[:toc].each do |t|
          next unless t[:unmodeled] || t[:partial]

          gaps[t[:anchor]] = {
            kind: t[:unmodeled] ? "unmodeled" : "partial",
            title: t[:title],
            reason: t[:reason].to_s
          }
        end
        doc_payload = {
          id: d[:id],
          path: d[:path],
          title: d[:title],
          short_title: d[:short_title],
          source_url: d[:source_url],
          rule_count: d[:rule_count],
          in_scope_sections: d[:in_scope_sections],
          partial_sections: d[:partial_sections],
          unmodeled_sections: d[:unmodeled_sections],
          out_of_scope_sections: d[:out_of_scope_sections],
          toc: d[:toc],
          gaps: gaps,
          html: d[:html]
        }
        File.write(File.join(docs_dir, "#{d[:id]}.json"), JSON.generate(doc_payload))
      end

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
          version: summary["server_version"],
          scope: summary["scope"],
          seed: data["seed"],
          scenarios: summary["scenarios"],
          passed: summary["passed"],
          failed: summary["failed"],
          unsupported: summary["unsupported"],
          requirements: summary["requirements"],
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
            input_hex: RackProof::Bytes.hex(sc[:raw_input]),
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
        html << render_heading(1, node)
        if !body_html.empty?
          if node.out_of_scope?
            reason_html = render_inline_md(node.rationale)
            html << %(<details class="scope-out scope-out-intro" data-scope="out-of-scope" data-anchor="#{CGI.escapeHTML("#{node.full_anchor}--intro")}">\n)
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
          html << render_heading(node.level, node)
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
        html << render_heading(node.level, node) if node.level.positive?
        unless body_html.empty?
          reason_html = render_inline_md(node.rationale)
          html << %(<details class="scope-out scope-out-intro" data-scope="out-of-scope" data-anchor="#{CGI.escapeHTML("#{node.full_anchor}--intro")}">\n)
          html << %(<summary class="scope-out-summary"><span class="scope-caret" aria-hidden="true">&#9656;</span><span class="scope-badge">Out of scope</span><span class="scope-reason">#{reason_html}</span></summary>\n)
          html << %(<div class="scope-out-body">\n#{body_html}</div>\n</details>\n)
        end
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        return
      end

      # Unmodeled section (in scope, not yet formalized — quiet inline link next to heading).
      if node.unmodeled?
        html << %(<section class="scope-unmodeled" data-scope="unmodeled">\n)
        html << render_heading(node.level, node, gap: :unmodeled) if node.level.positive?
        html << body_html
        node.children.each do |child|
          render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                              inside_collapsed: false, parent_reason: nil)
        end
        html << %(</section>\n)
        return
      end

      # Partially modeled section (in scope with wired rules, plus quiet inline link next to heading).
      if node.partial?
        html << %(<section class="scope-partial" data-scope="partial">\n)
        html << render_heading(node.level, node, gap: :partial) if node.level.positive?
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
      html << render_heading(node.level, node) if node.level.positive?
      html << body_html
      node.children.each do |child|
        render_section_node(child, html, toc, sentences_by_anchor, cross_section_sentences, oracle_reqs, matched_tracker,
                            inside_collapsed: false, parent_reason: nil)
      end
      html << %(</section>\n)
    end

    def render_heading(level, node, gap: nil)
      anchor = CGI.escapeHTML(node.full_anchor)
      title_html = render_inline_md(node.title)
      gap_html =
        case gap
        when :unmodeled
          %(<button type="button" class="scope-gap-link" data-gap="#{anchor}">not modeled</button>)
        when :partial
          %(<button type="button" class="scope-gap-link" data-gap="#{anchor}">partially modeled</button>)
        else
          ""
        end
      %(<h#{level} id="#{anchor}">#{title_html}<a class="heading-anchor" href="##{anchor}" data-section="#{anchor}" aria-label="Permalink">#</a>#{gap_html}</h#{level}>\n)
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
      table_rows = []

      flush_table = lambda do
        next if table_rows.empty?

        rows = table_rows.dup
        table_rows.clear
        header = rows.first
        body = rows.drop(1)
        if body.first && body.first.all? { |c| c.match?(/\A:?-{3,}:?\z/) }
          body = body.drop(1)
        end
        html << "<table>\n<thead><tr>"
        header.each do |cell|
          html << "<th>#{annotate_paragraph(cell, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</th>"
        end
        html << "</tr></thead>\n<tbody>\n"
        body.each do |row|
          html << "<tr>"
          row.each do |cell|
            html << "<td>#{annotate_paragraph(cell, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</td>"
          end
          html << "</tr>\n"
        end
        html << "</tbody>\n</table>\n"
      end

      close_blocks = lambda do
        flush_table.call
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

        stripped = line.strip
        if stripped == "<dl>" || stripped == "</dl>" || stripped == "<dd>" || stripped == "</dd>"
          close_blocks.call
          html << "#{stripped}\n"
          next
        end

        if (m = stripped.match(/\A<dt>(.*)<\/dt>\z/))
          close_blocks.call
          term_raw = CGI.unescapeHTML(m[1])
          html << "<dt>#{annotate_paragraph(term_raw, sentence_to_rules, oracle_reqs, matched_tracker, anchor)}</dt>\n"
          next
        end

        if stripped.start_with?("|") && stripped.end_with?("|") && stripped.length > 1
          if in_ul || in_ol || in_blockquote
            close_blocks.call
          end
          cells = ScopeManifest.split_table_row(stripped)
          table_rows << cells
          next
        end

        flush_table.call unless table_rows.empty?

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

  end
end
