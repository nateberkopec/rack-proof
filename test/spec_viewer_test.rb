# frozen_string_literal: true

require "json"
require "net/http"
require "tmpdir"
require_relative "test_helper"

class SpecViewerTest < Minitest::Test
  include RackProofTest

  def viewer(reports_dir: nil)
    RackProof::SpecViewer.new(oracle: oracle, reports_dir: reports_dir)
  end

  def test_covers_all_oracle_requirements_and_documents
    data = viewer.build_data
    stats = data[:stats]

    expected_docs = RackProof::DocSources.load_manifest(RackProof::ROOT).fetch("documents").size + 1
    assert_equal expected_docs, stats[:document_count], "must include all manifest docs plus docs/security.md"

    expected_req_ids = oracle.requirements.keys.sort
    assert_equal expected_req_ids, data[:rules].keys.sort, "must cover 100% of Lean oracle requirements"
    assert_equal expected_req_ids.size, stats[:rule_count]

    data[:rules].each do |id, rule|
      refute_nil rule[:doc_id], "#{id} must resolve to a document"
      refute_empty rule[:text], "#{id} must include plain-English oracle text"
      refute_empty rule[:sentences], "#{id} must bind at least one verbatim sentence"
      refute_empty rule[:lean], "#{id} must reference at least one Lean symbol"
      refute_empty rule[:verdict].to_s, "#{id} must include an oracle verdict summary"
      assert_kind_of Array, rule[:examples], "#{id} must include an examples array"
    end
    refute_empty data[:rules].values.flat_map { |r| r[:examples] }, "curated scenarios must populate boundary examples"
  end

  def test_highlights_100_percent_of_bound_sentences
    data = viewer.build_data
    stats = data[:stats]

    assert_operator stats[:bound_sentence_count], :>, 0
    assert_empty stats[:unmatched_sentences],
                 "every bound sentence must match and highlight in place: #{stats[:unmatched_sentences].inspect}"
    assert_empty stats[:anchor_mismatches],
                 "every bound sentence/ABNF must match inside its declared #anchor: #{stats[:anchor_mismatches].inspect}"

    # Verify every single rule ID appears in at least one rendered spec-sentence button.
    highlighted_ids = {}
    data[:documents].each do |doc|
      doc[:html].scan(/data-rules="([^"]+)"/).flatten.each do |attr|
        attr.split(",").each { |id| highlighted_ids[id] = true }
      end
    end

    missing = data[:rules].keys - highlighted_ids.keys
    assert_empty missing, "every requirement must have a highlighted sentence button in HTML"
  end

  def test_extracts_100_percent_of_referenced_lean_symbols
    data = viewer.build_data
    stats = data[:stats]

    assert_operator stats[:lean_symbol_count], :>, 0
    assert_empty stats[:missing_lean_symbols],
                 "every referenced Lean symbol must be extracted from formal/RackProof/: #{stats[:missing_lean_symbols].inspect}"

    data[:lean_declarations].each do |name, decl|
      assert decl[:file].start_with?("formal/RackProof/"), "#{name} file must be under formal/RackProof/"
      assert File.exist?(File.join(RackProof::ROOT, decl[:file])), "#{name} file must exist: #{decl[:file]}"
      assert_operator decl[:start_line], :>=, 1
      assert_operator decl[:end_line], :>=, decl[:start_line]
      assert_includes decl[:url], "#L#{decl[:start_line]}-L#{decl[:end_line]}"
      refute_empty decl[:code]
    end
  end

  def test_groups_documents_across_rack_http_and_security
    data = viewer.build_data
    group_ids = data[:groups].map { |g| g[:id] }

    assert_includes group_ids, "rack-spec"
    assert_includes group_ids, "rfc-3875"
    assert_includes group_ids, "rfc-9110"
    assert_includes group_ids, "rfc-9112"
    assert_includes group_ids, "rfc-1945"
    assert_includes group_ids, "rfc-6265"
    assert_includes group_ids, "rfc-6455"
    assert_includes group_ids, "rfc-6585"
    assert_includes group_ids, "rfc-9931"
    assert_includes group_ids, "security"
  end

  def test_conformance_overlay_loads_reports_when_present
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "puma.json"), JSON.pretty_generate(
        "summary" => {
          "server" => "puma",
          "violated" => {
            "HTTP-HOST-DUPLICATE" => { "count" => 4, "category" => "http" }
          },
          "recommended" => {
            "HTTP-LEADING-EMPTY-LINE" => 2
          }
        },
        "failures" => [
          {
            "scenario" => "http11/content-length-trailing-comma",
            "input_hex" => RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            "reproduce" => "bundle exec rack-proof run --server puma --input-hex 00",
            "findings" => [
              {
                "requirement" => "HTTP-HOST-DUPLICATE",
                "message" => "expected 400",
                "expected" => "400",
                "observed" => "200"
              }
            ]
          }
        ]
      ))
      File.write(File.join(dir, "falcon.json"), JSON.pretty_generate(
        "summary" => {
          "server" => "falcon",
          "violated" => {
            "RACK-ENV-PATH-INFO" => { "count" => 1, "category" => "rack" }
          },
          "recommended" => {}
        }
      ))

      v = viewer(reports_dir: dir)
      data = v.build_data
      assert_equal %w[puma falcon], data[:conformance][:servers]
      assert_equal 2, data[:stats][:server_count]

      dup_conf = data[:rules].fetch("HTTP-HOST-DUPLICATE").fetch(:conformance)
      assert_equal "fail", dup_conf["puma"][:status]
      assert_equal 4, dup_conf["puma"][:count]
      assert_equal "http11/content-length-trailing-comma", dup_conf["puma"].dig(:sample, :scenario)
      assert_match %r{scenarios/http11/fields\.json#L\d+\z}, dup_conf["puma"].dig(:sample, :scenario_url)
      assert_includes dup_conf["puma"].dig(:sample, :input), "Host: b\\r\\n"
      assert_equal "expected 400", dup_conf["puma"].dig(:sample, :message)
      assert_equal({ status: "pass", count: 0 }, dup_conf["falcon"])

      rec_conf = data[:rules].fetch("HTTP-LEADING-EMPTY-LINE").fetch(:conformance)
      assert_equal({ status: "warn", count: 2 }, rec_conf["puma"])
      assert_equal({ status: "pass", count: 0 }, rec_conf["falcon"])

      Dir.mktmpdir do |site_dir|
        v.write_data(site_dir, data: data)
        manifest = JSON.parse(File.read(File.join(site_dir, "data/manifest.json")))
        conformance = JSON.parse(File.read(File.join(site_dir, "data/conformance.json")))
        assert_equal %w[puma falcon], manifest["servers"]
        assert_equal %w[puma falcon], conformance["servers"].map { |s| s["server"] }
      end
    end
  end

  def test_write_data_emits_split_json_dataset
    Dir.mktmpdir do |dir|
      site_dir = File.join(dir, "site")
      empty_reports = File.join(dir, "no-reports")

      data = viewer(reports_dir: empty_reports).write_data(site_dir)
      assert_equal 0, data[:stats][:server_count]

      manifest = JSON.parse(File.read(File.join(site_dir, "data/manifest.json")))
      rules = JSON.parse(File.read(File.join(site_dir, "data/rules.json")))
      oracle_data = JSON.parse(File.read(File.join(site_dir, "data/oracle.json")))
      conformance = JSON.parse(File.read(File.join(site_dir, "data/conformance.json")))

      assert_equal data[:stats][:rule_count], manifest["rule_order"].size
      assert_equal data[:stats][:document_count], manifest["stats"]["document_count"]
      assert rules.key?("HTTP-HOST-DUPLICATE")
      assert rules.key?("RACK-ENV-PATH-INFO")
      assert rules.key?("SEC-OBS-FOLD")
      refute rules["HTTP-HOST-DUPLICATE"].key?("verdict_raw"), "rules.json must omit raw oracle verdict trees"
      assert_equal "reject", oracle_data.dig("rule_verdicts", "HTTP-HOST-DUPLICATE", "verdict")
      refute_empty oracle_data["presets"]
      assert_equal [], conformance["servers"]

      # Every document has its own lazy-loadable JSON chunk with rendered HTML and TOC
      data[:documents].each do |doc|
        doc_file = File.join(site_dir, "data/docs/#{doc[:id]}.json")
        assert File.exist?(doc_file), "missing per-doc JSON: #{doc_file}"
        parsed = JSON.parse(File.read(doc_file))
        assert_equal doc[:id], parsed["id"]
        refute_empty parsed["html"]
      end
    end
  end

  def test_unanimous_fail_requires_shared_failing_scenario
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "puma.json"), JSON.generate(
        summary: {
          server: "puma", scenarios: 10,
          violated: {
            "RACK-ENV-HTTP-FIELDS" => { count: 1, category: "rack" },
            "RACK-APP-INVOKED-ONCE" => { count: 1, category: "rack" }
          },
          recommended: {}
        },
        failures: [
          { scenario: "rack/repeated-cookie", findings: [{ requirement: "RACK-ENV-HTTP-FIELDS" }] },
          { scenario: "puma/only", findings: [{ requirement: "RACK-APP-INVOKED-ONCE" }] }
        ]
      ))
      File.write(File.join(dir, "falcon.json"), JSON.generate(
        summary: {
          server: "falcon", scenarios: 10,
          violated: {
            "RACK-ENV-HTTP-FIELDS" => { count: 1, category: "rack" },
            "RACK-APP-INVOKED-ONCE" => { count: 1, category: "rack" }
          },
          recommended: {}
        },
        failures: [
          { scenario: "rack/repeated-cookie", findings: [{ requirement: "RACK-ENV-HTTP-FIELDS" }] },
          { scenario: "falcon/only", findings: [{ requirement: "RACK-APP-INVOKED-ONCE" }] }
        ]
      ))

      data = viewer(reports_dir: dir).build_data
      assert_equal true, data[:rules].fetch("RACK-ENV-HTTP-FIELDS")[:unanimous_fail]
      assert_equal false, data[:rules].fetch("RACK-APP-INVOKED-ONCE")[:unanimous_fail]
    end
  end

  def test_unanimous_fail_includes_shared_recommendation_scenarios
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "puma.json"), JSON.generate(
        summary: {
          server: "puma", scenarios: 10,
          violated: {},
          recommended: { "HTTP-TARGET-USERINFO" => 1, "HTTP-RESPONSE-VERSION" => 1 }
        },
        failures: [],
        recommendation_scenarios: {
          "HTTP-TARGET-USERINFO" => ["targets/userinfo"],
          "HTTP-RESPONSE-VERSION" => ["http10/a"]
        }
      ))
      File.write(File.join(dir, "falcon.json"), JSON.generate(
        summary: {
          server: "falcon", scenarios: 10,
          violated: {},
          recommended: { "HTTP-TARGET-USERINFO" => 1, "HTTP-RESPONSE-VERSION" => 1 }
        },
        failures: [],
        recommendation_scenarios: {
          "HTTP-TARGET-USERINFO" => ["targets/userinfo"],
          "HTTP-RESPONSE-VERSION" => ["http10/b"]
        }
      ))

      data = viewer(reports_dir: dir).build_data
      assert_equal true, data[:rules].fetch("HTTP-TARGET-USERINFO")[:unanimous_fail]
      assert_equal false, data[:rules].fetch("HTTP-RESPONSE-VERSION")[:unanimous_fail]
    end
  end

  def test_unanimous_fail_scopes_to_applicable_servers
    Dir.mktmpdir do |dir|
      %w[puma falcon].each do |srv|
        File.write(File.join(dir, "#{srv}.json"), JSON.generate(
          summary: {
            server: srv, scenarios: 10,
            violated: {
              "RACK-ENV-HTTP-FIELDS" => { count: 1, category: "rack" },
              "SEC-BODY-ERROR-NOT-COMPLETED" => { count: 1, category: "security" },
              "HTTP-HOST-INVALID" => { count: 1, category: "http" }
            },
            recommended: {}
          },
          failures: [
            { scenario: "rack/repeated-cookie", findings: [{ requirement: "RACK-ENV-HTTP-FIELDS" }] },
            { scenario: "rack/body-call-raises", findings: [{ requirement: "SEC-BODY-ERROR-NOT-COMPLETED" }] },
            { scenario: "http11/host-ipv6-two-elisions", findings: [{ requirement: "HTTP-HOST-INVALID" }] }
          ],
          unsupported_scenarios: []
        ))
      end
      File.write(File.join(dir, "node.json"), JSON.generate(
        summary: {
          server: "node", scope: "http", scenarios: 10,
          violated: {}, recommended: {}
        },
        failures: [],
        unsupported_scenarios: ["rack/body-call-raises"]
      ))

      data = viewer(reports_dir: dir).build_data
      assert_equal true, data[:rules].fetch("RACK-ENV-HTTP-FIELDS")[:unanimous_fail]
      assert_equal true, data[:rules].fetch("SEC-BODY-ERROR-NOT-COMPLETED")[:unanimous_fail]
      assert_equal false, data[:rules].fetch("HTTP-HOST-INVALID")[:unanimous_fail]
    end
  end

  def test_out_of_scope_sections_are_collapsed_with_rationale_and_contain_no_rule_highlights
    data = viewer.build_data
    rfc9110 = data[:documents].find { |d| d[:path] == "docs/http/rfc9110.md" }
    rfc9112 = data[:documents].find { |d| d[:path] == "docs/http/rfc9112.md" }
    rack_spec = data[:documents].find { |d| d[:path] == "docs/rack/SPEC.md" }

    refute_nil rfc9110
    refute_nil rfc9112
    refute_nil rack_spec

    # Out-of-scope sections must be collapsed by default (no `open` attribute)
    # and show their rationale from docs/scope.md.
    refute_match(/<details class="scope-out[^"]*"[^>]*\bopen\b/, rfc9110[:html])
    refute_match(/<details class="scope-out[^"]*"[^>]*\bopen\b/, rfc9112[:html])

    assert_match(%r{<details class="scope-out" data-scope="out-of-scope" data-anchor="http-rfc9110--121-proactive-negotiation">},
                 rfc9110[:html])
    assert_includes rfc9110[:html], "Application-owned content negotiation semantics"

    assert_match(%r{<details class="scope-out" data-scope="out-of-scope" data-anchor="http-rfc9112--97-tls-connection-initiation">},
                 rfc9112[:html])
    assert_includes rfc9112[:html], "TLS/HTTPS connection initiation and closure"

    assert_match(%r{<details class="scope-out" data-scope="out-of-scope" data-anchor="rack-spec--thanks">},
                 rack_spec[:html])
    assert_includes rack_spec[:html], "Informative acknowledgements"

    # Unmodeled and partial sections in docs/scope.md are tracked explicitly as first-class open gaps.
    scope_summary = RackProof::ScopeManifest.verify_all(RackProof::ROOT)
    assert_equal scope_summary[:unmodeled_sections], data[:documents].sum { |d| d[:unmodeled_sections].to_i }
    assert_equal scope_summary[:unmodeled_sections], data[:stats][:unmodeled_section_count]
    assert_operator data[:stats][:unmodeled_section_count], :>, 0
    assert_equal scope_summary[:partial_sections], data[:stats][:partial_section_count]
    assert_equal scope_summary[:open_gaps].size, data[:stats][:open_gap_count]
    assert_operator data[:stats][:partial_section_count], :>, 0
    assert_equal scope_summary[:documents].fetch("docs/http/rfc9112.md")[:partial_sections], rfc9112[:partial_sections]
    assert_operator rfc9112[:partial_sections], :>, 0

    assert_includes rfc9112[:html], '<section class="scope-partial" data-scope="partial">'
    assert_includes rfc9112[:html], 'class="scope-gap-link"'
    assert_includes rfc9112[:html], ">partially modeled</button>"
    assert rfc9112[:toc].any? { |t| t[:partial] }

    # Verify SpecViewer renders definition lists (<dl>/<dt>/<dd>) and GFM tables cleanly.
    rfc1945 = data[:documents].find { |d| d[:path] == "docs/http/rfc1945.md" }
    refute_nil rfc1945
    assert_includes rfc1945[:html], "<dl>\n<dt>&quot;literal&quot;</dt>"
    assert_includes rfc1945[:html], "<dt>*rule</dt>"
    assert_includes rfc1945[:html], "<dt>[rule]</dt>"
    assert_includes rfc1945[:html], "<dt>N rule</dt>"
    assert_includes rfc1945[:html], "<dt>#rule</dt>"

    assert_includes rfc9110[:html], "<table>\n<thead><tr>"
    assert_includes rfc9110[:html], '<pre class="spec-code"><code class="lang-http-message">'

    # Verify SpecViewer still renders unmodeled banners, badges, and TOC classes when an unmodeled entry is present.
    synthetic_entry = RackProof::ScopeManifest::ScopeEntry.new(
      section: "7.2. Host and :authority", scope: "unmodeled", requirements: [],
      rationale: "Synthetic unmodeled check", raw_requirements: "—"
    )
    synthetic_viewer = viewer
    synthetic_html, synthetic_toc, _matched, synthetic_counts = synthetic_viewer.send(
      :render_markdown_doc,
      "http-rfc9110",
      "### 7.2. Host and :authority\n\nExample text.\n",
      {},
      oracle.requirements,
      { "72-host-and-authority" => synthetic_entry }
    )
    assert_includes synthetic_html, '<section class="scope-unmodeled" data-scope="unmodeled">'
    assert_includes synthetic_html, 'class="scope-gap-link"'
    assert_includes synthetic_html, ">not modeled</button>"
    assert_equal 1, synthetic_counts[:unmodeled]
    assert synthetic_toc.any? { |t| t[:unmodeled] }

    # No bound requirement sentence button may appear inside an out-of-scope <details>.
    data[:documents].each do |doc|
      doc[:html].scan(%r{<details class="scope-out"[^>]*>.*?</details>}m).each do |collapsed|
        refute_includes collapsed, 'class="spec-sentence',
                        "#{doc[:path]} must not highlight bound sentences inside collapsed out-of-scope sections"
      end
    end

    # Heading permalink anchors and intro out-of-scope anchors are present in rendered HTML.
    assert_includes rfc9112[:html], 'class="heading-anchor"'
    assert rfc9112[:toc].any? { |t| t[:out_of_scope] }
    assert rfc9112[:toc].any? { |t| t[:partial] }
  end

  def test_embeds_oracle_presets_structured_verdicts_and_verbatim_quotes
    data = viewer.build_data
    presets = data[:oracle_presets]
    refute_empty presets

    kinds = presets.map { |p| p[:verdict_kind] }.uniq
    assert_includes kinds, "accept"
    assert_includes kinds, "reject"
    assert_includes kinds, "choice"
    assert_includes kinds, "incomplete"

    presets.each do |preset|
      refute_empty preset[:input_hex]
      assert_kind_of Hash, preset[:verdict_raw]
      assert_equal preset[:verdict_kind], preset[:verdict_raw]["verdict"]
    end

    dup_host = data[:rules].fetch("HTTP-HOST-DUPLICATE")
    refute_empty dup_host[:input_hex]
    refute_empty dup_host[:quotes]
    assert_equal "reject", dup_host.dig(:verdict_raw, "verdict")
  end

  def test_oracle_server_serves_spa_fallback_and_live_lean_verdicts
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "index.html"), "<!DOCTYPE html><title>Rack Proof SPA</title>")
      server = RackProof::OracleServer.new(site_dir: dir, host: "127.0.0.1", port: 0, oracle: oracle)
      server.start_background
      begin
        health_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/api/oracle/health"))
        assert_equal "200", health_res.code
        health = JSON.parse(health_res.body)
        assert_equal "ok", health["status"]
        assert_equal "rackproof-oracle", health["engine"]

        # Root and client-side SPA routes fall back to index.html
        %w[/ /results /spec/http-rfc9112 /oracle].each do |path|
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}#{path}"))
          assert_equal "200", res.code, "expected 200 for SPA path #{path}"
          assert_includes res.body, "<title>Rack Proof SPA</title>"
        end

        # Missing static/data assets still return 404
        missing_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/data/does-not-exist.json"))
        assert_equal "404", missing_res.code

        judge_uri = URI("http://127.0.0.1:#{server.port}/api/oracle/judge")
        req = Net::HTTP::Post.new(judge_uri, "Content-Type" => "application/json")
        req.body = JSON.generate(
          input_hex: RackProof::Bytes.hex("GET /hello?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        )
        res = Net::HTTP.start(judge_uri.host, judge_uri.port) { |http| http.request(req) }
        assert_equal "200", res.code
        verdict = JSON.parse(res.body)
        assert_equal "accept", verdict["verdict"]
        assert_equal 46, verdict["head_length"]
        assert verdict["env"].any? { |e| e["key"] == "PATH_INFO" }

        # Reject case with duplicate Host
        req.body = JSON.generate(
          input_hex: RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
        )
        res = Net::HTTP.start(judge_uri.host, judge_uri.port) { |http| http.request(req) }
        assert_equal "200", res.code
        verdict = JSON.parse(res.body)
        assert_equal "reject", verdict["verdict"]
        assert_equal "HTTP-HOST-DUPLICATE", verdict["requirement"]

        # Choice case with obs-fold
        req.body = JSON.generate(
          input_hex: RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n")
        )
        res = Net::HTTP.start(judge_uri.host, judge_uri.port) { |http| http.request(req) }
        assert_equal "200", res.code
        verdict = JSON.parse(res.body)
        assert_equal "choice", verdict["verdict"]
        assert_equal "HTTP-OBS-FOLD", verdict["requirement"]

        # Invalid hex returns 400
        req.body = JSON.generate(input_hex: "not-hex!")
        res = Net::HTTP.start(judge_uri.host, judge_uri.port) { |http| http.request(req) }
        assert_equal "400", res.code
        assert JSON.parse(res.body)["error"]
      ensure
        server.stop
      end
    end
  end

  def test_level4_interpretations_attached_to_rules
    data = viewer.build_data
    assert_operator data[:stats][:interpretation_count], :>=, 1
    assert_equal "ecosystem_divergence", data[:rules].dig("HTTP-DATE-ORIGIN", :interpretation, "kind")
    assert_nil data[:rules].dig("HTTP-HOST-DUPLICATE", :interpretation)
  end

  def test_rack_requirements_are_marked_na_for_http_only_servers
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "puma.json"), JSON.pretty_generate(
        "summary" => {
          "server" => "puma",
          "scenarios" => 10,
          "violated" => {
            "RACK-ENV-PATH-INFO" => { "count" => 1, "category" => "rack" }
          },
          "recommended" => {}
        }
      ))
      File.write(File.join(dir, "nginx.json"), JSON.pretty_generate(
        "summary" => {
          "server" => "nginx",
          "scope" => "http",
          "scenarios" => 10,
          "violated" => {
            "HTTP-HOST-DUPLICATE" => { "count" => 2, "category" => "http" }
          },
          "recommended" => {}
        }
      ))
      File.write(File.join(dir, "hyper.json"), JSON.pretty_generate(
        "summary" => {
          "server" => "hyper",
          "scope" => "http",
          "scenarios" => 10,
          "violated" => {},
          "recommended" => {}
        }
      ))

      v = viewer(reports_dir: dir)
      data = v.build_data

      rack_hash = data[:rules].fetch("RACK-ENV-HASH").fetch(:conformance)
      assert_equal({ status: "pass", count: 0 }, rack_hash["puma"])
      assert_equal({ status: "na", count: 0 }, rack_hash["nginx"])
      assert_equal({ status: "na", count: 0 }, rack_hash["hyper"])

      rack_path = data[:rules].fetch("RACK-ENV-PATH-INFO").fetch(:conformance)
      assert_equal "fail", rack_path["puma"][:status]
      assert_equal({ status: "na", count: 0 }, rack_path["nginx"])
      assert_equal({ status: "na", count: 0 }, rack_path["hyper"])

      http_dup = data[:rules].fetch("HTTP-HOST-DUPLICATE").fetch(:conformance)
      assert_equal({ status: "pass", count: 0 }, http_dup["puma"])
      assert_equal "fail", http_dup["nginx"][:status]
      assert_equal({ status: "pass", count: 0 }, http_dup["hyper"])

      sec_fold = data[:rules].fetch("SEC-OBS-FOLD").fetch(:conformance)
      assert_equal({ status: "pass", count: 0 }, sec_fold["nginx"])
      assert_equal({ status: "pass", count: 0 }, sec_fold["hyper"])
    end
  end
end
