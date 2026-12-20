# frozen_string_literal: true

require "json"
require "stringio"
require "tmpdir"
require_relative "test_helper"
require "rack_proof/cli"

class ReportTest < Minitest::Test
  include RackProofTest

  def sample_summaries
    [
      {
        "server" => "puma",
        "scenarios" => 100,
        "passed" => 90,
        "failed" => 8,
        "unsupported" => 2,
        "requirements" => {
          "total" => 100,
          "passed" => 98,
          "violated" => 2,
          "categories" => {
            "http" => { "total" => 60, "passed" => 59, "violated" => 1 },
            "rack" => { "total" => 30, "passed" => 30, "violated" => 0 },
            "security" => { "total" => 10, "passed" => 9, "violated" => 1 }
          }
        },
        "category_failures" => { "http" => 5, "rack" => 0, "security" => 3 },
        "violated" => {
          "HTTP-HOST-DUPLICATE" => { "count" => 5, "category" => "http" },
          "SEC-OBS-FOLD" => { "count" => 3, "category" => "security" }
        },
        "recommended" => { "HTTP-DATE-ORIGIN" => 2 }
      },
      {
        "server" => "falcon",
        "scenarios" => 100,
        "passed" => 96,
        "failed" => 2,
        "unsupported" => 2,
        "requirements" => {
          "total" => 100,
          "passed" => 99,
          "violated" => 1,
          "categories" => {
            "http" => { "total" => 60, "passed" => 60, "violated" => 0 },
            "rack" => { "total" => 30, "passed" => 29, "violated" => 1 },
            "security" => { "total" => 10, "passed" => 10, "violated" => 0 }
          }
        },
        "category_failures" => { "http" => 0, "rack" => 2, "security" => 0 },
        "violated" => {
          "RACK-ENV-PATH-INFO" => { "count" => 2, "category" => "rack" }
        },
        "recommended" => {}
      }
    ]
  end

  def sample_versions
    { "puma" => "8.1.4", "falcon" => "0.52.0" }
  end

  def test_comparison_json_structure
    raw = RackProof::Report.comparison_json(
      sample_summaries,
      versions: sample_versions,
      seed: 20_261_202,
      commit: "abc1234deadbeef",
      generated_at: "2026-12-05T22:00:00Z"
    )
    data = JSON.parse(raw)

    assert_equal RackProof::VERSION, data["rack_proof_version"]
    assert_equal "abc1234deadbeef", data["commit"]
    assert_equal "2026-12-05T22:00:00Z", data["generated_at"]
    assert_equal 20_261_202, data["seed"]

    assert_equal %w[puma falcon], data["servers"].map { |s| s["server"] }
    assert_equal "8.1.4", data["servers"].first["version"]
    assert_equal "0.52.0", data["servers"].last["version"]
    assert_equal 90, data["servers"].first["passed"]

    assert_equal(
      {
        "HTTP-HOST-DUPLICATE" => {
          "category" => "http",
          "doc_url" => "https://github.com/nateberkopec/rack-proof/blob/abc1234deadbeef/docs/http/rfc9112.md#32-request-target",
          "counts" => { "puma" => 5, "falcon" => 0 }
        },
        "RACK-ENV-PATH-INFO" => {
          "category" => "rack",
          "doc_url" => "https://github.com/nateberkopec/rack-proof/blob/abc1234deadbeef/docs/rack/SPEC.md#path_info",
          "counts" => { "puma" => 0, "falcon" => 2 }
        },
        "SEC-OBS-FOLD" => {
          "category" => "security",
          "doc_url" => "https://github.com/nateberkopec/rack-proof/blob/abc1234deadbeef/docs/security.md#sec-obs-fold",
          "counts" => { "puma" => 3, "falcon" => 0 }
        }
      },
      data["requirements"]
    )
    assert_equal(
      {
        "HTTP-DATE-ORIGIN" => {
          "doc_url" => "https://github.com/nateberkopec/rack-proof/blob/abc1234deadbeef/docs/http/rfc9110.md#661-date",
          "counts" => { "puma" => 2, "falcon" => 0 }
        }
      },
      data["recommendations"]
    )
  end

  def test_comparison_markdown_renders_recommendation_table_and_permalinks
    md = RackProof::Report.comparison(
      sample_summaries,
      versions: sample_versions,
      seed: 20_261_202,
      commit: "abc1234"
    )

    assert_includes md, "| Server | Version | Requirements | HTTP | Rack | Security policy | Scenarios | Unsupported |"
    assert_includes md, "| puma | 8.1.4 | 98 / 100 (98%) | **fail** (59/60) | pass (30/30) | **fail** (9/10) | 100 | 2 |"
    assert_includes md, "| falcon | 0.52.0 | 99 / 100 (99%) | pass (60/60) | **fail** (29/30) | pass (10/10) | 100 | 2 |"
    assert_includes md, "| [`HTTP-HOST-DUPLICATE`](https://github.com/nateberkopec/rack-proof/blob/abc1234/docs/http/rfc9112.md#32-request-target) | HTTP | 5 | 0 |"
    assert_includes md, "| Recommendation | puma | falcon |"
    assert_includes md, "| [`HTTP-DATE-ORIGIN`](https://github.com/nateberkopec/rack-proof/blob/abc1234/docs/http/rfc9110.md#661-date) | 2 | 0 |"
    refute_includes md, "- puma:"
  end

  def test_comparison_falls_back_when_requirements_totals_absent
    legacy = sample_summaries.map { |s| s.reject { |k, _| k == "requirements" } }
    md = RackProof::Report.comparison(legacy, versions: sample_versions, seed: 20_261_202)
    assert_includes md, "| puma | 8.1.4 | 2 violated | **fail** (1) | pass | **fail** (1) | 100 | 2 |"

    html = RackProof::Report.comparison_html(legacy, versions: sample_versions, seed: 20_261_202)
    assert_includes html, "2 violated"
    assert_includes html, '<span class="badge fail">fail (1)</span>'
    assert_includes html, '<span class="badge pass">pass</span>'
  end

  def test_report_summary_and_text_count_distinct_violated_requirements
    scenarios = Array.new(5) do |i|
      RackProof::Scenario.new(id: "s-#{i}", input: "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    end
    verdict = RackProof::Oracle::Verdict.from("verdict" => "accept")
    finding = RackProof::Finding.new(requirement: "RACK-ENV-RACK-PREFIX-RESERVED", message: "reserved", expected: "spec", observed: "rack.foo")
    results = scenarios.map do |s|
      RackProof::Result.new(scenario: s, verdict: verdict, status: :fail, failures: [finding], recommendations: [])
    end
    report = RackProof::Report.new(results: results, requirements: oracle.requirements, server: "puma")
    reqs = report.summary.fetch("requirements")

    assert_equal 1, reqs["violated"]
    assert_equal reqs["total"] - 1, reqs["passed"]
    assert_equal 1, reqs.dig("categories", "rack", "violated")
    assert_equal 0, reqs.dig("categories", "http", "violated")
    assert_equal 5, report.summary.dig("category_failures", "rack")

    text = report.to_text
    rack_total = reqs.dig("categories", "rack", "total")
    assert_includes text, "FAIL  #{rack_total - 1}/#{rack_total}  (1 violated across 5 failing scenarios)"
    assert_includes text, "Overall            FAIL  #{reqs["passed"]}/#{reqs["total"]}"
  end

  def test_requirement_url_covers_every_oracle_requirement_and_strips_dots_in_anchors
    oracle.requirements.each_key do |id|
      url = RackProof::Report.requirement_url(id, commit: "deadbeef")
      refute_nil url, "no doc permalink found for #{id}"
      assert url.start_with?("https://github.com/nateberkopec/rack-proof/blob/deadbeef/docs/"), url
    end

    assert_equal(
      "https://github.com/nateberkopec/rack-proof/blob/deadbeef/docs/http/rfc9112.md#61-transfer-encoding",
      RackProof::Report.requirement_url("HTTP-TRANSFER-ENCODING-IN-1.0", commit: "deadbeef")
    )
  end

  def test_comparison_html_renders_tables_links_and_escapes_html
    html = RackProof::Report.comparison_html(
      sample_summaries,
      versions: { "puma" => "8.1.4 <beta&1>", "falcon" => "0.52.0" },
      seed: 20_261_202,
      commit: "<script>alert(1)</script>",
      generated_at: "2026-12-05T22:00:00Z"
    )

    assert_includes html, "<!DOCTYPE html>"
    assert_includes html, '<nav class="site-nav" aria-label="Primary">'
    assert_includes html, '<a class="site-nav-link is-active" href="index.html" aria-current="page">Results</a>'
    assert_includes html, '<a class="site-nav-link" href="spec.html">Spec</a>'
    assert_includes html, '<a class="site-nav-link" href="oracle.html">Oracle</a>'
    assert_includes html, '<a href="RESULTS.md">RESULTS.md</a>'
    assert_includes html, '<a href="results.json">results.json</a>'
    assert_includes html, '<a href="reports/puma.json">puma.json</a>'
    assert_includes html, '<a href="reports/falcon.json">falcon.json</a>'
    assert_includes html, '<th class="num">Requirements</th>'
    assert_includes html, "<strong>98 / 100</strong>"
    assert_includes html, '<span class="badge fail" title="1 of 60 HTTP requirements violated">59 / 60</span>'
    assert_includes html, '<span class="badge pass">30 / 30</span>'
    assert_includes html, '<tr id="req-HTTP-HOST-DUPLICATE">'
    assert_includes html, '<a href="spec.html#HTTP-HOST-DUPLICATE"><code>HTTP-HOST-DUPLICATE</code></a>'
    assert_includes html, '<a href="spec.html#RACK-ENV-PATH-INFO"><code>RACK-ENV-PATH-INFO</code></a>'
    assert_includes html, '<a href="spec.html#SEC-OBS-FOLD"><code>SEC-OBS-FOLD</code></a>'
    assert_includes html, "Recommendations not followed"
    assert_includes html, "<th>Recommendation</th>"
    assert_includes html, '<tr id="req-HTTP-DATE-ORIGIN">'
    assert_includes html, '<a href="spec.html#HTTP-DATE-ORIGIN"><code>HTTP-DATE-ORIGIN</code></a>'
    refute_includes html, "<ul>"
    assert_includes html, "8.1.4 &lt;beta&amp;1&gt;"
    refute_includes html, "<script>"
    refute_includes html, "<beta&1>"
  end

  def test_cli_compare_supports_json_and_html_formats
    Dir.mktmpdir do |dir|
      paths = sample_summaries.map do |summary|
        path = File.join(dir, "#{summary["server"]}.json")
        File.write(path, JSON.pretty_generate("seed" => 42, "summary" => summary))
        path
      end

      json_out = StringIO.new
      json_err = StringIO.new
      status = RackProof::CLI.new(
        ["compare", "--reports", paths.join(","), "--format", "json", "--commit", "deadbeef"],
        out: json_out, err: json_err
      ).run

      assert_equal 0, status, json_err.string
      parsed = JSON.parse(json_out.string)
      assert_equal 42, parsed["seed"]
      assert_equal "deadbeef", parsed["commit"]
      assert_equal %w[puma falcon], parsed["servers"].map { |s| s["server"] }

      html_out = StringIO.new
      html_err = StringIO.new
      status = RackProof::CLI.new(
        ["compare", "--reports", paths.join(","), "--format", "html", "--commit", "deadbeef"],
        out: html_out, err: html_err
      ).run

      assert_equal 0, status, html_err.string
      assert_includes html_out.string, "<!DOCTYPE html>"
      assert_includes html_out.string, "deadbeef"
      assert_includes html_out.string, '<a href="results.json">results.json</a>'
    end
  end

  def test_all_fail_requires_a_unanimous_failing_scenario
    maps = [
      { "RACK-ENV-HTTP-FIELDS" => ["rack/repeated-cookie"], "RACK-APP-INVOKED-ONCE" => ["scenario/a"] },
      { "RACK-ENV-HTTP-FIELDS" => ["rack/repeated-cookie", "other/x"], "RACK-APP-INVOKED-ONCE" => ["scenario/b"] }
    ]
    unanimous = RackProof::Report.unanimous_requirements(maps)
    assert_equal ["RACK-ENV-HTTP-FIELDS"], unanimous

    summaries = [
      sample_summaries[0].merge(
        "violated" => {
          "RACK-ENV-HTTP-FIELDS" => { "count" => 1, "category" => "rack" },
          "RACK-APP-INVOKED-ONCE" => { "count" => 1, "category" => "rack" }
        }
      ),
      sample_summaries[1].merge(
        "violated" => {
          "RACK-ENV-HTTP-FIELDS" => { "count" => 2, "category" => "rack" },
          "RACK-APP-INVOKED-ONCE" => { "count" => 1, "category" => "rack" }
        }
      )
    ]
    html = RackProof::Report.comparison_html(summaries, versions: sample_versions, seed: 42, unanimous: unanimous)
    assert_match(%r{<code>RACK-ENV-HTTP-FIELDS</code></a> <span class="all-fail"}, html)
    refute_match(%r{<code>RACK-APP-INVOKED-ONCE</code></a> <span class="all-fail"}, html)
  end

  def test_all_fail_badge_shown_on_unanimous_recommendations
    rec_maps = [
      { "HTTP-TARGET-USERINFO" => ["targets/userinfo"], "HTTP-RESPONSE-VERSION" => ["http10/a"] },
      { "HTTP-TARGET-USERINFO" => ["targets/userinfo", "other/x"], "HTTP-RESPONSE-VERSION" => ["http10/b"] }
    ]
    unanimous = RackProof::Report.unanimous_requirements(rec_maps)
    assert_equal ["HTTP-TARGET-USERINFO"], unanimous

    summaries = [
      sample_summaries[0].merge(
        "recommended" => { "HTTP-TARGET-USERINFO" => 1, "HTTP-RESPONSE-VERSION" => 1 }
      ),
      sample_summaries[1].merge(
        "recommended" => { "HTTP-TARGET-USERINFO" => 2, "HTTP-RESPONSE-VERSION" => 1 }
      )
    ]
    html = RackProof::Report.comparison_html(summaries, versions: sample_versions, seed: 42, unanimous: unanimous)
    assert_match(%r{<code>HTTP-TARGET-USERINFO</code></a> <span class="all-fail" title="Every applicable server failed at least one shared scenario for this recommendation">all fail</span>}, html)
    refute_match(%r{<code>HTTP-RESPONSE-VERSION</code></a> <span class="all-fail"}, html)
  end

  def test_cli_compare_marks_unanimous_recommendations_from_reports
    Dir.mktmpdir do |dir|
      reports = [
        {
          "seed" => 42,
          "summary" => sample_summaries[0].merge(
            "recommended" => { "HTTP-TARGET-USERINFO" => 1, "HTTP-RESPONSE-VERSION" => 1 }
          ),
          "failures" => [],
          "recommendation_scenarios" => {
            "HTTP-TARGET-USERINFO" => ["targets/userinfo"],
            "HTTP-RESPONSE-VERSION" => ["http10/a"]
          }
        },
        {
          "seed" => 42,
          "summary" => sample_summaries[1].merge(
            "recommended" => { "HTTP-TARGET-USERINFO" => 1, "HTTP-RESPONSE-VERSION" => 1 }
          ),
          "failures" => [],
          "recommendation_scenarios" => {
            "HTTP-TARGET-USERINFO" => ["targets/userinfo"],
            "HTTP-RESPONSE-VERSION" => ["http10/b"]
          }
        }
      ]
      paths = reports.map do |rep|
        path = File.join(dir, "#{rep["summary"]["server"]}.json")
        File.write(path, JSON.pretty_generate(rep))
        path
      end

      html_out = StringIO.new
      html_err = StringIO.new
      status = RackProof::CLI.new(
        ["compare", "--reports", paths.join(","), "--format", "html"],
        out: html_out, err: html_err
      ).run

      assert_equal 0, status, html_err.string
      assert_match(%r{<code>HTTP-TARGET-USERINFO</code></a> <span class="all-fail"}, html_out.string)
      refute_match(%r{<code>HTTP-RESPONSE-VERSION</code></a> <span class="all-fail"}, html_out.string)
    end
  end

  def test_unanimous_requirements_scopes_by_server_scope_and_unsupported_scenarios
    maps = [
      { # puma (rack)
        "RACK-ENV-HTTP-FIELDS" => ["rack/repeated-cookie"],
        "SEC-BODY-ERROR-NOT-COMPLETED" => ["rack/body-call-raises"],
        "HTTP-LEADING-EMPTY-LINE" => ["http11/leading-empty-line"],
        "HTTP-HOST-INVALID" => ["http11/host-ipv6-two-elisions"]
      },
      { # falcon (rack)
        "RACK-ENV-HTTP-FIELDS" => ["rack/repeated-cookie"],
        "SEC-BODY-ERROR-NOT-COMPLETED" => ["rack/body-call-raises"],
        "HTTP-LEADING-EMPTY-LINE" => ["http11/leading-empty-line"],
        "HTTP-HOST-INVALID" => ["http11/host-ipv6-two-elisions"]
      },
      { # node (http-only; skips rack/body-call-raises, passes http11/leading-empty-line)
        "HTTP-HOST-INVALID" => ["http11/host-ipv6-two-elisions"]
      }
    ]
    scopes = [nil, nil, "http"]
    unsupported = [[], [], ["rack/body-call-raises"]]
    categories = {
      "RACK-ENV-HTTP-FIELDS" => "rack",
      "SEC-BODY-ERROR-NOT-COMPLETED" => "security",
      "HTTP-LEADING-EMPTY-LINE" => "http",
      "HTTP-HOST-INVALID" => "http"
    }

    unanimous = RackProof::Report.unanimous_requirements(
      maps, scopes: scopes, unsupported_scenarios: unsupported, categories: categories
    )

    assert_equal %w[HTTP-HOST-INVALID RACK-ENV-HTTP-FIELDS SEC-BODY-ERROR-NOT-COMPLETED], unanimous
  end

  def test_unanimous_requirements_requires_at_least_two_applicable_servers
    maps = [
      { "RACK-ENV-HTTP-FIELDS" => ["rack/repeated-cookie"], "SEC-BODY-ERROR-NOT-COMPLETED" => ["rack/body-call-raises"] },
      {},
      {}
    ]
    unanimous = RackProof::Report.unanimous_requirements(
      maps,
      scopes: [nil, "http", "http"],
      unsupported_scenarios: [[], ["rack/body-call-raises"], ["rack/body-call-raises"]],
      categories: { "RACK-ENV-HTTP-FIELDS" => "rack", "SEC-BODY-ERROR-NOT-COMPLETED" => "security" }
    )

    assert_empty unanimous
  end

  def test_cli_compare_scopes_unanimous_across_rack_and_http_only_reports
    Dir.mktmpdir do |dir|
      reports = [
        {
          "seed" => 42,
          "summary" => sample_summaries[0].merge(
            "violated" => {
              "RACK-ENV-HTTP-FIELDS" => { "count" => 1, "category" => "rack" },
              "SEC-BODY-ERROR-NOT-COMPLETED" => { "count" => 1, "category" => "security" },
              "HTTP-HOST-INVALID" => { "count" => 1, "category" => "http" }
            }
          ),
          "failures" => [
            { "scenario" => "rack/repeated-cookie", "findings" => [{ "requirement" => "RACK-ENV-HTTP-FIELDS" }] },
            { "scenario" => "rack/body-call-raises", "findings" => [{ "requirement" => "SEC-BODY-ERROR-NOT-COMPLETED" }] },
            { "scenario" => "http11/host-ipv6-two-elisions", "findings" => [{ "requirement" => "HTTP-HOST-INVALID" }] }
          ],
          "recommendation_scenarios" => {},
          "unsupported_scenarios" => []
        },
        {
          "seed" => 42,
          "summary" => sample_summaries[1].merge(
            "violated" => {
              "RACK-ENV-HTTP-FIELDS" => { "count" => 1, "category" => "rack" },
              "SEC-BODY-ERROR-NOT-COMPLETED" => { "count" => 1, "category" => "security" },
              "HTTP-HOST-INVALID" => { "count" => 1, "category" => "http" }
            }
          ),
          "failures" => [
            { "scenario" => "rack/repeated-cookie", "findings" => [{ "requirement" => "RACK-ENV-HTTP-FIELDS" }] },
            { "scenario" => "rack/body-call-raises", "findings" => [{ "requirement" => "SEC-BODY-ERROR-NOT-COMPLETED" }] },
            { "scenario" => "http11/host-ipv6-two-elisions", "findings" => [{ "requirement" => "HTTP-HOST-INVALID" }] }
          ],
          "recommendation_scenarios" => {},
          "unsupported_scenarios" => []
        },
        {
          "seed" => 42,
          "summary" => sample_summaries[0].merge(
            "server" => "node", "server_version" => "24.0.0", "scope" => "http",
            "violated" => {}
          ),
          "failures" => [],
          "recommendation_scenarios" => {},
          "unsupported_scenarios" => ["rack/body-call-raises"]
        }
      ]
      paths = reports.map do |rep|
        path = File.join(dir, "#{rep["summary"]["server"]}.json")
        File.write(path, JSON.pretty_generate(rep))
        path
      end

      html_out = StringIO.new
      html_err = StringIO.new
      status = RackProof::CLI.new(
        ["compare", "--reports", paths.join(","), "--format", "html"],
        out: html_out, err: html_err
      ).run

      assert_equal 0, status, html_err.string
      assert_match(%r{<code>RACK-ENV-HTTP-FIELDS</code></a> <span class="all-fail"}, html_out.string)
      assert_match(%r{<code>SEC-BODY-ERROR-NOT-COMPLETED</code></a> <span class="all-fail"}, html_out.string)
      refute_match(%r{<code>HTTP-HOST-INVALID</code></a> <span class="all-fail"}, html_out.string)
    end
  end

  def test_comparison_json_and_report_json_include_scope_open_gaps_and_interpretations
    raw = RackProof::Report.comparison_json(
      sample_summaries,
      versions: sample_versions,
      seed: 20_261_202,
      commit: "abc1234deadbeef",
      generated_at: "2026-12-05T22:00:00Z"
    )
    data = JSON.parse(raw)

    scope = data["scope"]
    refute_nil scope
    assert_equal "docs/scope.md", scope["manifest"]
    assert_operator scope.dig("sections", "partial"), :>, 0
    assert_equal scope.dig("sections", "partial") + scope.dig("sections", "unmodeled"), scope["open_gaps"].size
    assert scope["open_gaps"].all? { |g| %w[partial unmodeled].include?(g["scope"]) && !g["rationale"].empty? }

    interps = data["interpretations"]
    refute_nil interps
    assert_equal "ecosystem_divergence", interps.dig("HTTP-DATE-ORIGIN", "kind")
    assert_equal true, interps.dig("HTTP-DATE-ORIGIN", "skip_unanimous_audit")

    html = RackProof::Report.comparison_html(sample_summaries, versions: sample_versions, seed: 42)
    assert_match(%r{<code>HTTP-DATE-ORIGIN</code></a> <span class="level4-tag"[^>]*>ecosystem divergence</span>}, html)

    scenario = RackProof::Scenario.new(id: "s-0", input: "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    verdict = RackProof::Oracle::Verdict.from("verdict" => "accept")
    result = RackProof::Result.new(scenario: scenario, verdict: verdict, status: :pass, failures: [], recommendations: [])
    single_json = JSON.parse(RackProof::Report.new(results: [result], requirements: oracle.requirements, server: "puma").to_json)
    assert_equal scope.dig("sections", "partial"), single_json.dig("scope", "sections", "partial")
    assert_equal "ecosystem_divergence", single_json.dig("interpretations", "HTTP-DATE-ORIGIN", "kind")
  end

  def test_audit_unanimous_reads_skips_from_interpretations_registry
    Dir.mktmpdir do |dir|
      %w[puma falcon].each do |srv|
        File.write(File.join(dir, "#{srv}.json"), JSON.pretty_generate(
          "summary" => { "server" => srv },
          "failures" => [
            {
              "scenario" => "http11/missing-date",
              "input_hex" => RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: h\r\n\r\n"),
              "findings" => [
                { "requirement" => "HTTP-DATE-ORIGIN", "expected" => "Date header", "observed" => "missing" }
              ]
            },
            {
              "scenario" => "http11/host-dup",
              "input_hex" => RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
              "findings" => [
                { "requirement" => "HTTP-HOST-DUPLICATE", "expected" => "400", "observed" => "200" }
              ]
            }
          ]
        ))
      end

      script = File.join(RackProof::ROOT, "script/audit-unanimous")
      default_out = IO.popen(["ruby", script, "--reports-dir", dir], &:read)
      assert $?.success?
      assert_includes default_out, "per docs/interpretations.json"
      assert_includes default_out, "HTTP-HOST-DUPLICATE"
      refute_includes default_out, "\nHTTP-DATE-ORIGIN"

      all_out = IO.popen(["ruby", script, "--reports-dir", dir, "--all"], &:read)
      assert $?.success?
      assert_includes all_out, "HTTP-DATE-ORIGIN"
      assert_includes all_out, "[Ecosystem divergence:"
    end
  end

  def test_comparisons_mark_rack_requirements_na_for_http_only_servers
    http_only = {
      "server" => "nginx",
      "scope" => "http",
      "scenarios" => 100,
      "passed" => 98,
      "failed" => 0,
      "unsupported" => 2,
      "requirements" => {
        "total" => 70,
        "passed" => 70,
        "violated" => 0,
        "categories" => {
          "http" => { "total" => 60, "passed" => 60, "violated" => 0 },
          "rack" => { "total" => nil, "passed" => nil, "violated" => 0 },
          "security" => { "total" => 10, "passed" => 10, "violated" => 0 }
        }
      },
      "category_failures" => { "http" => 0, "rack" => 0, "security" => 0 },
      "violated" => {},
      "recommended" => {}
    }
    summaries = sample_summaries + [http_only]
    versions = sample_versions.merge("nginx" => "1.27.0")

    md = RackProof::Report.comparison(summaries, versions: versions, seed: 42, commit: "abc1234")
    assert_includes md, "| [`RACK-ENV-PATH-INFO`](https://github.com/nateberkopec/rack-proof/blob/abc1234/docs/rack/SPEC.md#path_info) | Rack | 0 | 2 | n/a |"
    assert_includes md, "| [`HTTP-HOST-DUPLICATE`](https://github.com/nateberkopec/rack-proof/blob/abc1234/docs/http/rfc9112.md#32-request-target) | HTTP | 5 | 0 | 0 |"
    assert_includes md, "`n/a` indicates Rack requirements that do not apply to HTTP-only servers."

    html = RackProof::Report.comparison_html(summaries, versions: versions, seed: 42, commit: "abc1234")
    assert_match(%r{<tr id="req-RACK-ENV-PATH-INFO"><td><a href="spec\.html#RACK-ENV-PATH-INFO"><code>RACK-ENV-PATH-INFO</code></a></td><td>Rack</td><td class="num zero">0</td><td class="num nonzero">2</td><td class="num na" title="HTTP-only server \(Rack requirements do not apply\)">n/a</td></tr>}, html)
    assert_includes html, "<code>n/a</code> indicates Rack requirements that do not apply to HTTP-only servers."

    json = JSON.parse(RackProof::Report.comparison_json(summaries, versions: versions, seed: 42, commit: "abc1234"))
    assert_equal({ "puma" => 0, "falcon" => 2, "nginx" => nil }, json.dig("requirements", "RACK-ENV-PATH-INFO", "counts"))
    assert_equal({ "puma" => 5, "falcon" => 0, "nginx" => 0 }, json.dig("requirements", "HTTP-HOST-DUPLICATE", "counts"))
  end
end
