# frozen_string_literal: true

require "fileutils"
require "json"
require_relative "site_nav"

module RackProof
  # Generates a self-contained static HTML workbench (tmp/site/oracle.html)
  # for crafting raw HTTP wire bytes and inspecting the Lean 4 oracle's
  # structured verdicts, Rack env contracts, and cited spec requirements.
  #
  # On GitHub Pages it operates in static preview mode over all curated presets
  # and pre-computed rule probes; when served via RackProof::OracleServer it
  # connects live to /api/oracle/judge for arbitrary edited wire bytes.
  class OracleViewer
    DEFAULT_OUT_REL = "tmp/site/oracle.html"

    attr_reader :root, :reports_dir, :repo_url, :ref

    def initialize(root: RackProof::ROOT, oracle: nil, reports_dir: nil, repo_url: SpecViewer::REPO_URL, ref: "main")
      @root = File.expand_path(root)
      @oracle = oracle
      @reports_dir = reports_dir ? File.expand_path(reports_dir) : File.join(@root, SpecViewer::DEFAULT_REPORTS_REL)
      @repo_url = repo_url
      @ref = ref
    end

    def build_data
      SpecViewer.new(
        root: @root,
        oracle: @oracle,
        reports_dir: @reports_dir,
        repo_url: @repo_url,
        ref: @ref
      ).build_data
    end

    def render_html(data = nil)
      data ||= build_data
      oracle_presets = data[:oracle_presets] || []
      conformance = data[:conformance] || { servers: [], by_server: {} }

      compact_rules = (data[:rules] || {}).transform_values do |r|
        entry = {
          id: r[:id],
          doc_title: r[:doc_title],
          level: r[:level],
          text: r[:text],
          quotes: r[:quotes] || [],
          input_hex: r[:input_hex],
          respond: r[:respond],
          verdict_raw: r[:verdict_raw]
        }
        if r[:conformance]
          entry[:conformance] = r[:conformance].transform_values do |c|
            { status: c[:status], count: c[:count] }
          end
        end
        entry
      end

      rules_json = safe_json_for_script(compact_rules)
      presets_json = safe_json_for_script(oracle_presets)
      conformance_json = safe_json_for_script(servers: conformance[:servers] || [])

      engine_status_html = <<~HTML.chomp
        <span class="engine-status" id="oracle-engine-status" title="Checking local Lean 4 oracle server">
          <span class="engine-dot" id="oracle-engine-dot" aria-hidden="true"></span>
          <span id="oracle-engine-label">Static presets</span>
        </span>
      HTML

      <<~HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Rack Proof — Oracle</title>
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
              --link: #0969da;
              --must-bg: #ddf4ff;
              --should: #9a6700;
              --should-bg: #fff8c5;
              --pass-fg: #116329;
              --accept-bg: #dafbe1;
              --accept-border: rgba(17, 99, 41, 0.28);
              --fail-fg: #82071e;
              --fail-bg: #ffebe9;
              --reject-border: rgba(130, 7, 30, 0.25);
              --choice-fg: #6639ba;
              --choice-bg: #fbefff;
              --choice-border: rgba(102, 57, 186, 0.25);
              --warn-fg: #9a6700;
              --warn-bg: #fff8c5;
              --incomplete-border: rgba(154, 103, 0, 0.3);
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
                --link: #58a6ff;
                --must-bg: rgba(56, 139, 253, 0.16);
                --should: #d29922;
                --should-bg: rgba(187, 128, 9, 0.16);
                --pass-fg: #3fb950;
                --accept-bg: rgba(46, 160, 67, 0.16);
                --accept-border: rgba(63, 185, 80, 0.35);
                --fail-fg: #f85149;
                --fail-bg: #2c1619;
                --reject-border: rgba(248, 81, 73, 0.35);
                --choice-fg: #bc8cff;
                --choice-bg: rgba(163, 113, 247, 0.16);
                --choice-border: rgba(188, 140, 255, 0.35);
                --warn-fg: #d29922;
                --warn-bg: rgba(187, 128, 9, 0.16);
                --incomplete-border: rgba(210, 153, 34, 0.35);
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

            #{SiteNav.css}

            .engine-status {
              display: inline-flex;
              align-items: center;
              gap: 0.4rem;
              font-size: 0.78rem;
              color: var(--muted);
              white-space: nowrap;
              padding: 0.22rem 0.6rem;
              border: 1px solid var(--border);
              border-radius: 999px;
              background: var(--surface);
            }

            .engine-status.is-live {
              color: var(--pass-fg);
              border-color: var(--accept-border);
              background: var(--accept-bg);
              font-weight: 500;
            }

            .engine-dot {
              width: 7px;
              height: 7px;
              border-radius: 50%;
              background: var(--faint);
              flex-shrink: 0;
            }

            .engine-dot.is-live {
              background: var(--pass-fg);
              box-shadow: 0 0 0 2px var(--accept-bg);
            }

            /* Two-column oracle workbench */
            .oracle-workbench {
              display: grid;
              grid-template-columns: minmax(360px, 44%) minmax(0, 1fr);
              min-height: 0;
              height: 100%;
            }

            .oracle-composer {
              background: var(--surface);
              border-right: 1px solid var(--border);
              overflow-y: auto;
              padding: 1.25rem 1.35rem 3rem;
              display: flex;
              flex-direction: column;
              gap: 1rem;
            }

            .oracle-verdict-pane {
              background: var(--bg);
              overflow-y: auto;
              padding: 1.35rem 1.75rem 4rem;
            }

            .oracle-verdict-inner {
              max-width: 920px;
              display: flex;
              flex-direction: column;
              gap: 1rem;
            }

            .oracle-preset-row {
              display: flex;
              flex-direction: column;
              gap: 0.45rem;
            }

            .oracle-label {
              font-size: 0.78rem;
              font-weight: 600;
              color: var(--fg);
            }

            .oracle-select {
              width: 100%;
              font-family: var(--font-sans);
              font-size: 0.82rem;
              padding: 0.42rem 0.6rem;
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
              gap: 0.4rem;
              padding: 0.42rem 0.6rem;
              background: var(--surface);
              border-bottom: 1px solid var(--border-subtle);
            }

            .oracle-tool-group {
              display: inline-flex;
              align-items: center;
              flex-wrap: wrap;
              gap: 0.35rem;
            }

            .oracle-tool-btn {
              appearance: none;
              border: 1px solid var(--border);
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-sans);
              font-size: 0.74rem;
              padding: 0.22rem 0.52rem;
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
              font-size: 0.76rem;
              font-weight: 600;
              padding: 0.26rem 0.75rem;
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
              min-height: 210px;
              resize: vertical;
              border: 0;
              padding: 0.75rem 0.85rem;
              background: var(--bg);
              color: var(--fg);
              font-family: var(--font-mono);
              font-size: 0.82rem;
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
              padding: 0.38rem 0.65rem;
              background: var(--surface);
              border-top: 1px solid var(--border-subtle);
              font-size: 0.74rem;
              color: var(--muted);
              font-variant-numeric: tabular-nums;
            }

            .oracle-crlf-toggle {
              display: inline-flex;
              align-items: center;
              gap: 0.35rem;
              cursor: pointer;
              user-select: none;
            }

            /* Hex dump view */
            .oracle-hex-dump {
              margin: 0;
              padding: 0.6rem 0.75rem;
              background: var(--surface);
              border-top: 1px solid var(--border-subtle);
              font-family: var(--font-mono);
              font-size: 0.72rem;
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

            /* Rack app response triple editor */
            .rack-resp-card {
              border: 1px solid var(--border);
              border-radius: 6px;
              overflow: hidden;
              background: var(--bg);
            }

            .rack-resp-bar {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
              padding: 0.42rem 0.65rem;
              background: var(--surface);
              border-bottom: 1px solid var(--border-subtle);
            }

            .rack-resp-title {
              font-size: 0.76rem;
              font-weight: 600;
              color: var(--fg);
            }

            .rack-resp-code {
              padding: 0.65rem 0.8rem;
              font-family: var(--font-mono);
              font-size: 0.8rem;
              line-height: 1.6;
              color: var(--fg);
              display: flex;
              flex-direction: column;
              gap: 0.35rem;
            }

            .rack-resp-row {
              display: flex;
              align-items: center;
              gap: 0.35rem;
              padding-left: 1rem;
              flex-wrap: wrap;
            }

            .rack-resp-block {
              padding-left: 1rem;
              display: flex;
              flex-direction: column;
              gap: 0.2rem;
            }

            .rack-punct {
              color: var(--muted);
              user-select: none;
            }

            .rack-comment {
              color: var(--faint);
              font-size: 0.73rem;
              margin-left: auto;
              user-select: none;
            }

            .rack-status-input {
              width: 4.5rem;
              font-family: var(--font-mono);
              font-size: 0.8rem;
              padding: 0.16rem 0.4rem;
              border: 1px solid var(--border);
              border-radius: 4px;
              background: var(--surface);
              color: var(--must);
              font-weight: 600;
            }

            .rack-headers-input {
              width: 100%;
              min-height: 52px;
              resize: vertical;
              font-family: var(--font-mono);
              font-size: 0.77rem;
              line-height: 1.5;
              padding: 0.35rem 0.5rem;
              border: 1px solid var(--border);
              border-radius: 4px;
              background: var(--surface);
              color: var(--fg);
            }

            .rack-body-wrap {
              display: inline-flex;
              align-items: center;
              flex: 1 1 180px;
              min-width: 140px;
              gap: 0.15rem;
            }

            .rack-body-input {
              flex: 1 1 auto;
              min-width: 80px;
              font-family: var(--font-mono);
              font-size: 0.78rem;
              padding: 0.16rem 0.45rem;
              border: 1px solid var(--border);
              border-radius: 4px;
              background: var(--surface);
              color: var(--pass-fg);
            }

            .rack-status-input:focus,
            .rack-headers-input:focus,
            .rack-body-input:focus {
              outline: 2px solid var(--must);
              outline-offset: -1px;
              border-color: var(--must);
              background: var(--bg);
            }

            .rack-resp-footer {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.5rem;
              padding: 0.38rem 0.65rem;
              background: var(--surface);
              border-top: 1px solid var(--border-subtle);
              font-size: 0.74rem;
              color: var(--muted);
            }

            /* Verdict presentation */
            .oracle-notice {
              padding: 0.75rem 0.9rem;
              border-radius: 6px;
              font-size: 0.82rem;
              line-height: 1.5;
              border: 1px solid var(--incomplete-border);
              background: var(--warn-bg);
              color: var(--warn-fg);
            }

            .oracle-notice code {
              font-family: var(--font-mono);
              font-size: 0.78rem;
            }

            .verdict-banner {
              border-radius: 6px;
              padding: 0.85rem 1rem;
              border: 1px solid var(--border);
              background: var(--surface);
            }

            @keyframes verdict-flash {
              0% { box-shadow: 0 0 0 3px var(--must); }
              100% { box-shadow: 0 0 0 0 transparent; }
            }

            .verdict-banner.is-fresh {
              animation: verdict-flash 500ms ease-out;
            }

            .verdict-banner.v-accept {
              background: var(--accept-bg);
              border-color: var(--accept-border);
            }

            .verdict-banner.v-reject {
              background: var(--fail-bg);
              border-color: var(--reject-border);
            }

            .verdict-banner.v-choice,
            .verdict-banner.v-discouraged {
              background: var(--choice-bg);
              border-color: var(--choice-border);
            }

            .verdict-banner.v-incomplete {
              background: var(--warn-bg);
              border-color: var(--incomplete-border);
            }

            .verdict-banner-top {
              display: flex;
              align-items: center;
              justify-content: space-between;
              flex-wrap: wrap;
              gap: 0.5rem;
            }

            .verdict-badge {
              display: inline-flex;
              align-items: center;
              font-family: var(--font-mono);
              font-size: 0.78rem;
              font-weight: 700;
              padding: 0.16rem 0.55rem;
              border-radius: 4px;
              letter-spacing: 0.01em;
            }

            .verdict-badge.v-accept { background: var(--pass-fg); color: #ffffff; }
            .verdict-badge.v-reject { background: var(--fail-fg); color: #ffffff; }
            .verdict-badge.v-choice,
            .verdict-badge.v-discouraged { background: var(--choice-fg); color: #ffffff; }
            .verdict-badge.v-incomplete { background: var(--warn-fg); color: #ffffff; }
            .verdict-badge.v-unsupported { background: var(--muted); color: #ffffff; }

            .verdict-metrics {
              display: flex;
              flex-wrap: wrap;
              gap: 0.35rem 0.9rem;
              font-size: 0.78rem;
              color: var(--muted);
              font-variant-numeric: tabular-nums;
            }

            .verdict-metrics strong {
              color: var(--fg);
              font-weight: 600;
            }

            .verdict-headline {
              margin: 0.5rem 0 0;
              font-size: 0.88rem;
              line-height: 1.5;
              color: var(--fg);
            }

            .oracle-block {
              border-top: 1px solid var(--border-subtle);
              padding-top: 0.95rem;
            }

            .oracle-block-title {
              font-size: 0.82rem;
              font-weight: 600;
              color: var(--fg);
              margin: 0 0 0.55rem;
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 0.4rem;
            }

            .oracle-block-count {
              font-weight: 400;
              color: var(--muted);
              font-size: 0.76rem;
              font-variant-numeric: tabular-nums;
            }

            .env-table {
              width: 100%;
              border-collapse: collapse;
              font-size: 0.78rem;
              font-variant-numeric: tabular-nums;
            }

            .env-table th {
              text-align: left;
              font-weight: 600;
              color: var(--muted);
              padding: 0.38rem 0.55rem;
              border-bottom: 1px solid var(--border);
              background: var(--surface);
            }

            .env-table td {
              padding: 0.38rem 0.55rem;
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
              font-size: 0.71rem;
              padding: 0.08rem 0.38rem;
              border-radius: 3px;
              background: var(--surface);
              color: var(--muted);
              white-space: nowrap;
            }

            .env-presence.is-required {
              color: var(--must);
              background: var(--must-bg);
            }

            .env-presence.is-recommended {
              color: var(--should);
              background: var(--should-bg);
            }

            .absent-list {
              display: flex;
              flex-wrap: wrap;
              gap: 0.4rem;
            }

            .absent-pill {
              display: inline-flex;
              align-items: center;
              gap: 0.35rem;
              font-family: var(--font-mono);
              font-size: 0.74rem;
              padding: 0.18rem 0.5rem;
              border-radius: 4px;
              background: var(--surface);
              border: 1px solid var(--border-subtle);
              color: var(--fg);
            }

            .rule-link {
              color: var(--must);
              font-family: var(--font-mono);
              font-size: 0.74rem;
              text-decoration: none;
            }

            .rule-link:hover {
              text-decoration: underline;
            }

            .level-tag {
              display: inline-block;
              font-size: 0.69rem;
              font-weight: 600;
              padding: 0.06rem 0.38rem;
              border-radius: 4px;
              margin-left: 0.25rem;
            }

            .level-tag.must {
              background: var(--must-bg);
              color: var(--must);
            }

            .level-tag.should {
              background: var(--should-bg);
              color: var(--should);
            }

            /* Choice alternatives */
            .alt-list {
              display: flex;
              flex-direction: column;
              gap: 0.6rem;
            }

            .alt-card {
              border: 1px solid var(--border);
              border-radius: 6px;
              padding: 0.68rem 0.85rem;
              background: var(--bg);
            }

            .alt-card-head {
              display: flex;
              align-items: center;
              gap: 0.5rem;
              flex-wrap: wrap;
              margin-bottom: 0.35rem;
            }

            .alt-index {
              font-size: 0.74rem;
              font-weight: 600;
              color: var(--muted);
            }

            .alt-detail {
              font-size: 0.82rem;
              color: var(--fg);
              margin: 0.25rem 0 0;
              line-height: 1.5;
            }

            .alt-nested-details {
              margin-top: 0.5rem;
            }

            .alt-nested-details > summary {
              cursor: pointer;
              font-size: 0.76rem;
              color: var(--must);
              user-select: none;
            }

            /* Cited requirements with verbatim quotes */
            .cited-list {
              display: flex;
              flex-direction: column;
              gap: 0.75rem;
            }

            .cited-card {
              border-left: 3px solid var(--must);
              padding: 0.2rem 0 0.2rem 0.8rem;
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
              margin-bottom: 0.28rem;
            }

            .cited-actions {
              display: inline-flex;
              align-items: center;
              gap: 0.45rem;
            }

            .cited-action-link {
              border: 1px solid var(--border);
              background: var(--surface);
              color: var(--fg);
              font-family: var(--font-sans);
              font-size: 0.72rem;
              padding: 0.14rem 0.48rem;
              border-radius: 4px;
              text-decoration: none;
            }

            .cited-action-link:hover {
              border-color: var(--must);
              color: var(--must);
            }

            .cited-text {
              margin: 0 0 0.38rem;
              font-size: 0.82rem;
              line-height: 1.5;
              color: var(--fg);
            }

            .cited-quote {
              margin: 0.35rem 0;
              padding: 0.42rem 0.68rem;
              background: var(--surface);
              border-left: 2px solid var(--border);
              border-radius: 0 4px 4px 0;
              font-size: 0.78rem;
              line-height: 1.5;
              color: var(--muted);
            }

            .cited-quote-src {
              display: block;
              font-size: 0.72rem;
              font-weight: 600;
              color: var(--fg);
              margin-bottom: 0.18rem;
            }

            .cited-conformance {
              margin-top: 0.45rem;
              display: flex;
              flex-wrap: wrap;
              gap: 0.35rem 0.7rem;
              font-size: 0.76rem;
            }

            .server-result {
              display: inline-flex;
              align-items: center;
              gap: 0.3rem;
            }

            .server-name {
              color: var(--muted);
              font-weight: 500;
            }

            .server-status {
              font-family: var(--font-mono);
              font-size: 0.71rem;
              padding: 0.05rem 0.35rem;
              border-radius: 3px;
            }

            .server-status.pass { background: var(--accept-bg); color: var(--pass-fg); }
            .server-status.fail { background: var(--fail-bg); color: var(--fail-fg); }
            .server-status.warn { background: var(--warn-bg); color: var(--warn-fg); }
            .server-status.na { background: transparent; color: var(--faint); font-style: italic; }
            .server-result.is-na { opacity: 0.65; }

            .parsed-kv {
              display: grid;
              grid-template-columns: auto 1fr;
              gap: 0.28rem 0.85rem;
              font-size: 0.8rem;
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

            .raw-json-details {
              border-top: 1px solid var(--border-subtle);
              padding-top: 0.8rem;
            }

            .raw-json-details > summary {
              cursor: pointer;
              font-size: 0.78rem;
              font-weight: 500;
              color: var(--muted);
              user-select: none;
            }

            .raw-json-pre {
              margin: 0.6rem 0 0;
              padding: 0.75rem 0.85rem;
              background: var(--surface);
              border: 1px solid var(--border-subtle);
              border-radius: 6px;
              font-family: var(--font-mono);
              font-size: 0.73rem;
              line-height: 1.5;
              overflow-x: auto;
              max-height: 420px;
            }

            @media (max-width: 960px) {
              body { overflow: auto; height: auto; }
              .oracle-workbench {
                grid-template-columns: 1fr;
                height: auto;
              }
              .oracle-composer {
                border-right: 0;
                border-bottom: 1px solid var(--border);
                overflow-y: visible;
              }
              .oracle-verdict-pane {
                overflow-y: visible;
              }
            }
          </style>
        </head>
        <body>
          #{SiteNav.render(active: :oracle, trailing_html: engine_status_html)}

          <div class="oracle-workbench">
            <section class="oracle-composer" aria-label="HTTP request composer">
              <div class="oracle-preset-row">
                <label class="oracle-label" for="oracle-preset">Load example</label>
                <select id="oracle-preset" class="oracle-select"></select>
              </div>

              <div class="oracle-editor-wrap">
                <div class="oracle-editor-bar">
                  <div class="oracle-tool-group">
                    <button type="button" class="oracle-tool-btn" id="oracle-insert-crlf" title="Insert CRLF at cursor">+ CRLF</button>
                    <button type="button" class="oracle-tool-btn" id="oracle-append-blank" title="Terminate request head with blank CRLF line">+ End head</button>
                    <button type="button" class="oracle-tool-btn" id="oracle-toggle-hex" aria-pressed="false">Hex dump</button>
                  </div>
                  <button type="button" class="oracle-run-btn" id="oracle-run-btn">Run oracle</button>
                </div>
                <textarea id="oracle-wire" class="oracle-wire-input" spellcheck="false" aria-label="Raw HTTP wire bytes"></textarea>
                <pre id="oracle-hex-dump" class="oracle-hex-dump" hidden></pre>
                <div class="oracle-editor-footer">
                  <label class="oracle-crlf-toggle" title="Encode line breaks as CRLF (\\r\\n); uncheck to send raw LF (\\n)">
                    <input type="checkbox" id="oracle-crlf-mode" checked>
                    <span>Newlines as CRLF (supports \\r, \\n, \\t, \\xNN)</span>
                  </label>
                  <span id="oracle-byte-count">0 bytes</span>
                </div>
              </div>

              <div class="rack-resp-card" id="oracle-app-config">
                <div class="rack-resp-bar">
                  <span class="rack-resp-title">Rack app response</span>
                  <button type="button" class="oracle-tool-btn" id="oracle-resp-reset" title="Reset to default [200, {}, []]">Reset</button>
                </div>
                <div class="rack-resp-code">
                  <div class="rack-punct">[</div>
                  <div class="rack-resp-row">
                    <input type="number" id="oracle-resp-status" class="rack-status-input" min="100" max="599" value="200" aria-label="Rack response status">
                    <span class="rack-punct">,</span>
                    <span class="rack-comment"># status</span>
                  </div>
                  <div class="rack-resp-block">
                    <div class="rack-resp-row" style="padding-left:0">
                      <span class="rack-punct">{</span>
                      <span class="rack-comment"># headers ("name" =&gt; "value", one per line)</span>
                    </div>
                    <textarea id="oracle-resp-headers" class="rack-headers-input" spellcheck="false" aria-label="Rack response headers" placeholder="&quot;content-type&quot; => &quot;text/plain&quot;"></textarea>
                    <div class="rack-punct">},</div>
                  </div>
                  <div class="rack-resp-row">
                    <span class="rack-body-wrap">
                      <span class="rack-punct">["</span>
                      <input type="text" id="oracle-resp-body" class="rack-body-input" aria-label="Rack response body" placeholder="default">
                      <span class="rack-punct">"]</span>
                    </span>
                    <span class="rack-comment"># body</span>
                  </div>
                  <div class="rack-punct">]</div>
                </div>
                <div class="rack-resp-footer">
                  <label class="oracle-crlf-toggle" title="Whether the Rack app drains env['rack.input'] before responding">
                    <input type="checkbox" id="oracle-resp-reads" checked>
                    <span>App reads <code>rack.input</code></span>
                  </label>
                </div>
              </div>
            </section>

            <main class="oracle-verdict-pane" aria-live="polite">
              <div class="oracle-verdict-inner" id="oracle-result"></div>
            </main>
          </div>

          <script>
            const RULES = #{rules_json};
            const ORACLE_PRESETS = #{presets_json};
            const CONFORMANCE = #{conformance_json};
            const RULE_ORDER = Object.keys(RULES);

            let oracleLive = false;
            let oracleLastVerdict = null;
            let oracleLastBytes = new Uint8Array(0);
            let oracleDebounce = null;

            function escapeHtml(str) {
              return String(str)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;");
            }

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
              const cols = 16;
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
              if (node.after) push(node.after.requirement);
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

            function ruleLinkHtml(reqId) {
              if (!reqId) return "";
              return `<a class="rule-link" href="spec.html#${encodeURIComponent(reqId)}" title="View ${escapeHtml(reqId)} in Specification">${escapeHtml(reqId)}</a>`;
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
                    <td>${ruleLinkHtml(e.requirement)}</td>
                  </tr>
                `;
              }).join("");

              const absentHtml = (v.absent && v.absent.length > 0)
                ? `<div class="oracle-block">
                    <div class="oracle-block-title">Absent Rack keys <span class="oracle-block-count">${v.absent.length}</span></div>
                    <div class="absent-list">${v.absent.map((a) =>
                      `<span class="absent-pill"><span>${escapeHtml(a.key)}</span>${ruleLinkHtml(a.requirement)}</span>`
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
                  <div class="oracle-block-title">Parsed request &amp; response contract</div>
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
                  <p class="alt-detail">Discouraged (${ruleLinkHtml(o.requirement)}): ${escapeHtml(o.detail || "permitted, against recommendation")}</p>
                  ${o.outcome ? renderOutcomeBranch(o.outcome, "Permitted outcome") : ""}
                `;
              } else if (kind === "choice") {
                body = `
                  <p class="alt-detail">${escapeHtml(o.detail || "")}</p>
                  <div class="alt-list">${(o.alternatives || []).map((sub, i) => renderOutcomeBranch(sub, `Option ${i + 1}`)).join("")}</div>
                `;
              } else if (kind === "incomplete") {
                body = `<p class="alt-detail">Wait for more bytes, return error, or close (${ruleLinkHtml(o.requirement)}).</p>`;
              } else if (kind === "unsupported") {
                body = `<p class="alt-detail">${escapeHtml(o.reason || "Outside oracle scope")}</p>`;
              }

              return `
                <div class="alt-card">
                  <div class="alt-card-head">
                    <span class="alt-index">${escapeHtml(label)}</span>
                    <span class="verdict-badge v-${escapeHtml(kind)}">${escapeHtml(kind)}</span>
                    ${o.requirement ? ruleLinkHtml(o.requirement) : ""}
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
                let hasNonPass = false;
                if (CONFORMANCE.servers && CONFORMANCE.servers.length > 0 && r.conformance) {
                  const items = CONFORMANCE.servers.map((srv) => {
                    const res = r.conformance[srv];
                    if (!res) return "";
                    if (res.status === "fail" || res.status === "warn") hasNonPass = true;
                    const lbl = res.status === "na" ? "n/a" : (res.status === "pass" ? "pass" : (res.status === "fail" ? `${res.count} fail` : `${res.count} warn`));
                    const extraClass = res.status === "na" ? " is-na" : "";
                    const titleAttr = res.status === "na" ? ' title="HTTP-only server (Rack requirements do not apply)"' : "";
                    return `<span class="server-result${extraClass}"${titleAttr}><span class="server-name">${escapeHtml(srv)}</span><span class="server-status ${escapeHtml(res.status)}">${escapeHtml(lbl)}</span></span>`;
                  }).join("");
                  if (items) confHtml = `<div class="cited-conformance">${items}</div>`;
                }

                const resultsLink = hasNonPass
                  ? `<a class="cited-action-link" href="index.html#req-${encodeURIComponent(r.id)}">Results</a>`
                  : "";

                return `
                  <div class="cited-card level-${escapeHtml(r.level)}">
                    <div class="cited-head">
                      <span>${ruleLinkHtml(r.id)} <span class="level-tag ${escapeHtml(r.level)}">${r.level === "must" ? "Must" : "Should"}</span></span>
                      <span class="cited-actions">
                        <a class="cited-action-link" href="spec.html#${encodeURIComponent(r.id)}">View in Spec</a>
                        ${resultsLink}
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
                  <div class="oracle-block-title">Cited requirements &amp; verbatim quotes <span class="oracle-block-count">${known.length}</span></div>
                  <div class="cited-list">${cards}</div>
                </div>
              `;
            }

            function renderVerdict(v, meta = {}) {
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
              if (typeof meta.elapsedMs === "number") {
                const ms = meta.elapsedMs < 1 ? "<1" : String(Math.round(meta.elapsedMs));
                metrics.push(`<span>${meta.live ? "Live" : "Preset"} <strong>${ms} ms</strong></span>`);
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
                      <dt>Requirement</dt><dd>${ruleLinkHtml(v.requirement)}</dd>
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
                      <dt>Requirement</dt><dd>${ruleLinkHtml(v.requirement)}</dd>
                      ${v.close_on_eof ? `<dt>On client EOF</dt><dd>Must close connection (${ruleLinkHtml(v.close_on_eof)})</dd>` : ""}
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
              const rawJsonHtml = `
                <details class="raw-json-details">
                  <summary>Raw Lean 4 JSON verdict</summary>
                  <pre class="raw-json-pre">${escapeHtml(JSON.stringify(v, null, 2))}</pre>
                </details>
              `;

              container.innerHTML = `
                <div class="verdict-banner v-${escapeHtml(kind)} is-fresh">
                  <div class="verdict-banner-top">
                    <span class="verdict-badge v-${escapeHtml(kind)}">${escapeHtml(kind)}</span>
                    <div class="verdict-metrics">${metrics.join("")}</div>
                  </div>
                  <p class="verdict-headline">${escapeHtml(headline)}</p>
                </div>
                ${detailHtml}
                ${contHtml}
                ${citedHtml}
                ${rawJsonHtml}
              `;

              if (meta.explicit) {
                const pane = container.closest(".oracle-verdict-pane");
                if (pane) pane.scrollTo({ top: 0, behavior: "smooth" });
              }
            }

            function parseRackHeadersInput(raw) {
              const headers = [];
              String(raw || "").split(/\\r?\\n/).forEach((line) => {
                const trimmed = line.trim().replace(/,\\s*$/, "");
                if (!trimmed || trimmed.startsWith("#")) return;
                let name = "";
                let val = "";
                const rocketIdx = trimmed.indexOf("=>");
                const colonIdx = trimmed.indexOf(":");
                if (rocketIdx !== -1) {
                  name = trimmed.slice(0, rocketIdx).trim();
                  val = trimmed.slice(rocketIdx + 2).trim();
                } else if (colonIdx !== -1) {
                  name = trimmed.slice(0, colonIdx).trim();
                  val = trimmed.slice(colonIdx + 1).trim();
                } else {
                  return;
                }
                const unquote = (s) => {
                  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
                    return s.slice(1, -1);
                  }
                  return s;
                };
                name = unquote(name);
                val = unquote(val);
                if (name) headers.push([name, val]);
              });
              return headers;
            }

            function formatRackHeadersInput(headers) {
              if (!Array.isArray(headers) || headers.length === 0) return "";
              return headers.map(([k, v]) => `${JSON.stringify(String(k))} => ${JSON.stringify(String(v))}`).join("\\n");
            }

            function readAppResponseConfig() {
              const statusRaw = (document.getElementById("oracle-resp-status")?.value || "").trim();
              const statusNum = statusRaw ? parseInt(statusRaw, 10) : 200;
              const bodyRaw = document.getElementById("oracle-resp-body")?.value || "";
              const headers = parseRackHeadersInput(document.getElementById("oracle-resp-headers")?.value || "");
              const readsBody = document.getElementById("oracle-resp-reads")?.checked !== false;
              const isDefault = (!statusRaw || statusNum === 200) && !bodyRaw && headers.length === 0 && readsBody;
              if (isDefault) return null;

              const resp = { status: statusNum || 200, reads_body: readsBody };
              if (bodyRaw) resp.body = bodyRaw;
              if (headers.length > 0) resp.headers = headers;
              return resp;
            }

            let runBtnResetTimer = null;

            function flashRunButton(label) {
              const runBtn = document.getElementById("oracle-run-btn");
              if (!runBtn) return;
              clearTimeout(runBtnResetTimer);
              runBtn.textContent = label;
              runBtnResetTimer = setTimeout(() => {
                runBtn.textContent = "Run oracle";
              }, 900);
            }

            let loadedPreset = null;

            function respondMatches(a, b) {
              const norm = (r) => {
                if (!r) return "";
                return JSON.stringify({
                  status: r.status || 200,
                  body: r.body || "",
                  headers: r.headers || [],
                  reads_body: r.reads_body === false ? false : true
                });
              };
              return norm(a) === norm(b);
            }

            function syncPresetSelection(inputHex, respond) {
              const presetEl = document.getElementById("oracle-preset");
              if (!presetEl) return;

              let matchedVal = "";

              if (loadedPreset && loadedPreset.inputHex === inputHex && respondMatches(loadedPreset.respond, respond)) {
                matchedVal = loadedPreset.value;
              } else {
                const p = ORACLE_PRESETS.find((x) => x.input_hex && x.input_hex.toLowerCase() === inputHex && respondMatches(x.respond, respond));
                if (p) {
                  matchedVal = `preset:${p.id}`;
                } else if (!respond) {
                  const ruleId = RULE_ORDER.find((id) => RULES[id].input_hex && RULES[id].input_hex.toLowerCase() === inputHex);
                  if (ruleId) {
                    matchedVal = `rule:${ruleId}`;
                  }
                }
              }

              presetEl.value = matchedVal;
            }

            async function runOracle({ explicit = false } = {}) {
              const wireEl = document.getElementById("oracle-wire");
              const crlfEl = document.getElementById("oracle-crlf-mode");
              const countEl = document.getElementById("oracle-byte-count");
              const runBtn = document.getElementById("oracle-run-btn");
              const resultEl = document.getElementById("oracle-result");
              if (!wireEl || !resultEl) return;

              clearTimeout(oracleDebounce);
              const bytes = encodeWireInput(wireEl.value, crlfEl ? crlfEl.checked : true);
              oracleLastBytes = bytes;
              const inputHex = bytesToHex(bytes);
              if (countEl) countEl.textContent = `${bytes.length} byte${bytes.length === 1 ? "" : "s"}`;

              const respond = readAppResponseConfig();
              syncPresetSelection(inputHex, respond);
              const t0 = performance.now();

              if (oracleLive) {
                if (runBtn) runBtn.disabled = true;
                try {
                  const res = await fetch("/api/oracle/judge", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(respond ? { input_hex: inputHex, respond } : { input_hex: inputHex })
                  });
                  const data = await res.json();
                  const elapsedMs = performance.now() - t0;
                  if (!res.ok || data.error) {
                    renderHexDump(bytes, null);
                    resultEl.innerHTML = `<div class="oracle-notice">${escapeHtml(data.error || "Oracle request failed")}</div>`;
                  } else {
                    renderVerdict(data, { elapsedMs, live: true, explicit });
                    if (explicit) {
                      const ms = elapsedMs < 1 ? "<1ms" : `${Math.round(elapsedMs)}ms`;
                      flashRunButton(`Ran (${ms})`);
                    }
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
                renderVerdict(staticVerdict, { elapsedMs: performance.now() - t0, live: false, explicit });
                if (explicit) flashRunButton("Matched preset");
              } else {
                renderHexDump(bytes, null);
                resultEl.innerHTML = `
                  <div class="oracle-notice">
                    <strong>Static preview mode:</strong> pre-computed Lean 4 verdicts are available for all ${ORACLE_PRESETS.length} presets and ${RULE_ORDER.length} rule probes.
                    To evaluate arbitrary edited wire bytes live against the Lean 4 binary, run <code>bundle exec script/serve-spec-viewer</code>.
                  </div>
                `;
                if (explicit) flashRunButton("Static mode");
              }
            }

            function loadWireIntoOracle(inputHex, respondSpec, selectValue) {
              const wireEl = document.getElementById("oracle-wire");
              const crlfEl = document.getElementById("oracle-crlf-mode");
              const presetEl = document.getElementById("oracle-preset");
              const statusEl = document.getElementById("oracle-resp-status");
              const bodyEl = document.getElementById("oracle-resp-body");
              const headersEl = document.getElementById("oracle-resp-headers");
              const readsEl = document.getElementById("oracle-resp-reads");
              if (!wireEl) return;

              loadedPreset = selectValue
                ? { value: selectValue, inputHex: String(inputHex || "").toLowerCase(), respond: respondSpec || null }
                : null;

              const bytes = hexToBytes(inputHex);
              const { text, crlfMode } = bytesToEditorText(bytes);
              wireEl.value = text;
              if (crlfEl) crlfEl.checked = crlfMode;
              if (presetEl) presetEl.value = selectValue || "";

              if (statusEl) statusEl.value = (respondSpec && respondSpec.status) ? String(respondSpec.status) : "200";
              if (bodyEl) bodyEl.value = (respondSpec && respondSpec.body) ? String(respondSpec.body) : "";
              if (headersEl) headersEl.value = formatRackHeadersInput(respondSpec && respondSpec.headers);
              if (readsEl) readsEl.checked = respondSpec && respondSpec.reads_body === false ? false : true;

              runOracle();
            }

            function initOracleExplorer() {
              const presetSelect = document.getElementById("oracle-preset");
              if (!presetSelect) return;

              const customOpt = document.createElement("option");
              customOpt.value = "";
              customOpt.textContent = "Custom input";
              presetSelect.appendChild(customOpt);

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
                  if (p) loadWireIntoOracle(p.input_hex, p.respond, val);
                } else if (val.startsWith("rule:")) {
                  const r = RULES[val.slice(5)];
                  if (r) loadWireIntoOracle(r.input_hex, null, val);
                }
              });

              const wireEl = document.getElementById("oracle-wire");
              const scheduleRun = () => {
                const bytes = encodeWireInput(wireEl.value, document.getElementById("oracle-crlf-mode")?.checked ?? true);
                const countEl = document.getElementById("oracle-byte-count");
                if (countEl) countEl.textContent = `${bytes.length} byte${bytes.length === 1 ? "" : "s"}`;
                syncPresetSelection(bytesToHex(bytes), readAppResponseConfig());
                clearTimeout(oracleDebounce);
                oracleDebounce = setTimeout(runOracle, 220);
              };
              wireEl?.addEventListener("input", scheduleRun);
              wireEl?.addEventListener("keydown", (e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  runOracle({ explicit: true });
                }
              });
              document.getElementById("oracle-crlf-mode")?.addEventListener("change", () => runOracle());
              document.getElementById("oracle-run-btn")?.addEventListener("click", () => runOracle({ explicit: true }));
              ["oracle-resp-status", "oracle-resp-body", "oracle-resp-headers"].forEach((id) => {
                document.getElementById(id)?.addEventListener("input", scheduleRun);
                document.getElementById(id)?.addEventListener("change", () => runOracle());
              });
              document.getElementById("oracle-resp-reads")?.addEventListener("change", () => runOracle());
              document.getElementById("oracle-resp-reset")?.addEventListener("click", () => {
                const statusEl = document.getElementById("oracle-resp-status");
                const headersEl = document.getElementById("oracle-resp-headers");
                const bodyEl = document.getElementById("oracle-resp-body");
                const readsEl = document.getElementById("oracle-resp-reads");
                if (statusEl) statusEl.value = "200";
                if (headersEl) headersEl.value = "";
                if (bodyEl) bodyEl.value = "";
                if (readsEl) readsEl.checked = true;
                runOracle({ explicit: true });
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

              // Initial selection from query params (?rule=..., ?preset=..., ?input=<hex>) or first curated preset
              const params = new URLSearchParams(window.location.search);
              const ruleParam = params.get("rule");
              const presetParam = params.get("preset");
              const inputParam = params.get("input");

              if (ruleParam && RULES[ruleParam]) {
                const r = RULES[ruleParam];
                loadWireIntoOracle(r.input_hex, null, `rule:${r.id}`);
              } else if (presetParam && ORACLE_PRESETS.some((p) => p.id === presetParam)) {
                const p = ORACLE_PRESETS.find((x) => x.id === presetParam);
                loadWireIntoOracle(p.input_hex, p.respond, `preset:${p.id}`);
              } else if (inputParam && /^[0-9a-fA-F]+$/.test(inputParam) && inputParam.length % 2 === 0) {
                loadWireIntoOracle(inputParam, null, "");
              } else if (ORACLE_PRESETS.length > 0) {
                const first = ORACLE_PRESETS[0];
                loadWireIntoOracle(first.input_hex, first.respond, `preset:${first.id}`);
              }

              // Probe local live Lean 4 oracle server if served over HTTP
              if (window.location.protocol === "http:" || window.location.protocol === "https:") {
                fetch("/api/oracle/health", { cache: "no-store" })
                  .then((r) => r.ok ? r.json() : null)
                  .then((info) => {
                    if (info && info.status === "ok") {
                      oracleLive = true;
                      const dot = document.getElementById("oracle-engine-dot");
                      const statusEl = document.getElementById("oracle-engine-status");
                      const labelEl = document.getElementById("oracle-engine-label");
                      dot?.classList.add("is-live");
                      statusEl?.classList.add("is-live");
                      if (statusEl) statusEl.title = `Connected to ${info.engine} (protocol ${info.protocol})`;
                      if (labelEl) labelEl.textContent = "Live Lean 4 oracle";
                      runOracle();
                    }
                  })
                  .catch(() => {});
              }
            }

            initOracleExplorer();
          </script>
        </body>
        </html>
      HTML
    end

    def write(out_path = File.join(@root, DEFAULT_OUT_REL), data: nil)
      data ||= build_data
      html = render_html(data)
      FileUtils.mkdir_p(File.dirname(out_path))
      File.write(out_path, html)
      data
    end

    private

    def safe_json_for_script(obj)
      JSON.generate(obj).gsub("</", '<\/').gsub("<!--", '<\!--')
    end
  end
end
