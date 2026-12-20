# frozen_string_literal: true

require "erb"

module RackProof
  # Shared top-level navigation chrome rendered across all static web artifacts:
  # Results (index.html), Spec (spec.html), and Oracle (oracle.html).
  module SiteNav
    ITEMS = [
      { key: :results, label: "Results", href: "index.html" },
      { key: :spec, label: "Spec", href: "spec.html" },
      { key: :oracle, label: "Oracle", href: "oracle.html" }
    ].freeze

    def self.render(active:, leading_html: nil, trailing_html: nil)
      active_key = active.to_sym
      links = ITEMS.map do |item|
        is_active = item[:key] == active_key
        cls = is_active ? "site-nav-link is-active" : "site-nav-link"
        aria = is_active ? ' aria-current="page"' : ""
        %(<a class="#{cls}" href="#{ERB::Util.html_escape(item[:href])}"#{aria}>#{ERB::Util.html_escape(item[:label])}</a>)
      end.join("\n          ")

      parts = []
      parts << leading_html if leading_html && !leading_html.empty?
      parts << '<a class="site-brand" href="index.html">Rack Proof</a>'
      parts << <<~HTML.chomp
        <nav class="site-nav" aria-label="Primary">
          #{links}
        </nav>
      HTML
      if trailing_html && !trailing_html.empty?
        parts << <<~HTML.chomp
          <div class="site-topbar-right">
            #{trailing_html}
          </div>
        HTML
      end

      <<~HTML
        <header class="site-topbar">
          #{parts.join("\n  ")}
        </header>
      HTML
    end

    def self.css
      <<~CSS
        /* Shared top-level navigation bar */
        .site-topbar {
          display: flex;
          align-items: center;
          gap: 1rem;
          padding: 0 1.15rem;
          min-height: 48px;
          background: var(--bg);
          border-bottom: 1px solid var(--border);
          flex-wrap: wrap;
          z-index: 20;
        }

        .site-brand {
          font-weight: 600;
          font-size: 0.95rem;
          color: var(--fg);
          text-decoration: none;
          white-space: nowrap;
          flex-shrink: 0;
        }

        .site-brand:hover {
          color: var(--link, var(--must));
        }

        .site-nav {
          display: flex;
          align-items: stretch;
          gap: 0.15rem;
          align-self: stretch;
        }

        .site-nav-link {
          display: inline-flex;
          align-items: center;
          padding: 0.65rem 0.7rem;
          font-size: 0.84rem;
          font-weight: 500;
          color: var(--muted);
          text-decoration: none;
          border-bottom: 2px solid transparent;
          margin-bottom: -1px;
          white-space: nowrap;
          transition: color 120ms ease, border-color 120ms ease;
        }

        .site-nav-link:hover {
          color: var(--fg);
        }

        .site-nav-link.is-active {
          color: var(--fg);
          font-weight: 600;
          border-bottom-color: var(--link, var(--must));
        }

        .site-topbar-right {
          margin-left: auto;
          display: flex;
          align-items: center;
          gap: 0.75rem;
          padding: 0.35rem 0;
        }
      CSS
    end
  end
end
