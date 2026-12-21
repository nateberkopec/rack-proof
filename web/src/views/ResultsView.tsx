import { useEffect, useMemo, useState } from "preact/hooks";
import { handleSpaClick, SiteNav } from "../components/SiteNav";
import { loadConformance } from "../data";
import { assetUrl, buildUrl, type ResultsRoute, type RouteState } from "../router";
import type { ConformanceData, Manifest, RulesMap, ServerSummary } from "../types";

interface ResultsViewProps {
  route: ResultsRoute;
  manifest: Manifest;
  rules: RulesMap;
  onNavigate: (next: RouteState, opts?: { replace?: boolean }) => void;
  onOpenPalette?: () => void;
}

const CATEGORY_LABELS: Record<"http" | "rack" | "security", string> = {
  http: "HTTP",
  rack: "Rack",
  security: "Security policy",
};

function renderCategoryBadge(s: ServerSummary, cat: "http" | "rack" | "security") {
  if (s.scope === "http" && cat === "rack") {
    return (
      <span class="badge na" title="HTTP-only server (not a Rack server)">
        n/a
      </span>
    );
  }
  const c = s.requirements?.categories?.[cat];
  if (!c) {
    const count = Object.values(s.violated).filter((v) => v.category === cat).length;
    return count === 0 ? (
      <span class="badge pass">pass</span>
    ) : (
      <span class="badge fail">fail ({count})</span>
    );
  }
  if (c.violated === 0) {
    return <span class="badge pass">{c.total !== null ? `${c.passed} / ${c.total}` : "pass"}</span>;
  }
  return (
    <span
      class="badge fail"
      title={c.total !== null ? `${c.violated} of ${c.total} ${CATEGORY_LABELS[cat]} requirements violated` : undefined}
    >
      {c.total !== null ? `${c.passed} / ${c.total}` : `fail (${c.violated})`}
    </span>
  );
}

export function ResultsView({ route, manifest, rules, onNavigate, onOpenPalette }: ResultsViewProps) {
  const [data, setData] = useState<ConformanceData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    document.title = "Rack Proof — Conformance Results";
  }, []);

  useEffect(() => {
    let cancelled = false;
    loadConformance()
      .then((d) => { if (!cancelled) setData(d); })
      .catch((err: Error) => { if (!cancelled) setError(err.message); });
    return () => { cancelled = true; };
  }, []);

  // Scroll to #req-<ID> if present
  useEffect(() => {
    if (!data || !route.req) return;
    const row = document.getElementById(`req-${route.req}`);
    if (row) row.scrollIntoView({ behavior: "smooth", block: "center" });
  }, [data, route.req]);

  const unanimousSet = useMemo(() => new Set(data?.unanimous || []), [data]);

  const visibleServers = useMemo(() => {
    if (!data) return [];
    if (!route.servers || route.servers.length === 0) return data.servers;
    const allow = new Set(route.servers);
    const filtered = data.servers.filter((s) => allow.has(s.server));
    return filtered.length > 0 ? filtered : data.servers;
  }, [data, route.servers?.join(",")]);

  const violatedIds = useMemo(() => {
    if (!data) return [];
    const set = new Set<string>();
    for (const s of visibleServers) {
      for (const id of Object.keys(s.violated)) set.add(id);
    }
    return Array.from(set).sort();
  }, [data, visibleServers]);

  const recommendedIds = useMemo(() => {
    if (!data) return [];
    const set = new Set<string>();
    for (const s of visibleServers) {
      for (const id of Object.keys(s.recommended)) set.add(id);
    }
    return Array.from(set).sort();
  }, [data, visibleServers]);

  const qLower = (route.q || "").trim().toLowerCase();

  const matchesFilter = (id: string, category: "http" | "rack" | "security", level: "must" | "should") => {
    if (route.category && route.category !== category) return false;
    if (route.level && route.level !== level) return false;
    if (route.only === "unanimous" && !unanimousSet.has(id)) return false;
    if (route.only === "divergent" && !data?.interpretations?.[id]) return false;
    if (qLower) {
      const r = rules[id];
      const hit =
        id.toLowerCase().includes(qLower) ||
        Boolean(r?.text.toLowerCase().includes(qLower)) ||
        Boolean(r?.doc_title.toLowerCase().includes(qLower));
      if (!hit) return false;
    }
    return true;
  };

  const filteredViolated = useMemo(() => {
    if (!data) return [];
    return violatedIds.filter((id) => {
      const cat =
        rules[id]?.category ||
        data.servers.find((s) => s.violated[id])?.violated[id]?.category ||
        "http";
      return matchesFilter(id, cat, "must");
    });
  }, [data, violatedIds, route.category, route.level, route.only, qLower, rules]);

  const filteredRecommended = useMemo(() => {
    if (!data) return [];
    return recommendedIds.filter((id) => {
      const cat = rules[id]?.category || (id.startsWith("RACK-") ? "rack" : "http");
      return matchesFilter(id, cat, "should");
    });
  }, [data, recommendedIds, route.category, route.level, route.only, qLower, rules]);

  const hasActiveFilters = Boolean(
    route.category || route.level || route.only || route.q || (route.servers && route.servers.length > 0),
  );

  const renderReqCell = (id: string) => {
    const r = rules[id];
    const target: RouteState = { view: "spec", doc: r?.doc_id || undefined, rule: id };
    const isAllFail = visibleServers.length >= 2 && unanimousSet.has(id);
    const interp = data?.interpretations?.[id];

    return (
      <>
        <a href={buildUrl(target)} onClick={(e) => handleSpaClick(e, target, onNavigate)}>
          <code>{id}</code>
        </a>
        {isAllFail && (
          <span
            class="all-fail-tag"
            title="Every applicable server failed at least one shared scenario for this requirement"
          >
            all fail
          </span>
        )}
        {interp && (
          <span class="level4-tag" title={interp.summary}>
            {(interp.kind_label || interp.kind).toLowerCase()}
          </span>
        )}
      </>
    );
  };

  return (
    <div class="app-shell is-scroll">
      <SiteNav active="results" onNavigate={onNavigate} onOpenPalette={onOpenPalette} />

      <main class="results-page">
        <div class="results-header">
          <h1>Conformance Results</h1>
          {data && (
            <p class="results-meta">
              Rack Proof {data.rack_proof_version}
              {data.commit && (
                <>
                  {" · commit "}
                  <code>{data.commit.slice(0, 12)}</code>
                </>
              )}
              {data.seed !== null && (
                <>
                  {" · seed "}
                  <code>{data.seed}</code>
                </>
              )}
              {" · "}
              {manifest.stats.rule_count} formalized requirements ({manifest.stats.must_count} must,{" "}
              {manifest.stats.should_count} should)
            </p>
          )}
        </div>

        {error && <div class="error-state">{error}</div>}
        {!error && !data && <div class="loading-state">Loading conformance results…</div>}

        {data && data.servers.length === 0 && (
          <div class="results-empty">
            <p style="margin-top:0">
              No conformance report JSON files were included in this build (<code>tmp/reports/*.json</code>).
            </p>
            <p style="margin-bottom:0">
              Explore the{" "}
              <a
                href={buildUrl({ view: "spec" })}
                onClick={(e) => handleSpaClick(e, { view: "spec" }, onNavigate)}
              >
                Specification workbench
              </a>{" "}
              or try raw HTTP requests in the{" "}
              <a
                href={buildUrl({ view: "oracle" })}
                onClick={(e) => handleSpaClick(e, { view: "oracle" }, onNavigate)}
              >
                Lean 4 Oracle
              </a>
              .
            </p>
          </div>
        )}

        {data && data.servers.length > 0 && (
          <>
            <div class="results-downloads">
              <a href={assetUrl("RESULTS.md")}>RESULTS.md</a>
              <a href={assetUrl("results.json")}>results.json</a>
              {data.servers.map((s) => (
                <a key={s.server} href={assetUrl(`reports/${encodeURIComponent(s.server)}.json`)}>
                  {s.server}.json
                </a>
              ))}
            </div>

            <div class="table-wrap results-desktop-table">
              <table class="results-table">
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
                  {visibleServers.map((s) => {
                    const reqs = s.requirements;
                    const pct =
                      reqs && reqs.total && reqs.passed !== null
                        ? `${Math.round((reqs.passed * 100) / reqs.total)}%`
                        : null;
                    return (
                      <tr key={s.server}>
                        <td>
                          <strong>{s.server}</strong>
                        </td>
                        <td>
                          <code>{s.version || "—"}</code>
                        </td>
                        <td class="num">
                          {reqs && reqs.total !== null ? (
                            <>
                              <strong>
                                {reqs.passed} / {reqs.total}
                              </strong>{" "}
                              {pct && <span style="color:var(--muted)">({pct})</span>}
                            </>
                          ) : (
                            `${Object.keys(s.violated).length} violated`
                          )}
                        </td>
                        <td>{renderCategoryBadge(s, "http")}</td>
                        <td>{renderCategoryBadge(s, "rack")}</td>
                        <td>{renderCategoryBadge(s, "security")}</td>
                        <td class="num">{s.scenarios ?? "—"}</td>
                        <td class="num">{s.unsupported ?? "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div class="server-cards">
              {visibleServers.map((s) => {
                const reqs = s.requirements;
                const pctNum =
                  reqs && reqs.total && reqs.passed !== null
                    ? Math.round((reqs.passed * 100) / reqs.total)
                    : null;
                return (
                  <div key={s.server} class="server-card">
                    <div class="server-card-head">
                      <div class="server-card-title">
                        <strong>{s.server}</strong>
                        {s.version && <code class="server-card-version">{s.version}</code>}
                      </div>
                      <div class="server-card-score">
                        {reqs && reqs.total !== null ? (
                          <>
                            <strong>
                              {reqs.passed}/{reqs.total}
                            </strong>
                            {pctNum !== null && <span class="server-card-pct">{pctNum}%</span>}
                          </>
                        ) : (
                          `${Object.keys(s.violated).length} violated`
                        )}
                      </div>
                    </div>
                    {pctNum !== null && (
                      <div class="server-card-bar" aria-hidden="true">
                        <div
                          class={`server-card-bar-fill${pctNum >= 95 ? " is-high" : ""}`}
                          style={`width:${pctNum}%`}
                        />
                      </div>
                    )}
                    <div class="server-card-cats">
                      <span class="server-card-cat">
                        <span class="server-card-cat-label">HTTP</span>
                        {renderCategoryBadge(s, "http")}
                      </span>
                      <span class="server-card-cat">
                        <span class="server-card-cat-label">Rack</span>
                        {renderCategoryBadge(s, "rack")}
                      </span>
                      <span class="server-card-cat">
                        <span class="server-card-cat-label">Security</span>
                        {renderCategoryBadge(s, "security")}
                      </span>
                    </div>
                    <div class="server-card-meta">
                      <span>{s.scenarios ?? "—"} scenarios</span>
                      <span>·</span>
                      <span>{s.unsupported ?? "—"} unsupported</span>
                    </div>
                  </div>
                );
              })}
            </div>

            <div class="results-filters" style="margin-top:1.5rem">
              <input
                type="search"
                class="filter-input"
                placeholder="Filter requirements…"
                value={route.q || ""}
                onInput={(e) => {
                  const v = (e.currentTarget as HTMLInputElement).value.trim();
                  onNavigate({ ...route, view: "results", q: v || undefined }, { replace: true });
                }}
              />
              <select
                class="filter-select"
                aria-label="Category filter"
                value={route.category || ""}
                onChange={(e) => {
                  const v = (e.currentTarget as HTMLSelectElement).value;
                  onNavigate({
                    ...route,
                    view: "results",
                    category: (v || undefined) as ResultsRoute["category"],
                  });
                }}
              >
                <option value="">All categories</option>
                <option value="http">HTTP</option>
                <option value="rack">Rack</option>
                <option value="security">Security policy</option>
              </select>
              <select
                class="filter-select"
                aria-label="Level filter"
                value={route.level || ""}
                onChange={(e) => {
                  const v = (e.currentTarget as HTMLSelectElement).value;
                  onNavigate({
                    ...route,
                    view: "results",
                    level: (v || undefined) as ResultsRoute["level"],
                  });
                }}
              >
                <option value="">Must &amp; Should</option>
                <option value="must">Must (violations)</option>
                <option value="should">Should (recommendations)</option>
              </select>
              <select
                class="filter-select"
                aria-label="Special filter"
                value={route.only || ""}
                onChange={(e) => {
                  const v = (e.currentTarget as HTMLSelectElement).value;
                  onNavigate({
                    ...route,
                    view: "results",
                    only: (v || undefined) as ResultsRoute["only"],
                  });
                }}
              >
                <option value="">All findings</option>
                <option value="unanimous">All servers fail</option>
                <option value="divergent">Documented divergences</option>
              </select>
              {hasActiveFilters && (
                <button
                  type="button"
                  class="filter-reset-btn"
                  onClick={() => onNavigate({ view: "results" })}
                >
                  Clear filters
                </button>
              )}
            </div>

            {route.level !== "should" && (
              <section class="results-section">
                <h2>Requirements violated ({filteredViolated.length})</h2>
                <p class="results-section-note">
                  Numbers are failing scenarios for each violated requirement. Click any requirement ID to inspect its spec clause and Lean 4 proof.
                </p>
                <div class="table-wrap results-desktop-table">
                  <table class="results-table results-matrix-table">
                    <thead>
                      <tr>
                        <th>Requirement</th>
                        <th>Category</th>
                        {visibleServers.map((s) => (
                          <th key={s.server} class="num">
                            {s.server}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredViolated.map((id) => {
                        const cat =
                          rules[id]?.category ||
                          data.servers.find((s) => s.violated[id])?.violated[id]?.category ||
                          "http";
                        return (
                          <tr
                            key={id}
                            id={`req-${id}`}
                            class={route.req === id ? "is-highlighted" : undefined}
                          >
                            <td>{renderReqCell(id)}</td>
                            <td>{CATEGORY_LABELS[cat]}</td>
                            {visibleServers.map((s) => {
                              if (s.scope === "http" && cat === "rack") {
                                return (
                                  <td
                                    key={s.server}
                                    class="num na"
                                    title="HTTP-only server (Rack requirements do not apply)"
                                  >
                                    n/a
                                  </td>
                                );
                              }
                              const count = s.violated[id]?.count || 0;
                              return (
                                <td key={s.server} class={`num ${count > 0 ? "nonzero" : "zero"}`}>
                                  {count}
                                </td>
                              );
                            })}
                          </tr>
                        );
                      })}
                      {filteredViolated.length === 0 && (
                        <tr>
                          <td colSpan={2 + visibleServers.length} style="color:var(--muted)">
                            No violated requirements match the current filters.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <div class="finding-cards">
                  {filteredViolated.map((id) => {
                    const cat =
                      rules[id]?.category ||
                      data.servers.find((s) => s.violated[id])?.violated[id]?.category ||
                      "http";
                    const failing = visibleServers.filter(
                      (s) => !(s.scope === "http" && cat === "rack") && (s.violated[id]?.count || 0) > 0,
                    );
                    return (
                      <div
                        key={id}
                        class={`finding-card${route.req === id ? " is-highlighted" : ""}`}
                      >
                        <div class="finding-card-head">
                          <div class="finding-card-req">{renderReqCell(id)}</div>
                          <span class="finding-card-cat">{CATEGORY_LABELS[cat]}</span>
                        </div>
                        <div class="finding-card-servers">
                          {failing.map((s) => (
                            <span key={s.server} class="finding-server-pill is-fail">
                              <span class="finding-server-name">{s.server}</span>
                              <span class="finding-server-count">{s.violated[id]!.count}</span>
                            </span>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                  {filteredViolated.length === 0 && (
                    <div class="finding-card-empty">
                      No violated requirements match the current filters.
                    </div>
                  )}
                </div>
              </section>
            )}

            {route.level !== "must" && recommendedIds.length > 0 && (
              <section class="results-section">
                <h2>Recommendations not followed ({filteredRecommended.length})</h2>
                <p class="results-section-note">
                  These are &ldquo;should&rdquo;-level requirements. They do not affect a server&rsquo;s pass/fail result.
                </p>
                <div class="table-wrap results-desktop-table">
                  <table class="results-table results-matrix-table">
                    <thead>
                      <tr>
                        <th>Recommendation</th>
                        {visibleServers.map((s) => (
                          <th key={s.server} class="num">
                            {s.server}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRecommended.map((id) => (
                        <tr
                          key={id}
                          id={`req-${id}`}
                          class={route.req === id ? "is-highlighted" : undefined}
                        >
                          <td>{renderReqCell(id)}</td>
                          {visibleServers.map((s) => {
                            if (s.scope === "http" && id.startsWith("RACK-")) {
                              return (
                                <td
                                  key={s.server}
                                  class="num na"
                                  title="HTTP-only server (Rack requirements do not apply)"
                                >
                                  n/a
                                </td>
                              );
                            }
                            const count = s.recommended[id] || 0;
                            return (
                              <td key={s.server} class={`num ${count > 0 ? "nonzero" : "zero"}`}>
                                {count}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                      {filteredRecommended.length === 0 && (
                        <tr>
                          <td colSpan={1 + visibleServers.length} style="color:var(--muted)">
                            No recommendations match the current filters.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <div class="finding-cards">
                  {filteredRecommended.map((id) => {
                    const failing = visibleServers.filter(
                      (s) => !(s.scope === "http" && id.startsWith("RACK-")) && (s.recommended[id] || 0) > 0,
                    );
                    return (
                      <div
                        key={id}
                        class={`finding-card${route.req === id ? " is-highlighted" : ""}`}
                      >
                        <div class="finding-card-head">
                          <div class="finding-card-req">{renderReqCell(id)}</div>
                        </div>
                        <div class="finding-card-servers">
                          {failing.map((s) => (
                            <span key={s.server} class="finding-server-pill is-warn">
                              <span class="finding-server-name">{s.server}</span>
                              <span class="finding-server-count">{s.recommended[id]}</span>
                            </span>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                  {filteredRecommended.length === 0 && (
                    <div class="finding-card-empty">
                      No recommendations match the current filters.
                    </div>
                  )}
                </div>
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}
