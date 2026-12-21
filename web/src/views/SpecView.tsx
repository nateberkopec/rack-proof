import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { InlineOracleDrawer } from "../components/InlineOracleDrawer";
import { handleSpaClick, SiteNav } from "../components/SiteNav";
import { loadDoc } from "../data";
import { highlightLean } from "../lib/leanHighlight";
import { buildUrl, type RouteState, type SpecRoute } from "../router";
import type { DocContent, DocSummary, FailureSample, LeanDecl, Manifest, Rule, RulesMap } from "../types";

interface SpecViewProps {
  route: SpecRoute;
  manifest: Manifest;
  rules: RulesMap;
  onNavigate: (next: RouteState, opts?: { replace?: boolean }) => void;
  onOpenPalette?: () => void;
}

function shortAnchor(fullAnchor: string, docId: string): string {
  const prefix = `${docId}--`;
  return fullAnchor.startsWith(prefix) ? fullAnchor.slice(prefix.length) : fullAnchor;
}

function buildDisputeUrl(rule: Rule, manifest: Manifest): string {
  const title = `Dispute expectation: ${rule.id}`;
  const leanLinks = rule.lean.map((d) => `- ${d.name}${d.url ? ` (${d.url})` : ""}`).join("\n");
  const failLines = manifest.servers
    .map((s) => {
      const res = rule.conformance?.[s];
      if (!res || res.status === "pass" || res.status === "na") return null;
      const sc = res.sample?.scenario ? ` (${res.sample.scenario})` : "";
      return `- ${s}: ${res.status} x${res.count}${sc}`;
    })
    .filter(Boolean)
    .join("\n");

  const body = [
    `Requirement: \`${rule.id}\` (${rule.level})`,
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
    failLines ? `\nServer failures:\n${failLines}` : "",
    "",
    "Why this expectation seems wrong:",
  ]
    .filter((l) => l !== null)
    .join("\n");

  return `${manifest.repo_url}/issues/new?title=${encodeURIComponent(title)}&body=${encodeURIComponent(body)}`;
}

function revealSectionTarget(el: HTMLElement | null) {
  let cur: HTMLElement | null = el;
  while (cur) {
    if (cur.tagName === "DETAILS" && cur.classList.contains("scope-out")) {
      (cur as HTMLDetailsElement).open = true;
    }
    cur = cur.parentElement;
  }
}

export function SpecView({ route, manifest, rules, onNavigate, onOpenPalette }: SpecViewProps) {
  const docsById = useMemo(() => {
    const map: Record<string, DocSummary> = {};
    for (const g of manifest.groups) {
      for (const d of g.docs) map[d.id] = d;
    }
    return map;
  }, [manifest]);

  // Reverse index: Lean symbol name -> { decl, ruleIds }
  const leanReverseIndex = useMemo(() => {
    const map = new Map<string, { decl: LeanDecl; ruleIds: string[] }>();
    for (const id of manifest.rule_order) {
      const r = rules[id];
      if (!r) continue;
      for (const d of r.lean) {
        const entry = map.get(d.name);
        if (entry) {
          if (!entry.ruleIds.includes(id)) entry.ruleIds.push(id);
        } else {
          map.set(d.name, { decl: d, ruleIds: [id] });
        }
      }
    }
    return map;
  }, [manifest.rule_order, rules]);

  const firstDocId = manifest.groups[0]?.docs[0]?.id || "";
  const activeRule = route.rule && rules[route.rule] ? rules[route.rule] : null;
  const activeDocId =
    (route.doc && docsById[route.doc] ? route.doc : null) ||
    (activeRule?.doc_id && docsById[activeRule.doc_id] ? activeRule.doc_id : null) ||
    firstDocId;
  const activeDocMeta = docsById[activeDocId] || null;

  const [docContent, setDocContent] = useState<DocContent | null>(null);
  const [docError, setDocError] = useState<string | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(Boolean(route.q));
  const [searchFocusIdx, setSearchFocusIdx] = useState(-1);
  const [ruleGroupIds, setRuleGroupIds] = useState<string[]>([]);

  const readerRef = useRef<HTMLDivElement>(null);
  const articleRef = useRef<HTMLDivElement>(null);
  const splitterRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const syncingDetailsRef = useRef(false);

  // Sync searchOpen with route.q
  useEffect(() => {
    setSearchOpen(Boolean(route.q));
    setSearchFocusIdx(-1);
  }, [route.q]);

  // Update document.title
  useEffect(() => {
    if (activeRule) {
      document.title = `${activeRule.id} — Rack Proof Specification`;
    } else if (activeDocMeta) {
      document.title = `${activeDocMeta.short_title} — Rack Proof Specification`;
    } else {
      document.title = "Rack Proof — Specification";
    }
  }, [activeRule?.id, activeDocMeta?.short_title]);

  // Lazy-load active document JSON
  useEffect(() => {
    if (!activeDocId) return;
    let cancelled = false;
    setDocError(null);
    loadDoc(activeDocId)
      .then((content) => {
        if (!cancelled) setDocContent(content);
      })
      .catch((err: Error) => {
        if (!cancelled) setDocError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [activeDocId]);

  // Sync rendered article DOM: selected sentence highlight, out-of-scope <details>,
  // multi-rule switcher chips, and scroll-into-view.
  useEffect(() => {
    const container = articleRef.current;
    if (!container || !docContent || docContent.id !== activeDocId) return;

    // 1. Sync selected sentence highlight, conformance overlay classes, and derive multi-rule group chips
    let firstMatchedSentence: HTMLElement | null = null;
    let derivedGroup: string[] = [];
    const sentenceEls = container.querySelectorAll<HTMLElement>(".spec-sentence");
    const overlayClasses = ["overlay-fail", "overlay-warn", "overlay-pass", "overlay-na"];
    sentenceEls.forEach((el) => {
      const ids = (el.dataset.rules || "").split(",").filter(Boolean);
      const isSelected = Boolean(activeRule && ids.includes(activeRule.id));
      el.classList.toggle("is-selected", isSelected);
      if (isSelected && !firstMatchedSentence) {
        firstMatchedSentence = el;
        derivedGroup = ids;
      }

      el.classList.remove(...overlayClasses);
      if (route.server) {
        const boundRules = ids.map((id) => rules[id]).filter(Boolean);
        const statuses = boundRules.map((r) => r.conformance?.[route.server!]?.status).filter(Boolean);
        if (statuses.includes("fail")) el.classList.add("overlay-fail");
        else if (statuses.includes("warn")) el.classList.add("overlay-warn");
        else if (statuses.includes("pass")) el.classList.add("overlay-pass");
        else if (statuses.includes("na")) el.classList.add("overlay-na");
      }
    });
    setRuleGroupIds(derivedGroup.length > 1 ? derivedGroup : activeRule ? [activeRule.id] : []);

    // Highlight active gap link if any
    container.querySelectorAll<HTMLElement>(".scope-gap-link").forEach((el) => {
      const full = el.dataset.gap || "";
      const short = shortAnchor(full, activeDocId);
      el.classList.toggle("is-selected", Boolean(route.gap && (route.gap === short || route.gap === full)));
    });

    // 2. Sync out-of-scope <details> from route.open
    const openSet = new Set(route.open || []);
    syncingDetailsRef.current = true;
    container.querySelectorAll<HTMLDetailsElement>("details.scope-out").forEach((det) => {
      const full = det.dataset.anchor || "";
      const short = shortAnchor(full, activeDocId);
      const shouldOpen = openSet.has(short) || openSet.has(full);
      if (det.open !== shouldOpen) {
        det.open = shouldOpen;
      }
    });
    syncingDetailsRef.current = false;

    // 3. Scroll target into view (section takes priority over rule)
    if (route.section) {
      const target = document.getElementById(route.section);
      if (target) {
        revealSectionTarget(target);
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } else if (firstMatchedSentence) {
      (firstMatchedSentence as HTMLElement).scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }, [docContent, activeDocId, activeRule?.id, route.section, route.gap, route.open?.join(","), route.server, rules]);

  // Event delegation on rendered spec HTML (.spec-sentence, .heading-anchor, details.scope-out)
  useEffect(() => {
    const container = articleRef.current;
    if (!container || !docContent) return;

    const onClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target) return;

      const sentenceBtn = target.closest<HTMLElement>(".spec-sentence");
      if (sentenceBtn) {
        const ids = (sentenceBtn.dataset.rules || "").split(",").filter(Boolean);
        if (ids.length > 0) {
          setRuleGroupIds(ids);
          const next: SpecRoute = {
            ...route,
            view: "spec",
            doc: activeDocId,
            rule: ids[0],
            gap: undefined,
            expand: undefined,
            oracle: route.oracle ? "1" : undefined,
          };
          onNavigate(next);
        }
        return;
      }

      const gapBtn = target.closest<HTMLElement>(".scope-gap-link");
      if (gapBtn && gapBtn.dataset.gap) {
        onNavigate({
          ...route,
          view: "spec",
          doc: activeDocId,
          rule: undefined,
          gap: shortAnchor(gapBtn.dataset.gap, activeDocId),
          expand: undefined,
          oracle: undefined,
        });
        return;
      }

      const headingAnchor = target.closest<HTMLAnchorElement>(".heading-anchor");
      if (headingAnchor) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        const section = headingAnchor.dataset.section || headingAnchor.getAttribute("href")?.slice(1);
        if (section) {
          onNavigate({ ...route, view: "spec", doc: activeDocId, section });
        }
      }
    };

    const onToggle = (e: Event) => {
      if (syncingDetailsRef.current) return;
      const det = e.target as HTMLDetailsElement | null;
      if (!det || det.tagName !== "DETAILS" || !det.classList.contains("scope-out")) return;
      const openAnchors: string[] = [];
      container.querySelectorAll<HTMLDetailsElement>("details.scope-out[open]").forEach((el) => {
        const full = el.dataset.anchor;
        if (full) openAnchors.push(shortAnchor(full, activeDocId));
      });
      onNavigate(
        {
          ...route,
          view: "spec",
          doc: activeDocId,
          open: openAnchors.length > 0 ? openAnchors : undefined,
        },
        { replace: true },
      );
    };

    container.addEventListener("click", onClick);
    container.addEventListener("toggle", onToggle, true);
    return () => {
      container.removeEventListener("click", onClick);
      container.removeEventListener("toggle", onToggle, true);
    };
  }, [docContent, activeDocId, route, onNavigate]);

  // Global keyboard shortcuts: /, j, k, Escape
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (e.key === "Escape") {
        setSearchOpen(false);
        setMobileOpen(false);
        if (route.q) {
          onNavigate({ ...route, view: "spec", doc: activeDocId, q: undefined }, { replace: true });
        }
        if (document.activeElement === searchInputRef.current) {
          searchInputRef.current?.blur();
        }
        return;
      }
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      } else if (e.key === "j" || e.key === "k") {
        const order = manifest.rule_order;
        if (order.length === 0) return;
        const delta = e.key === "j" ? 1 : -1;
        const cur = activeRule ? order.indexOf(activeRule.id) : -1;
        const nextId = order[(cur + delta + order.length) % order.length];
        const nextRule = rules[nextId];
        if (nextRule) {
          onNavigate({
            view: "spec",
            doc: nextRule.doc_id || activeDocId,
            rule: nextId,
          });
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [manifest.rule_order, activeRule?.id, activeDocId, route, rules, onNavigate]);

  // Draggable inspector resize splitter
  useEffect(() => {
    const splitter = splitterRef.current;
    if (!splitter) return;

    try {
      const saved = localStorage.getItem("rack-proof-inspector-w");
      if (saved) document.documentElement.style.setProperty("--inspector-w", saved);
    } catch {
      // ignore storage errors
    }

    let dragging = false;
    const onDown = (e: PointerEvent) => {
      dragging = true;
      splitter.classList.add("is-dragging");
      document.body.classList.add("is-resizing");
      splitter.setPointerCapture(e.pointerId);
    };
    const onMove = (e: PointerEvent) => {
      if (!dragging) return;
      const minW = 340;
      const maxW = Math.max(minW, Math.min(window.innerWidth - 360, 960));
      const nextW = Math.round(Math.min(maxW, Math.max(minW, window.innerWidth - e.clientX)));
      document.documentElement.style.setProperty("--inspector-w", `${nextW}px`);
    };
    const stopDrag = (e: PointerEvent) => {
      if (!dragging) return;
      dragging = false;
      splitter.classList.remove("is-dragging");
      document.body.classList.remove("is-resizing");
      try {
        const val = document.documentElement.style.getPropertyValue("--inspector-w");
        if (val) localStorage.setItem("rack-proof-inspector-w", val);
      } catch {
        // ignore
      }
      if (splitter.hasPointerCapture(e.pointerId)) {
        splitter.releasePointerCapture(e.pointerId);
      }
    };
    const onDblClick = () => {
      document.documentElement.style.removeProperty("--inspector-w");
      try {
        localStorage.removeItem("rack-proof-inspector-w");
      } catch {
        // ignore
      }
    };

    splitter.addEventListener("pointerdown", onDown);
    splitter.addEventListener("pointermove", onMove);
    splitter.addEventListener("pointerup", stopDrag);
    splitter.addEventListener("pointercancel", stopDrag);
    splitter.addEventListener("dblclick", onDblClick);
    return () => {
      splitter.removeEventListener("pointerdown", onDown);
      splitter.removeEventListener("pointermove", onMove);
      splitter.removeEventListener("pointerup", stopDrag);
      splitter.removeEventListener("pointercancel", stopDrag);
      splitter.removeEventListener("dblclick", onDblClick);
    };
  }, []);

  // Search hits
  const searchQuery = (route.q || "").trim().toLowerCase();
  const searchHits = useMemo(() => {
    if (!searchQuery) return [];
    return manifest.rule_order
      .map((id) => rules[id])
      .filter((r) => {
        if (!r) return false;
        return (
          (searchQuery === "all-fail" && Boolean(r.unanimous_fail)) ||
          r.id.toLowerCase().includes(searchQuery) ||
          r.text.toLowerCase().includes(searchQuery) ||
          r.doc_title.toLowerCase().includes(searchQuery) ||
          r.sentences.some((s) => s.toLowerCase().includes(searchQuery)) ||
          r.lean.some((d) => d.name.toLowerCase().includes(searchQuery))
        );
      })
      .slice(0, 15);
  }, [searchQuery, manifest.rule_order, rules]);

  const expandedSet = useMemo(() => new Set(route.expand || []), [route.expand?.join(",")]);

  const toggleExpand = (key: string, isOpen: boolean) => {
    const nextSet = new Set(expandedSet);
    if (isOpen) nextSet.add(key);
    else nextSet.delete(key);
    const list = Array.from(nextSet);
    onNavigate(
      {
        ...route,
        view: "spec",
        doc: activeDocId,
        expand: list.length > 0 ? list : undefined,
      },
      { replace: true },
    );
  };

  const renderFailureEntry = (s: FailureSample, label: string, keyPrefix: string) => {
    const inputLong = Boolean(s.input && (s.input.split("\n").length > 8 || s.input.length > 400));
    const wireKey = `wire:${keyPrefix}`;
    const reproKey = `repro:${keyPrefix}`;

    return (
      <>
        <div class="failure-meta">
          <strong>{label}</strong>
          {s.scenario && (
            <>
              {" · "}
              {s.scenario_url ? (
                <a href={s.scenario_url} target="_blank" rel="noopener" title="View test case JSON">
                  {s.scenario}
                </a>
              ) : (
                s.scenario
              )}
            </>
          )}
          {s.connections && s.connections > 1 ? ` · ${s.connections} connections` : null}
        </div>
        {s.description && <p class="example-desc">{s.description}</p>}
        {s.message && <p class="failure-msg">{s.message}</p>}
        {s.input &&
          (inputLong ? (
            <details
              class="repro-details"
              open={expandedSet.has(wireKey)}
              onToggle={(e) => toggleExpand(wireKey, (e.currentTarget as HTMLDetailsElement).open)}
            >
              <summary>Failing request</summary>
              <pre class="wire-box">{s.input}</pre>
            </details>
          ) : (
            <pre class="wire-box failure-wire">{s.input}</pre>
          ))}
        {s.expected && (
          <div class="failure-diff">
            <span class="failure-diff-label">Expected:</span> {s.expected}
          </div>
        )}
        {s.observed && (
          <div class="failure-diff">
            <span class="failure-diff-label">Observed:</span> {s.observed}
          </div>
        )}
        {s.reproduce && (
          <details
            class="repro-details"
            open={expandedSet.has(reproKey)}
            onToggle={(e) => toggleExpand(reproKey, (e.currentTarget as HTMLDetailsElement).open)}
          >
            <summary>Reproduce</summary>
            <pre class="wire-box">{s.reproduce}</pre>
          </details>
        )}
      </>
    );
  };

  const searchTrailing = (
    <div class="search-box">
      <input
        ref={searchInputRef}
        type="search"
        id="rule-search"
        class="search-input"
        placeholder="Search (/)"
        autocomplete="off"
        value={route.q || ""}
        onInput={(e) => {
          const val = (e.currentTarget as HTMLInputElement).value;
          const trimmed = val.trim();
          setSearchOpen(Boolean(trimmed));
          onNavigate(
            { ...route, view: "spec", doc: activeDocId, q: trimmed || undefined },
            { replace: true },
          );
        }}
        onFocus={() => {
          if (route.q) setSearchOpen(true);
        }}
        onKeyDown={(e) => {
          if (searchHits.length === 0) return;
          if (e.key === "ArrowDown") {
            e.preventDefault();
            setSearchFocusIdx((i) => (i + 1) % searchHits.length);
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setSearchFocusIdx((i) => (i - 1 + searchHits.length) % searchHits.length);
          } else if (e.key === "Enter") {
            e.preventDefault();
            const chosen = searchHits[searchFocusIdx >= 0 ? searchFocusIdx : 0];
            if (chosen) {
              setSearchOpen(false);
              onNavigate({
                view: "spec",
                doc: chosen.doc_id || activeDocId,
                rule: chosen.id,
              });
            }
          }
        }}
      />
      {searchOpen && searchQuery && (
        <div id="search-results" class="search-results">
          {searchHits.length === 0 ? (
            <div class="search-item">
              <span class="search-item-text">No matches.</span>
            </div>
          ) : (
            searchHits.map((r, idx) => (
              <button
                key={r.id}
                type="button"
                class={`search-item${idx === searchFocusIdx ? " is-focused" : ""}`}
                onClick={() => {
                  setSearchOpen(false);
                  onNavigate({
                    view: "spec",
                    doc: r.doc_id || activeDocId,
                    rule: r.id,
                  });
                }}
              >
                <span class="search-item-head">
                  <span class="search-item-id">{r.id}</span>
                  <span class="search-item-doc">{r.doc_title}</span>
                </span>
                <span class="search-item-text">{r.text}</span>
              </button>
            ))
          )}
        </div>
      )}
    </div>
  );

  const mobileLeading = (
    <button
      type="button"
      class="mobile-nav-btn"
      aria-expanded={mobileOpen}
      aria-controls="outline"
      onClick={() => setMobileOpen((o) => !o)}
    >
      Specs
    </button>
  );

  return (
    <div
      class="app-shell"
      onClick={(e) => {
        if (!(e.target as HTMLElement)?.closest(".search-box")) {
          if (searchOpen) setSearchOpen(false);
        }
      }}
    >
      <SiteNav
        active="spec"
        onNavigate={onNavigate}
        onOpenPalette={onOpenPalette}
        leading={mobileLeading}
        trailing={searchTrailing}
      />

      <div class="workbench">
        {mobileOpen && (
          <div
            class="mobile-backdrop"
            aria-hidden="true"
            onClick={() => setMobileOpen(false)}
          />
        )}
        <aside class={`outline${mobileOpen ? " is-open" : ""}`} id="outline" aria-label="Specification documents">
          <div class="mobile-drawer-head">
            <span class="mobile-drawer-title">Specifications</span>
            <button
              type="button"
              class="mobile-drawer-close"
              aria-label="Close specifications menu"
              onClick={() => setMobileOpen(false)}
            >
              Close
            </button>
          </div>
          <nav class="doc-tree" aria-label="Specification documents">
            {(() => {
              const renderDocLink = (d: DocSummary, labelTitle?: string, sub?: string) => {
                const target: SpecRoute = {
                  view: "spec",
                  doc: d.id,
                  rule: activeRule ? activeRule.id : undefined,
                  server: route.server,
                };
                return (
                  <a
                    key={d.id}
                    class={`nav-doc-btn${d.id === activeDocId ? " is-active" : ""}`}
                    href={buildUrl(target)}
                    title={d.title}
                    onClick={(e) => {
                      handleSpaClick(e, target, (next) => {
                        setMobileOpen(false);
                        if (readerRef.current) readerRef.current.scrollTop = 0;
                        onNavigate(next);
                      });
                    }}
                  >
                    <span class="nav-doc-label">
                      <span class="nav-doc-title">{labelTitle || d.short_title}</span>
                      {sub && <span class="nav-doc-sub">{sub}</span>}
                    </span>
                    {d.rule_count > 0 && <span class="nav-count">{d.rule_count}</span>}
                  </a>
                );
              };

              const renderGroupEntry = (group: Manifest["groups"][number]) => {
                if (group.docs.length === 1) {
                  const d = group.docs[0];
                  const title = group.id === "rack-spec" && d.rack_version ? `Rack ${d.rack_version}` : group.title;
                  const sub = group.id === "rack-spec" ? "" : group.sub;
                  return renderDocLink(d, title, sub);
                }
                const containsActive = group.docs.some((d) => d.id === activeDocId);
                return (
                  <details key={group.id} class="nav-group" open={containsActive || undefined}>
                    <summary class="nav-group-summary">
                      <span class="nav-group-title">
                        <span class="nav-caret">&#9656;</span>
                        {group.title}{" "}
                        {group.sub && <span class="nav-group-sub">{group.sub}</span>}
                      </span>
                      {group.rule_count > 0 && <span class="nav-count">{group.rule_count}</span>}
                    </summary>
                    <div class="nav-group-list">
                      {group.docs.map((d) => renderDocLink(d))}
                    </div>
                  </details>
                );
              };

              const sections: [string, Manifest["groups"]][] = [
                ["Rack", manifest.groups.filter((g) => g.category === "rack")],
                ["HTTP", manifest.groups.filter((g) => g.category === "http")],
                ["Security policy", manifest.groups.filter((g) => g.category === "security")],
              ];

              return sections
                .filter(([, list]) => list.length > 0)
                .map(([heading, secGroups]) => {
                  const primary = heading === "HTTP" ? secGroups.filter((g) => g.rule_count > 0) : secGroups;
                  const reference = heading === "HTTP" ? secGroups.filter((g) => g.rule_count === 0) : [];
                  const refOpen = reference.some((g) => g.docs.some((d) => d.id === activeDocId));

                  return (
                    <div key={heading} class="nav-section">
                      <div class="nav-section-heading">{heading}</div>
                      {primary.map((g) => renderGroupEntry(g))}
                      {reference.length > 1 ? (
                        <details class="nav-group" open={refOpen || undefined}>
                          <summary class="nav-group-summary">
                            <span class="nav-group-title">
                              <span class="nav-caret">&#9656;</span>
                              Reference RFCs
                            </span>
                            <span class="nav-count">{reference.length}</span>
                          </summary>
                          <div class="nav-group-list">
                            {reference.map((g) => renderGroupEntry(g))}
                          </div>
                        </details>
                      ) : (
                        reference.map((g) => renderGroupEntry(g))
                      )}
                    </div>
                  );
                });
            })()}
          </nav>

          {docContent && docContent.toc.length > 1 && (
            <div class="toc-block" id="toc-block">
              <div class="outline-heading">On this page</div>
              <nav class="toc-panel">
                {docContent.toc.map((t) => {
                  const scopeCls = t.out_of_scope
                    ? " is-out-of-scope"
                    : t.unmodeled
                      ? " is-unmodeled"
                      : t.partial
                        ? " is-partial"
                        : "";
                  const activeCls = route.section === t.anchor ? " is-active-section" : "";
                  const titleAttr =
                    t.out_of_scope && t.reason
                      ? `Out of scope: ${t.reason}`
                      : t.unmodeled && t.reason
                        ? `Unmodeled: ${t.reason}`
                        : t.partial && t.reason
                          ? `Partial: ${t.reason}`
                          : undefined;
                  const target: SpecRoute = {
                    ...route,
                    view: "spec",
                    doc: activeDocId,
                    section: t.anchor,
                  };
                  return (
                    <a
                      key={t.anchor}
                      class={`toc-link toc-l${t.level}${t.code ? " is-code" : ""}${scopeCls}${activeCls}`}
                      href={buildUrl(target)}
                      title={titleAttr}
                      onClick={(e) => {
                        handleSpaClick(e, target, (next) => {
                          setMobileOpen(false);
                          onNavigate(next);
                          const el = document.getElementById(t.anchor);
                          if (el) {
                            revealSectionTarget(el);
                            el.scrollIntoView({ behavior: "smooth", block: "start" });
                          }
                        });
                      }}
                    >
                      {t.title}
                    </a>
                  );
                })}
              </nav>
            </div>
          )}
        </aside>

        <main class="reader" id="reader" ref={readerRef}>
          {docError && <div class="error-state">{docError}</div>}
          {!docError && (!docContent || docContent.id !== activeDocId) && (
            <div class="loading-state">Loading specification…</div>
          )}
          {docContent && docContent.id === activeDocId && (
            <article class="spec-doc">
              <div class="doc-meta-bar">
                {docContent.rule_count > 0 && (
                  <span>
                    {docContent.rule_count} requirement{docContent.rule_count === 1 ? "" : "s"}
                  </span>
                )}
                {(docContent.out_of_scope_sections > 0 ||
                  docContent.unmodeled_sections > 0 ||
                  docContent.partial_sections > 0) && (
                  <span>
                    {" · "}
                    {docContent.in_scope_sections} in-scope
                    {docContent.partial_sections > 0 && (
                      <>
                        {", "}
                        <span class="doc-meta-partial">{docContent.partial_sections} partial</span>
                      </>
                    )}
                    {docContent.unmodeled_sections > 0 && (
                      <>
                        {", "}
                        <span class="doc-meta-unmodeled">{docContent.unmodeled_sections} unmodeled</span>
                      </>
                    )}
                    {", "}
                    {docContent.out_of_scope_sections} out-of-scope sections
                  </span>
                )}
                {docContent.source_url && (
                  <>
                    {" · "}
                    <a
                      class="doc-meta-link"
                      href={docContent.source_url}
                      target="_blank"
                      rel="noopener"
                    >
                      Upstream source
                    </a>
                  </>
                )}
              </div>
              {manifest.servers.length > 0 && (
                <div class="overlay-bar">
                  <label class="overlay-label" for="spec-overlay-server">
                    Show conformance as
                  </label>
                  <select
                    id="spec-overlay-server"
                    class="filter-select"
                    value={route.server || ""}
                    onChange={(e) => {
                      const val = (e.currentTarget as HTMLSelectElement).value || undefined;
                      onNavigate({
                        ...route,
                        view: "spec",
                        doc: activeDocId,
                        server: val,
                      });
                    }}
                  >
                    <option value="">None</option>
                    {manifest.servers.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  {route.server && (() => {
                    const docRules = manifest.rule_order
                      .map((id) => rules[id])
                      .filter((r) => r && r.doc_id === activeDocId);
                    const fails = docRules.filter((r) => r.conformance?.[route.server!]?.status === "fail").length;
                    const warns = docRules.filter((r) => r.conformance?.[route.server!]?.status === "warn").length;
                    return (
                      <span class="overlay-stat">
                        {fails} failed{warns > 0 ? `, ${warns} warn` : ""} in this doc
                      </span>
                    );
                  })()}
                </div>
              )}
              <div ref={articleRef} dangerouslySetInnerHTML={{ __html: docContent.html }} />
            </article>
          )}
        </main>

        <div
          class="splitter"
          id="splitter"
          ref={splitterRef}
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize inspector"
          title="Drag to resize (double-click to reset)"
        />

        {(() => {
          const activeGap =
            !activeRule && route.gap && docContent?.gaps
              ? docContent.gaps[route.gap] || docContent.gaps[`${activeDocId}--${route.gap}`]
              : null;
          const hasSelection = Boolean(
            activeRule || activeGap || (route.lean && leanReverseIndex.has(route.lean)),
          );
          const closeInspector = () =>
            onNavigate(
              {
                ...route,
                view: "spec",
                doc: activeDocId,
                rule: undefined,
                gap: undefined,
                lean: undefined,
                oracle: undefined,
                expand: undefined,
              },
              { replace: true },
            );
          const sheetTitle = activeRule
            ? activeRule.id
            : activeGap
              ? activeGap.title
              : route.lean || "Inspector";

          return (
            <>
              {hasSelection && (
                <div
                  class="mobile-inspector-backdrop"
                  aria-hidden="true"
                  onClick={closeInspector}
                />
              )}
              <aside
                class={`inspector${hasSelection ? " is-mobile-open" : ""}`}
                id="inspector"
                aria-live="polite"
              >
                {hasSelection && (
                  <div class="mobile-inspector-bar">
                    <div class="mobile-inspector-handle" aria-hidden="true" />
                    <div class="mobile-inspector-bar-row">
                      <span class="mobile-inspector-title">{sheetTitle}</span>
                      <button
                        type="button"
                        class="mobile-drawer-close"
                        aria-label="Close inspector"
                        onClick={closeInspector}
                      >
                        Close
                      </button>
                    </div>
                  </div>
                )}
          {route.lean && leanReverseIndex.has(route.lean) && (() => {
            const info = leanReverseIndex.get(route.lean)!;
            return (
              <div class="lean-xref-box">
                <div class="lean-xref-head">
                  <span class="lean-xref-title">
                    Lean symbol: <code>{info.decl.name}</code>
                  </span>
                  <button
                    type="button"
                    class="oracle-tool-btn"
                    onClick={() =>
                      onNavigate({ ...route, view: "spec", doc: activeDocId, lean: undefined }, { replace: true })
                    }
                  >
                    Close
                  </button>
                </div>
                <p class="lean-xref-sub">
                  Cited by {info.ruleIds.length} requirement{info.ruleIds.length === 1 ? "" : "s"}
                  {info.decl.url && (
                    <>
                      {" · "}
                      <a href={info.decl.url} target="_blank" rel="noopener">
                        {info.decl.file?.replace("formal/", "")}:{info.decl.start_line}
                      </a>
                    </>
                  )}
                </p>
                <div class="lean-xref-list">
                  {info.ruleIds.map((id) => {
                    const r = rules[id];
                    if (!r) return null;
                    const target: SpecRoute = {
                      ...route,
                      view: "spec",
                      doc: r.doc_id || activeDocId,
                      rule: r.id,
                    };
                    return (
                      <a
                        key={id}
                        class={`lean-xref-item${activeRule?.id === id ? " is-active" : ""}`}
                        href={buildUrl(target)}
                        onClick={(e) => handleSpaClick(e, target, onNavigate)}
                      >
                        <code>{r.id}</code>
                        <span>{r.doc_title}</span>
                      </a>
                    );
                  })}
                </div>
              </div>
            );
          })()}

          {!activeRule ? (() => {
            const activeGap =
              route.gap && docContent?.gaps
                ? docContent.gaps[route.gap] || docContent.gaps[`${activeDocId}--${route.gap}`]
                : null;
            if (activeGap) {
              return (
                <div class="gap-inspector">
                  <div class="inspector-header">
                    <span class="req-id">{activeGap.title}</span>
                    <span class="gap-status-tag">
                      {activeGap.kind === "unmodeled" ? "Not modeled" : "Partially modeled"}
                    </span>
                  </div>
                  <p class="req-summary">
                    {activeGap.kind === "unmodeled"
                      ? "This section is in scope for Rack Proof, but is not currently modeled in the Lean 4 oracle."
                      : "Some requirements in this section are wired to the Lean 4 oracle, while other parts are not yet modeled."}
                  </p>
                  {activeGap.reason && (
                    <div class="inspector-section">
                      <div class="section-title">Scope note</div>
                      <p class="req-summary" style="margin-bottom:0">{activeGap.reason}</p>
                    </div>
                  )}
                  <div class="inspector-section">
                    <a
                      class="results-section-link"
                      href={`${manifest.repo_url}/blob/${manifest.ref}/docs/scope.md`}
                      target="_blank"
                      rel="noopener"
                    >
                      View docs/scope.md on GitHub
                    </a>
                  </div>
                </div>
              );
            }
            return (
              <div class="inspector-empty">
                <h2>Select an underlined sentence</h2>
                <p>Click any underlined sentence in the specification to see its Lean 4 definition and test request.</p>
              </div>
            );
          })() : (
            <div>
              {ruleGroupIds.length > 1 && (
                <div class="rule-switcher">
                  {ruleGroupIds.map((id) => (
                    <button
                      key={id}
                      type="button"
                      class={`rule-chip${id === activeRule.id ? " is-active" : ""}`}
                      onClick={() =>
                        onNavigate({
                          ...route,
                          view: "spec",
                          doc: activeDocId,
                          rule: id,
                          expand: undefined,
                        })
                      }
                    >
                      {id}
                    </button>
                  ))}
                </div>
              )}

              <div class="inspector-header">
                <span class="req-id">
                  {activeRule.id}
                  <a
                    class="req-anchor"
                    href={buildUrl({ view: "spec", doc: activeRule.doc_id || activeDocId, rule: activeRule.id })}
                    aria-label="Permalink"
                    onClick={(e) =>
                      handleSpaClick(
                        e,
                        { view: "spec", doc: activeRule.doc_id || activeDocId, rule: activeRule.id },
                        onNavigate,
                      )
                    }
                  >
                    #
                  </a>
                </span>
                <span class="header-meta">
                  <span class={`level-tag ${activeRule.level}`}>
                    {activeRule.level === "must" ? "Must" : "Should"}
                  </span>
                  <a
                    class="dispute-link"
                    href={buildDisputeUrl(activeRule, manifest)}
                    target="_blank"
                    rel="noopener"
                    title="Report a suspected oracle or formalization bug"
                  >
                    Dispute
                  </a>
                </span>
              </div>

              <p class="req-summary">{activeRule.text}</p>

              {activeRule.interpretation && (
                <div
                  class="interpretation-box"
                  data-interpretation-kind={activeRule.interpretation.kind}
                >
                  <div class="interpretation-head">
                    <span class="interpretation-badge">
                      {activeRule.interpretation.kind_label || activeRule.interpretation.kind}
                    </span>
                    <span class="interpretation-summary">{activeRule.interpretation.summary}</span>
                  </div>
                  <p class="interpretation-rationale">{activeRule.interpretation.rationale}</p>
                  {activeRule.interpretation.references && activeRule.interpretation.references.length > 0 && (
                    <p class="interpretation-refs">
                      References: {activeRule.interpretation.references.join(", ")}
                    </p>
                  )}
                </div>
              )}

              {manifest.servers.length > 0 && activeRule.conformance && (
                <div class="inspector-section">
                  <div class="section-head-row">
                    <div class="section-title">Conformance</div>
                    {(() => {
                      const hasRow = manifest.servers.some((s) => {
                        const res = activeRule.conformance?.[s];
                        return res && (res.status === "fail" || res.status === "warn");
                      });
                      const resultsTarget: RouteState = hasRow
                        ? { view: "results", req: activeRule.id }
                        : { view: "results" };
                      return (
                        <a
                          class="results-section-link"
                          href={buildUrl(resultsTarget)}
                          onClick={(e) => handleSpaClick(e, resultsTarget, onNavigate)}
                        >
                          View in Results
                        </a>
                      );
                    })()}
                  </div>

                  <div class="conformance-list">
                    {manifest.servers.map((server) => {
                      const res = activeRule.conformance?.[server];
                      if (!res) return null;
                      const total = manifest.server_totals[server];
                      let label = "pass";
                      if (res.status === "na") label = "n/a";
                      else if (res.status === "fail") label = total ? `${res.count} / ${total} failed` : `${res.count} failed`;
                      else if (res.status === "warn") label = total ? `${res.count} / ${total} not followed` : `${res.count} not followed`;

                      return (
                        <span
                          key={server}
                          class={`server-result${res.status === "na" ? " is-na" : ""}`}
                          title={
                            res.status === "na"
                              ? "HTTP-only server (Rack requirements do not apply)"
                              : undefined
                          }
                        >
                          <span class="server-name">{server}</span>
                          <span class={`server-status ${res.status}`}>{label}</span>
                        </span>
                      );
                    })}
                  </div>

                  {(() => {
                    const naServers = manifest.servers.filter(
                      (s) => activeRule.conformance?.[s]?.status === "na",
                    );
                    if (naServers.length === 0) return null;
                    return (
                      <p class="conformance-note">
                        Rack-only requirement — not applicable to HTTP-only servers ({naServers.join(", ")}).
                      </p>
                    );
                  })()}

                  {(() => {
                    const failingServers = manifest.servers.filter((s) => {
                      const res = activeRule.conformance?.[s];
                      return res && ((res.samples && res.samples.length > 0) || res.sample);
                    });
                    if (failingServers.length === 0) return null;
                    return (
                      <div class="failure-samples">
                        {failingServers.map((server) => {
                          const res = activeRule.conformance![server];
                          const list =
                            res.samples && res.samples.length > 0
                              ? res.samples
                              : res.sample
                                ? [res.sample]
                                : [];
                          const first = list[0];
                          const rest = list.slice(1);
                          const moreKey = `more:${server}`;
                          const firstLabel =
                            res.count > 1
                              ? `${server} · Simplest failing test (1 of ${res.count})`
                              : server;

                          return (
                            <div key={server} class={`failure-sample ${res.status}`}>
                              {renderFailureEntry(first, firstLabel, `${server}:0`)}
                              {rest.length > 0 && (
                                <details
                                  class="more-failures"
                                  open={expandedSet.has(moreKey)}
                                  onToggle={(e) =>
                                    toggleExpand(moreKey, (e.currentTarget as HTMLDetailsElement).open)
                                  }
                                >
                                  <summary>
                                    {res.count > list.length
                                      ? `${rest.length} more failing test${rest.length === 1 ? "" : "s"} (showing ${list.length} of ${res.count})`
                                      : `${rest.length} more failing test${rest.length === 1 ? "" : "s"}`}
                                  </summary>
                                  <div class="more-failures-list">
                                    {rest.map((s, idx) => (
                                      <div key={idx}>
                                        {renderFailureEntry(
                                          s,
                                          `${server} · Test ${idx + 2} of ${res.count}`,
                                          `${server}:${idx + 1}`,
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                </details>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    );
                  })()}
                </div>
              )}

              <div class="inspector-section">
                <div class="section-title">Lean 4</div>
                {activeRule.lean.map((d) => {
                  const loc = d.file ? `${d.file.replace("formal/", "")}:${d.start_line}` : "";
                  const kindLabel = d.kind === "theorem" ? "theorem" : "def";
                  const citeCount = leanReverseIndex.get(d.name)?.ruleIds.length || 1;
                  return (
                    <div key={d.name} class="lean-decl">
                      <div class="lean-decl-head">
                        <button
                          type="button"
                          class={`lean-symbol-btn${route.lean === d.name ? " is-active" : ""}`}
                          title="Find all requirements citing this Lean declaration"
                          onClick={() =>
                            onNavigate({
                              ...route,
                              view: "spec",
                              doc: activeDocId,
                              lean: route.lean === d.name ? undefined : d.name,
                            })
                          }
                        >
                          <span class="lean-kind">{kindLabel}</span>
                          {d.name}
                          {citeCount > 1 && <span class="lean-cite-count">{citeCount}</span>}
                        </button>
                        {d.url && (
                          <a class="lean-link" href={d.url} target="_blank" rel="noopener">
                            {loc}
                          </a>
                        )}
                      </div>
                      <pre class="lean-code">
                        <code dangerouslySetInnerHTML={{ __html: highlightLean(d.code) }} />
                      </pre>
                    </div>
                  );
                })}
              </div>

              <div class="inspector-section">
                <div class="section-head-row">
                  <div class="section-title">HTTP request</div>
                  <span class="inline-oracle-actions">
                    <button
                      type="button"
                      class={`oracle-tool-btn${route.oracle ? " is-active" : ""}`}
                      onClick={() =>
                        onNavigate({
                          ...route,
                          view: "spec",
                          doc: activeDocId,
                          oracle: route.oracle ? undefined : "1",
                        })
                      }
                    >
                      {route.oracle ? "Hide inline" : "Try inline"}
                    </button>
                    <a
                      class="open-oracle-link"
                      href={buildUrl({ view: "oracle", rule: activeRule.id })}
                      onClick={(e) =>
                        handleSpaClick(e, { view: "oracle", rule: activeRule.id }, onNavigate)
                      }
                    >
                      Open in Oracle
                    </a>
                  </span>
                </div>
                <pre class="wire-box">{activeRule.input}</pre>
                {activeRule.respond && <p class="respond-note">App returns: {activeRule.respond}</p>}
                {activeRule.verdict && (
                  <p class="verdict-note">
                    <strong>Oracle:</strong> {activeRule.verdict}
                  </p>
                )}

                {route.oracle && (
                  <InlineOracleDrawer
                    rule={activeRule}
                    oracleParam={route.oracle}
                    onUpdateHex={(nextParam) =>
                      onNavigate(
                        { ...route, view: "spec", doc: activeDocId, oracle: nextParam },
                        { replace: true },
                      )
                    }
                    onClose={() =>
                      onNavigate(
                        { ...route, view: "spec", doc: activeDocId, oracle: undefined },
                        { replace: true },
                      )
                    }
                    onNavigate={onNavigate}
                  />
                )}

                {activeRule.examples.length > 0 && (
                  <details
                    class="examples-details"
                    open={expandedSet.has("examples")}
                    onToggle={(e) =>
                      toggleExpand("examples", (e.currentTarget as HTMLDetailsElement).open)
                    }
                  >
                    <summary>Boundary examples ({activeRule.examples.length})</summary>
                    <div class="example-list">
                      {activeRule.examples.map((ex) => (
                        <div key={ex.id} class="example-item">
                          <div class="example-head">
                            <a href={ex.url} target="_blank" rel="noopener">
                              {ex.id}
                            </a>
                            {ex.input_hex && (
                              <a
                                class="results-section-link"
                                href={buildUrl({ view: "oracle", input: ex.input_hex })}
                                onClick={(e) =>
                                  handleSpaClick(
                                    e,
                                    { view: "oracle", input: ex.input_hex },
                                    onNavigate,
                                  )
                                }
                              >
                                Open in Oracle
                              </a>
                            )}
                          </div>
                          {ex.description && <p class="example-desc">{ex.description}</p>}
                          <pre class="wire-box">{ex.input}</pre>
                          <p class="example-verdict">
                            <strong>Oracle:</strong> {ex.verdict}
                          </p>
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            </div>
          )}
              </aside>
            </>
          );
        })()}
      </div>
    </div>
  );
}
