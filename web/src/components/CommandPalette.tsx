import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { RouteState } from "../router";
import type { Manifest, RulesMap } from "../types";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  manifest: Manifest;
  rules: RulesMap;
  onNavigate: (next: RouteState) => void;
}

interface PaletteItem {
  key: string;
  kind: "Rule" | "Spec" | "Lean" | "Server" | "View";
  title: string;
  subtitle: string;
  searchText: string;
  target: RouteState;
}

export function CommandPalette({ open, onClose, manifest, rules, onNavigate }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [focusIdx, setFocusIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const firstDocId = manifest.groups[0]?.docs[0]?.id;

  const allItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [
      {
        key: "view:results",
        kind: "View",
        title: "Conformance Results",
        subtitle: "Server matrix and findings",
        searchText: "results conformance matrix servers",
        target: { view: "results" },
      },
      {
        key: "view:spec",
        kind: "View",
        title: "Specification Workbench",
        subtitle: "Verbatim RFCs, Rack spec, and Lean 4 proofs",
        searchText: "spec specification rfc rack",
        target: { view: "spec", doc: firstDocId },
      },
      {
        key: "view:oracle",
        kind: "View",
        title: "Lean 4 Oracle",
        subtitle: "Interactive raw HTTP wire byte evaluator",
        searchText: "oracle live judge wire bytes",
        target: { view: "oracle" },
      },
    ];

    for (const s of manifest.servers) {
      items.push({
        key: `server:${s}`,
        kind: "Server",
        title: `Overlay: ${s}`,
        subtitle: `Highlight ${s} conformance in Spec view`,
        searchText: `server overlay ${s} failures conformance`,
        target: { view: "spec", doc: firstDocId, server: s },
      });
    }

    for (const g of manifest.groups) {
      for (const d of g.docs) {
        items.push({
          key: `doc:${d.id}`,
          kind: "Spec",
          title: d.title,
          subtitle: `${d.rule_count} requirements · ${d.path}`,
          searchText: `${d.id} ${d.title} ${d.short_title} ${d.path} ${g.title} ${g.sub}`.toLowerCase(),
          target: { view: "spec", doc: d.id },
        });
      }
    }

    const leanToRules = new Map<string, { file?: string | null; ruleIds: string[]; docId?: string | null }>();
    for (const id of manifest.rule_order) {
      const r = rules[id];
      if (!r) continue;
      items.push({
        key: `rule:${r.id}`,
        kind: "Rule",
        title: r.id,
        subtitle: `${r.doc_title} — ${r.text}`,
        searchText: `${r.id} ${r.text} ${r.doc_title} ${r.unanimous_fail ? "all-fail" : ""}`.toLowerCase(),
        target: { view: "spec", doc: r.doc_id || undefined, rule: r.id },
      });
      for (const d of r.lean) {
        const existing = leanToRules.get(d.name);
        if (existing) {
          existing.ruleIds.push(r.id);
        } else {
          leanToRules.set(d.name, { file: d.file, ruleIds: [r.id], docId: r.doc_id });
        }
      }
    }

    for (const [name, info] of leanToRules.entries()) {
      items.push({
        key: `lean:${name}`,
        kind: "Lean",
        title: name,
        subtitle: `${info.ruleIds.length} requirement${info.ruleIds.length === 1 ? "" : "s"}${info.file ? ` · ${info.file.replace("formal/", "")}` : ""}`,
        searchText: `lean ${name} ${info.file || ""} ${info.ruleIds.join(" ")}`.toLowerCase(),
        target: {
          view: "spec",
          doc: info.docId || firstDocId,
          rule: info.ruleIds[0],
          lean: name,
        },
      });
    }

    return items;
  }, [manifest, rules, firstDocId]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems.slice(0, 12);
    const terms = q.split(/\s+/).filter(Boolean);
    return allItems
      .filter((item) => terms.every((t) => item.searchText.includes(t)))
      .slice(0, 20);
  }, [query, allItems]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setFocusIdx(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  useEffect(() => {
    setFocusIdx(0);
  }, [query]);

  if (!open) return null;

  const choose = (item: PaletteItem) => {
    onClose();
    onNavigate(item.target);
  };

  return (
    <div
      class="palette-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div class="palette-modal">
        <div class="palette-input-row">
          <input
            ref={inputRef}
            type="search"
            class="palette-input"
            placeholder="Jump to requirement, RFC, Lean symbol, or server…"
            value={query}
            onInput={(e) => setQuery((e.currentTarget as HTMLInputElement).value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                if (filtered.length > 0) setFocusIdx((i) => (i + 1) % filtered.length);
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                if (filtered.length > 0) setFocusIdx((i) => (i - 1 + filtered.length) % filtered.length);
              } else if (e.key === "Enter") {
                e.preventDefault();
                const target = filtered[focusIdx];
                if (target) choose(target);
              }
            }}
          />
          <kbd class="palette-kbd">Esc</kbd>
          <button
            type="button"
            class="palette-close-btn"
            aria-label="Close search"
            onClick={onClose}
          >
            Cancel
          </button>
        </div>

        <div class="palette-list">
          {filtered.length === 0 ? (
            <div class="palette-empty">No matches for &ldquo;{query}&rdquo;.</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.key}
                type="button"
                class={`palette-item${idx === focusIdx ? " is-focused" : ""}`}
                onMouseEnter={() => setFocusIdx(idx)}
                onClick={() => choose(item)}
              >
                <span class={`palette-kind kind-${item.kind.toLowerCase()}`}>{item.kind}</span>
                <span class="palette-item-main">
                  <span class="palette-item-title">{item.title}</span>
                  <span class="palette-item-sub">{item.subtitle}</span>
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
