import type { ComponentChildren } from "preact";
import { buildUrl, type RouteState } from "../router";

interface SiteNavProps {
  active: "results" | "spec" | "oracle";
  onNavigate: (next: RouteState) => void;
  onOpenPalette?: () => void;
  leading?: ComponentChildren;
  trailing?: ComponentChildren;
}

const ITEMS: { key: "results" | "spec" | "oracle"; label: string; target: RouteState }[] = [
  { key: "results", label: "Results", target: { view: "results" } },
  { key: "spec", label: "Spec", target: { view: "spec" } },
  { key: "oracle", label: "Oracle", target: { view: "oracle" } },
];

export function handleSpaClick(
  e: MouseEvent,
  target: RouteState,
  onNavigate: (next: RouteState) => void,
) {
  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
  e.preventDefault();
  onNavigate(target);
}

export function SiteNav({ active, onNavigate, onOpenPalette, leading, trailing }: SiteNavProps) {
  return (
    <header class="site-topbar">
      {leading}
      <a
        class="site-brand"
        href={buildUrl({ view: "results" })}
        onClick={(e) => handleSpaClick(e, { view: "results" }, onNavigate)}
      >
        Rack Proof
      </a>
      <nav class="site-nav" aria-label="Primary">
        {ITEMS.map((item) => {
          const isActive = item.key === active;
          return (
            <a
              key={item.key}
              class={isActive ? "site-nav-link is-active" : "site-nav-link"}
              href={buildUrl(item.target)}
              aria-current={isActive ? "page" : undefined}
              onClick={(e) => handleSpaClick(e, item.target, onNavigate)}
            >
              {item.label}
            </a>
          );
        })}
      </nav>
      <div class="site-topbar-right">
        {trailing}
        {onOpenPalette && (
          <button
            type="button"
            class="palette-trigger"
            title="Command palette (Cmd+K / Ctrl+K)"
            aria-label="Search or jump to requirement"
            onClick={onOpenPalette}
          >
            <svg
              class="palette-trigger-icon"
              width="15"
              height="15"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              stroke-width="1.6"
              aria-hidden="true"
            >
              <circle cx="7" cy="7" r="4.8" />
              <path d="M10.7 10.7L14 14" stroke-linecap="round" />
            </svg>
            <kbd class="palette-trigger-kbd">⌘K</kbd>
          </button>
        )}
      </div>
    </header>
  );
}
