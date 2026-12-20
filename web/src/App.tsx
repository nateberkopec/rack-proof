import { useCallback, useEffect, useState } from "preact/hooks";
import { CommandPalette } from "./components/CommandPalette";
import { loadManifest, loadRules } from "./data";
import { currentRoute, navigate, type RouteState } from "./router";
import type { Manifest, RulesMap } from "./types";
import { OracleView } from "./views/OracleView";
import { ResultsView } from "./views/ResultsView";
import { SpecView } from "./views/SpecView";

export function App() {
  const [route, setRoute] = useState<RouteState>(() => currentRoute());
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [rules, setRules] = useState<RulesMap | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    Promise.all([loadManifest(), loadRules()])
      .then(([m, r]) => {
        setManifest(m);
        setRules(r);
      })
      .catch((err: Error) => setError(err.message));
  }, []);

  useEffect(() => {
    const sync = () => setRoute(currentRoute());
    window.addEventListener("popstate", sync);
    window.addEventListener("hashchange", sync);
    return () => {
      window.removeEventListener("popstate", sync);
      window.removeEventListener("hashchange", sync);
    };
  }, []);

  // Global Cmd+K / Ctrl+K command palette shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const onNavigate = useCallback((next: RouteState, opts?: { replace?: boolean }) => {
    setRoute(navigate(next, opts));
  }, []);

  const openPalette = useCallback(() => setPaletteOpen(true), []);

  if (error) {
    return <div class="error-state">Failed to load Rack Proof data: {error}</div>;
  }

  if (!manifest || !rules) {
    return <div class="loading-state">Loading Rack Proof…</div>;
  }

  return (
    <>
      {route.view === "spec" && (
        <SpecView
          route={route}
          manifest={manifest}
          rules={rules}
          onNavigate={onNavigate}
          onOpenPalette={openPalette}
        />
      )}
      {route.view === "oracle" && (
        <OracleView
          route={route}
          manifest={manifest}
          rules={rules}
          onNavigate={onNavigate}
          onOpenPalette={openPalette}
        />
      )}
      {route.view === "results" && (
        <ResultsView
          route={route}
          manifest={manifest}
          rules={rules}
          onNavigate={onNavigate}
          onOpenPalette={openPalette}
        />
      )}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        manifest={manifest}
        rules={rules}
        onNavigate={onNavigate}
      />
    </>
  );
}
