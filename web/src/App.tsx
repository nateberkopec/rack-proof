import { useCallback, useEffect, useState } from "preact/hooks";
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

  const onNavigate = useCallback((next: RouteState, opts?: { replace?: boolean }) => {
    setRoute(navigate(next, opts));
  }, []);

  if (error) {
    return <div class="error-state">Failed to load Rack Proof data: {error}</div>;
  }

  if (!manifest || !rules) {
    return <div class="loading-state">Loading Rack Proof…</div>;
  }

  if (route.view === "spec") {
    return <SpecView route={route} manifest={manifest} rules={rules} onNavigate={onNavigate} />;
  }

  if (route.view === "oracle") {
    return <OracleView route={route} manifest={manifest} rules={rules} onNavigate={onNavigate} />;
  }

  return <ResultsView route={route} manifest={manifest} rules={rules} onNavigate={onNavigate} />;
}
