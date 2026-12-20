import { assetUrl } from "./router";
import type { ConformanceData, DocContent, Manifest, OracleData, RulesMap } from "./types";

let manifestPromise: Promise<Manifest> | null = null;
let rulesPromise: Promise<RulesMap> | null = null;
let oraclePromise: Promise<OracleData> | null = null;
let conformancePromise: Promise<ConformanceData> | null = null;
const docCache = new Map<string, Promise<DocContent>>();

async function fetchJson<T>(relPath: string): Promise<T> {
  const res = await fetch(assetUrl(relPath));
  if (!res.ok) {
    throw new Error(`Failed to load ${relPath} (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export function loadManifest(): Promise<Manifest> {
  if (!manifestPromise) manifestPromise = fetchJson<Manifest>("data/manifest.json");
  return manifestPromise;
}

export function loadRules(): Promise<RulesMap> {
  if (!rulesPromise) rulesPromise = fetchJson<RulesMap>("data/rules.json");
  return rulesPromise;
}

export function loadOracleData(): Promise<OracleData> {
  if (!oraclePromise) oraclePromise = fetchJson<OracleData>("data/oracle.json");
  return oraclePromise;
}

export function loadConformance(): Promise<ConformanceData> {
  if (!conformancePromise) conformancePromise = fetchJson<ConformanceData>("data/conformance.json");
  return conformancePromise;
}

export function loadDoc(docId: string): Promise<DocContent> {
  let pending = docCache.get(docId);
  if (!pending) {
    pending = fetchJson<DocContent>(`data/docs/${encodeURIComponent(docId)}.json`);
    docCache.set(docId, pending);
  }
  return pending;
}
