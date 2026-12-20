export interface ResultsRoute {
  view: "results";
  category?: "http" | "rack" | "security";
  level?: "must" | "should";
  only?: "unanimous" | "divergent";
  servers?: string[];
  q?: string;
  req?: string;
}

export interface SpecRoute {
  view: "spec";
  doc?: string;
  section?: string;
  rule?: string;
  q?: string;
  open?: string[];
  expand?: string[];
  server?: string;
  compare?: string;
  oracle?: string;
  lean?: string;
}

export interface OracleRoute {
  view: "oracle";
  preset?: string;
  rule?: string;
  input?: string;
  status?: number;
  body?: string;
  headers?: [string, string][];
  readsBody?: boolean;
  hex?: boolean;
}

export type RouteState = ResultsRoute | SpecRoute | OracleRoute;

export function normalizeBase(base?: string): string {
  const raw = (base ?? import.meta.env?.BASE_URL ?? "/").trim();
  if (!raw || raw === "/") return "/";
  const withLead = raw.startsWith("/") ? raw : `/${raw}`;
  return withLead.endsWith("/") ? withLead : `${withLead}/`;
}

function stripBase(pathname: string, base: string): string {
  if (base === "/") return pathname || "/";
  const baseNoTrail = base.slice(0, -1);
  if (pathname === baseNoTrail || pathname === base) return "/";
  if (pathname.startsWith(base)) return `/${pathname.slice(base.length)}`;
  return pathname || "/";
}

function splitCsv(val: string | null): string[] | undefined {
  if (!val) return undefined;
  const items = val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? Array.from(new Set(items)) : undefined;
}

function parseHeaders(params: URLSearchParams): [string, string][] | undefined {
  const raw = params.getAll("header");
  if (raw.length === 0) return undefined;
  const pairs: [string, string][] = [];
  for (const item of raw) {
    const idx = item.indexOf(":");
    if (idx > 0) {
      const name = item.slice(0, idx).trim();
      const val = item.slice(idx + 1).trim();
      if (name) pairs.push([name, val]);
    }
  }
  return pairs.length > 0 ? pairs : undefined;
}

export function parseUrl(input: string, base?: string): RouteState {
  const normBase = normalizeBase(base);
  const url = input.startsWith("http://") || input.startsWith("https://")
    ? new URL(input)
    : new URL(input, "http://rack-proof.local");

  const relPath = stripBase(url.pathname, normBase).replace(/\/+$/, "") || "/";
  const segments = relPath.split("/").filter(Boolean).map((s) => decodeURIComponent(s));
  const params = url.searchParams;
  const hash = url.hash ? decodeURIComponent(url.hash.slice(1)) : "";

  const head = segments[0] || "";

  if (head === "spec") {
    const doc = segments[1] || params.get("doc") || undefined;
    const rule = params.get("rule") || undefined;
    const section = hash || params.get("section") || undefined;
    const q = params.get("q") || undefined;
    const open = splitCsv(params.get("open"));
    const expand = splitCsv(params.get("expand"));
    const server = params.get("server") || undefined;
    const compare = params.get("compare") || undefined;
    const oracleRaw = params.get("oracle");
    const oracle =
      oracleRaw === "1" || oracleRaw === "true"
        ? "1"
        : oracleRaw && /^[0-9a-fA-F]+$/.test(oracleRaw) && oracleRaw.length % 2 === 0
          ? oracleRaw.toLowerCase()
          : undefined;
    const lean = params.get("lean") || undefined;

    const route: SpecRoute = { view: "spec" };
    if (doc) route.doc = doc;
    if (section) route.section = section;
    if (rule) route.rule = rule;
    if (q) route.q = q;
    if (open) route.open = open;
    if (expand) route.expand = expand;
    if (server) route.server = server;
    if (compare && server) route.compare = compare;
    if (oracle) route.oracle = oracle;
    if (lean) route.lean = lean;
    return route;
  }

  if (head === "oracle") {
    const route: OracleRoute = { view: "oracle" };
    const preset = params.get("preset");
    const rule = params.get("rule");
    const hexInput = params.get("input");
    const statusRaw = params.get("status");
    const body = params.get("body");
    const headers = parseHeaders(params);
    const readsRaw = params.get("reads_body");
    const hexFlag = params.get("hex");

    if (preset) route.preset = preset;
    if (rule) route.rule = rule;
    if (hexInput && /^[0-9a-fA-F]+$/.test(hexInput) && hexInput.length % 2 === 0) {
      route.input = hexInput.toLowerCase();
    }
    if (statusRaw) {
      const parsed = parseInt(statusRaw, 10);
      if (!Number.isNaN(parsed) && parsed !== 200) route.status = parsed;
    }
    if (body) route.body = body;
    if (headers) route.headers = headers;
    if (readsRaw === "0" || readsRaw === "false") route.readsBody = false;
    if (hexFlag === "1" || hexFlag === "true") route.hex = true;
    return route;
  }

  // Default: "/" or "/results"
  const route: ResultsRoute = { view: "results" };
  const cat = params.get("category");
  if (cat === "http" || cat === "rack" || cat === "security") route.category = cat;
  const level = params.get("level");
  if (level === "must" || level === "should") route.level = level;
  const only = params.get("only");
  if (only === "unanimous" || only === "divergent") route.only = only;
  const servers = splitCsv(params.get("servers"));
  if (servers) route.servers = servers;
  const q = params.get("q");
  if (q) route.q = q;
  if (hash.startsWith("req-")) {
    route.req = hash.slice(4);
  } else if (params.get("req")) {
    route.req = params.get("req") || undefined;
  }
  return route;
}

export function buildUrl(state: RouteState, base?: string): string {
  const normBase = normalizeBase(base);
  const prefix = normBase === "/" ? "" : normBase.slice(0, -1);
  const params = new URLSearchParams();
  let path = "/";
  let hash = "";

  if (state.view === "results") {
    path = `${prefix}/results`;
    if (state.category) params.set("category", state.category);
    if (state.level) params.set("level", state.level);
    if (state.only) params.set("only", state.only);
    if (state.servers && state.servers.length > 0) params.set("servers", state.servers.join(","));
    if (state.q) params.set("q", state.q);
    if (state.req) hash = `#req-${encodeURIComponent(state.req)}`;
  } else if (state.view === "spec") {
    path = state.doc ? `${prefix}/spec/${encodeURIComponent(state.doc)}` : `${prefix}/spec`;
    if (state.rule) params.set("rule", state.rule);
    if (state.q) params.set("q", state.q);
    if (state.open && state.open.length > 0) params.set("open", state.open.join(","));
    if (state.expand && state.expand.length > 0) params.set("expand", state.expand.join(","));
    if (state.server) params.set("server", state.server);
    if (state.compare && state.server) params.set("compare", state.compare);
    if (state.oracle) params.set("oracle", state.oracle);
    if (state.lean) params.set("lean", state.lean);
    if (state.section) hash = `#${encodeURIComponent(state.section)}`;
  } else if (state.view === "oracle") {
    path = `${prefix}/oracle`;
    if (state.preset) {
      params.set("preset", state.preset);
    } else if (state.rule) {
      params.set("rule", state.rule);
    } else if (state.input) {
      params.set("input", state.input.toLowerCase());
    }
    if (state.status !== undefined && state.status !== 200) {
      params.set("status", String(state.status));
    }
    if (state.body) params.set("body", state.body);
    if (state.headers && state.headers.length > 0) {
      for (const [k, v] of state.headers) {
        if (k) params.append("header", `${k}:${v}`);
      }
    }
    if (state.readsBody === false) params.set("reads_body", "0");
    if (state.hex) params.set("hex", "1");
  }

  const qs = params.toString();
  return `${path}${qs ? `?${qs}` : ""}${hash}`;
}

export function assetUrl(relPath: string, base?: string): string {
  const normBase = normalizeBase(base);
  return `${normBase}${relPath.replace(/^\/+/, "")}`;
}

export function currentRoute(base?: string): RouteState {
  return parseUrl(window.location.pathname + window.location.search + window.location.hash, base);
}

export function navigate(
  state: RouteState,
  opts: { replace?: boolean; base?: string } = {},
): RouteState {
  const nextUrl = buildUrl(state, opts.base);
  const curUrl = window.location.pathname + window.location.search + window.location.hash;
  if (nextUrl !== curUrl) {
    if (opts.replace) {
      window.history.replaceState(null, "", nextUrl);
    } else {
      window.history.pushState(null, "", nextUrl);
    }
  }
  return state;
}
