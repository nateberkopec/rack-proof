import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { handleSpaClick, SiteNav } from "../components/SiteNav";
import { loadOracleData } from "../data";
import {
  bytesToEditorText,
  bytesToHex,
  encodeWireInput,
  formatRackHeadersInput,
  hexToBytes,
  parseRackHeadersInput,
  respondMatches,
} from "../lib/wire";
import { buildUrl, type OracleRoute, type RouteState } from "../router";
import type {
  AppResponseConfig,
  Manifest,
  OracleData,
  OracleVerdict,
  RulesMap,
} from "../types";

interface OracleViewProps {
  route: OracleRoute;
  manifest: Manifest;
  rules: RulesMap;
  onNavigate: (next: RouteState, opts?: { replace?: boolean }) => void;
  onOpenPalette?: () => void;
}

function verdictClass(kind: string): string {
  switch (kind) {
    case "accept": return "v-accept";
    case "reject": return "v-reject";
    case "choice": return "v-choice";
    case "discouraged": return "v-discouraged";
    case "incomplete": return "v-incomplete";
    default: return "v-unsupported";
  }
}

function collectCitedRequirements(v: OracleVerdict | null | undefined, out = new Set<string>()): string[] {
  if (!v) return Array.from(out);
  for (const key of [
    "requirement",
    "invoke_requirement",
    "response_requirement",
    "body_requirement",
    "http_keys_requirement",
  ] as const) {
    const val = v[key];
    if (typeof val === "string" && val) out.add(val);
  }
  if (v.response && typeof v.response === "object") {
    if (v.response.content_requirement) out.add(v.response.content_requirement);
    if (v.response.headers_requirement) out.add(v.response.headers_requirement);
  }
  if (v.after && typeof v.after === "object" && v.after.requirement) {
    out.add(v.after.requirement);
  }
  v.env?.forEach((e) => { if (e.requirement) out.add(e.requirement); });
  v.absent?.forEach((a) => { if (a.requirement) out.add(a.requirement); });
  v.alternatives?.forEach((a) => collectCitedRequirements(a, out));
  if (v.outcome) collectCitedRequirements(v.outcome, out);
  v.continuations?.forEach((c) => collectCitedRequirements(c.next, out));
  return Array.from(out);
}

function formatRejectResponse(v: OracleVerdict): string {
  const resp = typeof v.response === "string" ? v.response : "";
  switch (resp) {
    case "status-400": return "400 Bad Request";
    case "statuses": return v.statuses?.join(" or ") || "status";
    case "client-error": return "4xx client error";
    case "error-or-close": return "4xx/5xx error or close";
    case "any-response": return "server response (do not deliver to app)";
    default: return resp || "reject";
  }
}

function renderHexLines(bytes: Uint8Array, headLength: number | null) {
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const slice = bytes.subarray(off, Math.min(off + 16, bytes.length));
    const hexSpans = [];
    let ascii = "";
    for (let i = 0; i < 16; i++) {
      if (i < slice.length) {
        const idx = off + i;
        const b = slice[i];
        const isHead = headLength !== null && idx < headLength;
        const isBody = headLength !== null && idx >= headLength;
        const isCrlf = b === 0x0d || b === 0x0a;
        const cls = [isHead ? "hex-head" : isBody ? "hex-body" : "", isCrlf ? "hex-crlf" : ""]
          .filter(Boolean)
          .join(" ");
        hexSpans.push(
          <span key={i} class={cls}>
            {b.toString(16).padStart(2, "0")}
            {i === 7 ? "  " : " "}
          </span>,
        );
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        hexSpans.push(<span key={i}>{i === 7 ? "    " : "   "}</span>);
      }
    }
    lines.push(
      <div key={off}>
        <span class="hex-off">{off.toString(16).padStart(4, "0")}</span>
        {hexSpans}
        <span class="hex-ascii">{ascii}</span>
      </div>,
    );
  }
  return lines;
}

export function OracleView({ route, manifest, rules, onNavigate, onOpenPalette }: OracleViewProps) {
  const [oracleData, setOracleData] = useState<OracleData | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [liveInfo, setLiveInfo] = useState<{ engine: string; protocol: number } | null>(null);

  // Editor state
  const [wireText, setWireText] = useState("");
  const [crlfMode, setCrlfMode] = useState(true);
  const [respStatus, setRespStatus] = useState("200");
  const [respHeaders, setRespHeaders] = useState("");
  const [respBody, setRespBody] = useState("");
  const [respReads, setRespReads] = useState(true);

  const [verdict, setVerdict] = useState<OracleVerdict | null>(null);
  const [verdictMeta, setVerdictMeta] = useState<{ elapsedMs: number; live: boolean } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const wireRef = useRef<HTMLTextAreaElement>(null);
  const initializedFromRouteRef = useRef<string>("");

  useEffect(() => {
    document.title = "Rack Proof — Oracle";
  }, []);

  // Load static oracle presets + pre-computed rule verdicts
  useEffect(() => {
    let cancelled = false;
    loadOracleData()
      .then((d) => { if (!cancelled) setOracleData(d); })
      .catch((err: Error) => { if (!cancelled) setLoadError(err.message); });
    return () => { cancelled = true; };
  }, []);

  // Probe live Lean 4 oracle server
  useEffect(() => {
    let cancelled = false;
    fetch("/api/oracle/health", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((info) => {
        if (!cancelled && info && info.status === "ok") {
          setLiveInfo({ engine: info.engine, protocol: info.protocol });
        }
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const staticVerdictByHex = useMemo(() => {
    const map = new Map<string, OracleVerdict>();
    if (!oracleData) return map;
    for (const p of oracleData.presets) {
      if (!p.respond && p.input_hex) map.set(p.input_hex.toLowerCase(), p.verdict_raw);
    }
    for (const [id, v] of Object.entries(oracleData.rule_verdicts)) {
      const hex = rules[id]?.input_hex?.toLowerCase();
      if (hex && !map.has(hex)) map.set(hex, v);
    }
    return map;
  }, [oracleData, rules]);

  // Hydrate editor whenever URL route changes externally (initial load or Back/Forward)
  const routeKey = JSON.stringify(route);
  useEffect(() => {
    if (!oracleData) return;
    if (initializedFromRouteRef.current === routeKey) return;
    initializedFromRouteRef.current = routeKey;

    let inputHex = "";
    let respondSpec: AppResponseConfig | undefined;

    if (route.preset) {
      const p = oracleData.presets.find((x) => x.id === route.preset);
      if (p) {
        inputHex = p.input_hex;
        respondSpec = p.respond;
      }
    } else if (route.rule && rules[route.rule]) {
      inputHex = rules[route.rule].input_hex;
    } else if (route.input) {
      inputHex = route.input;
    } else if (oracleData.presets.length > 0) {
      const first = oracleData.presets[0];
      inputHex = first.input_hex;
      respondSpec = first.respond;
    }

    // Apply explicit URL response overrides on top of preset defaults
    const effectiveStatus = route.status ?? respondSpec?.status ?? 200;
    const effectiveBody = route.body ?? respondSpec?.body ?? "";
    const effectiveHeaders = route.headers ?? respondSpec?.headers ?? [];
    const effectiveReads = route.readsBody !== undefined
      ? route.readsBody
      : (respondSpec?.reads_body !== false);

    const decoded = bytesToEditorText(hexToBytes(inputHex));
    setWireText(decoded.text);
    setCrlfMode(decoded.crlfMode);
    setRespStatus(String(effectiveStatus));
    setRespBody(effectiveBody);
    setRespHeaders(formatRackHeadersInput(effectiveHeaders));
    setRespReads(effectiveReads);
  }, [oracleData, routeKey, rules]);

  const currentBytes = useMemo(() => encodeWireInput(wireText, crlfMode), [wireText, crlfMode]);
  const currentHex = useMemo(() => bytesToHex(currentBytes), [currentBytes]);

  const currentRespond = useMemo<AppResponseConfig | null>(() => {
    const statusNum = respStatus.trim() ? parseInt(respStatus.trim(), 10) : 200;
    const headers = parseRackHeadersInput(respHeaders);
    const isDefault =
      (!respStatus.trim() || statusNum === 200) &&
      !respBody &&
      headers.length === 0 &&
      respReads;
    if (isDefault) return null;
    const cfg: AppResponseConfig = { status: statusNum || 200, reads_body: respReads };
    if (respBody) cfg.body = respBody;
    if (headers.length > 0) cfg.headers = headers;
    return cfg;
  }, [respStatus, respHeaders, respBody, respReads]);

  // Match current input + response to a preset or rule
  const matchedSelection = useMemo(() => {
    if (!oracleData) return "";
    const preset = oracleData.presets.find(
      (p) => p.input_hex.toLowerCase() === currentHex && respondMatches(p.respond, currentRespond),
    );
    if (preset) return `preset:${preset.id}`;
    if (!currentRespond) {
      const ruleId = manifest.rule_order.find(
        (id) => rules[id]?.input_hex?.toLowerCase() === currentHex,
      );
      if (ruleId) return `rule:${ruleId}`;
    }
    return "";
  }, [oracleData, currentHex, currentRespond, manifest.rule_order, rules]);

  // Build canonical OracleRoute from current editor state
  const syncUrlFromEditor = (
    nextHex: string,
    nextRespond: AppResponseConfig | null,
    nextHexVisible: boolean,
    opts: { replace?: boolean } = { replace: true },
  ) => {
    if (!oracleData) return;
    const nextRoute: OracleRoute = { view: "oracle" };

    const preset = oracleData.presets.find(
      (p) => p.input_hex.toLowerCase() === nextHex && respondMatches(p.respond, nextRespond),
    );
    if (preset) {
      nextRoute.preset = preset.id;
    } else {
      const ruleId = !nextRespond
        ? manifest.rule_order.find((id) => rules[id]?.input_hex?.toLowerCase() === nextHex)
        : undefined;
      if (ruleId) {
        nextRoute.rule = ruleId;
      } else {
        if (nextHex) nextRoute.input = nextHex;
        if (nextRespond) {
          if (nextRespond.status && nextRespond.status !== 200) nextRoute.status = nextRespond.status;
          if (nextRespond.body) nextRoute.body = nextRespond.body;
          if (nextRespond.headers && nextRespond.headers.length > 0) nextRoute.headers = nextRespond.headers;
          if (nextRespond.reads_body === false) nextRoute.readsBody = false;
        }
      }
    }
    if (nextHexVisible) nextRoute.hex = true;

    initializedFromRouteRef.current = JSON.stringify(nextRoute);
    onNavigate(nextRoute, opts);
  };

  // Run oracle (live or static fallback) whenever bytes/respond/liveInfo change
  useEffect(() => {
    if (!oracleData) return;
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      const t0 = performance.now();
      if (liveInfo) {
        setRunning(true);
        try {
          const res = await fetch("/api/oracle/judge", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(
              currentRespond ? { input_hex: currentHex, respond: currentRespond } : { input_hex: currentHex },
            ),
          });
          const data = await res.json();
          if (cancelled) return;
          if (!res.ok || data.error) {
            setVerdict(null);
            setNotice(data.error || "Oracle request failed");
          } else {
            setNotice(null);
            setVerdict(data);
            setVerdictMeta({ elapsedMs: performance.now() - t0, live: true });
          }
        } catch (err) {
          if (!cancelled) {
            setVerdict(null);
            setNotice(`Could not reach local Lean 4 oracle server: ${(err as Error).message}`);
          }
        } finally {
          if (!cancelled) setRunning(false);
        }
        return;
      }

      // Static preset fallback
      let staticVerdict: OracleVerdict | null = null;
      if (matchedSelection.startsWith("preset:")) {
        const p = oracleData.presets.find((x) => x.id === matchedSelection.slice(7));
        if (p) staticVerdict = p.verdict_raw;
      } else if (matchedSelection.startsWith("rule:")) {
        staticVerdict = oracleData.rule_verdicts[matchedSelection.slice(5)] || null;
      }
      if (!staticVerdict && !currentRespond) {
        staticVerdict = staticVerdictByHex.get(currentHex) || null;
      }

      if (staticVerdict) {
        setNotice(null);
        setVerdict(staticVerdict);
        setVerdictMeta({ elapsedMs: performance.now() - t0, live: false });
      } else {
        setVerdict(null);
        setNotice(
          `Static preview mode: pre-computed Lean 4 verdicts are available for all ${oracleData.presets.length} presets and ${manifest.rule_order.length} rule probes. Run bundle exec script/serve-spec-viewer to evaluate arbitrary edited wire bytes live.`,
        );
      }
    }, liveInfo ? 180 : 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [oracleData, currentHex, currentRespond, liveInfo, matchedSelection, staticVerdictByHex, manifest.rule_order.length]);

  const ruleLink = (reqId?: string) => {
    if (!reqId) return null;
    const rule = rules[reqId];
    const target: RouteState = { view: "spec", doc: rule?.doc_id || undefined, rule: reqId };
    return (
      <a
        class="rule-link"
        href={buildUrl(target)}
        title={`View ${reqId} in Specification`}
        onClick={(e) => handleSpaClick(e, target, onNavigate)}
      >
        {reqId}
      </a>
    );
  };

  const renderVerdictBody = (v: OracleVerdict) => {
    const kind = v.verdict || "unsupported";
    const headline = (() => {
      if (kind === "accept") return "Deliver request to the Rack application.";
      if (kind === "reject") return `Reject with ${formatRejectResponse(v)}.`;
      if (kind === "choice") return v.detail || "Specification permits multiple compliant server behaviors.";
      if (kind === "discouraged") return v.detail || "Permitted by RFC, but discouraged (generates a recommendation).";
      if (kind === "incomplete") return v.reason || "Incomplete request: wait for more bytes, error, or close.";
      return v.reason || "Outside the formal specification domain.";
    })();

    return (
      <>
        <div class={`verdict-banner ${verdictClass(kind)}`}>
          <div class="verdict-banner-top">
            <span class={`verdict-badge ${verdictClass(kind)}`}>{kind.toUpperCase()}</span>
            <div class="verdict-metrics">
              {typeof v.head_length === "number" && (
                <span>
                  Head: <strong>{v.head_length}B</strong>
                </span>
              )}
              {typeof v.consumed === "number" && (
                <span>
                  Consumed: <strong>{v.consumed}B</strong>
                </span>
              )}
              {verdictMeta && (
                <span>
                  {verdictMeta.live
                    ? `Live · ${verdictMeta.elapsedMs < 1 ? "<1ms" : `${Math.round(verdictMeta.elapsedMs)}ms`}`
                    : "Pre-computed"}
                </span>
              )}
            </div>
          </div>
          <p class="verdict-headline">
            {headline}{" "}
            {v.requirement && <>({ruleLink(v.requirement)})</>}
          </p>
        </div>

        {v.env && v.env.length > 0 && (
          <div class="oracle-block">
            <h3 class="oracle-block-title">
              Rack env contract
              <span class="oracle-block-count">{v.env.length} keys</span>
            </h3>
            <div class="table-wrap">
              <table class="env-table">
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Expected value</th>
                  <th>Presence</th>
                  <th>Rule</th>
                </tr>
              </thead>
              <tbody>
                {v.env.map((entry, idx) => {
                  const valText = entry.values
                    ? entry.values.map((x) => JSON.stringify(x)).join(" | ")
                    : entry.value !== undefined
                      ? JSON.stringify(entry.value)
                      : entry.detail || "—";
                  const pres = entry.presence || "required";
                  return (
                    <tr key={`${entry.key}-${idx}`}>
                      <td class="env-key">{entry.key}</td>
                      <td class="env-val">{valText}</td>
                      <td>
                        <span
                          class={`env-presence${pres === "required" ? " is-required" : pres === "recommended" ? " is-recommended" : ""}`}
                        >
                          {pres}
                        </span>
                      </td>
                      <td>{ruleLink(entry.requirement)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            </div>
          </div>
        )}

        {v.absent && v.absent.length > 0 && (
          <div class="oracle-block">
            <h3 class="oracle-block-title">Must be absent from env</h3>
            <div class="absent-list">
              {v.absent.map((a, idx) => (
                <span key={`${a.key}-${idx}`} class="absent-pill">
                  {a.key} {ruleLink(a.requirement)}
                </span>
              ))}
            </div>
          </div>
        )}

        {v.alternatives && v.alternatives.length > 0 && (
          <div class="oracle-block">
            <h3 class="oracle-block-title">
              Permitted alternatives
              <span class="oracle-block-count">{v.alternatives.length}</span>
            </h3>
            <div class="alt-list">
              {v.alternatives.map((alt, idx) => (
                <div key={idx} class="alt-card">
                  <div class="alt-card-head">
                    <span class="alt-index">Option {idx + 1}</span>
                    <span class={`verdict-badge ${verdictClass(alt.verdict)}`}>
                      {alt.verdict.toUpperCase()}
                    </span>
                    {ruleLink(alt.requirement)}
                  </div>
                  {alt.detail && <p class="alt-detail">{alt.detail}</p>}
                  {alt.verdict === "reject" && (
                    <p class="alt-detail">Reject with {formatRejectResponse(alt)}.</p>
                  )}
                  {(alt.env?.length || alt.outcome) && (
                    <details class="alt-nested-details">
                      <summary>Show details</summary>
                      <div style="margin-top:0.5rem">
                        {renderVerdictBody(alt.outcome || alt)}
                      </div>
                    </details>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {v.outcome && (
          <div class="oracle-block">
            <h3 class="oracle-block-title">Outcome</h3>
            {renderVerdictBody(v.outcome)}
          </div>
        )}

        {v.continuations && v.continuations.length > 0 && (
          <div class="oracle-block">
            <h3 class="oracle-block-title">
              Pipelined continuations
              <span class="oracle-block-count">{v.continuations.length}</span>
            </h3>
            <div class="alt-list">
              {v.continuations.map((c, idx) => (
                <div key={idx} class="alt-card">
                  <div class="alt-card-head">
                    <span class="alt-index">Next request at byte {c.offset}</span>
                    <span class={`verdict-badge ${verdictClass(c.next.verdict)}`}>
                      {c.next.verdict.toUpperCase()}
                    </span>
                  </div>
                  <details class="alt-nested-details">
                    <summary>Inspect continuation verdict</summary>
                    <div style="margin-top:0.5rem">{renderVerdictBody(c.next)}</div>
                  </details>
                </div>
              ))}
            </div>
          </div>
        )}
      </>
    );
  };

  const citedIds = useMemo(() => collectCitedRequirements(verdict), [verdict]);

  const engineTrailing = (
    <span
      class={`engine-status${liveInfo ? " is-live" : ""}`}
      title={
        liveInfo
          ? `Connected to ${liveInfo.engine} (protocol ${liveInfo.protocol})`
          : "Static pre-computed verdicts (run script/serve-spec-viewer for live Lean 4 evaluation)"
      }
    >
      <span class={`engine-dot${liveInfo ? " is-live" : ""}`} aria-hidden="true" />
      <span>{liveInfo ? "Live Lean 4 oracle" : "Static presets"}</span>
    </span>
  );

  const [respOpenMobile, setRespOpenMobile] = useState(
    () =>
      Boolean(
        route.status !== undefined ||
          route.body ||
          (route.headers && route.headers.length > 0) ||
          route.readsBody === false,
      ),
  );

  const hasCustomResp =
    (respStatus.trim() !== "" && respStatus.trim() !== "200") ||
    respHeaders.trim() !== "" ||
    respBody !== "" ||
    !respReads;

  return (
    <div class="app-shell">
      <SiteNav active="oracle" onNavigate={onNavigate} onOpenPalette={onOpenPalette} trailing={engineTrailing} />

      {loadError && <div class="error-state">{loadError}</div>}
      {!loadError && !oracleData && <div class="loading-state">Loading oracle presets…</div>}

      {oracleData && (
        <div class="oracle-workbench">
          <section class="oracle-composer">
            <div class="oracle-preset-row">
              <div class="oracle-preset-head">
                <label class="oracle-label" for="oracle-preset">
                  Preset or rule probe
                </label>
                <span class="oracle-mobile-status">{engineTrailing}</span>
              </div>
              <select
                id="oracle-preset"
                class="oracle-select"
                value={matchedSelection}
                onChange={(e) => {
                  const val = (e.currentTarget as HTMLSelectElement).value;
                  if (val.startsWith("preset:")) {
                    const id = val.slice(7);
                    onNavigate({ view: "oracle", preset: id, hex: route.hex });
                  } else if (val.startsWith("rule:")) {
                    const id = val.slice(5);
                    onNavigate({ view: "oracle", rule: id, hex: route.hex });
                  }
                }}
              >
                <option value="">Custom input</option>
                <optgroup label="Curated scenarios">
                  {oracleData.presets.map((p) => (
                    <option key={p.id} value={`preset:${p.id}`}>
                      [{p.verdict_kind}] {p.label}
                    </option>
                  ))}
                </optgroup>
                <optgroup label={`Rule probes (${manifest.rule_order.length})`}>
                  {manifest.rule_order.map((id) => (
                    <option key={id} value={`rule:${id}`}>
                      {id} — {rules[id]?.doc_title}
                    </option>
                  ))}
                </optgroup>
              </select>
            </div>

            <div class="oracle-editor-wrap">
              <div class="oracle-editor-bar">
                <div class="oracle-tool-group">
                  <button
                    type="button"
                    class="oracle-tool-btn"
                    onClick={() => {
                      const el = wireRef.current;
                      if (!el) return;
                      const s = el.selectionStart;
                      const end = el.selectionEnd;
                      const ins = crlfMode ? "\n" : "\\r\\n";
                      const nextText = wireText.slice(0, s) + ins + wireText.slice(end);
                      setWireText(nextText);
                      const nextHex = bytesToHex(encodeWireInput(nextText, crlfMode));
                      syncUrlFromEditor(nextHex, currentRespond, Boolean(route.hex));
                    }}
                  >
                    + CRLF
                  </button>
                  <button
                    type="button"
                    class="oracle-tool-btn"
                    onClick={() => {
                      let nextText = wireText;
                      if (crlfMode) {
                        if (!nextText.endsWith("\n\n")) {
                          nextText += nextText.endsWith("\n") ? "\n" : "\n\n";
                        }
                      } else if (!nextText.endsWith("\\r\\n\\r\\n")) {
                        nextText += "\\r\\n\\r\\n";
                      }
                      setWireText(nextText);
                      const nextHex = bytesToHex(encodeWireInput(nextText, crlfMode));
                      syncUrlFromEditor(nextHex, currentRespond, Boolean(route.hex));
                    }}
                  >
                    + Blank line
                  </button>
                  <button
                    type="button"
                    class={`oracle-tool-btn${route.hex ? " is-active" : ""}`}
                    aria-pressed={Boolean(route.hex)}
                    onClick={() => {
                      syncUrlFromEditor(currentHex, currentRespond, !route.hex, { replace: true });
                    }}
                  >
                    Hex
                  </button>
                </div>
                <button
                  type="button"
                  class="oracle-run-btn"
                  disabled={running}
                  onClick={() => syncUrlFromEditor(currentHex, currentRespond, Boolean(route.hex))}
                >
                  {running ? "Running…" : "Run oracle"}
                </button>
              </div>

              <textarea
                ref={wireRef}
                id="oracle-wire"
                class="oracle-wire-input"
                spellcheck={false}
                value={wireText}
                onInput={(e) => {
                  const val = (e.currentTarget as HTMLTextAreaElement).value;
                  setWireText(val);
                  const nextHex = bytesToHex(encodeWireInput(val, crlfMode));
                  syncUrlFromEditor(nextHex, currentRespond, Boolean(route.hex));
                }}
              />

              <div class="oracle-editor-footer">
                <label class="oracle-crlf-toggle">
                  <input
                    type="checkbox"
                    checked={crlfMode}
                    onChange={(e) => {
                      const nextCrlf = (e.currentTarget as HTMLInputElement).checked;
                      setCrlfMode(nextCrlf);
                      const nextHex = bytesToHex(encodeWireInput(wireText, nextCrlf));
                      syncUrlFromEditor(nextHex, currentRespond, Boolean(route.hex));
                    }}
                  />
                  Convert newlines to CRLF
                </label>
                <span>
                  {currentBytes.length} byte{currentBytes.length === 1 ? "" : "s"}
                </span>
              </div>

              {route.hex && (
                <pre class="oracle-hex-dump">
                  {renderHexLines(
                    currentBytes,
                    typeof verdict?.head_length === "number" ? verdict.head_length : null,
                  )}
                </pre>
              )}
            </div>

            <div class={`rack-resp-card${respOpenMobile || hasCustomResp ? " is-expanded" : ""}`}>
              <div class="rack-resp-bar">
                <button
                  type="button"
                  class="rack-resp-toggle"
                  aria-expanded={respOpenMobile || hasCustomResp}
                  onClick={() => setRespOpenMobile((o) => !o)}
                >
                  <span class="rack-resp-title">Rack app response</span>
                  <span class="rack-resp-summary">
                    {respStatus || "200"} · {respHeaders.trim() ? "custom headers" : "{}"} ·{" "}
                    {respBody ? `"${respBody.slice(0, 12)}"` : '[""]'}
                  </span>
                  <span class="rack-resp-caret" aria-hidden="true">
                    {respOpenMobile || hasCustomResp ? "▾" : "▸"}
                  </span>
                </button>
                <button
                  type="button"
                  class="oracle-tool-btn rack-resp-reset"
                  onClick={() => {
                    setRespStatus("200");
                    setRespHeaders("");
                    setRespBody("");
                    setRespReads(true);
                    syncUrlFromEditor(currentHex, null, Boolean(route.hex));
                  }}
                >
                  Reset
                </button>
              </div>
              <div class="rack-resp-collapsible">
              <div class="rack-resp-code">
                <div class="rack-punct">[</div>
                <div class="rack-resp-row">
                  <input
                    type="number"
                    class="rack-status-input"
                    aria-label="HTTP response status"
                    value={respStatus}
                    onInput={(e) => {
                      const v = (e.currentTarget as HTMLInputElement).value;
                      setRespStatus(v);
                      const statusNum = v.trim() ? parseInt(v.trim(), 10) : 200;
                      const headers = parseRackHeadersInput(respHeaders);
                      const isDef = (!v.trim() || statusNum === 200) && !respBody && headers.length === 0 && respReads;
                      const nextResp = isDef
                        ? null
                        : {
                            status: statusNum || 200,
                            reads_body: respReads,
                            ...(respBody ? { body: respBody } : {}),
                            ...(headers.length > 0 ? { headers } : {}),
                          };
                      syncUrlFromEditor(currentHex, nextResp, Boolean(route.hex));
                    }}
                  />
                  <span class="rack-punct">,</span>
                  <span class="rack-comment"># status</span>
                </div>
                <div class="rack-resp-block">
                  <span class="rack-punct">{"{"}</span>
                  <textarea
                    class="rack-headers-input"
                    aria-label="Rack response headers"
                    placeholder='"content-type" => "text/plain"'
                    value={respHeaders}
                    onInput={(e) => {
                      const v = (e.currentTarget as HTMLTextAreaElement).value;
                      setRespHeaders(v);
                      const statusNum = respStatus.trim() ? parseInt(respStatus.trim(), 10) : 200;
                      const headers = parseRackHeadersInput(v);
                      const isDef = (!respStatus.trim() || statusNum === 200) && !respBody && headers.length === 0 && respReads;
                      const nextResp = isDef
                        ? null
                        : {
                            status: statusNum || 200,
                            reads_body: respReads,
                            ...(respBody ? { body: respBody } : {}),
                            ...(headers.length > 0 ? { headers } : {}),
                          };
                      syncUrlFromEditor(currentHex, nextResp, Boolean(route.hex));
                    }}
                  />
                  <span class="rack-punct">{"},"}</span>
                </div>
                <div class="rack-resp-row">
                  <span class="rack-body-wrap">
                    <span class="rack-punct">[&quot;</span>
                    <input
                      type="text"
                      class="rack-body-input"
                      aria-label="Rack response body"
                      placeholder=""
                      value={respBody}
                      onInput={(e) => {
                        const v = (e.currentTarget as HTMLInputElement).value;
                        setRespBody(v);
                        const statusNum = respStatus.trim() ? parseInt(respStatus.trim(), 10) : 200;
                        const headers = parseRackHeadersInput(respHeaders);
                        const isDef = (!respStatus.trim() || statusNum === 200) && !v && headers.length === 0 && respReads;
                        const nextResp = isDef
                          ? null
                          : {
                              status: statusNum || 200,
                              reads_body: respReads,
                              ...(v ? { body: v } : {}),
                              ...(headers.length > 0 ? { headers } : {}),
                            };
                        syncUrlFromEditor(currentHex, nextResp, Boolean(route.hex));
                      }}
                    />
                    <span class="rack-punct">&quot;]</span>
                  </span>
                  <span class="rack-comment"># body</span>
                </div>
                <div class="rack-punct">]</div>
              </div>
              <div class="rack-resp-footer">
                <label class="oracle-crlf-toggle">
                  <input
                    type="checkbox"
                    checked={respReads}
                    onChange={(e) => {
                      const nextReads = (e.currentTarget as HTMLInputElement).checked;
                      setRespReads(nextReads);
                      const statusNum = respStatus.trim() ? parseInt(respStatus.trim(), 10) : 200;
                      const headers = parseRackHeadersInput(respHeaders);
                      const isDef = (!respStatus.trim() || statusNum === 200) && !respBody && headers.length === 0 && nextReads;
                      const nextResp = isDef
                        ? null
                        : {
                            status: statusNum || 200,
                            reads_body: nextReads,
                            ...(respBody ? { body: respBody } : {}),
                            ...(headers.length > 0 ? { headers } : {}),
                          };
                      syncUrlFromEditor(currentHex, nextResp, Boolean(route.hex));
                    }}
                  />
                  App reads request body
                </label>
              </div>
              </div>
            </div>
          </section>

          <main class="oracle-verdict-pane">
            <div class="oracle-verdict-inner">
              {notice && <div class="oracle-notice">{notice}</div>}
              {verdict && renderVerdictBody(verdict)}

              {citedIds.length > 0 && (
                <div class="oracle-block">
                  <h3 class="oracle-block-title">
                    Cited requirements
                    <span class="oracle-block-count">{citedIds.length}</span>
                  </h3>
                  <div class="cited-list">
                    {citedIds.map((id) => {
                      const r = rules[id];
                      if (!r) return null;
                      const specTarget: RouteState = {
                        view: "spec",
                        doc: r.doc_id || undefined,
                        rule: r.id,
                      };
                      return (
                        <div key={id} class={`cited-card level-${r.level}`}>
                          <div class="cited-head">
                            <span>
                              {ruleLink(r.id)}
                              <span class={`level-tag ${r.level}`} style="margin-left:0.4rem">
                                {r.level === "must" ? "Must" : "Should"}
                              </span>
                            </span>
                            <a
                              class="cited-action-link"
                              href={buildUrl(specTarget)}
                              onClick={(e) => handleSpaClick(e, specTarget, onNavigate)}
                            >
                              View in Spec
                            </a>
                          </div>
                          <p class="cited-text">{r.text}</p>
                          {r.quotes.map((q, qi) => (
                            <blockquote key={qi} class="cited-quote">
                              <div>{q.text}</div>
                              <div class="cited-quote-src">
                                {q.document} {q.section}
                              </div>
                            </blockquote>
                          ))}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </main>
        </div>
      )}
    </div>
  );
}
