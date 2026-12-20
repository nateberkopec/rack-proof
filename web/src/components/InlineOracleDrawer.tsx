import { useEffect, useMemo, useState } from "preact/hooks";
import { loadOracleData } from "../data";
import { bytesToEditorText, bytesToHex, encodeWireInput, hexToBytes } from "../lib/wire";
import { buildUrl, type RouteState } from "../router";
import type { OracleData, OracleVerdict, Rule } from "../types";
import { handleSpaClick } from "./SiteNav";

interface InlineOracleDrawerProps {
  rule: Rule;
  oracleParam: string;
  onUpdateHex: (nextOracleParam: string) => void;
  onClose: () => void;
  onNavigate: (next: RouteState) => void;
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

export function InlineOracleDrawer({
  rule,
  oracleParam,
  onUpdateHex,
  onClose,
  onNavigate,
}: InlineOracleDrawerProps) {
  const initialHex = oracleParam === "1" ? rule.input_hex : oracleParam;
  const decoded = useMemo(() => bytesToEditorText(hexToBytes(initialHex)), [initialHex]);

  const [wireText, setWireText] = useState(decoded.text);
  const [crlfMode, setCrlfMode] = useState(decoded.crlfMode);
  const [live, setLive] = useState(false);
  const [oracleData, setOracleData] = useState<OracleData | null>(null);
  const [verdict, setVerdict] = useState<OracleVerdict | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  // Sync editor when rule or URL hex changes externally
  useEffect(() => {
    setWireText(decoded.text);
    setCrlfMode(decoded.crlfMode);
  }, [decoded.text, decoded.crlfMode]);

  useEffect(() => {
    let cancelled = false;
    loadOracleData().then((d) => { if (!cancelled) setOracleData(d); }).catch(() => {});
    fetch("/api/oracle/health", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((info) => { if (!cancelled && info?.status === "ok") setLive(true); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const currentBytes = useMemo(() => encodeWireInput(wireText, crlfMode), [wireText, crlfMode]);
  const currentHex = useMemo(() => bytesToHex(currentBytes), [currentBytes]);

  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      if (live) {
        setRunning(true);
        try {
          const res = await fetch("/api/oracle/judge", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ input_hex: currentHex }),
          });
          const data = await res.json();
          if (cancelled) return;
          if (!res.ok || data.error) {
            setVerdict(null);
            setNotice(data.error || "Oracle request failed");
          } else {
            setNotice(null);
            setVerdict(data);
          }
        } catch (err) {
          if (!cancelled) {
            setVerdict(null);
            setNotice((err as Error).message);
          }
        } finally {
          if (!cancelled) setRunning(false);
        }
        return;
      }

      // Static fallback when running without local OracleServer
      if (oracleData) {
        const matchRule =
          currentHex === rule.input_hex.toLowerCase() ? oracleData.rule_verdicts[rule.id] : null;
        if (matchRule) {
          setNotice(null);
          setVerdict(matchRule);
        } else {
          setVerdict(null);
          setNotice("Static mode: run script/serve-spec-viewer to evaluate edited bytes live.");
        }
      }
    }, live ? 180 : 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [currentHex, live, oracleData, rule.id, rule.input_hex]);

  const popoutTarget: RouteState =
    currentHex === rule.input_hex.toLowerCase()
      ? { view: "oracle", rule: rule.id }
      : { view: "oracle", input: currentHex };

  return (
    <div class="inline-oracle">
      <div class="inline-oracle-head">
        <span class="inline-oracle-title">
          Inline Oracle{" "}
          <span class={`inline-oracle-mode${live ? " is-live" : ""}`}>
            {live ? "Live Lean 4" : "Static"}
          </span>
        </span>
        <span class="inline-oracle-actions">
          <a
            class="results-section-link"
            href={buildUrl(popoutTarget)}
            onClick={(e) => handleSpaClick(e, popoutTarget, onNavigate)}
          >
            Full Oracle
          </a>
          <button type="button" class="oracle-tool-btn" onClick={onClose}>
            Close
          </button>
        </span>
      </div>

      <textarea
        class="inline-oracle-input"
        spellcheck={false}
        value={wireText}
        onInput={(e) => {
          const val = (e.currentTarget as HTMLTextAreaElement).value;
          setWireText(val);
          const nextHex = bytesToHex(encodeWireInput(val, crlfMode));
          onUpdateHex(nextHex === rule.input_hex.toLowerCase() ? "1" : nextHex);
        }}
      />

      <div class="inline-oracle-foot">
        <label class="oracle-crlf-toggle">
          <input
            type="checkbox"
            checked={crlfMode}
            onChange={(e) => {
              const nextCrlf = (e.currentTarget as HTMLInputElement).checked;
              setCrlfMode(nextCrlf);
              const nextHex = bytesToHex(encodeWireInput(wireText, nextCrlf));
              onUpdateHex(nextHex === rule.input_hex.toLowerCase() ? "1" : nextHex);
            }}
          />
          CRLF
        </label>
        <span>
          {running ? "Evaluating…" : `${currentBytes.length} bytes`}
        </span>
      </div>

      {notice && <div class="inline-oracle-notice">{notice}</div>}

      {verdict && (
        <div class={`inline-oracle-verdict ${verdictClass(verdict.verdict)}`}>
          <div class="inline-oracle-verdict-row">
            <span class={`verdict-badge ${verdictClass(verdict.verdict)}`}>
              {verdict.verdict.toUpperCase()}
            </span>
            {verdict.requirement && <code>{verdict.requirement}</code>}
            {typeof verdict.head_length === "number" && (
              <span class="inline-oracle-metric">Head {verdict.head_length}B</span>
            )}
          </div>
          {(verdict.detail || verdict.reason) && (
            <p class="inline-oracle-detail">{verdict.detail || verdict.reason}</p>
          )}
        </div>
      )}
    </div>
  );
}
