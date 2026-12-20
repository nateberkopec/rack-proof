import type { AppResponseConfig } from "../types";

export function hexToBytes(hex: string): Uint8Array {
  const clean = String(hex || "").replace(/\s+/g, "");
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function encodeWireInput(text: string, crlfMode: boolean): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && i + 1 < text.length) {
      const next = text[i + 1];
      if (next === "r") { bytes.push(0x0d); i++; continue; }
      if (next === "n") { bytes.push(0x0a); i++; continue; }
      if (next === "t") { bytes.push(0x09); i++; continue; }
      if (next === "0") { bytes.push(0x00); i++; continue; }
      if (next === "\\") { bytes.push(0x5c); i++; continue; }
      if (next === "x" && i + 3 < text.length && /^[0-9a-fA-F]{2}$/.test(text.slice(i + 2, i + 4))) {
        bytes.push(parseInt(text.slice(i + 2, i + 4), 16));
        i += 3;
        continue;
      }
    }
    if (ch === "\n") {
      if (crlfMode) bytes.push(0x0d, 0x0a);
      else bytes.push(0x0a);
      continue;
    }
    if (ch === "\r") {
      bytes.push(0x0d);
      continue;
    }
    const code = text.charCodeAt(i);
    if (code <= 0xff) {
      bytes.push(code);
    } else {
      const enc = new TextEncoder().encode(ch);
      for (const b of enc) bytes.push(b);
    }
  }
  return new Uint8Array(bytes);
}

export function bytesToEditorText(bytes: Uint8Array): { text: string; crlfMode: boolean } {
  let hasBareLf = false;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0a && (i === 0 || bytes[i - 1] !== 0x0d)) {
      hasBareLf = true;
      break;
    }
  }
  const crlfMode = !hasBareLf;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (crlfMode && b === 0x0d && bytes[i + 1] === 0x0a) {
      out += "\n";
      i++;
    } else if (!crlfMode && b === 0x0a) {
      out += "\n";
    } else if (b === 0x0d) {
      out += "\\r";
    } else if (b === 0x0a) {
      out += "\\n";
    } else if (b === 0x09) {
      out += "\\t";
    } else if (b === 0x5c) {
      out += "\\\\";
    } else if (b >= 0x20 && b <= 0x7e) {
      out += String.fromCharCode(b);
    } else {
      out += `\\x${b.toString(16).padStart(2, "0")}`;
    }
  }
  return { text: out, crlfMode };
}

export function parseRackHeadersInput(text: string): [string, string][] {
  const headers: [string, string][] = [];
  String(text || "").split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim().replace(/,\s*$/, "");
    if (!trimmed) return;
    let name = "";
    let val = "";
    const arrowIdx = trimmed.indexOf("=>");
    const colonIdx = trimmed.indexOf(":");
    if (arrowIdx !== -1) {
      name = trimmed.slice(0, arrowIdx).trim();
      val = trimmed.slice(arrowIdx + 2).trim();
    } else if (colonIdx !== -1) {
      name = trimmed.slice(0, colonIdx).trim();
      val = trimmed.slice(colonIdx + 1).trim();
    } else {
      return;
    }
    const unquote = (s: string) => {
      if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
        return s.slice(1, -1);
      }
      return s;
    };
    name = unquote(name);
    val = unquote(val);
    if (name) headers.push([name, val]);
  });
  return headers;
}

export function formatRackHeadersInput(headers?: [string, string][]): string {
  if (!Array.isArray(headers) || headers.length === 0) return "";
  return headers.map(([k, v]) => `${JSON.stringify(String(k))} => ${JSON.stringify(String(v))}`).join("\n");
}

export function respondMatches(a?: AppResponseConfig | null, b?: AppResponseConfig | null): boolean {
  const norm = (r?: AppResponseConfig | null) => {
    if (!r) return "";
    const isDefault =
      (!r.status || r.status === 200) &&
      !r.body &&
      (!r.headers || r.headers.length === 0) &&
      r.reads_body !== false;
    if (isDefault) return "";
    return JSON.stringify({
      status: r.status || 200,
      body: r.body || "",
      headers: r.headers || [],
      reads_body: r.reads_body === false ? false : true,
    });
  };
  return norm(a) === norm(b);
}
