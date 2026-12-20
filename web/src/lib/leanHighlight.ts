const LEAN_KEYWORDS = new Set([
  "def", "theorem", "lemma", "abbrev", "structure", "inductive", "class",
  "instance", "where", "match", "with", "if", "then", "else", "let", "in",
  "fun", "by", "do", "return", "for", "have", "show", "from", "private",
  "protected", "partial", "noncomputable", "namespace", "end", "open",
  "import", "variable", "section", "deriving", "extends", "forall", "exists",
  "Prop", "Type", "Sort", "simp", "rfl", "intro", "intros", "cases",
  "induction", "apply", "rw", "rcases", "obtain", "constructor", "omega",
  "decide", "native_decide", "exact", "split", "contradiction", "assumption",
  "unfold", "dsimp", "refine", "use", "left", "right",
]);

const LEAN_LITERALS = new Set(["true", "false", "some", "none"]);

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function highlightLean(code: string): string {
  const s = String(code);
  let out = "";
  let i = 0;
  const n = s.length;

  while (i < n) {
    const ch = s[i];

    // Nested block / doc comments: /- ... -/ and /-- ... -/
    if (ch === "/" && s[i + 1] === "-") {
      const start = i;
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (s[i] === "/" && s[i + 1] === "-") {
          depth++;
          i += 2;
        } else if (s[i] === "-" && s[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      out += `<span class="hl-comment">${escapeHtml(s.slice(start, i))}</span>`;
      continue;
    }

    // Line comment: -- ...
    if (ch === "-" && s[i + 1] === "-") {
      const start = i;
      while (i < n && s[i] !== "\n") i++;
      out += `<span class="hl-comment">${escapeHtml(s.slice(start, i))}</span>`;
      continue;
    }

    // String literal
    if (ch === '"') {
      const start = i++;
      while (i < n && s[i] !== '"') {
        if (s[i] === "\\" && i + 1 < n) i += 2;
        else i++;
      }
      if (i < n) i++;
      out += `<span class="hl-str">${escapeHtml(s.slice(start, i))}</span>`;
      continue;
    }

    // Char literal: 'x' or '\n'
    if (ch === "'" && (s[i + 1] === "\\" ? s[i + 3] === "'" : s[i + 2] === "'")) {
      const len = s[i + 1] === "\\" ? 4 : 3;
      out += `<span class="hl-str">${escapeHtml(s.slice(i, i + len))}</span>`;
      i += len;
      continue;
    }

    // Dotted constructor / enum: .incomplete, .must
    if (
      ch === "." &&
      (i === 0 || !/[A-Za-z0-9_')\]]/.test(s[i - 1])) &&
      i + 1 < n &&
      /[A-Za-z_]/.test(s[i + 1])
    ) {
      const start = i++;
      while (i < n && /[A-Za-z0-9_']/.test(s[i])) i++;
      out += `<span class="hl-ctor">${escapeHtml(s.slice(start, i))}</span>`;
      continue;
    }

    // Number literal (decimal or 0x hex)
    if (/[0-9]/.test(ch) && (i === 0 || !/[A-Za-z0-9_']/.test(s[i - 1]))) {
      const start = i;
      if (ch === "0" && (s[i + 1] === "x" || s[i + 1] === "X")) {
        i += 2;
        while (i < n && /[0-9a-fA-F_]/.test(s[i])) i++;
      } else {
        while (i < n && /[0-9_]/.test(s[i])) i++;
      }
      out += `<span class="hl-num">${escapeHtml(s.slice(start, i))}</span>`;
      continue;
    }

    // Identifier / keyword / type
    if (/[A-Za-z_]/.test(ch)) {
      const start = i++;
      while (i < n && /[A-Za-z0-9_'?!]/.test(s[i])) i++;
      const word = s.slice(start, i);
      if (LEAN_KEYWORDS.has(word)) {
        out += `<span class="hl-kw">${escapeHtml(word)}</span>`;
      } else if (LEAN_LITERALS.has(word)) {
        out += `<span class="hl-num">${escapeHtml(word)}</span>`;
      } else if (/^[A-Z]/.test(word)) {
        out += `<span class="hl-type">${escapeHtml(word)}</span>`;
      } else {
        out += escapeHtml(word);
      }
      continue;
    }

    // Unicode logic/type operators
    if ("→×∀∃¬∧∨↔≤≥≠".includes(ch)) {
      out += `<span class="hl-kw">${ch}</span>`;
      i++;
      continue;
    }

    out += escapeHtml(ch);
    i++;
  }
  return out;
}
