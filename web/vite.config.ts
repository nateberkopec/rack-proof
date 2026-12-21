import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

// GitHub Pages SPA fallback: duplicate index.html -> 404.html so direct loads
// of path-based routes (/spec/..., /oracle, /results) boot the Preact router.
// Also bounce deep-link reloads under /pr-preview/pr-<N>/ back to that preview's
// index.html so branch previews load their own assets and restore the route.
const PREVIEW_REDIRECT_SCRIPT = `<script>(function(){var m=location.pathname.match(/^(\\/[^/]+\\/pr-preview\\/pr-\\d+\\/)(.+)$/);if(m){sessionStorage.setItem("rackproof:redirect",location.pathname+location.search+location.hash);location.replace(m[1]);}})();</script>`;

function copy404Plugin(outDir: string) {
  return {
    name: "copy-404-fallback",
    closeBundle() {
      const idx = resolve(outDir, "index.html");
      const notFound = resolve(outDir, "404.html");
      if (existsSync(idx)) {
        const html = readFileSync(idx, "utf8");
        writeFileSync(notFound, html.replace("</head>", `  ${PREVIEW_REDIRECT_SCRIPT}\n</head>`));
      }
    },
  };
}

const outDir = resolve(__dirname, "../tmp/site");
const base = process.env.VITE_BASE || "/";

export default defineConfig({
  base,
  plugins: [preact(), copy404Plugin(outDir)],
  build: {
    outDir,
    // Keep tmp/site/data/, tmp/site/reports/, RESULTS.md, results.json intact
    emptyOutDir: false,
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:4567",
      "/data": "http://127.0.0.1:4567",
      "/reports": "http://127.0.0.1:4567",
      "/RESULTS.md": "http://127.0.0.1:4567",
      "/results.json": "http://127.0.0.1:4567",
    },
  },
});
