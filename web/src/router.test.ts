import { describe, expect, it } from "vitest";
import { buildUrl, parseUrl, type RouteState } from "./router";

describe("path-based URL router", () => {
  it("maps root and /results with all filters", () => {
    expect(parseUrl("/", "/")).toEqual({ view: "results" });
    expect(parseUrl("/results", "/")).toEqual({ view: "results" });

    const full: RouteState = {
      view: "results",
      category: "http",
      level: "must",
      only: "unanimous",
      servers: ["puma", "falcon"],
      q: "host",
      req: "HTTP-HOST-DUPLICATE",
    };
    const url = buildUrl(full, "/");
    expect(url).toBe(
      "/results?category=http&level=must&only=unanimous&servers=puma%2Cfalcon&q=host#req-HTTP-HOST-DUPLICATE",
    );
    expect(parseUrl(url, "/")).toEqual(full);
  });

  it("round-trips full /spec/:docId state including section, rule, search, open, and expand", () => {
    const state: RouteState = {
      view: "spec",
      doc: "http-rfc9112",
      section: "http-rfc9112--5-field-syntax",
      rule: "HTTP-HOST-DUPLICATE",
      q: "all-fail",
      open: ["97-tls-connection-initiation", "98-other"],
      expand: ["examples", "more:puma", "repro:puma:0"],
    };
    const url = buildUrl(state, "/");
    expect(url).toBe(
      "/spec/http-rfc9112?rule=HTTP-HOST-DUPLICATE&q=all-fail&open=97-tls-connection-initiation%2C98-other&expand=examples%2Cmore%3Apuma%2Crepro%3Apuma%3A0#http-rfc9112--5-field-syntax",
    );
    expect(parseUrl(url, "/")).toEqual(state);
  });

  it("handles /spec with rule only (no doc in path) and /spec/:docId with no rule", () => {
    expect(parseUrl("/spec?rule=RACK-ENV-PATH-INFO", "/")).toEqual({
      view: "spec",
      rule: "RACK-ENV-PATH-INFO",
    });
    expect(parseUrl("/spec/security", "/")).toEqual({
      view: "spec",
      doc: "security",
    });
    expect(buildUrl({ view: "spec", doc: "security" }, "/")).toBe("/spec/security");
  });

  it("round-trips /oracle preset, rule, custom hex input, app response triple, and hex toggle", () => {
    const presetState: RouteState = {
      view: "oracle",
      preset: "accept-head-200",
      hex: true,
    };
    const presetUrl = buildUrl(presetState, "/");
    expect(presetUrl).toBe("/oracle?preset=accept-head-200&hex=1");
    expect(parseUrl(presetUrl, "/")).toEqual(presetState);

    const customState: RouteState = {
      view: "oracle",
      input: "474554202f20485454502f312e310d0a0d0a",
      status: 204,
      body: "hello",
      headers: [
        ["content-type", "text/plain"],
        ["x-custom", "a:b"],
      ],
      readsBody: false,
      hex: true,
    };
    const customUrl = buildUrl(customState, "/");
    expect(parseUrl(customUrl, "/")).toEqual(customState);

    // Rejects malformed hex input
    expect(parseUrl("/oracle?input=not-hex!", "/")).toEqual({ view: "oracle" });
    expect(parseUrl("/oracle?input=abc", "/")).toEqual({ view: "oracle" });
  });

  it("respects non-root base paths for GitHub Pages deployments", () => {
    const base = "/rack-proof/";
    const state: RouteState = {
      view: "spec",
      doc: "http-rfc9110",
      rule: "HTTP-DATE-ORIGIN",
      section: "http-rfc9110--661-date",
    };
    const url = buildUrl(state, base);
    expect(url).toBe("/rack-proof/spec/http-rfc9110?rule=HTTP-DATE-ORIGIN#http-rfc9110--661-date");
    expect(parseUrl(url, base)).toEqual(state);
    expect(parseUrl("/rack-proof/", base)).toEqual({ view: "results" });
    expect(parseUrl("/rack-proof/oracle?rule=SEC-OBS-FOLD", base)).toEqual({
      view: "oracle",
      rule: "SEC-OBS-FOLD",
    });
  });

  it("round-trips Phase 4 spec URL states (server overlay, inline oracle, lean symbol)", () => {
    const state: RouteState = {
      view: "spec",
      doc: "http-rfc9112",
      rule: "HTTP-HOST-DUPLICATE",
      server: "puma",
      oracle: "474554202f20485454502f312e310d0a0d0a",
      lean: "RackProof.HTTP.parseHost",
    };
    const url = buildUrl(state, "/");
    expect(parseUrl(url, "/")).toEqual(state);

    expect(parseUrl("/spec/http-rfc9112?rule=HTTP-HOST-DUPLICATE&oracle=1", "/")).toEqual({
      view: "spec",
      doc: "http-rfc9112",
      rule: "HTTP-HOST-DUPLICATE",
      oracle: "1",
    });

    expect(parseUrl("/spec/http-rfc9112?gap=7-chunked-transfer-coding", "/")).toEqual({
      view: "spec",
      doc: "http-rfc9112",
      gap: "7-chunked-transfer-coding",
    });
    expect(buildUrl({ view: "spec", doc: "http-rfc9112", gap: "7-chunked-transfer-coding" }, "/")).toBe(
      "/spec/http-rfc9112?gap=7-chunked-transfer-coding",
    );
  });
});
