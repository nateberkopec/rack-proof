# Rack Proof

A formal model of a Rack application server for Ruby in Lean. 

Rack application servers in Ruby turn HTTP into a Rack compatible environment hash. This repository has an executable HTTP-to-Rack spec in Lean 4, which is then used as an oracle to compare against any actual Rack app server (and differentially against other popular HTTP parsers)

In [docs/](docs/README.md), we have word-for-word copies of the Rack spec and any relevant HTTP spec. Using the acceptance testing framework [Varar](https://varar.dev/), each relevant line of the spec is linked to it's relevant Lean formalization.

[You can browse the relevant specs and the links to their formalizations.](https://nateberkopec.github.io/rack-proof/spec.html#RACK-APP-INVOKED-ONCE)

Conformance results for Puma, Falcon, Pitchfork, Raptor, Node.js, Go, Hyper, and NGINX are published daily and on every push to `main`, using the latest compatible releases. Development and CI leave dependency lockfiles unchanged.
- Human-readable report: https://nateberkopec.github.io/rack-proof/
- Machine-readable JSON: https://nateberkopec.github.io/rack-proof/results.json

Use `mise install` to set up the toolchains and NGINX sources, and `mise upgrade` to refresh their `latest` versions.

## How it works

Given raw wire bytes, the Lean oracle returns one of five verdicts:

- `accept`: the exact request head length and every Rack environment variable and body the application must observe.
- `reject`: the application must not be invoked, citing the requirement ID (e.g. `HTTP-HOST-MISSING`, `SEC-REQUEST-LINE-SYNTAX`) that forbids delivery.
- `choice`: the RFCs permit multiple outcomes (e.g. rejecting or accepting a discouraged form); a server conforms if it satisfies any listed alternative.
- `incomplete`: the request head or declared body is not yet complete; the application must not complete and any response is an error.
- `unsupported`: the input is outside the modeled domain and is never counted as passing.

The Ruby harness starts an unmodified server, sends wire bytes (including fragmented writes and multi-request connections), and compares what the client and Rack application observe against the oracle. A built-in `toy` server with switchable defects verifies that the suite actually catches bugs (`test/conformance_test.rb`).

## Formal proofs

The Lean specification in `formal/` is accompanied by machine-checked proofs verified without `sorry` using only Lean's three standard axioms (`formal/Audit.lean`, checked by `rake proofs`). These proofs cover:

- **Wire framing and fragmentation**: soundness, completeness, uniqueness, stability, and TCP fragmentation independence for HTTP/1.x request heads and chunked bodies.
- **Grammar and sub-parsers**: equivalence of ABNF byte classifiers, URI/host/IPv4/IPv6/decimal sub-parsers, dot-segment removal, target autocorrection, and response/date/media-type parsers to their RFC rules, plus strict/lenient parser agreement.
- **Safety and Rack 3 invariants**: anti-smuggling guarantees (no conflicting `Content-Length`, `Transfer-Encoding` + `Content-Length` framing and close, `Host` uniqueness/presence), Rack 3 core env keys and disjointness, trailer isolation, input bounds, connection progress, cross-request rules, response header filtering/realizability, and conformance checker soundness.

## Design Principles

- **Lean for formalization, Ruby for runtime.** Every normative requirement, permitted value, and citation lives in `formal/`. Ruby only orchestrates servers, observes behavior, and reports findings.
- **The RFCs drive the requirements, not existing servers.** We don't bend the specification to fit Puma, Falcon, or Pitchfork. When a server fails, we verify the specification against the RFC or Rack text.
- **Allow every standards-compliant alternative.** Where RFCs or Rack permit multiple outcomes, we emit a `choice` verdict listing all permitted behaviors. Where standards are silent on a dangerous case, we add a provisional `SEC-*` requirement in [docs/security.md](docs/security.md).
