# Rack Proof

A formal model of a Rack application server for Ruby in Lean. 

Rack application servers in Ruby turn HTTP into a Rack compatible environment hash. This repository has an executable HTTP-to-Rack spec in Lean 4, which is then used as an oracle to compare against any actual Rack app server (and differentially against other popular HTTP parsers)

In [docs/](docs/README.md), we have word-for-word copies of the Rack spec and any relevant HTTP spec. Using the acceptance testing framework [Varar](https://varar.dev/), each relevant line of the spec is linked to it's relevant Lean formalization.

[You can browse the relevant specs and the links to their formalizations.](https://nateberkopec.github.io/rack-proof/spec.html#RACK-APP-INVOKED-ONCE)

Conformance results for Puma, Falcon, Pitchfork, Raptor, Node.js, Go, Hyper, and NGINX are published daily and on every push to `main`, using the latest compatible releases. Development and CI leave dependency lockfiles unchanged.
- Human-readable report: https://nateberkopec.github.io/rack-proof/
- Machine-readable JSON: https://nateberkopec.github.io/rack-proof/results.json

Use `mise install` to set up the toolchains and NGINX sources, and `mise upgrade` to refresh their `latest` versions.

## Design Principles

- **Lean for formalization, Ruby for runtime.** Every normative requirement, permitted value, and citation lives in `formal/`. Ruby only orchestrates servers, observes behavior, and reports findings.
- **The RFCs drive the requirements, not existing servers.** We don't bend the specification to fit Puma, Falcon, or Pitchfork. When a server fails, we verify the specification against the RFC or Rack text.
- **Allow every standards-compliant alternative.** Where RFCs or Rack permit multiple outcomes, we emit a `choice` verdict listing all permitted behaviors. Where standards are silent on a dangerous case, we add a provisional `SEC-*` requirement in [docs/security.md](docs/security.md).
