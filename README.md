# Rack Proof

A formal model of a HTTP 1.x Rack application server for Ruby in Lean.

[Conformance report](https://nateberkopec.github.io/rack-proof/) · [Annotated specs](https://nateberkopec.github.io/rack-proof/spec.html#RACK-APP-INVOKED-ONCE) · [Oracle](https://nateberkopec.github.io/rack-proof/oracle.html)

The Rack specification is a set of rules about how bytes on a wire get turned into a Ruby object:

```mermaid
flowchart LR
    wire["<b>Bytes on the wire (HTTP)</b><br/>GET /hello?a=1 HTTP/1.1<br/>Host: example.com"]
    server["<b>Rack Server</b><br/>(black box)"]
    env["<b>Ruby Rack env Hash</b><br/>REQUEST_METHOD => 'GET'<br/>PATH_INFO => '/hello'<br/>QUERY_STRING => 'a=1'<br/>HTTP_HOST => 'example.com'"]

    wire --> server --> env
```

Everything in between can be a black box, and we can still write a lot of tests about how that mapping should work.

- **Lean 4 oracle:** A complete implementation of a Rack application server in Lean 4, created from the RFCs and Rack spec.
- **Rack server tests:** Compares Ruby Rack servers against the oracle to find bugs.
- **Differential test suite:** Checks the oracle against Rack servers and five HTTP-only probes (Node.js, Go, Hyper, NGINX, and [Verilith](https://docs.rs/verilith-server/latest/verilith_server/)) to catch mistakes in the formalization.

## We publish the results!

We publish conformance results for Puma, Falcon, Pitchfork, Raptor, and the five HTTP-only probes daily and on every push to `main`, using the latest compatible releases.

- [Human-readable report](https://nateberkopec.github.io/rack-proof/)
- [Machine-readable JSON](https://nateberkopec.github.io/rack-proof/results.json)

Run `bundle exec rake report:verilith` to write `tmp/reports/verilith.json`. Verilith sets response framing from the body, so the probe omits app-supplied `Content-Length` and `Transfer-Encoding` fields when calling the server API.

## How do we formalize an RFC?

In [docs/](docs/README.md), we have word-for-word copies of the Rack spec and HTTP specs. Using [Varar](https://varar.dev/), each line of the spec is linked to its Lean formalization.

[Browse the specs and their Lean formalizations](https://nateberkopec.github.io/rack-proof/spec.html#RACK-APP-INVOKED-ONCE)

## How the Lean oracle works

Given raw wire bytes, the Lean oracle returns one of five verdicts:

| Verdict | Meaning |
| --- | --- |
| `accept` | Exact request head length, every Rack environment variable, and the body. |
| `reject` | Application must not be invoked, citing the requirement ID (e.g. `HTTP-HOST-MISSING`, `SEC-REQUEST-LINE-SYNTAX`) that forbids delivery. |
| `choice` | RFCs permit multiple outcomes (e.g. rejecting or accepting a discouraged form); a server conforms if it satisfies any listed alternative. |
| `incomplete` | Request head or declared body is not yet complete; the application must not complete and any response is an error. |
| `unsupported` | Input is outside the modeled domain and is never counted as passing (temporary). |

The Ruby harness starts a Rack server under test (puma, pitchfork, falcon, etc.), sends wire bytes (including fragmented writes and multi-request connections), and compares what the client and Rack application observe against the oracle. A built-in `toy` server with switchable defects verifies that the suite catches bugs (`test/conformance_test.rb`).

## Design Principles

- **Only HTTP 1.x.** We'll expand this to cover HTTP/2, /3 and maybe TLS in the future, but for now this is solely about HTTP 1.x.
- **Every behavior derives solely from the source RFCs and specifications.** Every observable behavior of the Lean oracle links back to a sentence in an RFC or the Rack spec via Varar. Any behavior that can't be traced back to a source document is a bug in `rack-proof`.
- **Lean for formalization, Ruby for runtime.** Every normative requirement, permitted value, and citation lives in `formal/`. Ruby only orchestrates servers, observes behavior, and reports findings.
- **The RFCs drive the requirements, not existing servers.** We don't bend the specification to fit Puma, Falcon, or Pitchfork. When a server fails, we verify the specification against the RFC or Rack text.
- **Allow every standards-compliant alternative.** Where RFCs or Rack permit multiple outcomes, we emit a `choice` verdict listing all permitted behaviors. Where standards are silent on a dangerous case, we add a provisional `SEC-*` requirement in [docs/security.md](docs/security.md).
