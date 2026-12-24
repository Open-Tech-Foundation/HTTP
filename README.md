# OTF HTTP

*An [Open Tech Foundation](https://opentechf.org/) project*

HTTP/1.1, HTTP/2 and WebSocket in pure Rust, for clients and servers: protocol
cores with no I/O, and tokio drivers on top. Shared by
[ES-Runtime](https://github.com/Open-Tech-Foundation/ES-Runtime) and the OTF Web
Browser.

> **Status: being split out of ES-Runtime.** See [docs/PLAN.md](docs/PLAN.md).

| Crate | What |
|---|---|
| `otf-http-proto` | HTTP/1.1, HTTP/2 (HPACK) and WebSocket state machines. No I/O, no dependencies |
| `otf-http-net` | Connecting: name resolution, Happy Eyeballs, proxies, TLS and its trust store |
| `otf-http-ws` | One WebSocket connection, client or server, on any stream |
| `otf-http-client` | Connection pools, requests over HTTP/1.1 and HTTP/2, redirects, decompression, opening a WebSocket |
| `otf-http-server` | HTTP/1.1, HTTP/2 and WebSocket connections for a server |

What it does: [docs/SPEC.md](docs/SPEC.md). Why: [docs/DECISIONS.md](docs/DECISIONS.md).

## Licence

Apache-2.0.
