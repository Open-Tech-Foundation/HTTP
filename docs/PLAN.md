# OTF HTTP — Plan

What gets built, in what order, and how we know it is done. Behaviour is in
[SPEC.md](SPEC.md) and is not repeated here.

No time estimates. Work is ordered tasks; a milestone is done when its checks
pass. Tick a task in the same change that finishes it. Each milestone is one
`feat/` branch.

| Milestone | Result | Status |
|---|---|---|
| [M0](#m0-foundations) | Repository and checks | Done |
| [M1](#m1-protocol-core) | `otf-http-proto`, moved with its history | Done |
| [M2](#m2-connecting) | `otf-http-net` | Done |
| [M3](#m3-client) | `otf-http-client`; the browser can load pages | Done |
| [M4](#m4-server) | `otf-http-server` | Done |
| [Switch](#es-runtime-switches) | ES-Runtime runs on the five crates | — |
| [M5](#m5-first-release) | First release, in the org's release round | — |
| [Later](#later) | HTTP/3 and the open questions | — |

**ES-Runtime switches over once, after M4.** That work is done in the ES-Runtime
repository by its own maintainers; this repository only provides the crates and
says what changed. What has to hold then is in
[ES-Runtime switches](#es-runtime-switches).

---

## M0: Foundations

- [x] Licence (Apache-2.0), `README.md`, `AGENTS.md`, `CHANGELOG.md`
- [x] Workspace: edition 2024, `rust-version = "1.98.1"`, `unsafe_code = "forbid"`,
      the org's clippy and rustfmt settings
- [x] `tasks.toml` with `fmt`, `clippy`, `test`, `doc`, `deny`, `msrv`, `fuzz`
      and `ci`; CI runs `tsr ci`
- [x] `deny.toml` allowing only the dependencies of D2, D6, D7 and D9
- [x] Add `otf-http-*` to `../scripts/link-local.sh`, so ES-Runtime and the
      browser can build against this repository during a release round

**Done when:** `tsr ci` passes on an empty workspace.

## M1: Protocol core

- [x] Move ES-Runtime's `crates/http` (`es-runtime-http`) to
      `crates/otf-http-proto` **with its git history**, renamed
- [x] Move its fuzz targets (`http_h1_request`, `http_h1_response`,
      `http_h1_chunked`, `hpack`, `h2_frame`, `h2_server`, `ws_frame`) with their
      seeds, and report each target's reach
- [x] Move the corpus scripts and vendored cases: llhttp,
      `scripts/fetch-hpack-test-case.sh`, `scripts/gen-hpack-tables.py`, RFC 7541
      Appendix C
- [x] Public API documented; no ES-Runtime names left in it

**Done when:** every test and corpus case that passed in ES-Runtime passes here
unchanged; every fuzz target runs with a reach of at least 20%.

## M2: Connecting

- [x] Name resolution: the system resolver, and the stub resolver moved from
      ES-Runtime's `dns` module with its `dns` fuzz target (SPEC §4.1)
- [x] TCP with Happy Eyeballs, from ES-Runtime's `tcp_connect.rs`
- [x] Proxies, from `proxy.rs`
- [x] TLS: client and server configuration, the two profiles, mutual TLS,
      revocation lists, from `tls.rs`, `tls_profile.rs` and `tls_facts.rs`
- [x] The trust store type and the bundled roots, from `trust.rs`; loading from
      files and flags stays in ES-Runtime
- [x] The connect check runs per resolved address (D4), with tests for a name
      resolving to one allowed and one forbidden address
- [x] Its own error type (SPEC §9)

**Done when:** each moved module's tests pass here; TLS handshakes are tested in
both profiles, with mutual TLS and a revoked certificate; no environment variable
or operating-system store is read anywhere (a test checks).

## M3: Client

- [x] Pools and connection choice, from `client/select.rs`
- [x] Requests over HTTP/1.1 and HTTP/2, from `client/h1.rs` and `client/h2.rs`
- [x] Redirects with the redirect check, and the header stripping of SPEC §6
- [x] Decompression through `otf-compress`: gzip, deflate, Brotli, and Zstandard
      (new), each with an output limit and a test for a decompression bomb
- [x] The WebSocket client, from `ws_conn.rs` and ES-Runtime's client handshake
- [x] An example that fetches a page with only `-net` and `-client`
- [x] Benchmarks: a committed script comparing against ES-Runtime's current
      client, with the same requests (`tsr bench:client`)
- [x] A fuzz target for the decoding path

**Done when:** the benchmark shows no regression, and the browser's network
process can fetch a page over HTTPS.

## M4: Server

- [x] HTTP/1.1 and HTTP/2 connections, from `h1_conn.rs` and `h2_conn.rs`
- [x] Protocol choice by ALPN and preface, from `prefixed.rs` and ES-Runtime's
      `serve_connection`
- [x] `otf-http-ws`: the WebSocket connection both sides share, moved out of
      `otf-http-client` (D10)
- [x] WebSocket upgrades, from `ws_conn.rs`
- [x] A TLS configuration the caller can replace while running
- [x] Choosing a certificate by SNI: several certificates per server (SPEC §4.4)
- [x] `scripts/h2spec.sh` and `scripts/autobahn.sh` moved here (`tsr h2spec`,
      `tsr autobahn`)
- [x] Benchmarks: a committed script comparing against ES-Runtime's current
      server (`tsr bench:server`)
- [x] A fuzz target for whole server connections

**Done when:** h2spec passes every case over TLS; Autobahn is clean for client
and server.

## ES-Runtime switches

After M4, in one step, by ES-Runtime's maintainers, through the local link.

- [x] A list of every behaviour that differs from the code the five crates replace:
      [D14 to D16, and D18 to D20](DECISIONS.md)

**Done when:** ES-Runtime builds on the five crates and passes its whole test
suite unchanged: `fetch`, `WebSocket`, the telemetry exporter, esdev's downloads
and the server; its server benchmarks show no regression.

## M5: First release

- [ ] `0.1.0` of the five crates in the org's release round, after its sibling
      dependencies (`otf-compress`) and before ES-Runtime
- [ ] ES-Runtime removes `crates/http` and the moved modules

**Done when:** the crates are on crates.io and ES-Runtime depends on them from
there.

## Later

- QUIC and HTTP/3 (SPEC §3), for both users
- The open questions in [DECISIONS.md](DECISIONS.md#open-questions)
