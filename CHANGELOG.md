# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- The specification, decisions and plan for the project.
- The workspace, its lint policy, the `tsr` tasks, the dependency gate and CI.
- `otf-http-proto`: HTTP/1.1, HTTP/2 (HPACK) and WebSocket as state machines with
  no I/O and no dependencies, moved from ES-Runtime's `es-runtime-http` with its
  history. Only the crate's name changed.
- The llhttp and hpack-test-case corpora and RFC 7541's vectors, with tasks that
  run the whole HPACK corpus and check the generated tables against the RFC.
- Fuzz targets for every parser, moved from ES-Runtime. Each reports how many of
  its inputs reach what it tests, and fails under 20%; five now also write
  well-formed messages, since blind mutation rarely got past the first check.
- `otf-http-net`, moved from ES-Runtime with its history: the system and stub
  resolvers, TCP connections, HTTP proxies, TLS configuration for clients and
  servers in two profiles, and the trust store. It has its own error type and a
  connect check run on every resolved address. What differs from ES-Runtime's code
  is in D14 to D16 of `docs/DECISIONS.md`; the main one is that Happy Eyeballs now
  staggers every address, 250 ms apart, not only the two families.
- `otf-http-client`, moved from ES-Runtime with its history: connection pools,
  HTTP/1.1 and HTTP/2 requests, redirects, decompression and WebSocket. The caller's
  redirect check decides each redirect and resolves its `Location`; `gzip`,
  `deflate`, `br` and now `zstd` bodies are decoded with a limit on output. What
  differs from ES-Runtime's code is in D17 and D18 of `docs/DECISIONS.md`.
- `otf-http-ws`: the WebSocket connection, split out of `otf-http-client` so that
  the server can share it. `Client::websocket` now returns it with the subprotocol
  and the TLS facts beside it.
- WebSocket messages share their payload with their clones, so one message can be
  sent on many connections without a copy for each: `Message::Text` holds a `Text`
  and `Message::Binary` a `Bytes` (D21).
- A WebSocket message for a peer too far behind is dropped without an error:
  `WebSocketSender::send` returns `Sent::Queued` or `Sent::Dropped`, and the receiver
  gets the close with 1013. This now also works while the program is not receiving
  (D22).
- `WebSocket::split_undriven` gives the caller a split connection's task to run, so
  that a limit on connections or a tracing span can last as long as the connection.
  What of ES-Runtime's WebSocket code stays there is in D23.
- `tsr bench:ws-broadcast` measures one message to 1,000 WebSockets, shared and
  copied for each, and refuses to run on a busy machine (D24).
- `otf-http-server`, moved from ES-Runtime with its history: HTTP/1.1 and HTTP/2
  connections on one port, streamed bodies both ways, and WebSocket upgrades. The
  caller listens, and takes requests from a channel. What differs from ES-Runtime's
  code is in D20 of `docs/DECISIONS.md`.
- Several certificates per TLS server, chosen by the name a client asks for (SNI)
  and replaceable while it runs.
- `tsr h2spec` and `tsr autobahn`, moved from ES-Runtime, run the HTTP/2 and
  WebSocket conformance suites, in CI too.
- `tsr bench:client`, `tsr bench:server` and `tsr bench:ws-broadcast` compare with
  `reqwest`, `hyper` and `tokio-tungstenite`, and need no other repository (D25).
  The results, taken on an idle machine, are in `docs/BENCHMARKS.md`.
- A fuzz target for whole server connections.
- An example that fetches a page.
- A fuzz target for decoding response bodies.
- A test that no crate builds a tokio runtime, reads the environment or opens a
  certificate store.
- CI runs on Windows and macOS as well as Linux.
- Fuzz targets for DNS responses and for a proxy's answer to `CONNECT`.
- `tsr deny` checks what ships apart from what only tests and fuzz targets use,
  so a test-only crate cannot reach a published one.
- A readme for each crate, and one for the project in the organisation's shape. Their
  examples are compiled as tests.
- `release.toml` and the release workflow: a version made with `release version` is
  published to crates.io, in dependency order, when its pull request is merged.
- Each crate is packaged with its licence.

### Changed

- `otf-http-proto` is packaged without its test corpora.
- The lock files cover every crate, at the versions tested for the first release.
- `tsr deny` no longer lets the outside Brotli decoder ship: `otf-compress` 0.4 has its
  own.
- `otf-http-client` needs `otf-compress` 0.4, the first release whose decoders can
  refuse bytes after the end of a body.
- `otf-http-client` decodes a body only as it is read, in all four codings. A few
  bytes of Brotli could expand to some tens of MiB at once.
