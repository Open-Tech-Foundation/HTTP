# OTF HTTP — Decisions

Each decision, why, and what was rejected. New ones are appended; replaced ones
are marked, not deleted.

- **Accepted:** approved by the maintainer.
- **Proposed:** recommended while writing the documents. **Not approved yet**, and
  nothing may be built on it until it is.

Decisions carried over from ES-Runtime name their ES-Runtime number (`ES D217`).
[Open questions](#open-questions) are at the end.

---

## Accepted

## D1: One HTTP project for ES-Runtime and the browser
2026-12-24. ES-Runtime's protocol code and client move here, so the browser's
network process and the runtime share one implementation, one set of fuzz
targets and one conformance record. The browser's architecture already expects
this split (its milestone M3).
*Rejected:* the browser depending on ES-Runtime's crates, which carry the
runtime's error codes, permissions and provider types; each project keeping its
own copy.

## D2: Our own protocol code, no hyper
2026-12-24, from ES D217 (2026-11-12). HTTP/1.1, HTTP/2, HPACK and WebSocket
framing are written here, with `tokio` as the only I/O dependency. hyper's
HTTP/1 path alone cost more per request than another runtime's whole stack, and
owning the parsers lets every one be fuzzed and checked against public corpora.
*Rejected:* hyper, h2, httparse and tungstenite in shipped code. They may stay as
test-only references.

## D3: Sans-I/O cores, tokio drivers
2026-12-24, from ES D217. `otf-http-proto` takes bytes and returns events and
bytes to send; it has no I/O and no dependencies. The drivers that read and write
sockets live in the other crates.
*Rejected:* parsers tied to an async runtime, which cannot be fuzzed or reused
without it.

## D4: Transport only; policy through hooks
2026-12-24. The project carries requests and responses. Permissions, the
`User-Agent`, cookies, caching, CORS and mixed content are the caller's, through
the hooks of SPEC §5. The connect check runs on every resolved address, so the
browser's local-network rule and ES-Runtime's host allowlist both hold against a
name that resolves to a forbidden address.
*Rejected:* Fetch semantics here, which differ between a server runtime and a
browser; built-in permission types.

## D5: Its own error types
2026-12-24. Each crate returns errors with kinds the caller matches (SPEC §9)
and maps to its own codes.
*Rejected:* ES-Runtime's `ErrorCode` and `ProviderError`.

## D6: rustls with aws-lc-rs
2026-12-24, from ES D197–D199 and D271, and the browser's D28. TLS is `rustls`
through `tokio-rustls`, with the `aws-lc-rs` provider, which supplies the
post-quantum key exchange and the CNSA 2.0 algorithms.
*Cost:* `aws-lc-rs` contains C and assembly, the one exception to pure Rust.
*Rejected:* writing TLS or its cryptography here.

## D7: One trust store, passed in
2026-12-24, from ES D197 and the browser's D27. The caller passes the trust
store: the bundled Mozilla roots (`webpki-roots`) or exactly the certificates it
lists. Nothing reads environment variables or the operating system's store, and
there is no switch to skip verification.
*Rejected:* the platform verifier; `SSL_CERT_FILE` and similar variables.

## D8: Modern protocols only
2026-12-24, from ES-Runtime's modern-only rule. HTTP/1.0 gets `505`. TLS below 1.2
is never offered, and servers speak 1.3 only by default. HTTP/2 in cleartext only
by prior knowledge, never through `Upgrade: h2c`.
*Rejected:* compatibility paths for old clients.

## D9: Decompression through otf-compress
2026-12-24. Response bodies are decoded with `otf-compress` (gzip, deflate,
Brotli, Zstandard), each with an output limit.
*Rejected:* flate2, async-compression and the brotli crate used directly.

## D10: Four crates
2026-12-24. `-proto`, `-net`, `-client` and `-server` (SPEC §2). The browser takes
only what a client needs, and connecting is shared with ES-Runtime's
`runtime:net`.
*Rejected:* one crate with features, which would let server code reach a client
build by mistake.

## D11: Moved code keeps its history and its tests
2026-12-24. Code comes from ES-Runtime with its git history, fuzz targets,
corpora and conformance scripts. Behaviour changes only through an entry here.
- **Lint exception.** Moved code may keep indexing slices: the workspace's
  `clippy::indexing_slicing` is allowed for a moved crate or module, because
  rewriting working parsers risks more than it buys. Its fuzz targets hold that
  no input makes an index panic. New code follows the lint.
- **`git bisect`.** Imported commits hold ES-Runtime's files as they were and do
  not build here, nor does the merge that brings them in. Skip them:
  `git bisect skip 4577c32..d31a984` (M1: the 15 imported commits and their merge).

*Rejected:* copying the files as a fresh start.

## D12: Two resolvers, the caller's choice
2026-12-24. Connections resolve names through the system resolver or the
project's stub resolver (SPEC §4.1). ES-Runtime connects through the system
resolver today and uses the stub only for DNS lookups from JavaScript. The
browser's network process has no file access in its sandbox, so it needs the stub
with name servers it is given.
*Rejected:* only the system resolver, which a sandboxed process cannot use; only
the stub, which would change ES-Runtime's behaviour on every connection.

## D13: Test-only and fuzz-only crates
2026-12-24. `serde_json` reads the hpack-test-case corpus in tests, and
`libfuzzer-sys` runs the fuzz targets. Neither ever ships: `deny.toml` checks the
graph without dev-dependencies and allows only the crates of D2, D6, D7 and D9
in it, so either one reaching a published crate fails `tsr deny`.
`deny-dev.toml` holds the tests and the fuzz targets to their own list.

---

## Proposed

None.

---

## Open questions

## Q1: SOCKS proxies
ES-Runtime supports HTTP proxies only. Does either user need SOCKS5?

## Q2: WebSocket compression and WebSocket over HTTP/2
`permessage-deflate` (RFC 7692) and RFC 8441 are missing. When are they needed,
and by whom?

## Q3: HTTP/3 order
HTTP/3 is planned for both users. Does it come before or after the browser's
first release?
