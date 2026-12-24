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
  `git bisect skip 4577c32..d31a984` (M1: the 15 imported commits and their merge)
  and `git bisect skip 8467f64..6222bd1` (M2: 14 and their merge).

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

## D14: What otf-http-net depends on
2026-12-24. Beside the crates of D2, D6 and D7, `otf-http-net` uses `socket2`, to
set the TCP keepalive time; tokio already brings it, so it adds nothing to the
graph. `aws-lc-rs` is also used directly, for the stub resolver's random query
ids. `rcgen` makes the certificates and revocation lists of the TLS tests and
never ships (as D13).
- **No `url` or `base64`.** A proxy URL is a scheme, credentials, a host and a
  port. Reading that and encoding `Basic` credentials is about a hundred lines
  here, against 30 more crates in what ships.
- **No `unsafe` for Windows' name servers.** Reading them takes an `unsafe` system
  call, so on Windows the caller finds them and passes them to the stub resolver.
- **What dependencies read from the environment.** This crate reads no variable.
  `aws-lc` reads `OPENSSL_ia32cap` (`OPENSSL_armcap` on Arm), which masks CPU
  features, and tokio's runtime builder, which the caller runs, reads variables of
  its own. None names a proxy, a certificate or a server.
- **No runtime of our own.** Library code never builds a tokio runtime; it runs on
  the caller's, which decides its threads and its lifetime. A test reads every
  crate's source for one (`otf-http-net/tests/ambient.rs`), as for the environment.

*Rejected:* `url` and `base64`, as ES-Runtime has; `getrandom`, a second source of
randomness; allowing `unsafe` in one module.

## D15: Happy Eyeballs staggers every address
2026-12-24. Addresses alternate between the families and each starts 250 ms after
the one before, or at once when an attempt fails. 250 ms is RFC 8305 §5's
recommended default, and what ES-Runtime plans for its HTTP/3 race (ES D218,
proposed). ES-Runtime's code
raced the two families once and tried the addresses inside a family strictly one
after another, so one dead address held up the rest of its family until the
system gave up on it.
*Rejected:* keeping that behaviour, which the 30 s deadline would often cut off
before the working address was tried; ES-Runtime's 300 ms, which it kept only so
that replacing hyper's connector changed nothing.

## D16: What changed in the code moved for otf-http-net
2026-12-24. Beyond D14 and D15, `otf-http-net` differs from the ES-Runtime modules
it came from in these ways.
- **Checked by address.** ES-Runtime judges the host before it is resolved. The
  connect check here is given the host and each address, so a caller can judge
  either, and one refusal refuses the name (D4).
- **One deadline** covers resolving, connecting, and a proxy's TLS and answer.
  Before, connecting had none.
- **Connections to a proxy** are made like any other: checked, raced, with
  keepalive.
- **Proxy URLs** need `://` and an ASCII host, and an IPv4 address is not
  rewritten to its usual form. The target of a `CONNECT` must be an address or
  have only the characters of a host name, since it goes into a request line.
- **A proxy's unusable answer** is a Protocol or Limit error; only a refusal or a
  closed connection is a Proxy error.
- **The TLS profile is passed in** instead of being set once for the process.
- **The trust store** takes certificates and revocation lists as values. A list
  that cannot be read is refused when it is given.
- **Left in ES-Runtime,** with their tests: reading flags, environment variables
  and files (`TlsProfile::parse`, `Proxies::from_flags` and `from_flags_or_env`,
  `TrustSource`, and the date checks on loading), the Windows name servers, and
  the reader that describes a peer's certificate the way Node does.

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
