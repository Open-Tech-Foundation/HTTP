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

## D10: Five crates
2026-12-24; the fifth 2026-12-25. `-proto`, `-net`, `-ws`, `-client` and `-server`
(SPEC §2). The browser takes only what a client needs, and connecting is shared
with ES-Runtime's `runtime:net`.
- **`-ws` answers Q4.** A WebSocket after its handshake is the same on both sides
  but for masking, so client and server share one crate for it, on `-proto`'s
  framing. Each keeps its own side of the handshake.
- **`-net` stays connecting only:** `runtime:net` uses it for plain TCP.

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
  `git bisect skip 8467f64..6222bd1` (M2: 14 and their merge),
  `git bisect skip 40f7595..555908a` (M3: 21 and their merge) and
  `git bisect skip 374eea9..b9ab08c` (M4: 53 and their merge).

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

## D17: What otf-http-client depends on
2026-12-25. Beside our own crates and `otf-compress` (D9): `tokio`; `bytes`, which
tokio brings; `aws-lc-rs` (D6), for WebSocket's keys, masks and SHA-1 (in `-ws` since D19); and
`futures-util` without its default features, for body streams and for waiting on
many uploads in one task. That one brings three small crates.
- **No `url`: the caller resolves.** A request's target comes already split, and
  the redirect check is given the `Location` as it came and returns the next
  target. Only the caller's own URL parser is ever involved, so no two parsers
  can disagree about where a redirect goes.
- **No tokio macros in what ships.** `tokio::select!` brings procedural macro
  crates, so tasks that wait on several things poll them by hand.

*Rejected:* `url`, which adds 33 crates, mostly Unicode tables; a small URL parser
of our own, which could read odd input differently from the caller's; doing
without `futures-util`, which meant rewriting working HTTP/2 upload code; the
`sha1`, `getrandom`, `base64`, `async-compression` and `tracing` crates ES-Runtime
has.

## D18: What changed in the code moved for otf-http-client
2026-12-25. Beyond D14 to D17, the client differs from the ES-Runtime modules it
came from in these ways.

Policy, now the caller's:
- **Redirects** are followed only by a check's word. ES-Runtime's host allowlist
  becomes that check and the connect check; neither is asked about a pooled
  connection, so a caller that forbids hosts checks each target before sending.
- **No `User-Agent`** is added. Fragments, credentials in URLs and `Location`
  resolving stay with the caller (D17).
- **WebSocket** takes any extra request fields but the handshake's own.

Decoding, through `otf-compress`:
- **Zstandard** is offered and decoded: `gzip, deflate, br, zstd` where it was
  `gzip, br, deflate`. The caller picks codings one by one.
- **A decoded body stops at 1 GiB** unless the request says otherwise. There was no
  limit. Bodies are streamed, so this bounds a bomb's cost and not memory.
- **Bytes after the end** of a `gzip` or `deflate` body are an error.
- **Bodies are decoded into a 64 KiB buffer,** and no further until that is read
  (`decode_into`, since `otf-compress` 0.4). However far a body expands, a decoder
  holds its window, at most 16 MiB for `br` and never more than the limit, and
  about one block.

Connections:
- **Idle connections close** at 90 s. They were only dropped when next looked for.
- **Dropping** a request or its response stops a streamed HTTP/1.1 upload and
  closes the connection. The upload used to run on.
- **A failing upload** fails the HTTP/1.1 request at once, with the caller's error
  as the source. It could wait for an answer that never came.
- **A stall is fixed:** an HTTP/1.1 body with more than 64 KiB already read could
  wait for bytes that were not coming.
- **Deadlines** for the response's head and for each wait on its body can be set.
- **HTTP/2 violations** by the server are Protocol errors, not closed connections.

WebSocket:
- **A send past the queue's bound** is refused with a Limit error, as well as
  closing the connection (1013). That now also works while a write is stuck.
  Replaced by D22: it is dropped without an error.
- **A violation** by the peer reaches the receiver as an error; it looked like a
  connection that vanished.
- **A close frame** to a peer that has stopped reading is given up after 5 s.
- **Close codes and reasons** that must not be sent are refused.

Left in ES-Runtime: URL and `Location` parsing with its tests, and the server's
WebSocket handshake, which M4 moves.

*Rejected:* 128 MiB for the decoded limit, ES-Runtime's request body default, which
ordinary downloads pass; no default, against SPEC §8.

## D19: What otf-http-ws depends on, and what moving it changed
2026-12-25. `-proto`, `tokio`, `aws-lc-rs` for masks and the handshake's keys, and
`futures-util` as in D17; not `-net`, so it works on any stream.
- `WebSocket` is the connection alone, made with `WebSocket::new` from a stream
  whose handshake is done, and has its own error type.
- The client's `websocket` returns an `OpenWebSocket`: the connection, the
  subprotocol and the TLS facts. `open_websocket` does the same on a stream the
  caller connected. Both were on `WebSocket` in M3.
- `-net` no longer exports its Base64; `-ws` has the one its keys need.

## D20: What otf-http-server depends on, and what changed in the code moved for it
2026-12-29. `-proto`, `-net`, `-ws`, `tokio`, `bytes` and `futures-util`, as in D17;
nothing new. The server differs from the ES-Runtime modules it came from in these
ways.

Left in ES-Runtime, or now the caller's:
- **Listening:** the socket, waiting after a failed accept, the limits on
  connections in all and per address, request ids, waiting for the server to go
  idle, and logging. `serve` returns how a connection ended instead of logging it.
- **URLs.** A request has the authority and the path as sent. The scheme, the bound
  address when there is no authority, dot segments, and `400` for what no URL can be
  made of are the caller's.
- **Header fields** have the names' case and the values' bytes as sent. ES-Runtime
  lower-cased names, and gave a value that is not ASCII as empty.
- **Client certificates** are given as DER. Reading them stays in ES-Runtime.

Requests:
- **They arrive on the caller's channel** as `Exchange`s, with what answers them, in
  place of ids. `Disconnected` is a future.
- **An absolute target's authority** counts over `Host`, as RFC 9112 §3.2.2 has it;
  `Host` did. A query straight after that authority is kept.
- **A fragment** is dropped over HTTP/2 too, not only HTTP/1.1.
- **A request body cut short** is an error on every path. Over HTTP/1.1, one whose
  request was answered before it had all been read could end as if whole.
- **An abandoned HTTP/2 body** gives back all its window. What was received but not
  read was lost to the connection.
- **A deadline** too long to be a time is no deadline; it panicked.

Responses:
- **A 1xx status**, or 101 with no upgrade, is `500` over HTTP/1.1. It was sent, and
  left the client waiting for a final answer.
- **An upgrade** is accepted by answering with `Upgrade::response()`, to which the
  caller adds fields; any other answer declines it.

Elsewhere:
- **SNI:** several certificates, and `server_name` on the connection. `-net`'s
  `ServerTlsMaterial` and `ServerTlsUpdate` have a `certificates` field for it.
- **Errors** have kinds: Tls, Protocol, Limit, Closed. A deadline is a Limit whose
  `io_kind` is `TimedOut`.
- **What is ready first** is asked in a fixed order, not `select!`'s random one (D17).
- **The `Date` value** is cached per connection, not per thread, and a keep-alive
  `PING` carries `otf-http`.
- **WebSocket** limits are arguments; the standalone handshake is
  `accept_websocket`. D18's WebSocket changes hold for the server as well.

Conformance with those defaults: h2spec 2.6.0 passes 146 of 146 over TLS, with Go's
switch for TLS 1.3 on, since servers speak nothing older. Autobahn 25.10.1 fails none
of 301 cases on any agent. Its non-strict ones are messages that came together with a
violation, for which the connection is closed at once (RFC 6455 §7.1.7) without the
echo first.

## D21: A WebSocket message shares its payload
2026-12-30, for ES-Runtime's `broadcast`, which sends one message on many
connections. `Message::Binary` holds `bytes::Bytes`, and `Message::Text` holds our
`Text`; cloning either copies no payload.
- **`Text` is an `Arc<String>`** inside. It is made from a `String`, and a received
  one is turned back into it, without a copy or a second check.
- **`bytes`** becomes a dependency of `-ws`, as it is of `-client` and `-server`
  (D17, D20).
- **Not shared: the frame.** Each connection still writes the message into its own
  output buffer, as ES-Runtime's does, because a client masks it differently for
  each.

*Rejected:* `Bytes` checked once as UTF-8, which without `unsafe` has to be checked
again every time it is read as text; `Arc<str>`, which copies the text when it is made
and again when it is taken out.

## D22: A message for a peer too far behind is dropped, not refused
2026-12-30. `WebSocketSender::send` returns what became of the message:
`Sent::Queued`, or `Sent::Dropped` when the peer is behind by the bound. The
connection is then closed with 1013, and its receiver gets `Message::Close` with that
code and the reason `send queue overflowed`.
- **A result, not an error,** because the call did what it should: the program did
  nothing wrong, and one slow peer must not end a broadcast through `?`. Being a type
  of its own, it cannot be mistaken for another failure, as a kind shared with other
  limits could.
- **A send after the connection has ended** is still `Closed`, and so are the sends
  that were waiting for room when it did. As in ES-Runtime.
- **The close event says 1013.** In ES-Runtime only the peer was told; its program
  got the end of the stream, which it reports as 1006. The code we moved did the same.
- **The bound holds when the program is not receiving.** In ES-Runtime, and in ours
  until now, a connection waiting to hand over a message did not notice it.
- **How a connection ended is kept beside the channel** of received messages, so one
  whose receiver is not being read still ends. Its last bytes, and its shutdown, have
  5 seconds together.
- `-ws` no longer ships `futures-util` (D19); its tests use it.

*Rejected:* an error kind of its own, which every caller would have to take out of
its error path again.

## D23: What of ES-Runtime's WebSocket code moves here, and what stays
2026-12-30, from its `system_websocket.rs` and `ws_conn.rs` as they are before the
switch. One thing was missing here for ES-Runtime to do what it does:
- **A connection's task.** ES-Runtime's holds the connection's places under the limits
  in all and per address until the connection ends. `split` started the task itself
  and said nothing of its end. `split_undriven` hands it to the caller.

Already covered:

| ES-Runtime | Here |
|---|---|
| dialling: proxies, TLS, keepalive, one deadline | `Client::websocket`; the allowlist is the connect check (SPEC §5) |
| the client handshake on a stream that is open | `open_websocket` |
| the standalone server's handshake | `accept_websocket` |
| a connection its HTTP server upgraded | `Upgrade::websocket`, or `WebSocket::new` on any stream |
| one size limit for a message and its frames | `Limits`, both the same; `usize::MAX` is none |
| the bound on what waits to be sent | `split`'s argument; `u64::MAX` is none |
| the count of it | `WebSocketSender::buffered` |
| the host's own WebSocket, for esdev | `WebSocket`, with `send`, `recv` and a close as a `Message` |

Stays in ES-Runtime, as with HTTP (D20):
- **Listening** and its limits: retries after a failed accept, connections in all and
  per address, the deadline for the handshake, and logging.
- **Ids and queues:** its table of connections, receives a program abandons, and
  `accept`.
- **What its programs see:** a close without a code as 1005, and an end without a close
  as 1006. A peer's violation is an error here; ES-Runtime reports 1006 for it too.
- **The loop of a broadcast** over its table: a `send` of a clone to each, all at once.

ES-Runtime has to change one thing. A close with a code or reason that no peer may get
is `ErrorKind::Request` here, and nothing is sent. ES-Runtime sent the code as it was
and cut the reason. `WebSocket` checks both first, but the `close` of `runtime:websocket`
checks neither and ignores the error, which would leave the connection open.

Neither side has: the target, the fields or the subprotocols of a standalone
handshake for the program to see or choose from. A server that needs them upgrades from
HTTP, which has all three.

## D24: What the WebSocket broadcast benchmark compares
2026-12-30. `tsr bench:ws-broadcast` sends one 16 KiB message to 1,000 connections and
reports the time, the server's CPU time and its memory per broadcast.
- **Shared against copied:** a clone of one message per connection, and a copy of it per
  connection, which is what D21 saves. Beside them, tokio-tungstenite (D25).
- **A broadcast ends** when every peer has the whole message, not when the sends
  return, which would leave out the writing.
- **Only on an idle machine:** it fails when the load is 1 or more, rather than report
  numbers that mean nothing.
- **What it cannot show:** sharing saves the copies that wait in queues. Each connection
  still frames the message into a buffer of its own (D21), and keeps the buffer.

## D25: Benchmarks compare with the crates people would otherwise use
2026-12-30. The client is measured against `reqwest`, the server against `hyper`, and the
WebSocket broadcast against `tokio-tungstenite`. ES-Runtime's code was the measure while
it was being replaced; now it runs on these crates.
- **Only this repository is needed**, so that anyone can repeat the numbers.
- **None of it ships.** `bench/` is a package outside the workspace that is never
  published, so the compared crates are in no graph `tsr deny` lets ship.
- **`bench/Cargo.lock` is committed:** it says which versions were measured.
- **Everyone's defaults**, but for what would make the work differ: the same request
  fields and trust, no proxy from the environment, and the same number of threads.
- **The results are in one place,** [BENCHMARKS.md](BENCHMARKS.md), with the commit, the
  machine and the command.

*Rejected:* other crates' published numbers, which come from other machines and other
work.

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

## Q4: Where the WebSocket connection lives
Answered 2026-12-25: a fifth crate, `otf-http-ws` (D10).
