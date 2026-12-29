# OTF HTTP — Specification

**What** the project does. Why is in [DECISIONS.md](DECISIONS.md), and when in
[PLAN.md](PLAN.md).

Status: **draft.** The code exists in ES-Runtime today and moves here milestone by
milestone. Where this spec and ES-Runtime's current behaviour differ, the
difference is a decision to record, not a silent change.

---

## 1. Scope

HTTP transport for clients and servers, in pure Rust: HTTP/1.1, HTTP/2 and
WebSocket, the connecting under them (name resolution, TCP, proxies, TLS), and
decompression of responses. HTTP/3 over QUIC is planned.

**Users:** ES-Runtime (`fetch`, its server, `WebSocket`, the telemetry exporter,
esdev) and the OTF Web Browser's network process. Anything else that needs an
HTTP client or server can use it.

**It is not:**
- **Fetch.** No CORS, cookies, cache, mixed-content rules, referrer policy or
  `User-Agent`. Those belong to the caller ([§5](#5-what-the-caller-decides)).
- **A framework.** No routing, middleware, static files or sessions.
- **Policy.** No permissions, no product error codes, no environment variables,
  no operating-system certificate store.
- **Legacy.** No HTTP/1.0, no TLS below 1.2 ([§3](#3-protocols)).

## 2. Crates

| Crate | Holds | Depends on |
|---|---|---|
| `otf-http-proto` | Sans-I/O state machines: header fields and dates, HTTP/1.1 (requests, responses, chunked coding), HTTP/2 (frames, HPACK, connection and streams), WebSocket framing. Later QUIC and HTTP/3 (QPACK) | nothing |
| `otf-http-net` | Name resolution, TCP with Happy Eyeballs, proxies, TLS client and server configuration, the trust store | `tokio`, `socket2`, `rustls`, `tokio-rustls`, `aws-lc-rs`, `webpki-roots` |
| `otf-http-ws` | One WebSocket connection after its handshake, client or server, on any stream | `-proto`, `tokio`, `bytes`, `aws-lc-rs` |
| `otf-http-client` | Connection pools, requests over HTTP/1.1 and HTTP/2, redirects, decompression, the WebSocket client's handshake | `-proto`, `-net`, `-ws`, `otf-compress`, `tokio`, `bytes`, `futures-util` |
| `otf-http-server` | Server connections over HTTP/1.1 and HTTP/2, protocol choice, WebSocket upgrades | `-proto`, `-net`, `-ws`, `tokio`, `bytes`, `futures-util` |

- Every crate forbids `unsafe`.
- `-proto` has no I/O and no dependencies; it is fed bytes and returns events and
  bytes to send.
- The browser does not need `-server`, and nothing in `-client` depends on it.

## 3. Protocols

| Protocol | Detail |
|---|---|
| **HTTP/1.1** | RFC 9112. A server answers an HTTP/1.0 request with `505`. Chunked coding both ways; chunk extensions are limited and ignored |
| **HTTP/2** | RFC 9113 and HPACK (RFC 7541). Over TLS through ALPN `h2`; in cleartext only by prior knowledge (the connection preface), never by `Upgrade: h2c` |
| **WebSocket** | RFC 6455, client and server, over HTTP/1.1. Not yet: `permessage-deflate` (RFC 7692), WebSocket over HTTP/2 (RFC 8441) |
| **TLS** | 1.3 and 1.2 for clients; servers 1.3 only by default ([§4.4](#44-tls)) |
| **HTTP/3** | Planned: QUIC (RFC 9000, 9001) and HTTP/3 (RFC 9114, QPACK RFC 9204) |

Header fields are checked as the RFCs require: names and values with forbidden
bytes are errors, never passed on. An authority containing `%` is refused.

## 4. Connecting

### 4.1 Name resolution

The caller picks one of two resolvers:

- **System:** the operating system's resolver (`getaddrinfo`).
- **Stub:** the project's own stub resolver, asking name servers the caller gives
  or, on Unix, the ones in `/etc/resolv.conf`. Each question has a random id and a
  fresh port; a reply counts only if its id, question and source match. A
  truncated reply is asked again over TCP. Every wait has a deadline. No search
  domains, no cache, no hosts file.
  - It also looks up single record types: A, AAAA, CAA, CNAME, MX, NAPTR, NS, PTR,
    SOA, SRV and TXT.
  - To connect, it asks for AAAA and A at once. When one family has answered, the
    other has 50 ms left. `localhost` and names under it are the loopback
    addresses and are never asked about (RFC 6761).

International host names are given in their `xn--` form.

A sandboxed process with no file access uses the stub with servers it is given.

### 4.2 TCP

- Happy Eyeballs (RFC 8305): IPv6 and IPv4 addresses are tried in turn, the next
  starting 250 ms after the last, or at once when one fails. The first to connect
  wins and the others are closed.
- Connecting has a deadline (default 30 s), from resolving the name to the last
  address or a proxy's answer. TCP keepalive is on (60 s), and Nagle's algorithm
  is off.
- The connect check ([§5](#5-what-the-caller-decides)) runs on every resolved
  address before connecting, so a name that resolves to a forbidden address is
  refused even if another of its addresses is allowed. An IPv4-mapped IPv6 address
  is checked as the IPv4 address it reaches.

### 4.3 Proxies

- An `http:` target goes to an HTTP proxy in absolute form; any other target is
  tunnelled with `CONNECT`, and its own TLS runs inside the tunnel.
- Credentials come from the proxy URL's userinfo and leave only as a
  `Proxy-Authorization` value. A proxy displays as `scheme://host:port`, never
  with its credentials.
- A proxy is `http://` or `https://`, a host and an optional port.
- Which targets bypass the proxy is the caller's list: domains with their
  subdomains, addresses, address blocks, or everything. Loopback always does.
- The connect check is asked about the proxy's addresses, and about a target given
  as an address. A target given by name is resolved by the proxy, out of the
  check's sight.

### 4.4 TLS

- `rustls` with the `aws-lc-rs` provider.
- **Profiles:**
  - **Default:** clients offer TLS 1.3 and fall back to 1.2; servers speak 1.3
    only. Key exchange prefers the hybrid X25519MLKEM768.
  - **CNSA 2.0:** TLS 1.3 only both ways, ML-KEM-1024, AES-256-GCM with SHA-384,
    ML-DSA-87 or P-384/RSA over SHA-384/512 signatures. A peer without these fails
    the handshake.
- **Trust:** one trust store, passed in by the caller: the bundled Mozilla roots
  (`webpki-roots`) or exactly the certificates the caller lists. Certificate
  revocation lists are given by the caller and checked offline; an outdated list
  refuses. There is no way to skip verification.
- **Client certificates** both ways (mutual TLS).
- **Servers:** ALPN (`h2`, `http/1.1`), and a configuration the caller can
  replace while running; each new connection takes the current one.
- **Several certificates:** a client that asks for a name (SNI) gets the first
  certificate that covers it, wildcards included, and among several the first
  whose signature the client can check. A client that asks for no name, or for one
  no certificate covers, gets the main one.

## 5. What the caller decides

Every choice that is policy comes from the caller, through options and hooks.
The project has no defaults that reach outside the process on their own.

| Hook or option | Called | ES-Runtime uses it for | The browser uses it for |
|---|---|---|---|
| **Connect check** | for each resolved address, before connecting, with the host it came from and whether it is the target's or a proxy's | the host allowlist | no private or loopback addresses from internet pages |
| **Redirect check** | for each redirect, with the request that was redirected, the `Location` as it came and the next method; it answers with the next target, or that the redirect is returned or refused | `fetch`'s `follow`, `manual` and `error` | the HTTPS upgrade and mixed-content rules |
| **Trust store** | at connection setup | `--tls-ca`, `--tls-crl` | the bundled roots |
| **Proxy** | at connection setup | `--proxy`, `--no-proxy` | none, or the user's setting |
| **Resolver** | at connection setup | system | stub, with the servers it is given |
| **Request headers** | per request | its `User-Agent` | its `User-Agent` |
| **Content codings** | per request | which to decode | which to decode |
| **Limits** | per client, server or request | [§8](#8-limits) | [§8](#8-limits) |
| **Cancellation** | at any time | `AbortSignal` | navigation away |

A request names its target as a scheme, a host, a port and a path with its query.
The project parses no request URL and resolves no `Location`: the caller, who has
a URL parser, does both.

## 6. Client

- **Pools:** one per origin and TLS configuration. Idle connections close after
  90 s; at most 1,024 idle per origin. The connect check is not asked again about
  a pooled connection.
- **HTTP/2:** one connection attempt per origin at a time; requests share it up
  to the server's stream limit.
- **Retries:** once, and only a request whose body is not a stream: an idempotent
  one when a pooled HTTP/1.1 connection turns out to be closed before any response
  byte, and any when an HTTP/2 server says it did not process it (a `GOAWAY` below
  the stream, or `REFUSED_STREAM`; RFC 9113 §8.7).
- **Redirects:** the redirect check decides each one; without a check they are
  returned like any response. At most 20 by default. Moving to another origin
  drops `Authorization`, `Cookie`, `Cookie2`, `Proxy-Authorization` and
  `WWW-Authenticate`. `303`, and `301`/`302` for `POST`, change the method to `GET`
  (a `303` leaves `HEAD`) and drop the body with the fields that describe it. A
  redirect that needs a streamed body again is an error.
- **Request fields** the client writes: `Host`, the body's framing, `TE: trailers`,
  and `Accept-Encoding` unless the request has its own. A request with a `Range`,
  or that decodes nothing, asks for `identity`.
- **Decompression:** `gzip` (and `x-gzip`), `deflate`, `br` and `zstd`, through
  `otf-compress`, each with a limit on output ([§8](#8-limits)). A body is decoded only as it is read. A body that is
  damaged, cut short or followed by other bytes is an error, and so is a second
  `gzip` member. A body in several codings or an unknown one is passed on as it came.
- **Bodies** stream both ways; a response body is a stream of byte chunks, with
  its trailer section after it.
- **WebSocket client:** over HTTP/1.1, through the same connecting and proxies. An
  `http` proxy tunnels it even when it is not encrypted. It answers pings and
  completes the closing handshake itself.
- **Cancelling** is dropping: a request, a body or a WebSocket that is dropped
  closes its HTTP/1.1 connection or resets its HTTP/2 stream, and stops an upload.

## 7. Server

- **Connections** come from the caller, which listens, accepts and decides how many
  there may be. The project does the TLS handshake if asked, serves the connection
  until it ends, and returns how it ended.
- **Requests** arrive on a channel the caller gives, each with a way to answer it, a
  signal that the client has gone, and the client's address, TLS facts, requested
  server name and certificates. A request names its host and its path with the
  query, as sent; the project builds no URL. A fragment is dropped.
- **A host that is not one** is answered `400`, as is a request that names two
  different ones over HTTP/2. Over HTTP/1.1 a target in absolute form counts over
  `Host` (RFC 9112 §3.2.2).
- **Answered without the application:** `CONNECT` with `501`, `OPTIONS *`
  with `204`, a body declared larger than the limit with `413`, and a
  request that comes when nothing receives them any more with `503`. A request the
  application drops, or answers with what cannot be sent, gets `500`.
- **Response fields** the server writes: `Date`, and the body's framing. A response
  to `HEAD` keeps its `Content-Length`; others get the body's own.
- **A request body** cut short, for any reason, ends with an error and never as if
  it were whole.
- **Draining** closes idle connections at once and others when what is in flight has
  been answered.
- **Protocol choice:** ALPN on TLS connections; the HTTP/2 preface on cleartext
  ones; HTTP/1.1 otherwise.
- **HTTP/2 protections:**
  - streams reset while the application still holds them are counted (Rapid
    Reset);
  - at most 64 `CONTINUATION` frames per header block;
  - at most 100 empty frames in a row;
  - at most 1 MiB of output queued per connection before reading stops.
- **WebSocket:** upgrades from HTTP/1.1, with a maximum message size and a
  maximum of buffered outgoing bytes.
- **A WebSocket message** shares its payload with its clones, so sending one on many
  connections holds it once. Each connection counts its full length against its own
  maximum of buffered bytes.
- **A peer too far behind:** a message sent while that maximum is already queued is
  dropped, which the send reports and is not an error. The connection is closed with
  1013, and its receiver gets that close as it would the peer's own. This does not
  wait for the peer to read or for the program to receive.
- **A WebSocket's task** runs on the caller's runtime, or is the caller's to run, and
  finishes when the connection has ended.
- The application sees requests and writes responses as streams; the project
  never buffers a whole body unless a limit says so.

## 8. Limits

Every limit has a default and an option. Going over one is an error with its own
kind ([§9](#9-errors)), never a panic and never a silent cut.

| Limit | The client's default | The server's default |
|---|---|---|
| Header block size and field count | HTTP/1.1: 408 KiB, 100 fields; HTTP/2: 16 KiB decoded | the same |
| Body size | none: bodies are streams | none |
| Decompressed size | 1 GiB | – |
| Streams per HTTP/2 connection | the server's limit | 256 |
| Connect deadline | 30 s | – |
| Handshake deadline: TLS, then the first byte in the clear | within the connect deadline | 10 s for each |
| Header deadline | none | HTTP/1.1: 30 s |
| Idle deadline | 90 s | HTTP/1.1: the header deadline; HTTP/2: 20 s to a `PING`, 20 s more to close |
| Body deadline | none; it is for each wait, not the whole | 30 s, and a second more for each KiB received |
| WebSocket message size | 64 MiB | 64 MiB |
| WebSocket bytes buffered to send | the caller's; 8 MiB is recommended | the same |
| Redirects | 20 | – |

## 9. Errors

Each crate returns its own error type, with a kind the caller can match:

| Kind | Example |
|---|---|
| Resolve | a name with no addresses |
| Connect | refused, unreachable, timed out |
| Denied | a connect or redirect check said no |
| Tls | handshake failed, certificate not trusted, revoked |
| Proxy | the proxy refused the tunnel, or its URL is not usable |
| Protocol | malformed bytes from the peer |
| Limit | a limit in §8 was passed |
| Closed | the connection ended before the response, or the request body, did |
| Too many redirects | one more than the request allows (client) |
| Request | a field or target that is not one, a request body that failed (client) |

Cancelling has no kind: it is dropping the operation, which leaves nothing to
return an error to.

Errors carry what failed and where (the origin, the address, the limit), never a
credential. Callers map them to their own codes.

## 10. Conformance

| Area | Checked with |
|---|---|
| HTTP/1.1 parsing | llhttp's test cases |
| HPACK | RFC 7541 Appendix C, the hpack-test-case corpus |
| HTTP/2 | h2spec, all cases over TLS; in the clear all but §3.5/2, whose bytes are an HTTP/1.1 request there |
| WebSocket | the Autobahn test suite, client and server, but for compression (cases 12 and 13) |
| Every parser | a fuzz target |
| HTTP/3 (later) | h3spec, the QUIC interop runner, RFC 9001 Appendix A |
