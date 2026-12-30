<div align="center">

# HTTP

***HTTP for Rust: HTTP/1.1, HTTP/2 and WebSocket, client and server, with every policy yours***

[crates.io](https://crates.io/crates/otf-http-client) | [Client docs](https://docs.rs/otf-http-client) | [Server docs](https://docs.rs/otf-http-server) | [Specification](docs/SPEC.md)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> Transport and nothing else. Which addresses to reach, which redirects to
> follow, whom to trust and how much to accept are decided by the program that
> uses it, and never by an environment variable or a hidden default.

```rust,no_run
use otf_http_client::{Client, Method, Request, Target};
use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tls = TrustStore::bundled().client_config(TlsProfile::Default, &[])?;
    let client = Client::new(Connector::new(Resolver::System), tls);

    let target = Target::new("https", "example.com", None, "/")?;
    let response = client.send(Request::new(Method::GET, target)).await?;
    println!("{} over {:?}", response.status, response.version);

    // At most 1 MiB of it. `chunk` reads a body piece by piece instead.
    let page = response.body.bytes(1 << 20).await?;
    println!("{} bytes", page.len());
    Ok(())
}
```

A server is as short: see
[`otf-http-server`](crates/otf-http-server/README.md#use-it).

> [!NOTE]
> **Pre-1.0.** The API can change between minor versions; see the
> [changelog](CHANGELOG.md).

## Why HTTP

| Need | How HTTP meets it |
| --- | --- |
| 🎛️ **Your policy, not ours** | You are asked about every address before it is connected to and every redirect before it is followed. No environment variables, no system certificate store, no `User-Agent`, no global state. |
| 🔒 **Safe on hostile input** | `unsafe` is forbidden in every crate; malformed bytes are errors, never panics; every limit has a default, decompressed size included; every parser is fuzzed. |
| 🧩 **Protocols apart from I/O** | HTTP/1.1, HTTP/2, HPACK and WebSocket framing are state machines with no dependencies, usable without tokio. |
| 🌊 **Streams both ways** | Bodies are never held whole unless you ask, and a slow reader holds the sender back. |
| 📦 **Few dependencies** | The protocols, the DNS resolver and [the decompression](https://github.com/Open-Tech-Foundation/Compress) are our own. What is not is tokio's and rustls's projects, AWS's cryptography (C and assembly), and [a short list](deny.toml) that CI enforces. |
| 🧪 **Checked against references** | llhttp's cases, the HPACK corpus, h2spec and the Autobahn suite ([below](#checked-against-references)). |

## Compared with other crates

| Area | **HTTP** | Usual alternative | The alternative |
| --- | --- | --- | --- |
| Protocols, client and server | Written here | `hyper`, with `h2` and `httparse` | Mature and widely used; also speaks HTTP/1.0 |
| Client | `otf-http-client` | `reqwest` | More convenient: parses URLs, follows redirects and reads proxy variables by default |
| WebSocket | `otf-http-ws` | `tokio-tungstenite` | A crate of its own, whatever speaks HTTP |
| DNS | A small stub resolver, or the system's | `hickory-resolver` | A full resolver, with a cache and DNSSEC |
| TLS | `rustls` | `rustls`, `native-tls` | The same, or the system's library |

### Speed today

CPU time per request, ours ÷ theirs, so **under 1 is less than theirs**:

| Workload | Client, against `reqwest` 0.13 | Server, against `hyper` 1.13 |
| --- | --- | --- |
| HTTP/1.1 small GET | 0.44 | 1.08 |
| HTTP/1.1, 100 at a time | 0.43 | 1.15 |
| HTTP/1.1 upload | 0.57 | 1.49 |
| HTTP/2 small GET | 0.90 | 0.83 |
| HTTP/2, 100 at a time | 0.50 | 0.92 |
| HTTP/2 upload | 0.72 | 1.33 |

Our server is still behind `hyper` over HTTP/1.1 and on uploads, and our WebSocket
broadcast is about 18% slower than `tokio-tungstenite`'s. Every row, the method and the
commands to repeat it are in [BENCHMARKS.md](docs/BENCHMARKS.md).

HTTP is new, and the others have years of use behind them. What it adds is one set
of crates where every decision that reaches outside the process is the caller's.

## Used by

| Project | For |
| --- | --- |
| [**ES-Runtime**](https://esrun.opentechf.org) ([repo](https://github.com/Open-Tech-Foundation/ES-Runtime)) | `fetch`, its HTTP server and `WebSocket`; most of this code began there |
| **OTF Web Browser** (planned) | Its network process |

## Install

```sh
cargo add otf-http-client otf-http-net   # a client
cargo add otf-http-server                # a server
```

Requires Rust 1.98.1+, as the other OTF crates do, and a tokio runtime, which is
yours to build. Building `aws-lc-rs` needs a C compiler.

## Protocols

| Protocol | Support |
| --- | --- |
| **HTTP/1.1** | Client and server; HTTP/1.0 is refused |
| **HTTP/2** | Client and server, over TLS; servers also in the clear, to a client that starts with it |
| **WebSocket** | Client and server, over HTTP/1.1; no `permessage-deflate` yet |
| **TLS** | 1.3, and 1.2 for clients; hybrid post-quantum key exchange; a CNSA 2.0 profile |
| **Content codings** | gzip, deflate, Brotli, Zstandard |
| **Proxies** | `http://` and `https://` |
| **HTTP/3** | Planned |

## Crates

| Crate | Role |
| --- | --- |
| [`otf-http-client`](https://crates.io/crates/otf-http-client) | **Start here for a client.** Requests, connection pools, redirects, decompression, opening a WebSocket |
| [`otf-http-server`](https://crates.io/crates/otf-http-server) | **Start here for a server.** Server connections and WebSocket upgrades |
| [`otf-http-ws`](https://crates.io/crates/otf-http-ws) | One WebSocket connection, either side, on any stream |
| [`otf-http-net`](https://crates.io/crates/otf-http-net) | Connecting: name resolution, Happy Eyeballs, proxies, TLS and its trust store |
| [`otf-http-proto`](https://crates.io/crates/otf-http-proto) | HTTP/1.1, HTTP/2 (HPACK) and WebSocket state machines: no I/O, no dependencies |

## Checked against references

| Area | Checked with |
| --- | --- |
| HTTP/1.1 parsing | llhttp's test cases |
| HPACK | RFC 7541's examples and the hpack-test-case corpus |
| HTTP/2 | h2spec, every case over TLS |
| WebSocket | The Autobahn suite, client and server, but for compression |
| Every parser of outside bytes | A fuzz target |

## Documentation

| Doc | Purpose |
| --- | --- |
| [SPEC.md](docs/SPEC.md) | What it does: protocols, hooks, limits, errors |
| [DECISIONS.md](docs/DECISIONS.md) | Why: each decision, and what was rejected |
| [BENCHMARKS.md](docs/BENCHMARKS.md) | Speed against other crates, and how to repeat it |
| [PLAN.md](docs/PLAN.md) | Milestones |
| [CHANGELOG.md](CHANGELOG.md) | What changed, per release |

## Develop

```sh
tsr ci          # fmt, clippy, tests, docs
tsr fuzz        # a short run of every fuzz target (nightly + cargo-fuzz)
tsr deny        # licences, advisories and sources of every dependency (cargo-deny)
tsr h2spec      # HTTP/2 conformance of the server
tsr autobahn    # WebSocket conformance, client and server (docker or podman)
tsr --list      # the rest, benchmarks included
```

Tasks are defined in `tasks.toml` and run with [tsr](https://tsr.opentechf.org).

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
