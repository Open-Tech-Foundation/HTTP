<div align="center">

# otf-http-net

***Connecting for HTTP in Rust: DNS, Happy Eyeballs, proxies and TLS***

[crates.io](https://crates.io/crates/otf-http-net) | [Docs](https://docs.rs/otf-http-net) | [HTTP](https://github.com/Open-Tech-Foundation/HTTP)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> From a host name to a connected, encrypted stream. You are asked about every
> address before it is tried, and nothing is read from the environment or the
> operating system's certificate store.

> [!TIP]
> **Building an app or a server?** Use [`otf-http-client`](https://crates.io/crates/otf-http-client) or
> [`otf-http-server`](https://crates.io/crates/otf-http-server): they connect
> and serve with this crate.

## Use it

Refuse loopback and private addresses, whatever name they hide behind:

```rust,no_run
use std::net::IpAddr;

use otf_http_net::{Connector, Resolver};

#[tokio::main]
async fn main() -> Result<(), otf_http_net::Error> {
    let connector = Connector::new(Resolver::System).with_check(|attempt| {
        match attempt.address.ip() {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified() || ip.is_loopback() || ip.is_private() || ip.is_link_local())
            }
            IpAddr::V6(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local())
            }
        }
    });
    let stream = connector.connect("example.com", 443).await?;
    println!("connected to {:?}", stream.peer_addr());
    Ok(())
}
```

One refused address refuses the whole name. An internet-facing program should
refuse the other special ranges too, such as `100.64.0.0/10`.

## Capabilities

| Area | Support |
| --- | --- |
| Name resolution | The system's resolver, or our own stub resolver with the servers you give it |
| DNS records | A, AAAA, CAA, CNAME, MX, NAPTR, NS, PTR, SOA, SRV, TXT |
| TCP | Happy Eyeballs (RFC 8305), a connect deadline, keepalive |
| Proxies | `http://` and `https://`, with credentials and a bypass list; no SOCKS |
| TLS | [`rustls`](https://crates.io/crates/rustls) with `aws-lc-rs`: 1.3, and 1.2 for clients; a CNSA 2.0 profile |
| Trust | The bundled Mozilla roots, or exactly the certificates you list; revocation lists; client certificates |
| Never | Skipping certificate verification |

## API

| Item | What it does |
| --- | --- |
| `Connector`, `Resolver` | Resolves and connects; `with_check`, `with_timeout`, `with_keepalive` |
| `Attempt`, `Purpose` | The address a check is asked about, and what it is for |
| `StubResolver`, `RecordType`, `Record` | DNS lookups |
| `ProxyServer`, `Proxies` | A proxy, and which targets go through one |
| `TrustStore`, `TlsProfile`, `ClientIdentity` | What TLS trusts, offers and presents; `client_config` |
| `ServerTls`, `ServerTlsMaterial`, `ServerTlsUpdate` | A server's TLS, replaceable while it runs |
| `TlsFacts`, `tls_facts` | What a handshake agreed |
| `Error`, `ErrorKind` | What went wrong, with a kind to match on |

## Part of HTTP

| Crate | Role |
| --- | --- |
| [`otf-http-client`](https://crates.io/crates/otf-http-client) | Requests, connection pools, redirects, decompression, opening a WebSocket |
| [`otf-http-server`](https://crates.io/crates/otf-http-server) | Server connections and WebSocket upgrades |
| [`otf-http-ws`](https://crates.io/crates/otf-http-ws) | One WebSocket connection, either side |
| [`otf-http-net`](https://crates.io/crates/otf-http-net) | Name resolution, TCP, proxies, TLS |
| [`otf-http-proto`](https://crates.io/crates/otf-http-proto) | The protocols themselves, with no I/O |

## License

Apache-2.0 — see [LICENSE](https://github.com/Open-Tech-Foundation/HTTP/blob/main/LICENSE).
