<div align="center">

# otf-http-client

***An HTTP client for Rust: HTTP/1.1, HTTP/2 and WebSocket, with every policy yours***

[crates.io](https://crates.io/crates/otf-http-client) | [Docs](https://docs.rs/otf-http-client) | [HTTP](https://github.com/Open-Tech-Foundation/HTTP)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> Pools, streamed bodies, redirects, decompression and WebSocket. It parses no
> URL, adds no `User-Agent`, reads no environment variable, and follows a
> redirect only when your code says where to.


## Use it

```sh
cargo add otf-http-client otf-http-net
cargo add tokio --features macros,rt-multi-thread
```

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

Redirects are returned like any response until a check decides them. It gets the
`Location` as it came, and answers with the next target:

```rust
use otf_http_client::{Decision, Method, Request, Target};

fn get(host: &str) -> Result<Request, otf_http_client::Error> {
    Ok(Request::new(Method::GET, Target::new("https", host, None, "/")?)
        .with_redirects(|redirect| {
            // A path on the same host; anything else is returned. A caller with a
            // URL parser resolves the `Location` with it.
            let location = redirect.location.to_str().ok();
            let path = location.filter(|to| to.starts_with('/') && !to.starts_with("//"));
            let from = redirect.from;
            let scheme = if from.is_secure() { "https" } else { "http" };
            match path.map(|path| Target::new(scheme, from.host(), Some(from.port()), path)) {
                Some(Ok(next)) => Decision::Follow(next),
                _ => Decision::Return,
            }
        }))
}
```

## Capabilities

| Area | Support |
| --- | --- |
| Protocols | HTTP/1.1; HTTP/2 through ALPN; WebSocket over HTTP/1.1 |
| Bodies | Streamed both ways, with trailers |
| Decompression | gzip, deflate, Brotli and Zstandard through [`otf-compress`](https://crates.io/crates/otf-compress), decoded only as they are read, at most 1 GiB out by default |
| Redirects | Yours to decide, at most 20 by default; credentials are dropped when the origin changes |
| Retries | Once, and only a request that is safe to send again |
| Cancelling | Drop the request, the body or the WebSocket |
| Not yet | HTTP/3, WebSocket compression |

## API

| Item | What it does |
| --- | --- |
| `Client` | Sends requests and opens WebSockets; `with_limits`, `with_proxies` |
| `Request`, `Target`, `Body` | What to send, and where |
| `Response`, `ResponseBody` | The head, then the body: `chunk`, `bytes`, `trailers` |
| `Redirect`, `Decision` | What a redirect check is asked, and its answer |
| `Codings`, `Limits` | Which codings to decode, and the client's limits |
| `WebSocketRequest`, `OpenWebSocket`, `open_websocket` | A WebSocket through the client, or on a stream you opened |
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
