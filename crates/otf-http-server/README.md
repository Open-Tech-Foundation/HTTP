<div align="center">

# otf-http-server

***HTTP server connections for Rust: HTTP/1.1, HTTP/2 and WebSocket on one port***

[crates.io](https://crates.io/crates/otf-http-server) | [Docs](https://docs.rs/otf-http-server) | [HTTP](https://github.com/Open-Tech-Foundation/HTTP)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> You accept the connections; this serves them. Requests arrive on a channel,
> bodies stream both ways, and a client is held back while its body is not being
> read.


## Use it

```sh
cargo add otf-http-server
cargo add tokio --features macros,net,rt-multi-thread,sync
```

```rust,no_run
use otf_http_server::{Config, Connection, Response, Server};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let (requests, mut incoming) = tokio::sync::mpsc::channel(1024);
    let server = Server::new(Config::default(), requests);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let server = server.clone();
            tokio::spawn(async move { server.serve(stream, Connection::new(peer)).await });
        }
    });
    while let Some(exchange) = incoming.recv().await {
        let hello = format!("hello from {}\n", exchange.request.path);
        let answer = Response::new(200).with_header("content-type", "text/plain").with_body(hello);
        // An error means the client has gone.
        let _ = exchange.responder.respond(answer);
    }
    Ok(())
}
```

For TLS, build a `ServerTls` with
[`otf-http-net`](https://crates.io/crates/otf-http-net) and call `serve_tls`.

A request that is a WebSocket handshake comes with an `upgrade`:

```rust
use otf_http_server::Exchange;
use otf_http_server::ws::{Limits, Message};

async fn echo(exchange: Exchange) -> Result<(), Box<dyn std::error::Error>> {
    let Some(upgrade) = exchange.upgrade else { return Ok(()) };
    exchange.responder.respond(upgrade.response())?;
    let mut socket = upgrade.websocket(Limits::default()).await?;
    while let Some(message) = socket.recv().await {
        match message? {
            Message::Close { .. } => break,
            message => socket.send(message).await?,
        }
    }
    Ok(())
}
```

## Capabilities

| Area | Support |
| --- | --- |
| Protocols | HTTP/1.1 and HTTP/2, chosen by ALPN or the connection's first bytes; WebSocket over HTTP/1.1 |
| TLS | 1.3 only; several certificates chosen by name (SNI), replaceable while running; client certificates |
| Bodies | Streamed both ways, with trailers |
| Deadlines | Handshake, request head, slow bodies and quiet connections, each with a default |
| HTTP/2 protections | Rapid Reset, `CONTINUATION` floods, empty-frame floods, and queued output |
| Shutting down | `drain` closes idle connections and lets the rest finish |
| Yours to do | Listening, connection limits, routing |
| Not yet | HTTP/3, WebSocket compression |
| Checked against | h2spec; the Autobahn suite, but for compression |

## API

| Item | What it does |
| --- | --- |
| `Server`, `Config` | Serves each connection you hand it: `serve`, `serve_tls`, `drain` |
| `Exchange` | One request, where its answer goes, and whether the client is still there |
| `Request`, `RequestBody` | The request, and its body: `chunk`, `bytes` |
| `Response`, `Body`, `Responder` | The answer |
| `Upgrade`, `Upgraded` | A WebSocket handshake to accept, or the raw stream after it |
| `accept_websocket` | A WebSocket on a port that serves nothing else |
| `Error`, `ErrorKind` | How a connection ended, with a kind to match on |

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
