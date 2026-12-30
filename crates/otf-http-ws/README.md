<div align="center">

# otf-http-ws

***One WebSocket connection for Rust, client or server, on any tokio stream***

[crates.io](https://crates.io/crates/otf-http-ws) | [Docs](https://docs.rs/otf-http-ws) | [HTTP](https://github.com/Open-Tech-Foundation/HTTP)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> RFC 6455 after the opening handshake: messages, pings, the closing handshake,
> and bounds on what a peer can make you hold. One message can go to thousands of
> connections without being copied for each.

> [!TIP]
> **Building an app or a server?** Use [`otf-http-client`](https://crates.io/crates/otf-http-client) or
> [`otf-http-server`](https://crates.io/crates/otf-http-server): they do the handshake and
> hand you this crate's `WebSocket`.

## Use it

A split connection sends and receives from different tasks. `send` says when a
peer is too far behind, rather than let its queue grow:

```rust
use otf_http_ws::{Error, MAX_BUFFERED, Message, Sent, WebSocket};
use tokio::io::{AsyncRead, AsyncWrite};

async fn echo<S>(socket: WebSocket<S>) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, mut receiver) = socket.split(MAX_BUFFERED);
    while let Some(message) = receiver.recv().await {
        let message = message?;
        if matches!(message, Message::Close { .. }) {
            break;
        }
        // To broadcast, send a clone to each connection: clones share the payload.
        if sender.send(message).await? == Sent::Dropped {
            break; // The peer does not read; it is being closed with 1013.
        }
    }
    Ok(())
}
```

## Capabilities

| Area | Support |
| --- | --- |
| Messages | Text, checked as UTF-8, and binary; fragments put together |
| Control frames | Pings are answered, and the closing handshake completed, for you |
| Limits | On a frame and on a message; 64 MiB by default |
| Slow peers | A bound on queued bytes; past it, a message is dropped and the connection closed with 1013 |
| Tasks | `split` spawns the connection's task; `split_undriven` gives it to you |
| Not yet | `permessage-deflate` |
| Checked against | The Autobahn suite, client and server, but for compression |

## API

| Item | What it does |
| --- | --- |
| `WebSocket` | The connection: `new` on a stream after its handshake, `recv`, `send`, `split` |
| `WebSocketSender`, `WebSocketReceiver` | The two halves; `buffered` says how much waits to be sent |
| `Message`, `Text` | A message whose clones share its payload |
| `Sent` | Whether a message was queued or dropped |
| `accept_key`, `new_key` | The two values of the opening handshake |
| `Limits`, `Role` | What a peer may send, and which side this is |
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
