<div align="center">

# otf-http-proto

***HTTP/1.1, HTTP/2 and WebSocket for Rust, with no I/O and no dependencies***

[crates.io](https://crates.io/crates/otf-http-proto) | [Docs](https://docs.rs/otf-http-proto) | [HTTP](https://github.com/Open-Tech-Foundation/HTTP)

</div>

<div align="right">

*An [Open Tech Foundation](https://opentechf.org/) project*

</div>

> Each protocol is a state machine: bytes in, events and bytes out. It owns no
> socket, timer or task, so it runs under any runtime, and in a test or a fuzzer
> without one.

> [!TIP]
> **Building an app or a server?** Use [`otf-http-client`](https://crates.io/crates/otf-http-client) or
> [`otf-http-server`](https://crates.io/crates/otf-http-server): they drive
> these state machines over real connections.

## Use it

Parse a request head as it arrives:

```rust
use otf_http_proto::h1::{Limits, Parsed, parse_request};

fn main() -> Result<(), otf_http_proto::h1::RequestError> {
    let bytes = b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut fields = Vec::new();
    match parse_request(bytes, &Limits::default(), &mut fields)? {
        Parsed::Complete(head) => {
            // Spans into `bytes`: nothing was copied.
            assert_eq!(head.method.of(bytes), b"GET");
            assert_eq!(head.target.of(bytes), b"/hello");
            assert_eq!(head.host.of(bytes), b"example.com");
            assert_eq!(head.len, bytes.len());
        }
        Parsed::Partial => println!("read more, and parse again"),
    }
    Ok(())
}
```

## Capabilities

| Area | Support |
| --- | --- |
| HTTP/1.1 | RFC 9112, both roles: heads, body framing, chunked coding. HTTP/1.0 is refused |
| HTTP/2 | RFC 9113, both roles: frames, streams, flow control, and limits against floods |
| HPACK | RFC 7541, with Huffman coding both ways |
| WebSocket | RFC 6455, both roles: framing, limits, and the handshake's rules |
| Checked against | llhttp's test cases, the hpack-test-case corpus, RFC 7541's examples; every parser is fuzzed |

## API

| Module | What it holds |
| --- | --- |
| `h1` | `parse_request`, `parse_response`, `ChunkedDecoder`, and the encoders |
| `h2` | `conn::Connection`, the state machine; `frame`, `headers` |
| `hpack` | `Encoder`, `Decoder` |
| `ws` | `Decoder`, `encode_frame`, `check_upgrade` |
| `fields` | What a field name and value may contain |
| `date` | The `Date` field's form |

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
