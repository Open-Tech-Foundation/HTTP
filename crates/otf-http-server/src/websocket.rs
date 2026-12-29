//! The opening handshake of a WebSocket, server side (RFC 6455 §4.2): inside an
//! HTTP/1.1 connection, and on a stream of its own. The connection after it is
//! [`otf_http_ws`]'s.

use otf_http_net::BoxWire;
use otf_http_proto::fields::Field;
use otf_http_proto::h1::{Limits as HeadLimits, Parsed, RequestHead, parse_request};
use otf_http_proto::ws::{UpgradeRefusal, check_upgrade};
use otf_http_ws::{Limits, Role, WebSocket, accept_key};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::h1_conn::write_refusal;
use crate::{Error, ErrorKind, Response, Upgraded};

/// A WebSocket handshake that can be accepted: answer the request with
/// [`response`](Self::response), then take the connection with
/// [`websocket`](Self::websocket) or [`stream`](Self::stream). Any other answer
/// declines it, and so does dropping this.
pub struct Upgrade {
    pub(crate) accept: String,
    pub(crate) stream: oneshot::Receiver<Upgraded>,
}

impl std::fmt::Debug for Upgrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upgrade").finish_non_exhaustive()
    }
}

impl Upgrade {
    /// The `Sec-WebSocket-Accept` the `101` carries.
    #[must_use]
    pub fn accept(&self) -> &str {
        &self.accept
    }

    /// The `101` that accepts the handshake. Add a `Sec-WebSocket-Protocol` to
    /// it to choose one of the subprotocols the client offered.
    #[must_use]
    pub fn response(&self) -> Response {
        Response::new(101)
            .with_header("upgrade", "websocket")
            .with_header("connection", "Upgrade")
            .with_header("sec-websocket-accept", self.accept.as_str())
    }

    /// The connection, once the `101` is written.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`] when the request was answered with something else,
    /// or the client went away.
    pub async fn stream(self) -> Result<Upgraded, Error> {
        self.stream
            .await
            .map_err(|_| Error::closed("the connection was not upgraded"))
    }

    /// The connection as a WebSocket holding the client to `limits`, once the
    /// `101` is written.
    ///
    /// # Errors
    /// As [`stream`](Self::stream).
    pub async fn websocket(self, limits: Limits) -> Result<WebSocket<BoxWire>, Error> {
        let (io, unread) = self.stream().await?.into_parts();
        Ok(WebSocket::new(io, unread, Role::Server, limits))
    }
}

/// The `Sec-WebSocket-Accept` for the request `head` at the start of `buf`, or
/// why it is not a handshake to accept.
pub(crate) fn accept_for(
    buf: &[u8],
    head: &RequestHead,
    fields: &[Field],
) -> Result<String, UpgradeRefusal> {
    let named = |name: &[u8]| {
        let name = name.to_vec();
        fields
            .iter()
            .filter(move |f| f.name.of(buf).eq_ignore_ascii_case(&name))
            .map(|f| f.value.of(buf))
    };
    let key = check_upgrade(
        head.method.of(buf),
        |name| named(name).next(),
        |name| named(name).nth(1).is_some(),
    )?;
    Ok(accept_key(key))
}

/// Answers the handshake a client opens `io` with, for a port that serves
/// nothing but WebSockets: reads the request, checks it, and writes the `101`, or
/// `400` or `426` and an error. The caller bounds how long this may take.
///
/// # Errors
/// [`ErrorKind::Protocol`] or [`ErrorKind::Limit`] for a request that is not a
/// handshake, and [`ErrorKind::Closed`].
pub async fn accept_websocket<S>(mut io: S, limits: Limits) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head_limits = HeadLimits::default();
    let mut buf = Vec::with_capacity(1024);
    let mut fields = Vec::new();
    let head = loop {
        match parse_request(&buf, &head_limits, &mut fields) {
            Ok(Parsed::Complete(head)) => break head,
            Ok(Parsed::Partial) => {}
            Err(e) => {
                let _ = write_refusal(&mut io, e.status(), &[]).await;
                return Err(crate::h1_conn::refused(e));
            }
        }
        buf.reserve(4096);
        match io.read_buf(&mut buf).await {
            Ok(0) => {
                return Err(Error::closed(
                    "the connection closed during the WebSocket handshake",
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(Error::broken(&e)),
        }
    };
    let accept = match accept_for(&buf, &head, &fields) {
        Ok(accept) => accept,
        Err(why) => {
            let (status, extra): (_, &[(&[u8], &[u8])]) = match why {
                UpgradeRefusal::Version => (426, &[(b"sec-websocket-version", b"13")]),
                _ => (400, &[]),
            };
            let _ = write_refusal(&mut io, status, extra).await;
            return Err(Error::new(
                ErrorKind::Protocol,
                match why {
                    UpgradeRefusal::Version => "a Sec-WebSocket-Version other than 13",
                    UpgradeRefusal::BadKey => "a missing, repeated or malformed Sec-WebSocket-Key",
                    UpgradeRefusal::NotWebSocket => "not a WebSocket handshake",
                },
            ));
        }
    };
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
         sec-websocket-accept: {accept}\r\n\r\n"
    );
    let written = async {
        io.write_all(answer.as_bytes()).await?;
        io.flush().await
    };
    written.await.map_err(|e| Error::broken(&e))?;
    let unread = buf.split_off(head.len);
    Ok(WebSocket::new(io, unread, Role::Server, limits))
}

#[cfg(test)]
mod tests {
    use otf_http_proto::ws::{Opcode, encode_frame};
    use otf_http_ws::Message;

    use super::*;

    const UPGRADE: &[u8] =
        b"GET /chat HTTP/1.1\r\nhost: x\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
        sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n";

    /// The handshake and a first message in one write: what a client may do
    /// (§4.1), and what the head's reader must hand on rather than drop.
    #[tokio::test]
    async fn frames_sent_with_the_handshake_are_not_lost() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let mut sent = UPGRADE.to_vec();
        encode_frame(&mut sent, Opcode::Text, true, b"early", Some([1, 2, 3, 4]));
        peer.write_all(&sent).await.unwrap();
        let mut socket = accept_websocket(io, Limits::default()).await.unwrap();
        let mut answer = [0u8; 34];
        peer.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 101 Switching Protocols\r\n");
        assert_eq!(
            socket.recv().await.unwrap().unwrap(),
            Message::Text("early".into())
        );
    }

    #[tokio::test]
    async fn the_standalone_handshake_refuses_what_is_not_a_websocket_request() {
        let cases: [(&[u8], &str); 4] = [
            (b"GET / HTTP/1.1\r\nhost: x\r\n\r\n", "HTTP/1.1 400 "),
            // Two keys: one handshake, two answers to choose from.
            (
                b"GET / HTTP/1.1\r\nhost: x\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
                  sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Key: AQIDBAUGBwgJCgsMDQ4PEA==\r\nsec-websocket-version: 13\r\n\r\n",
                "HTTP/1.1 400 ",
            ),
            (
                b"GET / HTTP/1.1\r\nhost: x\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
                  sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 8\r\n\r\n",
                "HTTP/1.1 426 ",
            ),
            (b"GET / HTTP/1.0\r\n\r\n", "HTTP/1.1 505 "),
        ];
        for (request, status) in cases {
            let (server_io, mut peer) = tokio::io::duplex(64 * 1024);
            peer.write_all(request).await.unwrap();
            let refused = accept_websocket(server_io, Limits::default()).await;
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::Protocol);
            let mut response = String::new();
            peer.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with(status), "{status}: {response}");
            if status.contains("426") {
                assert!(response.contains("sec-websocket-version: 13"));
            }
        }
    }
}
