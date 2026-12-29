//! The opening handshake of a WebSocket, client side (RFC 6455 §4.1). The
//! connection after it is [`otf_http_ws`]'s.

// Moved code (D11): each index is below a length checked beside it.
#![allow(clippy::indexing_slicing)]

use std::sync::Arc;

use otf_http_net::{BoxWire, TlsFacts};
use otf_http_proto::fields::{is_token, list_elements};
use otf_http_proto::h1::{
    Framing, Limits as HeadLimits, ParsedResponse, encode_request_head, parse_response,
};
use otf_http_ws::{Limits, Role, WebSocket, accept_key};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Error, ErrorKind, HeaderMap, Target};

/// A WebSocket to open.
#[derive(Debug, Clone)]
pub struct WebSocketRequest {
    /// Where: `ws` or `wss`.
    pub target: Target,
    /// The subprotocols offered, in order of preference.
    pub protocols: Vec<String>,
    /// More fields for the opening request, such as `Origin`, `User-Agent` or
    /// credentials. The handshake's own cannot be among them.
    pub headers: HeaderMap,
    /// The largest message accepted, all its frames together: 64 MiB by
    /// default. A larger one fails the connection with 1009.
    pub max_message: usize,
}

impl WebSocketRequest {
    /// A WebSocket to `target`, offering no subprotocol.
    #[must_use]
    pub fn new(target: Target) -> Self {
        WebSocketRequest {
            target,
            protocols: Vec::new(),
            headers: HeaderMap::new(),
            max_message: Limits::default().max_message,
        }
    }
}

/// The request fields the handshake writes itself.
fn is_handshake_field(name: &str) -> bool {
    matches!(name, "upgrade" | "connection" | "host") || name.starts_with("sec-websocket-")
}

fn refused(why: &str) -> Error {
    Error::new(
        ErrorKind::Protocol,
        format!("the WebSocket handshake was refused: {why}"),
    )
}

/// The opening handshake, client side (§4.1): the upgrade request, and a `101`
/// checked the way the RFC says a client must: `Upgrade: websocket`,
/// `Connection: upgrade`, the accept value derived from our key, a subprotocol
/// only from those offered, and no extension, as none is offered. Returns the
/// subprotocol and whatever the server sent after its head.
async fn handshake<S>(
    wire: &mut S,
    request: &WebSocketRequest,
) -> Result<(Option<String>, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let WebSocketRequest {
        target,
        protocols,
        headers,
        ..
    } = request;
    let bad = |message: &str| Err(Error::new(ErrorKind::Request, message));
    if !protocols.iter().all(|p| is_token(p.as_bytes())) {
        return bad("a WebSocket subprotocol must be a token");
    }
    if headers.keys().any(|name| is_handshake_field(name.as_str())) {
        return bad("the WebSocket handshake writes its own fields");
    }
    let key = otf_http_ws::new_key()
        .ok_or_else(|| Error::new(ErrorKind::Request, "no randomness for a WebSocket key"))?;
    let offered = protocols.join(", ");
    let mut fields: Vec<(&[u8], &[u8])> = vec![
        (b"upgrade", b"websocket"),
        (b"connection", b"Upgrade"),
        (b"sec-websocket-key", key.as_bytes()),
        (b"sec-websocket-version", b"13"),
    ];
    if !protocols.is_empty() {
        fields.push((b"sec-websocket-protocol", offered.as_bytes()));
    }
    fields.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    let mut head = Vec::with_capacity(256);
    encode_request_head(
        &mut head,
        b"GET",
        target.path().as_bytes(),
        target.authority().as_bytes(),
        fields,
        Framing::NoBody,
    )
    .map_err(|e| Error::new(ErrorKind::Request, format!("the WebSocket handshake: {e}")))?;
    wire.write_all(&head).await.map_err(|e| Error::broken(&e))?;
    wire.flush().await.map_err(|e| Error::broken(&e))?;

    let limits = HeadLimits::default();
    let mut buf = Vec::with_capacity(1024);
    let mut parsed = Vec::new();
    let response = loop {
        match parse_response(&buf, &limits, &mut parsed, false) {
            Ok(ParsedResponse::Complete(r)) if r.is_interim() => {
                buf.drain(..r.len);
                continue;
            }
            Ok(ParsedResponse::Complete(r)) => break r,
            Ok(ParsedResponse::Partial) => {}
            Err(e) => return Err(refused(&e.to_string())),
        }
        buf.reserve(4096);
        if wire
            .read_buf(&mut buf)
            .await
            .map_err(|e| Error::broken(&e))?
            == 0
        {
            return Err(Error::closed(
                "the connection closed during the WebSocket handshake",
            ));
        }
    };
    let field = |name: &[u8]| {
        parsed
            .iter()
            .find(|f| f.name.of(&buf).eq_ignore_ascii_case(name))
            .map(|f| f.value.of(&buf))
    };
    if response.status != 101 {
        return Err(refused(&format!(
            "the server answered with HTTP {}",
            response.status
        )));
    }
    if !field(b"upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"websocket")) {
        return Err(refused("no `Upgrade: websocket` in the 101"));
    }
    if !field(b"connection")
        .is_some_and(|v| list_elements(v).any(|t| t.eq_ignore_ascii_case(b"upgrade")))
    {
        return Err(refused("no `Connection: upgrade` in the 101"));
    }
    if field(b"sec-websocket-accept") != Some(accept_key(key.as_bytes()).as_bytes()) {
        return Err(refused(
            "`Sec-WebSocket-Accept` does not match the key sent",
        ));
    }
    let protocol = field(b"sec-websocket-protocol")
        .filter(|v| !v.is_empty())
        .map(|v| String::from_utf8_lossy(v).into_owned());
    if protocol.as_ref().is_some_and(|p| !protocols.contains(p)) {
        return Err(refused(
            "the server chose a subprotocol that was not offered",
        ));
    }
    if field(b"sec-websocket-extensions").is_some_and(|v| !v.is_empty()) {
        return Err(refused(
            "the server chose an extension that was not offered",
        ));
    }
    let leftover = buf.split_off(response.len);
    Ok((protocol, leftover))
}

/// A WebSocket the server accepted.
pub struct OpenWebSocket<S = BoxWire> {
    /// The connection.
    pub socket: WebSocket<S>,
    /// The subprotocol the server chose, if any.
    pub protocol: Option<String>,
    /// What the TLS handshake agreed, when
    /// [`Client::websocket`](crate::Client::websocket) made the connection;
    /// `None` over cleartext.
    pub tls: Option<Arc<TlsFacts>>,
}

impl<S> std::fmt::Debug for OpenWebSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenWebSocket")
            .field("socket", &self.socket)
            .field("protocol", &self.protocol)
            .field("tls", &self.tls)
            .finish()
    }
}

/// Opens a WebSocket on `wire`, a connection the caller has already made to the
/// request's target, TLS included.
///
/// # Errors
/// [`ErrorKind::Request`], [`ErrorKind::Protocol`] or [`ErrorKind::Closed`].
pub async fn open_websocket<S>(
    mut wire: S,
    request: WebSocketRequest,
) -> Result<OpenWebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (protocol, leftover) = handshake(&mut wire, &request).await?;
    let limits = Limits {
        max_frame: request.max_message,
        max_message: request.max_message,
    };
    Ok(OpenWebSocket {
        socket: WebSocket::new(wire, leftover, Role::Client, limits),
        protocol,
        tls: None,
    })
}

#[cfg(test)]
mod tests {
    use otf_http_net::{
        Connector, Proxies, ProxyServer, Resolver, TlsProfile, TrustStore, tokio_rustls,
    };
    use otf_http_proto::h1::{Parsed, parse_request};
    use otf_http_proto::ws::{Opcode, check_upgrade, encode_frame};
    use otf_http_ws::{MAX_BUFFERED, Message};
    use tokio::io::DuplexStream;
    use tokio::net::TcpStream;

    use super::*;
    use crate::test_pki::{Ca, Leaf};
    use crate::test_proxy::{self, Mode};
    use crate::{Client, HeaderName, HeaderValue};

    fn close(code: u16, reason: &str) -> Message {
        Message::Close {
            code: Some(code),
            reason: reason.to_string(),
        }
    }

    // --- The opening handshake ----------------------------------------------

    fn request(scheme: &str, host: &str, port: u16) -> WebSocketRequest {
        WebSocketRequest::new(Target::new(scheme, host, Some(port), "/room?a=1").unwrap())
    }

    /// Reads the client's request, checks it is an upgrade, and returns it and
    /// its key.
    async fn read_upgrade<S: AsyncRead + Unpin>(io: &mut S) -> (String, String) {
        let mut buf = Vec::new();
        let mut fields = Vec::new();
        loop {
            match parse_request(&buf, &HeadLimits::default(), &mut fields).unwrap() {
                Parsed::Complete(head) => {
                    let text = String::from_utf8(buf[..head.len].to_vec()).unwrap();
                    let method = head.method.of(&buf);
                    let values = |name: &[u8]| -> Vec<&[u8]> {
                        fields
                            .iter()
                            .filter(|f| f.name.of(&buf).eq_ignore_ascii_case(name))
                            .map(|f| f.value.of(&buf))
                            .collect()
                    };
                    let key = check_upgrade(
                        method,
                        |name| values(name).first().copied(),
                        |name| values(name).len() > 1,
                    )
                    .expect("an upgrade");
                    return (text, String::from_utf8(key.to_vec()).unwrap());
                }
                Parsed::Partial => {}
            }
            assert!(io.read_buf(&mut buf).await.unwrap() > 0);
        }
    }

    /// Answers one handshake with `answer`, where `{accept}` is the right
    /// value, and returns what the client made of it.
    async fn answered(
        answer: &str,
        request: WebSocketRequest,
    ) -> Result<OpenWebSocket<DuplexStream>, Error> {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let answer = answer.replace("\n", "\r\n");
        let server = async move {
            let (_, key) = read_upgrade(&mut peer).await;
            let answer = answer.replace("{accept}", &accept_key(key.as_bytes()));
            peer.write_all(answer.as_bytes()).await.unwrap();
        };
        tokio::join!(open_websocket(io, request), server).0
    }

    const ACCEPTED: &str = "HTTP/1.1 101 Switching Protocols\nUpgrade: WebSocket\n\
                            Connection: keep-alive, Upgrade\nSec-WebSocket-Accept: {accept}\n";

    #[tokio::test]
    async fn the_handshake_asks_as_rfc_6455_says() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let mut asked = request("ws", "chat.test", 80);
        asked.protocols = vec!["chat.v2".to_string(), "chat.v1".to_string()];
        asked.headers.append(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("mine/1"),
        );
        let connecting = tokio::spawn(open_websocket(io, asked));
        let (head, key) = read_upgrade(&mut peer).await;
        connecting.abort();
        assert!(head.starts_with("GET /room?a=1 HTTP/1.1\r\nhost: chat.test\r\n"));
        assert!(head.contains("\r\nsec-websocket-protocol: chat.v2, chat.v1\r\n"));
        assert!(head.contains("\r\nuser-agent: mine/1\r\n"));
        assert!(key.len() == 24 && key.ends_with("=="), "{key}");
    }

    #[tokio::test]
    async fn frames_sent_with_the_handshake_are_not_lost() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let server = async {
            let (_, key) = read_upgrade(&mut peer).await;
            let mut answer = ACCEPTED
                .replace('\n', "\r\n")
                .replace("{accept}", &accept_key(key.as_bytes()))
                .into_bytes();
            answer.extend_from_slice(b"\r\n");
            encode_frame(&mut answer, Opcode::Text, true, b"early", None);
            peer.write_all(&answer).await.unwrap();
        };
        let (open, ()) = tokio::join!(open_websocket(io, request("ws", "x", 80)), server);
        let (_sender, mut receiver) = open.unwrap().socket.split(MAX_BUFFERED);
        let early = receiver.recv().await.unwrap().unwrap();
        assert_eq!(early, Message::Text("early".into()));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_the_handshake_is_refused() {
        let mut offering = request("ws", "x", 80);
        offering.protocols = vec!["chat".to_string()];
        let chosen =
            format!("HTTP/1.1 103 Early Hints\n\n{ACCEPTED}Sec-WebSocket-Protocol: chat\n\n");
        let open = answered(&chosen, offering.clone()).await.unwrap();
        assert_eq!(open.protocol.as_deref(), Some("chat"));
        let plain = answered(&format!("{ACCEPTED}\n"), offering).await.unwrap();
        assert_eq!(plain.protocol, None);

        for (answer, why) in [
            (
                "HTTP/1.1 200 OK\nContent-Length: 0\n\n".to_string(),
                "HTTP 200",
            ),
            (
                ACCEPTED.replace("Upgrade: WebSocket\n", "") + "\n",
                "Upgrade",
            ),
            (
                ACCEPTED.replace("keep-alive, Upgrade", "close") + "\n",
                "Connection",
            ),
            (ACCEPTED.replace("{accept}", "AAAA") + "\n", "Accept"),
            (
                format!("{ACCEPTED}Sec-WebSocket-Protocol: other\n\n"),
                "subprotocol",
            ),
            (
                format!("{ACCEPTED}Sec-WebSocket-Extensions: permessage-deflate\n\n"),
                "extension",
            ),
            ("SSH-2.0-OpenSSH_9.9\n\n".to_string(), "handshake"),
        ] {
            let error = answered(&answer, request("ws", "x", 80)).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
            assert!(error.to_string().contains(why), "{why}: {error}");
        }
        let cut_short = answered("HTTP/1.1 101 Sw", request("ws", "x", 80)).await;
        assert_eq!(cut_short.unwrap_err().kind(), ErrorKind::Closed);
    }

    #[tokio::test]
    async fn a_request_that_would_spoil_the_handshake_is_not_sent() {
        let mut protocol = request("ws", "x", 80);
        protocol.protocols = vec!["a, b\r\nx: y".to_string()];
        let mut field = request("ws", "x", 80);
        field.headers.append(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_static("mine"),
        );
        for bad in [protocol, field] {
            let (io, mut peer) = tokio::io::duplex(1024);
            let error = open_websocket(io, bad).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Request, "{error}");
            let mut sent = Vec::new();
            peer.read_to_end(&mut sent).await.unwrap();
            assert!(sent.is_empty());
        }
    }

    // --- Through a client ----------------------------------------------------

    fn client(trust: &TrustStore) -> Client {
        let tls = trust.client_config(TlsProfile::Default, &[]).unwrap();
        Client::new(Connector::new(Resolver::System), tls)
    }

    fn through(client: Client, port: u16, bypass: &[&str]) -> Client {
        let server = ProxyServer::parse(&format!("http://u:p@127.0.0.1:{port}")).unwrap();
        let proxies = Proxies::new(Some(server.clone()), Some(server), bypass).unwrap();
        let tls = TrustStore::bundled()
            .client_config(TlsProfile::Default, &[])
            .unwrap();
        client.with_proxies(proxies, tls)
    }

    /// Answers the handshake and echoes messages until the close.
    async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut io: S) {
        let (_, key) = read_upgrade(&mut io).await;
        let answer = format!("{ACCEPTED}\n")
            .replace('\n', "\r\n")
            .replace("{accept}", &accept_key(key.as_bytes()));
        io.write_all(answer.as_bytes()).await.unwrap();
        let mut socket = WebSocket::new(io, Vec::new(), Role::Server, Limits::default());
        while let Some(Ok(message)) = socket.recv().await {
            if !matches!(message, Message::Close { .. }) {
                socket.send(message).await.unwrap();
            }
        }
    }

    /// An echo server for one connection, on TLS when given a certificate.
    async fn echo_once(leaf: Option<Leaf>) -> u16 {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match leaf {
                None => echo(tcp).await,
                Some(leaf) => {
                    // It speaks HTTP/2 too, which a WebSocket must not choose.
                    let acceptor = crate::test_h2::acceptor(leaf, &["h2", "http/1.1"]);
                    let tls: tokio_rustls::server::TlsStream<TcpStream> =
                        match acceptor.accept(tcp).await {
                            Ok(tls) => tls,
                            Err(_) => return,
                        };
                    echo(tls).await;
                }
            }
        });
        port
    }

    async fn round_trip(client: &Client, request: WebSocketRequest) {
        let secure = request.target.is_secure();
        let open = client.websocket(request).await.unwrap();
        assert_eq!(open.tls.is_some(), secure);
        let mut socket = open.socket;
        for message in [
            Message::Text("hello".into()),
            Message::Binary(vec![1, 2, 3].into()),
            Message::Binary(vec![9; 200_000].into()),
        ] {
            socket.send(message.clone()).await.unwrap();
            assert_eq!(socket.recv().await.unwrap().unwrap(), message);
        }
        socket.send(close(1000, "bye")).await.unwrap();
        assert_eq!(socket.recv().await.unwrap().unwrap(), close(1000, "bye"));
        assert!(socket.recv().await.is_none());
    }

    #[tokio::test]
    async fn ws_and_wss_echo_then_close_cleanly() {
        let port = echo_once(None).await;
        let bundled = client(&TrustStore::bundled());
        round_trip(&bundled, request("ws", "127.0.0.1", port)).await;
        let ca = Ca::new("Private CA");
        let port = echo_once(Some(ca.leaf(&["localhost"]))).await;
        round_trip(&client(&ca.trust()), request("wss", "localhost", port)).await;
    }

    #[tokio::test]
    async fn wss_refuses_a_server_the_trust_store_does_not_hold() {
        let (ca, other) = (Ca::new("Private CA"), Ca::new("Other CA"));
        for client in [client(&TrustStore::bundled()), client(&other.trust())] {
            let port = echo_once(Some(ca.leaf(&["localhost"]))).await;
            let error = client
                .websocket(request("wss", "localhost", port))
                .await
                .expect_err("an untrusted wss: server was accepted");
            assert_eq!(error.kind(), ErrorKind::Tls, "{error}");
        }
    }

    // A server that drops without a closing handshake: `None` with no close
    // before it, which is an abnormal close (1006).
    #[tokio::test]
    async fn a_server_that_vanishes_is_an_abnormal_close() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let server = async move {
            let (_, key) = read_upgrade(&mut peer).await;
            let answer = format!("{ACCEPTED}\n")
                .replace('\n', "\r\n")
                .replace("{accept}", &accept_key(key.as_bytes()));
            peer.write_all(answer.as_bytes()).await.unwrap();
        };
        let (open, ()) = tokio::join!(open_websocket(io, request("ws", "x", 80)), server);
        assert!(open.unwrap().socket.recv().await.is_none());
    }

    #[tokio::test]
    async fn a_ws_client_tunnels_through_the_proxy_with_credentials() {
        let port = echo_once(None).await;
        let proxy = test_proxy::start(Mode::Auth("Basic dTpw")).await;
        let client = through(client(&TrustStore::bundled()), proxy.port, &[]);
        round_trip(&client, request("ws", "chat.test", port)).await;
        let heads = proxy.heads();
        assert!(
            heads[0].starts_with(&format!("CONNECT chat.test:{port} HTTP/1.1\r\n")),
            "{heads:?}"
        );
    }

    #[tokio::test]
    async fn a_wss_client_verifies_the_server_inside_the_tunnel() {
        let ca = Ca::new("WS Proxy CA");
        let port = echo_once(Some(ca.leaf(&["chat.test"]))).await;
        let proxy = test_proxy::start(Mode::Auth("Basic dTpw")).await;
        let client = through(client(&ca.trust()), proxy.port, &[]);
        round_trip(&client, request("wss", "chat.test", port)).await;
        assert_eq!(proxy.heads().len(), 1);
    }

    #[tokio::test]
    async fn a_ws_exception_goes_direct() {
        let proxy = test_proxy::start(Mode::Open).await;
        let bundled = client(&TrustStore::bundled());
        // Direct, `chat.test` does not resolve: proof it did not go through.
        let error = through(bundled.clone(), proxy.port, &["chat.test"])
            .websocket(request("ws", "chat.test", 9))
            .await
            .expect_err("an exception was proxied");
        assert_eq!(error.kind(), ErrorKind::Resolve, "{error}");
        // Loopback always goes direct, whatever the list says.
        let port = echo_once(None).await;
        round_trip(
            &through(bundled, proxy.port, &[]),
            request("ws", "127.0.0.1", port),
        )
        .await;
        assert!(proxy.heads().is_empty());
    }

    #[tokio::test]
    async fn a_refused_ws_tunnel_is_a_proxy_error() {
        let proxy = test_proxy::start(Mode::Refuse).await;
        let error = through(client(&TrustStore::bundled()), proxy.port, &[])
            .websocket(request("wss", "chat.test", 443))
            .await
            .expect_err("a refused tunnel connected");
        assert_eq!(error.kind(), ErrorKind::Proxy, "{error}");
        assert!(!error.to_string().contains("u:p"), "{error}");
    }

    #[tokio::test]
    async fn the_connect_check_is_asked_about_a_websocket() {
        let port = echo_once(None).await;
        let tls = TrustStore::bundled()
            .client_config(TlsProfile::Default, &[])
            .unwrap();
        let connector = Connector::new(Resolver::System);
        let refusing = Client::new(connector.with_check(|_| false), tls);
        let error = refusing
            .websocket(request("ws", "127.0.0.1", port))
            .await
            .expect_err("a refused address was connected to");
        assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
    }
}
