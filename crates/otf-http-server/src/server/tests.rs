//! The server from the outside: real sockets, with the test as the application.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use otf_http_net::rustls::pki_types::ServerName;
use otf_http_net::tokio_rustls::TlsConnector;
use otf_http_net::tokio_rustls::client::TlsStream;
use otf_http_net::{
    ServerCertificate, ServerTls, ServerTlsMaterial, ServerTlsUpdate, TlsProfile, TrustStore,
};
use otf_http_proto::h2::conn::{Connection as Http2, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;

use super::*;
use crate::test_client::Peer;
use crate::test_pki::{Ca, Leaf};
use crate::{Body, Response, Trailers, Version};

/// How long a test waits for what should already have happened.
const GRACE: Duration = Duration::from_secs(10);
/// How long "nothing happened" is given to not happen.
const QUIET: Duration = Duration::from_millis(100);

/// A server on a port of its own, whose application is the test.
struct Running {
    server: Server,
    port: u16,
    requests: mpsc::Receiver<Exchange>,
    /// How each connection ended.
    ended: UnboundedReceiver<Result<(), Error>>,
}

impl Running {
    async fn start(config: Config) -> Running {
        Running::with(config, None).await
    }

    async fn with(config: Config, tls: Option<ServerTls>) -> Running {
        let (tx, requests) = mpsc::channel(1024);
        let server = Server::new(config, tx);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ended_tx, ended) = mpsc::unbounded_channel();
        let serving = server.clone();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                let (server, tls, ended) = (serving.clone(), tls.clone(), ended_tx.clone());
                tokio::spawn(async move {
                    let end = match tls {
                        Some(tls) => server.serve_tls(stream, peer, &tls).await,
                        None => server.serve(stream, Connection::new(peer)).await,
                    };
                    let _ = ended.send(end);
                });
            }
        });
        Running {
            server,
            port,
            requests,
            ended,
        }
    }

    async fn next(&mut self) -> Exchange {
        let next = tokio::time::timeout(GRACE, self.requests.recv()).await;
        next.expect("a request").expect("a server")
    }

    /// Fails if a request reaches the application.
    async fn nothing_arrives(&mut self) {
        let next = tokio::time::timeout(QUIET, self.requests.recv()).await;
        assert!(next.is_err(), "a request reached the application: {next:?}");
    }

    /// Answers the next request with `body`, and returns its path.
    async fn answer(&mut self, body: &'static str) -> String {
        let exchange = self.next().await;
        exchange.responder.respond(ok(body)).unwrap();
        exchange.request.path
    }

    async fn end(&mut self) -> Result<(), Error> {
        let end = tokio::time::timeout(GRACE, self.ended.recv()).await;
        end.expect("the connection should have ended").unwrap()
    }

    async fn socket(&self) -> TcpStream {
        TcpStream::connect(("127.0.0.1", self.port)).await.unwrap()
    }

    async fn http2(&self) -> Peer {
        Peer::connect(self.port).await
    }

    /// Sends `bytes` on a connection of its own, and reads to its end.
    fn raw(&self, bytes: &'static [u8]) -> tokio::task::JoinHandle<String> {
        let port = self.port;
        tokio::spawn(async move {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            socket.write_all(bytes).await.unwrap();
            rest(&mut socket).await
        })
    }
}

/// Reads until the server closes.
async fn rest<S: AsyncRead + Unpin>(io: &mut S) -> String {
    let mut got = Vec::new();
    let read = tokio::time::timeout(GRACE, io.read_to_end(&mut got)).await;
    // Closed with a reset, as some systems do it, is closed too.
    if let Err(e) = read.expect("the server should have closed") {
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn ok(body: impl Into<Body>) -> Response {
    Response::new(200).with_body(body)
}

fn streamed(chunks: impl IntoIterator<Item = Bytes, IntoIter: Send + 'static>) -> Body {
    let chunks = chunks.into_iter().map(Ok);
    Body::Stream(Box::pin(futures_util::stream::iter(chunks)))
}

fn trailing(fields: &[(&str, &str)]) -> Option<Trailers> {
    let fields = fields
        .iter()
        .map(|(n, v)| ((*n).to_string(), v.as_bytes().to_vec()))
        .collect();
    Some(Box::pin(std::future::ready(fields)))
}

// --- What a request carries ---------------------------------------------------

/// A `Host` with a path in it would turn a request for `/public` into one for
/// `/admin` in every URL built from it.
#[tokio::test]
async fn a_host_header_that_is_not_an_authority_is_refused_before_the_application() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET /public HTTP/1.1\r\nHost: h/admin?\r\nConnection: close\r\n\r\n");
    assert!(got.await.unwrap().starts_with("HTTP/1.1 400"));
    assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Protocol);
    // A legitimate request on a new connection is the first the application sees.
    let mut good = s.socket().await;
    good.write_all(b"GET /public HTTP/1.1\r\nHost: real.host:9\r\n\r\n")
        .await
        .unwrap();
    let request = s.next().await.request;
    assert_eq!(request.authority.as_deref(), Some("real.host:9"));
    assert_eq!(request.path, "/public");
}

/// The address is the socket's, never anything the client can say.
#[tokio::test]
async fn a_request_carries_the_address_of_the_socket_it_arrived_on() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nForwarded: for=9.9.9.9\r\n\r\n")
        .await
        .unwrap();
    let request = s.next().await.request;
    assert_eq!(request.connection.peer, socket.local_addr().unwrap());
    assert!(request.connection.tls.is_none());
}

#[tokio::test]
async fn a_requests_fields_are_read_in_any_case_and_order() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-One: 1\r\nx-two:  \xe9 \r\nX-ONE: 2\r\n\r\n")
        .await
        .unwrap();
    let headers = s.next().await.request.headers;
    assert_eq!(headers.len(), 4);
    assert_eq!(headers.get("x-one"), Some(&b"1"[..]));
    assert_eq!(headers.get("X-Two"), Some(&b"\xe9"[..]), "not mangled");
    assert_eq!(headers.get("x-three"), None);
    let names: Vec<&str> = headers.iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["Host", "X-One", "x-two", "X-ONE"]);
    let shown = format!("{headers:?}");
    assert!(shown.contains("X-One") && !shown.contains('1'), "{shown}");
}

// --- Clients that go away -----------------------------------------------------

#[tokio::test]
async fn a_client_that_hung_up_is_reported() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let exchange = s.next().await;
    drop(socket);
    let gone = tokio::time::timeout(GRACE, exchange.disconnected).await;
    assert!(gone.expect("it must settle"), "a dropped connection");
    let late = exchange.responder.respond(ok("late")).unwrap_err();
    assert_eq!(late.kind(), ErrorKind::Closed);
}

#[tokio::test]
async fn an_answered_request_is_not_a_disconnect() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let exchange = s.next().await;
    exchange.responder.respond(ok("ok")).unwrap();
    let gone = tokio::time::timeout(GRACE, exchange.disconnected).await;
    assert!(!gone.expect("it must settle"));
    assert!(got.await.unwrap().ends_with("ok"));
}

#[tokio::test]
async fn a_client_that_abandons_an_http2_stream_is_reported() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    client.open("GET", "/gone", &[], &[]);
    client.exchange().await;
    let exchange = s.next().await;
    drop(client);
    let gone = tokio::time::timeout(GRACE, exchange.disconnected).await;
    assert!(gone.expect("it must settle"));
}

// --- HTTP/1.1 -----------------------------------------------------------------

#[tokio::test]
async fn http_1_0_is_answered_505_and_closed() {
    let s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    assert!(
        got.starts_with("HTTP/1.1 505 HTTP Version Not Supported\r\n"),
        "{got}"
    );
    assert!(got.contains("connection: close\r\n"), "{got}");
}

/// `CONNECT` asks for a tunnel this server never opens. The bytes after it are
/// the client's tunnel: served as a second request, they are how one is smuggled
/// past a proxy.
#[tokio::test]
async fn connect_is_501_closed_and_never_reaches_the_application() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(
        b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n\
          GET /admin HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    let got = got.await.unwrap();
    assert!(got.starts_with("HTTP/1.1 501 Not Implemented\r\n"), "{got}");
    assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "one answer: {got}");
    s.nothing_arrives().await;
}

/// `OPTIONS *` is about the server, and `*` is no path. The server answers it and
/// keeps the connection.
#[tokio::test]
async fn options_asterisk_is_answered_204_by_the_server() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(
        b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n\
          GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(s.answer("next").await, "/next");
    let got = got.await.unwrap();
    assert!(got.starts_with("HTTP/1.1 204 No Content\r\n"), "{got}");
    let first = got.split("\r\n\r\n").next().unwrap();
    assert!(!first.contains("content-length"), "{first}");
    assert!(got.ends_with("next"), "{got}");
}

#[tokio::test]
async fn a_malformed_head_is_400_and_never_reaches_the_application() {
    let mut s = Running::start(Config::default()).await;
    for bad in [
        &b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        let got = s.raw(bad).await.unwrap();
        assert!(got.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{got}");
        assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Protocol);
    }
    s.nothing_arrives().await;
}

#[tokio::test]
async fn a_head_past_the_limits_is_431() {
    let mut config = Config::default();
    config.http1.max_fields = 2;
    let mut s = Running::start(config).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\n\r\n");
    assert!(got.await.unwrap().starts_with("HTTP/1.1 431 "));
    assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Limit);
}

#[tokio::test]
async fn pipelined_requests_are_answered_in_order() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(
        b"GET /one HTTP/1.1\r\nHost: a\r\n\r\n\
          GET /two HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(s.answer("one").await, "/one");
    assert_eq!(s.answer("two").await, "/two");
    let got = got.await.unwrap();
    let one = got.find("\r\n\r\none").expect("first answer");
    let two = got.find("\r\n\r\ntwo").expect("second answer");
    assert!(one < two, "{got}");
}

#[tokio::test]
async fn expect_continue_is_answered_before_the_body_is_sent() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let exchange = s.next().await;
    let mut interim = [0u8; 25];
    socket.read_exact(&mut interim).await.unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    socket.write_all(b"hello").await.unwrap();
    let body = exchange.request.body.bytes(100).await.unwrap();
    exchange.responder.respond(ok(body)).unwrap();
    let got = rest(&mut socket).await;
    assert!(got.starts_with("HTTP/1.1 200 OK"), "{got}");
    assert!(got.ends_with("hello"), "{got}");
}

#[tokio::test]
async fn a_chunked_upload_arrives_whole_with_its_framing_removed() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n",
    );
    let exchange = s.next().await;
    let body = exchange.request.body.bytes(100).await.unwrap();
    assert_eq!(body, b"hello world");
    exchange.responder.respond(ok("ok")).unwrap();
    assert!(got.await.unwrap().starts_with("HTTP/1.1 200 OK"));
}

/// A body whose framing breaks fails the read and drops the request: it never
/// reads as a body that ended.
#[tokio::test]
async fn a_body_with_broken_framing_is_an_error() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
        .await
        .unwrap();
    let mut exchange = s.next().await;
    let error = exchange.request.body.chunk().await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
    assert!(exchange.request.body.chunk().await.is_none());
    assert!(exchange.disconnected.await);
    assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Protocol);
}

#[tokio::test]
async fn a_connection_lost_mid_body_fails_the_body() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nhalf")
        .await
        .unwrap();
    let exchange = s.next().await;
    let mut body = exchange.request.body;
    assert_eq!(body.chunk().await.unwrap().unwrap(), "half");
    drop(socket);
    let error = body.chunk().await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Closed, "{error}");
}

/// Answered before its body was read, a connection cannot carry another
/// request: the unread bytes would be taken for one.
#[tokio::test]
async fn an_answer_before_the_body_is_read_closes_the_connection() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n\
          GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    let exchange = s.next().await;
    let refusal = Response::new(413).with_body("too big");
    exchange.responder.respond(refusal).unwrap();
    let got = got.await.unwrap();
    assert!(
        got.starts_with("HTTP/1.1 413 Content Too Large\r\n"),
        "{got}"
    );
    assert!(got.contains("connection: close\r\n"), "{got}");
    s.nothing_arrives().await;
}

/// The other side of it: what is left of that body must not read as a body that
/// ended.
#[tokio::test]
async fn a_body_cut_off_by_an_early_answer_is_an_error() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 200\r\n\r\nhalf");
    let exchange = s.next().await;
    exchange.responder.respond(ok("early")).unwrap();
    assert!(got.await.unwrap().ends_with("early"));
    let error = exchange.request.body.bytes(1000).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Closed, "{error}");
}

#[tokio::test]
async fn a_request_nobody_answers_becomes_a_500() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    drop(s.next().await);
    assert!(got.await.unwrap().starts_with("HTTP/1.1 500 "));
    let mut client = s.http2().await;
    let stream = client.open("GET", "/", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async { drop(s.next().await) });
    assert_eq!(reply.status, 500);
}

/// A 1xx is no final answer, a 101 without an upgrade is no answer at all, and a
/// field with a line break in it would be two.
#[tokio::test]
async fn an_answer_that_cannot_be_sent_becomes_a_500() {
    let mut s = Running::start(Config::default()).await;
    for bad in [
        Response::new(101),
        Response::new(103),
        Response::new(42),
        Response::new(1000),
        ok("x").with_header("x-bad", "a\r\nb: c"),
        ok("x").with_header("bad name", "a"),
    ] {
        let shown = format!("{bad:?}");
        let got = s.raw(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        s.next().await.responder.respond(bad).unwrap();
        let got = got.await.unwrap();
        assert!(got.starts_with("HTTP/1.1 500 "), "{shown}: {got}");
        assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "{got}");
    }
}

/// An answer that fails midway is cut short, and never ends as a whole one does.
#[tokio::test]
async fn a_streamed_answer_that_fails_is_cut_short() {
    let failing = || {
        let chunks = [
            Ok(Bytes::from_static(b"some")),
            Err("the disk failed".into()),
        ];
        ok(Body::Stream(Box::pin(futures_util::stream::iter(chunks))))
    };
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    s.next().await.responder.respond(failing()).unwrap();
    let got = got.await.unwrap();
    assert!(got.ends_with("4\r\nsome\r\n"), "{got}");
    let mut client = s.http2().await;
    let stream = client.open("GET", "/", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(failing()).unwrap();
    });
    assert!(!reply.ended, "{reply:?}");
}

// --- How large a request body may be ------------------------------------------

#[tokio::test]
async fn a_body_that_declares_too_much_is_413_and_never_reaches_the_application() {
    let config = Config {
        max_body: Some(10),
        ..Config::default()
    };
    let mut s = Running::start(config).await;
    let got = s.raw(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 11\r\n\r\n");
    assert!(got.await.unwrap().starts_with("HTTP/1.1 413 "));
    assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Limit);
    s.nothing_arrives().await;
    let got = s.raw(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
    );
    let exchange = s.next().await;
    assert_eq!(exchange.request.body.bytes(10).await.unwrap().len(), 10);
    exchange.responder.respond(ok("fits")).unwrap();
    assert!(got.await.unwrap().ends_with("fits"));
}

#[tokio::test]
async fn a_body_that_turns_out_too_large_fails_as_it_is_read() {
    let config = Config {
        max_body: Some(10),
        ..Config::default()
    };
    let mut s = Running::start(config).await;
    let got = s.raw(
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          b\r\n0123456789a\r\n0\r\n\r\n",
    );
    let exchange = s.next().await;
    let error = exchange.request.body.bytes(100).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
    exchange.responder.respond(Response::new(413)).unwrap();
    assert!(got.await.unwrap().starts_with("HTTP/1.1 413 "));

    let mut client = s.http2().await;
    client.open("POST", "/", &[], &[0; 11]);
    client.exchange().await;
    let error = s.next().await.request.body.bytes(100).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
}

// --- HTTP/2, and choosing it --------------------------------------------------

/// RFC 9110 §9.3.2: the answer to a `HEAD` may carry the `Content-Length` a
/// `GET`'s would have. The body is still not sent.
#[tokio::test]
async fn a_head_answer_keeps_the_applications_content_length() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"HEAD /obj HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let sized = || Response::new(200).with_header("Content-Length", "1234");
    let answer = sized().with_body("ignored");
    s.next().await.responder.respond(answer).unwrap();
    let got = got.await.unwrap();
    assert!(got.contains("content-length: 1234\r\n"), "{got}");
    assert!(got.ends_with("\r\n\r\n"), "a HEAD answer had a body: {got}");
    let mut client = s.http2().await;
    let stream = client.open("HEAD", "/obj", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(sized()).unwrap();
    });
    assert_eq!(reply.field("content-length"), Some("1234"));
    assert!(reply.body.is_empty() && reply.ended);
}

#[tokio::test]
async fn only_a_head_keeps_it_and_only_as_a_decimal() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    for (method, length, body, expect) in [
        ("HEAD", "12x", "", "0"),
        ("HEAD", "-1", "", "0"),
        ("HEAD", "99999999999999999999999", "", "0"),
        ("GET", "999", "ok", "2"),
    ] {
        let stream = client.open(method, "/obj", &[], &[]);
        let answer = ok(body).with_header("content-length", length);
        let (reply, ()) = tokio::join!(client.response(stream), async {
            s.next().await.responder.respond(answer).unwrap();
        });
        let got = reply.field("content-length");
        // What a HEAD's answer states without one is nothing at all.
        let expect = (method == "GET").then_some(expect);
        assert_eq!(got, expect, "{method} {length}");
    }
}

/// Every stream of one connection reports the same client, because they are one
/// connection, and the same allocation says so.
#[tokio::test]
async fn every_stream_on_one_http2_connection_reports_the_same_peer() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    client.open("GET", "/a", &[], &[]);
    client.open("GET", "/b", &[], &[]);
    client.exchange().await;
    let (a, b) = (s.next().await.request, s.next().await.request);
    assert!(Arc::ptr_eq(&a.connection, &b.connection));
    assert_ne!(a.connection.peer.port(), 0);
}

/// On HTTP/2 a refused `CONNECT` ends its own stream alone.
#[tokio::test]
async fn an_http2_connect_is_501_and_the_connection_carries_on() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let fields = [
        (&b":method"[..], &b"CONNECT"[..]),
        (b":authority", b"evil.example:443"),
    ];
    let refused = client.client.open_stream(fields, true).unwrap();
    assert_eq!(client.response(refused).await.status, 501);
    s.nothing_arrives().await;
    let (reply, path) = tokio::join!(client.get("/after"), s.answer("still serving"));
    assert_eq!(path, "/after");
    assert_eq!(reply.body, b"still serving");
}

#[tokio::test]
async fn serves_h2c_on_a_cleartext_port_by_prior_knowledge() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let stream = client.open("GET", "/h2c", &[], &[]);
    let (reply, request) = tokio::join!(client.response(stream), async {
        let exchange = s.next().await;
        exchange.responder.respond(ok("over-h2c")).unwrap();
        exchange.request
    });
    assert_eq!(request.version, Version::Http2);
    // HTTP/2 sends `:authority`, not `Host`.
    assert_eq!(request.authority.as_deref(), Some("example.test"));
    assert_eq!(reply.body, b"over-h2c");
}

/// The preface may come in any number of pieces, and so may an HTTP/1.1 request
/// whose first letters are the preface's.
#[tokio::test]
async fn the_protocol_is_chosen_however_the_first_bytes_are_split() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket.set_nodelay(true).unwrap();
    for piece in [&b"P"[..], b"R", b"OPFIND / HTTP/1.1\r\nHost: x\r\n\r\n"] {
        socket.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let request = s.next().await.request;
    assert_eq!(request.method, "PROPFIND");
    assert_eq!(request.version, Version::Http11);

    let mut socket = s.socket().await;
    socket.set_nodelay(true).unwrap();
    let mut http2 = Http2::client(h2::conn::Config::default());
    let start = http2.output().to_vec();
    http2.consume_output(start.len());
    let (first, second) = start.split_at(10);
    socket.write_all(first).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    socket.write_all(second).await.unwrap();
    let mut client = Peer::new(http2, Box::new(socket));
    let (reply, _) = tokio::join!(client.get("/"), s.answer("split"));
    assert_eq!(reply.body, b"split");
}

/// A fragment is the client's own business. One that is sent all the same is
/// not part of what is asked for.
#[tokio::test]
async fn a_fragment_never_reaches_the_application() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let (_, path) = tokio::join!(client.get("/a?b#c?d"), s.answer("ok"));
    assert_eq!(path, "/a?b");
    let mut socket = s.socket().await;
    socket
        .write_all(b"GET /a?b#c?d HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(s.next().await.request.path, "/a?b");
}

/// Two requests in flight on one connection, answered out of order, each with
/// its own body.
#[tokio::test]
async fn multiplexes_concurrent_streams_on_one_connection() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let first = client.open("GET", "/first", &[], &[]);
    let second = client.open("GET", "/second", &[], &[]);
    client.exchange().await;
    let (one, two) = (s.next().await, s.next().await);
    assert_eq!(two.request.path, "/second");
    two.responder.respond(ok("two")).unwrap();
    let events = client.exchange().await;
    one.responder.respond(ok("one")).unwrap();
    let later = client.exchange().await;
    let body = |events: &[Event]| {
        events.iter().find_map(|e| match e {
            Event::Data { stream, data, .. } => Some((*stream, data.clone())),
            _ => None,
        })
    };
    assert_eq!(body(&events), Some((second, b"two".to_vec())));
    assert_eq!(body(&later), Some((first, b"one".to_vec())));
}

#[tokio::test]
async fn one_listener_serves_an_http1_and_an_http2_client() {
    let mut s = Running::start(Config::default()).await;
    let one = s.raw(b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(s.answer("v1").await, "/one");
    let mut client = s.http2().await;
    let (two, path) = tokio::join!(client.get("/two"), s.answer("v2"));
    assert_eq!(path, "/two");
    assert_eq!(two.body, b"v2");
    let one = one.await.unwrap();
    assert!(
        one.starts_with("HTTP/1.1 200") && one.ends_with("v1"),
        "{one}"
    );
}

/// HTTP/2 frames a body itself: HTTP/1.1's framing must not leak through.
#[tokio::test]
async fn streams_a_response_body_over_both_versions() {
    let mut s = Running::start(Config::default()).await;
    let chunks = || streamed((0..8).map(|i| Bytes::from(format!("chunk-{i};"))));
    let whole = "chunk-0;chunk-1;chunk-2;chunk-3;chunk-4;chunk-5;chunk-6;chunk-7;";
    let mut client = s.http2().await;
    let stream = client.open("GET", "/stream", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(ok(chunks())).unwrap();
    });
    assert_eq!(reply.body, whole.as_bytes());
    assert_eq!(reply.field("transfer-encoding"), None);
    assert_eq!(reply.field("content-length"), None);

    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    s.next().await.responder.respond(ok(chunks())).unwrap();
    let got = got.await.unwrap();
    assert!(got.contains("transfer-encoding: chunked\r\n"), "{got}");
    assert!(got.contains("\r\n8\r\nchunk-7;\r\n0\r\n\r\n"), "{got}");
}

/// Large enough to use up the stream's first window, so that the client only
/// finishes if window comes back as the body is read.
#[tokio::test]
async fn reads_a_streamed_request_body_over_http2() {
    let config = Config {
        http2: h2::conn::Config {
            stream_window: 65_535,
            ..Config::default().http2
        },
        ..Config::default()
    };
    let mut s = Running::start(config).await;
    let mut client = s.http2().await;
    client.exchange().await;
    let fields = [
        (&b":method"[..], &b"POST"[..]),
        (b":scheme", b"http"),
        (b":path", b"/upload"),
    ];
    let stream = client.client.open_stream(fields, false).unwrap();
    client.exchange().await;
    let exchange = s.next().await;
    assert_eq!(exchange.request.authority, None, "it named none");
    let mut body = exchange.request.body;
    let reading = tokio::spawn(async move {
        let mut seen = 0;
        while let Some(chunk) = body.chunk().await {
            seen += chunk.unwrap().len();
        }
        seen
    });
    let upload = vec![b'u'; 256 * 1024];
    let mut sent = 0;
    while sent < upload.len() {
        let rest = upload.get(sent..).unwrap();
        sent += client.client.send_data(stream, rest, true).unwrap();
        client.exchange().await;
    }
    let seen = tokio::time::timeout(GRACE, reading).await.unwrap().unwrap();
    assert_eq!(seen, upload.len());
}

#[tokio::test]
async fn carries_method_status_and_headers_over_http2() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let note = [("x-request-note", "from-client")];
    let stream = client.open("PATCH", "/thing?q=1", &note, &[]);
    let (reply, request) = tokio::join!(client.response(stream), async {
        let exchange = s.next().await;
        let answer = Response::new(201).with_header("X-Response-Note", "from-server");
        exchange.responder.respond(answer).unwrap();
        exchange.request
    });
    assert_eq!(request.method, "PATCH");
    assert_eq!(request.path, "/thing?q=1");
    assert_eq!(
        request.headers.get("X-Request-Note"),
        Some(&b"from-client"[..])
    );
    assert_eq!(reply.status, 201);
    assert_eq!(reply.field("x-response-note"), Some("from-server"));
}

#[tokio::test]
async fn connection_specific_headers_do_not_break_an_http2_response() {
    let mut s = Running::start(Config::default()).await;
    let mut client = s.http2().await;
    let stream = client.open("GET", "/legacy", &[], &[]);
    let answer = ok("legacy-ok")
        .with_header("Connection", "keep-alive")
        .with_header("keep-alive", "timeout=5")
        .with_header("transfer-encoding", "chunked")
        .with_header("content-length", "999")
        .with_header("x-kept", "yes");
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(answer).unwrap();
    });
    let names: Vec<&str> = reply.fields.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["x-kept", "content-length", "date"]);
    assert_eq!(reply.body, b"legacy-ok");
}

#[tokio::test]
async fn a_response_larger_than_the_flow_control_window_completes() {
    let mut s = Running::start(Config::default()).await;
    let tcp = s.socket().await;
    let small = h2::conn::Config {
        stream_window: 65_535,
        connection_window: 65_535,
        ..h2::conn::Config::default()
    };
    let mut client = Peer::new(Http2::client(small), Box::new(tcp));
    let stream = client.open("GET", "/big", &[], &[]);
    let big = vec![b'z'; 1 << 20];
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(ok(big)).unwrap();
    });
    assert_eq!(reply.body.len(), 1 << 20);
    assert!(reply.ended);
}

// --- Trailers -----------------------------------------------------------------

fn with_trailers(fields: &[(&str, &str)]) -> Response {
    let mut response = ok("hello").with_header("trailer", "grpc-status");
    response.trailers = trailing(fields);
    response
}

#[tokio::test]
async fn trailers_follow_the_body_on_both_versions() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\nTE: trailers\r\nConnection: close\r\n\r\n");
    let answer = with_trailers(&[("grpc-status", "0")]);
    s.next().await.responder.respond(answer).unwrap();
    let got = got.await.unwrap();
    // Chunked: a response with a Content-Length has nowhere to put them.
    assert!(got.contains("transfer-encoding: chunked\r\n"), "{got}");
    assert!(
        got.ends_with("\r\n\r\n5\r\nhello\r\n0\r\ngrpc-status: 0\r\n\r\n"),
        "{got}"
    );
    let mut client = s.http2().await;
    let stream = client.open("GET", "/grpc", &[], &[]);
    let answer = with_trailers(&[("grpc-status", "0"), ("grpc-message", "ok")]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(answer).unwrap();
    });
    let trailers = reply.trailers.unwrap();
    assert_eq!(trailers.len(), 2);
    assert_eq!(trailers.first().unwrap().1, "0");
}

/// "No trailers" is the absence of the section, not an empty one.
#[tokio::test]
async fn an_empty_trailer_set_sends_none() {
    let mut s = Running::start(Config::default()).await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let answer = with_trailers(&[]);
    s.next().await.responder.respond(answer).unwrap();
    assert!(got.await.unwrap().ends_with("5\r\nhello\r\n0\r\n\r\n"));
    let mut client = s.http2().await;
    let stream = client.open("GET", "/", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        let answer = with_trailers(&[]);
        s.next().await.responder.respond(answer).unwrap();
    });
    assert!(reply.ended && reply.trailers.is_none(), "{reply:?}");
}

// --- Draining -----------------------------------------------------------------

/// A connection that has said nothing when the drain begins is idle, and is
/// closed at once.
#[tokio::test]
async fn a_drain_closes_a_connection_that_has_said_nothing() {
    let mut s = Running::start(Config::default()).await;
    let mut silent = s.socket().await;
    tokio::time::sleep(QUIET).await;
    s.server.drain();
    assert_eq!(rest(&mut silent).await, "");
    s.end().await.unwrap();
}

#[tokio::test]
async fn a_drain_closes_an_idle_keep_alive_connection() {
    let mut s = Running::start(Config::default()).await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    s.answer("served").await;
    tokio::time::sleep(QUIET).await;
    s.server.drain();
    assert!(rest(&mut socket).await.ends_with("served"));
    s.end().await.unwrap();
}

/// A request that arrives whole only after the application stopped taking them
/// is refused, rather than handed to nobody.
#[tokio::test]
async fn a_request_completed_after_the_drain_began_is_refused() {
    let Running {
        server,
        port,
        requests,
        mut ended,
    } = Running::start(Config::default()).await;
    let mut late = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    late.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(QUIET).await;
    server.drain();
    drop(requests);
    late.write_all(b"Host: x\r\n\r\n").await.unwrap();
    assert!(rest(&mut late).await.starts_with("HTTP/1.1 503"));
    ended.recv().await.unwrap().unwrap();
}

#[tokio::test]
async fn a_drain_finishes_what_is_in_flight() {
    let mut s = Running::start(Config::default()).await;
    let one = s.raw(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
    let first = s.next().await;
    let mut client = s.http2().await;
    let stream = client.open("GET", "/slow", &[], &[]);
    client.exchange().await;
    let second = s.next().await;
    s.server.drain();
    first.responder.respond(ok("while draining")).unwrap();
    second.responder.respond(ok("while draining")).unwrap();
    let one = one.await.unwrap();
    assert!(one.ends_with("while draining"), "{one}");
    assert_eq!(client.response(stream).await.body, b"while draining");
    s.end().await.unwrap();
    s.end().await.unwrap();
}

// --- Deadlines ----------------------------------------------------------------

/// Short enough to wait for, long enough that a loaded machine does not trip it
/// on a connection that is getting somewhere.
const SHORT: Duration = Duration::from_millis(200);

/// Every deadline off, so that each test can switch on the one it is about.
fn off() -> Config {
    Config {
        handshake: None,
        head: None,
        keep_alive: None,
        body: None,
        ..Config::default()
    }
}

fn is_late(end: Result<(), Error>) -> bool {
    end.is_err_and(|e| {
        e.kind() == ErrorKind::Limit && e.io_kind() == Some(std::io::ErrorKind::TimedOut)
    })
}

#[tokio::test]
async fn a_connection_that_never_speaks_is_closed() {
    let mut s = Running::start(Config {
        handshake: Some(SHORT),
        ..off()
    })
    .await;
    let mut socket = s.socket().await;
    assert_eq!(rest(&mut socket).await, "");
    assert!(is_late(s.end().await));
}

#[tokio::test]
async fn a_tls_client_that_never_starts_the_handshake_is_closed() {
    let (_, tls) = tls_for(&["localhost"], &["http/1.1"]);
    let config = Config {
        handshake: Some(SHORT),
        ..off()
    };
    let mut s = Running::with(config, Some(tls)).await;
    let mut socket = s.socket().await;
    assert_eq!(rest(&mut socket).await, "");
    assert!(is_late(s.end().await));
}

/// Slowloris: a head that starts and never finishes.
#[tokio::test]
async fn a_request_head_that_never_finishes_is_closed() {
    let mut s = Running::start(Config {
        head: Some(SHORT),
        ..off()
    })
    .await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\n");
    assert_eq!(got.await.unwrap(), "");
    assert!(is_late(s.end().await));
}

/// Waiting for the next request is waiting for a head: an idle connection is
/// closed by the same deadline, which is not an error.
#[tokio::test]
async fn an_idle_keep_alive_connection_is_closed() {
    let mut s = Running::start(Config {
        head: Some(SHORT),
        ..off()
    })
    .await;
    let got = s.raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    s.answer("done").await;
    assert!(got.await.unwrap().ends_with("done"));
    s.end().await.unwrap();
}

/// The stall the head's deadline cannot reach: a whole head, then a body one
/// byte at a time.
#[tokio::test]
async fn a_request_body_dribbled_a_byte_at_a_time_is_cut_off() {
    let mut s = Running::start(Config {
        body: Some(BodyDeadline {
            grace: SHORT,
            min_rate: 1024,
        }),
        ..off()
    })
    .await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n")
        .await
        .unwrap();
    let exchange = s.next().await;
    let body = exchange.request.body;
    let dribbler = tokio::spawn(async move {
        while socket.write_all(b"x").await.is_ok() {
            tokio::time::sleep(SHORT).await;
        }
    });
    let read = tokio::time::timeout(GRACE, body.bytes(1 << 20)).await;
    let error = read.expect("the deadline must pass").unwrap_err();
    assert_eq!(error.io_kind(), Some(std::io::ErrorKind::TimedOut));
    dribbler.abort();
}

/// The reason the deadline is earned: a body that keeps arriving is never cut
/// off, however long it takes.
#[tokio::test]
async fn a_body_that_keeps_arriving_is_never_interrupted() {
    let mut s = Running::start(Config {
        body: Some(BodyDeadline {
            grace: SHORT,
            min_rate: 1024,
        }),
        ..off()
    })
    .await;
    let mut socket = s.socket().await;
    socket
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 65536\r\n\r\n")
        .await
        .unwrap();
    let exchange = s.next().await;
    let body = exchange.request.body;
    let uploader = tokio::spawn(async move {
        // 80 KiB/s, for four times the grace.
        for _ in 0..8 {
            socket.write_all(&[b'x'; 8192]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        socket
    });
    let read = tokio::time::timeout(GRACE, body.bytes(1 << 20)).await;
    assert_eq!(read.unwrap().unwrap().len(), 65_536);
    uploader.await.unwrap();
}

/// An HTTP/2 client that opens properly and then ignores everything, which is
/// what one that vanished looks like.
#[tokio::test]
async fn an_http2_peer_that_stops_answering_pings_is_dropped() {
    let mut s = Running::start(Config {
        keep_alive: Some(SHORT),
        ..off()
    })
    .await;
    let mut socket = s.socket().await;
    // The preface and an empty SETTINGS.
    socket.write_all(PREFACE).await.unwrap();
    let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    socket.write_all(&settings).await.unwrap();
    rest(&mut socket).await;
    assert!(is_late(s.end().await));
}

/// These deadlines bound connections that are getting nowhere, and a response
/// that streams for longer than any of them is getting somewhere.
#[tokio::test]
async fn a_response_that_streams_past_the_deadlines_completes() {
    let mut s = Running::start(Config {
        head: Some(SHORT),
        handshake: Some(SHORT),
        keep_alive: Some(SHORT),
        ..off()
    })
    .await;
    let slow = || {
        let parts = futures_util::stream::unfold(0u8, |i| async move {
            if i == 3 {
                return None;
            }
            tokio::time::sleep(SHORT * 2).await;
            Some((Ok(Bytes::from(format!("part{i};"))), i + 1))
        });
        ok(Body::Stream(Box::pin(parts)))
    };
    let got = s.raw(b"GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    s.next().await.responder.respond(slow()).unwrap();
    let mut client = s.http2().await;
    let stream = client.open("GET", "/slow", &[], &[]);
    let (reply, ()) = tokio::join!(client.response(stream), async {
        s.next().await.responder.respond(slow()).unwrap();
    });
    assert_eq!(reply.body, b"part0;part1;part2;");
    assert!(reply.ended);
    let got = got.await.unwrap();
    assert!(got.contains("part2;\r\n0\r\n\r\n"), "{got}");
}

#[tokio::test]
async fn a_disabled_deadline_never_passes() {
    let mut s = Running::start(off()).await;
    let mut socket = s.socket().await;
    let read = tokio::time::timeout(SHORT * 5, socket.read_u8()).await;
    assert!(read.is_err(), "a silent connection must stay open");
    assert!(s.ended.try_recv().is_err());
}

// --- TLS ----------------------------------------------------------------------

fn material(leaf: &Leaf) -> ServerTlsMaterial {
    ServerTlsMaterial {
        cert: leaf.cert_pem.clone().into_bytes(),
        key: leaf.key_pem.clone().into_bytes(),
        ..ServerTlsMaterial::default()
    }
}

fn certificate(leaf: &Leaf) -> ServerCertificate {
    ServerCertificate {
        cert: leaf.cert_pem.clone().into_bytes(),
        key: leaf.key_pem.clone().into_bytes(),
    }
}

/// A CA and a server with a certificate from it.
fn tls_for(names: &[&str], alpn: &[&str]) -> (Ca, ServerTls) {
    let ca = Ca::new("Server CA");
    let tls = ServerTls::new(TlsProfile::Default, material(&ca.leaf(names)), alpn).unwrap();
    (ca, tls)
}

impl Running {
    /// A TLS connection for `name`, trusting `trust` and offering `alpn`.
    async fn tls(
        &self,
        name: &str,
        trust: &TrustStore,
        alpn: &[&str],
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let config = trust.client_config(TlsProfile::Default, alpn).unwrap();
        let name = ServerName::try_from(name.to_string()).unwrap();
        TlsConnector::from(Arc::new(config))
            .connect(name, self.socket().await)
            .await
    }
}

/// A real handshake, then a request over it: TLS leads to the same request path
/// as cleartext.
#[tokio::test]
async fn a_tls_connection_is_served_and_described() {
    let (ca, tls) = tls_for(&["localhost"], &["h2", "http/1.1"]);
    let mut s = Running::with(Config::default(), Some(tls)).await;
    let mut socket = s.tls("localhost", &ca.trust(), &[]).await.unwrap();
    socket
        .write_all(b"GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let exchange = s.next().await;
    let connection = exchange.request.connection.clone();
    assert_eq!(connection.server_name.as_deref(), Some("localhost"));
    assert_eq!(connection.tls.as_ref().unwrap().version, "1.3");
    assert!(connection.peer_certificates.is_empty());
    exchange.responder.respond(ok("secure")).unwrap();
    let got = rest(&mut socket).await;
    assert!(
        got.starts_with("HTTP/1.1 200") && got.ends_with("secure"),
        "{got}"
    );
}

/// A failed handshake ends that connection only.
#[tokio::test]
async fn a_failed_handshake_does_not_stop_the_server() {
    let (ca, tls) = tls_for(&["localhost"], &["http/1.1"]);
    let mut s = Running::with(Config::default(), Some(tls)).await;
    let _ = s.raw(b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(s.end().await.unwrap_err().kind(), ErrorKind::Tls);
    let mut socket = s.tls("localhost", &ca.trust(), &[]).await.unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    s.answer("still here").await;
    assert!(rest(&mut socket).await.ends_with("still here"));
}

#[tokio::test]
async fn negotiates_http2_over_tls_alpn() {
    let (ca, tls) = tls_for(&["localhost"], &["h2", "http/1.1"]);
    let mut s = Running::with(Config::default(), Some(tls)).await;
    let both = ["http/1.1", "h2"];
    let socket = s.tls("localhost", &ca.trust(), &both).await.unwrap();
    let http2 = Http2::client(h2::conn::Config::default());
    let mut client = Peer::new(http2, Box::new(socket));
    let (reply, _) = tokio::join!(client.get("/tls"), s.answer("secure-h2"));
    assert_eq!(reply.body, b"secure-h2");
}

#[tokio::test]
async fn an_alpn_of_http1_only_keeps_a_capable_client_on_http1() {
    let (ca, tls) = tls_for(&["localhost"], &["http/1.1"]);
    let mut s = Running::with(Config::default(), Some(tls)).await;
    let both = ["h2", "http/1.1"];
    let mut socket = s.tls("localhost", &ca.trust(), &both).await.unwrap();
    assert_eq!(socket.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    // ALPN decided: a preface now is a malformed HTTP/1.1 request.
    socket.write_all(PREFACE).await.unwrap();
    assert!(rest(&mut socket).await.starts_with("HTTP/1.1 "));
    s.nothing_arrives().await;
}

#[tokio::test]
async fn a_client_certificate_reaches_the_application() {
    let (servers, clients) = (Ca::new("Server CA"), Ca::new("Client CA"));
    let material = ServerTlsMaterial {
        request_cert: true,
        client_ca: clients.pem.clone().into_bytes(),
        ..material(&servers.leaf(&["localhost"]))
    };
    let tls = ServerTls::new(TlsProfile::Default, material, &["http/1.1"]).unwrap();
    let mut s = Running::with(Config::default(), Some(tls)).await;
    let me = clients.leaf_named(&["client.test"], "me", 7);
    let config = servers
        .trust()
        .client_config_as(TlsProfile::Default, &me.identity(), &[])
        .unwrap();
    let mut socket = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), s.socket().await)
        .await
        .unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let request = s.next().await.request;
    assert_eq!(request.connection.peer_certificates, me.chain);
}

/// Which certificate `s` presents to a client asking for `name`.
async fn presented(s: &Running, name: &str, trust: &TrustStore) -> Option<Vec<u8>> {
    let socket = s.tls(name, trust, &[]).await.ok()?;
    let (_, session) = socket.get_ref();
    session.peer_certificates()?.first().map(|c| c.to_vec())
}

/// Several certificates on one server, each presented to the clients that ask
/// for its name, and all of them replaced while a connection is open.
#[tokio::test]
async fn certificates_are_chosen_by_name_and_replaced_while_running() {
    let ca = Ca::new("Server CA");
    let trust = ca.trust();
    let main = ca.leaf(&["main.test"]);
    let shop = ca.leaf(&["shop.test", "*.shop.test"]);
    let tls = ServerTls::new(
        TlsProfile::Default,
        ServerTlsMaterial {
            certificates: vec![certificate(&shop)],
            ..material(&main)
        },
        &["http/1.1"],
    )
    .unwrap();
    let mut s = Running::with(Config::default(), Some(tls.clone())).await;
    let der = |leaf: &Leaf| leaf.chain.first().map(|c| c.to_vec());
    assert_eq!(presented(&s, "main.test", &trust).await, der(&main));
    assert_eq!(presented(&s, "shop.test", &trust).await, der(&shop));
    assert_eq!(presented(&s, "eu.shop.test", &trust).await, der(&shop));

    let mut open = s.tls("shop.test", &trust, &[]).await.unwrap();
    let blog = ca.leaf(&["blog.test"]);
    tls.set(ServerTlsUpdate {
        certificates: Some(vec![certificate(&blog)]),
        ..ServerTlsUpdate::default()
    })
    .unwrap();
    assert_eq!(presented(&s, "main.test", &trust).await, der(&main));
    assert_eq!(presented(&s, "blog.test", &trust).await, der(&blog));
    // Back to the main certificate, which does not cover the name.
    assert_eq!(presented(&s, "shop.test", &trust).await, None);
    // The connection made before goes on.
    open.write_all(b"GET / HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    s.answer("still open").await;
    assert!(rest(&mut open).await.ends_with("still open"));
}

// --- WebSocket ----------------------------------------------------------------

mod websocket {
    use otf_http_proto::ws::{Decoder, Event, Opcode, encode_close, encode_frame};
    use otf_http_ws::{Limits, Message, Role};

    use super::*;

    const UPGRADE: &[u8] = b"GET /chat HTTP/1.1\r\nhost: x\r\nupgrade: websocket\r\n\
        connection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        sec-websocket-version: 13\r\n\r\n";

    fn masked(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_frame(&mut out, opcode, true, payload, Some([1, 2, 3, 4]));
        out
    }

    /// Reads one response head.
    async fn head<S: AsyncRead + Unpin>(io: &mut S) -> String {
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") {
            got.push(io.read_u8().await.unwrap());
        }
        String::from_utf8(got).unwrap()
    }

    async fn event<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Event {
        let mut decoder = Decoder::new(Role::Client, Limits::default());
        loop {
            match decoder.decode(buf).unwrap() {
                Some((event, used)) => {
                    buf.drain(..used);
                    if let Some(event) = event {
                        return event;
                    }
                }
                None => assert!(io.read_buf(buf).await.unwrap() > 0),
            }
        }
    }

    /// The whole of it over a socket and over TLS: the handshake, a message sent
    /// in the same write as it, an answer, and the closing handshake.
    #[tokio::test]
    async fn an_upgrade_becomes_a_websocket() {
        let (ca, tls) = tls_for(&["localhost"], &["h2", "http/1.1"]);
        for secure in [false, true] {
            let mut s = Running::with(Config::default(), secure.then(|| tls.clone())).await;
            let mut io: otf_http_net::BoxWire = if secure {
                let alpn = ["http/1.1"];
                Box::new(s.tls("localhost", &ca.trust(), &alpn).await.unwrap())
            } else {
                Box::new(s.socket().await)
            };
            let mut opening = UPGRADE.to_vec();
            opening.extend(masked(Opcode::Text, b"early"));
            io.write_all(&opening).await.unwrap();
            let exchange = s.next().await;
            assert_eq!(exchange.request.path, "/chat");
            let upgrade = exchange.upgrade.expect("a handshake");
            assert_eq!(upgrade.accept(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
            let answer = upgrade
                .response()
                .with_header("sec-websocket-protocol", "chat");
            exchange.responder.respond(answer).unwrap();
            let mut socket = upgrade.websocket(Limits::default()).await.unwrap();
            let answer = head(&mut io).await;
            assert!(answer.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
            for field in [
                "upgrade: websocket\r\n",
                "connection: Upgrade\r\n",
                "sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                "sec-websocket-protocol: chat\r\n",
            ] {
                assert!(answer.contains(field), "{field}: {answer}");
            }
            assert_eq!(
                socket.recv().await.unwrap().unwrap(),
                Message::Text("early".into())
            );
            socket
                .send(Message::Binary(vec![5; 9].into()))
                .await
                .unwrap();
            let mut buf = Vec::new();
            assert_eq!(event(&mut io, &mut buf).await, Event::Binary(vec![5; 9]));
            let mut close = Vec::new();
            encode_close(&mut close, Some(1000), "bye", Some([4; 4]));
            io.write_all(&close).await.unwrap();
            assert!(matches!(
                socket.recv().await,
                Some(Ok(Message::Close {
                    code: Some(1000),
                    ..
                }))
            ));
            s.end().await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_message_past_the_limit_closes_with_1009() {
        let mut s = Running::start(Config::default()).await;
        let mut io = s.socket().await;
        io.write_all(UPGRADE).await.unwrap();
        let exchange = s.next().await;
        let upgrade = exchange.upgrade.unwrap();
        exchange.responder.respond(upgrade.response()).unwrap();
        let limits = Limits {
            max_frame: 10,
            max_message: 10,
        };
        let mut socket = upgrade.websocket(limits).await.unwrap();
        head(&mut io).await;
        io.write_all(&masked(Opcode::Text, &[b'x'; 11]))
            .await
            .unwrap();
        let error = socket.recv().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), otf_http_ws::ErrorKind::Limit);
        let closed = event(&mut io, &mut Vec::new()).await;
        assert!(matches!(
            closed,
            Event::Close {
                code: Some(1009),
                ..
            }
        ));
    }

    /// Any other answer declines, and the connection stays an HTTP one.
    #[tokio::test]
    async fn a_declined_upgrade_is_an_ordinary_answer() {
        let mut s = Running::start(Config::default()).await;
        let mut io = s.socket().await;
        io.write_all(UPGRADE).await.unwrap();
        let exchange = s.next().await;
        exchange.responder.respond(Response::new(403)).unwrap();
        let error = exchange.upgrade.unwrap().stream().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Closed);
        assert!(head(&mut io).await.starts_with("HTTP/1.1 403 "));
        io.write_all(b"GET /next HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(s.answer("http").await, "/next");
        assert!(rest(&mut io).await.ends_with("http"));
    }

    /// What is not a well-formed handshake is the ordinary request it also is.
    #[tokio::test]
    async fn only_a_well_formed_handshake_can_be_upgraded() {
        let mut s = Running::start(Config::default()).await;
        let good = String::from_utf8(UPGRADE.to_vec()).unwrap();
        for (bad, why) in [
            (good.replace("version: 13", "version: 8"), "version"),
            (good.replace("key: dGhl", "key: d"), "key"),
            (good.replace("GET", "POST"), "method"),
            (
                good.replace("upgrade: websocket", "upgrade: h2c"),
                "protocol",
            ),
            (
                good.replace("host: x\r\n", "host: x\r\nsec-websocket-key: x\r\n"),
                "two keys",
            ),
        ] {
            let mut io = s.socket().await;
            io.write_all(bad.as_bytes()).await.unwrap();
            assert!(s.next().await.upgrade.is_none(), "{why}");
        }
    }
}
