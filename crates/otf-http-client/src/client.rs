//! The client: what it decides rather than parses. Which redirects to follow is
//! the caller's choice; what to strip on the way, which content codings to
//! decode and how long a connection may take are here. [`crate::select`] picks
//! the connection a request goes on, and [`crate::h1`] and [`crate::h2`] carry
//! it.

use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use otf_http_net::rustls::ClientConfig;
use otf_http_net::{Connector, Proxies, TlsFacts};
use tokio::sync::oneshot;
use tokio::time::Sleep;

use crate::conn::{Dialer, connector};
use crate::decode::{Codings, Decoded, MAX_DECODED};
use crate::error::BoxError;
use crate::select::{Answer, Exchange, Frame, Pool, ResponseStream, send};
use crate::websocket::{OpenWebSocket, WebSocketRequest, open_websocket};
use crate::{
    Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Target, Version,
    header,
};

/// The most redirects a request follows unless it says otherwise: the Fetch
/// standard's 20.
pub const MAX_REDIRECTS: usize = 20;

/// What a [`Client`] allows, beside what each [`Request`] says for itself.
#[derive(Debug, Clone)]
pub struct Limits {
    /// How long a connection may take: resolving, TCP, the proxy and TLS
    /// together. 30 s by default. The [`Connector`]'s own deadline applies too.
    pub connect: Duration,
    /// How long the server may take to answer: from the request being sent, its
    /// body included, to the response's head. No limit by default; dropping the
    /// future is another way to have one.
    pub head: Option<Duration>,
    /// How long the response's body may go without a byte while it is being
    /// read. No limit by default, since a body may be long-lived on purpose.
    pub body: Option<Duration>,
    /// How long a connection is kept with no request on it: 90 s by default.
    pub idle: Duration,
    /// The most idle HTTP/1.1 connections kept per origin: 1,024 by default. A
    /// number below what the program reaches throws away connections a moment
    /// before the next requests want them.
    pub idle_per_origin: usize,
    /// The size of an HTTP/1.1 response's head, and how many fields it has.
    pub h1: otf_http_proto::h1::Limits,
    /// What an HTTP/2 server is allowed: header sizes and receive windows.
    pub h2: otf_http_proto::h2::conn::Config,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connect: Duration::from_secs(30),
            head: None,
            body: None,
            idle: Duration::from_secs(90),
            idle_per_origin: 1024,
            h1: otf_http_proto::h1::Limits::default(),
            h2: otf_http_proto::h2::conn::Config::default(),
        }
    }
}

/// A streamed request body. An error abandons the request, which then fails
/// with that error as its [source](std::error::Error::source).
pub type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, BoxError>> + Send>>;

/// What a request carries.
#[derive(Default)]
pub enum Body {
    /// No body.
    #[default]
    Empty,
    /// A buffered body: sent with `Content-Length`, and resent when a `307` or
    /// `308` asks for it.
    Bytes(Bytes),
    /// A streamed body: sent chunked on HTTP/1.1, and never resent. A redirect
    /// that would need it again is an error.
    Stream(BodyStream),
}

/// A redirect the server asks for, as the caller's check sees it.
#[derive(Debug, Clone, Copy)]
pub struct Redirect<'a> {
    /// `301`, `302`, `303`, `307` or `308`.
    pub status: StatusCode,
    /// Where the redirected request went.
    pub from: &'a Target,
    /// Its method.
    pub from_method: &'a Method,
    /// The `Location` as the server sent it, to be resolved against the URL of
    /// the redirected request.
    pub location: &'a HeaderValue,
    /// The method the next request would have: `GET` after a `303`, and after a
    /// `301` or `302` for a `POST`.
    pub method: &'a Method,
    /// How many redirects this request has already followed.
    pub followed: usize,
}

/// What to do about a [`Redirect`].
#[derive(Debug, Clone)]
pub enum Decision {
    /// Follow it to this target.
    Follow(Target),
    /// Do not follow it: the redirect response is the answer.
    Return,
    /// Fail the request with [`ErrorKind::Denied`] and this message.
    Refuse(String),
}

/// The caller's check on redirects.
pub type RedirectCheck = Arc<dyn Fn(&Redirect<'_>) -> Decision + Send + Sync>;

/// One request.
pub struct Request {
    /// The method.
    pub method: Method,
    /// Where it goes.
    pub target: Target,
    /// Its header fields, in order. The client adds `Accept-Encoding` unless it
    /// is here, sets `TE: trailers`, and writes `Host` and the body's framing
    /// itself. It adds no `User-Agent`.
    pub headers: HeaderMap,
    /// Its body.
    pub body: Body,
    /// Asked about every redirect. Without one, a redirect is returned like any
    /// other response.
    pub redirects: Option<RedirectCheck>,
    /// The most redirects followed: [`MAX_REDIRECTS`] by default.
    pub max_redirects: usize,
    /// The content codings offered and decoded: all of them by default.
    pub codings: Codings,
    /// The most bytes a decoded body may come to: [`MAX_DECODED`] by default.
    pub max_decoded: usize,
}

impl Request {
    /// A request with no headers and no body, whose redirects are returned.
    #[must_use]
    pub fn new(method: Method, target: Target) -> Self {
        Request {
            method,
            target,
            headers: HeaderMap::new(),
            body: Body::Empty,
            redirects: None,
            max_redirects: MAX_REDIRECTS,
            codings: Codings::ALL,
            max_decoded: MAX_DECODED,
        }
    }

    /// Asks `check` about every redirect.
    #[must_use]
    pub fn with_redirects(
        mut self,
        check: impl Fn(&Redirect<'_>) -> Decision + Send + Sync + 'static,
    ) -> Self {
        self.redirects = Some(Arc::new(check));
        self
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Request({} {})", self.method, self.target)
    }
}

/// A response, headers in hand and the body still to come.
#[derive(Debug)]
pub struct Response {
    /// The status.
    pub status: StatusCode,
    /// The HTTP version the response arrived over.
    pub version: Version,
    /// Where it came from, after any redirects.
    pub target: Target,
    /// How many redirects were followed.
    pub redirects: usize,
    /// The header fields, minus `Content-Encoding` and `Content-Length` when
    /// the body is decoded.
    pub headers: HeaderMap,
    /// The body, decoded when its coding is one the request offered.
    pub body: ResponseBody,
    /// What the TLS handshake of the connection that carried this response
    /// agreed; `None` over cleartext.
    pub tls: Option<Arc<TlsFacts>>,
}

/// A response's body: a stream of byte chunks. Dropping it before its end
/// closes its HTTP/1.1 connection, or resets its HTTP/2 stream.
pub struct ResponseBody {
    data: Pin<Box<dyn Stream<Item = Result<Bytes, Error>> + Send>>,
    trailers: Option<oneshot::Receiver<HeaderMap>>,
}

impl std::fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResponseBody")
    }
}

impl Stream for ResponseBody {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.data.as_mut().poll_next(cx)
    }
}

impl ResponseBody {
    /// The next chunk, or `None` at the end.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`], [`ErrorKind::Protocol`] or [`ErrorKind::Limit`].
    pub async fn chunk(&mut self) -> Option<Result<Bytes, Error>> {
        self.data.next().await
    }

    /// The whole body, refusing one longer than `limit` bytes.
    ///
    /// # Errors
    /// What [`chunk`](Self::chunk) fails with, and [`ErrorKind::Limit`].
    pub async fn bytes(mut self, limit: usize) -> Result<Vec<u8>, Error> {
        let mut all = Vec::new();
        while let Some(chunk) = self.chunk().await {
            let chunk = chunk?;
            if chunk.len() > limit - all.len() {
                return Err(Error::new(
                    ErrorKind::Limit,
                    format!("the response is larger than {limit} bytes"),
                ));
            }
            all.extend_from_slice(&chunk);
        }
        Ok(all)
    }

    /// The trailer section, which resolves once the body has been read to its
    /// end. Take it before reading; a second call gives an empty one.
    pub fn trailers(&mut self) -> Trailers {
        Trailers(self.trailers.take())
    }
}

/// A response's trailer section, to come: empty when there was none, or when
/// the body was dropped unread.
#[derive(Debug)]
pub struct Trailers(Option<oneshot::Receiver<HeaderMap>>);

impl Future for Trailers {
    type Output = HeaderMap;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<HeaderMap> {
        match &mut self.0 {
            Some(rx) => Pin::new(rx).poll(cx).map(Result::unwrap_or_default),
            None => Poll::Ready(HeaderMap::new()),
        }
    }
}

/// The HTTP client. Cheap to clone: the pool is shared.
///
/// Every request on one client uses one TLS configuration, so a connection that
/// presented a client certificate is never reused for a request that did not
/// ask for one: that request is another client's.
#[derive(Clone)]
pub struct Client {
    dialer: Dialer,
    pool: Pool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client")
    }
}

impl Client {
    /// A client that connects through `connector` and verifies HTTPS servers
    /// with `tls`, as [`TrustStore`](otf_http_net::TrustStore) makes it. The
    /// ALPN protocols in `tls` are replaced: the client offers those it speaks.
    #[must_use]
    pub fn new(connector: Connector, tls: ClientConfig) -> Self {
        let limits = Limits::default();
        Client {
            dialer: Dialer {
                connector,
                websocket_tls: self::connector(tls.clone(), &[]),
                tls: self::connector(tls, &["h2", "http/1.1"]),
                proxies: None,
                timeout: limits.connect,
            },
            pool: Pool::new(Arc::new(limits)),
        }
    }

    /// This client with other limits, and a pool of its own.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.dialer.timeout = limits.connect;
        self.pool = Pool::new(Arc::new(limits));
        self
    }

    /// This client sending through `proxies`: an `http:` target is forwarded to
    /// its proxy, anything else tunnelled with `CONNECT`. An `https://` proxy is
    /// verified with `tls`. The pool is a new one, since a pooled connection is
    /// direct or proxied for good.
    #[must_use]
    pub fn with_proxies(mut self, proxies: Proxies, tls: ClientConfig) -> Self {
        self.dialer.proxies = Some(Arc::new((proxies, connector(tls, &[]))));
        self.pool = Pool::new(self.pool.limits);
        self
    }

    /// Sends `request`, following the redirects its check allows, and returns
    /// once the last response's head has arrived. A request may go on a
    /// connection made for an earlier one, about which the connect check is not
    /// asked again.
    ///
    /// # Errors
    /// Any [`ErrorKind`].
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        let Request {
            mut method,
            mut target,
            mut headers,
            mut body,
            redirects,
            max_redirects,
            codings,
            max_decoded,
        } = request;
        let mut followed = 0usize;
        loop {
            let (this_body, resend) = match body {
                Body::Empty => (Body::Empty, Some(Body::Empty)),
                Body::Bytes(bytes) => (Body::Bytes(bytes.clone()), Some(Body::Bytes(bytes))),
                Body::Stream(stream) => (Body::Stream(stream), None),
            };
            let answer = self
                .exchange(&method, &target, &headers, codings, this_body)
                .await?;
            let status = answer.status;
            let asked = redirects
                .as_ref()
                .filter(|_| is_redirect(status))
                .zip(answer.headers.get(header::LOCATION));
            let Some((check, location)) = asked else {
                let limits = &self.pool.limits;
                return Ok(response(
                    &method,
                    target,
                    followed,
                    answer,
                    codings,
                    max_decoded,
                    limits,
                ));
            };
            if followed == max_redirects {
                return Err(Error::new(
                    ErrorKind::TooManyRedirects,
                    format!("too many redirects (more than {max_redirects})"),
                ));
            }
            // Fetch, HTTP-redirect fetch step 12: a 303 becomes GET (HEAD
            // stays HEAD), and so does a 301 or 302 for a POST.
            let to_get = (status == StatusCode::SEE_OTHER && method != Method::HEAD)
                || (matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
                    && method == Method::POST);
            let next_method = if to_get { Method::GET } else { method.clone() };
            let next = match check(&Redirect {
                status,
                from: &target,
                from_method: &method,
                location,
                method: &next_method,
                followed,
            }) {
                Decision::Follow(next) => next,
                Decision::Return => {
                    let limits = &self.pool.limits;
                    return Ok(response(
                        &method,
                        target,
                        followed,
                        answer,
                        codings,
                        max_decoded,
                        limits,
                    ));
                }
                Decision::Refuse(why) => return Err(Error::new(ErrorKind::Denied, why)),
            };
            if to_get {
                body = Body::Empty;
                for name in REQUEST_BODY_HEADERS {
                    headers.remove(name);
                }
            } else if let Some(resend) = resend {
                body = resend;
            } else {
                // Step 11: a body that was streamed is gone, and resending an
                // empty one in its place would be a different request.
                return Err(Error::new(
                    ErrorKind::Request,
                    "a redirect asked for the request body again, and a streamed body \
                     cannot be sent twice",
                ));
            }
            if !target.same_origin(&next) {
                for name in CROSS_ORIGIN_HEADERS {
                    headers.remove(name);
                }
            }
            method = next_method;
            target = next;
            followed += 1;
        }
    }

    /// Opens a WebSocket: a connection of its own, through a tunnel when a proxy
    /// applies, and the opening handshake over HTTP/1.1.
    ///
    /// # Errors
    /// What connecting fails with, and [`ErrorKind::Protocol`] when the server
    /// does not answer with the handshake RFC 6455 §4.1 requires.
    pub async fn websocket(&self, request: WebSocketRequest) -> Result<OpenWebSocket, Error> {
        let conn = self
            .dialer
            .connect_websocket(&request.target.origin)
            .await?;
        let tls = conn.tls();
        let wire: otf_http_net::BoxWire = Box::new(conn);
        let opening = open_websocket(wire, request);
        let opened = match self.pool.limits.head {
            Some(wait) => tokio::time::timeout(wait, opening)
                .await
                .unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorKind::Limit,
                        format!("no answer to the WebSocket handshake within {wait:?}"),
                    )
                    .with_io(std::io::ErrorKind::TimedOut))
                }),
            None => opening.await,
        };
        Ok(OpenWebSocket { tls, ..opened? })
    }

    /// One request to `target`'s origin, on a pooled or new connection.
    async fn exchange(
        &self,
        method: &Method,
        target: &Target,
        headers: &HeaderMap,
        codings: Codings,
        body: Body,
    ) -> Result<Answer, Error> {
        let origin = &target.origin;
        let mut headers = request_headers(headers, codings);
        // Per hop: a redirect may move between a proxied and a direct target.
        let forwarding = self.dialer.forwarding(origin);
        let form = if let Some(server) = forwarding {
            // Credentials for the proxy go here on a forwarded request, and on
            // the `CONNECT` of a tunnelled one.
            if let Some(authorization) = server.authorization() {
                let value = HeaderValue::from_bytes(authorization.as_bytes())
                    .map_err(|e| Error::new(ErrorKind::Proxy, e.to_string()))?;
                headers.insert(header::PROXY_AUTHORIZATION, value);
            }
            // The proxy is sent the absolute form.
            Cow::Owned(target.absolute())
        } else {
            Cow::Borrowed(target.path())
        };
        send(
            &self.pool,
            origin,
            Exchange {
                method,
                target: &form,
                host: &target.authority(),
                headers: &headers,
            },
            body,
            || self.dialer.connect(origin),
        )
        .await
    }
}

/// Headers that describe a request body, removed with it (Fetch's
/// "request-body-header name").
const REQUEST_BODY_HEADERS: [HeaderName; 5] = [
    header::CONTENT_ENCODING,
    header::CONTENT_LANGUAGE,
    header::CONTENT_LOCATION,
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
];

/// Credentials that never follow a redirect to another origin.
const CROSS_ORIGIN_HEADERS: [HeaderName; 5] = [
    header::AUTHORIZATION,
    header::COOKIE,
    HeaderName::from_static("cookie2"),
    header::PROXY_AUTHORIZATION,
    header::WWW_AUTHENTICATE,
];

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

/// The request's headers with the ones this client adds.
fn request_headers(headers: &HeaderMap, codings: Codings) -> HeaderMap {
    let mut out = headers.clone();
    // A range of a compressed representation is not a range of the resource,
    // so a ranged request asks for the identity coding (Fetch, HTTP-network-or-
    // cache fetch). Saying nothing would not do: a request without
    // `Accept-Encoding` accepts any coding (RFC 9110 §12.5.3). Nor does a
    // request that will not decode invite a coding. A request that names its
    // own codings keeps them.
    if !out.contains_key(header::ACCEPT_ENCODING) {
        let codings = if out.contains_key(header::RANGE) {
            Codings::NONE
        } else {
            codings
        };
        if let Ok(offer) = codings.offer().parse() {
            out.insert(header::ACCEPT_ENCODING, offer);
        }
    }
    // Trailers are welcome. A conformant HTTP/1.1 server sends a trailer
    // section only to a client that asked for one (RFC 9110 §10.1.4), and
    // `trailers` is the one value HTTP/2 allows (RFC 9113 §8.2.2).
    out.insert(header::TE, HeaderValue::from_static("trailers"));
    out
}

fn response(
    method: &Method,
    target: Target,
    redirects: usize,
    answer: Answer,
    codings: Codings,
    max_decoded: usize,
    limits: &Limits,
) -> Response {
    let Answer {
        status,
        version,
        mut headers,
        body,
        tls,
    } = answer;
    let (trailers_tx, trailers) = oneshot::channel();
    let raw = Data {
        frames: body,
        trailers: Some(trailers_tx),
        deadline: limits.body.map(|wait| (wait, None)),
    };
    let data: Pin<Box<dyn Stream<Item = Result<Bytes, Error>> + Send>> =
        match codings.of(method, status, &headers) {
            Some(coding) => {
                headers.remove(header::CONTENT_ENCODING);
                headers.remove(header::CONTENT_LENGTH);
                Box::pin(Decoded::new(raw, coding, max_decoded))
            }
            None => Box::pin(raw),
        };
    Response {
        status,
        version,
        target,
        redirects,
        headers,
        body: ResponseBody {
            data,
            trailers: Some(trailers),
        },
        tls,
    }
}

/// The body's data, with its trailer section handed on when it arrives. The
/// sender is dropped when the body ends, so the receiver settles either way.
struct Data {
    frames: ResponseStream,
    trailers: Option<oneshot::Sender<HeaderMap>>,
    /// How long the next frame may take, and the timer once it is waited for.
    deadline: Option<(Duration, Option<Pin<Box<Sleep>>>)>,
}

impl Stream for Data {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            match this.frames.as_mut().poll_next(cx) {
                Poll::Pending => {
                    let Some((wait, timer)) = &mut this.deadline else {
                        return Poll::Pending;
                    };
                    let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(*wait)));
                    if timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    let error = Error::new(
                        ErrorKind::Limit,
                        format!("the response's body stopped for {wait:?}"),
                    )
                    .with_io(std::io::ErrorKind::TimedOut);
                    // Nothing more is wanted: the connection goes.
                    this.frames = Box::pin(futures_util::stream::empty());
                    this.trailers = None;
                    this.deadline = None;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(frame) => {
                    if let Some((_, timer)) = &mut this.deadline {
                        *timer = None;
                    }
                    match frame {
                        None => {
                            this.trailers = None;
                            return Poll::Ready(None);
                        }
                        Some(Ok(Frame::Data(bytes))) => return Poll::Ready(Some(Ok(bytes))),
                        Some(Ok(Frame::Trailers(map))) => {
                            if let Some(tx) = this.trailers.take() {
                                let _ = tx.send(map);
                            }
                        }
                        Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use otf_http_net::{ProxyServer, Resolver, TlsProfile, TrustStore};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    /// A request as the test server received it.
    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Seen {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    type Responder = Arc<dyn Fn(&Seen) -> Vec<u8> + Send + Sync>;

    /// An HTTP/1.1 server on loopback that records every request, answers
    /// each with `respond`, and keeps connections alive. Returns its port,
    /// what it saw, and how many connections it accepted.
    struct Server {
        port: u16,
        seen: Arc<Mutex<Vec<Seen>>>,
        connections: Arc<AtomicUsize>,
    }

    impl Server {
        async fn start(respond: impl Fn(&Seen) -> Vec<u8> + Send + Sync + 'static) -> Server {
            let respond: Responder = Arc::new(respond);
            let listener = crate::test_proxy::listen().await;
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let connections = Arc::new(AtomicUsize::new(0));
            let (s, c) = (seen.clone(), connections.clone());
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    c.fetch_add(1, Ordering::SeqCst);
                    let (respond, seen) = (respond.clone(), s.clone());
                    tokio::spawn(async move {
                        let (read, mut write) = socket.into_split();
                        let mut read = BufReader::new(read);
                        while let Some(request) = read_request(&mut read).await {
                            let response = respond(&request);
                            seen.lock().unwrap().push(request);
                            if write.write_all(&response).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });
            Server {
                port,
                seen,
                connections,
            }
        }

        fn url(&self, path: &str) -> Target {
            target("http", "127.0.0.1", self.port, path)
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    async fn read_request(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Option<Seen> {
        let mut line = String::new();
        if read.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let mut headers = Vec::new();
        loop {
            line.clear();
            read.read_line(&mut line).await.ok()?;
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            let (name, value) = trimmed.split_once(':')?;
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let mut body = Vec::new();
        if let Some(length) = get("content-length") {
            body.resize(length.parse().ok()?, 0);
            read.read_exact(&mut body).await.ok()?;
        } else if get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
            loop {
                line.clear();
                read.read_line(&mut line).await.ok()?;
                let size = usize::from_str_radix(line.trim(), 16).ok()?;
                let mut chunk = vec![0; size + 2];
                read.read_exact(&mut chunk).await.ok()?;
                if size == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..size]);
            }
        }
        Some(Seen {
            method,
            path,
            headers,
            body,
        })
    }

    fn reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len());
        for (name, value) in headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn target(scheme: &str, host: &str, port: u16, path: &str) -> Target {
        Target::new(scheme, host, Some(port), path).unwrap()
    }

    fn tls(trust: &TrustStore) -> ClientConfig {
        trust.client_config(TlsProfile::Default, &[]).unwrap()
    }

    fn trusting(trust: &TrustStore) -> Client {
        Client::new(Connector::new(Resolver::System), tls(trust))
    }

    fn client() -> Client {
        trusting(&TrustStore::bundled())
    }

    /// Resolves the `Location`s these tests send, as a caller's URL parser
    /// would, and follows them.
    fn follow(redirect: &Redirect<'_>) -> Decision {
        let location = redirect.location.to_str().unwrap();
        let from = redirect.from;
        let next = match location.strip_prefix("http://") {
            Some(rest) => {
                let (authority, path) = rest.split_once('/').unwrap();
                let (host, port) = authority.split_once(':').unwrap();
                target("http", host, port.parse().unwrap(), &format!("/{path}"))
            }
            None => target("http", from.host(), from.port(), location),
        };
        Decision::Follow(next)
    }

    fn request(method: Method, target: Target) -> Request {
        Request::new(method, target).with_redirects(follow)
    }

    fn header_map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(name, value.parse().unwrap());
        }
        map
    }

    async fn text(response: Response) -> String {
        String::from_utf8(response.body.bytes(usize::MAX).await.unwrap()).unwrap()
    }

    /// A server that redirects `/from` to `location` with `status`, and
    /// answers anything else `ok`.
    async fn redirecting(status: &'static str, location: String) -> Server {
        Server::start(move |seen| {
            if seen.path == "/from" {
                reply(status, &[("location", &location)], b"")
            } else {
                reply("200 OK", &[], b"ok")
            }
        })
        .await
    }

    const CREDENTIALS: [(&str, &str); 5] = [
        ("authorization", "Bearer secret"),
        ("cookie", "session=secret"),
        ("cookie2", "legacy=secret"),
        ("proxy-authorization", "Basic secret"),
        ("www-authenticate", "secret"),
    ];

    fn with_credentials(mut request: Request) -> Request {
        request.headers = header_map(&CREDENTIALS);
        request.headers.append(
            HeaderName::from_static("x-kept"),
            HeaderValue::from_static("yes"),
        );
        request
    }

    // Credentials never follow a redirect to another origin: a different port
    // is a different origin, and so is a different host on the same port.
    #[tokio::test]
    async fn a_cross_origin_redirect_drops_credentials() {
        let target = Server::start(|_| reply("200 OK", &[], b"there")).await;
        for location in [
            format!("http://127.0.0.1:{}/to", target.port),
            format!("http://localhost:{}/to", target.port),
        ] {
            let origin = redirecting("302 Found", location).await;
            let response = client()
                .send(with_credentials(request(Method::GET, origin.url("/from"))))
                .await
                .unwrap();
            assert_eq!(text(response).await, "there");
        }
        let seen = target.seen();
        assert_eq!(seen.len(), 2);
        for request in seen {
            for (name, _) in CREDENTIALS {
                assert_eq!(request.header(name), None, "{name} crossed origins");
            }
            assert_eq!(request.header("x-kept"), Some("yes"));
        }
    }

    #[tokio::test]
    async fn a_same_origin_redirect_keeps_credentials() {
        let server = redirecting("302 Found", "/to".to_string()).await;
        client()
            .send(with_credentials(request(Method::GET, server.url("/from"))))
            .await
            .unwrap();
        let to = server.seen().into_iter().find(|s| s.path == "/to").unwrap();
        for (name, value) in CREDENTIALS {
            assert_eq!(to.header(name), Some(value), "{name} was dropped");
        }
    }

    fn post_with_body(target: Target, body: Body) -> Request {
        let mut post = request(Method::POST, target);
        post.headers = header_map(&[
            ("content-type", "application/json"),
            ("content-language", "en"),
            ("content-location", "/x"),
        ]);
        post.body = body;
        post
    }

    // Fetch, HTTP-redirect fetch step 12: a 303, and a 301/302 for a POST,
    // become a GET without the body or the headers that described it.
    #[tokio::test]
    async fn a_method_changing_redirect_drops_the_body_and_its_headers() {
        for status in ["301 Moved Permanently", "302 Found", "303 See Other"] {
            let server = redirecting(status, "/to".to_string()).await;
            client()
                .send(post_with_body(
                    server.url("/from"),
                    Body::Bytes("{}".into()),
                ))
                .await
                .unwrap();
            let to = server.seen().into_iter().find(|s| s.path == "/to").unwrap();
            assert_eq!(to.method, "GET", "{status}");
            assert!(to.body.is_empty(), "{status}: the body was resent");
            for name in [
                "content-type",
                "content-language",
                "content-location",
                "content-length",
                "content-encoding",
            ] {
                assert_eq!(to.header(name), None, "{status}: {name} survived");
            }
        }
    }

    #[tokio::test]
    async fn a_303_keeps_head_and_others_keep_their_method() {
        let server = redirecting("303 See Other", "/to".to_string()).await;
        client()
            .send(request(Method::HEAD, server.url("/from")))
            .await
            .unwrap();
        assert_eq!(server.seen()[1].method, "HEAD");

        let server = redirecting("302 Found", "/to".to_string()).await;
        let mut put = request(Method::PUT, server.url("/from"));
        put.body = Body::Bytes("data".into());
        client().send(put).await.unwrap();
        let to = &server.seen()[1];
        assert_eq!(
            (to.method.as_str(), to.body.as_slice()),
            ("PUT", &b"data"[..])
        );
    }

    #[tokio::test]
    async fn a_307_or_308_resends_the_method_and_a_buffered_body() {
        for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let server = redirecting(status, "/to".to_string()).await;
            client()
                .send(post_with_body(
                    server.url("/from"),
                    Body::Bytes("{}".into()),
                ))
                .await
                .unwrap();
            let to = server.seen().into_iter().find(|s| s.path == "/to").unwrap();
            assert_eq!(to.method, "POST", "{status}");
            assert_eq!(to.body, b"{}", "{status}");
            assert_eq!(to.header("content-type"), Some("application/json"));
        }
    }

    fn streamed(chunks: &[&'static [u8]]) -> Body {
        let chunks: Vec<_> = chunks.iter().map(|c| Ok(Bytes::from_static(c))).collect();
        Body::Stream(Box::pin(futures_util::stream::iter(chunks)))
    }

    // A streamed body is gone once sent; resending nothing in its place would
    // be a different request, so it is an error rather than a silent empty
    // POST — and the second request is never made.
    #[tokio::test]
    async fn a_streamed_body_is_never_resent() {
        for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let server = redirecting(status, "/to".to_string()).await;
            let err = client()
                .send(post_with_body(server.url("/from"), streamed(&[b"a", b"b"])))
                .await
                .expect_err("a redirect that needs the body again must fail");
            assert!(err.to_string().contains("cannot be sent twice"), "{err}");
            assert_eq!(
                server.seen().len(),
                1,
                "{status}: the redirect was followed"
            );
            assert_eq!(server.seen()[0].body, b"ab");
        }
        // A 303 needs no body, so a streamed one is fine.
        let server = redirecting("303 See Other", "/to".to_string()).await;
        client()
            .send(post_with_body(server.url("/from"), streamed(&[b"a"])))
            .await
            .unwrap();
        assert_eq!(server.seen()[1].method, "GET");
    }

    /// A server whose `/n` redirects to `/n+1` until `/limit`.
    async fn chain(limit: usize) -> Server {
        Server::start(move |seen| {
            let n: usize = seen.path[1..].parse().unwrap_or(0);
            if n < limit {
                reply("302 Found", &[("location", &format!("/{}", n + 1))], b"")
            } else {
                reply("200 OK", &[], b"end")
            }
        })
        .await
    }

    #[tokio::test]
    async fn twenty_redirects_are_followed_and_the_twenty_first_is_not() {
        let server = chain(MAX_REDIRECTS).await;
        let response = client()
            .send(request(Method::GET, server.url("/0")))
            .await
            .unwrap();
        assert_eq!(response.redirects, MAX_REDIRECTS);
        assert_eq!(text(response).await, "end");

        let server = chain(MAX_REDIRECTS + 1).await;
        let err = client()
            .send(request(Method::GET, server.url("/0")))
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::TooManyRedirects);
        assert_eq!(server.seen().len(), MAX_REDIRECTS + 1);
    }

    /// The check sees the request that was redirected and what the next would
    /// be, with the `Location` untouched, and says where to go.
    #[tokio::test]
    async fn the_check_sees_each_redirect_and_picks_the_target() {
        let server = redirecting("303 See Other", "../odd?x=1#frag".to_string()).await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let mut post = post_with_body(server.url("/from"), Body::Bytes("{}".into()));
        let to = server.url("/to?chosen");
        post.redirects = Some(Arc::new(move |redirect: &Redirect<'_>| {
            log.lock().unwrap().push(format!(
                "{} {} {}{} -> {} {} after {}",
                redirect.status,
                redirect.from_method,
                redirect.from.host(),
                redirect.from.path(),
                redirect.method,
                redirect.location.to_str().unwrap(),
                redirect.followed,
            ));
            Decision::Follow(to.clone())
        }));
        let response = client().send(post).await.unwrap();
        assert_eq!(response.target, server.url("/to?chosen"));
        assert_eq!(response.redirects, 1);
        assert_eq!(server.seen()[1].path, "/to?chosen");
        assert_eq!(
            *seen.lock().unwrap(),
            ["303 See Other POST 127.0.0.1/from -> GET ../odd?x=1#frag after 0"]
        );
    }

    /// A refusal fails the request with the caller's own words, and nothing is
    /// sent; `Return` hands the redirect itself back.
    #[tokio::test]
    async fn a_refused_redirect_is_never_sent() {
        for location in [
            "file:///etc/passwd",
            "data:text/plain,hi",
            "ftp://x/",
            "javascript:1",
        ] {
            let server = redirecting("302 Found", location.to_string()).await;
            let mut get = request(Method::GET, server.url("/from"));
            get.redirects = Some(Arc::new(|_: &Redirect<'_>| {
                Decision::Refuse("not on the web".to_string())
            }));
            let err = client().send(get).await.err().unwrap();
            assert_eq!(err.kind(), ErrorKind::Denied, "{location}: {err}");
            assert_eq!(err.to_string(), "not on the web");
            assert_eq!(server.seen().len(), 1);

            let mut get = request(Method::GET, server.url("/from"));
            get.redirects = Some(Arc::new(|_: &Redirect<'_>| Decision::Return));
            let response = client().send(get).await.unwrap();
            assert_eq!(response.status, StatusCode::FOUND);
            assert_eq!(response.headers.get("location").unwrap(), location);
            assert_eq!(server.seen().len(), 2);
        }
    }

    #[tokio::test]
    async fn a_redirect_without_location_or_in_manual_mode_is_returned() {
        let server = Server::start(|_| reply("302 Found", &[], b"no location")).await;
        let response = client()
            .send(request(Method::GET, server.url("/from")))
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::FOUND);
        assert_eq!(response.redirects, 0);

        let server = redirecting("302 Found", "/to".to_string()).await;
        let mut manual = request(Method::GET, server.url("/from"));
        manual.redirects = None;
        let response = client().send(manual).await.unwrap();
        assert_eq!(response.status, StatusCode::FOUND);
        assert_eq!(server.seen().len(), 1, "manual mode followed the redirect");
    }

    // Every hop to a new address is checked before it is connected to: the
    // denied server sees nothing.
    #[tokio::test]
    async fn the_connect_check_is_asked_about_every_redirect_hop() {
        let denied = Server::start(|_| reply("200 OK", &[], b"leaked")).await;
        let origin = redirecting("302 Found", format!("http://127.0.0.1:{}/x", denied.port)).await;
        let allowed = origin.port;
        let connector = Connector::new(Resolver::System)
            .with_check(move |attempt| attempt.address.port() == allowed);
        let client = Client::new(connector, tls(&TrustStore::bundled()));
        let err = client
            .send(request(Method::GET, origin.url("/from")))
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::Denied);
        assert!(denied.seen().is_empty(), "the denied host was contacted");
    }

    use crate::decode::tests::encode;

    async fn served(coding: &'static str, body: Vec<u8>) -> Response {
        let server =
            Server::start(move |_| reply("200 OK", &[("content-encoding", coding)], &body)).await;
        client()
            .send(request(Method::GET, server.url("/")))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn every_coding_is_decoded_and_its_headers_dropped() {
        let plain = b"hello, decoded world".repeat(50);
        for (coding, encoded) in [
            ("gzip", encode("gzip", &plain)),
            ("x-gzip", encode("gzip", &plain)),
            ("br", encode("br", &plain)),
            ("deflate", encode("deflate", &plain)),
            ("zstd", encode("zstd", &plain)),
            ("GZip", encode("gzip", &plain)),
        ] {
            let response = served(coding, encoded).await;
            assert!(
                !response.headers.contains_key(header::CONTENT_ENCODING),
                "{coding}"
            );
            assert!(
                !response.headers.contains_key(header::CONTENT_LENGTH),
                "{coding}"
            );
            assert_eq!(
                response.body.bytes(usize::MAX).await.unwrap(),
                plain,
                "{coding}"
            );
        }
    }

    // `Codings::NONE`: the body is the bytes the server sent, and the
    // headers still describe them. The request asks for no coding unless it
    // named its own.
    #[tokio::test]
    async fn a_request_that_does_not_decompress_gets_the_wire_bytes() {
        let plain = b"stored compressed".repeat(40);
        let encoded = encode("gzip", &plain);
        let length = encoded.len().to_string();
        let sent = encoded.clone();
        let server =
            Server::start(move |_| reply("200 OK", &[("content-encoding", "gzip")], &sent)).await;
        let mut raw = request(Method::GET, server.url("/"));
        raw.codings = Codings::NONE;
        let response = client().send(raw).await.unwrap();
        assert_eq!(
            response.headers.get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            response.headers.get(header::CONTENT_LENGTH).unwrap(),
            length.as_str()
        );
        assert_eq!(response.body.bytes(usize::MAX).await.unwrap(), encoded);

        let mut own = request(Method::GET, server.url("/"));
        own.codings = Codings::NONE;
        own.headers = header_map(&[("accept-encoding", "gzip")]);
        let response = client().send(own).await.unwrap();
        assert_eq!(response.body.bytes(usize::MAX).await.unwrap(), encoded);

        let seen = server.seen();
        assert_eq!(seen[0].header("accept-encoding"), Some("identity"));
        assert_eq!(seen[1].header("accept-encoding"), Some("gzip"));
    }

    // Decoding something this client does not implement would be a lie; the
    // bytes and the header that describes them arrive together.
    #[tokio::test]
    async fn other_codings_pass_through_untouched() {
        for coding in ["dcz", "gzip, br", "compress", "identity"] {
            let response = served(coding, b"raw bytes".to_vec()).await;
            assert_eq!(
                response.headers.get(header::CONTENT_ENCODING).unwrap(),
                coding,
                "{coding}"
            );
            assert_eq!(response.body.bytes(usize::MAX).await.unwrap(), b"raw bytes");
        }
    }

    #[tokio::test]
    async fn bodies_with_nothing_to_decode_are_not_decoded() {
        let empty = served("gzip", Vec::new()).await;
        assert!(empty.body.bytes(usize::MAX).await.unwrap().is_empty());
        for (method, status) in [(Method::HEAD, "200 OK"), (Method::GET, "204 No Content")] {
            let server = Server::start(move |_| {
                format!("HTTP/1.1 {status}\r\ncontent-encoding: gzip\r\n\r\n").into_bytes()
            })
            .await;
            let response = client()
                .send(request(method.clone(), server.url("/")))
                .await
                .unwrap();
            assert!(
                response.body.bytes(usize::MAX).await.unwrap().is_empty(),
                "{method} {status}"
            );
        }
    }

    #[tokio::test]
    async fn a_corrupt_encoding_is_an_error_not_garbage() {
        let mut broken = encode("gzip", b"some text that will not survive");
        let middle = broken.len() / 2;
        broken[middle] ^= 0xff;
        broken.truncate(broken.len() - 4);
        let response = served("gzip", broken).await;
        assert!(response.body.bytes(usize::MAX).await.is_err());
    }

    // A highly compressible body expands a bounded piece at a time: 16 MiB of
    // zeros is a few kilobytes of gzip, and no single chunk may be the whole.
    #[tokio::test]
    async fn decoding_expands_a_bounded_chunk_at_a_time() {
        let plain = vec![0u8; 16 * 1024 * 1024];
        let encoded = encode("gzip", &plain);
        assert!(encoded.len() < 64 * 1024);
        let mut response = served("gzip", encoded).await;
        let mut total = 0;
        while let Some(chunk) = response.body.chunk().await {
            let chunk = chunk.unwrap();
            assert!(chunk.len() <= 64 * 1024, "a {} byte chunk", chunk.len());
            total += chunk.len();
        }
        assert_eq!(total, plain.len());
    }

    /// The limit a request sets on its decoded body, over the wire.
    #[tokio::test]
    async fn a_decompression_bomb_from_a_server_hits_the_requests_limit() {
        let zeros = vec![0u8; 32 << 20];
        for coding in ["gzip", "deflate", "br", "zstd"] {
            let bomb = encode(coding, &zeros);
            let server =
                Server::start(move |_| reply("200 OK", &[("content-encoding", coding)], &bomb))
                    .await;
            let mut get = request(Method::GET, server.url("/"));
            get.max_decoded = 1 << 20;
            let response = client().send(get).await.unwrap();
            let error = response.body.bytes(usize::MAX).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Limit, "{coding}: {error}");
        }
    }

    #[tokio::test]
    async fn only_the_codings_asked_for_are_offered_and_decoded() {
        let coded = encode("br", b"text");
        let sent = coded.clone();
        let server =
            Server::start(move |_| reply("200 OK", &[("content-encoding", "br")], &sent)).await;
        let mut get = request(Method::GET, server.url("/"));
        get.codings = Codings {
            brotli: false,
            ..Codings::ALL
        };
        let response = client().send(get).await.unwrap();
        assert_eq!(response.headers.get("content-encoding").unwrap(), "br");
        assert_eq!(response.body.bytes(100).await.unwrap(), coded);
        assert_eq!(
            server.seen()[0].header("accept-encoding"),
            Some("gzip, deflate, zstd")
        );
    }

    #[tokio::test]
    async fn the_client_sends_its_defaults_unless_told_otherwise() {
        let server = Server::start(|_| reply("200 OK", &[], b"")).await;
        client()
            .send(request(Method::GET, server.url("/")))
            .await
            .unwrap();
        let mut custom = request(Method::GET, server.url("/"));
        custom.headers = header_map(&[("user-agent", "mine/1"), ("accept-encoding", "identity")]);
        client().send(custom).await.unwrap();
        let mut ranged = request(Method::GET, server.url("/"));
        ranged.headers = header_map(&[("range", "bytes=0-9")]);
        client().send(ranged).await.unwrap();

        let seen = server.seen();
        assert_eq!(seen[0].header("user-agent"), None, "that is the caller's");
        assert_eq!(
            seen[0].header("accept-encoding"),
            Some("gzip, deflate, br, zstd")
        );
        assert_eq!(seen[0].header("te"), Some("trailers"));
        assert_eq!(seen[1].header("user-agent"), Some("mine/1"));
        assert_eq!(seen[1].header("accept-encoding"), Some("identity"));
        assert_eq!(
            seen[2].header("accept-encoding"),
            Some("identity"),
            "a range must ask for the identity coding, not leave it open"
        );
    }

    #[tokio::test]
    async fn trailers_arrive_after_the_body() {
        let server = Server::start(|_| {
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: grpc-status\r\n\r\n\
              2\r\nok\r\n0\r\ngrpc-status: 0\r\n\r\n"
                .to_vec()
        })
        .await;
        let mut response = client()
            .send(request(Method::GET, server.url("/")))
            .await
            .unwrap();
        let trailers = response.body.trailers();
        assert_eq!(response.body.bytes(100).await.unwrap(), b"ok");
        assert_eq!(trailers.await, header_map(&[("grpc-status", "0")]));
        // None, or a body dropped unread: empty rather than never.
        let server = Server::start(|_| reply("200 OK", &[], b"ok")).await;
        let mut response = client()
            .send(request(Method::GET, server.url("/")))
            .await
            .unwrap();
        let trailers = response.body.trailers();
        drop(response);
        assert!(trailers.await.is_empty());
    }

    // A pooled connection is reused for the same origin, and only for it.
    #[tokio::test]
    async fn connections_are_pooled_per_origin() {
        let a = Server::start(|_| reply("200 OK", &[], b"a")).await;
        let b = Server::start(|_| reply("200 OK", &[], b"b")).await;
        let client = client();
        for _ in 0..3 {
            let response = client.send(request(Method::GET, a.url("/"))).await.unwrap();
            text(response).await;
        }
        let response = client.send(request(Method::GET, b.url("/"))).await.unwrap();
        text(response).await;
        assert_eq!(
            a.connections.load(Ordering::SeqCst),
            1,
            "three requests, one connection"
        );
        assert_eq!(b.connections.load(Ordering::SeqCst), 1);
        assert_eq!(a.seen().len(), 3);
    }

    // A server that accepts the TCP connection and never answers the TLS
    // handshake is the case the connect deadline exists for.
    #[tokio::test]
    async fn a_handshake_that_never_finishes_times_out() {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let client = client().with_limits(Limits {
            connect: Duration::from_millis(200),
            ..Limits::default()
        });
        let url = target("https", "localhost", port, "/");
        let started = std::time::Instant::now();
        let err = client.send(request(Method::GET, url)).await.err().unwrap();
        assert_eq!(err.kind(), ErrorKind::Connect, "{err}");
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::TimedOut), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The two deadlines that are off by default: for the head, and for each
    /// wait on the body.
    #[tokio::test]
    async fn a_server_that_goes_quiet_meets_the_callers_deadlines() {
        let quiet = Limits {
            head: Some(Duration::from_millis(200)),
            body: Some(Duration::from_millis(200)),
            ..Limits::default()
        };
        let client = client().with_limits(quiet);
        let silent = Server::start(|_| Vec::new()).await;
        let error = client
            .send(request(Method::GET, silent.url("/")))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
        assert_eq!(error.io_kind(), Some(std::io::ErrorKind::TimedOut));

        let half =
            Server::start(|_| b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhalf".to_vec()).await;
        let mut response = client
            .send(request(Method::GET, half.url("/")))
            .await
            .unwrap();
        // The time the caller takes between chunks does not count.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(response.body.chunk().await.unwrap().unwrap(), "half");
        let error = response.body.chunk().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
        assert!(response.body.chunk().await.is_none());
    }

    #[tokio::test]
    async fn a_head_past_its_limit_is_refused() {
        let server =
            Server::start(|_| reply("200 OK", &[("x-long", &"x".repeat(5000))], b"")).await;
        let mut limits = Limits::default();
        limits.h1.max_head_bytes = 4096;
        let send = client()
            .with_limits(limits)
            .send(request(Method::GET, server.url("/")))
            .await;
        assert_eq!(send.unwrap_err().kind(), ErrorKind::Limit);
    }

    #[tokio::test]
    async fn connect_failures_carry_their_kind() {
        let refused = client()
            .send(request(Method::GET, target("http", "127.0.0.1", 1, "/")))
            .await
            .err()
            .unwrap();
        assert_eq!(refused.kind(), ErrorKind::Connect, "{refused}");
        assert_eq!(
            refused.io_kind(),
            Some(std::io::ErrorKind::ConnectionRefused)
        );
        let dns = client()
            .send(request(
                Method::GET,
                target("http", "no.such.host.invalid", 80, "/"),
            ))
            .await
            .err()
            .unwrap();
        assert_eq!(dns.kind(), ErrorKind::Resolve, "{dns}");
    }

    // The query and the header fields are the program's secrets; an error is text
    // that ends up in logs.
    #[tokio::test]
    async fn an_error_never_repeats_the_url() {
        let mut get = request(
            Method::GET,
            target("http", "127.0.0.1", 1, "/path?token=s3cret"),
        );
        get.headers = header_map(&[("authorization", "Basic hunter2")]);
        let shown = format!("{get:?}");
        let text = format!("{shown} {}", client().send(get).await.err().unwrap());
        for secret in ["hunter2", "s3cret", "path", "token"] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
    }

    #[tokio::test]
    async fn bytes_refuses_a_body_over_its_limit() {
        let server = Server::start(|_| reply("200 OK", &[], &[b'x'; 2048])).await;
        let response = client()
            .send(request(Method::GET, server.url("/")))
            .await
            .unwrap();
        assert!(response.body.bytes(1024).await.is_err());
    }

    /// An origin that turns out to be HTTP/1.1 waits only for its first
    /// connect, then connects in parallel, since concurrency there *is* more
    /// connections, and is known from then on.
    #[tokio::test]
    async fn an_http1_origin_still_gets_parallel_connections() {
        let ca = Ca::new("H1 Client CA");
        let acceptor = crate::test_h2::acceptor(ca.leaf(&["localhost"]), &["http/1.1"]);
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut io = BufReader::new(acceptor.accept(tcp).await.unwrap());
                    let mut line = String::new();
                    while io.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                        if line == "\r\n" {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let answer = reply("200 OK", &[], b"GET");
                            io.get_mut().write_all(&answer).await.unwrap();
                        }
                        line.clear();
                    }
                });
            }
        });
        let client = trusting(&ca.trust());
        let sends = (0..8).map(|_| {
            client.send(request(
                Method::GET,
                target("https", "localhost", port, "/"),
            ))
        });
        for response in futures_util::future::join_all(sends).await {
            let response = response.unwrap();
            assert_eq!(response.version, Version::Http11);
            let agreed = response.tls.clone().unwrap();
            assert_eq!(agreed.alpn.as_deref(), Some("http/1.1"));
            assert_eq!(text(response).await, "GET");
        }
        assert!(
            connections.load(Ordering::SeqCst) >= 2,
            "HTTP/1.1 requests must not queue on one connection"
        );
    }

    // --- The proxy -----------------------------------------------------------

    use crate::test_pki::Ca;
    use crate::test_proxy::{self, Mode};

    /// An origin on loopback answering every request with `body`, recording
    /// each request head it received.
    async fn origin(body: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let seen = heads.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(socket);
                    let mut head = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    seen.lock().unwrap().push(head);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = reader.get_mut().write_all(response.as_bytes()).await;
                });
            }
        });
        (port, heads)
    }

    /// `client`, through the proxy at `url` except for `bypass`.
    fn via(client: Client, url: &str, bypass: &[&str], trust: &TrustStore) -> Client {
        let server = ProxyServer::parse(url).unwrap();
        let proxies = Proxies::new(Some(server.clone()), Some(server), bypass).unwrap();
        client.with_proxies(proxies, tls(trust))
    }

    fn through(port: u16, bypass: &[&str]) -> Client {
        let url = format!("http://127.0.0.1:{port}");
        via(client(), &url, bypass, &TrustStore::bundled())
    }

    async fn proxied_text(client: &Client, request: Request) -> Result<String, Error> {
        let response = client.send(request).await?;
        assert_eq!(response.status, StatusCode::OK);
        let bytes = response.body.bytes(1 << 20).await?;
        Ok(String::from_utf8(bytes).unwrap())
    }

    fn get(scheme: &str, host: &str, port: u16, path: &str) -> Request {
        request(Method::GET, target(scheme, host, port, path))
    }

    #[tokio::test]
    async fn an_http_target_is_forwarded_in_absolute_form_with_credentials() {
        let (port, origin_heads) = origin("forwarded").await;
        let proxy = test_proxy::start(Mode::Auth("Basic dTpw")).await;
        let client = via(
            client(),
            &format!("http://u:p@127.0.0.1:{}", proxy.port),
            &[],
            &TrustStore::bundled(),
        );
        let mut request = get("http", "api.test", port, "/a?b=1");
        // The program's own value is replaced, never passed on beside ours.
        request.headers = header_map(&[("proxy-authorization", "Basic forged")]);
        assert_eq!(proxied_text(&client, request).await.unwrap(), "forwarded");
        let heads = proxy.heads();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0].starts_with(&format!("GET http://api.test:{port}/a?b=1 HTTP/1.1\r\n")),
            "{}",
            heads[0]
        );
        assert!(
            heads[0].contains("proxy-authorization: Basic dTpw\r\n"),
            "{}",
            heads[0]
        );
        assert!(!heads[0].contains("forged"), "{}", heads[0]);
        assert_eq!(origin_heads.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_https_target_is_tunnelled_and_verified_inside_it() {
        let ca = Ca::new("Proxy Test CA");
        let acceptor = crate::test_h2::acceptor(ca.leaf(&["api.test"]), &["http/1.1"]);
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            let _ = tls.write_all(&reply("200 OK", &[], b"tunneled")).await;
            let _ = tls.read(&mut buf).await;
        });
        let proxy = test_proxy::start(Mode::Open).await;
        let client = via(
            trusting(&ca.trust()),
            &format!("http://127.0.0.1:{}", proxy.port),
            &[],
            &ca.trust(),
        );
        assert_eq!(
            proxied_text(&client, get("https", "api.test", port, "/"))
                .await
                .unwrap(),
            "tunneled"
        );
        let heads = proxy.heads();
        assert!(heads[0].starts_with(&format!("CONNECT api.test:{port} HTTP/1.1\r\n")));
    }

    #[tokio::test]
    async fn an_https_proxy_is_verified_against_the_trust_store() {
        let ca = Ca::new("Proxy Test CA");
        let (port, _origin_heads) = origin("over tls").await;
        let proxy = test_proxy::start_tls(Mode::Open, ca.leaf(&["localhost"])).await;
        let url = format!("https://localhost:{}", proxy.port);
        let trusted = via(client(), &url, &[], &ca.trust());
        assert_eq!(
            proxied_text(&trusted, get("http", "api.test", port, "/"))
                .await
                .unwrap(),
            "over tls"
        );
        // The same proxy, not trusted: refused at its certificate.
        let untrusted = via(client(), &url, &[], &TrustStore::bundled());
        let error = untrusted
            .send(get("http", "api.test", port, "/"))
            .await
            .expect_err("an untrusted proxy was used");
        assert_eq!(error.kind(), ErrorKind::Tls, "{error}");
    }

    #[tokio::test]
    async fn an_exception_goes_direct_and_the_proxy_sees_nothing() {
        let proxy = test_proxy::start(Mode::Open).await;
        let client = through(proxy.port, &["api.test"]);
        // Direct, `api.test` does not resolve: proof it did not go through.
        let error = client
            .send(get("http", "api.test", 9, "/"))
            .await
            .expect_err("an exception was proxied");
        assert_eq!(error.kind(), ErrorKind::Resolve, "{error}");
        assert!(proxy.heads().is_empty());
    }

    /// The connect check judges the proxy's address and, when the target is an
    /// address too, the target's: a refused one is never asked for.
    #[tokio::test]
    async fn the_check_judges_the_target_through_a_proxy() {
        let proxy = test_proxy::start(Mode::Open).await;
        let connector = Connector::new(Resolver::System)
            .with_check(|attempt| attempt.purpose == otf_http_net::Purpose::Proxy);
        let trust = TrustStore::bundled();
        let client = via(
            Client::new(connector, tls(&trust)),
            &format!("http://127.0.0.1:{}", proxy.port),
            &[],
            &trust,
        );
        for scheme in ["http", "https"] {
            let error = client
                .send(get(scheme, "192.0.2.1", 80, "/"))
                .await
                .expect_err("a denied address was fetched");
            assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
        }
        assert!(
            proxy.heads().is_empty(),
            "the proxy was asked for a denied address"
        );
    }

    #[tokio::test]
    async fn a_refused_tunnel_is_a_proxy_error() {
        let proxy = test_proxy::start(Mode::Refuse).await;
        let error = through(proxy.port, &[])
            .send(get("https", "api.test", 443, "/"))
            .await
            .expect_err("a refused tunnel succeeded");
        assert_eq!(error.kind(), ErrorKind::Proxy, "{error}");
        assert!(error.to_string().contains("403"), "{error}");
    }

    // A response the server cut short is one sentence, not a chain of wrappers.
    #[tokio::test]
    async fn a_response_cut_short_is_a_reset() {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            // Nothing at all: the connection closes before a response.
        });
        let error = client()
            .send(get("http", "127.0.0.1", port, "/"))
            .await
            .expect_err("an empty answer was a response");
        assert_eq!(error.kind(), ErrorKind::Closed, "{error}");
        assert_eq!(
            error.io_kind(),
            Some(std::io::ErrorKind::ConnectionReset),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "the connection closed before the response completed"
        );
    }
}
