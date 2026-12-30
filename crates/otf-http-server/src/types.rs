//! What a connection hands the application, and what it takes back.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use otf_http_net::TlsFacts;
use otf_http_net::rustls::pki_types::CertificateDer;
use otf_http_proto::fields::Field;
use tokio::sync::oneshot;

use crate::{BoxError, Error, RequestBody, Upgrade};

/// One request and the ways to answer it. Its parts can go separate ways: each
/// works without the others.
#[derive(Debug)]
pub struct Exchange {
    /// The request.
    pub request: Request,
    /// Where its answer goes.
    pub responder: Responder,
    /// Whether the client is still there.
    pub disconnected: Disconnected,
    /// Set when the request is a WebSocket handshake that can be accepted.
    pub upgrade: Option<Upgrade>,
}

/// The HTTP version a request came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    /// HTTP/1.1.
    Http11,
    /// HTTP/2.
    Http2,
}

/// A request. Its target is as the client sent it, checked but not resolved: a
/// path may hold dot segments, which a URL parser would remove.
#[derive(Debug)]
pub struct Request {
    /// The method: a token, case-sensitive.
    pub method: String,
    /// The host and optional port the request names, or `None` when it names
    /// none. Never anything but a host and a port.
    pub authority: Option<Arc<str>>,
    /// The path and query. Always starts with `/`.
    pub path: String,
    /// The version it came over.
    pub version: Version,
    /// The header fields.
    pub headers: Headers,
    /// The body, as it arrives.
    pub body: RequestBody,
    /// The connection it came on, the same for all its requests.
    pub connection: Arc<Connection>,
}

/// Who is at the other end of a connection.
#[derive(Debug, Clone)]
pub struct Connection {
    /// The client's address, as the caller gave it.
    pub peer: SocketAddr,
    /// What the TLS handshake agreed; `None` over cleartext.
    pub tls: Option<Arc<TlsFacts>>,
    /// The server name the client asked for (SNI).
    pub server_name: Option<String>,
    /// The client's verified certificate chain, leaf first. Empty when the
    /// server asks for none.
    pub peer_certificates: Vec<CertificateDer<'static>>,
}

impl Connection {
    /// A cleartext connection from `peer`.
    #[must_use]
    pub fn new(peer: SocketAddr) -> Self {
        Connection {
            peer,
            tls: None,
            server_name: None,
            peer_certificates: Vec::new(),
        }
    }
}

/// A request's header fields, in the order they came. Kept as the connection
/// read them, so fields nobody looks at cost nothing.
#[derive(Clone)]
pub struct Headers(Repr);

#[derive(Clone)]
enum Repr {
    /// HTTP/1.1: a copy of the head, and where each field is in it.
    Head { bytes: Vec<u8>, fields: Vec<Field> },
    /// HTTP/2: what HPACK decoded.
    Pairs(Vec<(Vec<u8>, Vec<u8>)>),
}

impl Headers {
    pub(crate) fn from_head(bytes: Vec<u8>, fields: Vec<Field>) -> Self {
        Headers(Repr::Head { bytes, fields })
    }

    pub(crate) fn from_pairs(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Headers(Repr::Pairs(pairs))
    }

    /// Each field's name and value. A name is a token, in the case it came in
    /// (HTTP/2's are lowercase). A value may hold bytes past ASCII.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let (head, pairs) = match &self.0 {
            Repr::Head { bytes, fields } => (Some((bytes, fields)), None),
            Repr::Pairs(pairs) => (None, Some(pairs)),
        };
        let head = head.into_iter().flat_map(|(bytes, fields)| {
            fields.iter().map(|f| (f.name.of(bytes), f.value.of(bytes)))
        });
        let pairs = pairs
            .into_iter()
            .flatten()
            .map(|(n, v)| (n.as_slice(), v.as_slice()));
        // The parsers let no other name through.
        head.chain(pairs)
            .map(|(n, v)| (std::str::from_utf8(n).unwrap_or_default(), v))
    }

    /// The first value of `name`, in any case.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// How many fields there are.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            Repr::Head { fields, .. } => fields.len(),
            Repr::Pairs(pairs) => pairs.len(),
        }
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The names only: a value may be a credential.
impl std::fmt::Debug for Headers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter().map(|(n, _)| n)).finish()
    }
}

/// A streamed response body. An error ends the response where it is, so that a
/// client sees it cut short and never as a whole one.
pub type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, BoxError>> + Send>>;

/// The fields after a body, once it is out.
pub type Trailers = Pin<Box<dyn Future<Output = Vec<(String, Vec<u8>)>> + Send>>;

/// What a response carries.
#[derive(Default)]
pub enum Body {
    /// No body.
    #[default]
    Empty,
    /// A whole body: sent with its length.
    Bytes(Bytes),
    /// A streamed body: pulled only as fast as the client reads.
    Stream(BodyStream),
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Body::Bytes(bytes.into())
    }
}

impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Body::Bytes(Bytes::from_static(text.as_bytes()))
    }
}

impl From<String> for Body {
    fn from(text: String) -> Self {
        Body::Bytes(text.into())
    }
}

/// A response. The connection writes the body's framing and `Date` itself, and
/// a `Content-Length` or `Transfer-Encoding` among the fields is dropped; only
/// the answer to a `HEAD` keeps its `Content-Length`.
pub struct Response {
    /// The status, from 200 to 999, or 101 from [`Upgrade::response`]. Any
    /// other is answered 500.
    pub status: u16,
    /// The header fields. One that is not valid makes the answer a 500.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Body,
    /// What follows the body. HTTP/1.1 sends such a response chunked.
    pub trailers: Option<Trailers>,
}

impl Response {
    /// A response with `status`, no fields and no body.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Response {
            status,
            headers: Vec::new(),
            body: Body::Empty,
            trailers: None,
        }
    }

    /// This response with one more field.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// This response with `body`.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Body>) -> Self {
        self.body = body.into();
        self
    }
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Where a request's answer goes. Dropped unused, the request is answered 500.
#[derive(Debug)]
pub struct Responder(pub(crate) oneshot::Sender<Response>);

impl Responder {
    /// Hands `response` to the connection, which writes it.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`](crate::ErrorKind::Closed) when the client is gone.
    pub fn respond(self, response: Response) -> Result<(), Error> {
        self.0
            .send(response)
            .map_err(|_| Error::closed("the client went away before its answer"))
    }
}

/// Resolves to `true` when the client goes away before the request is answered,
/// and to `false` once it is.
#[derive(Debug)]
pub struct Disconnected(pub(crate) oneshot::Receiver<()>);

impl Future for Disconnected {
    type Output = bool;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
        // The connection sends once it has the answer, and drops its half when
        // the client is gone.
        Pin::new(&mut self.0).poll(cx).map(|told| told.is_err())
    }
}
