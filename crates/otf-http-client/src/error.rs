//! The crate's one error type (SPEC §9).

use std::io;
use std::sync::Arc;

/// Any error, as a request body's stream reports one.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What failed. Callers match on this and map it to their own codes.
///
/// There is no kind for a cancelled operation: dropping a future or a body
/// cancels it, and nothing is left to report to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A name could not be resolved, or has no addresses. One that does not
    /// exist has the [`io_kind`](Error::io_kind) `NotFound`.
    Resolve,
    /// No connection: refused, unreachable, timed out. The
    /// [`io_kind`](Error::io_kind) says which.
    Connect,
    /// The connect check or the redirect check said no.
    Denied,
    /// The TLS handshake failed: a certificate that is not trusted, a name it
    /// does not cover, no protocol in common.
    Tls,
    /// The proxy refused the tunnel or closed the connection.
    Proxy,
    /// The peer sent something malformed.
    Protocol,
    /// The connection ended, or the server gave the request up, before the
    /// response was complete.
    Closed,
    /// One of the caller's [limits](crate::Limits) was passed.
    Limit,
    /// More redirects than the request allows.
    TooManyRedirects,
    /// The request cannot be sent: a target or a field that is not one, or a
    /// body that failed or would have to be sent twice.
    Request,
}

/// Why an operation failed. The message says what and where, and never holds a
/// path, a query or a credential.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    io: Option<io::ErrorKind>,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
            io: None,
            source: None,
        }
    }

    pub(crate) fn with_io(mut self, io: io::ErrorKind) -> Self {
        self.io = Some(io);
        self
    }

    /// A connection that failed while a request was on it.
    pub(crate) fn broken(e: &io::Error) -> Self {
        Error::new(ErrorKind::Closed, format!("the connection failed: {e}")).with_io(e.kind())
    }

    /// A connection that ended while a request was on it.
    pub(crate) fn closed(message: &str) -> Self {
        Error::new(ErrorKind::Closed, message).with_io(io::ErrorKind::ConnectionReset)
    }

    /// A request body whose stream failed.
    pub(crate) fn upload(e: BoxError) -> Self {
        let mut error = Error::new(ErrorKind::Request, format!("the request body failed: {e}"));
        error.source = Some(Arc::from(e));
        error
    }

    /// What failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The operating system's reason, when there was one, or the one that fits
    /// best: `ConnectionRefused`, `ConnectionReset`, `TimedOut`, and `NotFound`
    /// for a name that does not exist.
    #[must_use]
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        self.io
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The source is the error a request body's stream gave.
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<otf_http_net::Error> for Error {
    fn from(e: otf_http_net::Error) -> Self {
        use otf_http_net::ErrorKind as Net;
        let kind = match e.kind() {
            Net::Resolve => ErrorKind::Resolve,
            Net::Denied => ErrorKind::Denied,
            Net::Tls => ErrorKind::Tls,
            Net::Proxy => ErrorKind::Proxy,
            Net::Protocol => ErrorKind::Protocol,
            Net::Limit => ErrorKind::Limit,
            _ => ErrorKind::Connect,
        };
        Error {
            kind,
            message: e.to_string(),
            io: e.io_kind(),
            source: None,
        }
    }
}
