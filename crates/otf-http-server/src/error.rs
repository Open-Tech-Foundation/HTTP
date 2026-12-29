//! The crate's one error type (SPEC §9).

use std::io;

/// Any error, as a response body's stream reports one.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What failed. Callers match on this and map it to their own codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The TLS handshake failed.
    Tls,
    /// The client sent something malformed.
    Protocol,
    /// One of the caller's [limits](crate::Config) was passed. A deadline has
    /// the [`io_kind`](Error::io_kind) `TimedOut`.
    Limit,
    /// The connection ended before what was asked of it was done.
    Closed,
}

/// Why a connection or a request body failed. The message says what, and never
/// holds a path, a query or a credential.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    io: Option<io::ErrorKind>,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
            io: None,
        }
    }

    pub(crate) fn protocol(e: impl std::fmt::Display) -> Self {
        Error::new(ErrorKind::Protocol, e.to_string())
    }

    /// A deadline that passed.
    pub(crate) fn late(message: impl Into<String>) -> Self {
        let mut error = Error::new(ErrorKind::Limit, message);
        error.io = Some(io::ErrorKind::TimedOut);
        error
    }

    /// A connection that failed.
    pub(crate) fn broken(e: &io::Error) -> Self {
        let mut error = Error::closed(format!("the connection failed: {e}"));
        error.io = Some(e.kind());
        error
    }

    /// A connection or stream that ended too soon.
    pub(crate) fn closed(message: impl Into<String>) -> Self {
        let mut error = Error::new(ErrorKind::Closed, message);
        error.io = Some(io::ErrorKind::ConnectionReset);
        error
    }

    /// What failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The operating system's reason, when there was one, or the one that fits
    /// best: `ConnectionReset`, or `TimedOut`.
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

impl std::error::Error for Error {}
