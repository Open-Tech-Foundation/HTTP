//! The crate's one error type (SPEC §9).

use std::io;

/// What failed. Callers match on this and map it to their own codes.
///
/// There is no kind for a cancelled operation here: every operation in this
/// crate is a future, and dropping it cancels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A name could not be resolved, or has no addresses. One that does not
    /// exist has the [`io_kind`](Error::io_kind) `NotFound`.
    Resolve,
    /// No connection: refused, unreachable, timed out. The
    /// [`io_kind`](Error::io_kind) says which.
    Connect,
    /// The connect check said no.
    Denied,
    /// A certificate, key, revocation list or handshake was not usable.
    Tls,
    /// The proxy refused the tunnel or closed the connection, or its URL or
    /// bypass list is not usable.
    Proxy,
    /// The peer sent something malformed.
    Protocol,
    /// The peer sent more than a limit allows.
    Limit,
}

/// Why an operation failed. The message says what and where, and never holds a
/// credential.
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

    pub(crate) fn with_io(mut self, io: io::ErrorKind) -> Self {
        self.io = Some(io);
        self
    }

    /// This error with what it happened to in front.
    pub(crate) fn context(mut self, what: impl std::fmt::Display) -> Self {
        self.message = format!("{what}: {}", self.message);
        self
    }

    pub(crate) fn tls(e: impl ToString) -> Self {
        Error::new(ErrorKind::Tls, e.to_string())
    }

    /// What failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The operating system's reason, when there was one: `ConnectionRefused`,
    /// `TimedOut`, and `NotFound` for a name that does not exist.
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
