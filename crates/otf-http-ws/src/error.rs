//! The crate's one error type (SPEC §9).

use std::io;

/// What failed. Callers match on this and map it to their own codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The peer broke RFC 6455.
    Protocol,
    /// A message, or what waits to be sent, passed its limit.
    Limit,
    /// The connection has ended.
    Closed,
    /// The message cannot be sent: a close code or reason no peer may get.
    Request,
}

/// Why an operation on a connection failed.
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

    /// A connection that failed under a message.
    pub(crate) fn broken(e: &io::Error) -> Self {
        Error {
            kind: ErrorKind::Closed,
            message: format!("the connection failed: {e}"),
            io: Some(e.kind()),
        }
    }

    /// A connection that has ended.
    pub(crate) fn closed() -> Self {
        Error {
            kind: ErrorKind::Closed,
            message: "the WebSocket is closed".to_string(),
            io: Some(io::ErrorKind::ConnectionReset),
        }
    }

    /// What failed.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The operating system's reason, when there was one, or the one that fits
    /// best.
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
