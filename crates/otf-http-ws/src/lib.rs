//! One WebSocket connection (RFC 6455) after its opening handshake, for either
//! side, on any tokio stream.
//!
//! - [`WebSocket`] is the connection, used by one task or
//!   [split](WebSocket::split) between a sender and a receiver.
//! - [`Message`] is one message. Clones share its payload, for sending it on many
//!   connections.
//! - [`accept_key`] and [`new_key`] are the two values a handshake proves itself
//!   with. The handshake itself belongs to whoever speaks HTTP:
//!   `otf-http-client` and `otf-http-server`.
//!
//! The limits on a frame and on a message are the caller's, and so is the bound
//! on what waits for a peer that does not read. A connection works inside the
//! caller's tokio runtime and never builds one.

#![forbid(unsafe_code)]

mod conn;
mod error;
mod key;
mod text;

pub use conn::{
    MAX_BUFFERED, Message, Sent, TRY_AGAIN_LATER, WebSocket, WebSocketReceiver, WebSocketSender,
};
pub use error::{Error, ErrorKind};
pub use key::{accept_key, new_key};
pub use otf_http_proto::ws::{Limits, Role};
pub use text::Text;

/// The examples in this crate's README, compiled as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;
