//! HTTP server connections: HTTP/1.1 and HTTP/2 on one port, streamed bodies
//! both ways, and WebSocket upgrades.
//!
//! This crate serves connections and does not accept them: the listener, how many
//! connections there may be and which requests are allowed are the caller's. It
//! reads no environment variable and works inside the caller's tokio runtime.
//!
//! - [`Server`] serves each connection the caller hands it, under one [`Config`].
//!   Requests arrive on the caller's channel as [`Exchange`]s.
//! - [`Request`] and [`Response`] stream their bodies. A client is held back while
//!   its body is not read, and a response is pulled only as fast as it is read.
//! - [`Upgrade`] turns a request into a WebSocket; [`accept_websocket`] serves one
//!   on a port of its own.
//!
//! ```no_run
//! use otf_http_server::{Config, Connection, Response, Server};
//!
//! # async fn run() -> std::io::Result<()> {
//! let (requests, mut incoming) = tokio::sync::mpsc::channel(1024);
//! let server = Server::new(Config::default(), requests);
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
//! tokio::spawn(async move {
//!     while let Ok((stream, peer)) = listener.accept().await {
//!         let _ = stream.set_nodelay(true);
//!         let server = server.clone();
//!         tokio::spawn(async move { server.serve(stream, Connection::new(peer)).await });
//!     }
//! });
//! while let Some(exchange) = incoming.recv().await {
//!     let answer = Response::new(200).with_body("hello");
//!     // An error means the client has gone.
//!     let _ = exchange.responder.respond(answer);
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod error;
mod h1_conn;
mod h2_conn;
mod request_body;
mod server;
mod types;
mod upgraded;
mod websocket;

#[cfg(test)]
mod test_client;
// The certificates otf-http-net's own tests use.
#[cfg(test)]
#[allow(dead_code, reason = "shared with otf-http-net, which uses all of it")]
#[path = "../../otf-http-net/src/test_pki.rs"]
mod test_pki;
// What that names by `crate::`.
#[cfg(test)]
use otf_http_net::{ClientIdentity, TrustStore};

pub use error::{BoxError, Error, ErrorKind};
pub use request_body::{BodyDeadline, RequestBody};
pub use server::{Config, Server};
pub use types::{
    Body, BodyStream, Connection, Disconnected, Exchange, Headers, Request, Responder, Response,
    Trailers, Version,
};
pub use upgraded::Upgraded;
pub use websocket::{Upgrade, accept_websocket};

// The versions this crate's types come from, for callers that name them.
pub use bytes;
pub use otf_http_net as net;
pub use otf_http_proto as proto;
pub use otf_http_ws as ws;

/// The examples in this crate's README, compiled as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;
