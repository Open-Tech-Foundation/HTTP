//! An HTTP client: connection pools, HTTP/1.1 and HTTP/2, redirects,
//! decompression, and WebSocket.
//!
//! Policy is the caller's. This crate parses no URL, adds no `User-Agent`,
//! follows no redirect it was not told to, and has no setting outside a
//! [`Client`]: how to connect, what TLS trusts, which proxies to use, which
//! redirects to follow and every [limit](Limits) are passed in.
//!
//! - [`Client`] sends a [`Request`] to a [`Target`] and returns a [`Response`]
//!   once its head arrives; the body is a stream.
//! - [`Redirect`] is what the caller's redirect check is asked about, and
//!   [`Decision`] is its answer.
//! - [`Client::websocket`] opens a [`WebSocket`](ws::WebSocket).
//!
//! Dropping any of the futures and bodies here cancels what it was doing. A
//! client works inside the caller's tokio runtime and never builds one.
//!
//! ```no_run
//! use otf_http_client::{Client, Method, Request, Target};
//! use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};
//!
//! # async fn page() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
//! let tls = TrustStore::bundled().client_config(TlsProfile::Default, &[])?;
//! let client = Client::new(Connector::new(Resolver::System), tls);
//! let target = Target::new("https", "example.com", None, "/")?;
//! let response = client.send(Request::new(Method::GET, target)).await?;
//! Ok(response.body.bytes(1 << 20).await?)
//! # }
//! ```

#![forbid(unsafe_code)]

mod client;
mod conn;
mod decode;
mod error;
mod h1;
mod h2;
mod select;
mod target;
mod types;
mod websocket;

#[cfg(test)]
mod test_h2;
// The certificates and the proxy otf-http-net's own tests use.
#[cfg(test)]
#[allow(dead_code, reason = "shared with otf-http-net, which uses all of it")]
#[path = "../../otf-http-net/src/test_pki.rs"]
mod test_pki;
#[cfg(test)]
#[allow(dead_code, reason = "shared with otf-http-net, which uses all of it")]
#[path = "../../otf-http-net/src/test_proxy.rs"]
mod test_proxy;
// What those two name by `crate::`.
#[cfg(test)]
use otf_http_net::{ClientIdentity, TrustStore};

pub use client::{
    Body, BodyStream, Client, Decision, Limits, MAX_REDIRECTS, Redirect, RedirectCheck, Request,
    Response, ResponseBody, Trailers,
};
pub use decode::{Codings, MAX_DECODED};
pub use error::{BoxError, Error, ErrorKind};
pub use target::Target;
pub use types::{
    HeaderMap, HeaderName, HeaderValue, InvalidHttp, Method, StatusCode, Version, header,
};
pub use websocket::{OpenWebSocket, WebSocketRequest, open_websocket};

// The versions this crate's types come from, for callers that name them.
pub use bytes;
pub use otf_http_net as net;
pub use otf_http_proto as proto;
pub use otf_http_ws as ws;

/// The readers of outside bytes, for the fuzz targets only.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::decode::fuzz as decode;
}

/// The examples in this crate's README, compiled as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;

/// And the one in the repository's README.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
pub struct RepositoryReadme;
