//! HTTP protocol cores: HTTP/1.1, HTTP/2 and WebSocket.
//!
//! Each protocol here is a **sans-I/O** state machine: it is handed bytes and
//! hands bytes back, and owns no socket, timer or task. That is what lets one
//! implementation serve both roles — a server and
//! a client — and what lets the tests and fuzzers drive it without an async
//! runtime. Reading and writing sockets is the caller's.
//!
//! - [`fields`]: the header model every version shares, with the one validator
//!   that decides what a field name and value may contain.
//! - [`h1`]: HTTP/1.1 (RFC 9112) — request parsing, body framing, encoding.
//!   HTTP/1.1 only: an HTTP/1.0 message is refused rather than half-supported.
//! - [`h2`]: HTTP/2 (RFC 9113) — frames, the connection state machine, and
//!   the rules for a well-formed field section.
//! - [`hpack`]: HTTP/2's header compression (RFC 7541).
//! - [`ws`]: WebSocket framing (RFC 6455) and the opening handshake's rules.
//! - [`date`]: the `Date` header's IMF-fixdate form.

#![forbid(unsafe_code)]
// Every index follows a length check nearby or a search that found it, and the
// fuzz targets feed these parsers arbitrary bytes to hold that.
#![allow(clippy::indexing_slicing)]

pub mod date;
pub mod fields;
pub mod h1;
pub mod h2;
pub mod hpack;
pub mod ws;

/// The examples in this crate's README, compiled as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;
