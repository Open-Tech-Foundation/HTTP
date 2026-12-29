//! Connecting for HTTP: resolving a name, opening the TCP connection, going
//! through a proxy, and configuring TLS.
//!
//! Policy is the caller's. This crate reads no environment variable and no
//! operating-system certificate store, and keeps no process-wide setting: the
//! resolver, the check on every address, the proxy, the TLS profile and the
//! trust store are all passed in.
//!
//! - [`Connector`]: resolves and connects, asking the caller's
//!   [connect check](Connector::with_check) about every address first.
//! - [`StubResolver`]: DNS lookups from name servers the caller gives.
//! - [`Proxies`] and [`ProxyServer`]: which targets go through a proxy, and the
//!   connection or `CONNECT` tunnel to it.
//! - [`TrustStore`], [`TlsProfile`] and [`ServerTls`]: what TLS clients and
//!   servers trust, offer and present.
//!
//! Dropping any of the futures here cancels what it was doing and closes its
//! sockets.

#![forbid(unsafe_code)]

mod dns;
mod error;
mod proxy;
mod tcp_connect;
mod tls;
mod tls_facts;
mod tls_profile;
mod trust;

#[cfg(test)]
mod handshake_tests;
#[cfg(test)]
mod test_dns;
#[cfg(test)]
mod test_pki;
#[cfg(test)]
mod test_proxy;

pub use dns::{Record, RecordType, StubResolver};
pub use error::{Error, ErrorKind};
pub use proxy::{BoxWire, Proxies, ProxyServer, Wire};
pub use tcp_connect::{Attempt, Connector, Purpose, Resolver};
pub use tls::{ServerCertificate, ServerTls, ServerTlsMaterial, ServerTlsUpdate};
pub use tls_facts::{TlsFacts, tls_facts};
pub use tls_profile::TlsProfile;
pub use trust::{ClientIdentity, TrustStore};

// The versions this crate's types come from, for callers that name them.
pub use rustls;
pub use tokio_rustls;

/// The readers of outside bytes, for the fuzz targets only. Each says whether
/// the input was read as something whole.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::dns::fuzz as dns_response;
    pub use crate::proxy::fuzz as connect_answer;
}

/// The examples in this crate's README, compiled as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;
