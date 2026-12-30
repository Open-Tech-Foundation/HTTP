//! Serving one connection: its TLS handshake, which protocol it speaks, and the
//! limits it is held to.
//!
//! The version is the client's choice, not the listener's, so an HTTP/1.1 client
//! and an HTTP/2 one are both answered on the same port by the same application.
//! Over TLS the choice is ALPN; on a cleartext connection it is the HTTP/2
//! connection preface, which is prior-knowledge h2c.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use otf_http_net::{ServerTls, tls_facts};
use otf_http_proto::h1;
use otf_http_proto::h2;
use otf_http_proto::h2::frame::PREFACE;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, watch};

use crate::{BodyDeadline, Connection, Error, ErrorKind, Exchange};

/// What every connection of a [`Server`] is held to. A deadline that is `None`
/// never passes.
#[derive(Debug, Clone)]
pub struct Config {
    /// How long the TLS handshake may take, and then the wait for the first byte
    /// of a connection whose protocol that byte decides. 10 s by default.
    pub handshake: Option<Duration>,
    /// How long a request head may take to arrive over HTTP/1.1, counted from
    /// when the connection starts waiting for it: an idle connection is closed
    /// by the same deadline. 30 s by default.
    pub head: Option<Duration>,
    /// How long an HTTP/2 connection may be quiet before it is sent a PING, and
    /// then how long it may stay quiet before it is closed. 20 s by default.
    pub keep_alive: Option<Duration>,
    /// How slowly a request body may arrive.
    pub body: Option<BodyDeadline>,
    /// The most bytes a request body may have. One that says it has more is
    /// answered 413; one that turns out to fails as it is read. None by default:
    /// bodies are streams.
    pub max_body: Option<u64>,
    /// Limits on an HTTP/1.1 request head: 408 KiB and 100 fields by default.
    pub http1: h1::Limits,
    /// Limits on an HTTP/2 connection: 256 streams at once and 16 KiB of header
    /// fields per request by default.
    pub http2: h2::conn::Config,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            handshake: Some(Duration::from_secs(10)),
            head: Some(Duration::from_secs(30)),
            keep_alive: Some(Duration::from_secs(20)),
            body: Some(BodyDeadline::default()),
            max_body: None,
            http1: h1::Limits {
                max_head_bytes: 8192 + 4096 * 100,
                max_fields: 100,
                ..h1::Limits::default()
            },
            http2: h2::conn::Config {
                max_header_list_size: 16 * 1024,
                // Explicit rather than inherited: a client can open streams far
                // faster than an application answers them, and each one open
                // holds a queued request.
                max_concurrent_streams: 256,
                ..h2::conn::Config::default()
            },
        }
    }
}

/// Serves connections under one [`Config`], handing their requests to one
/// channel. Cheap to clone: every clone is the same server.
///
/// A connection waits while the channel is full. Once its receiver is dropped,
/// requests are answered 503.
#[derive(Debug, Clone)]
pub struct Server {
    config: Arc<Config>,
    requests: mpsc::Sender<Exchange>,
    draining: Arc<watch::Sender<bool>>,
}

/// What a connection needs from the server it belongs to.
pub(crate) struct Context {
    pub(crate) config: Arc<Config>,
    pub(crate) requests: mpsc::Sender<Exchange>,
    pub(crate) connection: Arc<Connection>,
    /// Level-triggered: a connection accepted a moment before the signal cannot
    /// miss it.
    pub(crate) draining: watch::Receiver<bool>,
}

impl Context {
    pub(crate) fn is_draining(&self) -> bool {
        *self.draining.borrow()
    }
}

impl Server {
    /// A server handing its requests to `requests`. Room in that channel lets
    /// many connections have a request waiting.
    #[must_use]
    pub fn new(config: Config, requests: mpsc::Sender<Exchange>) -> Self {
        Server {
            config: Arc::new(config),
            requests,
            draining: Arc::new(watch::Sender::new(false)),
        }
    }

    /// Ends every connection as soon as what is in flight on it is answered, and
    /// idle ones at once. The caller stops accepting first; each
    /// [`serve`](Self::serve) then resolves when its connection has closed.
    pub fn drain(&self) {
        self.draining.send_replace(true);
    }

    /// Serves `io` until it ends: a cleartext connection, or one whose TLS
    /// handshake the caller has done. `connection` says who is at the other end;
    /// with an ALPN protocol in its TLS facts, that decides the version.
    ///
    /// Dropping this closes the connection.
    ///
    /// # Errors
    /// Why the connection ended, when it did not end as one should. The client
    /// has been answered where it could be; this is for the caller's log.
    pub async fn serve<S>(&self, io: S, connection: Connection) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut io = io;
        let mut ctx = Context {
            config: self.config.clone(),
            requests: self.requests.clone(),
            draining: self.draining.subscribe(),
            connection: Arc::new(connection),
        };
        let tls = ctx.connection.tls.clone();
        let (http2, read) = match tls.as_ref().and_then(|tls| tls.alpn.as_deref()) {
            Some("h2") => (true, Vec::new()),
            Some(_) => (false, Vec::new()),
            None => {
                // This read needs its own deadline: it happens before any
                // protocol's, and a client that connects and says nothing would
                // otherwise hold the connection.
                //
                // And it ends with a drain: a connection that has said nothing
                // is idle, and is closed now as an idle keep-alive one is.
                let detected = async {
                    if ctx.is_draining() {
                        return None;
                    }
                    let mut detected = pin!(detect_http2(&mut io));
                    let mut drain = pin!(ctx.draining.changed());
                    std::future::poll_fn(|cx| {
                        if let Poll::Ready(found) = detected.as_mut().poll(cx) {
                            return Poll::Ready(Some(found));
                        }
                        drain.as_mut().poll(cx).map(|_| None)
                    })
                    .await
                };
                match within(self.config.handshake, detected, "the first byte").await? {
                    Some(Ok(Some(found))) => found,
                    // Closed, or drained, before saying anything.
                    Some(Ok(None)) | None => return Ok(()),
                    Some(Err(e)) => return Err(Error::broken(&e)),
                }
            }
        };
        if http2 {
            crate::h2_conn::serve(io, read, ctx).await
        } else {
            crate::h1_conn::serve(io, read, ctx).await
        }
    }

    /// Does the TLS handshake on `io` under `tls`'s current configuration, then
    /// serves it. `peer` is the client's address.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`] when the handshake fails, which on a public port is an
    /// ordinary event; otherwise as [`serve`](Self::serve).
    pub async fn serve_tls<S>(&self, io: S, peer: SocketAddr, tls: &ServerTls) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // A handshake that never finishes holds as much as one that never
        // starts, and rustls waits for the client indefinitely.
        let handshake = tls.acceptor().accept(io);
        let stream = within(self.config.handshake, handshake, "the TLS handshake")
            .await?
            .map_err(|e| Error::new(ErrorKind::Tls, format!("the TLS handshake failed: {e}")))?;
        let (_, session) = stream.get_ref();
        let connection = Connection {
            peer,
            tls: tls_facts(session).map(Arc::new),
            server_name: session.server_name().map(str::to_owned),
            peer_certificates: session
                .peer_certificates()
                .map(<[_]>::to_vec)
                .unwrap_or_default(),
        };
        self.serve(stream, connection).await
    }
}

/// `future`, unless `limit` passes first.
async fn within<F: Future>(
    limit: Option<Duration>,
    future: F,
    what: &str,
) -> Result<F::Output, Error> {
    match limit {
        None => Ok(future.await),
        Some(limit) => tokio::time::timeout(limit, future)
            .await
            .map_err(|_| Error::late(format!("{what} did not come within {limit:?}"))),
    }
}

/// Reads until the start of the stream decides the protocol: the HTTP/2 preface
/// (RFC 9113 §3.4) or anything else. Returns the bytes read, which belong to
/// whichever protocol is chosen, or `None` for a stream that ended without any.
/// Reads no more than it must, so an HTTP/1.1 request is never delayed waiting
/// for 24 bytes it may not have.
async fn detect_http2<S: AsyncRead + Unpin>(
    io: &mut S,
) -> std::io::Result<Option<(bool, Vec<u8>)>> {
    let mut read = Vec::with_capacity(8192);
    loop {
        if io.read_buf(&mut read).await? == 0 {
            // A preface cut short is nothing to answer.
            return Ok(None);
        }
        if read.starts_with(PREFACE) {
            return Ok(Some((true, read)));
        }
        if !PREFACE.starts_with(&read) {
            return Ok(Some((false, read)));
        }
    }
}

#[cfg(test)]
mod tests;
