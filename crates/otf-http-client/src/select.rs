//! Which connection a request goes on: the pool, what it knows of each origin,
//! and [`send`], which picks a free HTTP/2 stream, an idle HTTP/1.1 connection
//! or a new connection and hands the request to that protocol's transport
//! ([`crate::h1`], [`crate::h2`]). Also the shape a transport hands back: an
//! [`Answer`] whose body is a stream of [`Frame`]s.
//!
//! The protocol is the server's choice, by ALPN, and the pool remembers it per
//! origin. A request to an origin that is HTTP/2, or not yet known, waits for a
//! connect already in flight to it rather than starting its own, and shares
//! that connection if it negotiated `h2`; only an origin known to be HTTP/1.1,
//! where concurrency *is* more connections, connects in parallel at once. An
//! HTTP/2 connection is used while it has a stream free under the server's
//! `SETTINGS_MAX_CONCURRENT_STREAMS`; when every one is full, the next request
//! opens another.
//!
//! What [`Client`](crate::Client) decides (redirects, decoding, the headers it
//! adds) stays there; this module only carries one request to one origin and
//! brings its response back.
//!
//! A request is sent again once, on a fresh connection, only when that is
//! known to be safe: on HTTP/2 when the server did not process it (RFC 9113
//! §8.7), and on a reused HTTP/1.1 connection that closed before any of the
//! response arrived when its body can be sent again and its method is
//! idempotent (RFC 9110 §9.2.2). The server may have read the request before
//! it closed, and a `POST` sent twice is two `POST`s.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use otf_http_net::TlsFacts;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::client::{Body, Limits};
use crate::conn::Conn;
use crate::h1::exchange_h1;
use crate::h2::{H2Conn, Reservation};
use crate::target::Origin;
use crate::{Error, ErrorKind, HeaderMap, Method, StatusCode, Version};

/// A response body, whichever version carried it.
pub(crate) type ResponseStream = Pin<Box<dyn Stream<Item = Result<Frame, Error>> + Send>>;

/// One piece of a response body: data, or the trailer section that ends it.
pub(crate) enum Frame {
    Data(Bytes),
    Trailers(HeaderMap),
}

/// A response as a transport hands it to the client's policy: the head, and
/// the body still to come.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) version: Version,
    pub(crate) headers: HeaderMap,
    pub(crate) body: ResponseStream,
    /// What the connection's TLS handshake agreed.
    pub(crate) tls: Option<Arc<TlsFacts>>,
}

struct Idle {
    conn: Conn,
    since: Instant,
}

/// What an origin's server chose, once a connection to it has said.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Learned {
    H1,
    H2,
}

#[derive(Default)]
struct PoolInner {
    h1: HashMap<Origin, Vec<Idle>>,
    h2: HashMap<Origin, Vec<H2Conn>>,
    learned: HashMap<Origin, Learned>,
    /// A connect in flight per origin: its id, and a watch that ends when it
    /// does. Requests that would share its outcome wait on it.
    connecting: HashMap<Origin, (u64, watch::Receiver<()>)>,
    next_ticket: u64,
    /// Whether [`sweep`] is running.
    sweeping: bool,
}

/// What a request that needs a new connection does.
enum Connect {
    /// Connect; the ticket tells others waiting on this origin when it ends.
    Go(Ticket),
    /// Wait for the connect in flight, then look again.
    Wait(watch::Receiver<()>),
}

/// The right to connect to an origin others may be waiting on. Dropped —
/// connected, failed or abandoned — it wakes them.
struct Ticket {
    pool: Pool,
    origin: Origin,
    id: u64,
    _done: Option<watch::Sender<()>>,
}

impl Ticket {
    fn learned(&self, protocol: Learned) {
        let mut inner = lock(&self.pool.inner);
        inner.learned.insert(self.origin.clone(), protocol);
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut inner = lock(&self.pool.inner);
        if inner
            .connecting
            .get(&self.origin)
            .is_some_and(|(id, _)| *id == self.id)
        {
            inner.connecting.remove(&self.origin);
        }
    }
}

/// The pool, shared by every clone of a client.
#[derive(Clone)]
pub(crate) struct Pool {
    inner: Arc<Mutex<PoolInner>>,
    pub(crate) limits: Arc<Limits>,
}

/// A panic elsewhere cannot leave the maps half changed, so a poisoned lock is
/// still good.
fn lock(inner: &Mutex<PoolInner>) -> MutexGuard<'_, PoolInner> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

/// Closes idle connections as they come of age, until none is left; the next
/// one pooled starts it again. It does not keep the pool alive.
async fn sweep(pool: Weak<Mutex<PoolInner>>, idle: Duration) {
    loop {
        let next = {
            let Some(inner) = pool.upgrade() else { return };
            let mut inner = lock(&inner);
            for conns in inner.h1.values_mut() {
                conns.retain(|e| e.since.elapsed() < idle);
            }
            inner.h1.retain(|_, conns| !conns.is_empty());
            inner.h2.retain(|_, conns| {
                conns.retain(|c| !c.is_closed());
                !conns.is_empty()
            });
            let oldest = inner.h1.values().flatten().map(|e| e.since).min();
            let Some(oldest) = oldest else {
                inner.sweeping = false;
                return;
            };
            oldest + idle
        };
        tokio::time::sleep_until(next).await;
    }
}

impl Pool {
    pub(crate) fn new(limits: Arc<Limits>) -> Self {
        Pool {
            inner: Arc::default(),
            limits,
        }
    }

    fn take_h1(&self, origin: &Origin) -> Option<Conn> {
        let mut inner = lock(&self.inner);
        let idle = inner.h1.get_mut(origin)?;
        while let Some(mut entry) = idle.pop() {
            if entry.since.elapsed() < self.limits.idle && still_open(&mut entry.conn) {
                return Some(entry.conn);
            }
        }
        None
    }

    pub(crate) fn put_h1(&self, origin: Origin, conn: Conn) {
        let mut inner = lock(&self.inner);
        let idle = inner.h1.entry(origin).or_default();
        if idle.len() >= self.limits.idle_per_origin {
            return;
        }
        idle.push(Idle {
            conn,
            since: Instant::now(),
        });
        if !std::mem::replace(&mut inner.sweeping, true) {
            tokio::spawn(sweep(Arc::downgrade(&self.inner), self.limits.idle));
        }
    }

    /// A free stream on an HTTP/2 connection to `origin`, if one has room.
    /// Closed connections are forgotten on the way.
    fn reserve_h2(&self, origin: &Origin) -> Option<Reservation> {
        let mut inner = lock(&self.inner);
        let conns = inner.h2.get_mut(origin)?;
        conns.retain(|c| !c.is_closed());
        conns.iter().find_map(H2Conn::try_reserve)
    }

    fn put_h2(&self, origin: Origin, conn: H2Conn) {
        let mut inner = lock(&self.inner);
        inner.h2.entry(origin).or_default().push(conn);
    }

    /// Whether this request connects now or waits for a connect in flight.
    /// Only a secure origin can turn out to be HTTP/2, so only there is a
    /// connect worth sharing; and one known to be HTTP/1.1 never waits.
    fn begin_connect(&self, origin: &Origin) -> Connect {
        let mut inner = lock(&self.inner);
        let may_share = origin.secure && inner.learned.get(origin) != Some(&Learned::H1);
        if may_share && let Some((_, done)) = inner.connecting.get(origin) {
            return Connect::Wait(done.clone());
        }
        inner.next_ticket += 1;
        let id = inner.next_ticket;
        let done = if may_share {
            let (tx, rx) = watch::channel(());
            inner.connecting.insert(origin.clone(), (id, rx));
            Some(tx)
        } else {
            None
        };
        Connect::Go(Ticket {
            pool: self.clone(),
            origin: origin.clone(),
            id,
            _done: done,
        })
    }
}

/// Whether an idle connection is still usable: nothing to read and not
/// closed. Anything readable on an idle connection is either the server's
/// close or bytes nobody asked for, and either way it is not reused.
fn still_open(conn: &mut Conn) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut byte = [0u8; 1];
    let mut buf = ReadBuf::new(&mut byte);
    matches!(Pin::new(conn).poll_read(&mut cx, &mut buf), Poll::Pending)
}

/// One request on `conn`, reused or not.
pub(crate) struct Exchange<'a> {
    pub(crate) method: &'a Method,
    /// The request-target: origin form, or the absolute URL when forwarding
    /// through a proxy.
    pub(crate) target: &'a str,
    /// The `Host` value: the URL's authority.
    pub(crate) host: &'a str,
    pub(crate) headers: &'a HeaderMap,
}

/// Sends a request to `origin` on whichever connection the pool picks — a
/// free HTTP/2 stream, an idle HTTP/1.1 connection, or a new connection —
/// retrying once when that is known to be safe: on HTTP/2 when the server did
/// not process the request (RFC 9113 §8.7), on a reused HTTP/1.1 connection
/// when it closed before any response and the method is idempotent.
pub(crate) async fn send<F, Fut>(
    pool: &Pool,
    origin: &Origin,
    exchange: Exchange<'_>,
    body: Body,
    connect: F,
) -> Result<Answer, Error>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<Conn, Error>>,
{
    let limits = &*pool.limits;
    let mut body = body;
    let mut retried = false;
    loop {
        // What is sent again if this attempt may be retried.
        let replay = replay(&body);
        let outcome = if let Some(stream) = pool.reserve_h2(origin) {
            within(limits.head, stream.send(&exchange, origin.secure, body)).await
        } else if let Some(conn) = pool.take_h1(origin) {
            within(
                limits.head,
                exchange_h1(pool, origin, conn, &exchange, body),
            )
            .await
            .map_err(|f| Failure {
                retry: f.retry && idempotent(exchange.method),
                ..f
            })
        } else {
            match pool.begin_connect(origin) {
                Connect::Wait(mut done) => {
                    // Ends when the connect in flight does; then look again.
                    let _ = done.changed().await;
                    continue;
                }
                Connect::Go(ticket) => {
                    let conn = connect().await?;
                    if conn.is_h2() {
                        let h2 = H2Conn::start(conn, limits).await?;
                        ticket.learned(Learned::H2);
                        // This request's stream is taken before the others
                        // waiting are woken, so they see what is left.
                        let stream = h2.try_reserve();
                        pool.put_h2(origin.clone(), h2);
                        drop(ticket);
                        match stream {
                            Some(stream) => {
                                within(limits.head, stream.send(&exchange, origin.secure, body))
                                    .await
                            }
                            // Going away before any stream (a server
                            // restarting sends GOAWAY with its SETTINGS), or
                            // allowing none: nothing was sent, so once more
                            // on a fresh connection.
                            None => Err(Failure {
                                error: Error::closed(
                                    "the server took no request on its connection",
                                ),
                                retry: true,
                            }),
                        }
                    } else {
                        ticket.learned(Learned::H1);
                        drop(ticket);
                        // A fresh connection: a failure on it is not the
                        // stale-connection case, and is not retried.
                        within(
                            limits.head,
                            exchange_h1(pool, origin, conn, &exchange, body),
                        )
                        .await
                        .map_err(|f| Failure { retry: false, ..f })
                    }
                }
            }
        };
        match outcome {
            Ok(response) => return Ok(response),
            Err(Failure { error, retry }) => match replay {
                Some(again) if retry && !retried => {
                    retried = true;
                    body = again;
                }
                _ => return Err(error),
            },
        }
    }
}

/// Why an attempt failed, and whether the request may be sent again on a fresh
/// connection.
pub(crate) struct Failure {
    pub(crate) error: Error,
    /// On HTTP/2, the server is known not to have processed it (RFC 9113
    /// §8.7). On HTTP/1.1, nothing of a response arrived, so it may have been.
    pub(crate) retry: bool,
}

/// An attempt held to the caller's deadline for the response's head.
async fn within(
    deadline: Option<Duration>,
    attempt: impl Future<Output = Result<Answer, Failure>>,
) -> Result<Answer, Failure> {
    let Some(deadline) = deadline else {
        return attempt.await;
    };
    tokio::time::timeout(deadline, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(Failure {
                error: Error::new(ErrorKind::Limit, format!("no response within {deadline:?}"))
                    .with_io(std::io::ErrorKind::TimedOut),
                retry: false,
            })
        })
}

/// A copy of `body` to send again, unless it is a stream (read once).
fn replay(body: &Body) -> Option<Body> {
    match body {
        Body::Empty => Some(Body::Empty),
        Body::Bytes(b) => Some(Body::Bytes(b.clone())),
        Body::Stream(_) => None,
    }
}

/// RFC 9110 §9.2.2: a request that may be repeated with the same effect.
fn idempotent(method: &Method) -> bool {
    [
        Method::GET,
        Method::HEAD,
        Method::OPTIONS,
        Method::TRACE,
        Method::PUT,
        Method::DELETE,
    ]
    .contains(method)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin {
            secure: false,
            host: "a.test".to_string(),
            port: 80,
        }
    }

    fn pool(idle: Duration, idle_per_origin: usize) -> Pool {
        Pool::new(Arc::new(Limits {
            idle,
            idle_per_origin,
            ..Limits::default()
        }))
    }

    /// A pooled connection, and the server's end of it.
    fn pooled(pool: &Pool) -> tokio::io::DuplexStream {
        let (ours, theirs) = tokio::io::duplex(64);
        pool.put_h1(origin(), Conn::boxed(Box::new(ours), None));
        theirs
    }

    /// Whether the client has closed its end.
    async fn closed(theirs: &mut tokio::io::DuplexStream) -> bool {
        use tokio::io::AsyncReadExt;
        let read = tokio::time::timeout(Duration::from_millis(1), theirs.read_u8());
        read.await.is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_close_when_they_come_of_age() {
        let pool = pool(Duration::from_secs(90), 1024);
        let mut first = pooled(&pool);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut second = pooled(&pool);
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(!closed(&mut first).await, "closed before its time");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(closed(&mut first).await, "still open after 90 s");
        assert!(!closed(&mut second).await, "the younger one was closed too");
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(closed(&mut second).await);
        // The sweep ended with the last one, and starts again with the next.
        let mut third = pooled(&pool);
        tokio::time::sleep(Duration::from_secs(91)).await;
        assert!(closed(&mut third).await);
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_idle_connections_are_kept_than_the_limit() {
        let pool = pool(Duration::from_secs(90), 2);
        let mut ends = [pooled(&pool), pooled(&pool), pooled(&pool)];
        assert!(!closed(&mut ends[0]).await && !closed(&mut ends[1]).await);
        assert!(closed(&mut ends[2]).await, "a third was kept");
        assert!(pool.take_h1(&origin()).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_client_closes_its_idle_connections() {
        let pool = pool(Duration::from_secs(90), 1024);
        let mut end = pooled(&pool);
        drop(pool);
        assert!(closed(&mut end).await);
    }
}
