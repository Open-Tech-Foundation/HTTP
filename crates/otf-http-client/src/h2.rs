//! HTTP/2: one task per connection drives [`otf_http_proto`]'s connection state
//! machine, and requests reach it as commands. The pool ([`crate::select`])
//! decides which connection a request goes on; this module carries it there.
//!
//! A connection is handed out only once the server's first SETTINGS has
//! arrived, and only while it has a stream free under the server's
//! `SETTINGS_MAX_CONCURRENT_STREAMS` ([`H2Conn::try_reserve`]): past it, the
//! pool opens another connection rather than queueing on a full one.
//!
//! Flow control is tied to the reader: a response body's window is given back
//! as the caller takes each frame, so a slow reader holds at most a window per
//! stream. A request body is pulled only as the server's windows let it out.
//!
//! A request the server never processed (refused with `REFUSED_STREAM`, or
//! above the last stream a GOAWAY covered) fails as retryable: RFC 9113 §8.7
//! makes it safe to send again on another connection, whatever its method.

use std::collections::HashMap;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};
use otf_http_net::TlsFacts;
use otf_http_proto::h2::ErrorCode;
use otf_http_proto::h2::conn::{Connection, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::client::{Body, BodyStream, Limits};
use crate::conn::Conn;
use crate::error::BoxError;
use crate::select::{Answer, Exchange, Failure, Frame};
use crate::{Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};

/// How long the server has to send its first SETTINGS after the preface.
const SETTINGS_WAIT: Duration = Duration::from_secs(10);

type FrameResult = Result<Frame, Error>;

/// The most ready commands and wakes handled before a write, and the most
/// output held back for them. ES-Runtime measured a write per command, 8 and 32:
/// 8 took the least CPU per request.
const MAX_GATHER: usize = 8;
const GATHER_BYTES: usize = 64 * 1024;

fn failure(error: Error, retry: bool) -> Failure {
    Failure { error, retry }
}

struct Shared {
    /// Streams reserved or open.
    active: AtomicU32,
    /// The server's `SETTINGS_MAX_CONCURRENT_STREAMS`.
    max: AtomicU32,
    /// The connection takes no new streams (ended, failed or going away).
    closed: AtomicBool,
    /// What the connection's TLS handshake agreed, for every response.
    tls: Option<Arc<TlsFacts>>,
}

/// A handle on one HTTP/2 connection; clones share it.
#[derive(Clone)]
pub(crate) struct H2Conn {
    cmd: mpsc::UnboundedSender<Command>,
    shared: Arc<Shared>,
}

/// A stream reserved on a connection, to be used for one request. Dropped
/// unused, it frees its slot.
pub(crate) struct Reservation {
    conn: H2Conn,
    used: bool,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.used {
            self.conn.shared.active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

enum Command {
    Open {
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        body: Body,
        reply: oneshot::Sender<Result<Head, Failure>>,
        /// Dropped by the caller when it stops caring — before the response,
        /// or by dropping the body — which resets the stream.
        cancel: oneshot::Receiver<()>,
    },
    Release(u32, usize),
}

struct Head {
    stream: u32,
    status: u16,
    headers: HeaderMap,
    body: mpsc::UnboundedReceiver<FrameResult>,
}

impl H2Conn {
    /// Starts HTTP/2 on `conn` (ALPN chose it) and returns once the server's
    /// first SETTINGS has arrived, so its limits are known.
    pub(crate) async fn start(conn: Conn, limits: &Limits) -> Result<H2Conn, Error> {
        let (cmd, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            active: AtomicU32::new(0),
            max: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            tls: conn.tls(),
        });
        let (ready_tx, ready_rx) = oneshot::channel();
        let driver = Driver {
            conn: Connection::client(limits.h2),
            streams: HashMap::new(),
            wakes: FuturesUnordered::new(),
            shared: shared.clone(),
            ready: Some(ready_tx),
            idle: limits.idle,
        };
        tokio::spawn(driver.run(conn, rx));
        match tokio::time::timeout(SETTINGS_WAIT, ready_rx).await {
            Ok(Ok(())) => Ok(H2Conn { cmd, shared }),
            Ok(Err(_)) => Err(Error::closed("the connection closed before HTTP/2 began")),
            Err(_) => Err(
                Error::new(ErrorKind::Connect, "the server sent no HTTP/2 SETTINGS")
                    .with_io(std::io::ErrorKind::TimedOut),
            ),
        }
    }

    /// Whether the connection takes no new streams.
    pub(crate) fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire) || self.cmd.is_closed()
    }

    /// A stream on this connection, if it has one free.
    pub(crate) fn try_reserve(&self) -> Option<Reservation> {
        if self.is_closed() {
            return None;
        }
        let max = self.shared.max.load(Ordering::Acquire);
        self.shared
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Reservation {
            conn: self.clone(),
            used: false,
        })
    }
}

impl Reservation {
    /// Sends the request on the reserved stream; resolves with the response
    /// head, its body to follow.
    pub(crate) async fn send(
        mut self,
        exchange: &Exchange<'_>,
        secure: bool,
        body: Body,
    ) -> Result<Answer, Failure> {
        let fields = request_fields(exchange, secure, &body);
        let (reply, reply_rx) = oneshot::channel();
        let (cancel_tx, cancel) = oneshot::channel();
        self.used = true; // the driver frees the slot from here on
        let cmd = self.conn.cmd.clone();
        if cmd
            .send(Command::Open {
                fields,
                body,
                reply,
                cancel,
            })
            .is_err()
        {
            self.conn.shared.active.fetch_sub(1, Ordering::AcqRel);
            return Err(failure(Error::closed("the connection closed"), true));
        }
        // A driver that ended with the command still queued never opened it.
        let head = reply_rx
            .await
            .map_err(|_| failure(Error::closed("the connection closed"), true))??;
        let status = StatusCode::from_u16(head.status).map_err(|_| {
            failure(
                Error::new(ErrorKind::Protocol, "the response's status is not one"),
                false,
            )
        })?;
        let body = H2Body {
            rx: head.body,
            stream: head.stream,
            cmd,
            _cancel: cancel_tx,
        };
        Ok(Answer {
            status,
            version: Version::Http2,
            headers: head.headers,
            body: Box::pin(body),
            tls: self.conn.shared.tls.clone(),
        })
    }
}

/// The request's field section as HTTP/2 sends it (RFC 9113 §8.3.1): the
/// pseudo-header fields, then the headers without those that describe an
/// HTTP/1.1 connection, and the body's length when it has one.
fn request_fields(exchange: &Exchange<'_>, secure: bool, body: &Body) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields = vec![
        (
            b":method".to_vec(),
            exchange.method.as_str().as_bytes().to_vec(),
        ),
        (
            b":scheme".to_vec(),
            if secure { &b"https"[..] } else { &b"http"[..] }.to_vec(),
        ),
        (b":authority".to_vec(), exchange.host.as_bytes().to_vec()),
        (b":path".to_vec(), exchange.target.as_bytes().to_vec()),
    ];
    let mut has_length = false;
    for (name, value) in exchange.headers {
        match name.as_str() {
            "host" | "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding"
            | "upgrade" => continue,
            "te" if value.as_bytes() != b"trailers" => continue,
            "content-length" => has_length = true,
            _ => {}
        }
        fields.push((name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    if !has_length {
        match body {
            Body::Bytes(b) => {
                fields.push((b"content-length".to_vec(), b.len().to_string().into_bytes()))
            }
            Body::Empty if [Method::POST, Method::PUT, Method::PATCH].contains(exchange.method) => {
                fields.push((b"content-length".to_vec(), b"0".to_vec()));
            }
            _ => {}
        }
    }
    fields
}

/// A response body, fed by the connection's task; each frame taken gives
/// its bytes of window back.
struct H2Body {
    rx: mpsc::UnboundedReceiver<FrameResult>,
    stream: u32,
    cmd: mpsc::UnboundedSender<Command>,
    /// Dropped with the body: if the response is not finished, the stream
    /// is reset.
    _cancel: oneshot::Sender<()>,
}

impl Stream for H2Body {
    type Item = FrameResult;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrameResult>> {
        let polled = self.rx.poll_recv(cx);
        if let Poll::Ready(Some(Ok(Frame::Data(data)))) = &polled
            && !data.is_empty()
        {
            let _ = self.cmd.send(Command::Release(self.stream, data.len()));
        }
        polled
    }
}

/// One request's state on the connection.
struct Req {
    /// Where the response head goes, until it has arrived.
    reply: Option<oneshot::Sender<Result<Head, Failure>>>,
    /// Where the body goes, until it has ended.
    body_tx: Option<mpsc::UnboundedSender<FrameResult>>,
    /// Request body bytes waiting for window.
    pending: Bytes,
    /// The request body ends with `pending`.
    end: bool,
    /// A streamed request body, parked between chunks.
    upload: Option<BodyStream>,
    /// The request has gone out whole.
    sent: bool,
}

enum Wake {
    Read(std::io::Result<usize>),
    Cmd(Option<Command>),
    Chunk(u32, Option<Result<Bytes, BoxError>>, BodyStream),
    Cancelled(u32),
    Idle,
}

struct Driver {
    conn: Connection,
    streams: HashMap<u32, Req>,
    wakes: FuturesUnordered<BoxFuture<'static, Wake>>,
    shared: Arc<Shared>,
    ready: Option<oneshot::Sender<()>>,
    /// How long the connection is kept with no open stream.
    idle: Duration,
}

fn pull(stream: u32, mut body: BodyStream) -> BoxFuture<'static, Wake> {
    Box::pin(async move {
        let item = body.next().await;
        Wake::Chunk(stream, item, body)
    })
}

async fn sleep_or_never(idle: Option<Duration>) {
    match idle {
        Some(idle) => tokio::time::sleep(idle).await,
        None => std::future::pending::<()>().await,
    }
}

impl Driver {
    /// The next thing to act on once nothing is ready to be gathered: bytes
    /// from the server first, since commands were already taken before the
    /// last write. Dropping what did not finish loses nothing.
    async fn next_wake(
        &mut self,
        io: &mut Conn,
        buf: &mut Vec<u8>,
        rx: &mut mpsc::UnboundedReceiver<Command>,
        handles_gone: bool,
    ) -> Wake {
        buf.reserve(16 * 1024);
        let idle = self.streams.is_empty().then_some(self.idle);
        let wakes = &mut self.wakes;
        let mut read = pin!(io.read_buf(buf));
        let mut command = pin!(rx.recv());
        let mut sleep = pin!(sleep_or_never(idle));
        std::future::poll_fn(|cx| {
            if let Poll::Ready(n) = read.as_mut().poll(cx) {
                return Poll::Ready(Wake::Read(n));
            }
            if !handles_gone && let Poll::Ready(command) = command.as_mut().poll(cx) {
                return Poll::Ready(Wake::Cmd(command));
            }
            if let Poll::Ready(Some(wake)) = wakes.poll_next_unpin(cx) {
                return Poll::Ready(wake);
            }
            sleep.as_mut().poll(cx).map(|()| Wake::Idle)
        })
        .await
    }

    async fn run(mut self, mut io: Conn, mut rx: mpsc::UnboundedReceiver<Command>) {
        let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        // How the server broke the protocol, if it did.
        let mut broke = None;
        let mut gathered = 0usize;
        // Every handle is gone, so no command can come.
        let mut handles_gone = false;
        loop {
            // Requests issued together, and anything else already ready, are
            // taken before writing, so they leave as one write rather than a
            // write each.
            let ready = if gathered < MAX_GATHER && self.conn.output().len() < GATHER_BYTES {
                match rx.try_recv() {
                    Ok(command) => Some(Wake::Cmd(Some(command))),
                    Err(_) => self.wakes.next().now_or_never().flatten(),
                }
            } else {
                None
            };
            let wake = if let Some(wake) = ready {
                gathered += 1;
                wake
            } else {
                gathered = 0;
                let n = self.conn.output().len();
                if n > 0 {
                    let written = io.write_all(self.conn.output()).await;
                    self.conn.consume_output(n);
                    if written.is_err() || io.flush().await.is_err() {
                        break;
                    }
                }
                if self.conn.is_failed() {
                    break;
                }
                if self.shared.closed.load(Ordering::Acquire) && self.streams.is_empty() {
                    break;
                }
                self.next_wake(&mut io, &mut buf, &mut rx, handles_gone)
                    .await
            };
            match wake {
                Wake::Read(Ok(0) | Err(_)) => break,
                Wake::Read(Ok(_)) => match self.conn.receive(&buf) {
                    Ok(used) => {
                        buf.drain(..used);
                    }
                    Err(e) => {
                        broke = Some(e);
                        // GOAWAY is queued: write it, then end.
                        let n = self.conn.output().len();
                        let _ = io.write_all(self.conn.output()).await;
                        self.conn.consume_output(n);
                        break;
                    }
                },
                Wake::Cmd(None) => {
                    handles_gone = true;
                    self.shared.closed.store(true, Ordering::Release);
                    if self.streams.is_empty() {
                        self.conn.go_away(ErrorCode::NoError);
                    }
                }
                Wake::Cmd(Some(Command::Open {
                    fields,
                    body,
                    reply,
                    cancel,
                })) => self.open(fields, body, reply, cancel),
                Wake::Cmd(Some(Command::Release(stream, n))) => self.conn.release(stream, n),
                Wake::Chunk(stream, item, upload) => self.chunk(stream, item, upload),
                Wake::Cancelled(stream) => {
                    if self.streams.contains_key(&stream) {
                        self.conn.reset(stream, ErrorCode::Cancel);
                        self.remove(stream);
                    }
                }
                Wake::Idle => {
                    // Closed first, so no reservation lands on a connection
                    // about to go.
                    self.shared.closed.store(true, Ordering::Release);
                    self.conn.go_away(ErrorCode::NoError);
                }
            }
            // The server's limit, as its latest SETTINGS states it; the
            // connection is handed out once the first has arrived.
            if self.conn.peer_settings_received() {
                self.shared
                    .max
                    .store(self.conn.peer_max_concurrent_streams(), Ordering::Release);
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(());
                }
            }
            while let Some(event) = self.conn.poll_event() {
                self.event(event);
            }
        }
        // However it ended: no new streams, and every open one fails.
        self.shared.closed.store(true, Ordering::Release);
        let error = match broke {
            Some(e) => Error::new(ErrorKind::Protocol, format!("the server broke HTTP/2: {e}")),
            None => Error::closed("the connection closed before the response completed"),
        };
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            self.fail(id, error.clone(), false);
        }
        // Commands that arrived too late were never opened.
        rx.close();
        while let Ok(Command::Open { reply, .. }) = rx.try_recv() {
            self.shared.active.fetch_sub(1, Ordering::AcqRel);
            let _ = reply.send(Err(failure(Error::closed("the connection closed"), true)));
        }
    }

    fn open(
        &mut self,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        body: Body,
        reply: oneshot::Sender<Result<Head, Failure>>,
        cancel: oneshot::Receiver<()>,
    ) {
        let end = matches!(body, Body::Empty);
        let pairs = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
        let stream = match self.conn.open_stream(pairs, end) {
            Ok(stream) => stream,
            Err(e) => {
                self.shared.active.fetch_sub(1, Ordering::AcqRel);
                let _ = reply.send(Err(failure(Error::closed(&e.to_string()), true)));
                return;
            }
        };
        let mut req = Req {
            reply: Some(reply),
            body_tx: None,
            pending: Bytes::new(),
            end: false,
            upload: None,
            sent: end,
        };
        match body {
            Body::Empty => {}
            Body::Bytes(bytes) => {
                req.pending = bytes;
                req.end = true;
            }
            Body::Stream(upload) => self.wakes.push(pull(stream, upload)),
        }
        self.streams.insert(stream, req);
        self.wakes.push(Box::pin(async move {
            let _ = cancel.await;
            Wake::Cancelled(stream)
        }));
        self.flush(stream);
    }

    fn chunk(&mut self, stream: u32, item: Option<Result<Bytes, BoxError>>, upload: BodyStream) {
        let Some(req) = self.streams.get_mut(&stream) else {
            return;
        };
        match item {
            Some(Ok(chunk)) => {
                req.pending = chunk;
                req.upload = Some(upload);
            }
            None => req.end = true,
            Some(Err(e)) => {
                // The upload failed: the request is abandoned.
                self.conn.reset(stream, ErrorCode::Cancel);
                self.fail(stream, Error::upload(e), false);
                return;
            }
        }
        self.flush(stream);
    }

    /// Sends what fits of the request body; pulls the next chunk once the
    /// last is out.
    fn flush(&mut self, stream: u32) {
        let Some(req) = self.streams.get_mut(&stream) else {
            return;
        };
        if req.sent || (req.pending.is_empty() && req.upload.is_none() && !req.end) {
            return;
        }
        match self.conn.send_data(stream, &req.pending, req.end) {
            Ok(n) => {
                req.pending.advance(n);
            }
            Err(_) => {
                // The stream closed for sending (the server answered and
                // reset it): nothing more to send.
                req.sent = true;
                req.upload = None;
                self.maybe_done(stream);
                return;
            }
        }
        if !req.pending.is_empty() {
            return; // waits for window
        }
        if let Some(upload) = req.upload.take() {
            self.wakes.push(pull(stream, upload));
        } else if req.end {
            req.sent = true;
            self.maybe_done(stream);
        }
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::Headers {
                stream,
                pseudo,
                fields,
                end_stream,
            } => {
                let status = pseudo.status.unwrap_or(0);
                if status < 200 {
                    return; // interim: the final response follows
                }
                let Some(req) = self.streams.get_mut(&stream) else {
                    return;
                };
                let Some(reply) = req.reply.take() else {
                    return;
                };
                let mut headers = HeaderMap::with_capacity(fields.len());
                for (name, value) in fields {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(&name),
                        HeaderValue::from_bytes(&value),
                    ) {
                        headers.append(name, value);
                    }
                }
                let (tx, rx) = mpsc::unbounded_channel();
                if !end_stream {
                    req.body_tx = Some(tx);
                }
                let head = Head {
                    stream,
                    status,
                    headers,
                    body: rx,
                };
                if reply.send(Ok(head)).is_err() {
                    // The caller gave up meanwhile.
                    self.conn.reset(stream, ErrorCode::Cancel);
                    self.remove(stream);
                    return;
                }
                self.maybe_done(stream);
            }
            Event::Data {
                stream,
                data,
                end_stream,
            } => {
                let n = data.len();
                let delivered = self
                    .streams
                    .get(&stream)
                    .and_then(|r| r.body_tx.as_ref())
                    .is_some_and(|tx| {
                        n == 0 || tx.send(Ok(Frame::Data(Bytes::from(data)))).is_ok()
                    });
                if !delivered && n > 0 {
                    // Nobody reads it: its window comes back now.
                    self.conn.release(stream, n);
                }
                if end_stream {
                    self.body_ended(stream);
                }
            }
            Event::Trailers { stream, fields } => {
                if let Some(tx) = self.streams.get(&stream).and_then(|r| r.body_tx.as_ref()) {
                    let mut map = HeaderMap::with_capacity(fields.len());
                    for (name, value) in fields {
                        if let (Ok(name), Ok(value)) = (
                            HeaderName::from_bytes(&name),
                            HeaderValue::from_bytes(&value),
                        ) {
                            map.append(name, value);
                        }
                    }
                    let _ = tx.send(Ok(Frame::Trailers(map)));
                }
                self.body_ended(stream);
            }
            Event::Reset { stream, code } => {
                let retry = code == ErrorCode::RefusedStream;
                self.fail(
                    stream,
                    Error::closed(&format!("the HTTP/2 stream was reset ({code:?})")),
                    retry,
                );
            }
            Event::SendCapacity { stream } => {
                let ids: Vec<u32> = if stream == 0 {
                    self.streams.keys().copied().collect()
                } else {
                    vec![stream]
                };
                for id in ids {
                    self.flush(id);
                }
            }
            Event::GoAway { last_stream, .. } => {
                self.shared.closed.store(true, Ordering::Release);
                // Streams above `last_stream` were not processed (§6.8).
                let unprocessed: Vec<u32> = self
                    .streams
                    .keys()
                    .copied()
                    .filter(|&id| id > last_stream)
                    .collect();
                for id in unprocessed {
                    self.conn.reset(id, ErrorCode::Cancel);
                    self.fail(id, Error::closed("the server is going away"), true);
                }
            }
        }
    }

    fn body_ended(&mut self, stream: u32) {
        if let Some(req) = self.streams.get_mut(&stream) {
            req.body_tx = None;
        }
        self.maybe_done(stream);
    }

    /// Fails `stream` with `error`: its caller, if still waiting for the
    /// head, or its body's reader.
    fn fail(&mut self, stream: u32, error: Error, retry: bool) {
        let Some(mut req) = self.streams.remove(&stream) else {
            return;
        };
        self.shared.active.fetch_sub(1, Ordering::AcqRel);
        if let Some(reply) = req.reply.take() {
            let _ = reply.send(Err(failure(error, retry)));
        } else if let Some(tx) = req.body_tx.take() {
            let _ = tx.send(Err(error));
        }
    }

    /// Done once the response has been handed over whole and the request has
    /// gone out whole.
    fn maybe_done(&mut self, stream: u32) {
        if self
            .streams
            .get(&stream)
            .is_some_and(|r| r.reply.is_none() && r.body_tx.is_none() && r.sent)
        {
            self.remove(stream);
        }
    }

    fn remove(&mut self, stream: u32) {
        if self.streams.remove(&stream).is_some() {
            self.shared.active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// HTTP/2 against a server on TLS: how many connections a burst of requests
/// makes, that the server's stream limit is kept, and that requests the server
/// never processed are sent again.
#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use futures_util::StreamExt;
    use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};
    use otf_http_proto::h2::conn::Config;

    use crate::test_h2::{H2Server, Script, start};
    use crate::{Body, Client, ErrorKind, Method, Request, Response, StatusCode, Target, Version};

    fn client(trust: &TrustStore) -> Client {
        let tls = trust.client_config(TlsProfile::Default, &[]).unwrap();
        Client::new(Connector::new(Resolver::System), tls)
    }

    async fn server(config: Config, hold: Duration) -> H2Server {
        start(Script {
            config,
            hold,
            ..Script::default()
        })
        .await
    }

    fn request(method: Method, port: u16) -> Request {
        let target = Target::new("https", "localhost", Some(port), "/").unwrap();
        Request::new(method, target)
    }

    /// Waits for what another task is about to count.
    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what} did not happen");
    }

    async fn burst(client: &Client, port: u16, n: usize) -> Vec<(StatusCode, Version, Vec<u8>)> {
        let requests = (0..n).map(|_| {
            let client = client.clone();
            async move {
                let response = client.send(request(Method::GET, port)).await.unwrap();
                let (status, version) = (response.status, response.version);
                let body = response.body.bytes(1 << 20).await.unwrap();
                (status, version, body)
            }
        });
        futures_util::future::join_all(requests).await
    }

    /// Gap 1: concurrent first requests to a new origin wait for the one
    /// connect in flight and share it, rather than each opening its own.
    #[tokio::test]
    async fn a_burst_to_a_new_origin_shares_one_connection() {
        let s = server(Config::default(), Duration::from_millis(50)).await;
        let client = client(&s.ca.trust());
        let answers = burst(&client, s.port, 40).await;
        assert!(
            answers
                .iter()
                .all(|(st, v, b)| *st == StatusCode::OK && *v == Version::Http2 && b == b"GET")
        );
        assert_eq!(
            s.counts.connections.load(Ordering::SeqCst),
            1,
            "one connection for the burst"
        );
        assert_eq!(
            s.counts.peak.load(Ordering::SeqCst),
            40,
            "all on it at once"
        );
        // And the next wave reuses it.
        burst(&client, s.port, 10).await;
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 1);
    }

    /// Gap 2: the server's SETTINGS_MAX_CONCURRENT_STREAMS is kept; past it,
    /// another connection opens instead of queueing on a full one.
    #[tokio::test]
    async fn the_servers_stream_limit_is_kept_with_more_connections() {
        let config = Config {
            max_concurrent_streams: 4,
            ..Config::default()
        };
        // Each answer is held long enough that all ten are in flight at once
        // on any runner: with a shorter hold a slow one (Windows CI) started the
        // last requests after the first had finished, and the client rightly
        // reused the freed streams, opening two connections, not three.
        let s = server(config, Duration::from_millis(1000)).await;
        let client = client(&s.ca.trust());
        let answers = burst(&client, s.port, 10).await;
        assert!(answers.iter().all(|(st, ..)| *st == StatusCode::OK));
        assert!(
            s.counts.peak.load(Ordering::SeqCst) <= 4,
            "a connection carried more streams than its server allows"
        );
        assert_eq!(
            s.counts.connections.load(Ordering::SeqCst),
            3,
            "10 requests, 4 per connection"
        );
    }

    /// Requests one after another, many more than the server's stream limit,
    /// all on one connection: a stream whose response has ended is no longer
    /// counted against the limit, however the response ended.
    #[tokio::test]
    async fn finished_requests_free_their_streams() {
        let config = Config {
            max_concurrent_streams: 4,
            ..Config::default()
        };
        let s = server(config, Duration::ZERO).await;
        let client = client(&s.ca.trust());
        for i in 0..20 {
            let answers = burst(&client, s.port, 1).await;
            assert_eq!(answers[0].0, StatusCode::OK, "request {i}");
        }
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 1);
    }

    /// A response to HEAD states the length a GET would have had and carries
    /// no body; it is not a short body.
    #[tokio::test]
    async fn a_head_response_with_a_length_is_not_a_short_body() {
        let s = server(Config::default(), Duration::ZERO).await;
        let client = client(&s.ca.trust());
        let mut response = client.send(request(Method::HEAD, s.port)).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert!(
            response.body.next().await.is_none(),
            "no body, and no error"
        );
    }

    /// A server going away before it took the request: the request was never
    /// processed (RFC 9113 §8.7), so even a POST is sent again, once, on a
    /// fresh connection.
    #[tokio::test]
    async fn a_request_the_server_never_processed_is_sent_again() {
        let s = start(Script {
            drain: 1,
            ..Script::default()
        })
        .await;
        let client = client(&s.ca.trust());
        let mut post = request(Method::POST, s.port);
        post.body = Body::Bytes(b"once".to_vec().into());
        let response = client.send(post).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 2);
        assert_eq!(
            s.counts.requests.load(Ordering::SeqCst),
            1,
            "processed exactly once"
        );
    }

    /// A buffered upload goes out with its length, under the server's windows.
    #[tokio::test]
    async fn an_upload_larger_than_the_window_arrives_whole() {
        let s = server(Config::default(), Duration::ZERO).await;
        let client = client(&s.ca.trust());
        let mut post = request(Method::POST, s.port);
        post.body = Body::Bytes(vec![7u8; 3 << 20].into());
        let response = client.send(post).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body.bytes(100).await.unwrap(), b"POST");
        assert_eq!(s.counts.requests.load(Ordering::SeqCst), 1);
        assert_eq!(s.counts.received.load(Ordering::SeqCst), 3 << 20);
    }

    fn chunks(n: usize, size: usize) -> Body {
        let chunk = bytes::Bytes::from(vec![5u8; size]);
        Body::Stream(futures_util::stream::iter((0..n).map(move |_| Ok(chunk.clone()))).boxed())
    }

    #[tokio::test]
    async fn streamed_uploads_share_a_connection() {
        let s = server(Config::default(), Duration::ZERO).await;
        let client = client(&s.ca.trust());
        let uploads = (0..10).map(|_| {
            let mut post = request(Method::POST, s.port);
            post.body = chunks(20, 50_000);
            client.send(post)
        });
        for response in futures_util::future::join_all(uploads).await {
            let body = response.unwrap().body.bytes(100).await.unwrap();
            assert_eq!(body, b"POST");
        }
        assert_eq!(s.counts.received.load(Ordering::SeqCst), 10 * 20 * 50_000);
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 1);
    }

    /// The caller's error abandons the request and comes back as its source.
    #[tokio::test]
    async fn a_failed_upload_resets_its_stream_and_fails_the_request() {
        let s = server(Config::default(), Duration::ZERO).await;
        let client = client(&s.ca.trust());
        let mut post = request(Method::POST, s.port);
        post.body = Body::Stream(
            futures_util::stream::iter([Ok(bytes::Bytes::from_static(b"x")), Err("disk".into())])
                .boxed(),
        );
        let error = client.send(post).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Request, "{error}");
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.to_string(), "disk");
        until("a reset", || s.counts.resets.load(Ordering::SeqCst) == 1).await;
        // The connection is still good.
        burst(&client, s.port, 1).await;
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 1);
    }

    /// A refused stream was never processed, so even a POST goes again, on
    /// the same connection if it has room.
    #[tokio::test]
    async fn a_refused_stream_is_sent_again() {
        let s = start(Script {
            refuse_first: true,
            ..Script::default()
        })
        .await;
        let client = client(&s.ca.trust());
        let mut post = request(Method::POST, s.port);
        post.body = Body::Bytes(b"once".to_vec().into());
        let response = client.send(post).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(s.counts.requests.load(Ordering::SeqCst), 2);
        // A streamed body is gone: that request fails instead.
        let s = start(Script {
            refuse_first: true,
            ..Script::default()
        })
        .await;
        let mut post = request(Method::POST, s.port);
        post.body = chunks(1, 1);
        let error = self::client(&s.ca.trust()).send(post).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Closed, "{error}");
        assert_eq!(s.counts.requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_body_longer_than_the_window_arrives_whole_and_can_be_dropped() {
        let body: Vec<u8> = (0..5 << 20).map(|i: u32| (i % 251) as u8).collect();
        let s = start(Script {
            body: body.clone(),
            ..Script::default()
        })
        .await;
        let client = client(&s.ca.trust());
        let get = async || -> Response { client.send(request(Method::GET, s.port)).await.unwrap() };
        assert!(get().await.body.bytes(body.len()).await.unwrap() == body);
        // Dropped unread, past the window: its stream is reset, and the next
        // request has the connection's window to itself.
        let mut unread = get().await;
        assert!(unread.body.chunk().await.unwrap().is_ok());
        drop(unread);
        until("a reset", || s.counts.resets.load(Ordering::SeqCst) == 1).await;
        assert!(get().await.body.bytes(body.len()).await.unwrap() == body);
        assert_eq!(s.counts.connections.load(Ordering::SeqCst), 1);
    }

    /// Dropping the future is how a request is cancelled, before its response
    /// as after.
    #[tokio::test]
    async fn dropping_a_request_resets_its_stream() {
        let s = server(Config::default(), Duration::from_secs(60)).await;
        let client = client(&s.ca.trust());
        let send = client.send(request(Method::GET, s.port));
        let waited = tokio::time::timeout(Duration::from_millis(500), send).await;
        assert!(waited.is_err(), "answered too soon");
        assert_eq!(s.counts.requests.load(Ordering::SeqCst), 1);
        until("a reset", || s.counts.resets.load(Ordering::SeqCst) == 1).await;
        // With the last client gone the connection has no reason to stay.
        drop(client);
        until("a close", || s.counts.ended.load(Ordering::SeqCst) == 1).await;
    }

    #[tokio::test]
    async fn a_server_that_breaks_http2_is_a_protocol_error() {
        let s = start(Script {
            garbage: true,
            ..Script::default()
        })
        .await;
        let send = client(&s.ca.trust())
            .send(request(Method::GET, s.port))
            .await;
        let error = send.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
    }
}
