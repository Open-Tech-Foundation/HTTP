//! One HTTP/2 connection, on [`otf_http_proto`]'s state machine.
//!
//! One task, one loop, over everything that can happen on the connection:
//! bytes from the socket, an answer arriving, the next chunk of a streamed
//! answer, the application consuming a request body, the drain signal and the
//! keep-alive timer. Each request reaches the application the way an HTTP/1.1
//! one does, as an [`Exchange`] on the server's channel, so nothing above the
//! connection has to know which version carried it.
//!
//! Flow control is tied to the application at both ends. A request body's window is
//! given back to the client only as the application's stream yields each chunk, so
//! an upload never gets more than a window ahead of the handler. A streamed
//! answer's next chunk is pulled only once the last one has gone out under the
//! client's windows, so a client that stops opening its window cannot make the
//! server buffer the handler's output without bound.
//!
//! Rapid Reset (CVE-2023-44487) is counted where its cost is: a stream the
//! client resets stays on the connection's budget until the application
//! has actually let go of it — answered, or dropped the request — not merely
//! until the reset was read.

use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use bytes::Bytes;
use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, StreamExt};
use otf_http_proto::fields::{is_field_value, is_token};
use otf_http_proto::h2::ErrorCode;
use otf_http_proto::h2::conn::{Connection, Event};
use otf_http_proto::h2::headers::Pseudo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::h1_conn::{Clock, Hosts, head_content_length};
use crate::server::Context;
use crate::types::{Disconnected, Responder};
use crate::{
    Body, BodyStream, BoxError, Error, Exchange, Headers, Request, RequestBody, Response, Trailers,
    Version,
};

/// The fields after a body, as the application gave them.
type TrailerFields = Vec<(String, Vec<u8>)>;

/// The most ready wakes handled before a write, and the most output held
/// back for them.
///
/// A dial between the CPU a write costs and the overlap a write buys. With
/// none, every answer is a write of its own. Gathering everything ready halves
/// the CPU per request on one connection carrying 50 streams, but in ES-Runtime
/// cost throughput: the client then received a whole batch at once and the
/// two ends worked in lock-step. Eight was the best of those measured in
/// ES-Runtime (its `bench/compare-http2.sh`).
const MAX_GATHER: usize = 8;
const GATHER_BYTES: usize = 64 * 1024;
struct RequestBodyTx {
    chunks: mpsc::UnboundedSender<Result<Bytes, Error>>,
    /// Told to the body when all of it has arrived.
    whole: Arc<AtomicBool>,
}

struct StreamState {
    /// The request body's sender, while the client is still sending it.
    body_tx: Option<RequestBodyTx>,
    /// The disconnect watch's half: dropped unsent when the stream is reset
    /// before its answer, which is what [`Disconnected`] reports.
    delivered: Option<oneshot::Sender<()>>,
    /// The request was `HEAD`: the answer has a head and no body.
    head: bool,
    /// Answer bytes still to send once its head is out.
    pending: Bytes,
    /// The body ends with `pending`.
    end: bool,
    /// A streamed answer, parked here while its last chunk waits for window.
    body: Option<BodyStream>,
    /// Trailers to send once the body is out.
    trailers: Option<Trailers>,
    /// The answer has gone out whole (or was abandoned).
    answered: bool,
}

enum Wake {
    Read(std::io::Result<usize>),
    Answer(u32, Option<Response>),
    Chunk(u32, Option<Result<Bytes, BoxError>>, BodyStream),
    Trailers(u32, TrailerFields),
    Released(u32, usize),
    Drain,
    KeepAlive,
}

/// The per-connection state the loop's handlers share.
struct Driver {
    conn: Connection,
    streams: HashMap<u32, StreamState>,
    /// Handlers' answers, body chunks and trailers on their way.
    wakes: FuturesUnordered<BoxFuture<'static, Wake>>,
    release_tx: mpsc::UnboundedSender<(u32, usize)>,
    hosts: Hosts,
    clock: Clock,
}

impl Drop for Driver {
    /// However the connection ends, a request body still arriving ends with
    /// an error: a sender merely dropped would read to the application as a body
    /// that ended, and a truncated upload must never pass for a whole one.
    fn drop(&mut self) {
        for state in self.streams.values_mut() {
            if let Some(tx) = state.body_tx.take() {
                let _ = tx.chunks.send(Err(Error::closed(
                    "the connection closed before the request body ended",
                )));
            }
        }
    }
}

/// Serves HTTP/2 on `io` until the connection ends. `buf` holds whatever was
/// read before the protocol was chosen (the preface, on cleartext).
pub(crate) async fn serve<S>(mut io: S, mut buf: Vec<u8>, mut ctx: Context) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (release_tx, mut release_rx) = mpsc::unbounded_channel::<(u32, usize)>();
    let mut d = Driver {
        conn: Connection::server(ctx.config.http2),
        streams: HashMap::new(),
        wakes: FuturesUnordered::new(),
        release_tx,
        hosts: Hosts::default(),
        clock: Clock::default(),
    };
    let mut draining = ctx.is_draining();
    if draining {
        d.conn.go_away(ErrorCode::NoError);
    }
    let mut ping_sent = false;
    let mut quiet_since = tokio::time::Instant::now();
    // What arrived with the protocol choice is handled first, as if just read.
    let mut wake = (!buf.is_empty()).then(|| Wake::Read(Ok(buf.len())));
    let mut gathered = 0usize;
    // Which of reading and everything else is asked first, in turn: neither a
    // client that never stops sending nor a busy application holds up the other.
    let mut read_first = false;

    loop {
        if let Some(w) = wake.take() {
            match w {
                Wake::Read(Ok(0)) => return Ok(()),
                Wake::Read(Err(e)) => return Err(Error::broken(&e)),
                Wake::Read(Ok(_)) => {
                    quiet_since = tokio::time::Instant::now();
                    ping_sent = false;
                    match d.conn.receive(&buf) {
                        Ok(used) => {
                            buf.drain(..used);
                        }
                        Err(e) => {
                            let _ = write_out(&mut io, &mut d.conn).await;
                            return Err(Error::protocol(e));
                        }
                    }
                }
                Wake::Answer(stream, answer) => d.answer(stream, answer),
                Wake::Chunk(stream, item, body) => d.chunk(stream, item, body),
                Wake::Trailers(stream, trailers) => d.send_trailers(stream, &trailers),
                Wake::Released(stream, n) => d.conn.release(stream, n),
                Wake::Drain => {
                    draining = true;
                    d.conn.go_away(ErrorCode::NoError);
                }
                Wake::KeepAlive => {
                    if ping_sent {
                        // A whole interval and not a byte back: the peer is gone.
                        return Err(Error::late("the client stopped answering"));
                    }
                    d.conn.ping(*b"otf-http");
                    ping_sent = true;
                    quiet_since = tokio::time::Instant::now();
                }
            }
            while let Some(event) = d.conn.poll_event() {
                d.event(event, &mut ctx).await;
            }
        }
        // Anything else already ready is handled before writing, so a burst of
        // answers — one batch of the application's work, on a multiplexed connection
        // — leaves as one write rather than a write each. The socket is not
        // tried here: on a connection with one stream nothing is waiting, and
        // a read that finds nothing is a wasted syscall per request. Bounded, so output
        // never waits long on a run of input.
        if gathered < MAX_GATHER && d.conn.output().len() < GATHER_BYTES {
            if let Some(Some(w)) = d.wakes.next().now_or_never() {
                wake = Some(w);
                gathered += 1;
                continue;
            }
            if let Ok((stream, n)) = release_rx.try_recv() {
                wake = Some(Wake::Released(stream, n));
                gathered += 1;
                continue;
            }
        }
        gathered = 0;
        let written = write_out(&mut io, &mut d.conn).await;
        written.map_err(|e| Error::broken(&e))?;
        if d.conn.is_failed() {
            return Err(Error::protocol("the HTTP/2 connection failed"));
        }
        if draining && d.conn.is_idle_after_goaway() && d.streams.is_empty() {
            let _ = io.shutdown().await;
            return Ok(());
        }
        let keep_alive_at = ctx
            .config
            .keep_alive
            .and_then(|interval| quiet_since.checked_add(interval));
        read_first = !read_first;
        let next = {
            let mut read = pin!(read_more(&mut io, &mut buf));
            let mut drain = pin!(ctx.draining.changed());
            let mut keep_alive = pin!(sleep_until(keep_alive_at));
            std::future::poll_fn(|cx| {
                if !draining && drain.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Drain);
                }
                for reading in [read_first, !read_first] {
                    if reading {
                        if let Poll::Ready(n) = read.as_mut().poll(cx) {
                            return Poll::Ready(Wake::Read(n));
                        }
                    } else {
                        if let Poll::Ready(Some(w)) = d.wakes.poll_next_unpin(cx) {
                            return Poll::Ready(w);
                        }
                        if let Poll::Ready(Some((stream, n))) = release_rx.poll_recv(cx) {
                            return Poll::Ready(Wake::Released(stream, n));
                        }
                    }
                }
                keep_alive.as_mut().poll(cx).map(|()| Wake::KeepAlive)
            })
            .await
        };
        wake = Some(next);
    }
}

async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn read_more<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    buf.reserve(16 * 1024);
    io.read_buf(buf).await
}

async fn write_out<S: AsyncWrite + Unpin>(
    io: &mut S,
    conn: &mut Connection,
) -> std::io::Result<()> {
    let n = conn.output().len();
    if n > 0 {
        io.write_all(conn.output()).await?;
        conn.consume_output(n);
        io.flush().await?;
    }
    Ok(())
}

/// The authority an HTTP/2 request names. `:authority` when it is present —
/// RFC 9113 §8.3.1: a recipient "MUST NOT use the Host header field to
/// determine the target URI if :authority is present" — and `Host` only
/// without one. Both present and naming different hosts is `Err`: the
/// request is malformed (§8.3.1 again), and serving it would show the application
/// a host other than the one an intermediary routed it on. Compared as
/// authorities are, ignoring ASCII case.
fn named_authority<'a>(
    authority: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, ()> {
    let authority = authority.filter(|a| !a.is_empty());
    match (authority, host) {
        (Some(a), Some(h)) if !a.eq_ignore_ascii_case(h) => Err(()),
        (Some(a), _) => Ok(Some(a)),
        (None, h) => Ok(h),
    }
}

/// The answer's head as HTTP/2 sends it: lowercase names, without the fields
/// that describe an HTTP/1.1 connection (RFC 9113 §8.2.2), with the length the
/// body actually has, and a `date`. `None` when a field could not be sent at
/// all, which makes the answer a 500 (as on HTTP/1.1).
fn head_fields(
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body_len: Option<u64>,
    head: bool,
    clock: &mut Clock,
) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    // A HEAD's answer has no body to measure: the length a GET would have had
    // is the application's to state (RFC 9110 §9.3.2).
    let stated = if head {
        head_content_length(&headers)
    } else {
        None
    };
    let mut out = Vec::with_capacity(headers.len() + 3);
    out.push((b":status".to_vec(), status.to_string().into_bytes()));
    let mut has_date = false;
    for (mut name, value) in headers {
        name.make_ascii_lowercase();
        if !is_token(name.as_bytes()) || !is_field_value(&value) {
            return None;
        }
        match name.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            | "content-length" => continue,
            "date" => has_date = true,
            _ => {}
        }
        out.push((name.into_bytes(), value));
    }
    if let Some(n) = stated.or(body_len) {
        out.push((b"content-length".to_vec(), n.to_string().into_bytes()));
    }
    if !has_date {
        out.push((b"date".to_vec(), clock.date().to_vec()));
    }
    Some(out)
}

fn pull(stream: u32, mut body: BodyStream) -> BoxFuture<'static, Wake> {
    Box::pin(async move {
        let item = body.next().await;
        Wake::Chunk(stream, item, body)
    })
}

impl Driver {
    async fn event(&mut self, event: Event, ctx: &mut Context) {
        match event {
            Event::Headers {
                stream,
                pseudo,
                fields,
                end_stream,
            } => self.request(stream, pseudo, fields, end_stream, ctx).await,
            Event::Data {
                stream,
                data,
                end_stream,
            } => {
                let n = data.len();
                let tx = self.streams.get(&stream).and_then(|s| s.body_tx.as_ref());
                // Nobody left to read it (answered, or the application dropped the
                // body): its window comes back now.
                if n > 0 && tx.is_none_or(|tx| tx.chunks.send(Ok(data.into())).is_err()) {
                    self.conn.release(stream, n);
                }
                if end_stream {
                    self.body_ended(stream);
                }
            }
            Event::Trailers { stream, .. } => self.body_ended(stream),
            Event::Reset { stream, .. } => {
                if let Some(mut state) = self.streams.remove(&stream) {
                    if let Some(tx) = state.body_tx.take() {
                        let _ = tx.chunks.send(Err(Error::closed(
                            "the client reset the stream before the request body ended",
                        )));
                    }
                    // Dropped unsent: `Disconnected` resolves.
                    drop(state.delivered.take());
                    if state.answered {
                        self.conn.done_with(stream);
                    }
                    // Otherwise the handler is still on it: the stream counts
                    // toward the reset budget until its answer resolves.
                }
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
            Event::GoAway { .. } => {}
        }
    }

    async fn request(
        &mut self,
        stream: u32,
        pseudo: Pseudo,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        end_stream: bool,
        ctx: &mut Context,
    ) {
        // CONNECT asks for a tunnel this server does not open, so it is
        // answered here and never reaches the application. On HTTP/2 the
        // stream is its own frame of reference: refusing it ends that stream
        // alone.
        if pseudo.method.as_deref() == Some(b"CONNECT") {
            self.refuse(stream, b"501", end_stream);
            return;
        }
        // `OPTIONS *` (`:path` of `*`, RFC 9113 §8.3.1) asks about the server,
        // not a resource: the server answers it, as on HTTP/1.1.
        if pseudo.method.as_deref() == Some(b"OPTIONS") && pseudo.path.as_deref() == Some(b"*") {
            self.refuse(stream, b"204", end_stream);
            return;
        }
        // An HTTP server serves `http` and `https` URLs. Any other `:scheme`
        // also escapes the origin-form check on `:path`, which only those two
        // get (RFC 9113 §8.3.1). `https` over cleartext stays: it is what a
        // TLS-terminating proxy speaking h2c to its backend sends.
        if !matches!(pseudo.scheme.as_deref(), Some(b"http" | b"https")) {
            self.refuse(stream, b"400", end_stream);
            return;
        }
        let host = fields
            .iter()
            .find(|(n, _)| n == b"host")
            .map(|(_, v)| v.as_slice());
        let named = match named_authority(pseudo.authority.as_deref(), host) {
            Ok(None | Some(b"")) => Some(None),
            // An authority that is not one never reaches the application:
            // there is no URL both faithful to it and safe to route on.
            Ok(Some(named)) => self.hosts.check(named).map(Some),
            // Two different hosts for one request: whichever the application
            // saw, a proxy in front may have routed on the other.
            Err(()) => None,
        };
        // Joined to the authority, anything but an absolute path could name a
        // different host (`@evil.com/x`). The state machine already refuses
        // one (RFC 9113 §8.3.1); this holds whatever reaches it.
        let path = pseudo
            .path
            .and_then(|path| String::from_utf8(path).ok())
            .filter(|path| path.starts_with('/'))
            // A fragment is never sent (RFC 9110 §7.1); one that was is
            // dropped, as over HTTP/1.1.
            .map(|mut path| {
                path.truncate(path.find('#').unwrap_or(path.len()));
                path
            });
        let (Some(authority), Some(path)) = (named, path) else {
            self.refuse(stream, b"400", end_stream);
            return;
        };
        let method =
            String::from_utf8_lossy(pseudo.method.as_deref().unwrap_or(b"GET")).into_owned();
        let head = method == "HEAD";
        let (body, body_tx) = if end_stream {
            (RequestBody::empty(), None)
        } else {
            let (tx, rx) = mpsc::unbounded_channel();
            let release = self.release_tx.clone();
            let config: &Arc<_> = &ctx.config;
            let whole = Arc::new(AtomicBool::new(false));
            let body = RequestBody::http2(
                rx,
                whole.clone(),
                (stream, release),
                config.body,
                config.max_body,
            );
            (body, Some(RequestBodyTx { chunks: tx, whole }))
        };
        let (rtx, rrx) = oneshot::channel();
        let (dtx, drx) = oneshot::channel();
        let exchange = Exchange {
            request: Request {
                method,
                authority,
                path,
                version: Version::Http2,
                headers: Headers::from_pairs(fields),
                body,
                // Every stream reports the connection's client: they are one
                // connection.
                connection: ctx.connection.clone(),
            },
            responder: Responder(rtx),
            disconnected: Disconnected(drx),
            upgrade: None,
        };
        if ctx.requests.send(exchange).await.is_err() {
            // The application takes no more requests: nobody will answer.
            self.refuse(stream, b"503", end_stream);
            return;
        }
        self.streams.insert(
            stream,
            StreamState {
                body_tx,
                delivered: Some(dtx),
                head,
                pending: Bytes::new(),
                end: false,
                body: None,
                trailers: None,
                answered: false,
            },
        );
        self.wakes.push(Box::pin(
            async move { Wake::Answer(stream, rrx.await.ok()) },
        ));
    }

    /// Answers `stream` with a bare status, without the application.
    fn refuse(&mut self, stream: u32, status: &[u8], body_ended: bool) {
        let date = self.clock.date();
        let _ = self.conn.send_headers(
            stream,
            [(&b":status"[..], status), (b"date", &date[..])],
            true,
        );
        self.conn.done_with(stream);
        if !body_ended {
            // Whatever body the client is still sending is not wanted.
            self.conn.reset(stream, ErrorCode::NoError);
        }
    }

    fn body_ended(&mut self, stream: u32) {
        if let Some(state) = self.streams.get_mut(&stream) {
            if let Some(tx) = state.body_tx.take() {
                tx.whole.store(true, Ordering::Release);
            }
            if state.answered {
                self.streams.remove(&stream);
            }
        }
    }

    fn answer(&mut self, stream: u32, answer: Option<Response>) {
        let Some(state) = self.streams.get_mut(&stream) else {
            // Reset before the answer: the handler has let go of it now.
            self.conn.done_with(stream);
            return;
        };
        // "Delivered", so a handler awaiting the disconnect signal learns the
        // request completed rather than that the client left.
        if let Some(tx) = state.delivered.take() {
            let _ = tx.send(());
        }
        let Response {
            status,
            headers,
            body,
            trailers,
            // Without an answer, the application dropped the request.
        } = answer.unwrap_or_else(|| Response::new(500));
        // A final answer is 2xx and up (to 999, for those an application invents); a
        // 1xx — 101 included, which HTTP/2 has no use for — is not one.
        let status = if (200..=999).contains(&status) {
            status
        } else {
            500
        };
        let head = state.head;
        let no_body = head || status == 204 || status == 304;
        let (body_len, body) = match body {
            _ if no_body => (None, Body::Empty),
            Body::Bytes(b) => (Some(b.len() as u64), Body::Bytes(b)),
            Body::Empty => (Some(0), Body::Empty),
            streamed @ Body::Stream(_) => (None, streamed),
        };
        let trailers = if no_body { None } else { trailers };
        let Some(fields) = head_fields(status, headers, body_len, head, &mut self.clock) else {
            let _ = self
                .conn
                .send_headers(stream, [(&b":status"[..], &b"500"[..])], true);
            self.finish(stream);
            return;
        };
        let empty = matches!(body, Body::Empty) && trailers.is_none();
        let pairs = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
        if self.conn.send_headers(stream, pairs, empty).is_err() || empty {
            self.finish(stream);
            return;
        }
        let Some(state) = self.streams.get_mut(&stream) else {
            return;
        };
        state.trailers = trailers;
        match body {
            Body::Bytes(data) => {
                state.pending = data;
                state.end = true;
            }
            Body::Empty => state.end = true,
            Body::Stream(body) => {
                self.wakes.push(pull(stream, body));
                return;
            }
        }
        self.flush(stream);
    }

    fn chunk(&mut self, stream: u32, item: Option<Result<Bytes, BoxError>>, body: BodyStream) {
        let Some(state) = self.streams.get_mut(&stream) else {
            return; // reset meanwhile: the body goes with the stream
        };
        if state.answered {
            return;
        }
        match item {
            Some(Ok(chunk)) => {
                state.pending = chunk;
                state.body = Some(body);
            }
            None => state.end = true,
            Some(Err(_)) => {
                // A failed body ends the answer mid-stream: the client sees a
                // reset, never a short body that looks whole.
                self.streams.remove(&stream);
                self.conn.reset(stream, ErrorCode::InternalError);
                self.conn.done_with(stream);
                return;
            }
        }
        self.flush(stream);
    }

    /// Sends what fits of `stream`'s pending bytes; once they are out, pulls a
    /// streamed answer's next chunk, or ends the body, or awaits the trailers.
    fn flush(&mut self, stream: u32) {
        let Some(state) = self.streams.get_mut(&stream) else {
            return;
        };
        if state.answered || (state.pending.is_empty() && state.body.is_none() && !state.end) {
            return; // nothing to send yet: a chunk is being pulled
        }
        let ends_here = state.end && state.trailers.is_none();
        match self.conn.send_data(stream, &state.pending, ends_here) {
            Ok(n) => {
                let _ = state.pending.split_to(n);
            }
            Err(_) => {
                self.finish(stream);
                return;
            }
        }
        if !state.pending.is_empty() {
            return; // waits for window: Event::SendCapacity comes back here
        }
        if let Some(body) = state.body.take() {
            self.wakes.push(pull(stream, body));
        } else if state.end {
            match state.trailers.take() {
                Some(trailers) => {
                    state.end = false;
                    self.wakes.push(Box::pin(
                        async move { Wake::Trailers(stream, trailers.await) },
                    ));
                }
                None => self.finish(stream),
            }
        }
    }

    fn send_trailers(&mut self, stream: u32, trailers: &TrailerFields) {
        if !self.streams.contains_key(&stream) {
            return;
        }
        let fields: Vec<(Vec<u8>, Vec<u8>)> = trailers
            .iter()
            .map(|(n, v)| (n.to_ascii_lowercase().into_bytes(), v.clone()))
            .filter(|(n, v)| is_token(n) && is_field_value(v))
            .collect();
        // No trailers after all: the body ends with an empty DATA frame, not
        // an empty HEADERS frame that would read as a trailer section.
        let _ = if fields.is_empty() {
            self.conn.send_data(stream, &[], true).map(|_| ())
        } else {
            self.conn.send_headers(
                stream,
                fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
                true,
            )
        };
        self.finish(stream);
    }

    /// The answer is out, or abandoned: the stream leaves the reset budget,
    /// and its state goes once the request body has ended too.
    fn finish(&mut self, stream: u32) {
        self.conn.done_with(stream);
        let Some(state) = self.streams.get_mut(&stream) else {
            return;
        };
        state.answered = true;
        state.pending = Bytes::new();
        state.body = None;
        state.trailers = None;
        match &state.body_tx {
            None => {
                self.streams.remove(&stream);
            }
            // Answered while the client is still sending a body nobody reads
            // any longer: stop it (RFC 9113 §8.1), and its window with it.
            Some(tx) if tx.chunks.is_closed() => {
                self.streams.remove(&stream);
                self.conn.reset(stream, ErrorCode::NoError);
            }
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Clock, head_fields};

    fn head(
        headers: &[(&str, &str)],
        body_len: Option<u64>,
        head: bool,
    ) -> Option<Vec<(String, String)>> {
        let headers = headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.as_bytes().to_vec()))
            .collect();
        head_fields(201, headers, body_len, head, &mut Clock::default()).map(|fields| {
            fields
                .into_iter()
                .map(|(n, v)| (String::from_utf8(n).unwrap(), String::from_utf8(v).unwrap()))
                .collect()
        })
    }

    #[test]
    fn an_answer_keeps_its_headers_in_order_with_repeats_lowercased() {
        let fields = head(
            &[
                ("x-a", "1"),
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2"),
                ("X-B", "2"),
            ],
            Some(2),
            false,
        )
        .unwrap();
        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                ":status",
                "x-a",
                "set-cookie",
                "set-cookie",
                "x-b",
                "content-length",
                "date"
            ]
        );
        assert_eq!(fields[0].1, "201");
        assert_eq!(fields[2].1, "a=1");
        assert_eq!(fields[3].1, "b=2");
    }

    #[test]
    fn framing_and_connection_fields_from_the_application_are_not_sent_as_given() {
        // Matched in any case: the body decides the length, and HTTP/2 has no
        // use for fields that describe an HTTP/1.1 connection (§8.2.2).
        let fields = head(
            &[
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "99"),
                ("connection", "close"),
                ("keep-alive", "5"),
                ("upgrade", "websocket"),
            ],
            Some(2),
            false,
        )
        .unwrap();
        let length: Vec<_> = fields
            .iter()
            .filter(|(n, _)| n == "content-length")
            .collect();
        assert_eq!(length, [&("content-length".to_string(), "2".to_string())]);
        assert!(!fields.iter().any(|(n, _)| {
            ["transfer-encoding", "connection", "keep-alive", "upgrade"].contains(&n.as_str())
        }));
        // A streamed body states no length at all.
        let fields = head(&[("content-length", "99")], None, false).unwrap();
        assert!(!fields.iter().any(|(n, _)| n == "content-length"));
        // A HEAD answer keeps a well-formed length, since it has no body to
        // give one; a malformed one is dropped.
        let fields = head(&[("content-length", "99")], None, true).unwrap();
        assert!(fields.contains(&("content-length".into(), "99".into())));
        let fields = head(&[("content-length", "9x")], None, true).unwrap();
        assert!(!fields.iter().any(|(n, _)| n == "content-length"));
    }

    #[test]
    fn a_field_that_cannot_be_sent_makes_the_answer_a_500() {
        for (name, value) in [
            ("bad name", "v"),
            ("x-ok", "line\nbreak"),
            ("x-ok", "nul\0"),
        ] {
            assert!(
                head(&[("x-a", "1"), (name, value)], Some(0), false).is_none(),
                "{name:?}: {value:?}"
            );
        }
    }

    #[test]
    fn a_date_is_added_unless_the_application_set_one() {
        let fields = head(&[], Some(0), false).unwrap();
        assert!(
            fields
                .iter()
                .any(|(n, v)| n == "date" && v.ends_with(" GMT"))
        );
        let fields = head(&[("date", "Sun, 06 Nov 1994 08:49:37 GMT")], Some(0), false).unwrap();
        let dates: Vec<_> = fields.iter().filter(|(n, _)| n == "date").collect();
        assert_eq!(dates.len(), 1);
        assert_eq!(dates[0].1, "Sun, 06 Nov 1994 08:49:37 GMT");
    }
}

/// The driver serving over an in-memory pipe, with our own client state
/// machine as the peer and the test as the application: what h2spec cannot see,
/// which is flow control tied to the application's reading, and Rapid Reset
/// counted until it lets go.
#[cfg(test)]
mod driver_tests {

    /// `:authority` names the target whenever it is present; a
    /// `Host` that names a different host makes the request malformed; `Host`
    /// alone is used only without `:authority`.
    #[test]
    fn authority_wins_over_host_and_a_mismatch_is_refused() {
        let a: &[u8] = b"127.0.0.1:4779";
        assert_eq!(super::named_authority(Some(a), None), Ok(Some(a)));
        assert_eq!(super::named_authority(Some(a), Some(a)), Ok(Some(a)));
        assert_eq!(
            super::named_authority(Some(b"Example.COM"), Some(b"example.com")),
            Ok(Some(&b"Example.COM"[..]))
        );
        assert_eq!(
            super::named_authority(Some(a), Some(b"evil.example")),
            Err(())
        );
        assert_eq!(
            super::named_authority(None, Some(b"only-host.example")),
            Ok(Some(&b"only-host.example"[..]))
        );
        assert_eq!(
            super::named_authority(Some(b""), Some(b"h.example")),
            Ok(Some(&b"h.example"[..]))
        );
        assert_eq!(super::named_authority(None, None), Ok(None));
    }

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use otf_http_proto::h2::ErrorCode;
    use otf_http_proto::h2::conn::{Config, Connection, Event};
    use tokio::sync::mpsc;

    use crate::test_client::Peer;
    use crate::{Body, Exchange, Response, Server};

    fn start(server: Config, client: Config) -> (Peer, mpsc::Receiver<Exchange>, Server) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (tx, rx) = mpsc::channel(1024);
        let config = crate::Config {
            http2: server,
            keep_alive: None,
            ..crate::Config::default()
        };
        let serving = Server::new(config, tx);
        let server = serving.clone();
        tokio::spawn(async move {
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 2));
            serving.serve(b, crate::Connection::new(peer)).await
        });
        let peer = Peer::new(Connection::client(client), Box::new(a));
        (peer, rx, server)
    }

    fn get(path: &[u8]) -> Vec<(&[u8], &[u8])> {
        vec![
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":authority", b"example.test"),
            (b":path", path),
        ]
    }

    fn ok(body: impl Into<Body>) -> Response {
        Response::new(200)
            .with_header("content-type", "text/plain")
            .with_body(body)
    }

    /// `:path` reaches the application as it came: resolving its dot segments is
    /// a URL parser's, and the caller has the one that counts.
    #[tokio::test]
    async fn a_dot_segment_path_reaches_the_application_as_sent() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        peer.client
            .open_stream(get(b"/public/%2E%2E/admin?b=1"), true)
            .unwrap();
        peer.exchange().await;
        let request = rx.recv().await.unwrap().request;
        assert_eq!(request.path, "/public/%2E%2E/admin?b=1");
        assert_eq!(request.authority.as_deref(), Some("example.test"));
    }

    /// A `Host` naming another host than
    /// `:authority` is answered 400 and never reaches the application; one that
    /// agrees is served at `:authority`.
    #[tokio::test]
    async fn a_host_that_disagrees_with_the_authority_is_refused() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let mut fields = get(b"/x");
        fields.push((b"host", b"evil.example"));
        let stream = peer.client.open_stream(fields, true).unwrap();
        let events = peer.exchange().await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Headers { stream: s, pseudo, .. }
            if *s == stream && pseudo.status == Some(400))),
            "{events:?}"
        );
        assert!(rx.try_recv().is_err(), "the application saw the request");

        let mut fields = get(b"/y");
        fields.push((b"host", b"EXAMPLE.test"));
        peer.client.open_stream(fields, true).unwrap();
        peer.exchange().await;
        let request = rx.recv().await.unwrap().request;
        assert_eq!(request.path, "/y");
    }

    /// A `:scheme` an HTTP server does not serve is refused before the application
    /// sees it; `https` on a cleartext listener — a TLS-terminating proxy's
    /// h2c — reaches it.
    #[tokio::test]
    async fn only_an_http_or_https_scheme_is_served() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let fields: Vec<(&[u8], &[u8])> = get(b"/x")
            .into_iter()
            .map(|(n, v)| {
                if n == b":scheme" {
                    (n, &b"ftp"[..])
                } else {
                    (n, v)
                }
            })
            .collect();
        let stream = peer.client.open_stream(fields, true).unwrap();
        let events = peer.exchange().await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Headers { stream: s, pseudo, .. }
            if *s == stream && pseudo.status == Some(400))),
            "{events:?}"
        );
        assert!(rx.try_recv().is_err(), "the application saw the request");

        let fields: Vec<(&[u8], &[u8])> = get(b"/y")
            .into_iter()
            .map(|(n, v)| {
                if n == b":scheme" {
                    (n, &b"https"[..])
                } else {
                    (n, v)
                }
            })
            .collect();
        peer.client.open_stream(fields, true).unwrap();
        peer.exchange().await;
        let request = rx.recv().await.unwrap().request;
        assert_eq!(request.path, "/y");
    }

    #[tokio::test]
    async fn a_request_reaches_the_application_and_its_answer_the_client() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let stream = peer.client.open_stream(get(b"/a?b=1"), true).unwrap();
        peer.exchange().await;
        let Exchange {
            request,
            responder,
            upgrade,
            ..
        } = rx.recv().await.unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/a?b=1");
        assert!(upgrade.is_none(), "HTTP/2 has no upgrade");
        responder.respond(ok(b"hello".to_vec())).unwrap();
        let events = peer.exchange().await;
        assert!(
            matches!(&events[0], Event::Headers { stream: s, pseudo, fields, end_stream: false }
            if *s == stream && pseudo.status == Some(200)
                && fields.iter().any(|(n, v)| n == b"content-length" && v == b"5")
                && fields.iter().any(|(n, _)| n == b"date")),
            "{events:?}"
        );
        assert_eq!(
            events[1],
            Event::Data {
                stream,
                data: b"hello".to_vec(),
                end_stream: true
            }
        );
    }

    /// An upload gets at most a stream window ahead of an application that does not
    /// read, and moves on as soon as it does.
    #[tokio::test(start_paused = true)]
    async fn a_request_body_moves_only_as_the_application_reads_it() {
        let window = 64 * 1024;
        let server = Config {
            stream_window: window,
            connection_window: 1 << 20,
            ..Config::default()
        };
        let (mut peer, mut rx, _server) = start(server, Config::default());
        let mut post = get(b"/upload");
        post[0].1 = b"POST";
        let stream = peer.client.open_stream(post, false).unwrap();
        peer.exchange().await;
        let body = vec![1u8; 1 << 20];
        let mut sent = peer.client.send_data(stream, &body, true).unwrap();
        peer.exchange().await;
        // The SETTINGS above bound the stream; nothing more fits until read.
        sent += peer.client.send_data(stream, &body[sent..], true).unwrap();
        peer.exchange().await;
        assert_eq!(sent, window as usize, "the upload outran the window");

        let Exchange {
            request, responder, ..
        } = rx.recv().await.unwrap();
        let mut chunks = request.body;
        let mut read = 0;
        while read < body.len() {
            // The application reads what has arrived, which gives window back.
            while let Ok(Some(chunk)) =
                tokio::time::timeout(Duration::from_millis(20), chunks.chunk()).await
            {
                read += chunk.unwrap().len();
            }
            peer.exchange().await;
            if sent < body.len() {
                sent += peer.client.send_data(stream, &body[sent..], true).unwrap();
            }
            peer.exchange().await;
            assert!(sent - read <= window as usize, "{sent} sent, {read} read");
        }
        assert_eq!(read, body.len());
        responder.respond(ok(Body::Empty)).unwrap();
        let events = peer.exchange().await;
        assert!(
            matches!(
                &events[..],
                [Event::Headers {
                    end_stream: true,
                    ..
                }]
            ),
            "{events:?}"
        );
    }

    /// A streamed answer is pulled from the application only as the client's window
    /// lets it out: a client that never opens its window costs one chunk.
    #[tokio::test]
    async fn a_streamed_answer_is_pulled_only_as_the_window_allows() {
        let client = Config {
            stream_window: 65_535,
            connection_window: 65_535,
            ..Config::default()
        };
        let (mut peer, mut rx, _server) = start(Config::default(), client);
        let stream = peer.client.open_stream(get(b"/stream"), true).unwrap();
        peer.exchange().await;
        let responder = rx.recv().await.unwrap().responder;
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let chunk = bytes::Bytes::from(vec![9u8; 16 * 1024]);
        let endless = futures_util::stream::repeat_with(move || {
            counter.fetch_add(chunk.len(), Ordering::SeqCst);
            Ok(chunk.clone())
        });
        responder
            .respond(ok(Body::Stream(Box::pin(endless))))
            .unwrap();
        let mut received = 0;
        for e in peer.exchange().await {
            if let Event::Data { data, .. } = e {
                received += data.len();
            }
        }
        assert_eq!(received, 65_535, "the client's whole window, no more");
        let at_rest = pulled.load(Ordering::SeqCst);
        assert!(
            at_rest <= 65_535 + 16 * 1024,
            "pulled {at_rest} for a 65,535-byte window"
        );
        // Opening the window lets more out.
        peer.client.release(stream, received);
        let more: usize = peer
            .exchange()
            .await
            .into_iter()
            .map(|e| {
                if let Event::Data { data, .. } = e {
                    data.len()
                } else {
                    0
                }
            })
            .sum();
        assert!(more > 0);
    }

    /// CVE-2023-44487: requests opened and reset while the application is still on
    /// them end the connection past the budget...
    #[tokio::test]
    async fn rapid_reset_against_a_busy_application_ends_the_connection() {
        let server = Config {
            max_pending_resets: 10,
            ..Config::default()
        };
        let (mut peer, mut rx, _server) = start(server, Config::default());
        let mut held = Vec::new();
        for _ in 0..30 {
            let stream = peer.client.open_stream(get(b"/"), true).unwrap();
            peer.client.reset(stream, ErrorCode::Cancel);
            peer.exchange().await;
            // The application has the request and is still working on it.
            while let Ok(pending) = rx.try_recv() {
                held.push(pending);
            }
            if peer.goaway.is_some() {
                break;
            }
        }
        assert_eq!(peer.goaway, Some(ErrorCode::EnhanceYourCalm));
    }

    /// ...but a client that cancels requests the application then lets go of — a
    /// browser navigating — never runs out.
    // The clock is paused, so the waits for quiet between steps take no time.
    #[tokio::test(start_paused = true)]
    async fn ordinary_cancellations_do_not_exhaust_the_budget() {
        let server = Config {
            max_pending_resets: 10,
            ..Config::default()
        };
        let (mut peer, mut rx, _server) = start(server, Config::default());
        for _ in 0..100 {
            let stream = peer.client.open_stream(get(b"/"), true).unwrap();
            peer.client.reset(stream, ErrorCode::Cancel);
            peer.exchange().await;
            // The application notices the cancellation and drops the request.
            while let Ok(pending) = rx.try_recv() {
                drop(pending);
            }
            peer.exchange().await;
        }
        assert_eq!(peer.goaway, None);
        assert!(!peer.closed);
    }

    /// A connection lost mid-upload fails the application's body; it never reads as
    /// a body that ended.
    #[tokio::test]
    async fn a_connection_lost_mid_body_fails_the_body() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let mut post = get(b"/upload");
        post[0].1 = b"POST";
        let stream = peer.client.open_stream(post, false).unwrap();
        peer.client.send_data(stream, b"half of it", false).unwrap();
        peer.exchange().await;
        let Exchange {
            request,
            responder: _responder,
            ..
        } = rx.recv().await.unwrap();
        let mut body = request.body;
        assert_eq!(body.chunk().await.unwrap().unwrap(), "half of it");
        drop(peer); // the client vanishes
        assert!(
            matches!(body.chunk().await, Some(Err(_))),
            "a truncated body must fail"
        );
    }

    #[tokio::test]
    async fn a_reset_before_the_answer_fires_the_disconnect_signal() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let stream = peer.client.open_stream(get(b"/"), true).unwrap();
        peer.exchange().await;
        let Exchange {
            responder: _responder,
            disconnected,
            ..
        } = rx.recv().await.unwrap();
        peer.client.reset(stream, ErrorCode::Cancel);
        peer.exchange().await;
        assert!(disconnected.await, "the application should be told");
    }

    #[tokio::test]
    async fn trailers_follow_the_body() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let stream = peer.client.open_stream(get(b"/grpc"), true).unwrap();
        peer.exchange().await;
        let responder = rx.recv().await.unwrap().responder;
        let mut response = ok(b"payload".to_vec());
        response.trailers = Some(Box::pin(async {
            vec![("grpc-status".to_string(), b"0".to_vec())]
        }));
        responder.respond(response).unwrap();
        let events = peer.exchange().await;
        assert!(
            matches!(
                &events[1],
                Event::Data {
                    end_stream: false,
                    ..
                }
            ),
            "{events:?}"
        );
        assert_eq!(
            events[2],
            Event::Trailers {
                stream,
                fields: vec![(b"grpc-status".to_vec(), b"0".to_vec())]
            }
        );
    }

    #[tokio::test]
    async fn a_head_answer_keeps_its_length_and_sends_no_body() {
        let (mut peer, mut rx, _server) = start(Config::default(), Config::default());
        let mut head = get(b"/");
        head[0].1 = b"HEAD";
        peer.client.open_stream(head, true).unwrap();
        peer.exchange().await;
        let responder = rx.recv().await.unwrap().responder;
        let mut response = ok(b"ignored".to_vec());
        response
            .headers
            .push(("content-length".into(), b"1234".to_vec()));
        responder.respond(response).unwrap();
        let events = peer.exchange().await;
        assert!(
            matches!(&events[..], [Event::Headers { end_stream: true, fields, .. }]
            if fields.iter().any(|(n, v)| n == b"content-length" && v == b"1234")),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn draining_finishes_the_open_request_then_closes() {
        let (mut peer, mut rx, server) = start(Config::default(), Config::default());
        let stream = peer.client.open_stream(get(b"/"), true).unwrap();
        peer.exchange().await;
        let responder = rx.recv().await.unwrap().responder;
        server.drain();
        peer.exchange().await;
        assert_eq!(peer.goaway, Some(ErrorCode::NoError));
        assert!(!peer.closed, "the open request is still owed its answer");
        responder.respond(ok(b"last".to_vec())).unwrap();
        let events = peer.exchange().await;
        assert!(events.contains(&Event::Data {
            stream,
            data: b"last".to_vec(),
            end_stream: true
        }));
        assert!(peer.closed, "nothing left open: the connection closes");
    }

    /// An abandoned upload gives back the window its unread chunks held: the
    /// connection's is shared, and later uploads would stall without it.
    #[tokio::test]
    async fn abandoned_uploads_do_not_use_up_the_connections_window() {
        let server = Config {
            stream_window: 65_535,
            connection_window: 65_535,
            ..Config::default()
        };
        let (mut peer, mut rx, _server) = start(server, Config::default());
        let mut post = get(b"/upload");
        post[0].1 = b"POST";
        for round in 0..8 {
            let stream = peer.client.open_stream(post.clone(), false).unwrap();
            let sent = peer.client.send_data(stream, &[0; 40_000], false).unwrap();
            assert_eq!(sent, 40_000, "no window left in round {round}");
            peer.exchange().await;
            // Dropped with everything it was sent still unread.
            let responder = rx.recv().await.unwrap().responder;
            responder.respond(ok(Body::Empty)).unwrap();
            peer.exchange().await;
        }
    }
}
