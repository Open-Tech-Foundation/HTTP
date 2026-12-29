//! One HTTP/1.1 connection, on [`otf_http_proto`]'s state machines.
//!
//! The connection reads into one buffer it keeps for its whole life, parses
//! each request head out of it in place, and hands the request to the
//! application the same way the HTTP/2 path does (an [`Exchange`] on the
//! server's channel). While the application works, the connection keeps
//! reading: a request body is decoded and forwarded as it is taken, and once the
//! body is done, the read is how a client that went away is noticed.
//!
//! Reading and writing are separate futures on the two halves of the stream,
//! run together. A handler that streams its response while the request body is
//! still arriving — an echo, a proxy — would otherwise deadlock against a
//! client that is itself blocked sending that body.
//!
//! Pipelined requests are answered in order; a request whose body was not
//! fully read by the time its response is sent ends the connection rather than
//! leaving unread bytes to be taken for the next request.

// Moved code (D11): each index is below a length checked beside it.
#![allow(clippy::indexing_slicing)]

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use otf_http_proto::date::{IMF_FIXDATE_LEN, imf_fixdate};
use otf_http_proto::fields::{Field, is_authority};
use otf_http_proto::h1::{
    Body as Framed, CHUNK_END, CONTINUE, Chunk, ChunkedDecoder, Framing, Limits, Parsed,
    RequestError, RequestHead, TargetForm, chunk_header, encode_last_chunk, encode_response_head,
    parse_request,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::server::Context;
use crate::types::{Disconnected, Responder};
use crate::websocket::accept_for;
use crate::{
    Body, BodyStream, Error, ErrorKind, Exchange, Headers, Request, RequestBody, Response, Upgrade,
    Upgraded, Version,
};

/// How many decoded body chunks may wait between the connection and the
/// application. It pulls; the connection reads only as it does.
const BODY_CHANNEL: usize = 4;

/// The most body bytes decoded into one chunk handed to the application.
const MAX_BODY_CHUNK: usize = 64 * 1024;

/// A response body at most this large is written in one call with its head.
const COALESCE_BODY: usize = 16 * 1024;

/// The spare room a read is given. `read_buf` on a full `Vec` grows it by a
/// few bytes at a time, which would read a large body in tiny pieces.
const READ_SIZE: usize = 16 * 1024;

/// Reads once into `buf`'s spare capacity, reserving [`READ_SIZE`] first.
async fn read_more<R: AsyncRead + Unpin>(rd: &mut R, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    buf.reserve(READ_SIZE);
    rd.read_buf(buf).await
}

/// Serves HTTP/1.1 on `io` until the connection ends. `buf` holds whatever was
/// read before the protocol was chosen.
pub(crate) async fn serve<S>(io: S, mut buf: Vec<u8>, mut ctx: Context) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut fields: Vec<Field> = Vec::with_capacity(16);
    let mut hosts = Hosts::default();
    let mut clock = Clock::default();
    // Shared by every request without a body.
    let no_body = Arc::new(AtomicBool::new(true));
    loop {
        // ---- the next head ------------------------------------------------
        let head = match read_head(&mut rd, &mut buf, &mut fields, &mut ctx).await {
            HeadOutcome::Head(head) => head,
            HeadOutcome::Closed => return Ok(()),
            HeadOutcome::Failed(e) => return Err(e),
            HeadOutcome::Refused(e) => {
                let _ = write_error(&mut wr, e.status(), &mut clock).await;
                let _ = wr.shutdown().await;
                return Err(refused(e));
            }
        };

        // ---- CONNECT: answered here, and the connection closed --------------
        // A 2xx to CONNECT says a tunnel is open (RFC 9110 §9.3.6), and this
        // server opens none, so the application never sees one to answer. Closing
        // matters as much as the status: what a client sends after CONNECT is
        // tunnel bytes, and parsing them as the next request is how a request
        // gets smuggled past a proxy that took the CONNECT at its word.
        // Authority form is the only form CONNECT may take, and only CONNECT
        // may take it (the parser enforces both).
        if head.target_form == TargetForm::Authority {
            let _ = write_error(&mut wr, 501, &mut clock).await;
            let _ = wr.shutdown().await;
            return Ok(());
        }
        // ---- `OPTIONS *`: about the server, answered by it -----------------
        // Asterisk form asks about the server as a whole, not a resource (RFC
        // 9110 §9.3.7), and `*` is no URL path, so a handler could only be
        // handed one the client never sent. The server answers 204, and keeps
        // the connection when nothing follows the head; a body it would have
        // to read past is not worth reading for a no-op, so then it closes.
        if head.target_form == TargetForm::Asterisk {
            let keep = head.body == Framed::Empty && head.keep_alive;
            let written = write_bare(&mut wr, 204, Framing::NoBody, keep, &[], &mut clock).await;
            if !keep || written.is_err() {
                let _ = wr.shutdown().await;
                return written.map_err(|e| Error::broken(&e));
            }
            buf.drain(..head.len);
            continue;
        }

        // ---- the request, to the application ------------------------------
        let method = String::from_utf8_lossy(head.method.of(&buf)).into_owned();
        let is_head = method == "HEAD";
        let Some((authority, path)) = target(&buf, &head, &mut hosts) else {
            let _ = write_error(&mut wr, 400, &mut clock).await;
            let _ = wr.shutdown().await;
            return Err(Error::protocol("the request names no usable host"));
        };
        // A body that declares more than the server takes is refused before
        // the application sees it, and the connection closed: the bytes behind
        // the head are that body, never read.
        if let (Framed::Length(n), Some(max)) = (head.body, ctx.config.max_body)
            && n > max
        {
            let _ = write_error(&mut wr, 413, &mut clock).await;
            let _ = wr.shutdown().await;
            return Err(Error::new(
                ErrorKind::Limit,
                format!("a request body of {n} bytes is past the {max}-byte limit"),
            ));
        }
        // A request that is not a well-formed WebSocket handshake is served as
        // the ordinary request it also is, with no upgrade to take.
        let accept = head
            .upgrade
            .then(|| accept_for(&buf, &head, &fields).ok())
            .flatten();
        let headers = Headers::from_head(buf[..head.len].to_vec(), fields.clone());
        let body_in = match head.body {
            Framed::Empty => BodyIn::Done,
            Framed::Length(n) => BodyIn::Length(n),
            Framed::Chunked => BodyIn::Chunked(Box::new(ChunkedDecoder::new(ctx.config.http1))),
        };
        // The head's bytes are consumed; what follows is body or next request.
        buf.drain(..head.len);

        let (body, body_tx, body_done) = if body_in.is_done() {
            (RequestBody::empty(), None, no_body.clone())
        } else {
            let (btx, brx) = mpsc::channel(BODY_CHANNEL);
            let done = Arc::new(AtomicBool::new(false));
            let body = RequestBody::http1(brx, done.clone(), ctx.config.body, ctx.config.max_body);
            (body, Some(btx), done)
        };
        let (upgrade_tx, upgrade) = match accept {
            Some(accept) => {
                let (utx, stream) = oneshot::channel();
                (Some(utx), Some(Upgrade { accept, stream }))
            }
            None => (None, None),
        };
        let (rtx, rrx) = oneshot::channel();
        let (dtx, drx) = oneshot::channel();
        let exchange = Exchange {
            request: Request {
                method,
                authority,
                path,
                version: Version::Http11,
                headers,
                body,
                connection: ctx.connection.clone(),
            },
            responder: Responder(rtx),
            disconnected: Disconnected(drx),
            upgrade,
        };
        if ctx.requests.send(exchange).await.is_err() {
            let _ = write_error(&mut wr, 503, &mut clock).await;
            let _ = wr.shutdown().await;
            return Ok(());
        }
        if head.expect_continue && body_tx.is_some() {
            let asked = wr.write_all(CONTINUE).await;
            asked.map_err(|e| Error::broken(&e))?;
            wr.flush().await.map_err(|e| Error::broken(&e))?;
        }

        // ---- reading and answering, together ------------------------------
        let answering = AtomicBool::new(false);
        let draining = ctx.is_draining();
        let keep_alive = head.keep_alive && !draining;
        let (answered, stopped_reading) = {
            let limits = ctx.config.http1;
            let mut reader = pin!(feed(
                &mut rd, &mut buf, body_in, body_tx, &body_done, limits
            ));
            let mut writer = pin!(respond(
                &mut wr,
                rrx,
                dtx,
                Asked {
                    head: is_head,
                    keep_alive,
                    upgrade: upgrade_tx.is_some(),
                },
                &body_done,
                &answering,
                &mut clock,
            ));
            let mut stopped_reading = false;
            // The writer first: an answer that is ready goes out even when the
            // client has just stopped sending.
            let ended = std::future::poll_fn(|cx| {
                if let Poll::Ready(answered) = writer.as_mut().poll(cx) {
                    return Poll::Ready(Ok(answered));
                }
                if !stopped_reading && let Poll::Ready(ended) = reader.as_mut().poll(cx) {
                    // The client hung up, or broke its body's framing, before
                    // the application answered: drop the answer, which is what
                    // `Disconnected` reports, and close.
                    match ended {
                        ReadEnd::Eof if !answering.load(Ordering::Acquire) => {
                            return Poll::Ready(Err(None));
                        }
                        ReadEnd::Failed(e) if !answering.load(Ordering::Acquire) => {
                            return Poll::Ready(Err(Some(e)));
                        }
                        // Mid-answer, or the buffer is full of pipelined bytes:
                        // finish writing, then close.
                        _ => stopped_reading = true,
                    }
                }
                Poll::Pending
            })
            .await;
            match ended {
                Ok(answered) => (answered, stopped_reading),
                Err(None) => return Ok(()),
                Err(Some(e)) => return Err(e),
            }
        };
        let answered = answered.map_err(|e| Error::broken(&e))?;
        match answered {
            Answered::Upgraded => {
                let Some(utx) = upgrade_tx else { return Ok(()) };
                let unread = std::mem::take(&mut buf);
                let _ = utx.send(Upgraded::new(Box::new(rd.unsplit(wr)), unread));
                return Ok(());
            }
            Answered::Close => {
                let _ = wr.shutdown().await;
                return Ok(());
            }
            // A stopping server dropped it: queued when the drain took the
            // application's queue away, it was never seen. Closed with no
            // answer, which a client reads as "not processed" and a gateway
            // retries (RFC 9110 §9.2.2), rather than a 500 for an error nobody
            // made. Otherwise the application dropped it.
            Answered::Dropped => {
                if !ctx.is_draining() {
                    let _ = write_error(&mut wr, 500, &mut clock).await;
                }
                let _ = wr.shutdown().await;
                return Ok(());
            }
            Answered::KeepAlive => {
                if stopped_reading || !body_done.load(Ordering::Acquire) || ctx.is_draining() {
                    let _ = wr.shutdown().await;
                    return Ok(());
                }
            }
        }
    }
}

/// The error a head the parser refused is reported as.
pub(crate) fn refused(e: RequestError) -> Error {
    let kind = match e {
        RequestError::HeadTooLarge | RequestError::TooManyFields | RequestError::TargetTooLong => {
            ErrorKind::Limit
        }
        _ => ErrorKind::Protocol,
    };
    Error::new(kind, format!("the request head was refused: {e}"))
}

enum HeadOutcome {
    Head(RequestHead),
    Closed,
    Refused(RequestError),
    Failed(Error),
}

/// Reads until a complete head is at the start of `buf`.
///
/// The deadline counts from when the connection starts waiting, so that an idle
/// keep-alive connection is closed by the same one.
async fn read_head<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
    fields: &mut Vec<Field>,
    ctx: &mut Context,
) -> HeadOutcome {
    let wait = ctx.config.head;
    let deadline = wait.and_then(|d| tokio::time::Instant::now().checked_add(d));
    loop {
        if !buf.is_empty() {
            match parse_request(buf, &ctx.config.http1, fields) {
                Ok(Parsed::Complete(head)) => return HeadOutcome::Head(head),
                Ok(Parsed::Partial) => {}
                Err(e) => return HeadOutcome::Refused(e),
            }
        }
        // Idle between requests, a drain ends the connection now; mid-head,
        // the client gets to finish (the deadline still bounds it).
        let idle = buf.is_empty();
        if idle && ctx.is_draining() {
            return HeadOutcome::Closed;
        }
        let read = async {
            let mut read = pin!(read_more(rd, buf));
            let mut draining = pin!(ctx.draining.changed());
            std::future::poll_fn(|cx| {
                if idle && draining.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                read.as_mut().poll(cx).map(Some)
            })
            .await
        };
        let outcome = match deadline {
            Some(at) => match tokio::time::timeout_at(at, read).await {
                Ok(outcome) => outcome,
                Err(_) if idle => return HeadOutcome::Closed,
                Err(_) => {
                    return HeadOutcome::Failed(Error::late(
                        "the request head did not arrive in time",
                    ));
                }
            },
            None => read.await,
        };
        match outcome {
            None | Some(Ok(0)) => return HeadOutcome::Closed,
            Some(Err(e)) => return HeadOutcome::Failed(Error::broken(&e)),
            Some(Ok(_)) => {}
        }
    }
}

/// Where the request body stands.
enum BodyIn {
    Done,
    Length(u64),
    Chunked(Box<ChunkedDecoder>),
}

impl BodyIn {
    fn is_done(&self) -> bool {
        matches!(self, BodyIn::Done)
    }
}

/// Why the reading half stopped.
enum ReadEnd {
    Eof,
    Failed(Error),
    Full,
}

/// The reading half while a request is answered: forwards the body (if any)
/// as the application takes it, then keeps reading so a vanished client is noticed,
/// buffering any pipelined request up to the head limit.
async fn feed<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
    mut body: BodyIn,
    mut tx: Option<mpsc::Sender<Result<Bytes, Error>>>,
    body_done: &AtomicBool,
    limits: Limits,
) -> ReadEnd {
    loop {
        // Forward what the buffer already holds.
        while !body.is_done() {
            let Some(sender) = &tx else { break };
            let (chunk, consumed, finished) = match &mut body {
                BodyIn::Done => break,
                BodyIn::Length(remaining) => {
                    let n = (*remaining)
                        .min(buf.len() as u64)
                        .min(MAX_BODY_CHUNK as u64) as usize;
                    *remaining -= n as u64;
                    (buf[..n].to_vec(), n, *remaining == 0)
                }
                BodyIn::Chunked(decoder) => {
                    let mut out = Vec::new();
                    let mut at = 0;
                    let mut end = false;
                    while out.len() < MAX_BODY_CHUNK {
                        match decoder.decode(&buf[at..]) {
                            Ok((used, Chunk::Data(d))) => {
                                out.extend_from_slice(d);
                                at += used;
                            }
                            Ok((used, Chunk::End)) => {
                                at += used;
                                end = true;
                                break;
                            }
                            Ok((used, Chunk::NeedMore)) => {
                                at += used;
                                break;
                            }
                            Err(e) => {
                                let e = Error::protocol(e);
                                let _ = sender.send(Err(e.clone())).await;
                                return ReadEnd::Failed(e);
                            }
                        }
                    }
                    (out, at, end)
                }
            };
            buf.drain(..consumed);
            if !chunk.is_empty() && sender.send(Ok(chunk.into())).await.is_err() {
                // The application dropped the body unread: stop forwarding. Its
                // remaining bytes are never read, so the connection will close.
                tx = None;
                break;
            }
            if finished {
                body = BodyIn::Done;
                body_done.store(true, Ordering::Release);
                tx = None; // ends the application's stream
                break;
            }
            if consumed == 0 {
                break; // need more bytes
            }
        }
        // An abandoned body is read no further on its own behalf; what is
        // still read below is only how a disconnect is noticed.
        if buf.len() >= limits.max_head_bytes {
            return ReadEnd::Full;
        }
        match read_more(rd, buf).await {
            Ok(0) => {
                if let Some(sender) = &tx {
                    let _ = sender
                        .send(Err(Error::closed(
                            "the connection closed before the request body ended",
                        )))
                        .await;
                }
                return ReadEnd::Eof;
            }
            Ok(_) => {}
            Err(e) => {
                let e = Error::broken(&e);
                if let Some(sender) = &tx {
                    let _ = sender.send(Err(e.clone())).await;
                }
                return ReadEnd::Failed(e);
            }
        }
    }
}

/// How a response ended.
enum Answered {
    KeepAlive,
    Close,
    Upgraded,
    /// The application's answer never came: the request was dropped.
    Dropped,
}

/// What the request asked for that its answer depends on.
struct Asked {
    /// A `HEAD`: no body goes back.
    head: bool,
    /// The connection may carry another request.
    keep_alive: bool,
    /// A `101` may answer it.
    upgrade: bool,
}

/// The writing half: waits for the application's answer and writes it.
async fn respond<W: AsyncWrite + Unpin>(
    wr: &mut W,
    rrx: oneshot::Receiver<Response>,
    dtx: oneshot::Sender<()>,
    asked: Asked,
    body_done: &AtomicBool,
    answering: &AtomicBool,
    clock: &mut Clock,
) -> std::io::Result<Answered> {
    let is_head = asked.head;
    let answer = rrx.await;
    // Past here the answer is written even if the client goes quiet: the
    // application has already been told it was delivered.
    answering.store(true, Ordering::Release);
    let response = match answer {
        Ok(response) => response,
        // Dropped without an answer: what that means depends on whether the
        // server is stopping, which the connection decides.
        Err(_) => {
            let _ = dtx.send(());
            return Ok(Answered::Dropped);
        }
    };
    // "Delivered", so a handler waiting on the disconnect signal learns the
    // request completed rather than that the client left.
    let _ = dtx.send(());

    let status = response.status;
    let switching = status == 101 && asked.upgrade;
    // A 1xx is not a final answer (RFC 9110 §15.2): a client would go on
    // waiting for one, and take the next answer for it.
    if !switching && !(200..=999).contains(&status) {
        write_error(wr, 500, clock).await?;
        return Ok(Answered::Close);
    }
    // A connection whose request body is still unread cannot carry another
    // request: say so in this response.
    let keep_alive = asked.keep_alive && (switching || body_done.load(Ordering::Acquire));
    let Response {
        headers,
        body,
        trailers,
        ..
    } = response;
    let head_length = if is_head {
        head_content_length(&headers)
    } else {
        None
    };
    let no_body = switching || status == 204 || status == 304;
    let framing = if no_body {
        Framing::NoBody
    } else if is_head {
        match (&body, head_length) {
            (_, Some(n)) => Framing::Length(n),
            (Body::Bytes(b), None) => Framing::Length(b.len() as u64),
            (Body::Empty, None) => Framing::Length(0),
            (Body::Stream(_), None) => Framing::NoBody,
        }
    } else {
        match (&body, &trailers) {
            (Body::Empty, None) => Framing::Length(0),
            (Body::Bytes(b), None) => Framing::Length(b.len() as u64),
            _ => Framing::Chunked,
        }
    };

    let mut out = Vec::with_capacity(256);
    let fields = headers.iter().map(|(n, v)| (n.as_bytes(), v.as_slice()));
    if encode_response_head(&mut out, status, fields, framing, &clock.date(), keep_alive).is_err() {
        // A field that cannot be sent makes the answer a 500.
        write_error(wr, 500, clock).await?;
        return Ok(Answered::Close);
    }
    if switching {
        wr.write_all(&out).await?;
        wr.flush().await?;
        return Ok(Answered::Upgraded);
    }
    if is_head || no_body {
        wr.write_all(&out).await?;
    } else {
        match body {
            Body::Empty if framing != Framing::Chunked => wr.write_all(&out).await?,
            Body::Bytes(bytes) if framing != Framing::Chunked => {
                if bytes.len() <= COALESCE_BODY {
                    out.extend_from_slice(&bytes);
                    wr.write_all(&out).await?;
                } else {
                    wr.write_all(&out).await?;
                    wr.write_all(&bytes).await?;
                }
            }
            body => {
                let mut stream: BodyStream = match body {
                    Body::Stream(s) => s,
                    Body::Bytes(b) => Box::pin(futures_util::stream::iter([Ok(b)])),
                    Body::Empty => Box::pin(futures_util::stream::empty()),
                };
                // The head goes out with the first chunks.
                let Ok(mut end) = write_chunks(wr, &mut stream, out).await? else {
                    // A failed body ends the response mid-stream; a client
                    // sees the truncation, not a well-formed lie.
                    return Ok(Answered::Close);
                };
                let trailers = match trailers {
                    Some(fut) => fut.await,
                    None => Vec::new(),
                };
                let mark = end.len();
                let pairs = trailers.iter().map(|(n, v)| (n.as_bytes(), v.as_slice()));
                if encode_last_chunk(&mut end, pairs).is_err() {
                    end.truncate(mark);
                    let _ = encode_last_chunk(&mut end, std::iter::empty());
                }
                wr.write_all(&end).await?;
            }
        }
    }
    wr.flush().await?;
    Ok(if keep_alive {
        Answered::KeepAlive
    } else {
        Answered::Close
    })
}

/// The most framed body bytes gathered before they are written.
const GATHER: usize = 64 * 1024;

/// Writes `stream` as chunks after `pending` (a head, or nothing), gathering
/// every chunk already available into one write and writing whenever the
/// stream would have to wait — one syscall for a body produced at once, and no
/// delay for one produced slowly. Returns what is still unwritten when the
/// stream ends, for the caller to finish with the last chunk; `Err(())` when
/// the stream failed.
async fn write_chunks<W: AsyncWrite + Unpin>(
    wr: &mut W,
    stream: &mut BodyStream,
    mut pending: Vec<u8>,
) -> std::io::Result<Result<Vec<u8>, ()>> {
    loop {
        let item = match stream.next().now_or_never() {
            Some(item) => item,
            None => {
                if !pending.is_empty() {
                    wr.write_all(&pending).await?;
                    pending.clear();
                }
                stream.next().await
            }
        };
        match item {
            None => return Ok(Ok(pending)),
            Some(Err(_)) => {
                if !pending.is_empty() {
                    wr.write_all(&pending).await?;
                }
                return Ok(Err(()));
            }
            Some(Ok(chunk)) if chunk.is_empty() => {}
            Some(Ok(chunk)) => {
                pending.extend_from_slice(chunk_header(chunk.len()).as_bytes());
                pending.extend_from_slice(&chunk);
                pending.extend_from_slice(CHUNK_END);
                if pending.len() >= GATHER {
                    wr.write_all(&pending).await?;
                    pending.clear();
                }
            }
        }
    }
}

/// A well-formed `Content-Length` the application gave a `HEAD`'s answer, which
/// has no body to state one (RFC 9110 §9.3.2).
pub(crate) fn head_content_length(headers: &[(String, Vec<u8>)]) -> Option<u64> {
    let (_, value) = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))?;
    if value.is_empty() || value.len() > 20 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// An empty response with `status`, and `Connection: close`.
async fn write_error<W: AsyncWrite + Unpin>(
    wr: &mut W,
    status: u16,
    clock: &mut Clock,
) -> std::io::Result<()> {
    write_bare(wr, status, Framing::Length(0), false, &[], clock).await
}

/// As [`write_error`], for a connection of its own.
pub(crate) async fn write_refusal<W: AsyncWrite + Unpin>(
    wr: &mut W,
    status: u16,
    fields: &[(&[u8], &[u8])],
) -> std::io::Result<()> {
    let clock = &mut Clock::default();
    write_bare(wr, status, Framing::Length(0), false, fields, clock).await
}

/// A response that is a head and nothing more.
async fn write_bare<W: AsyncWrite + Unpin>(
    wr: &mut W,
    status: u16,
    framing: Framing,
    keep_alive: bool,
    fields: &[(&[u8], &[u8])],
    clock: &mut Clock,
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(128);
    let fields = fields.iter().copied();
    encode_response_head(&mut out, status, fields, framing, &clock.date(), keep_alive)
        .map_err(std::io::Error::other)?;
    wr.write_all(&out).await?;
    wr.flush().await
}

/// Today's date as `Date` has it, formatted at most once a second.
#[derive(Default)]
pub(crate) struct Clock(Option<(u64, [u8; IMF_FIXDATE_LEN])>);

impl Clock {
    pub(crate) fn date(&mut self) -> [u8; IMF_FIXDATE_LEN] {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match self.0 {
            Some((second, date)) if second == now => date,
            _ => {
                let date = imf_fixdate(now);
                self.0 = Some((now, date));
                date
            }
        }
    }
}

/// The last authority a connection's requests named, and what checking it gave:
/// nearly every request on a connection names the same one, and the check is a
/// pure function of the value, so a hit cannot differ from a miss.
#[derive(Default)]
pub(crate) struct Hosts(Option<(Vec<u8>, Option<Arc<str>>)>);

impl Hosts {
    /// `authority` when it is exactly a host and an optional port.
    ///
    /// A caller builds a URL from it and routes on that, so anything more is a
    /// forgery: `evil.com@real.host` is a URL whose *hostname* is `real.host`,
    /// and `h/admin?` turns `GET /public` into a request for `/admin`.
    pub(crate) fn check(&mut self, authority: &[u8]) -> Option<Arc<str>> {
        if let Some((raw, checked)) = &self.0
            && raw.as_slice() == authority
        {
            return checked.clone();
        }
        let checked = std::str::from_utf8(authority)
            .ok()
            .filter(|a| is_authority(a))
            .map(Arc::from);
        self.0 = Some((authority.to_vec(), checked.clone()));
        checked
    }
}

/// The authority a request names, if any, and its path and query without a
/// fragment. `None` when the authority is not one.
///
/// A target in absolute form carries its own authority, and that one counts:
/// RFC 9112 §3.2.2 has a server ignore `Host` then. Followed instead, a proxy
/// that routed on the target and an application that checked `Host` would
/// disagree about where the request went.
fn target(buf: &[u8], head: &RequestHead, hosts: &mut Hosts) -> Option<(Option<Arc<str>>, String)> {
    let target = std::str::from_utf8(head.target.of(buf)).ok()?;
    let (authority, path) = match head.target_form {
        TargetForm::Absolute => {
            let (_, rest) = target.split_once("://")?;
            let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
            (Some(hosts.check(authority.as_bytes())?), path)
        }
        // The other two forms never get here.
        _ => match head.host.of(buf) {
            b"" => (None, target),
            host => (Some(hosts.check(host)?), target),
        },
    };
    let path = path.split_once('#').map_or(path, |(p, _)| p);
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Some((authority, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authority_is_a_host_and_a_port_and_nothing_else() {
        let check = |authority: &str| Hosts::default().check(authority.as_bytes());
        for good in [
            "example.com",
            "example.com:8080",
            "127.0.0.1:80",
            "[::1]:8080",
            "[::1]",
            "sub.example.com.",
        ] {
            assert_eq!(check(good).as_deref(), Some(good), "{good}");
        }
        for bad in [
            // The forgeries: everything after the host is a different request.
            "example.com/admin",
            "example.com/admin?x=1",
            "example.com?x=1",
            "example.com#f",
            // Userinfo: illegal in `Host`, and the visible half of the URL.
            "evil.com@real.host",
            "evil.com@real.host:443",
            // Not an authority at all.
            "exa mple.com",
            "example.com:notaport",
            "",
        ] {
            assert_eq!(check(bad), None, "{bad} was accepted");
        }
    }

    #[test]
    fn a_remembered_host_answers_as_a_new_one_would() {
        let mut hosts = Hosts::default();
        for _ in 0..2 {
            assert_eq!(hosts.check(b"a.test").as_deref(), Some("a.test"));
        }
        for _ in 0..2 {
            assert_eq!(hosts.check(b"a.test/x"), None);
        }
        assert_eq!(hosts.check(b"b.test:1").as_deref(), Some("b.test:1"));
    }

    fn named(target_and_host: (&str, &str)) -> Option<(Option<String>, String)> {
        let (asked, host) = target_and_host;
        let head = format!("GET {asked} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mut fields = Vec::new();
        match parse_request(head.as_bytes(), &Limits::default(), &mut fields) {
            Ok(Parsed::Complete(parsed)) => target(head.as_bytes(), &parsed, &mut Hosts::default())
                .map(|(authority, path)| (authority.map(|a| a.to_string()), path)),
            Err(_) => None,
            Ok(Parsed::Partial) => panic!("{asked}: a whole head"),
        }
    }

    #[test]
    fn a_target_names_a_host_and_a_path() {
        let found = |authority: &str, path: &str| {
            Some((
                (!authority.is_empty()).then(|| authority.to_string()),
                path.to_string(),
            ))
        };
        assert_eq!(named(("/a?b=1", "x.test")), found("x.test", "/a?b=1"));
        // As it came: resolving dot segments is the caller's URL parser's.
        assert_eq!(
            named(("/a/%2E%2E/b", "x.test")),
            found("x.test", "/a/%2E%2E/b")
        );
        assert_eq!(named(("/a", "x@y")), None);
        // Absolute form: the target's own authority, whatever `Host` says.
        assert_eq!(
            named(("http://t.test:8/a", "x.test")),
            found("t.test:8", "/a")
        );
        assert_eq!(named(("http://t.test?q", "t.test")), found("t.test", "/?q"));
        assert_eq!(named(("http://t.test", "t.test")), found("t.test", "/"));
        assert_eq!(named(("http://u@t.test/a", "t.test")), None);
    }
}
