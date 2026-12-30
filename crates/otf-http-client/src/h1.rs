//! HTTP/1.1: one request on one connection, its response read back, and the
//! connection returned to the pool ([`crate::select`]) when it can carry
//! another.
//!
//! A pooled connection is reused only when the previous response ended exactly
//! where its framing said, and is checked still open before it is handed out
//! again.
//!
//! A streamed upload is written by a task of its own while the response is
//! read. Dropping the request, or its response's body, ends both.

// Moved code (D11): each index is below a length checked beside it.
#![allow(clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::pin::pin;
use std::task::Poll;

use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use otf_http_proto::fields::Field;
use otf_http_proto::h1::{
    CHUNK_END, Chunk, ChunkedDecoder, Framing, Limits, ParsedResponse, ResponseBody, chunk_header,
    encode_last_chunk, encode_request_head, parse_response,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::client::{Body, BodyStream};
use crate::conn::Conn;
use crate::error::BoxError;
use crate::select::{Answer, Exchange, Failure, Frame, Pool, ResponseStream};
use crate::target::Origin;
use crate::{Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};

/// How many body frames may wait between the connection and the reader.
const BODY_CHANNEL: usize = 4;

/// The most body bytes handed over in one frame.
const MAX_FRAME: usize = 64 * 1024;

/// A buffered request body at most this large is written with its head.
const COALESCE_BODY: usize = 64 * 1024;

/// The most framed body bytes gathered before they are written.
const GATHER: usize = 64 * 1024;

fn io_failure(e: &std::io::Error, before_response: bool) -> Failure {
    Failure {
        error: Error::broken(e),
        retry: before_response,
    }
}

fn closed_early() -> Error {
    Error::closed("the connection closed before the response completed")
}

/// The framing a request body goes out with. A method whose request usually
/// has a body says its empty one is empty, as other clients do.
fn request_framing(method: &Method, body: &Body) -> Framing {
    match body {
        Body::Empty if [Method::POST, Method::PUT, Method::PATCH].contains(method) => {
            Framing::Length(0)
        }
        Body::Empty => Framing::NoBody,
        Body::Bytes(b) => Framing::Length(b.len() as u64),
        Body::Stream(_) => Framing::Chunked,
    }
}

pub(crate) async fn exchange_h1(
    pool: &Pool,
    origin: &Origin,
    mut conn: Conn,
    exchange: &Exchange<'_>,
    body: Body,
) -> Result<Answer, Failure> {
    let framing = request_framing(exchange.method, &body);
    let mut head = Vec::with_capacity(512);
    let fields = exchange
        .headers
        .iter()
        .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes()));
    encode_request_head(
        &mut head,
        exchange.method.as_str().as_bytes(),
        exchange.target.as_bytes(),
        exchange.host.as_bytes(),
        fields,
        framing,
    )
    .map_err(|e| Failure {
        error: Error::new(ErrorKind::Request, format!("the request: {e}")),
        retry: false,
    })?;

    // The request out. A streamed body is written by its own task while the
    // response is read: a server may answer before it has read the upload,
    // and waiting for the whole body first would deadlock against it.
    let tls = conn.tls();
    let io = match body {
        Body::Stream(stream) => {
            // The head goes out with the first chunks, from the writer.
            let (rd, wr) = tokio::io::split(conn);
            Io::Uploading(
                rd,
                Upload {
                    task: tokio::spawn(write_chunked(wr, stream, head)),
                    out: None,
                },
            )
        }
        body => {
            let mut rest = None;
            if let Body::Bytes(bytes) = body {
                if bytes.len() <= COALESCE_BODY {
                    head.extend_from_slice(&bytes);
                } else {
                    rest = Some(bytes);
                }
            }
            let sent = async {
                conn.write_all(&head).await?;
                if let Some(rest) = rest {
                    conn.write_all(&rest).await?;
                }
                conn.flush().await
            };
            sent.await.map_err(|e| io_failure(&e, true))?;
            Io::Whole(conn)
        }
    };
    read_response(pool, origin, io, exchange.method, tls).await
}

/// Why a streamed upload stopped.
enum UploadError {
    /// The connection failed, which may be the server's way to say it has read
    /// enough: its answer decides what happens next.
    Io,
    /// The caller's stream failed.
    Body(Error),
}

/// Writes a streamed request body, chunked. Ends the body cleanly when the
/// stream ends; on a stream error, stops without the last chunk so the server
/// sees a truncated body rather than a complete one.
/// Hands the write half back once the body is out, so the connection can be
/// reunited and pooled.
async fn write_chunked(
    mut wr: WriteHalf<Conn>,
    mut stream: BodyStream,
    head: Vec<u8>,
) -> Result<WriteHalf<Conn>, UploadError> {
    let written = write_chunks(&mut wr, &mut stream, head).await;
    let mut end = written
        .map_err(|_| UploadError::Io)?
        .map_err(|e| UploadError::Body(Error::upload(e)))?;
    let _ = encode_last_chunk(&mut end, std::iter::empty());
    wr.write_all(&end).await.map_err(|_| UploadError::Io)?;
    wr.flush().await.map_err(|_| UploadError::Io)?;
    Ok(wr)
}

/// Writes `stream` as chunks after `pending` (a head, or nothing), gathering
/// every chunk already available into one write and writing whenever the
/// stream would have to wait: one syscall for a body produced at once, and no
/// delay for one produced slowly. Returns what is still unwritten when the
/// stream ends, for the caller to finish with the last chunk; the inner error
/// is the stream's.
async fn write_chunks<W: AsyncWrite + Unpin>(
    wr: &mut W,
    stream: &mut BodyStream,
    mut pending: Vec<u8>,
) -> std::io::Result<Result<Vec<u8>, BoxError>> {
    loop {
        let item = match stream.next().now_or_never() {
            Some(item) => item,
            None => {
                if !pending.is_empty() {
                    wr.write_all(&pending).await?;
                    wr.flush().await?;
                    pending.clear();
                }
                stream.next().await
            }
        };
        match item {
            None => return Ok(Ok(pending)),
            Some(Err(e)) => return Ok(Err(e)),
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

/// The task writing a streamed request body, ended with this.
struct Upload {
    task: JoinHandle<Result<WriteHalf<Conn>, UploadError>>,
    /// What the task returned, once it has ended: the write half if the body
    /// went out whole.
    out: Option<Option<WriteHalf<Conn>>>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Upload {
    /// Ready once the task has ended, with an error only when the caller's
    /// stream failed: the response is then not worth waiting for.
    fn poll_ended(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<(), Error>> {
        if self.out.is_some() {
            return Poll::Ready(Ok(()));
        }
        let (out, result) = match std::task::ready!(self.task.poll_unpin(cx)) {
            Ok(Ok(wr)) => (Some(wr), Ok(())),
            Ok(Err(UploadError::Body(e))) => (None, Err(e)),
            Ok(Err(UploadError::Io)) | Err(_) => (None, Ok(())),
        };
        self.out = Some(out);
        Poll::Ready(result)
    }
}

/// The connection, whole (and so poolable) or split for a streamed upload.
enum Io {
    Whole(Conn),
    Uploading(ReadHalf<Conn>, Upload),
}

/// Why no more was read.
enum Stopped {
    Io(std::io::Error),
    /// The caller's upload failed.
    Upload(Error),
}

impl Stopped {
    fn error(self) -> Error {
        match self {
            Stopped::Io(e) => Error::broken(&e),
            Stopped::Upload(e) => e,
        }
    }
}

impl Io {
    async fn read_more(&mut self, buf: &mut Vec<u8>) -> Result<usize, Stopped> {
        buf.reserve(16 * 1024);
        let (rd, upload) = match self {
            Io::Whole(c) => return c.read_buf(buf).await.map_err(Stopped::Io),
            Io::Uploading(rd, upload) => (rd, upload),
        };
        let mut read = pin!(rd.read_buf(buf));
        std::future::poll_fn(|cx| {
            if let Poll::Ready(n) = read.as_mut().poll(cx) {
                return Poll::Ready(n.map_err(Stopped::Io));
            }
            match upload.poll_ended(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(Stopped::Upload(e))),
                _ => Poll::Pending,
            }
        })
        .await
    }

    /// The connection in one piece again, if its upload has already ended.
    async fn reunited_by_now(self) -> Self {
        match self {
            Io::Uploading(rd, upload) if upload.out.is_some() || upload.task.is_finished() => {
                Io::Uploading(rd, upload).reunited().await
            }
            other => other,
        }
    }

    /// The connection in one piece again once its upload has ended, if the
    /// body went out whole.
    async fn reunited(self) -> Self {
        match self {
            Io::Uploading(rd, mut upload) => {
                let _ = std::future::poll_fn(|cx| upload.poll_ended(cx)).await;
                match upload.out.as_mut().and_then(Option::take) {
                    Some(wr) => Io::Whole(rd.unsplit(wr)),
                    None => Io::Uploading(rd, upload),
                }
            }
            whole => whole,
        }
    }
}

async fn read_response(
    pool: &Pool,
    origin: &Origin,
    mut io: Io,
    method: &Method,
    tls: Option<std::sync::Arc<otf_http_net::TlsFacts>>,
) -> Result<Answer, Failure> {
    let limits = pool.limits.h1;
    let to_head = *method == Method::HEAD;
    let mut buf = Vec::new();
    let mut fields: Vec<Field> = Vec::new();
    let protocol = |message: String| Failure {
        error: Error::new(ErrorKind::Protocol, message),
        retry: false,
    };
    let head = loop {
        match parse_response(&buf, &limits, &mut fields, to_head) {
            Ok(ParsedResponse::Complete(head)) if head.is_interim() => {
                // 100 Continue, 103 Early Hints: the final response follows.
                buf.drain(..head.len);
                continue;
            }
            Ok(ParsedResponse::Complete(head)) => break head,
            Ok(ParsedResponse::Partial) => {}
            Err(e) => return Err(head_failure(e)),
        }
        match io.read_more(&mut buf).await {
            Ok(0) => {
                return Err(Failure {
                    error: closed_early(),
                    retry: buf.is_empty(),
                });
            }
            Ok(_) => {}
            Err(Stopped::Io(e)) => return Err(io_failure(&e, buf.is_empty())),
            Err(Stopped::Upload(error)) => {
                return Err(Failure {
                    error,
                    retry: false,
                });
            }
        }
    };

    let status = StatusCode::from_u16(head.status)
        .map_err(|_| protocol("the response's status is not one".to_string()))?;
    let mut headers = HeaderMap::with_capacity(fields.len());
    for f in &fields {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(f.name.of(&buf)),
            HeaderValue::from_bytes(f.value.of(&buf)),
        ) else {
            continue; // validated by the parser; unreachable in practice
        };
        headers.append(name, value);
    }
    buf.drain(..head.len);
    let mut answer = Answer {
        status,
        version: Version::Http11,
        headers,
        body: Box::pin(futures_util::stream::empty()),
        tls,
    };

    // A switch of protocols is not something this client follows: the
    // connection goes with the response and is not pooled.
    let poolable = head.keep_alive && head.status != 101;
    // An upload the server read to its end before answering, the usual order,
    // has finished writing by now: take the halves back, so the response can
    // go the direct way below.
    let mut io = io.reunited_by_now().await;
    // The whole body already read with the head, the usual case for a small
    // response, is handed over as it is: no task, no channel, and the
    // connection back in the pool before the caller reads a byte.
    if matches!(io, Io::Whole(_))
        && let Some((frames, used)) = buffered_body(&buf, head.body, limits)
    {
        if poolable
            && used == buf.len()
            && let Io::Whole(conn) = io
        {
            pool.put_h1(origin.clone(), conn);
        }
        answer.body = Box::pin(futures_util::stream::iter(frames.into_iter().map(Ok)));
        return Ok(answer);
    }
    let (tx, rx) = mpsc::channel(BODY_CHANNEL);
    let pool = pool.clone();
    let origin = origin.clone();
    tokio::spawn(async move {
        match read_body(&mut io, buf, head.body, limits, &tx).await {
            // Dropping the connection, and with it any upload.
            Ok(Ended::ReaderGone) => {}
            Ok(Ended::Complete { reusable }) => {
                // The server may answer before it has read the whole upload,
                // which then goes on.
                if let Io::Whole(conn) = io.reunited().await
                    && reusable
                    && poolable
                {
                    pool.put_h1(origin, conn);
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e)).await;
            }
        }
    });
    answer.body = body_from(rx);
    Ok(answer)
}

fn head_failure(e: otf_http_proto::h1::ResponseError) -> Failure {
    use otf_http_proto::h1::ResponseError::{HeadTooLarge, TooManyFields};
    let kind = match e {
        HeadTooLarge | TooManyFields => ErrorKind::Limit,
        _ => ErrorKind::Protocol,
    };
    Failure {
        error: Error::new(kind, e.to_string()),
        retry: false,
    }
}

/// The body's frames, when all of it is already in `buf`, and how many bytes
/// of `buf` it took. `None` when more must be read (or the body runs until
/// the connection closes).
fn buffered_body(
    buf: &[u8],
    framing: ResponseBody,
    limits: Limits,
) -> Option<(VecDeque<Frame>, usize)> {
    let mut frames = VecDeque::new();
    match framing {
        ResponseBody::Empty => Some((frames, 0)),
        ResponseBody::Length(n) => {
            let n = usize::try_from(n).ok().filter(|&n| n <= buf.len())?;
            frames.push_back(Frame::Data(Bytes::copy_from_slice(&buf[..n])));
            Some((frames, n))
        }
        ResponseBody::Chunked => {
            let mut decoder = ChunkedDecoder::new(limits);
            let mut data = Vec::new();
            let mut at = 0;
            loop {
                match decoder.decode(&buf[at..]) {
                    Ok((used, Chunk::Data(d))) => {
                        data.extend_from_slice(d);
                        at += used;
                    }
                    Ok((used, Chunk::End)) => {
                        at += used;
                        break;
                    }
                    // Incomplete, or broken: the reading task reports either.
                    Ok((_, Chunk::NeedMore)) | Err(_) => return None,
                }
            }
            if !data.is_empty() {
                frames.push_back(Frame::Data(Bytes::from(data)));
            }
            let trailers = trailers(&decoder);
            if !trailers.is_empty() {
                frames.push_back(Frame::Trailers(trailers));
            }
            Some((frames, at))
        }
        ResponseBody::UntilClose => None,
    }
}

/// The trailer section of a chunked body that has ended.
fn trailers(decoder: &ChunkedDecoder) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    for (n, v) in decoder.trailers() {
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(n), HeaderValue::from_bytes(v)) {
            trailers.append(n, v);
        }
    }
    trailers
}

/// How reading a body ended without an error.
enum Ended {
    /// The response is complete. `reusable` when it ended exactly where its
    /// framing said, with nothing read past it.
    Complete { reusable: bool },
    /// The caller dropped the body.
    ReaderGone,
}

/// [`Io::read_more`], given up when nobody is left to read the body.
async fn read_for(
    io: &mut Io,
    buf: &mut Vec<u8>,
    tx: &mpsc::Sender<FrameResult>,
) -> Result<Option<usize>, Error> {
    let mut gone = pin!(tx.closed());
    let mut read = pin!(io.read_more(buf));
    std::future::poll_fn(|cx| {
        if gone.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(None));
        }
        read.as_mut()
            .poll(cx)
            .map(|n| n.map(Some).map_err(Stopped::error))
    })
    .await
}

/// Reads the body after the head, handing frames to `tx`.
async fn read_body(
    io: &mut Io,
    mut buf: Vec<u8>,
    framing: ResponseBody,
    limits: Limits,
    tx: &mpsc::Sender<FrameResult>,
) -> Result<Ended, Error> {
    match framing {
        ResponseBody::Empty => Ok(Ended::Complete {
            reusable: buf.is_empty(),
        }),
        ResponseBody::Length(mut remaining) => loop {
            if !buf.is_empty() {
                let n = remaining.min(buf.len() as u64).min(MAX_FRAME as u64) as usize;
                let data = Bytes::copy_from_slice(&buf[..n]);
                buf.drain(..n);
                remaining -= n as u64;
                if tx.send(Ok(Frame::Data(data))).await.is_err() {
                    return Ok(Ended::ReaderGone);
                }
            }
            if remaining == 0 {
                return Ok(Ended::Complete {
                    reusable: buf.is_empty(),
                });
            }
            if !buf.is_empty() {
                continue;
            }
            match read_for(io, &mut buf, tx).await? {
                None => return Ok(Ended::ReaderGone),
                Some(0) => return Err(closed_early()),
                Some(_) => {}
            }
        },
        ResponseBody::Chunked => {
            let mut decoder = ChunkedDecoder::new(limits);
            loop {
                let mut out = Vec::new();
                let mut at = 0;
                let mut ended = false;
                let mut starved = false;
                while out.len() < MAX_FRAME {
                    match decoder.decode(&buf[at..]) {
                        Ok((used, Chunk::Data(d))) => {
                            out.extend_from_slice(d);
                            at += used;
                        }
                        Ok((used, Chunk::End)) => {
                            at += used;
                            ended = true;
                            break;
                        }
                        Ok((used, Chunk::NeedMore)) => {
                            at += used;
                            starved = true;
                            break;
                        }
                        Err(e) => return Err(Error::new(ErrorKind::Protocol, e.to_string())),
                    }
                }
                buf.drain(..at);
                if !out.is_empty() && tx.send(Ok(Frame::Data(Bytes::from(out)))).await.is_err() {
                    return Ok(Ended::ReaderGone);
                }
                if ended {
                    let trailers = trailers(&decoder);
                    if !trailers.is_empty() && tx.send(Ok(Frame::Trailers(trailers))).await.is_err()
                    {
                        return Ok(Ended::ReaderGone);
                    }
                    return Ok(Ended::Complete {
                        reusable: buf.is_empty(),
                    });
                }
                if !starved {
                    continue;
                }
                match read_for(io, &mut buf, tx).await? {
                    None => return Ok(Ended::ReaderGone),
                    Some(0) => return Err(closed_early()),
                    Some(_) => {}
                }
            }
        }
        ResponseBody::UntilClose => loop {
            if !buf.is_empty() {
                let data = Bytes::from(std::mem::take(&mut buf));
                if tx.send(Ok(Frame::Data(data))).await.is_err() {
                    return Ok(Ended::ReaderGone);
                }
            }
            match read_for(io, &mut buf, tx).await? {
                None => return Ok(Ended::ReaderGone),
                // The end, and never reusable.
                Some(0) => return Ok(Ended::Complete { reusable: false }),
                Some(_) => {}
            }
        },
    }
}

/// A body fed by the task reading the connection.
fn body_from(mut rx: mpsc::Receiver<FrameResult>) -> ResponseStream {
    Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
}

type FrameResult = Result<Frame, Error>;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use futures_util::StreamExt;
    use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::{Body, Client, ErrorKind, Method, Request, StatusCode, Target};

    /// A server that hands each accepted connection, and its number, to `serve`.
    async fn scripted<F, Fut>(serve: F) -> (u16, Arc<AtomicUsize>)
    where
        F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let serve = Arc::new(serve);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve(socket, n));
            }
        });
        (port, count)
    }

    /// Reads one request head (up to its blank line).
    async fn read_head(socket: &mut TcpStream) -> Option<Vec<u8>> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if socket.read(&mut byte).await.ok()? == 0 {
                return None;
            }
            head.push(byte[0]);
        }
        Some(head)
    }

    fn new_client() -> Client {
        let tls = TrustStore::bundled()
            .client_config(TlsProfile::Default, &[])
            .unwrap();
        Client::new(Connector::new(Resolver::System), tls)
    }

    fn get(port: u16, path: &str) -> Request {
        let target = Target::new("http", "127.0.0.1", Some(port), path).unwrap();
        Request::new(Method::GET, target)
    }

    async fn text(client: &Client, request: Request) -> Result<(StatusCode, String), String> {
        let response = client.send(request).await.map_err(|e| e.to_string())?;
        let status = response.status;
        let body = response
            .body
            .bytes(1 << 20)
            .await
            .map_err(|e| e.to_string())?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    #[tokio::test]
    async fn a_connection_is_reused_while_its_framing_allows() {
        let (port, connections) = scripted(|mut s, _| async move {
            while read_head(&mut s).await.is_some() {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        })
        .await;
        let client = new_client();
        for _ in 0..3 {
            assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "ok");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    /// The server takes the second request on a kept connection and closes
    /// without answering — the race between reuse and an idle close. A GET is
    /// retried on a fresh connection; a POST is not, since it may have run.
    #[tokio::test]
    async fn a_reused_connection_that_was_closed_is_retried_only_when_idempotent() {
        let (port, connections) = scripted(|mut s, n| async move {
            if read_head(&mut s).await.is_none() {
                return;
            }
            if n == 0 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
                    .await
                    .unwrap();
                let _ = read_head(&mut s).await; // taken, never answered
                return;
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry")
                .await
                .unwrap();
        })
        .await;
        let client = new_client();
        assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "first");
        assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "retry");
        assert_eq!(connections.load(Ordering::SeqCst), 2);

        let (port, posts) = scripted(|mut s, n| async move {
            if read_head(&mut s).await.is_none() {
                return;
            }
            if n == 0 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                let _ = read_head(&mut s).await;
            }
        })
        .await;
        let client = new_client();
        assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "ok");
        let mut post = get(port, "/");
        post.method = Method::POST;
        post.body = Body::Bytes(bytes::Bytes::from_static(b"x"));
        // Refused rather than retried: one connection, and an error.
        assert!(text(&client, post).await.is_err());
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "a POST must not be sent twice"
        );
    }

    /// A streamed upload that went out whole leaves its connection reusable:
    /// the two halves are put back together and pooled.
    #[tokio::test]
    async fn a_connection_is_reused_after_a_streamed_upload() {
        let (port, connections) = scripted(|mut s, _| async move {
            loop {
                let Some(_) = read_head(&mut s).await else {
                    return;
                };
                // Read the chunked body to its last chunk.
                let mut tail = Vec::new();
                let mut byte = [0u8; 1];
                while !tail.ends_with(b"0\r\n\r\n") {
                    if s.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    tail.push(byte[0]);
                }
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        })
        .await;
        let client = new_client();
        for _ in 0..3 {
            let mut post = get(port, "/");
            post.method = Method::POST;
            post.body = Body::Stream(
                futures_util::stream::iter(["abc", "def"].map(|c| Ok(Bytes::from(c)))).boxed(),
            );
            assert_eq!(text(&client, post).await.unwrap().1, "ok");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn interim_responses_are_skipped() {
        let (port, _) = scripted(|mut s, _| async move {
            read_head(&mut s).await;
            s.write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        })
        .await;
        let (status, body) = text(&new_client(), get(port, "/")).await.unwrap();
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }

    #[tokio::test]
    async fn a_body_without_a_length_runs_until_the_close_and_is_not_reused() {
        let (port, connections) = scripted(|mut s, _| async move {
            read_head(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nall of it")
                .await
                .unwrap();
        })
        .await;
        let client = new_client();
        assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "all of it");
        assert_eq!(text(&client, get(port, "/")).await.unwrap().1, "all of it");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_http_1_0_response_is_refused() {
        let (port, _) = scripted(|mut s, _| async move {
            read_head(&mut s).await;
            s.write_all(b"HTTP/1.0 200 OK\r\n\r\nold").await.unwrap();
        })
        .await;
        let err = text(&new_client(), get(port, "/")).await.unwrap_err();
        assert!(err.contains("other than 1.1"), "{err}");
    }

    /// The server answers before reading an upload that never ends. Waiting
    /// for the body to be sent first would hang; the answer arrives instead.
    #[tokio::test]
    async fn an_answer_before_a_streamed_upload_ends_is_received() {
        let (port, _) = scripted(|mut s, _| async move {
            read_head(&mut s).await;
            s.write_all(
                b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        })
        .await;
        let endless = futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Some((Ok(Bytes::from(vec![b'x'; 1024])), ()))
        })
        .boxed();
        let mut put = get(port, "/upload");
        put.method = Method::PUT;
        put.body = Body::Stream(endless);
        let response = tokio::time::timeout(Duration::from_secs(5), new_client().send(put))
            .await
            .expect("the answer must not wait for the upload")
            .unwrap();
        assert_eq!(response.status, StatusCode::from_u16(413).unwrap());
    }

    /// Whether the server's end of a connection sees it close soon.
    async fn sees_a_close(socket: &mut TcpStream) -> bool {
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut rest));
        read.await.is_ok()
    }

    /// A server that reads a request's head, answers `answer`, and reports
    /// whether the connection then closes.
    async fn answers_then_waits(
        answer: &'static [u8],
    ) -> (u16, tokio::sync::mpsc::UnboundedReceiver<bool>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (port, _) = scripted(move |mut s, _| {
            let tx = tx.clone();
            async move {
                read_head(&mut s).await;
                s.write_all(answer).await.unwrap();
                let _ = tx.send(sees_a_close(&mut s).await);
            }
        })
        .await;
        (port, rx)
    }

    fn endless() -> Body {
        let chunks = futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Some((Ok(Bytes::from_static(b"x")), ()))
        });
        Body::Stream(chunks.boxed())
    }

    /// Cancelling is dropping: the connection closes, upload and all, whether
    /// the response has begun or not.
    #[tokio::test]
    async fn dropping_a_request_or_its_response_closes_the_connection() {
        for body in [Body::Empty, endless()] {
            let (port, mut closed) = answers_then_waits(b"").await;
            let mut post = get(port, "/");
            post.body = body;
            let client = new_client();
            let waited = tokio::time::timeout(Duration::from_millis(200), client.send(post));
            assert!(waited.await.is_err(), "answered too soon");
            assert_eq!(closed.recv().await, Some(true));
        }
        for body in [Body::Empty, endless()] {
            // A body the server never finishes, dropped while it is waited for.
            let (port, mut closed) =
                answers_then_waits(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf").await;
            let mut post = get(port, "/");
            post.body = body;
            let client = new_client();
            let mut response = client.send(post).await.unwrap();
            assert_eq!(response.body.chunk().await.unwrap().unwrap(), "half");
            drop(response);
            assert_eq!(closed.recv().await, Some(true));
        }
    }

    /// The caller's error ends the request at once: the server, still waiting
    /// for the rest of the body, will never answer it.
    #[tokio::test]
    async fn a_failed_upload_fails_the_request() {
        let (port, mut closed) = answers_then_waits(b"").await;
        let mut post = get(port, "/");
        post.method = Method::POST;
        post.body = Body::Stream(
            futures_util::stream::iter([Ok(Bytes::from_static(b"x")), Err("disk".into())]).boxed(),
        );
        let client = new_client();
        let sent = tokio::time::timeout(Duration::from_secs(5), client.send(post));
        let error = sent.await.expect("it must not hang").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Request, "{error}");
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.to_string(), "disk");
        assert_eq!(closed.recv().await, Some(true));
    }

    /// Everything after the head arrives in one read and is more than one
    /// frame: the rest of it is handed over without waiting for more.
    #[tokio::test]
    async fn a_large_body_on_a_kept_connection_does_not_wait_for_more() {
        let body = vec![b'z'; 300_000];
        for chunked in [false, true] {
            let framed = if chunked {
                let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                for chunk in body.chunks(100_000) {
                    out.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
                    out.extend(chunk);
                    out.extend(b"\r\n");
                }
                out.extend(b"0\r\n\r\n");
                out
            } else {
                let mut out = b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n".to_vec();
                out.extend(&body);
                out
            };
            let framed = Arc::new(framed);
            let (port, connections) = scripted(move |mut s, _| {
                let framed = framed.clone();
                async move {
                    while read_head(&mut s).await.is_some() {
                        s.write_all(&framed).await.unwrap();
                    }
                }
            })
            .await;
            let client = new_client();
            for _ in 0..3 {
                let whole = tokio::time::timeout(Duration::from_secs(10), async {
                    let response = client.send(get(port, "/")).await.unwrap();
                    response.body.bytes(1 << 20).await.unwrap()
                });
                assert!(whole.await.expect("it must not hang") == body);
            }
            assert_eq!(connections.load(Ordering::SeqCst), 1);
        }
    }
}
