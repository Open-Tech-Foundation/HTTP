//! The WebSocket client (RFC 6455): the opening handshake, and one connection
//! on [`otf_http_proto`]'s framing, used by one task or split between a sender
//! and a receiver.
//!
//! What a connection does on its own: it answers pings, echoes the peer's close
//! (code and reason) to complete the closing handshake (§5.5.1), and fails the
//! connection on any protocol violation, with a close frame carrying the code
//! §7.4.1 names.

// Moved code (D11): each index is below a length checked beside it.
#![allow(clippy::indexing_slicing)]

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use otf_http_net::{BoxWire, TlsFacts, base64};
use otf_http_proto::fields::{is_token, list_elements};
use otf_http_proto::h1::{
    Framing, Limits as HeadLimits, ParsedResponse, encode_request_head, parse_response,
};
use otf_http_proto::ws::{
    Decoder, Event, Limits, Opcode, Role, TOO_BIG, WsError, encode_close, encode_frame,
    is_sendable_close_code,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::{Error, ErrorKind, HeaderMap, Target};

/// The most bytes a [`WebSocketSender`] holds for a peer that does not read
/// them: 8 MiB. That much undrained is already several messages behind on a
/// large payload, or thousands on a small one.
pub const MAX_BUFFERED: u64 = 8 << 20;

/// §7.4.2's "Try Again Later": a peer whose queue ran away.
const TRY_AGAIN_LATER: u16 = 1013;

/// The longest a close frame's reason may be (§5.5: 125 bytes with its code).
const MAX_REASON: usize = 123;

/// How many messages may wait each way between a split connection's task and
/// its two ends.
const CHANNEL: usize = 16;

/// How long a close frame may take to go out to a peer that is not reading,
/// before the connection is dropped without it.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// The GUID §1.3 appends to the key before hashing.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a key (§4.2.2): base64 of SHA-1 of key + GUID.
/// SHA-1 is what the RFC names, and proves nothing but that the server read the
/// key.
fn accept_key(key: &[u8]) -> String {
    use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
    let mut sha = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    sha.update(key);
    sha.update(GUID);
    base64(sha.finish().as_ref())
}

/// A WebSocket to open.
#[derive(Debug, Clone)]
pub struct WebSocketRequest {
    /// Where: `ws` or `wss`.
    pub target: Target,
    /// The subprotocols offered, in order of preference.
    pub protocols: Vec<String>,
    /// More fields for the opening request, such as `Origin`, `User-Agent` or
    /// credentials. The handshake's own cannot be among them.
    pub headers: HeaderMap,
    /// The largest message accepted, all its frames together: 64 MiB by
    /// default. A larger one fails the connection with 1009.
    pub max_message: usize,
}

impl WebSocketRequest {
    /// A WebSocket to `target`, offering no subprotocol.
    #[must_use]
    pub fn new(target: Target) -> Self {
        WebSocketRequest {
            target,
            protocols: Vec::new(),
            headers: HeaderMap::new(),
            max_message: Limits::default().max_message,
        }
    }
}

/// The request fields the handshake writes itself.
fn is_handshake_field(name: &str) -> bool {
    matches!(name, "upgrade" | "connection" | "host") || name.starts_with("sec-websocket-")
}

fn refused(why: &str) -> Error {
    Error::new(
        ErrorKind::Protocol,
        format!("the WebSocket handshake was refused: {why}"),
    )
}

/// The opening handshake, client side (§4.1): the upgrade request, and a `101`
/// checked the way the RFC says a client must: `Upgrade: websocket`,
/// `Connection: upgrade`, the accept value derived from our key, a subprotocol
/// only from those offered, and no extension, as none is offered. Returns the
/// subprotocol and whatever the server sent after its head.
async fn handshake<S>(
    wire: &mut S,
    request: &WebSocketRequest,
) -> Result<(Option<String>, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let WebSocketRequest {
        target,
        protocols,
        headers,
        ..
    } = request;
    let bad = |message: &str| Err(Error::new(ErrorKind::Request, message));
    if !protocols.iter().all(|p| is_token(p.as_bytes())) {
        return bad("a WebSocket subprotocol must be a token");
    }
    if headers.keys().any(|name| is_handshake_field(name.as_str())) {
        return bad("the WebSocket handshake writes its own fields");
    }
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| Error::new(ErrorKind::Request, "no randomness for a WebSocket key"))?;
    let key = base64(&nonce);
    let offered = protocols.join(", ");
    let mut fields: Vec<(&[u8], &[u8])> = vec![
        (b"upgrade", b"websocket"),
        (b"connection", b"Upgrade"),
        (b"sec-websocket-key", key.as_bytes()),
        (b"sec-websocket-version", b"13"),
    ];
    if !protocols.is_empty() {
        fields.push((b"sec-websocket-protocol", offered.as_bytes()));
    }
    fields.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
    );
    let mut head = Vec::with_capacity(256);
    encode_request_head(
        &mut head,
        b"GET",
        target.path().as_bytes(),
        target.authority().as_bytes(),
        fields,
        Framing::NoBody,
    )
    .map_err(|e| Error::new(ErrorKind::Request, format!("the WebSocket handshake: {e}")))?;
    wire.write_all(&head).await.map_err(|e| Error::broken(&e))?;
    wire.flush().await.map_err(|e| Error::broken(&e))?;

    let limits = HeadLimits::default();
    let mut buf = Vec::with_capacity(1024);
    let mut parsed = Vec::new();
    let response = loop {
        match parse_response(&buf, &limits, &mut parsed, false) {
            Ok(ParsedResponse::Complete(r)) if r.is_interim() => {
                buf.drain(..r.len);
                continue;
            }
            Ok(ParsedResponse::Complete(r)) => break r,
            Ok(ParsedResponse::Partial) => {}
            Err(e) => return Err(refused(&e.to_string())),
        }
        buf.reserve(4096);
        if wire
            .read_buf(&mut buf)
            .await
            .map_err(|e| Error::broken(&e))?
            == 0
        {
            return Err(Error::closed(
                "the connection closed during the WebSocket handshake",
            ));
        }
    };
    let field = |name: &[u8]| {
        parsed
            .iter()
            .find(|f| f.name.of(&buf).eq_ignore_ascii_case(name))
            .map(|f| f.value.of(&buf))
    };
    if response.status != 101 {
        return Err(refused(&format!(
            "the server answered with HTTP {}",
            response.status
        )));
    }
    if !field(b"upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"websocket")) {
        return Err(refused("no `Upgrade: websocket` in the 101"));
    }
    if !field(b"connection")
        .is_some_and(|v| list_elements(v).any(|t| t.eq_ignore_ascii_case(b"upgrade")))
    {
        return Err(refused("no `Connection: upgrade` in the 101"));
    }
    if field(b"sec-websocket-accept") != Some(accept_key(key.as_bytes()).as_bytes()) {
        return Err(refused(
            "`Sec-WebSocket-Accept` does not match the key sent",
        ));
    }
    let protocol = field(b"sec-websocket-protocol")
        .filter(|v| !v.is_empty())
        .map(|v| String::from_utf8_lossy(v).into_owned());
    if protocol.as_ref().is_some_and(|p| !protocols.contains(p)) {
        return Err(refused(
            "the server chose a subprotocol that was not offered",
        ));
    }
    if field(b"sec-websocket-extensions").is_some_and(|v| !v.is_empty()) {
        return Err(refused(
            "the server chose an extension that was not offered",
        ));
    }
    let leftover = buf.split_off(response.len);
    Ok((protocol, leftover))
}

/// One message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A text message.
    Text(String),
    /// A binary message.
    Binary(Vec<u8>),
    /// Received: the peer closed, and the close was answered. Sent: begins the
    /// closing handshake.
    Close {
        /// The status code, when there is one.
        code: Option<u16>,
        /// The reason, possibly empty.
        reason: String,
    },
}

impl Message {
    /// The bytes a message counts against the send queue.
    fn len(&self) -> u64 {
        match self {
            Message::Text(s) => s.len() as u64,
            Message::Binary(b) => b.len() as u64,
            Message::Close { .. } => 0,
        }
    }

    /// Refuses a close no peer may be sent (§7.4).
    fn check(&self) -> Result<(), Error> {
        let Message::Close { code, reason } = self else {
            return Ok(());
        };
        let problem = if code.is_some_and(|code| !is_sendable_close_code(code)) {
            "this close code cannot be sent"
        } else if reason.len() > MAX_REASON {
            "a close reason is at most 123 bytes"
        } else if code.is_none() && !reason.is_empty() {
            "a close reason needs a code"
        } else {
            return Ok(());
        };
        Err(Error::new(ErrorKind::Request, problem))
    }
}

/// The error a protocol violation is reported as.
fn violation(e: WsError) -> Error {
    let kind = if e.code == TOO_BIG {
        ErrorKind::Limit
    } else {
        ErrorKind::Protocol
    };
    Error::new(kind, format!("the WebSocket peer failed: {}", e.why))
}

fn not_open() -> Error {
    Error::closed("the WebSocket is closed")
}

/// Masking keys for a client's frames (§5.3: fresh and unpredictable for
/// each), drawn in blocks rather than one at a time.
struct Masks {
    pool: [u8; 4096],
    at: usize,
}

impl Masks {
    fn new() -> Self {
        Masks {
            pool: [0; 4096],
            at: 4096,
        }
    }

    fn next(&mut self) -> std::io::Result<[u8; 4]> {
        if self.at == self.pool.len() {
            aws_lc_rs::rand::fill(&mut self.pool)
                .map_err(|_| std::io::Error::other("no randomness for a WebSocket mask"))?;
            self.at = 0;
        }
        let key = [
            self.pool[self.at],
            self.pool[self.at + 1],
            self.pool[self.at + 2],
            self.pool[self.at + 3],
        ];
        self.at += 4;
        Ok(key)
    }
}

/// Frames for one side of a connection: masked when it is the client's.
struct Writer {
    role: Role,
    masks: Masks,
    out: Vec<u8>,
    /// Our close frame has been queued: no data frame may follow it (§5.5.1).
    closed: bool,
}

impl Writer {
    fn new(role: Role) -> Self {
        Writer {
            role,
            masks: Masks::new(),
            out: Vec::new(),
            closed: false,
        }
    }

    fn mask(&mut self) -> std::io::Result<Option<[u8; 4]>> {
        match self.role {
            Role::Client => self.masks.next().map(Some),
            Role::Server => Ok(None),
        }
    }

    /// Queues `message`, unless a close frame already went.
    fn message(&mut self, message: &Message) -> std::io::Result<()> {
        let (opcode, payload) = match message {
            Message::Text(s) => (Opcode::Text, s.as_bytes()),
            Message::Binary(b) => (Opcode::Binary, b.as_slice()),
            Message::Close { code, reason } => return self.close(*code, reason),
        };
        if !self.closed {
            let mask = self.mask()?;
            encode_frame(&mut self.out, opcode, true, payload, mask);
        }
        Ok(())
    }

    fn pong(&mut self, payload: &[u8]) -> std::io::Result<()> {
        if !self.closed {
            let mask = self.mask()?;
            encode_frame(&mut self.out, Opcode::Pong, true, payload, mask);
        }
        Ok(())
    }

    fn close(&mut self, code: Option<u16>, reason: &str) -> std::io::Result<()> {
        if !self.closed {
            let mask = self.mask()?;
            encode_close(&mut self.out, code, reason, mask);
            self.closed = true;
        }
        Ok(())
    }

    /// Writes what is queued. Cancel-safe: bytes leave `out` only once they
    /// are written, so dropping this midway loses nothing and never leaves half
    /// a frame behind for the next write to follow.
    async fn flush<W: AsyncWrite + Unpin>(&mut self, wr: &mut W) -> std::io::Result<()> {
        while !self.out.is_empty() {
            let n = wr.write(&self.out).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.out.drain(..n);
        }
        wr.flush().await
    }

    /// Writes what is queued for the last time: a peer that will not read it
    /// does not keep the connection.
    async fn last_words<W: AsyncWrite + Unpin>(&mut self, wr: &mut W) {
        let _ = tokio::time::timeout(LAST_WORDS, self.flush(wr)).await;
    }
}

/// A WebSocket whose opening handshake is done, used by one task. [`recv`]
/// answers pings and echoes a close by itself, and both [`recv`] and [`send`]
/// can be dropped midway without losing anything, so one task can wait on
/// either. [`split`] gives each direction its own handle.
///
/// [`recv`]: WebSocket::recv
/// [`send`]: WebSocket::send
/// [`split`]: WebSocket::split
pub struct WebSocket<S = BoxWire> {
    io: S,
    decoder: Decoder,
    buf: Vec<u8>,
    writer: Writer,
    done: bool,
    protocol: Option<String>,
    tls: Option<Arc<TlsFacts>>,
}

impl<S> std::fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocket")
            .field("protocol", &self.protocol)
            .field("closed", &(self.writer.closed || self.done))
            .finish_non_exhaustive()
    }
}

impl<S> WebSocket<S> {
    /// The subprotocol the server chose, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// What the connection's TLS handshake agreed, when [`Client::websocket`]
    /// made it; `None` over cleartext.
    ///
    /// [`Client::websocket`]: crate::Client::websocket
    #[must_use]
    pub fn tls(&self) -> Option<&TlsFacts> {
        self.tls.as_deref()
    }

    pub(crate) fn with_tls(mut self, tls: Option<Arc<TlsFacts>>) -> Self {
        self.tls = tls;
        self
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Opens a WebSocket on `wire`, a connection the caller has already made to
    /// the request's target, TLS included.
    ///
    /// # Errors
    /// [`ErrorKind::Request`], [`ErrorKind::Protocol`] or [`ErrorKind::Closed`].
    pub async fn connect(mut wire: S, request: WebSocketRequest) -> Result<Self, Error> {
        let (protocol, leftover) = handshake(&mut wire, &request).await?;
        let limits = Limits {
            max_frame: request.max_message,
            max_message: request.max_message,
        };
        let mut open = Self::opened(wire, leftover, Role::Client, limits);
        open.protocol = protocol;
        Ok(open)
    }

    /// A WebSocket on `io` whose opening handshake is complete; `leftover` is
    /// what was read past it.
    fn opened(io: S, leftover: Vec<u8>, role: Role, limits: Limits) -> Self {
        WebSocket {
            io,
            decoder: Decoder::new(role, limits),
            buf: leftover,
            writer: Writer::new(role),
            done: false,
            protocol: None,
            tls: None,
        }
    }

    /// The next message, or `None` once the connection has ended. An end with
    /// no [`Message::Close`] before it is abnormal (1006).
    ///
    /// # Errors
    /// Once, for a protocol violation ([`ErrorKind::Protocol`]) or a message
    /// past the limit ([`ErrorKind::Limit`]); the connection has then been
    /// failed with its close code.
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        loop {
            if self.done {
                return None;
            }
            if self.writer.flush(&mut self.io).await.is_err() {
                self.done = true;
                return None;
            }
            match self.decoder.decode(&self.buf) {
                Ok(Some((event, used))) => {
                    self.buf.drain(..used);
                    match event {
                        None | Some(Event::Pong(_)) => {}
                        Some(Event::Ping(payload)) => {
                            if self.writer.pong(&payload).is_err() {
                                self.done = true;
                                return None;
                            }
                        }
                        Some(Event::Text(text)) => return Some(Ok(Message::Text(text))),
                        Some(Event::Binary(bytes)) => return Some(Ok(Message::Binary(bytes))),
                        Some(Event::Close { code, reason }) => {
                            // From here the connection has ended, whether or not
                            // the answer still gets out.
                            self.done = true;
                            let _ = self.writer.close(code, &reason);
                            self.writer.last_words(&mut self.io).await;
                            return Some(Ok(Message::Close { code, reason }));
                        }
                    }
                }
                Ok(None) => {
                    self.buf.reserve(16 * 1024);
                    match self.io.read_buf(&mut self.buf).await {
                        Ok(0) | Err(_) => {
                            self.done = true;
                            return None;
                        }
                        Ok(_) => {}
                    }
                }
                Err(e) => {
                    self.done = true;
                    let _ = self.writer.close(Some(e.code), e.why);
                    self.writer.last_words(&mut self.io).await;
                    return Some(Err(violation(e)));
                }
            }
        }
    }

    /// Sends a message. After a [`Message::Close`], [`recv`](Self::recv) returns
    /// the peer's answer.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`], and [`ErrorKind::Request`] for a close that cannot
    /// be sent.
    pub async fn send(&mut self, message: Message) -> Result<(), Error> {
        message.check()?;
        if self.writer.closed || self.done {
            return Err(not_open());
        }
        let queued = self.writer.message(&message);
        queued.map_err(|e| Error::broken(&e))?;
        let flushed = self.writer.flush(&mut self.io).await;
        flushed.map_err(|e| Error::broken(&e))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WebSocket<S> {
    /// A handle for each direction, over a task that owns the connection.
    /// `max_buffered` is the most bytes the sender holds for a peer that does
    /// not read them ([`MAX_BUFFERED`] is a usual one).
    ///
    /// The connection ends when the peer ends it, when the receiver is dropped
    /// with a message for it, or when every sender is dropped.
    #[must_use]
    pub fn split(self, max_buffered: u64) -> (WebSocketSender, WebSocketReceiver) {
        let (inbound_tx, inbound) = mpsc::channel(CHANNEL);
        let (outbound, outbound_rx) = mpsc::channel(CHANNEL);
        let buffered = Arc::new(AtomicU64::new(0));
        let overflow = Arc::new(Notify::new());
        tokio::spawn(run(
            self,
            Ends {
                inbound: inbound_tx,
                outbound: outbound_rx,
                buffered: buffered.clone(),
                overflow: overflow.clone(),
            },
        ));
        (
            WebSocketSender {
                outbound,
                buffered,
                max_buffered,
                overflow,
            },
            WebSocketReceiver { inbound },
        )
    }
}

/// The sending half of a [split](WebSocket::split) WebSocket; clones share it.
#[derive(Debug, Clone)]
pub struct WebSocketSender {
    outbound: mpsc::Sender<Message>,
    buffered: Arc<AtomicU64>,
    max_buffered: u64,
    /// Rung when the bound is passed. A separate signal, because the channel is
    /// exactly what is full at that moment.
    overflow: Arc<Notify>,
}

/// Bytes counted in the send queue, given back if the message never reaches the
/// connection's task.
struct Reserved<'a> {
    buffered: &'a AtomicU64,
    bytes: u64,
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.buffered.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

impl WebSocketSender {
    /// Queues a message; the connection's task writes it.
    ///
    /// A message is taken while what is already queued is under the bound, so
    /// one large message on an idle connection always goes. Past the bound the
    /// peer has fallen behind: the connection is closed with 1013, so that both
    /// ends learn why.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`], [`ErrorKind::Limit`] past the bound, and
    /// [`ErrorKind::Request`] for a close that cannot be sent.
    pub async fn send(&self, message: Message) -> Result<(), Error> {
        message.check()?;
        let bytes = message.len();
        // One atomic step: two sends that each read a value below the bound
        // would otherwise both be taken.
        let admitted = self
            .buffered
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (bytes == 0 || held < self.max_buffered).then(|| held.saturating_add(bytes))
            });
        if admitted.is_err() {
            // `notify_one` leaves a permit behind when the task is busy, which
            // it is likely to be now; `notify_waiters` would not.
            self.overflow.notify_one();
            return Err(Error::new(
                ErrorKind::Limit,
                format!(
                    "the WebSocket peer is more than {} bytes behind",
                    self.max_buffered
                ),
            ));
        }
        let reserved = Reserved {
            buffered: &self.buffered,
            bytes,
        };
        self.outbound.send(message).await.map_err(|_| not_open())?;
        // The task gives them back, once they are written.
        std::mem::forget(reserved);
        Ok(())
    }

    /// The bytes queued and not yet written.
    #[must_use]
    pub fn buffered(&self) -> u64 {
        self.buffered.load(Ordering::Relaxed)
    }
}

/// The receiving half of a [split](WebSocket::split) WebSocket.
#[derive(Debug)]
pub struct WebSocketReceiver {
    inbound: mpsc::Receiver<Result<Message, Error>>,
}

impl WebSocketReceiver {
    /// As [`WebSocket::recv`].
    ///
    /// # Errors
    /// As [`WebSocket::recv`].
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        self.inbound.recv().await
    }
}

/// What a connection's task shares with its two handles.
struct Ends {
    inbound: mpsc::Sender<Result<Message, Error>>,
    outbound: mpsc::Receiver<Message>,
    /// Bytes taken by `send` and not yet written.
    buffered: Arc<AtomicU64>,
    /// Rung when `buffered` passed its bound.
    overflow: Arc<Notify>,
}

/// What a connection's task wakes for.
enum Wake {
    Overflow,
    Read(std::io::Result<usize>),
    Send(Option<Message>),
}

/// Runs one split connection until it ends.
async fn run<S>(socket: WebSocket<S>, ends: Ends)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let WebSocket {
        io,
        mut decoder,
        mut buf,
        mut writer,
        done,
        ..
    } = socket;
    let Ends {
        inbound,
        mut outbound,
        buffered,
        overflow,
    } = ends;
    if done {
        return;
    }
    let (mut rd, mut wr) = tokio::io::split(io);
    // Frames that came with the handshake are read before anything else.
    let mut pending_read = !buf.is_empty();
    // Which of reading and sending is asked first, in turn: neither a peer that
    // never stops nor a caller that never stops holds up the other.
    let mut send_first = false;
    loop {
        if pending_read {
            pending_read = false;
            match read_frames(&mut decoder, &mut buf, &mut writer, &inbound).await {
                Flow::Continue => {}
                Flow::End(last) => {
                    // Told to both ends at once: neither waits for the other
                    // to read.
                    let tell = async {
                        if let Some(last) = last {
                            let _ = inbound.send(last).await;
                        }
                    };
                    let answer = async {
                        writer.last_words(&mut wr).await;
                        // For a server, which closes the TCP connection first
                        // (§7.1.1).
                        let _ = wr.shutdown().await;
                    };
                    futures_util::future::join(tell, answer).await;
                    return;
                }
            }
            if writer.flush(&mut wr).await.is_err() {
                return;
            }
        }
        send_first = !send_first;
        let wake = {
            let mut overflowed = pin!(overflow.notified());
            let mut read = pin!(async {
                buf.reserve(16 * 1024);
                rd.read_buf(&mut buf).await
            });
            let mut send = pin!(outbound.recv());
            std::future::poll_fn(|cx| {
                if overflowed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Overflow);
                }
                for sending in [send_first, !send_first] {
                    let wake = if sending {
                        send.as_mut().poll(cx).map(Wake::Send)
                    } else {
                        read.as_mut().poll(cx).map(Wake::Read)
                    };
                    if wake.is_ready() {
                        return wake;
                    }
                }
                Poll::Pending
            })
            .await
        };
        match wake {
            // A peer so far behind that its queue passed the bound: a close
            // frame rather than a dropped connection, so both ends learn why.
            Wake::Overflow => {
                let _ = writer.close(Some(TRY_AGAIN_LATER), "send queue overflowed");
                writer.last_words(&mut wr).await;
                return;
            }
            // The stream ended without a closing handshake: dropping `inbound`
            // makes the next `recv` resolve `None` (1006).
            Wake::Read(Ok(0) | Err(_)) => return,
            Wake::Read(Ok(_)) => pending_read = true,
            Wake::Send(mut message) => {
                // A burst of queued sends goes out as one write.
                let mut fed = 0u64;
                loop {
                    let Some(next) = message else {
                        // Every sender is gone.
                        writer.last_words(&mut wr).await;
                        return;
                    };
                    fed += next.len();
                    if writer.message(&next).is_err() {
                        return;
                    }
                    match outbound.try_recv() {
                        Ok(next) => message = Some(next),
                        Err(_) => break,
                    }
                }
                // A peer that has stopped reading stops this write too, so the
                // bound is listened for meanwhile.
                let flushed = {
                    let mut overflowed = pin!(overflow.notified());
                    let mut flush = pin!(writer.flush(&mut wr));
                    std::future::poll_fn(|cx| {
                        if let Poll::Ready(flushed) = flush.as_mut().poll(cx) {
                            return Poll::Ready(Some(flushed));
                        }
                        overflowed.as_mut().poll(cx).map(|()| None)
                    })
                    .await
                };
                match flushed {
                    // Off the queue once it has reached the transport.
                    Some(Ok(())) => {
                        buffered.fetch_sub(fed, Ordering::Relaxed);
                    }
                    Some(Err(_)) => return,
                    None => {
                        let _ = writer.close(Some(TRY_AGAIN_LATER), "send queue overflowed");
                        writer.last_words(&mut wr).await;
                        return;
                    }
                }
            }
        }
    }
}

enum Flow {
    Continue,
    /// The connection is over once what is queued is written, and the receiver
    /// has this: the peer's close, which completes the closing handshake, or
    /// how it broke the protocol. Nothing when the receiver is gone.
    End(Option<Result<Message, Error>>),
}

/// Decodes every whole frame in `buf` and acts on it.
async fn read_frames(
    decoder: &mut Decoder,
    buf: &mut Vec<u8>,
    writer: &mut Writer,
    inbound: &mpsc::Sender<Result<Message, Error>>,
) -> Flow {
    let mut at = 0;
    let flow = loop {
        let message = match decoder.decode(&buf[at..]) {
            Ok(None) => break Flow::Continue,
            Ok(Some((event, used))) => {
                at += used;
                match event {
                    None | Some(Event::Pong(_)) => continue,
                    // Control frames stay here.
                    Some(Event::Ping(payload)) => {
                        if writer.pong(&payload).is_err() {
                            break Flow::End(None);
                        }
                        continue;
                    }
                    Some(Event::Text(t)) => Message::Text(t),
                    Some(Event::Binary(b)) => Message::Binary(b),
                    Some(Event::Close { code, reason }) => {
                        // Completes the handshake, echoing the code and reason,
                        // so both ends report the same close.
                        let _ = writer.close(code, &reason);
                        break Flow::End(Some(Ok(Message::Close { code, reason })));
                    }
                }
            }
            Err(e) => {
                let _ = writer.close(Some(e.code), e.why);
                break Flow::End(Some(Err(violation(e))));
            }
        };
        if inbound.send(Ok(message)).await.is_err() {
            break Flow::End(None);
        }
    };
    buf.drain(..at);
    flow
}

#[cfg(test)]
mod tests {
    use otf_http_net::{
        Connector, Proxies, ProxyServer, Resolver, TlsProfile, TrustStore, tokio_rustls,
    };
    use otf_http_proto::h1::{Parsed, parse_request};
    use otf_http_proto::ws::check_upgrade;
    use tokio::io::DuplexStream;
    use tokio::net::TcpStream;

    use super::*;
    use crate::test_pki::{Ca, Leaf};
    use crate::test_proxy::{self, Mode};
    use crate::{Client, HeaderName, HeaderValue};

    #[test]
    fn the_accept_key_is_rfc_6455s_example() {
        // §1.3.
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// The split connection in `role` on one end of a pipe; the test is the
    /// peer.
    fn split(
        io: DuplexStream,
        leftover: Vec<u8>,
        role: Role,
    ) -> (WebSocketSender, WebSocketReceiver) {
        WebSocket::opened(io, leftover, role, Limits::default()).split(MAX_BUFFERED)
    }

    fn masked(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_frame(&mut out, opcode, true, payload, Some([1, 2, 3, 4]));
        out
    }

    /// Reads frames from the other side of `peer` until one event arrives.
    async fn next_event(peer: &mut DuplexStream, role: Role, buf: &mut Vec<u8>) -> Option<Event> {
        let mut d = Decoder::new(role, Limits::default());
        loop {
            if let Some((event, used)) = d.decode(buf).expect("a valid frame") {
                buf.drain(..used);
                if event.is_some() {
                    return event;
                }
                continue;
            }
            let mut chunk = [0u8; 4096];
            match peer.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    fn close(code: u16, reason: &str) -> Message {
        Message::Close {
            code: Some(code),
            reason: reason.to_string(),
        }
    }

    #[tokio::test]
    async fn a_close_is_echoed_and_the_server_hangs_up() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let (_sender, mut receiver) = split(io, Vec::new(), Role::Server);
        let mut frame = Vec::new();
        encode_close(&mut frame, Some(4001), "bye", Some([9, 9, 9, 9]));
        peer.write_all(&frame).await.unwrap();
        assert_eq!(receiver.recv().await.unwrap().unwrap(), close(4001, "bye"));
        let mut buf = Vec::new();
        assert_eq!(
            next_event(&mut peer, Role::Client, &mut buf).await,
            Some(Event::Close {
                code: Some(4001),
                reason: "bye".into()
            })
        );
        assert_eq!(
            next_event(&mut peer, Role::Client, &mut buf).await,
            None,
            "then EOF"
        );
    }

    #[tokio::test]
    async fn a_protocol_violation_fails_the_connection_with_1002() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let (_sender, mut receiver) = split(io, Vec::new(), Role::Server);
        // Unmasked, from a client: §5.1.
        let mut frame = Vec::new();
        encode_frame(&mut frame, Opcode::Text, true, b"x", None);
        peer.write_all(&frame).await.unwrap();
        let mut buf = Vec::new();
        assert!(matches!(
            next_event(&mut peer, Role::Client, &mut buf).await,
            Some(Event::Close {
                code: Some(1002),
                ..
            })
        ));
        // The caller learns what broke, and then that it ended with no close.
        let error = receiver.recv().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn pings_are_answered_with_the_same_bytes() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let _ends = split(io, Vec::new(), Role::Server);
        peer.write_all(&masked(Opcode::Ping, b"are you there"))
            .await
            .unwrap();
        let mut buf = Vec::new();
        assert_eq!(
            next_event(&mut peer, Role::Client, &mut buf).await,
            Some(Event::Pong(b"are you there".to_vec()))
        );
    }

    #[tokio::test]
    async fn a_clients_frames_are_masked_and_a_servers_are_not() {
        for role in [Role::Client, Role::Server] {
            let (io, mut peer) = tokio::io::duplex(64 * 1024);
            let (sender, _receiver) = split(io, Vec::new(), role);
            sender.send(Message::Binary(vec![5; 300])).await.unwrap();
            let peer_role = if role == Role::Client {
                Role::Server
            } else {
                Role::Client
            };
            let mut buf = Vec::new();
            // The peer's decoder refuses a frame masked the wrong way.
            assert_eq!(
                next_event(&mut peer, peer_role, &mut buf).await,
                Some(Event::Binary(vec![5; 300])),
                "{role:?}"
            );
        }
    }

    /// A peer that stops reading: the queue fills to its bound, the send past
    /// it fails, and the connection ends even though the write in progress
    /// never does.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_reads_is_dropped_at_the_bound() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let socket = WebSocket::opened(io, Vec::new(), Role::Client, Limits::default());
        let (sender, mut receiver) = socket.split(10_000);
        // One message larger than the bound is taken: the queue was empty.
        sender.send(Message::Binary(vec![1; 50_000])).await.unwrap();
        assert_eq!(sender.buffered(), 50_000);
        let error = sender.send(Message::Text("x".into())).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
        assert!(
            receiver.recv().await.is_none(),
            "the connection stayed open"
        );
        assert_eq!(
            sender.send(close(1000, "")).await.unwrap_err().kind(),
            ErrorKind::Closed
        );
        let mut written = Vec::new();
        peer.read_to_end(&mut written).await.unwrap();
        assert!(written.len() <= 1024);
    }

    /// A peer that is only behind gets the reason once it reads on.
    #[tokio::test]
    async fn a_peer_past_the_bound_is_told_to_try_again_later() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let socket = WebSocket::opened(io, Vec::new(), Role::Client, Limits::default());
        let (sender, _receiver) = socket.split(1000);
        sender.send(Message::Binary(vec![1; 5000])).await.unwrap();
        // The message is on its way once its first byte arrives. Passing the
        // bound does not wait for what is still in the queue.
        let mut buf = vec![peer.read_u8().await.unwrap()];
        assert!(sender.send(Message::Text("x".into())).await.is_err());
        assert_eq!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Binary(vec![1; 5000]))
        );
        assert!(matches!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Close {
                code: Some(TRY_AGAIN_LATER),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn what_is_written_leaves_the_queue() {
        let (io, mut peer) = tokio::io::duplex(1 << 20);
        let (sender, _receiver) = split(io, Vec::new(), Role::Client);
        for _ in 0..50 {
            sender.send(Message::Binary(vec![1; 1000])).await.unwrap();
        }
        let mut buf = Vec::new();
        for _ in 0..50 {
            next_event(&mut peer, Role::Server, &mut buf).await.unwrap();
        }
        while sender.buffered() > 0 {
            tokio::task::yield_now().await;
        }
        // Dropping the last sender ends the connection.
        drop(sender);
        assert_eq!(next_event(&mut peer, Role::Server, &mut buf).await, None);
    }

    /// Both can be dropped midway: nothing is lost and no frame is cut.
    #[tokio::test]
    async fn an_abandoned_recv_or_send_loses_nothing() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let mut socket = WebSocket::opened(io, Vec::new(), Role::Client, Limits::default());
        let soon = std::time::Duration::from_millis(50);
        // Nothing has been sent yet, so this parks; then give up on it.
        assert!(tokio::time::timeout(soon, socket.recv()).await.is_err());
        let mut frame = Vec::new();
        encode_frame(&mut frame, Opcode::Text, true, b"after", None);
        peer.write_all(&frame[..3]).await.unwrap();
        assert!(tokio::time::timeout(soon, socket.recv()).await.is_err());
        peer.write_all(&frame[3..]).await.unwrap();
        assert_eq!(
            socket.recv().await.unwrap().unwrap(),
            Message::Text("after".into())
        );
        // Too large for the pipe, so it is left half written.
        let large = Message::Binary(vec![7; 5000]);
        assert!(
            tokio::time::timeout(soon, socket.send(large))
                .await
                .is_err()
        );
        let mut buf = Vec::new();
        let (sent, first) = tokio::join!(
            socket.send(Message::Text("next".into())),
            next_event(&mut peer, Role::Server, &mut buf)
        );
        sent.unwrap();
        assert_eq!(first, Some(Event::Binary(vec![7; 5000])));
        assert_eq!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Text("next".into()))
        );
    }

    #[tokio::test]
    async fn a_close_that_cannot_be_sent_is_refused() {
        let (io, _peer) = tokio::io::duplex(1024);
        let mut socket = WebSocket::opened(io, Vec::new(), Role::Client, Limits::default());
        for bad in [
            close(1005, ""),
            close(999, ""),
            close(1000, &"x".repeat(124)),
            Message::Close {
                code: None,
                reason: "why".into(),
            },
        ] {
            let error = socket.send(bad).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Request, "{error}");
        }
        socket.send(close(1000, &"x".repeat(123))).await.unwrap();
        let error = socket.send(Message::Text("late".into())).await;
        assert_eq!(error.unwrap_err().kind(), ErrorKind::Closed);
    }

    // --- The opening handshake ----------------------------------------------

    fn request(scheme: &str, host: &str, port: u16) -> WebSocketRequest {
        WebSocketRequest::new(Target::new(scheme, host, Some(port), "/room?a=1").unwrap())
    }

    /// Reads the client's request, checks it is an upgrade, and returns it and
    /// its key.
    async fn read_upgrade<S: AsyncRead + Unpin>(io: &mut S) -> (String, String) {
        let mut buf = Vec::new();
        let mut fields = Vec::new();
        loop {
            match parse_request(&buf, &HeadLimits::default(), &mut fields).unwrap() {
                Parsed::Complete(head) => {
                    let text = String::from_utf8(buf[..head.len].to_vec()).unwrap();
                    let method = head.method.of(&buf);
                    let values = |name: &[u8]| -> Vec<&[u8]> {
                        fields
                            .iter()
                            .filter(|f| f.name.of(&buf).eq_ignore_ascii_case(name))
                            .map(|f| f.value.of(&buf))
                            .collect()
                    };
                    let key = check_upgrade(
                        method,
                        |name| values(name).first().copied(),
                        |name| values(name).len() > 1,
                    )
                    .expect("an upgrade");
                    return (text, String::from_utf8(key.to_vec()).unwrap());
                }
                Parsed::Partial => {}
            }
            assert!(io.read_buf(&mut buf).await.unwrap() > 0);
        }
    }

    /// Answers one handshake with `answer`, where `{accept}` is the right
    /// value, and returns what the client made of it.
    async fn answered(
        answer: &str,
        request: WebSocketRequest,
    ) -> Result<WebSocket<DuplexStream>, Error> {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let answer = answer.replace("\n", "\r\n");
        let server = async move {
            let (_, key) = read_upgrade(&mut peer).await;
            let answer = answer.replace("{accept}", &accept_key(key.as_bytes()));
            peer.write_all(answer.as_bytes()).await.unwrap();
        };
        tokio::join!(WebSocket::connect(io, request), server).0
    }

    const ACCEPTED: &str = "HTTP/1.1 101 Switching Protocols\nUpgrade: WebSocket\n\
                            Connection: keep-alive, Upgrade\nSec-WebSocket-Accept: {accept}\n";

    #[tokio::test]
    async fn the_handshake_asks_as_rfc_6455_says() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let mut asked = request("ws", "chat.test", 80);
        asked.protocols = vec!["chat.v2".to_string(), "chat.v1".to_string()];
        asked.headers.append(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("mine/1"),
        );
        let connecting = tokio::spawn(WebSocket::connect(io, asked));
        let (head, key) = read_upgrade(&mut peer).await;
        connecting.abort();
        assert!(head.starts_with("GET /room?a=1 HTTP/1.1\r\nhost: chat.test\r\n"));
        assert!(head.contains("\r\nsec-websocket-protocol: chat.v2, chat.v1\r\n"));
        assert!(head.contains("\r\nuser-agent: mine/1\r\n"));
        assert!(key.len() == 24 && key.ends_with("=="), "{key}");
    }

    #[tokio::test]
    async fn frames_sent_with_the_handshake_are_not_lost() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let server = async {
            let (_, key) = read_upgrade(&mut peer).await;
            let mut answer = ACCEPTED
                .replace('\n', "\r\n")
                .replace("{accept}", &accept_key(key.as_bytes()))
                .into_bytes();
            answer.extend_from_slice(b"\r\n");
            encode_frame(&mut answer, Opcode::Text, true, b"early", None);
            peer.write_all(&answer).await.unwrap();
        };
        let (open, ()) = tokio::join!(WebSocket::connect(io, request("ws", "x", 80)), server);
        let (_sender, mut receiver) = open.unwrap().split(MAX_BUFFERED);
        let early = receiver.recv().await.unwrap().unwrap();
        assert_eq!(early, Message::Text("early".into()));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_the_handshake_is_refused() {
        let mut offering = request("ws", "x", 80);
        offering.protocols = vec!["chat".to_string()];
        let chosen =
            format!("HTTP/1.1 103 Early Hints\n\n{ACCEPTED}Sec-WebSocket-Protocol: chat\n\n");
        let open = answered(&chosen, offering.clone()).await.unwrap();
        assert_eq!(open.protocol(), Some("chat"));
        let plain = answered(&format!("{ACCEPTED}\n"), offering).await.unwrap();
        assert_eq!(plain.protocol(), None);

        for (answer, why) in [
            (
                "HTTP/1.1 200 OK\nContent-Length: 0\n\n".to_string(),
                "HTTP 200",
            ),
            (
                ACCEPTED.replace("Upgrade: WebSocket\n", "") + "\n",
                "Upgrade",
            ),
            (
                ACCEPTED.replace("keep-alive, Upgrade", "close") + "\n",
                "Connection",
            ),
            (ACCEPTED.replace("{accept}", "AAAA") + "\n", "Accept"),
            (
                format!("{ACCEPTED}Sec-WebSocket-Protocol: other\n\n"),
                "subprotocol",
            ),
            (
                format!("{ACCEPTED}Sec-WebSocket-Extensions: permessage-deflate\n\n"),
                "extension",
            ),
            ("SSH-2.0-OpenSSH_9.9\n\n".to_string(), "handshake"),
        ] {
            let error = answered(&answer, request("ws", "x", 80)).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
            assert!(error.to_string().contains(why), "{why}: {error}");
        }
        let cut_short = answered("HTTP/1.1 101 Sw", request("ws", "x", 80)).await;
        assert_eq!(cut_short.unwrap_err().kind(), ErrorKind::Closed);
    }

    #[tokio::test]
    async fn a_request_that_would_spoil_the_handshake_is_not_sent() {
        let mut protocol = request("ws", "x", 80);
        protocol.protocols = vec!["a, b\r\nx: y".to_string()];
        let mut field = request("ws", "x", 80);
        field.headers.append(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_static("mine"),
        );
        for bad in [protocol, field] {
            let (io, mut peer) = tokio::io::duplex(1024);
            let error = WebSocket::connect(io, bad).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Request, "{error}");
            let mut sent = Vec::new();
            peer.read_to_end(&mut sent).await.unwrap();
            assert!(sent.is_empty());
        }
    }

    // --- Through a client ----------------------------------------------------

    fn client(trust: &TrustStore) -> Client {
        let tls = trust.client_config(TlsProfile::Default, &[]).unwrap();
        Client::new(Connector::new(Resolver::System), tls)
    }

    fn through(client: Client, port: u16, bypass: &[&str]) -> Client {
        let server = ProxyServer::parse(&format!("http://u:p@127.0.0.1:{port}")).unwrap();
        let proxies = Proxies::new(Some(server.clone()), Some(server), bypass).unwrap();
        let tls = TrustStore::bundled()
            .client_config(TlsProfile::Default, &[])
            .unwrap();
        client.with_proxies(proxies, tls)
    }

    /// Answers the handshake and echoes messages until the close.
    async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut io: S) {
        let (_, key) = read_upgrade(&mut io).await;
        let answer = format!("{ACCEPTED}\n")
            .replace('\n', "\r\n")
            .replace("{accept}", &accept_key(key.as_bytes()));
        io.write_all(answer.as_bytes()).await.unwrap();
        let mut socket = WebSocket::opened(io, Vec::new(), Role::Server, Limits::default());
        while let Some(Ok(message)) = socket.recv().await {
            if !matches!(message, Message::Close { .. }) {
                socket.send(message).await.unwrap();
            }
        }
    }

    /// An echo server for one connection, on TLS when given a certificate.
    async fn echo_once(leaf: Option<Leaf>) -> u16 {
        let listener = crate::test_proxy::listen().await;
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match leaf {
                None => echo(tcp).await,
                Some(leaf) => {
                    // It speaks HTTP/2 too, which a WebSocket must not choose.
                    let acceptor = crate::test_h2::acceptor(leaf, &["h2", "http/1.1"]);
                    let tls: tokio_rustls::server::TlsStream<TcpStream> =
                        match acceptor.accept(tcp).await {
                            Ok(tls) => tls,
                            Err(_) => return,
                        };
                    echo(tls).await;
                }
            }
        });
        port
    }

    async fn round_trip(client: &Client, request: WebSocketRequest) {
        let secure = request.target.is_secure();
        let mut socket = client.websocket(request).await.unwrap();
        assert_eq!(socket.tls().is_some(), secure);
        for message in [
            Message::Text("hello".into()),
            Message::Binary(vec![1, 2, 3]),
            Message::Binary(vec![9; 200_000]),
        ] {
            socket.send(message.clone()).await.unwrap();
            assert_eq!(socket.recv().await.unwrap().unwrap(), message);
        }
        socket.send(close(1000, "bye")).await.unwrap();
        assert_eq!(socket.recv().await.unwrap().unwrap(), close(1000, "bye"));
        assert!(socket.recv().await.is_none());
    }

    #[tokio::test]
    async fn ws_and_wss_echo_then_close_cleanly() {
        let port = echo_once(None).await;
        let bundled = client(&TrustStore::bundled());
        round_trip(&bundled, request("ws", "127.0.0.1", port)).await;
        let ca = Ca::new("Private CA");
        let port = echo_once(Some(ca.leaf(&["localhost"]))).await;
        round_trip(&client(&ca.trust()), request("wss", "localhost", port)).await;
    }

    #[tokio::test]
    async fn wss_refuses_a_server_the_trust_store_does_not_hold() {
        let (ca, other) = (Ca::new("Private CA"), Ca::new("Other CA"));
        for client in [client(&TrustStore::bundled()), client(&other.trust())] {
            let port = echo_once(Some(ca.leaf(&["localhost"]))).await;
            let error = client
                .websocket(request("wss", "localhost", port))
                .await
                .expect_err("an untrusted wss: server was accepted");
            assert_eq!(error.kind(), ErrorKind::Tls, "{error}");
        }
    }

    // A server that drops without a closing handshake: `None` with no close
    // before it, which is an abnormal close (1006).
    #[tokio::test]
    async fn a_server_that_vanishes_is_an_abnormal_close() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let server = async move {
            let (_, key) = read_upgrade(&mut peer).await;
            let answer = format!("{ACCEPTED}\n")
                .replace('\n', "\r\n")
                .replace("{accept}", &accept_key(key.as_bytes()));
            peer.write_all(answer.as_bytes()).await.unwrap();
        };
        let (open, ()) = tokio::join!(WebSocket::connect(io, request("ws", "x", 80)), server);
        assert!(open.unwrap().recv().await.is_none());
    }

    #[tokio::test]
    async fn a_message_past_the_limit_is_a_limit_error() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let limits = Limits {
            max_frame: 100,
            max_message: 100,
        };
        let mut socket = WebSocket::opened(io, Vec::new(), Role::Client, limits);
        let mut frame = Vec::new();
        encode_frame(&mut frame, Opcode::Binary, true, &[0; 101], None);
        peer.write_all(&frame).await.unwrap();
        let error = socket.recv().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit, "{error}");
        assert!(socket.recv().await.is_none());
        let mut buf = Vec::new();
        assert!(matches!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Close {
                code: Some(TOO_BIG),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn a_ws_client_tunnels_through_the_proxy_with_credentials() {
        let port = echo_once(None).await;
        let proxy = test_proxy::start(Mode::Auth("Basic dTpw")).await;
        let client = through(client(&TrustStore::bundled()), proxy.port, &[]);
        round_trip(&client, request("ws", "chat.test", port)).await;
        let heads = proxy.heads();
        assert!(
            heads[0].starts_with(&format!("CONNECT chat.test:{port} HTTP/1.1\r\n")),
            "{heads:?}"
        );
    }

    #[tokio::test]
    async fn a_wss_client_verifies_the_server_inside_the_tunnel() {
        let ca = Ca::new("WS Proxy CA");
        let port = echo_once(Some(ca.leaf(&["chat.test"]))).await;
        let proxy = test_proxy::start(Mode::Auth("Basic dTpw")).await;
        let client = through(client(&ca.trust()), proxy.port, &[]);
        round_trip(&client, request("wss", "chat.test", port)).await;
        assert_eq!(proxy.heads().len(), 1);
    }

    #[tokio::test]
    async fn a_ws_exception_goes_direct() {
        let proxy = test_proxy::start(Mode::Open).await;
        let bundled = client(&TrustStore::bundled());
        // Direct, `chat.test` does not resolve: proof it did not go through.
        let error = through(bundled.clone(), proxy.port, &["chat.test"])
            .websocket(request("ws", "chat.test", 9))
            .await
            .expect_err("an exception was proxied");
        assert_eq!(error.kind(), ErrorKind::Resolve, "{error}");
        // Loopback always goes direct, whatever the list says.
        let port = echo_once(None).await;
        round_trip(
            &through(bundled, proxy.port, &[]),
            request("ws", "127.0.0.1", port),
        )
        .await;
        assert!(proxy.heads().is_empty());
    }

    #[tokio::test]
    async fn a_refused_ws_tunnel_is_a_proxy_error() {
        let proxy = test_proxy::start(Mode::Refuse).await;
        let error = through(client(&TrustStore::bundled()), proxy.port, &[])
            .websocket(request("wss", "chat.test", 443))
            .await
            .expect_err("a refused tunnel connected");
        assert_eq!(error.kind(), ErrorKind::Proxy, "{error}");
        assert!(!error.to_string().contains("u:p"), "{error}");
    }

    #[tokio::test]
    async fn the_connect_check_is_asked_about_a_websocket() {
        let port = echo_once(None).await;
        let tls = TrustStore::bundled()
            .client_config(TlsProfile::Default, &[])
            .unwrap();
        let connector = Connector::new(Resolver::System);
        let refusing = Client::new(connector.with_check(|_| false), tls);
        let error = refusing
            .websocket(request("ws", "127.0.0.1", port))
            .await
            .expect_err("a refused address was connected to");
        assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
    }
}
