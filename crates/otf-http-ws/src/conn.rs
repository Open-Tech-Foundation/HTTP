//! One connection on [`otf_http_proto`]'s framing, used by one task or split
//! between a sender and a receiver.
//!
//! What a connection does on its own: it answers pings, echoes the peer's close
//! (code and reason) to complete the closing handshake (§5.5.1), and fails the
//! connection on any protocol violation, with a close frame carrying the code
//! §7.4.1 names.

// Moved code (D11): each index is below a length checked beside it.
#![allow(clippy::indexing_slicing)]

use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use otf_http_proto::ws::{
    Decoder, Event, Limits, Opcode, Role, TOO_BIG, WsError, encode_close, encode_frame,
    is_sendable_close_code,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::{Error, ErrorKind, Text};

/// The most bytes a [`WebSocketSender`] holds for a peer that does not read
/// them: 8 MiB. That much undrained is already several messages behind on a
/// large payload, or thousands on a small one.
pub const MAX_BUFFERED: u64 = 8 << 20;

/// "Try Again Later": the code a connection is closed with when its peer has
/// fallen further behind than its sender's bound.
pub const TRY_AGAIN_LATER: u16 = 1013;

/// The reason that goes with [`TRY_AGAIN_LATER`].
const OVERFLOWED: &str = "send queue overflowed";

/// The longest a close frame's reason may be (§5.5: 125 bytes with its code).
const MAX_REASON: usize = 123;

/// How many messages may wait each way between a split connection's task and
/// its two ends.
const CHANNEL: usize = 16;

/// How long a close frame may take to go out to a peer that is not reading,
/// before the connection is dropped without it.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// One message. Clones share its payload, so sending one message on many
/// connections holds it once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A text message.
    Text(Text),
    /// A binary message.
    Binary(Bytes),
    /// Received: the connection is closed. The peer closed it and was answered,
    /// or, with [`TRY_AGAIN_LATER`], this end closed it for a peer too far behind
    /// ([`Sent::Dropped`]). Sent: begins the closing handshake.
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
            Message::Binary(b) => (Opcode::Binary, b.as_ref()),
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
pub struct WebSocket<S> {
    io: S,
    decoder: Decoder,
    buf: Vec<u8>,
    writer: Writer,
    done: bool,
}

impl<S> std::fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocket")
            .field("closed", &(self.writer.closed || self.done))
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// A WebSocket on `io`, as the side `role`, once its opening handshake is
    /// complete. `leftover` is what was read past it.
    pub fn new(io: S, leftover: Vec<u8>, role: Role, limits: Limits) -> Self {
        WebSocket {
            io,
            decoder: Decoder::new(role, limits),
            buf: leftover,
            writer: Writer::new(role),
            done: false,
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
                        Some(Event::Text(text)) => return Some(Ok(Message::Text(text.into()))),
                        Some(Event::Binary(bytes)) => {
                            return Some(Ok(Message::Binary(bytes.into())));
                        }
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
            return Err(Error::closed());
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
    /// not read them ([`MAX_BUFFERED`] is a usual one, and `u64::MAX` no bound).
    ///
    /// The connection ends when the peer ends it, when the receiver is dropped
    /// with a message for it, or when every sender is dropped.
    #[must_use]
    pub fn split(self, max_buffered: u64) -> (WebSocketSender, WebSocketReceiver) {
        let (sender, receiver, connection) = self.split_undriven(max_buffered);
        tokio::spawn(connection);
        (sender, receiver)
    }

    /// As [`split`](Self::split), without the task: the third part is the
    /// connection, which does nothing until the caller runs it. It finishes when
    /// the connection has ended and the stream is closed, so what must last exactly
    /// as long (a place under a limit on connections, a tracing span) goes in the
    /// caller's task around it. Dropping it drops the connection.
    pub fn split_undriven(
        self,
        max_buffered: u64,
    ) -> (
        WebSocketSender,
        WebSocketReceiver,
        impl Future<Output = ()> + Send + 'static,
    ) {
        let (inbound_tx, inbound) = mpsc::channel(CHANNEL);
        let (outbound, outbound_rx) = mpsc::channel(CHANNEL);
        let buffered = Arc::new(AtomicU64::new(0));
        let overflow = Arc::new(Notify::new());
        let last = Last::default();
        let connection = run(
            self,
            Ends {
                inbound: inbound_tx,
                last: last.clone(),
                outbound: outbound_rx,
                buffered: buffered.clone(),
                overflow: overflow.clone(),
            },
        );
        (
            WebSocketSender {
                outbound,
                buffered,
                max_buffered,
                overflow,
            },
            WebSocketReceiver { inbound, last },
            connection,
        )
    }
}

/// What became of a message given to [`WebSocketSender::send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// It is in the queue, and goes out unless the connection ends first.
    Queued,
    /// It was dropped: the peer is behind by the bound or more. The connection is
    /// being closed with [`TRY_AGAIN_LATER`], and the receiver gets that
    /// [`Message::Close`].
    Dropped,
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
    /// Queues a message; the connection's task writes it. One queued after a
    /// close is not written.
    ///
    /// A message is taken while what is already queued is under the bound, so
    /// one large message on an idle connection always goes. Past the bound the
    /// peer has fallen behind: the message is [dropped](Sent::Dropped) and the
    /// connection closed. That is a result and not an error, since the program
    /// did nothing wrong and the connection says why it ended.
    ///
    /// # Errors
    /// [`ErrorKind::Closed`] once the connection has ended, and
    /// [`ErrorKind::Request`] for a close that cannot be sent.
    pub async fn send(&self, message: Message) -> Result<Sent, Error> {
        message.check()?;
        // What was queued when the connection ended stays counted.
        if self.outbound.is_closed() {
            return Err(Error::closed());
        }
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
            return Ok(Sent::Dropped);
        }
        let reserved = Reserved {
            buffered: &self.buffered,
            bytes,
        };
        self.outbound
            .send(message)
            .await
            .map_err(|_| Error::closed())?;
        // The task gives them back, once they are written.
        std::mem::forget(reserved);
        Ok(Sent::Queued)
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
    inbound: mpsc::Receiver<Message>,
    last: Last,
}

/// How a connection ended, for its receiver once it has every message before
/// that. Beside the channel, so that a connection whose receiver is not being
/// read can still end.
type Last = Arc<Mutex<Option<Result<Message, Error>>>>;

impl WebSocketReceiver {
    /// As [`WebSocket::recv`]. The last message is also a [`Message::Close`] when
    /// this end closed the connection for a peer too far behind.
    ///
    /// # Errors
    /// As [`WebSocket::recv`].
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        match self.inbound.recv().await {
            Some(message) => Some(Ok(message)),
            None => self
                .last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        }
    }
}

/// What a connection's task shares with its two handles.
struct Ends {
    inbound: mpsc::Sender<Message>,
    /// How it ended, set before `inbound` is dropped.
    last: Last,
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

/// Waits for `work` unless the bound is passed first: then `None`. A peer that
/// has stopped reading, or a receiver nobody reads, stops the work too.
async fn unless_overflowed<T>(overflow: &Notify, work: impl Future<Output = T>) -> Option<T> {
    let mut overflowed = pin!(overflow.notified());
    let mut work = pin!(work);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        overflowed.as_mut().poll(cx).map(|()| None)
    })
    .await
}

/// Runs one split connection until it ends.
async fn run<S>(socket: WebSocket<S>, ends: Ends)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let WebSocket {
        io,
        decoder,
        buf,
        mut writer,
        done,
        ..
    } = socket;
    let Ends {
        inbound,
        last,
        outbound,
        buffered,
        overflow,
    } = ends;
    if done {
        return;
    }
    let (rd, mut wr) = tokio::io::split(io);
    let reading = Reading {
        rd,
        decoder,
        buf,
        inbound: &inbound,
    };
    let end = serve(
        reading,
        &mut writer,
        &mut wr,
        outbound,
        &buffered,
        &overflow,
    )
    .await;
    // The program is told first, and the peer without waiting for the program:
    // neither holds up the other.
    let ended = match end {
        End::Lost => return,
        End::Released => None,
        End::Told(how) => Some(how),
        // A close frame rather than a dropped connection, so both ends learn why.
        End::Overflowed => {
            let _ = writer.close(Some(TRY_AGAIN_LATER), OVERFLOWED);
            Some(Ok(Message::Close {
                code: Some(TRY_AGAIN_LATER),
                reason: OVERFLOWED.to_string(),
            }))
        }
    };
    *last.lock().unwrap_or_else(PoisonError::into_inner) = ended;
    drop(inbound);
    let _ = tokio::time::timeout(LAST_WORDS, async {
        writer.flush(&mut wr).await?;
        // For a server, which closes the TCP connection first (§7.1.1).
        wr.shutdown().await
    })
    .await;
}

/// Why a split connection is over.
enum End {
    /// The stream ended or failed. The receiver finds no close: 1006.
    Lost,
    /// Nobody is left to use it.
    Released,
    /// The peer's close, which completes the closing handshake, or how it broke
    /// the protocol.
    Told(Result<Message, Error>),
    /// The peer is so far behind that the queue for it passed its bound.
    Overflowed,
}

/// The receiving side of a connection's task.
struct Reading<'a, R> {
    rd: R,
    decoder: Decoder,
    buf: Vec<u8>,
    inbound: &'a mpsc::Sender<Message>,
}

/// Moves messages both ways until there is a reason to stop. What must still go
/// to the peer is left in `writer`.
async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reading: Reading<'_, R>,
    writer: &mut Writer,
    wr: &mut W,
    mut outbound: mpsc::Receiver<Message>,
    buffered: &AtomicU64,
    overflow: &Notify,
) -> End {
    // Frames that came with the handshake are read before anything else.
    let mut pending_read = !reading.buf.is_empty();
    // Which of reading and sending is asked first, in turn: neither a peer that
    // never stops nor a caller that never stops holds up the other.
    let mut send_first = false;
    loop {
        if pending_read {
            pending_read = false;
            match unless_overflowed(overflow, reading.frames(writer)).await {
                None => return End::Overflowed,
                Some(Some(end)) => return end,
                Some(None) => {}
            }
            match unless_overflowed(overflow, writer.flush(wr)).await {
                None => return End::Overflowed,
                Some(Err(_)) => return End::Lost,
                Some(Ok(())) => {}
            }
        }
        send_first = !send_first;
        let wake = {
            let mut overflowed = pin!(overflow.notified());
            let mut read = pin!(async {
                reading.buf.reserve(16 * 1024);
                reading.rd.read_buf(&mut reading.buf).await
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
            Wake::Overflow => return End::Overflowed,
            // The stream ended without a closing handshake.
            Wake::Read(Ok(0) | Err(_)) => return End::Lost,
            Wake::Read(Ok(_)) => pending_read = true,
            Wake::Send(mut message) => {
                // A burst of queued sends goes out as one write.
                let mut fed = 0u64;
                loop {
                    let Some(next) = message else {
                        // Every sender is gone.
                        return End::Released;
                    };
                    fed += next.len();
                    if writer.message(&next).is_err() {
                        return End::Lost;
                    }
                    match outbound.try_recv() {
                        Ok(next) => message = Some(next),
                        Err(_) => break,
                    }
                }
                match unless_overflowed(overflow, writer.flush(wr)).await {
                    // Off the queue once it has reached the transport.
                    Some(Ok(())) => {
                        buffered.fetch_sub(fed, Ordering::Relaxed);
                    }
                    Some(Err(_)) => return End::Lost,
                    None => return End::Overflowed,
                }
            }
        }
    }
}

impl<R> Reading<'_, R> {
    /// Decodes every whole frame that has arrived and acts on it. `Some` when
    /// the connection is over once what is queued is written.
    async fn frames(&mut self, writer: &mut Writer) -> Option<End> {
        let mut at = 0;
        let end = loop {
            let message = match self.decoder.decode(&self.buf[at..]) {
                Ok(None) => break None,
                Ok(Some((event, used))) => {
                    at += used;
                    match event {
                        None | Some(Event::Pong(_)) => continue,
                        // Control frames stay here.
                        Some(Event::Ping(payload)) => {
                            if writer.pong(&payload).is_err() {
                                break Some(End::Released);
                            }
                            continue;
                        }
                        Some(Event::Text(t)) => Message::Text(t.into()),
                        Some(Event::Binary(b)) => Message::Binary(b.into()),
                        Some(Event::Close { code, reason }) => {
                            // Completes the handshake, echoing the code and
                            // reason, so both ends report the same close.
                            let _ = writer.close(code, &reason);
                            break Some(End::Told(Ok(Message::Close { code, reason })));
                        }
                    }
                }
                Err(e) => {
                    let _ = writer.close(Some(e.code), e.why);
                    break Some(End::Told(Err(violation(e))));
                }
            };
            if self.inbound.send(message).await.is_err() {
                break Some(End::Released);
            }
        };
        self.buf.drain(..at);
        end
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::DuplexStream;

    use super::*;

    /// The split connection in `role` on one end of a pipe; the test is the
    /// peer.
    fn split(
        io: DuplexStream,
        leftover: Vec<u8>,
        role: Role,
    ) -> (WebSocketSender, WebSocketReceiver) {
        WebSocket::new(io, leftover, role, Limits::default()).split(MAX_BUFFERED)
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

    /// A pipe's end as a split connection, bounded at `max` bytes, and the peer.
    fn piped(max: u64) -> (WebSocketSender, WebSocketReceiver, DuplexStream) {
        let (io, peer) = tokio::io::duplex(1024);
        let socket = WebSocket::new(io, Vec::new(), Role::Server, Limits::default());
        let (sender, receiver) = socket.split(max);
        (sender, receiver, peer)
    }

    /// The close a program gets when its peer fell too far behind.
    fn overflowed() -> Message {
        close(1013, "send queue overflowed")
    }

    #[test]
    fn a_cloned_message_shares_its_payload() {
        let bytes = Bytes::from(vec![7; 1000]);
        let at = bytes.as_ptr();
        let message = Message::Binary(bytes);
        let Message::Binary(clone) = message.clone() else {
            panic!("the clone is of another kind");
        };
        assert_eq!(clone.as_ptr(), at);
        let message = Message::Text("x".repeat(1000).into());
        let (Message::Text(text), Message::Text(clone)) = (&message, message.clone()) else {
            panic!("the clone is of another kind");
        };
        assert_eq!(text.as_ptr(), clone.as_ptr());
    }

    /// What is received was read into a buffer of its own, so its receiver takes
    /// it without a copy.
    #[tokio::test]
    async fn a_received_message_is_taken_without_a_copy() {
        let mut frames = masked(Opcode::Text, &[b'a'; 500]);
        frames.extend(masked(Opcode::Binary, &[1; 500]));
        let (io, _peer) = tokio::io::duplex(1024);
        let mut socket = WebSocket::new(io, frames, Role::Server, Limits::default());
        let Message::Text(text) = socket.recv().await.unwrap().unwrap() else {
            panic!("not text");
        };
        let at = text.as_ptr();
        let text = text.into_string();
        assert_eq!((text.as_ptr(), text.len()), (at, 500));
        let Message::Binary(bytes) = socket.recv().await.unwrap().unwrap() else {
            panic!("not binary");
        };
        let at = bytes.as_ptr();
        let bytes = Vec::from(bytes);
        assert_eq!((bytes.as_ptr(), bytes.len()), (at, 500));
    }

    /// One message on many connections: each counts all of it against its own
    /// bound, though they share it.
    #[tokio::test(start_paused = true)]
    async fn each_connection_counts_a_shared_message_in_full() {
        let mut connections: Vec<_> = (0..3).map(|_| piped(MAX_BUFFERED)).collect();
        // No peer reads, and the message does not fit the pipe.
        let message = Message::Binary(vec![7; 5000].into());
        for round in 1..=3 {
            for (sender, _, _) in &connections {
                sender.send(message.clone()).await.unwrap();
                assert_eq!(sender.buffered(), 5000 * round);
            }
        }
        // One peer reads; the other two connections still count everything.
        let (_, _, peer) = &mut connections[1];
        let mut buf = Vec::new();
        for _ in 0..3 {
            assert_eq!(
                next_event(peer, Role::Client, &mut buf).await,
                Some(Event::Binary(vec![7; 5000]))
            );
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        let counts: Vec<_> = connections.iter().map(|(s, _, _)| s.buffered()).collect();
        assert_eq!(counts, [15_000, 0, 15_000]);
    }

    /// The caller's task around a connection ends with it, however it ends, and
    /// not while it only waits: that is what a limit on connections counts.
    #[tokio::test(start_paused = true)]
    async fn the_callers_task_lasts_as_long_as_the_connection() {
        let mut goodbye = Vec::new();
        encode_close(&mut goodbye, Some(1000), "", Some([1, 2, 3, 4]));
        // How it ends: the peer closes, breaks the protocol, vanishes or falls
        // behind; or the program lets go.
        for how in ["close", "violation", "vanish", "behind", "release"] {
            let place = Arc::new(());
            let (io, mut peer) = tokio::io::duplex(1024);
            let socket = WebSocket::new(io, Vec::new(), Role::Server, Limits::default());
            let (sender, receiver, connection) = socket.split_undriven(1000);
            // Taken, but nothing runs yet.
            sender.send(Message::Text("first".into())).await.unwrap();
            assert_eq!(sender.buffered(), 5);
            let held = place.clone();
            let task = tokio::spawn(async move {
                connection.await;
                drop(held);
            });
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(sender.buffered(), 0, "{how}");
            assert_eq!(Arc::strong_count(&place), 2, "{how}");
            // The receiver is not read, so nothing here depends on it.
            let mut ends = Some((sender, receiver));
            match how {
                "close" => peer.write_all(&goodbye).await.unwrap(),
                "violation" => peer.write_all(&[0xff; 2]).await.unwrap(),
                "vanish" => peer = tokio::io::duplex(1).0,
                "behind" => {
                    let (sender, _) = ends.as_ref().unwrap();
                    let large = Message::Binary(vec![1; 5000].into());
                    assert_eq!(sender.send(large.clone()).await.unwrap(), Sent::Queued);
                    assert_eq!(sender.send(large).await.unwrap(), Sent::Dropped);
                }
                _ => ends = None,
            }
            let ended = tokio::time::timeout(2 * LAST_WORDS, task).await;
            ended.expect(how).unwrap();
            assert_eq!(Arc::strong_count(&place), 1, "{how}");
            drop((peer, ends));
        }
    }

    /// No bound on either side, which a caller may choose.
    #[tokio::test]
    async fn the_largest_bounds_are_none() {
        let limits = Limits {
            max_frame: usize::MAX,
            max_message: usize::MAX,
        };
        let (io, mut peer) = tokio::io::duplex(1024);
        let (sender, mut receiver) =
            WebSocket::new(io, Vec::new(), Role::Server, limits).split(u64::MAX);
        for _ in 0..3 {
            let sent = sender.send(Message::Binary(vec![1; 5000].into())).await;
            assert_eq!(sent.unwrap(), Sent::Queued);
        }
        let mut buf = Vec::new();
        for _ in 0..3 {
            next_event(&mut peer, Role::Client, &mut buf).await.unwrap();
        }
        // In two frames, so that both are added up.
        let mut frames = Vec::new();
        encode_frame(&mut frames, Opcode::Text, false, b"ab", Some([1, 2, 3, 4]));
        encode_frame(
            &mut frames,
            Opcode::Continuation,
            true,
            b"c",
            Some([4, 3, 2, 1]),
        );
        // Then the header of a frame of nearly 2^63 bytes: waited for, not refused.
        frames.extend([0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        frames.extend([1, 2, 3, 4]);
        peer.write_all(&frames).await.unwrap();
        let message = receiver.recv().await.unwrap().unwrap();
        assert_eq!(message, Message::Text("abc".into()));
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, receiver.recv()).await.is_err());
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
            sender
                .send(Message::Binary(vec![5; 300].into()))
                .await
                .unwrap();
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
    /// it is dropped, and the connection ends even though the write in progress
    /// never does.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_reads_is_dropped_at_the_bound() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let socket = WebSocket::new(io, Vec::new(), Role::Client, Limits::default());
        let (sender, mut receiver) = socket.split(10_000);
        // One message larger than the bound is taken: the queue was empty.
        sender
            .send(Message::Binary(vec![1; 50_000].into()))
            .await
            .unwrap();
        assert_eq!(sender.buffered(), 50_000);
        let sent = sender.send(Message::Text("x".into())).await;
        assert_eq!(sent.unwrap(), Sent::Dropped);
        // The program is told at once, not when the peer has been given up on.
        let start = tokio::time::Instant::now();
        assert_eq!(receiver.recv().await.unwrap().unwrap(), overflowed());
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(receiver.recv().await.is_none());
        for late in [close(1000, ""), Message::Text("late".into())] {
            assert_eq!(
                sender.send(late).await.unwrap_err().kind(),
                ErrorKind::Closed
            );
        }
        let mut written = Vec::new();
        peer.read_to_end(&mut written).await.unwrap();
        assert!(written.len() <= 1024);
    }

    /// A peer that is only behind gets the reason once it reads on.
    #[tokio::test]
    async fn a_peer_past_the_bound_is_told_to_try_again_later() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let socket = WebSocket::new(io, Vec::new(), Role::Client, Limits::default());
        let (sender, mut receiver) = socket.split(1000);
        sender
            .send(Message::Binary(vec![1; 5000].into()))
            .await
            .unwrap();
        // The message is on its way once its first byte arrives. Passing the
        // bound does not wait for what is still in the queue.
        let mut buf = vec![peer.read_u8().await.unwrap()];
        let sent = sender.send(Message::Text("x".into())).await;
        assert_eq!(sent.unwrap(), Sent::Dropped);
        assert_eq!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Binary(vec![1; 5000]))
        );
        assert_eq!(
            next_event(&mut peer, Role::Server, &mut buf).await,
            Some(Event::Close {
                code: Some(TRY_AGAIN_LATER),
                reason: OVERFLOWED.into(),
            })
        );
        // Both ends learn the same.
        assert_eq!(receiver.recv().await.unwrap().unwrap(), overflowed());
    }

    /// A program that has stopped receiving does not keep a connection that has
    /// passed its bound: what it has not taken is still there, then the close.
    #[tokio::test(start_paused = true)]
    async fn an_overflow_ends_a_connection_nobody_receives_from() {
        let (sender, mut receiver, peer) = piped(1000);
        let (mut peer_rd, mut peer_wr) = tokio::io::split(peer);
        let many = CHANNEL + 5;
        for _ in 0..many {
            let frame = masked(Opcode::Text, b"unread");
            peer_wr.write_all(&frame).await.unwrap();
        }
        // The task now waits for the receiver to make room.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let sent = sender.send(Message::Binary(vec![1; 5000].into())).await;
        assert_eq!(sent.unwrap(), Sent::Queued);
        let sent = sender.send(Message::Text("x".into())).await;
        assert_eq!(sent.unwrap(), Sent::Dropped);
        let mut written = Vec::new();
        let ended = tokio::time::timeout(2 * LAST_WORDS, peer_rd.read_to_end(&mut written));
        ended.await.expect("the connection stayed open").unwrap();
        for _ in 0..CHANNEL {
            let message = receiver.recv().await.unwrap().unwrap();
            assert_eq!(message, Message::Text("unread".into()));
        }
        assert_eq!(receiver.recv().await.unwrap().unwrap(), overflowed());
        assert!(receiver.recv().await.is_none());
    }

    /// One message to many connections: the one whose peer is behind is closed,
    /// no send fails, and the others get everything.
    #[tokio::test]
    async fn an_overflow_in_a_broadcast_closes_only_its_own_connection() {
        let mut connections: Vec<_> = (0..3).map(|_| piped(8000)).collect();
        let mut buffers = vec![Vec::new(); 3];
        for round in 0..3u8 {
            let message = Message::Binary(vec![round; 5000].into());
            let sends = connections.iter().map(|(s, _, _)| s.send(message.clone()));
            let sent = futures_util::future::try_join_all(sends).await;
            let behind = if round < 2 {
                Sent::Queued
            } else {
                Sent::Dropped
            };
            assert_eq!(sent.unwrap(), [Sent::Queued, behind, Sent::Queued]);
            for at in [0, 2] {
                let (sender, _, peer) = &mut connections[at];
                assert_eq!(
                    next_event(peer, Role::Client, &mut buffers[at]).await,
                    Some(Event::Binary(vec![round; 5000]))
                );
                while sender.buffered() > 0 {
                    tokio::task::yield_now().await;
                }
            }
        }
        let (_, receiver, _) = &mut connections[1];
        assert_eq!(receiver.recv().await.unwrap().unwrap(), overflowed());
    }

    #[tokio::test]
    async fn what_is_written_leaves_the_queue() {
        let (io, mut peer) = tokio::io::duplex(1 << 20);
        let (sender, _receiver) = split(io, Vec::new(), Role::Client);
        for _ in 0..50 {
            sender
                .send(Message::Binary(vec![1; 1000].into()))
                .await
                .unwrap();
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
        let mut socket = WebSocket::new(io, Vec::new(), Role::Client, Limits::default());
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
        let large = Message::Binary(vec![7; 5000].into());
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
        let mut socket = WebSocket::new(io, Vec::new(), Role::Client, Limits::default());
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

    #[tokio::test]
    async fn a_message_past_the_limit_is_a_limit_error() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let limits = Limits {
            max_frame: 100,
            max_message: 100,
        };
        let mut socket = WebSocket::new(io, Vec::new(), Role::Client, limits);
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
}
