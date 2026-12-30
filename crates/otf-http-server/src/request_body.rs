//! A request body, held to the caller's two limits on it: how slowly it may
//! arrive, and how much of it there may be.
//!
//! The head's deadline stops the moment the head is complete. A client that
//! sends a well-formed head and then dribbles its body one byte at a time is
//! past it, and would hold a connection, its memory and the handler awaiting the
//! body for as long as it cares to.
//!
//! A flat cap is not the answer. Over elapsed time alone a 100 MiB upload on a
//! slow link and a dribbler look identical, so any cap generous enough for the
//! upload is generous enough for the attack, and any cap tight enough for the
//! attack breaks the upload. What separates them is not how long they take but
//! how much they send while taking it.
//!
//! So the deadline is **earned**:
//!
//! ```text
//! deadline = start + grace + received / min_rate
//! ```
//!
//! At the defaults (30 s, 1 KiB/s) a 100 MiB upload has over a day, and a client
//! sending a byte a minute is cut off at about 30 s. The rate is a floor to beat,
//! not a rate to sustain. This is the shape Apache's `mod_reqtimeout` uses, for
//! the same reason.
//!
//! A body that declares more than the size limit is refused with 413 before the
//! application sees it; the connection does that. Here a body whose size was not
//! declared is counted as it arrives, and the read that crosses the limit fails.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};

use crate::{Error, ErrorKind};

/// How long a request body may take: `grace`, and more for what arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyDeadline {
    /// The time a body begins with. 30 s by default.
    pub grace: Duration,
    /// The bytes per second that extend it; 1024 by default. With `0`, `grace`
    /// is a flat cap.
    pub min_rate: u64,
}

impl Default for BodyDeadline {
    fn default() -> Self {
        BodyDeadline {
            grace: Duration::from_secs(30),
            min_rate: 1024,
        }
    }
}

type Chunk = Result<Bytes, Error>;

/// Where a body's bytes come from.
enum Source {
    /// Nowhere: there is no body, or it has ended.
    Ended,
    /// An HTTP/1.1 connection, which reads on only as chunks are taken.
    Http1(mpsc::Receiver<Chunk>),
    /// An HTTP/2 stream. Each chunk taken gives its bytes of window back.
    Http2 {
        chunks: mpsc::UnboundedReceiver<Chunk>,
        stream: u32,
        release: mpsc::UnboundedSender<(u32, usize)>,
    },
}

impl Source {
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<Chunk>> {
        match self {
            Source::Ended => Poll::Ready(None),
            Source::Http1(chunks) => chunks.poll_recv(cx),
            Source::Http2 {
                chunks,
                stream,
                release,
            } => {
                let item = chunks.poll_recv(cx);
                if let Poll::Ready(Some(Ok(chunk))) = &item {
                    let _ = release.send((*stream, chunk.len()));
                }
                item
            }
        }
    }
}

impl Drop for Source {
    /// Chunks nobody will read give their window back too: the connection's is
    /// shared, and what an abandoned body kept would be missing from every
    /// later one.
    fn drop(&mut self) {
        if let Source::Http2 {
            chunks,
            stream,
            release,
        } = self
        {
            chunks.close();
            while let Ok(item) = chunks.try_recv() {
                if let Ok(chunk) = item {
                    let _ = release.send((*stream, chunk.len()));
                }
            }
        }
    }
}

/// A request's body: a stream of its chunks as they arrive, with the framing
/// removed. The client is held back while they are not read, and dropping the
/// body tells it to stop.
///
/// An error is the last item: [`ErrorKind::Closed`] for a body cut short,
/// [`ErrorKind::Protocol`] for one that is damaged, and [`ErrorKind::Limit`] for
/// one past the server's size limit or, with the
/// [`io_kind`](Error::io_kind) `TimedOut`, past its deadline.
pub struct RequestBody {
    source: Source,
    /// Set by the connection once the body has arrived to its end. A source that
    /// runs dry without it was cut short, however that came about.
    whole: Arc<AtomicBool>,
    /// Whether the request has a body at all.
    empty: bool,
    deadline: Option<BodyDeadline>,
    max: Option<u64>,
    start: Instant,
    /// The deadline as last armed: set when a read first has to wait, and moved
    /// forward as bytes arrive.
    sleep: Option<Pin<Box<Sleep>>>,
    received: u64,
}

impl RequestBody {
    pub(crate) fn empty() -> Self {
        RequestBody::new(Source::Ended, Arc::default(), None, None)
    }

    pub(crate) fn http1(
        chunks: mpsc::Receiver<Chunk>,
        whole: Arc<AtomicBool>,
        deadline: Option<BodyDeadline>,
        max: Option<u64>,
    ) -> Self {
        RequestBody::new(Source::Http1(chunks), whole, deadline, max)
    }

    pub(crate) fn http2(
        chunks: mpsc::UnboundedReceiver<Chunk>,
        whole: Arc<AtomicBool>,
        (stream, release): (u32, mpsc::UnboundedSender<(u32, usize)>),
        deadline: Option<BodyDeadline>,
        max: Option<u64>,
    ) -> Self {
        let source = Source::Http2 {
            chunks,
            stream,
            release,
        };
        RequestBody::new(source, whole, deadline, max)
    }

    fn new(
        source: Source,
        whole: Arc<AtomicBool>,
        deadline: Option<BodyDeadline>,
        max: Option<u64>,
    ) -> Self {
        RequestBody {
            empty: matches!(source, Source::Ended),
            source,
            whole,
            deadline,
            max,
            start: Instant::now(),
            sleep: None,
            received: 0,
        }
    }

    /// Whether the request came without a body.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.empty
    }

    /// The next chunk, or `None` at the end.
    ///
    /// # Errors
    /// As this type's stream has them.
    pub async fn chunk(&mut self) -> Option<Result<Bytes, Error>> {
        self.next().await
    }

    /// The whole body, when it is at most `max` bytes.
    ///
    /// # Errors
    /// As this type's stream has them, and [`ErrorKind::Limit`] past `max`.
    pub async fn bytes(mut self, max: usize) -> Result<Vec<u8>, Error> {
        let mut whole = Vec::new();
        while let Some(chunk) = self.next().await {
            let chunk = chunk?;
            if chunk.len() > max - whole.len() {
                return Err(too_large(max as u64));
            }
            whole.extend_from_slice(&chunk);
        }
        Ok(whole)
    }

    /// The deadline `received` bytes have earned. `None` for one further away
    /// than the clock goes, which is as good as none.
    fn earned(&self, deadline: BodyDeadline) -> Option<Instant> {
        let seconds = self.received.checked_div(deadline.min_rate).unwrap_or(0);
        let allowed = deadline.grace.checked_add(Duration::from_secs(seconds))?;
        self.start.checked_add(allowed)
    }

    /// Ends the body with `error`.
    fn fail(&mut self, error: Error) -> Poll<Option<Chunk>> {
        self.source = Source::Ended;
        Poll::Ready(Some(Err(error)))
    }
}

/// The error a body past `max` bytes fails with.
fn too_large(max: u64) -> Error {
    Error::new(
        ErrorKind::Limit,
        format!("the request body is larger than the {max}-byte limit"),
    )
}

impl std::fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBody")
            .field("empty", &self.empty)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl Stream for RequestBody {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        // The body first: a chunk that is ready to be taken is taken, even on
        // the poll where the deadline also happens to have passed. The point of
        // the deadline is the bytes that never came.
        match this.source.poll_chunk(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.received = this.received.saturating_add(chunk.len() as u64);
                if let Some(max) = this.max
                    && this.received > max
                {
                    return this.fail(too_large(max));
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => this.fail(e),
            Poll::Ready(None) => {
                let ended = matches!(this.source, Source::Ended);
                if !ended && !this.whole.load(Ordering::Acquire) {
                    return this.fail(Error::closed("the request body was cut short"));
                }
                this.source = Source::Ended;
                Poll::Ready(None)
            }
            Poll::Pending => {
                let Some(deadline) = this.deadline else {
                    return Poll::Pending;
                };
                let Some(earned) = this.earned(deadline) else {
                    return Poll::Pending;
                };
                let sleep = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(earned)));
                if earned > sleep.deadline() {
                    sleep.as_mut().reset(earned);
                }
                std::task::ready!(sleep.as_mut().poll(cx));
                let message = format!(
                    "the request body stalled: {} bytes in {:.1}s, under the {} bytes/s asked of \
                     a slow body",
                    this.received,
                    this.start.elapsed().as_secs_f64(),
                    deadline.min_rate,
                );
                this.fail(Error::late(message))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body under `limit` whose chunks each come after the delay beside them.
    fn dribble(chunks: Vec<(Duration, usize)>, limit: Option<BodyDeadline>) -> RequestBody {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            for (delay, size) in chunks {
                tokio::time::sleep(delay).await;
                if tx.send(Ok(vec![0u8; size].into())).await.is_err() {
                    return;
                }
            }
        });
        RequestBody::http1(rx, Arc::new(true.into()), limit, None)
    }

    fn limit(grace_ms: u64, min_rate: u64) -> Option<BodyDeadline> {
        Some(BodyDeadline {
            grace: Duration::from_millis(grace_ms),
            min_rate,
        })
    }

    /// Drains a stream, returning how many bytes arrived and whether it failed.
    async fn drain(mut body: RequestBody) -> (usize, bool) {
        let mut bytes = 0;
        while let Some(item) = body.next().await {
            match item {
                Ok(chunk) => bytes += chunk.len(),
                Err(_) => return (bytes, true),
            }
        }
        (bytes, false)
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_arrives_within_its_grace_is_untouched() {
        let body = dribble(vec![(Duration::from_millis(10), 4); 3], limit(1000, 1024));
        let (bytes, failed) = drain(body).await;
        assert_eq!((bytes, failed), (12, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dribbler_is_cut_off_having_earned_almost_nothing() {
        // One byte a minute: the attack. Each byte earns 1/1024 of a second, so
        // the grace is what decides, and it decides quickly.
        let body = dribble(vec![(Duration::from_secs(60), 1); 100], limit(30_000, 1024));
        let (bytes, failed) = drain(body).await;
        assert!(failed, "a dribbler ran to completion");
        assert!(bytes <= 1, "{bytes} bytes got through a 30s grace");
    }

    #[tokio::test(start_paused = true)]
    async fn a_large_slow_upload_extends_its_own_deadline() {
        // 64 chunks of 64 KiB, one every 2s: 128s in total, well past a 30s
        // grace, and never once below the floor. This is the upload a flat cap
        // would have to break in order to stop the dribbler above.
        let body = dribble(
            vec![(Duration::from_secs(2), 64 * 1024); 64],
            limit(30_000, 1024),
        );
        let (bytes, failed) = drain(body).await;
        assert_eq!((bytes, failed), (64 * 64 * 1024, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_rate_makes_the_grace_a_flat_cap() {
        let body = dribble(
            vec![(Duration::from_secs(2), 64 * 1024); 64],
            limit(30_000, 0),
        );
        let (_, failed) = drain(body).await;
        assert!(failed, "min_rate 0 should not extend anything");
    }

    #[tokio::test(start_paused = true)]
    async fn no_limit_leaves_the_slowest_body_alone() {
        let body = dribble(vec![(Duration::from_secs(600), 1); 3], None);
        let (bytes, failed) = drain(body).await;
        assert_eq!((bytes, failed), (3, false));
    }

    /// A deadline past the end of the clock is none, not a panic.
    #[tokio::test(start_paused = true)]
    async fn an_endless_grace_is_no_deadline() {
        let endless = Some(BodyDeadline {
            grace: Duration::MAX,
            min_rate: 1,
        });
        let body = dribble(vec![(Duration::from_secs(600), 1); 3], endless);
        assert_eq!(drain(body).await, (3, false));
    }

    #[tokio::test(start_paused = true)]
    async fn the_failure_says_what_the_peer_did() {
        let mut body = dribble(vec![(Duration::from_secs(60), 1); 8], limit(100, 1024));
        let err = loop {
            match body.next().await {
                Some(Err(e)) => break e,
                Some(Ok(_)) => continue,
                None => panic!("ended without failing"),
            }
        };
        assert_eq!(err.kind(), ErrorKind::Limit);
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::TimedOut));
        let message = err.to_string();
        assert!(message.contains("stalled"), "{message}");
        assert!(message.contains("bytes/s"), "{message}");
        // And the stream is over rather than repeating itself.
        assert!(body.next().await.is_none());
    }

    // --- How much there may be ------------------------------------------------

    /// A body of `chunks` that have all arrived, held to `max` bytes.
    fn body(chunks: &[usize], max: Option<u64>) -> RequestBody {
        let (tx, rx) = mpsc::channel(8);
        for &n in chunks {
            tx.try_send(Ok(vec![0u8; n].into())).unwrap();
        }
        RequestBody::http1(rx, Arc::new(true.into()), None, max)
    }

    async fn count(mut body: RequestBody) -> (u64, Option<Error>) {
        let mut got = 0;
        while let Some(item) = body.next().await {
            match item {
                Ok(chunk) => got += chunk.len() as u64,
                Err(e) => return (got, Some(e)),
            }
        }
        (got, None)
    }

    #[tokio::test]
    async fn a_body_at_the_ceiling_passes_whole() {
        let (got, failed) = count(body(&[40, 60], Some(100))).await;
        assert_eq!(got, 100);
        assert!(failed.is_none());
    }

    #[tokio::test]
    async fn the_read_that_crosses_the_ceiling_fails_and_the_stream_ends() {
        let mut wrapped = body(&[60, 60, 60], Some(100));
        assert_eq!(wrapped.next().await.unwrap().unwrap().len(), 60);
        let err = wrapped.next().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Limit, "{err}");
        assert_eq!(err.io_kind(), None, "not a deadline");
        assert!(err.to_string().contains("100-byte limit"), "{err}");
        assert!(wrapped.next().await.is_none(), "nothing after the error");
    }

    #[tokio::test]
    async fn no_ceiling_is_the_body_unchanged() {
        let (got, failed) = count(body(&[1 << 20; 4], None)).await;
        assert_eq!(got, 4 << 20);
        assert!(failed.is_none());
    }

    #[tokio::test]
    async fn a_whole_body_is_read_up_to_the_limit_asked_for() {
        assert_eq!(body(&[40, 60], None).bytes(100).await.unwrap().len(), 100);
        let error = body(&[40, 61], None).bytes(100).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit);
        assert!(RequestBody::empty().bytes(0).await.unwrap().is_empty());
        assert!(RequestBody::empty().is_empty() && !body(&[], None).is_empty());
    }

    /// However a connection lets go of a body, one that did not arrive whole
    /// never reads as one that did.
    #[tokio::test]
    async fn a_body_that_did_not_arrive_whole_ends_with_an_error() {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(Ok("half".into())).unwrap();
        drop(tx);
        let mut body = RequestBody::http1(rx, Arc::default(), None, None);
        assert_eq!(body.chunk().await.unwrap().unwrap(), "half");
        let error = body.chunk().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Closed, "{error}");
        assert!(body.chunk().await.is_none());
    }

    /// The connection's window is shared: what one body leaves unread must not
    /// be missing from the next.
    #[tokio::test]
    async fn an_abandoned_http2_body_gives_all_its_window_back() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (release, mut released) = mpsc::unbounded_channel();
        for n in [10, 20, 30] {
            tx.send(Ok(vec![0u8; n].into())).unwrap();
        }
        let mut body = RequestBody::http2(rx, Arc::default(), (7, release), None, None);
        assert_eq!(body.chunk().await.unwrap().unwrap().len(), 10);
        drop(body);
        let mut back = Vec::new();
        while let Some(one) = released.recv().await {
            back.push(one);
        }
        assert_eq!(back, [(7, 10), (7, 20), (7, 30)]);
        assert!(tx.is_closed(), "the connection learns nobody reads it");
    }
}
