//! A stream with bytes in front of it: what was read from a connection before
//! the code that will speak its protocol took it over.
//!
//! An HTTP/1.1 connection that upgrades may have read past its head. Those bytes
//! belong to whatever reads next, and this hands them over first.

// Moved code (D11): the prefix is sliced by a length taken from it.
#![allow(clippy::indexing_slicing)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use otf_http_net::BoxWire;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connection that has left HTTP: the stream itself, with whatever the client
/// had already sent past its request read first.
pub struct Upgraded<S = BoxWire> {
    prefix: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S> Upgraded<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Upgraded {
            prefix,
            at: 0,
            inner,
        }
    }

    /// The stream, and what was read of it and not yet handed out.
    #[must_use]
    pub fn into_parts(self) -> (S, Vec<u8>) {
        let mut unread = self.prefix;
        unread.drain(..self.at);
        (self.inner, unread)
    }
}

impl<S> std::fmt::Debug for Upgraded<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upgraded").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Upgraded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.at < this.prefix.len() {
            let n = (this.prefix.len() - this.at).min(out.remaining());
            out.put_slice(&this.prefix[this.at..this.at + n]);
            this.at += n;
            if this.at == this.prefix.len() {
                this.prefix = Vec::new();
                this.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Upgraded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::Upgraded;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn the_prefix_is_read_first_then_the_stream() {
        let inner: &[u8] = b" world";
        let mut s = Upgraded::new(inner, b"hello".to_vec());
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
    }

    #[tokio::test]
    async fn a_small_read_takes_the_prefix_in_pieces() {
        let inner: &[u8] = b"!";
        let mut s = Upgraded::new(inner, b"abc".to_vec());
        let mut two = [0u8; 2];
        assert_eq!(s.read(&mut two).await.unwrap(), 2);
        assert_eq!(&two, b"ab");
        let (inner, unread) = s.into_parts();
        assert_eq!(unread, b"c");
        let mut s = Upgraded::new(inner, unread);
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"c!");
    }
}
