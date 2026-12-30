//! Decoding a response body's content coding, through `otf-compress` (D9).
//!
//! A body is decoded as it is read, into a buffer that is handed on whenever it
//! is full, so neither its size nor how far a few bytes of it expand matters to
//! memory: a decoder holds its window and about one block. The whole output is
//! held to the request's limit.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_util::Stream;
use otf_compress::{Status, brotli, gzip, zlib, zstd};

use crate::types::header;
use crate::{Error, ErrorKind, HeaderMap, Method, StatusCode};

/// The most a response body may decode to unless the request says otherwise:
/// 1 GiB.
pub const MAX_DECODED: usize = 1 << 30;

/// The most bytes handed over at once.
const DECODED_CHUNK: usize = 64 * 1024;

/// Which content codings a request offers and its response is decoded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Codings {
    /// `gzip`, and its old name `x-gzip`.
    pub gzip: bool,
    /// `deflate`, which is the zlib format (RFC 9110 §8.4.1.2).
    pub deflate: bool,
    /// `br`.
    pub brotli: bool,
    /// `zstd`.
    pub zstd: bool,
}

impl Codings {
    /// Every coding this crate decodes.
    pub const ALL: Codings = Codings {
        gzip: true,
        deflate: true,
        brotli: true,
        zstd: true,
    };

    /// None: a body arrives as the server sent it, its headers untouched.
    pub const NONE: Codings = Codings {
        gzip: false,
        deflate: false,
        brotli: false,
        zstd: false,
    };

    /// The `Accept-Encoding` value offering these.
    pub(crate) fn offer(self) -> String {
        let names: Vec<&str> = [
            (self.gzip, "gzip"),
            (self.deflate, "deflate"),
            (self.brotli, "br"),
            (self.zstd, "zstd"),
        ]
        .into_iter()
        .filter_map(|(wanted, name)| wanted.then_some(name))
        .collect();
        if names.is_empty() {
            "identity".to_string()
        } else {
            names.join(", ")
        }
    }

    /// The coding to decode a response's body with, if it is one of these. A
    /// list of codings, or one that is not here, passes through.
    pub(crate) fn of(
        self,
        method: &Method,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Option<Coding> {
        if *method == Method::HEAD
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
        {
            return None;
        }
        let mut values = headers.get_all(header::CONTENT_ENCODING);
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        match value.to_str().ok()?.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" if self.gzip => Some(Coding::Gzip),
            "deflate" if self.deflate => Some(Coding::Deflate),
            "br" if self.brotli => Some(Coding::Brotli),
            "zstd" if self.zstd => Some(Coding::Zstd),
            _ => None,
        }
    }
}

/// One content coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl Coding {
    fn name(self) -> &'static str {
        match self {
            Coding::Gzip => "gzip",
            Coding::Deflate => "deflate",
            Coding::Brotli => "br",
            Coding::Zstd => "zstd",
        }
    }
}

enum Format {
    Gzip(Box<gzip::Decoder>),
    Deflate(Box<zlib::Decoder>),
    Brotli(Box<brotli::Decoder>),
    Zstd(Box<zstd::Decoder>),
}

/// Decodes one body, a piece at a time.
pub(crate) struct Decoder {
    coding: Coding,
    format: Format,
    limit: usize,
    input: Bytes,
    /// Whether the decoder has more to give, output or an error, without more
    /// input.
    more: bool,
    /// Whether any input has come. A body of nothing decodes to nothing,
    /// rather than failing as a stream cut short.
    started: bool,
    /// [`DECODED_CHUNK`] bytes, once there is something to decode.
    buffer: Vec<u8>,
    /// How much of `buffer` is decoded and not handed over.
    filled: usize,
}

impl Decoder {
    pub(crate) fn new(coding: Coding, limit: usize) -> Self {
        // `exact`: the body is one stream, so bytes after its end are damage
        // or an attempt to hide something.
        let format = match coding {
            Coding::Gzip => Format::Gzip(Box::new(gzip::Decoder::new(limit).exact())),
            Coding::Deflate => Format::Deflate(Box::new(zlib::Decoder::new(limit).exact())),
            Coding::Brotli => Format::Brotli(Box::new(brotli::Decoder::new(limit))),
            Coding::Zstd => Format::Zstd(Box::new(zstd::Decoder::new(limit))),
        };
        Decoder {
            coding,
            format,
            limit,
            input: Bytes::new(),
            more: false,
            started: false,
            buffer: Vec::new(),
            filled: 0,
        }
    }

    /// More of the coded body, once [`next`](Self::next) has no more to give.
    pub(crate) fn feed(&mut self, input: Bytes) {
        self.started |= !input.is_empty();
        self.input = input;
    }

    /// The next piece of the decoded body, `None` when more input is needed.
    pub(crate) fn next(&mut self) -> Result<Option<Bytes>, Error> {
        while self.filled < DECODED_CHUNK && (self.more || !self.input.is_empty()) {
            if let Err(e) = self.step() {
                // The rest is never looked at: the error ends the body.
                self.input = Bytes::new();
                self.more = false;
                return Err(e);
            }
        }
        Ok(self.piece())
    }

    /// Decodes into what room the buffer has.
    fn step(&mut self) -> Result<(), Error> {
        self.buffer.resize(DECODED_CHUNK, 0);
        let room = self.buffer.get_mut(self.filled..).unwrap_or_default();
        let progress = match &mut self.format {
            Format::Gzip(d) => d.decode_into(&self.input, room),
            Format::Deflate(d) => d.decode_into(&self.input, room),
            Format::Brotli(d) => d.decode_into(&self.input, room),
            Format::Zstd(d) => d.decode_into(&self.input, room),
        }
        .map_err(|e| self.failure(&e))?;
        self.filled += progress.produced;
        self.input.advance(progress.consumed);
        self.more = progress.status == Status::NeedsOutput;
        if progress.status == Status::Finished && !self.input.is_empty() {
            let name = self.coding.name();
            return Err(Error::new(
                ErrorKind::Protocol,
                format!("the response's {name} body is followed by other bytes"),
            ));
        }
        Ok(())
    }

    /// The input is over, and [`next`](Self::next) has no more to give.
    pub(crate) fn end(&mut self) -> Result<(), Error> {
        if !self.started {
            return Ok(());
        }
        // Nothing is left to come out: `next` has asked for all of it.
        match &mut self.format {
            Format::Gzip(d) => d.finish(),
            Format::Deflate(d) => d.finish(),
            Format::Brotli(d) => d.finish(),
            Format::Zstd(d) => d.finish(),
        }
        .map(|_| ())
        .map_err(|e| self.failure(&e))
    }

    fn failure(&self, e: &otf_compress::Error) -> Error {
        let name = self.coding.name();
        match e.kind() {
            otf_compress::ErrorKind::LimitExceeded => Error::new(
                ErrorKind::Limit,
                format!(
                    "the response's {name} body passes a limit (it may decode to {} bytes): {e}",
                    self.limit
                ),
            ),
            _ => Error::new(
                ErrorKind::Protocol,
                format!("the response's {name} body is not valid: {e}"),
            ),
        }
    }

    /// What the buffer has. A small piece is copied out, so that it does not
    /// keep a whole buffer alive; a large one takes the buffer with it.
    fn piece(&mut self) -> Option<Bytes> {
        let filled = std::mem::take(&mut self.filled);
        if filled == 0 {
            return None;
        }
        if filled < DECODED_CHUNK / 2 {
            return self.buffer.get(..filled).map(Bytes::copy_from_slice);
        }
        let mut piece = std::mem::take(&mut self.buffer);
        piece.truncate(filled);
        Some(Bytes::from(piece))
    }
}

/// A body decoded as it is read. An error ends it.
pub(crate) struct Decoded<S> {
    raw: Option<S>,
    decoder: Decoder,
    /// Reported once what was decoded before it has been handed over.
    failed: Option<Error>,
}

impl<S> Decoded<S> {
    pub(crate) fn new(raw: S, coding: Coding, limit: usize) -> Self {
        Decoded {
            raw: Some(raw),
            decoder: Decoder::new(coding, limit),
            failed: None,
        }
    }
}

impl<S: Stream<Item = Result<Bytes, Error>> + Unpin> Stream for Decoded<S> {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.failed.is_none() {
                match this.decoder.next() {
                    Ok(Some(piece)) => return Poll::Ready(Some(Ok(piece))),
                    Ok(None) => {}
                    // Dropping `raw` stops the server sending what will not
                    // be read.
                    Err(e) => {
                        this.raw = None;
                        this.failed = Some(e);
                    }
                }
            }
            if this.failed.is_some() {
                let left = this.decoder.piece().map(Ok);
                return Poll::Ready(left.or_else(|| this.failed.take().map(Err)));
            }
            let Some(raw) = &mut this.raw else {
                return Poll::Ready(None);
            };
            match ready!(Pin::new(raw).poll_next(cx)) {
                Some(Ok(input)) => this.decoder.feed(input),
                Some(Err(e)) => {
                    this.raw = None;
                    this.failed = Some(e);
                }
                None => {
                    this.raw = None;
                    this.failed = this.decoder.end().err();
                }
            }
        }
    }
}

/// Decodes the bytes after the first two as a body: the first byte picks the
/// coding, the second how the body is cut into reads. Panics unless every way
/// of cutting gives the same result, within the limit and in bounded pieces.
/// True when anything was decoded.
#[cfg(fuzzing)]
#[allow(clippy::panic, reason = "a failed property is what fuzzing looks for")]
pub fn fuzz(bytes: &[u8]) -> bool {
    const LIMIT: usize = 1 << 16;
    let [coding, cut, body @ ..] = bytes else {
        return false;
    };
    let coding = match coding % 4 {
        0 => Coding::Gzip,
        1 => Coding::Deflate,
        2 => Coding::Brotli,
        _ => Coding::Zstd,
    };
    let run = |cut: usize| -> (Vec<u8>, Option<ErrorKind>) {
        let mut decoder = Decoder::new(coding, LIMIT);
        let mut out = Vec::new();
        let mut take = |decoder: &mut Decoder| -> Result<(), Error> {
            while let Some(piece) = decoder.next()? {
                assert!(piece.len() <= DECODED_CHUNK && !piece.is_empty());
                out.extend_from_slice(&piece);
            }
            Ok(())
        };
        let mut result = Ok(());
        for input in body.chunks(cut) {
            decoder.feed(Bytes::copy_from_slice(input));
            result = take(&mut decoder);
            if result.is_err() {
                break;
            }
        }
        if result.is_ok() {
            result = decoder.end().and_then(|()| take(&mut decoder));
        }
        assert!(out.len() <= LIMIT, "decoded past the limit");
        (out, result.err().map(|e| e.kind()))
    };
    let whole = run(body.len().max(1));
    let pieces = run(usize::from(*cut) + 1);
    // Which error a body that is both damaged and too large meets first does
    // depend on the cuts.
    assert_eq!(
        whole.1.is_none(),
        pieces.1.is_none(),
        "the cuts changed whether the body is valid"
    );
    if whole.1.is_none() {
        assert!(whole.0 == pieces.0, "the cuts changed the output");
    }
    !whole.0.is_empty() || !pieces.0.is_empty()
}

#[cfg(test)]
pub(crate) mod tests {
    use futures_util::StreamExt;

    use super::*;

    const CODINGS: [Coding; 4] = [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd];

    /// `plain`, coded.
    pub(crate) fn encode(coding: &str, plain: &[u8]) -> Vec<u8> {
        let level = otf_compress::Level::new(6).unwrap();
        match coding {
            "gzip" => gzip::compress(plain, level).unwrap(),
            "deflate" => zlib::compress(plain, level).unwrap(),
            "br" => brotli::compress(plain, brotli::Quality::new(5).unwrap()).unwrap(),
            "zstd" => zstd::compress(plain, zstd::Level::default()).unwrap(),
            _ => unreachable!("{coding}"),
        }
    }

    /// Text that does not compress to nothing.
    fn text(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 16);
        let mut n = 1u32;
        while out.len() < len {
            n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.extend_from_slice(format!("line {} ", n >> 20).as_bytes());
        }
        out.truncate(len);
        out
    }

    /// The body read in `cut`-byte pieces, and how it ended.
    async fn decode(
        coding: Coding,
        limit: usize,
        body: &[u8],
        cut: usize,
    ) -> (Vec<Bytes>, Option<Error>) {
        let reads: Vec<_> = body
            .chunks(cut)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let mut decoded = Decoded::new(futures_util::stream::iter(reads), coding, limit);
        let (mut pieces, mut error) = (Vec::new(), None);
        while let Some(item) = decoded.next().await {
            assert!(error.is_none(), "more after an error");
            match item {
                Ok(piece) => pieces.push(piece),
                Err(e) => error = Some(e),
            }
        }
        assert!(decoded.next().await.is_none());
        (pieces, error)
    }

    #[tokio::test]
    async fn each_coding_decodes_however_the_body_is_cut() {
        let plain = text(300_000);
        for coding in CODINGS {
            let body = encode(coding.name(), &plain);
            for cut in [1, 7, 1000, body.len()] {
                let (pieces, error) = decode(coding, plain.len(), &body, cut).await;
                assert!(error.is_none(), "{coding:?} by {cut}: {error:?}");
                assert_eq!(pieces.concat(), plain, "{coding:?} by {cut}");
                assert!(pieces.iter().all(|p| p.len() <= DECODED_CHUNK));
            }
            let (pieces, _) = decode(coding, plain.len(), &body, body.len()).await;
            assert!(
                pieces.len() < 10,
                "{coding:?}: {} small pieces",
                pieces.len()
            );
        }
    }

    /// 64 MiB of zeros in a few KiB or less, decoded with a limit of 1 MiB:
    /// an error with the limit's kind, after no more than the limit.
    #[tokio::test]
    async fn a_decompression_bomb_hits_the_limit() {
        let limit = 1 << 20;
        let zeros = vec![0u8; 64 << 20];
        for coding in CODINGS {
            let bomb = encode(coding.name(), &zeros);
            assert!(bomb.len() < 70_000, "{coding:?}: {} bytes", bomb.len());
            let (pieces, error) = decode(coding, limit, &bomb, 16 * 1024).await;
            let error = error.unwrap_or_else(|| panic!("{coding:?}: no limit"));
            assert_eq!(error.kind(), ErrorKind::Limit, "{coding:?}: {error}");
            assert!(error.to_string().contains("1048576"), "{error}");
            assert!(pieces.iter().map(Bytes::len).sum::<usize>() <= limit);
        }
    }

    /// One body is one stream: what follows its end is not passed over, be it
    /// noise or a second stream.
    #[tokio::test]
    async fn bytes_after_the_end_of_a_body_are_an_error() {
        for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli] {
            let body = encode(coding.name(), b"whole");
            for more in [&b"x"[..], &body] {
                for cut in [1, 1000] {
                    let long = [&body[..], more].concat();
                    let (_, error) = decode(coding, 1000, &long, cut).await;
                    let error = error.unwrap_or_else(|| panic!("{coding:?} by {cut}: accepted"));
                    assert_eq!(error.kind(), ErrorKind::Protocol, "{coding:?}: {error}");
                }
            }
        }
    }

    /// A bomb that arrives in one read is still decoded a buffer at a time, and
    /// no further than what is asked for.
    #[test]
    fn a_bomb_is_decoded_only_as_it_is_read() {
        let zeros = vec![0u8; 64 << 20];
        for coding in CODINGS {
            let mut decoder = Decoder::new(coding, usize::MAX);
            let bomb = Bytes::from(encode(coding.name(), &zeros));
            decoder.feed(bomb.clone());
            assert_eq!(decoder.next().unwrap().unwrap().len(), DECODED_CHUNK);
            assert!(!decoder.input.is_empty() || decoder.more, "{coding:?}");
            let mut total = DECODED_CHUNK;
            while let Some(piece) = decoder.next().unwrap() {
                assert!(piece.len() <= DECODED_CHUNK && decoder.filled == 0);
                total += piece.len();
            }
            decoder.end().unwrap();
            assert_eq!(total, zeros.len(), "{coding:?}");
        }
    }

    /// The limit is exact: a body of just that size is whole, and one a byte
    /// larger is not.
    #[tokio::test]
    async fn the_limit_is_exact() {
        let plain = text(200_000);
        for coding in CODINGS {
            let body = encode(coding.name(), &plain);
            let (pieces, error) = decode(coding, plain.len(), &body, body.len()).await;
            assert!(error.is_none(), "{coding:?}: {error:?}");
            assert_eq!(pieces.concat(), plain);
            let (pieces, error) = decode(coding, plain.len() - 1, &body, body.len()).await;
            assert_eq!(error.unwrap().kind(), ErrorKind::Limit, "{coding:?}");
            assert!(pieces.concat().len() < plain.len());
        }
    }

    #[tokio::test]
    async fn a_damaged_body_is_an_error() {
        let plain = text(100_000);
        for coding in CODINGS {
            let whole = encode(coding.name(), &plain);
            let cut_short = &whole[..whole.len() - 5];
            let (pieces, error) = decode(coding, usize::MAX, cut_short, 4096).await;
            assert_eq!(error.unwrap().kind(), ErrorKind::Protocol, "{coding:?}");
            assert!(plain.starts_with(&pieces.concat()));
            let trailing = [&whole[..], b"more"].concat();
            let (_, error) = decode(coding, usize::MAX, &trailing, 4096).await;
            assert_eq!(error.unwrap().kind(), ErrorKind::Protocol, "{coding:?}");
            let (_, error) = decode(coding, usize::MAX, b"<html>not coded", 4096).await;
            assert_eq!(error.unwrap().kind(), ErrorKind::Protocol, "{coding:?}");
        }
        // A checksum that does not match what came before it.
        for coding in [Coding::Gzip, Coding::Deflate] {
            let mut body = encode(coding.name(), &plain);
            let last = body.len() - 5;
            body[last] ^= 1;
            let (_, error) = decode(coding, usize::MAX, &body, 4096).await;
            assert_eq!(error.unwrap().kind(), ErrorKind::Protocol, "{coding:?}");
        }
    }

    #[tokio::test]
    async fn a_body_of_nothing_decodes_to_nothing() {
        for coding in CODINGS {
            let (pieces, error) = decode(coding, 10, b"", 1).await;
            assert!(pieces.is_empty() && error.is_none(), "{coding:?}");
        }
    }

    #[test]
    fn the_offer_names_what_is_wanted() {
        assert_eq!(Codings::ALL.offer(), "gzip, deflate, br, zstd");
        assert_eq!(Codings::NONE.offer(), "identity");
        let zstd = Codings {
            zstd: true,
            ..Codings::NONE
        };
        assert_eq!(zstd.offer(), "zstd");
    }
}
