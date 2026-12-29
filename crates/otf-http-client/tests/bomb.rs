//! How much memory the client takes while a decompression bomb is read, from the
//! operating system's count of it. In a program of its own, with one test, since
//! that count is the process's.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests operate on known-good values")]

use otf_compress::{Level, brotli, gzip, zlib};
use otf_http_client::{Client, ErrorKind, Method, Request, Target};
use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MIB: usize = 1 << 20;
/// What each bomb decodes to.
const BOMB: usize = 64 * MIB;
/// More than one block of any of the codings as decoded here (64 KiB for the
/// buffer, 128 KiB for a Zstandard block), with room for the connection and the
/// allocator.
const BLOCK: usize = MIB;

/// The most memory the process has had since [`forget_peak`], in bytes.
fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 1024
}

/// Makes the peak what the process has now.
fn forget_peak() {
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
}

/// [`BOMB`] zeros in each coding, made a piece at a time: what an encoder has
/// used stays with the process, and would hide what a decoder takes.
fn bombs() -> [(&'static str, Vec<u8>); 4] {
    let zeros = vec![0; 64 << 10];
    let pieces = BOMB / zeros.len();
    let level = Level::new(6).unwrap();
    let (mut gz, mut zl) = (gzip::Encoder::new(level), zlib::Encoder::new(level));
    let options = brotli::Options {
        quality: brotli::Quality::new(5).unwrap(),
        ..brotli::Options::default()
    };
    let mut br = brotli::Encoder::new(&options).unwrap();
    let mut out = [vec![], vec![], vec![]];
    for _ in 0..pieces {
        out[0].extend(gz.push(&zeros).unwrap());
        out[1].extend(zl.push(&zeros).unwrap());
        out[2].extend(br.push(&zeros).unwrap());
    }
    out[0].extend(gz.finish().unwrap());
    out[1].extend(zl.finish().unwrap());
    out[2].extend(br.finish().unwrap());
    let [gz, zl, br] = out;
    // By hand (RFC 8878), so that it does not say how large it is: a window of
    // 4 MiB, then blocks that repeat one byte 128 Ki times.
    let mut zstd = vec![0x28, 0xb5, 0x2f, 0xfd, 0, 12 << 3];
    let blocks = BOMB / (128 << 10);
    for block in 1..=blocks {
        let header = (128u32 << 10) << 3 | 1 << 1 | u32::from(block == blocks);
        zstd.extend(&header.to_le_bytes()[..3]);
        zstd.push(0);
    }
    [("gzip", gz), ("deflate", zl), ("br", br), ("zstd", zstd)]
}

/// A server that answers every request with `body`, in one write.
async fn serve(coding: &'static str, body: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let answer = [head.as_bytes(), &body].concat();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_buf(&mut request).await.unwrap();
            }
            // The client goes away once it has had enough.
            let _ = stream.write_all(&answer).await;
        }
    });
    port
}

#[tokio::test]
async fn a_bomb_takes_no_more_memory_than_the_limit_and_a_block() {
    let tls = TrustStore::bundled()
        .client_config(TlsProfile::Default, &[])
        .unwrap();
    let client = Client::new(Connector::new(Resolver::System), tls);
    // What the first request sets up once is not the bombs'.
    let small = serve(
        "gzip",
        gzip::compress(b"small", Level::new(6).unwrap()).unwrap(),
    )
    .await;
    let target = Target::new("http", "127.0.0.1", Some(small), "/").unwrap();
    let response = client.send(Request::new(Method::GET, target)).await;
    assert_eq!(response.unwrap().body.bytes(5).await.unwrap(), b"small");

    for (coding, bomb) in bombs() {
        assert!(bomb.len() < MIB, "{coding}: {} bytes", bomb.len());
        let port = serve(coding, bomb).await;
        // Stopped at a limit; and allowed all of it, which is where a decoder that
        // got ahead of its reader would show.
        for limit in [8 * MIB, BOMB] {
            let target = Target::new("http", "127.0.0.1", Some(port), "/").unwrap();
            let mut request = Request::new(Method::GET, target);
            request.max_decoded = limit;
            forget_peak();
            let before = peak();
            let mut body = client.send(request).await.unwrap().body;
            let (mut decoded, mut error) = (0, None);
            while let Some(piece) = body.chunk().await {
                match piece {
                    Ok(piece) => decoded += piece.len(),
                    Err(e) => error = Some(e),
                }
            }
            let grew = peak().saturating_sub(before);
            println!(
                "{coding}, {limit}: {decoded} decoded, {} KiB more",
                grew >> 10
            );
            if limit == BOMB {
                assert!(error.is_none(), "{coding}: {error:?}");
                assert_eq!(decoded, BOMB, "{coding}");
            } else {
                let error = error.expect("the limit is an error");
                assert_eq!(error.kind(), ErrorKind::Limit, "{coding}: {error}");
                assert!(decoded > 0 && decoded <= limit, "{coding}: {decoded}");
            }
            // The windows here are 4 MiB at most, so the smaller limit bounds both.
            let most = 8 * MIB + BLOCK;
            assert!(grew <= most, "{coding}: {grew} bytes of memory");
        }
    }
}
