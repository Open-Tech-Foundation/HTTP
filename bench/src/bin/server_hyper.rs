//! The answers, from hyper, with hyper-util's choice between HTTP/1.1 and HTTP/2.
use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::{BodyExt, Either, Full, StreamBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use otf_http_bench::{DOWNLOAD_PIECE, DOWNLOAD_PIECES, HELLO, TEXT, port};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn answer(
    request: Request<Incoming>,
) -> Result<Response<impl Body<Data = Bytes, Error = BoxError>>, Infallible> {
    let body = if !request.body().is_end_stream() {
        let mut body = request.into_body();
        let mut received = 0;
        while let Some(frame) = body.frame().await {
            received += frame.unwrap().data_ref().map_or(0, Bytes::len);
        }
        Either::Left(Full::from(received.to_string()))
    } else if request.uri().path() == "/" {
        Either::Left(Full::from(HELLO.as_bytes().to_vec()))
    } else {
        let pieces = (0..DOWNLOAD_PIECES)
            .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![7; DOWNLOAD_PIECE]))));
        Either::Right(StreamBody::new(futures_util::stream::iter(pieces)))
    };
    Ok(Response::builder()
        .header(TEXT.0, TEXT.1)
        .body(body)
        .unwrap())
}

/// One thread, as ours has.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port()))
        .await
        .unwrap();
    let mut builder = Builder::new(TokioExecutor::new());
    // With a timer its deadline on a request head applies, as ours does.
    builder.http1().timer(TokioTimer::new());
    builder.http2().timer(TokioTimer::new());
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        let builder = builder.clone();
        tokio::spawn(async move {
            let service = service_fn(answer);
            let _ = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
