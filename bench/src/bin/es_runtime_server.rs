//! The answers, from ES-Runtime's server, with a loop in Rust where its
//! JavaScript would be.
use es_runtime_default_providers::SystemHttpServer;
use es_runtime_providers::{
    HttpServeOptions, HttpServerBody, HttpServerProvider, HttpServerResponse, HttpTimeouts,
};
use futures_util::StreamExt;
use otf_http_bench::{DOWNLOAD_PIECE, DOWNLOAD_PIECES, HELLO, TEXT, port};

/// One thread, as its own server has.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let http = SystemHttpServer::new();
    let options = HttpServeOptions {
        host: "127.0.0.1".into(),
        port: port(),
        tls: None,
        timeouts: HttpTimeouts::default(),
        max_connections: None,
        max_connections_per_ip: None,
        max_request_body_size: None,
        reuse_port: false,
    };
    let (id, _) = http.serve(options).await.unwrap();
    let answer = |body: HttpServerBody| HttpServerResponse {
        status: 200,
        headers: vec![(TEXT.0.into(), TEXT.1.into())],
        body,
        trailers: None,
    };
    // The same batch size `runtime:http` asks for.
    while let Ok(requests) = http.next_requests(id, 64).await {
        for (rid, request) in requests {
            if let HttpServerBody::Stream(mut body) = request.body {
                let http = http.clone();
                tokio::spawn(async move {
                    let mut received = 0;
                    while let Some(piece) = body.next().await {
                        received += piece.unwrap().len();
                    }
                    let body = HttpServerBody::Bytes(received.to_string().into_bytes());
                    let _ = http.respond(rid, answer(body)).await;
                });
                continue;
            }
            let body = if request.url.ends_with("/stream") {
                let pieces = (0..DOWNLOAD_PIECES).map(|_| Ok(vec![7; DOWNLOAD_PIECE]));
                HttpServerBody::Stream(Box::pin(futures_util::stream::iter(pieces)))
            } else {
                HttpServerBody::Bytes(HELLO.as_bytes().to_vec())
            };
            let _ = http.respond(rid, answer(body)).await;
        }
    }
}
