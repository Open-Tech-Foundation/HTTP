//! The answers, from otf-http-server.
use bytes::Bytes;
use otf_http_bench::{DOWNLOAD_PIECE, DOWNLOAD_PIECES, HELLO, TEXT, port};
use otf_http_server::{Body, Config, Connection, Exchange, Response, Server};

/// One thread, as ES-Runtime's own server has.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let (requests, mut incoming) = tokio::sync::mpsc::channel::<Exchange>(1024);
    let server = Server::new(Config::default(), requests);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port()))
        .await
        .unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let server = server.clone();
            tokio::spawn(async move { server.serve(stream, Connection::new(peer)).await });
        }
    });
    let answer = |body: Body| {
        let (name, value) = TEXT;
        Response::new(200).with_header(name, value).with_body(body)
    };
    while let Some(exchange) = incoming.recv().await {
        let request = exchange.request;
        if !request.body.is_empty() {
            let mut body = request.body;
            tokio::spawn(async move {
                let mut received = 0;
                while let Some(piece) = body.chunk().await {
                    received += piece.unwrap().len();
                }
                let _ = exchange
                    .responder
                    .respond(answer(received.to_string().into()));
            });
            continue;
        }
        let body = if request.path == "/" {
            HELLO.as_bytes().to_vec().into()
        } else {
            let pieces = (0..DOWNLOAD_PIECES).map(|_| Ok(Bytes::from(vec![7; DOWNLOAD_PIECE])));
            Body::Stream(Box::pin(futures_util::stream::iter(pieces)))
        };
        let _ = exchange.responder.respond(answer(body));
    }
}
