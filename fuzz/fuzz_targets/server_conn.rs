//! A whole server connection, with a client that writes arbitrary bytes and an
//! application that reads every body and answers.
//!
//! The first byte picks the protocol: with its low bit set, the HTTP/2 preface
//! goes before the rest. Beyond not panicking and coming to an end, what the
//! application is given is safe to build a URL from.
#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};
use otf_http_server::proto::h2::frame::PREFACE;
use otf_http_server::{Config, Connection, Exchange, Response, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::server_session)
});

/// Answers what comes, and returns how much did.
async fn application(mut incoming: tokio::sync::mpsc::Receiver<Exchange>) -> usize {
    let mut requests = 0;
    while let Some(exchange) = incoming.recv().await {
        requests += 1;
        let request = exchange.request;
        let path = &request.path;
        assert!(path.starts_with('/') && !path.contains('#'), "{path:?}");
        if let Some(authority) = &request.authority {
            assert!(!authority.is_empty());
            assert!(
                !authority.contains(['/', '?', '#', '@', '\\', '%', ' ']),
                "{authority:?}"
            );
        }
        let mut body = request.body;
        while let Some(Ok(_)) = body.chunk().await {}
        let answer = match &exchange.upgrade {
            Some(upgrade) => upgrade.response(),
            None => Response::new(200).with_body("ok"),
        };
        let _ = exchange.responder.respond(answer);
    }
    requests
}

fuzz_target!(|input: &[u8]| {
    let Some((protocol, bytes)) = input.split_first() else {
        return record(false);
    };
    // Its clock is paused: a deadline passes as soon as nothing else can happen.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let requests = runtime.block_on(async {
        let (mut client, server_end) = tokio::io::duplex(1 << 16);
        let (tx, incoming) = tokio::sync::mpsc::channel(4);
        let server = Server::new(Config::default(), tx);
        let serving = async move {
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
            let _ = server.serve(server_end, Connection::new(peer)).await;
        };
        let talking = async move {
            if protocol & 1 == 1 {
                let _ = client.write_all(PREFACE).await;
            }
            let _ = client.write_all(bytes).await;
            // Not closed: a client that hangs up has its requests dropped. The
            // server ends it, on a deadline if not before.
            let mut answers = Vec::new();
            let _ = client.read_to_end(&mut answers).await;
        };
        tokio::join!(serving, talking, application(incoming)).2
    });
    // Reached: the application was given a request.
    record(requests > 0);
});
