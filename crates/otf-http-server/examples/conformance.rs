//! The server the conformance suites test (`scripts/h2spec.sh` and
//! `scripts/autobahn.sh`), in one program:
//!
//! ```sh
//! cargo run -p otf-http-server --example conformance -- \
//!     <address> <http port> <websocket port> [<tls port> <cert.pem> <key.pem>]
//! ```
//!
//! On the HTTP port, and on the TLS one, a WebSocket upgrade is accepted and
//! echoed, and any other request is answered with 4096 bytes once its body has
//! been read. The WebSocket port serves nothing else. All with the limits that are
//! the defaults.

use otf_http_net::{ServerTls, ServerTlsMaterial, TlsProfile};
use otf_http_server::ws::{Limits, MAX_BUFFERED, Message};
use otf_http_server::{Config, Connection, Exchange, Response, Server, accept_websocket};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// More than the windows some of h2spec's cases set.
const BODY: [u8; 4096] = [b'x'; 4096];

/// Accepts for ever, one task a connection.
async fn accept<F: Future<Output = ()> + Send + 'static>(
    listener: TcpListener,
    serve: impl Fn(TcpStream, std::net::SocketAddr) -> F,
) {
    loop {
        // Out of file descriptors, say: a real server would wait a moment.
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(serve(stream, peer));
    }
}

async fn answer(exchange: Exchange) {
    let Exchange {
        request,
        responder,
        upgrade,
        ..
    } = exchange;
    if let Some(upgrade) = upgrade {
        if responder.respond(upgrade.response()).is_err() {
            return;
        }
        let Ok(socket) = upgrade.websocket(Limits::default()).await else {
            return;
        };
        // Split, as an application that sends when it likes has it.
        let (tx, mut rx) = socket.split(MAX_BUFFERED);
        while let Some(Ok(message)) = rx.recv().await {
            if matches!(message, Message::Close { .. }) || tx.send(message).await.is_err() {
                break;
            }
        }
        return;
    }
    let mut body = request.body;
    while let Some(Ok(_)) = body.chunk().await {}
    let answer = Response::new(200)
        .with_header("content-type", "text/plain")
        .with_body(BODY.to_vec());
    // An error means the client has gone.
    let _ = responder.respond(answer);
}

/// A port that serves nothing but WebSockets.
async fn echo(stream: TcpStream) {
    let Ok(mut socket) = accept_websocket(stream, Limits::default()).await else {
        return;
    };
    while let Some(Ok(message)) = socket.recv().await {
        if matches!(message, Message::Close { .. }) || socket.send(message).await.is_err() {
            break;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (address, http, websocket, secure) = match &args[..] {
        [address, http, websocket] => (address, http, websocket, None),
        [address, http, websocket, port, cert, key] => {
            (address, http, websocket, Some((port, cert, key)))
        }
        _ => {
            return Err("usage: conformance <address> <http port> <websocket port> \
                 [<tls port> <cert.pem> <key.pem>]"
                .into());
        }
    };
    let listen = |port: &str| TcpListener::bind(format!("{address}:{port}"));

    let (tx, mut incoming) = mpsc::channel(1024);
    let server = Server::new(Config::default(), tx);
    let plain = server.clone();
    tokio::spawn(accept(listen(http).await?, move |stream, peer| {
        let server = plain.clone();
        async move {
            let _ = server.serve(stream, Connection::new(peer)).await;
        }
    }));
    tokio::spawn(accept(listen(websocket).await?, |stream, _| echo(stream)));
    if let Some((port, cert, key)) = secure {
        let material = ServerTlsMaterial {
            cert: std::fs::read(cert)?,
            key: std::fs::read(key)?,
            ..ServerTlsMaterial::default()
        };
        let tls = ServerTls::new(TlsProfile::Default, material, &["h2", "http/1.1"])?;
        tokio::spawn(accept(listen(port).await?, move |stream, peer| {
            let (server, tls) = (server.clone(), tls.clone());
            async move {
                let _ = server.serve_tls(stream, peer, &tls).await;
            }
        }));
    }
    while let Some(exchange) = incoming.recv().await {
        tokio::spawn(answer(exchange));
    }
    Ok(())
}
