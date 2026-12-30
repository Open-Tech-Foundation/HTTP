//! An HTTP/2 server on TLS for the client's tests, on otf-http-proto's
//! connection state machine. It answers each request after a while with the
//! request's method, and counts what the client did.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use otf_http_net::rustls::ServerConfig;
use otf_http_net::rustls::crypto::aws_lc_rs;
use otf_http_net::tokio_rustls::{TlsAcceptor, server::TlsStream};
use otf_http_proto::h2::ErrorCode;
use otf_http_proto::h2::conn::{Config, Connection, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::test_pki::{Ca, Leaf};

/// What the server does beside answering.
#[derive(Clone)]
pub(crate) struct Script {
    pub(crate) config: Config,
    /// How long each request is held before its answer.
    pub(crate) hold: Duration,
    /// How many of the first connections go away as soon as they start: what a
    /// server restarting does to the connections it has.
    pub(crate) drain: usize,
    /// Refuse the first request of the first connection (`REFUSED_STREAM`).
    pub(crate) refuse_first: bool,
    /// Answer with this body, more than one window long, and not the method.
    pub(crate) body: Vec<u8>,
    /// Send garbage where the first request's answer belongs.
    pub(crate) garbage: bool,
}

impl Default for Script {
    fn default() -> Self {
        Script {
            config: Config::default(),
            hold: Duration::ZERO,
            drain: 0,
            refuse_first: false,
            body: Vec::new(),
            garbage: false,
        }
    }
}

#[derive(Default)]
pub(crate) struct Counts {
    /// TCP connections accepted.
    pub(crate) connections: AtomicUsize,
    /// The most requests held at once on any one connection.
    pub(crate) peak: AtomicUsize,
    /// Requests taken.
    pub(crate) requests: AtomicUsize,
    /// Request body bytes received.
    pub(crate) received: AtomicUsize,
    /// Streams the client reset.
    pub(crate) resets: AtomicUsize,
    /// Connections that have ended.
    pub(crate) ended: AtomicUsize,
}

pub(crate) struct H2Server {
    pub(crate) port: u16,
    pub(crate) ca: Ca,
    pub(crate) counts: Arc<Counts>,
}

pub(crate) fn acceptor(leaf: Leaf, alpn: &[&str]) -> TlsAcceptor {
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .unwrap();
    tls.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    TlsAcceptor::from(Arc::new(tls))
}

pub(crate) async fn start(script: Script) -> H2Server {
    let ca = Ca::new("H2 Client CA");
    let acceptor = acceptor(ca.leaf(&["localhost"]), &["h2"]);
    let listener = crate::test_proxy::listen().await;
    let port = listener.local_addr().unwrap().port();
    let counts = Arc::new(Counts::default());
    let seen = counts.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let n = seen.connections.fetch_add(1, Ordering::SeqCst);
            let (acceptor, script, seen) = (acceptor.clone(), script.clone(), seen.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    serve(tls, n, script, &seen).await;
                }
                seen.ended.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    H2Server { port, ca, counts }
}

async fn serve(mut io: TlsStream<TcpStream>, n: usize, script: Script, seen: &Counts) {
    let mut conn = Connection::server(script.config);
    if n < script.drain {
        conn.go_away(ErrorCode::NoError);
    }
    // Requests by stream: the method, taken when the request has ended.
    let mut methods: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut answers: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut held = 0;
    let (due_tx, mut due) = mpsc::unbounded_channel();
    let mut buf = Vec::new();
    loop {
        while let Some(event) = conn.poll_event() {
            let ended = match event {
                Event::Headers {
                    stream,
                    pseudo,
                    end_stream,
                    ..
                } => {
                    methods.insert(stream, pseudo.method.unwrap());
                    end_stream.then_some(stream)
                }
                Event::Data {
                    stream,
                    data,
                    end_stream,
                } => {
                    seen.received.fetch_add(data.len(), Ordering::SeqCst);
                    conn.release(stream, data.len());
                    end_stream.then_some(stream)
                }
                Event::Trailers { stream, .. } => Some(stream),
                Event::Reset { stream, .. } => {
                    seen.resets.fetch_add(1, Ordering::SeqCst);
                    answers.remove(&stream);
                    None
                }
                _ => None,
            };
            let Some(stream) = ended else { continue };
            let requests = seen.requests.fetch_add(1, Ordering::SeqCst) + 1;
            if script.refuse_first && requests == 1 {
                conn.reset(stream, ErrorCode::RefusedStream);
                continue;
            }
            if script.garbage {
                let _ = io.write_all(&[0xff; 64]).await;
            }
            held += 1;
            seen.peak.fetch_max(held, Ordering::SeqCst);
            let (tx, hold) = (due_tx.clone(), script.hold);
            tokio::spawn(async move {
                tokio::time::sleep(hold).await;
                let _ = tx.send(stream);
            });
        }
        let streams: Vec<u32> = answers.keys().copied().collect();
        for stream in streams {
            let rest = answers.get_mut(&stream).unwrap();
            match conn.send_data(stream, rest, true) {
                Ok(sent) if sent < rest.len() => {
                    rest.drain(..sent);
                }
                _ => {
                    answers.remove(&stream);
                }
            }
        }
        let out = conn.output().to_vec();
        conn.consume_output(out.len());
        if io.write_all(&out).await.is_err() || io.flush().await.is_err() || conn.is_failed() {
            return;
        }
        tokio::select! {
            read = io.read_buf(&mut buf) => match read {
                Ok(0) | Err(_) => return,
                Ok(_) => match conn.receive(&buf) {
                    Ok(used) => { buf.drain(..used); }
                    Err(_) => return,
                },
            },
            Some(stream) = due.recv() => {
                held -= 1;
                let method = methods.remove(&stream).unwrap();
                let head = method == b"HEAD";
                let body = if script.body.is_empty() { method } else { script.body.clone() };
                let length = body.len().to_string();
                let fields: [(&[u8], &[u8]); 2] =
                    [(b":status", b"200"), (b"content-length", length.as_bytes())];
                if conn.send_headers(stream, fields, head).is_ok() && !head {
                    answers.insert(stream, body);
                }
            }
        }
    }
}
