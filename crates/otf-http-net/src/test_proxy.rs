//! A forward proxy on loopback for the clients' tests: `CONNECT` tunnels,
//! anything else is forwarded to the host in its absolute-form target.
//! Every request head it receives is recorded.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A listener on 127.0.0.1 that a client of `localhost` reaches: its port is free
/// on `::1` too, which `localhost` tries first. The system gives a port that is
/// taken there, by an RPC service for one, and the client then talks to that.
pub(crate) async fn listen() -> TcpListener {
    loop {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        match TcpListener::bind(("::1", port)).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            // Free, or this machine has no IPv6.
            _ => return listener,
        }
    }
}

/// What the proxy does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Tunnels and forwards.
    Open,
    /// Answers `407` unless `Proxy-Authorization` is this value.
    Auth(&'static str),
    /// Answers every `CONNECT` with `403`.
    Refuse,
}

pub(crate) struct TestProxy {
    pub(crate) port: u16,
    pub(crate) heads: Arc<Mutex<Vec<String>>>,
}

impl TestProxy {
    pub(crate) fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

async fn read_head<S: AsyncRead + Unpin>(socket: &mut S) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if socket.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// `*.test` names are this machine, so a client's loopback exception
/// does not route the test target around the proxy.
fn resolve(authority: &str) -> String {
    match authority.rsplit_once(':') {
        Some((host, port)) if host.ends_with(".test") => format!("127.0.0.1:{port}"),
        _ => authority.to_string(),
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    mode: Mode,
    seen: Arc<Mutex<Vec<String>>>,
) {
    let Some(head) = read_head(&mut socket).await else {
        return;
    };
    seen.lock().unwrap().push(head.clone());
    if let Mode::Auth(expected) = mode
        && header(&head, "proxy-authorization") != Some(expected)
    {
        let _ = socket
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n")
            .await;
        return;
    }
    let target = head.split_whitespace().nth(1).unwrap_or("").to_string();
    if head.starts_with("CONNECT ") {
        if mode == Mode::Refuse {
            let _ = socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                .await;
            return;
        }
        let Ok(mut upstream) = TcpStream::connect(resolve(&target)).await else {
            let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        let _ = socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await;
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
    } else {
        // Forwarded: the target is absolute-form, here always with a port.
        let addr = target
            .strip_prefix("http://")
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default();
        let Ok(mut upstream) = TcpStream::connect(resolve(addr)).await else {
            let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        let _ = upstream.write_all(head.as_bytes()).await;
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
    }
}

/// A plain-HTTP proxy.
pub(crate) async fn start(mode: Mode) -> TestProxy {
    start_with(mode, None).await
}

/// A proxy spoken to over TLS, presenting `leaf`.
pub(crate) async fn start_tls(mode: Mode, leaf: crate::test_pki::Leaf) -> TestProxy {
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .unwrap();
    start_with(
        mode,
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))),
    )
    .await
}

async fn start_with(mode: Mode, tls: Option<tokio_rustls::TlsAcceptor>) -> TestProxy {
    let listener = listen().await;
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = heads.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let seen = seen.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(socket).await {
                            serve(stream, mode, seen).await;
                        }
                    }
                    None => serve(socket, mode, seen).await,
                }
            });
        }
    });
    TestProxy { port, heads }
}
