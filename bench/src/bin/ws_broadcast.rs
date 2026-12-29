//! One message to many WebSockets, and what that takes: `scripts/bench-ws-broadcast.sh`
//! runs it and says what the columns are.
//!
//!   ws_broadcast <es|otf|copied> <connections> <broadcasts> <cpus for the peers>
//!   ws_broadcast peers <port> <connections>      (started by the first)
//!
//! `copied` is otf-http-ws with a copy of the message for each connection, which is
//! what its messages cost before they shared their payload.
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use es_runtime_default_providers::SystemWebSocket;
use es_runtime_providers::{WebSocketProvider, WsLimits, WsMessage, WsServeOptions, WsTimeouts};
use futures_util::future::join_all;
use otf_http_server::accept_websocket;
use otf_http_server::ws::{Limits, MAX_BUFFERED, Message, WebSocketReceiver, WebSocketSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MESSAGE: usize = 16 * 1024;
/// The message as a server sends it: 4 bytes of header.
const FRAME: usize = MESSAGE + 4;
/// Broadcasts before any is counted.
const WARM_UP: usize = 5;

const HANDSHAKE: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\nupgrade: websocket\r\n\
    connection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    sec-websocket-version: 13\r\n\r\n";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |at: usize| args[at].parse::<usize>().unwrap();
    if args[0] == "peers" {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(peers(number(1), number(2)));
    } else {
        // One thread, as ES-Runtime's own server has.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(serve(&args[0], number(1), number(2), &args[3]));
    }
}

/// Connects, says so with a line, and then writes a line each time every
/// connection has received one more message.
async fn peers(port: usize, connections: usize) {
    let received = Arc::new(AtomicUsize::new(0));
    let mut streams = Vec::new();
    for _ in 0..connections {
        let mut stream = TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .unwrap();
        stream.write_all(HANDSHAKE).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101 "));
        streams.push(stream);
    }
    say_done();
    let reading = streams.into_iter().map(|mut stream| {
        let received = received.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 64 * 1024];
            loop {
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                // The server sends the next message once this one is everywhere.
                let total = received.fetch_add(n, Ordering::Relaxed) + n;
                if total.is_multiple_of(connections * FRAME) {
                    say_done();
                }
            }
        })
    });
    join_all(reading.collect::<Vec<_>>()).await;
}

fn say_done() {
    let mut out = std::io::stdout();
    out.write_all(b"\n").unwrap();
    out.flush().unwrap();
}

/// The server's side of every connection.
enum Server {
    EsRuntime(SystemWebSocket, Vec<u64>),
    Otf {
        senders: Vec<WebSocketSender>,
        /// Kept, since a connection ends without its receiver.
        _receivers: Vec<WebSocketReceiver>,
        copy: bool,
    },
}

impl Server {
    async fn broadcast(&self, payload: Vec<u8>) {
        match self {
            Server::EsRuntime(sockets, ids) => {
                let message = WsMessage::Binary(payload);
                sockets.broadcast(ids.clone(), message).await.unwrap();
            }
            Server::Otf { senders, copy, .. } => {
                let message = Message::Binary(payload.into());
                let sends = senders.iter().map(|sender| {
                    sender.send(match &message {
                        Message::Binary(bytes) if *copy => Message::Binary(bytes.to_vec().into()),
                        message => message.clone(),
                    })
                });
                for sent in join_all(sends).await {
                    sent.unwrap();
                }
            }
        }
    }
}

async fn serve(which: &str, connections: usize, broadcasts: usize, cpus: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut port = listener.local_addr().unwrap().port();
    let mut es = None;
    if which == "es" {
        let sockets = SystemWebSocket::new();
        let options = WsServeOptions {
            host: "127.0.0.1".into(),
            tls: None,
            port: 0,
            timeouts: WsTimeouts::default(),
            max_connections: None,
            max_connections_per_ip: None,
            limits: WsLimits::default(),
        };
        let (id, info) = sockets.serve(options).await.unwrap();
        port = info.local_port;
        es = Some((sockets, id));
    }
    let mut child = std::process::Command::new("taskset")
        .args(["-c", cpus])
        .arg(std::env::current_exe().unwrap())
        .args(["peers", &port.to_string(), &connections.to_string()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let (tell, mut done) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || lines.map_while(Result::ok).all(|_| tell.send(()).is_ok()));

    let server = if let Some((sockets, id)) = es {
        let mut ids = Vec::new();
        while ids.len() < connections {
            ids.push(sockets.accept(id).await.unwrap().unwrap().0);
        }
        Server::EsRuntime(sockets, ids)
    } else {
        let (mut senders, mut receivers) = (Vec::new(), Vec::new());
        while senders.len() < connections {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let socket = accept_websocket(stream, Limits::default()).await.unwrap();
            let (sender, receiver) = socket.split(MAX_BUFFERED);
            senders.push(sender);
            receivers.push(receiver);
        }
        Server::Otf {
            senders,
            _receivers: receivers,
            copy: which == "copied",
        }
    };
    done.recv().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let idle = memory("VmRSS:");
    let (mut took, mut most, mut cpu) = (Vec::new(), Vec::new(), 0);
    for round in 0..WARM_UP + broadcasts {
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let (start, cpu_before) = (Instant::now(), cpu_time());
        server.broadcast(vec![round as u8; MESSAGE]).await;
        done.recv().await.expect("the peers are still there");
        let elapsed = start.elapsed();
        if round >= WARM_UP {
            took.push(elapsed.as_secs_f64() * 1e3);
            most.push(memory("VmHWM:").saturating_sub(idle) as f64);
            cpu += cpu_time() - cpu_before;
        }
    }
    let kept = memory("VmRSS:").saturating_sub(idle);
    println!(
        "{:.3} {:.3} {:.0} {kept}",
        median(&mut took),
        cpu as f64 / 1e6 / broadcasts as f64,
        median(&mut most),
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

/// A line of this process's status, in KiB.
fn memory(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The CPU time of the thread that serves, in nanoseconds.
fn cpu_time() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/schedstat").unwrap();
    stat.split_whitespace().next().unwrap().parse().unwrap()
}
