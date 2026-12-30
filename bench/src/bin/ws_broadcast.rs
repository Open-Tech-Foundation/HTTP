//! One message to many WebSockets, and what that takes: `scripts/bench-ws-broadcast.sh`
//! runs it and says what the columns are.
//!
//!   ws_broadcast <shared|copied|tungstenite> <connections> <broadcasts> <cpus for the peers>
//!   ws_broadcast peers <port> <connections>      (started by the first)
//!
//! `copied` is otf-http-ws with a copy of the message for each connection, which is
//! what its messages cost before they shared their payload. `tungstenite` is
//! tokio-tungstenite, whose messages share theirs too, with a queue and a task for
//! each connection, which otf-http-ws has of its own.
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use futures_util::stream::SplitStream;
use futures_util::{SinkExt, StreamExt};
use otf_http_server::accept_websocket;
use otf_http_server::ws::{Limits, MAX_BUFFERED, Message, WebSocketReceiver, WebSocketSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::{WebSocketStream, tungstenite};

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
        // One thread: a connection's cost is easier to see on one.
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
    Otf {
        senders: Vec<WebSocketSender>,
        /// Kept, since a connection ends without its receiver.
        receivers: Vec<WebSocketReceiver>,
        copy: bool,
    },
    Tungstenite {
        queues: Vec<mpsc::UnboundedSender<tungstenite::Message>>,
        /// Kept: half of the connection.
        receivers: Vec<SplitStream<WebSocketStream<TcpStream>>>,
    },
}

impl Server {
    async fn broadcast(&self, payload: Vec<u8>) {
        match self {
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
            Server::Tungstenite { queues, .. } => {
                let message = tungstenite::Message::Binary(payload.into());
                for queue in queues {
                    queue.send(message.clone()).unwrap();
                }
            }
        }
    }

    async fn accept(&mut self, stream: TcpStream) {
        match self {
            Server::Otf {
                senders, receivers, ..
            } => {
                let socket = accept_websocket(stream, Limits::default()).await.unwrap();
                let (sender, receiver) = socket.split(MAX_BUFFERED);
                senders.push(sender);
                receivers.push(receiver);
            }
            Server::Tungstenite { queues, receivers } => {
                let socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                let (mut sink, receiver) = socket.split();
                let (queue, mut queued) = mpsc::unbounded_channel();
                tokio::spawn(async move {
                    while let Some(message) = queued.recv().await {
                        sink.send(message).await.unwrap();
                    }
                });
                queues.push(queue);
                receivers.push(receiver);
            }
        }
    }
}

async fn serve(which: &str, connections: usize, broadcasts: usize, cpus: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut child = std::process::Command::new("taskset")
        .args(["-c", cpus])
        .arg(std::env::current_exe().unwrap())
        .args(["peers", &port.to_string(), &connections.to_string()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let (tell, mut done) = mpsc::unbounded_channel();
    std::thread::spawn(move || lines.map_while(Result::ok).all(|_| tell.send(()).is_ok()));

    let mut server = match which {
        "shared" | "copied" => Server::Otf {
            senders: Vec::new(),
            receivers: Vec::new(),
            copy: which == "copied",
        },
        "tungstenite" => Server::Tungstenite {
            queues: Vec::new(),
            receivers: Vec::new(),
        },
        _ => panic!("shared, copied or tungstenite, not {which}"),
    };
    for _ in 0..connections {
        let (stream, _) = listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        server.accept(stream).await;
    }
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
