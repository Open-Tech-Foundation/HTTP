//! What both clients, and both servers, are asked to do, so that only the client
//! or the server differs.
#![forbid(unsafe_code)]

use std::time::Instant;

/// How many pieces a streamed upload has, and how large each is.
pub const PIECES: usize = 64;
pub const PIECE: usize = 64 * 1024;

/// The fields every request carries. Both clients would otherwise add
/// different ones.
pub const HEADERS: [(&str, &str); 2] = [
    ("user-agent", "otf-http-bench"),
    ("accept-encoding", "gzip"),
];

/// What the command line asks for.
pub struct Plan {
    /// Over HTTP/2 and TLS, or HTTP/1.1 in the clear.
    pub h2: bool,
    pub port: u16,
    /// A PEM file with the CA to trust.
    pub ca: String,
    /// Streamed uploads rather than `GET`s.
    pub upload: bool,
    /// A `GET` answered with [`text`] in `gzip`, rather than a few bytes.
    pub gzip: bool,
    /// Requests in flight at a time.
    pub width: usize,
    /// Requests in all.
    pub count: usize,
}

impl Plan {
    pub fn read() -> Plan {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let [protocol, port, ca, workload, width, count] = &args[..] else {
            panic!("usage: <h1|h2> <port> <ca.pem> <get|gzip|upload> <width> <count>");
        };
        Plan {
            h2: protocol == "h2",
            port: port.parse().unwrap(),
            ca: ca.clone(),
            upload: workload == "upload",
            gzip: workload == "gzip",
            width: width.parse().unwrap(),
            count: count.parse().unwrap(),
        }
    }

    pub fn host(&self) -> &'static str {
        // A name for the certificate; the address needs no resolving.
        if self.h2 { "localhost" } else { "127.0.0.1" }
    }

    pub fn path(&self) -> &'static str {
        if self.gzip { "/gzip" } else { "/" }
    }

    /// The body every answer must have.
    pub fn expected(&self) -> Vec<u8> {
        if self.upload {
            (PIECES * PIECE).to_string().into_bytes()
        } else if self.gzip {
            text()
        } else {
            b"Hello, World!".to_vec()
        }
    }

    /// Runs `request` `count` times, `width` at a time, after one to connect,
    /// and prints the milliseconds it took.
    pub async fn run<F: Future<Output: AsRef<[u8]>>>(&self, request: impl Fn() -> F) {
        let expected = self.expected();
        assert_eq!(request().await.as_ref(), expected);
        let started = Instant::now();
        for _ in 0..self.count / self.width {
            let batch = (0..self.width).map(|_| request());
            for body in futures_util::future::join_all(batch).await {
                assert_eq!(body.as_ref(), expected);
            }
        }
        println!("MS={:.1}", started.elapsed().as_secs_f64() * 1e3);
    }
}

/// What `server.mjs` compresses: a little over 1 MiB of lines.
pub fn text() -> Vec<u8> {
    let lines = (0..100_000).map(|i| format!("line {}\n", i * 7919 % 100_003));
    lines.collect::<String>().into_bytes()
}

pub fn piece() -> Vec<u8> {
    vec![7; PIECE]
}

/// What a server answers a `GET` of `/` with.
pub const HELLO: &str = "Hello, World!";
pub const TEXT: (&str, &str) = ("content-type", "text/plain");

/// A `GET` of any other path is answered with this many pieces, streamed.
pub const DOWNLOAD_PIECES: usize = 64;
pub const DOWNLOAD_PIECE: usize = 16 * 1024;

/// The port to serve, from the command line.
pub fn port() -> u16 {
    let port = std::env::args().nth(1);
    port.and_then(|port| port.parse().ok())
        .expect("usage: <port>")
}
