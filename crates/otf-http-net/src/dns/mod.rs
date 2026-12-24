//! The stub resolver: DNS lookups from the servers it is given.
//!
//! It asks those servers, which do the recursion, and reads the answer. The
//! message format is `wire`, pure and fuzzed; this is the I/O around it.
//!
//! **What it does for safety.** Each question carries a random id, goes out on a
//! connected UDP socket with a fresh ephemeral port, and a reply counts only if
//! its id, its question and its source all match — anything else is ignored, as
//! a spoofed reply would be. A truncated reply is asked again over TCP. Every
//! wait has a deadline. Names are asked as written, never through search domains,
//! and there is no cache to poison.

#[cfg(any(unix, test))]
mod config;
mod record;
#[allow(
    clippy::indexing_slicing,
    reason = "moved code (D11): every index follows a length check, held by the dns fuzz target"
)]
pub(crate) mod wire;

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout};

pub use record::{Record, RecordType};
#[cfg(fuzzing)]
pub use wire::fuzz;

use crate::{Error, ErrorKind};
use wire::Answer;

/// How long one server has to answer one attempt.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// How many times each server is tried, in turn.
const ROUNDS: usize = 2;
/// Large enough for any UDP reply, whatever was offered in EDNS0.
const UDP_BUFFER: usize = 65_535;
/// How long the addresses of one family wait for the other's (RFC 8305 §3).
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// Looks names up at the DNS servers it is given, in their order, each tried
/// twice. The connect check is not asked about these servers: the caller chose
/// them.
#[derive(Debug, Clone)]
pub struct StubResolver {
    servers: Vec<SocketAddr>,
}

impl StubResolver {
    /// A resolver asking `servers`.
    pub fn new(servers: impl IntoIterator<Item = SocketAddr>) -> Self {
        StubResolver {
            servers: servers.into_iter().collect(),
        }
    }

    /// A resolver asking the system's configured servers, read now from
    /// `/etc/resolv.conf`. Unix only: elsewhere, give [`new`](Self::new) the
    /// servers.
    #[cfg(unix)]
    #[must_use]
    pub fn system() -> Self {
        StubResolver::new(config::system_servers())
    }

    /// The records of type `kind` that `name` has; none is an empty list. The
    /// name is taken as fully qualified, and an international one must be in its
    /// `xn--` form.
    ///
    /// # Errors
    /// [`ErrorKind::Resolve`]: with the [`io_kind`](Error::io_kind) `NotFound`
    /// when the name does not exist, without one when no server gave an answer.
    pub async fn lookup(&self, name: &str, kind: RecordType) -> Result<Vec<Record>, Error> {
        let qtype = kind.code();
        // A name that cannot be asked fails here, once, rather than at every
        // server.
        wire::query(0, name, qtype).map_err(|e| dns_error(e.0))?;
        if self.servers.is_empty() {
            return Err(dns_error("no DNS servers are configured"));
        }
        let mut failures = Vec::new();
        for _ in 0..ROUNDS {
            for server in &self.servers {
                match ask(*server, name, qtype).await {
                    Ok(Answer::Records(records)) => return Ok(records),
                    Ok(Answer::NoSuchName) => {
                        return Err(dns_error(format!("{name} does not exist"))
                            .with_io(io::ErrorKind::NotFound));
                    }
                    Ok(Answer::ServerFailed(code)) => {
                        failures.push(format!("{server} answered with code {code}"));
                    }
                    Ok(Answer::Truncated) => {
                        failures.push(format!("{server} sent a truncated answer"));
                    }
                    Err(e) => failures.push(format!("{server}: {e}")),
                }
            }
        }
        failures.dedup();
        Err(dns_error(format!(
            "no DNS server answered for {name}: {}",
            failures.join("; ")
        )))
    }

    /// The addresses `host` has, IPv6 first. Once one family has answered with
    /// some, the other has [`RESOLUTION_DELAY`] left to. `localhost` and names
    /// under it are this machine and are never asked about (RFC 6761 §6.3).
    pub(crate) async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        if is_localhost(host) {
            return Ok(vec![Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()]);
        }
        let mut v6 = pin!(self.family(host, RecordType::Aaaa));
        let mut v4 = pin!(self.family(host, RecordType::A));
        let first = poll_fn(|cx| match v6.as_mut().poll(cx) {
            Poll::Ready(v6) => Poll::Ready(First::V6(v6)),
            Poll::Pending => v4.as_mut().poll(cx).map(First::V4),
        })
        .await;
        let (v6, v4) = match first {
            First::V6(v6) => {
                let v4 = other(&v6, v4).await;
                (v6, v4)
            }
            First::V4(v4) => (other(&v4, v6).await, v4),
        };
        match (v6, v4) {
            (Ok(mut v6), Ok(v4)) => {
                v6.extend(v4);
                Ok(v6)
            }
            // One family failing does not take the other's addresses away.
            (Ok(some), Err(_)) | (Err(_), Ok(some)) if !some.is_empty() => Ok(some),
            (_, Err(e)) | (Err(e), _) => Err(e),
        }
    }

    async fn family(&self, host: &str, kind: RecordType) -> Result<Vec<IpAddr>, Error> {
        let records = self.lookup(host, kind).await?;
        Ok(records
            .iter()
            .filter_map(|record| match record {
                Record::Text(ip) => ip.parse().ok(),
                _ => None,
            })
            .collect())
    }
}

/// Whichever family answered first.
enum First<T> {
    V6(T),
    V4(T),
}

/// The answer of the family still being asked, given the `first` to come: the
/// whole wait when that has no addresses, a moment when it has.
async fn other(
    first: &Result<Vec<IpAddr>, Error>,
    second: impl Future<Output = Result<Vec<IpAddr>, Error>>,
) -> Result<Vec<IpAddr>, Error> {
    if first.as_ref().is_ok_and(|ips| !ips.is_empty()) {
        timeout(RESOLUTION_DELAY, second)
            .await
            .unwrap_or_else(|_| Ok(Vec::new()))
    } else {
        second.await
    }
}

fn is_localhost(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

fn dns_error(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::Resolve, message)
}

fn random_id() -> Result<u16, String> {
    let mut id = [0u8; 2];
    aws_lc_rs::rand::fill(&mut id).map_err(|_| "no randomness for a query id".to_string())?;
    Ok(u16::from_ne_bytes(id))
}

/// One question to one server over UDP, and over TCP if the answer is cut short.
async fn ask(server: SocketAddr, name: &str, qtype: u16) -> Result<Answer, String> {
    let id = random_id()?;
    let message = wire::query(id, name, qtype).map_err(|e| e.0)?;
    let local: SocketAddr = if server.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
    // Connected, so the kernel drops datagrams from any other source.
    socket.connect(server).await.map_err(|e| e.to_string())?;
    socket.send(&message).await.map_err(|e| e.to_string())?;
    let deadline = Instant::now() + ATTEMPT_TIMEOUT;
    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let received = match timeout(left, socket.recv(&mut buffer)).await {
            Err(_) => return Err("timed out".into()),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(n)) => n,
        };
        match wire::response(buffer.get(..received).unwrap_or_default(), id, name, qtype) {
            // Not an answer to this question: keep waiting for the real one.
            Ok(None) | Err(_) => {}
            Ok(Some(Answer::Truncated)) => return ask_tcp(server, name, qtype).await,
            Ok(Some(answer)) => return Ok(answer),
        }
    }
}

/// One question over TCP: each message prefixed by its two-byte length.
async fn ask_tcp(server: SocketAddr, name: &str, qtype: u16) -> Result<Answer, String> {
    let id = random_id()?;
    let message = wire::query(id, name, qtype).map_err(|e| e.0)?;
    let exchange = async {
        let mut stream = TcpStream::connect(server)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::try_from(message.len()).map_err(|_| "the query is too large".to_string())?;
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(&message);
        stream.write_all(&framed).await.map_err(|e| e.to_string())?;
        let mut head = [0u8; 2];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| e.to_string())?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(head))];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(body)
    };
    let body = timeout(ATTEMPT_TIMEOUT, exchange)
        .await
        .map_err(|_| "timed out over TCP".to_string())??;
    match wire::response(&body, id, name, qtype) {
        Ok(Some(Answer::Truncated)) => Err("a truncated answer over TCP".into()),
        Ok(Some(answer)) => Ok(answer),
        Ok(None) => Err("the TCP answer was to another question".into()),
        Err(e) => Err(e.0),
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_dns::{self, asked, records, reply};

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn record_types_have_their_zone_file_names() {
        for (name, code) in [("A", 1), ("AAAA", 28), ("SRV", 33), ("CAA", 257)] {
            assert_eq!(RecordType::from_name(name).unwrap().code(), code);
        }
        assert_eq!(RecordType::from_name("a"), None);
        assert_eq!(RecordType::from_name("ANY"), None);
    }

    #[tokio::test]
    async fn a_lookup_returns_the_records_asked_for() {
        let server = test_dns::hosts(ips(&["192.0.2.1", "2001:db8::1"])).await;
        let stub = StubResolver::new([server]);
        assert_eq!(
            stub.lookup("example.test", RecordType::A).await.unwrap(),
            [Record::Text("192.0.2.1".into())]
        );
        assert_eq!(
            stub.lookup("example.test", RecordType::Txt).await.unwrap(),
            []
        );
    }

    #[tokio::test]
    async fn both_families_are_asked_and_ipv6_comes_first() {
        let server = test_dns::hosts(ips(&["192.0.2.1", "2001:db8::1", "192.0.2.2"])).await;
        let stub = StubResolver::new([server]);
        assert_eq!(
            stub.addresses("example.test").await.unwrap(),
            ips(&["2001:db8::1", "192.0.2.1", "192.0.2.2"])
        );
    }

    #[tokio::test]
    async fn a_family_that_is_never_answered_does_not_hold_the_other_up() {
        for silent in [1, 28] {
            let all = ips(&["192.0.2.1", "2001:db8::1"]);
            let server = test_dns::serve(move |query| match asked(query) {
                kind if kind == silent => Vec::new(),
                kind => vec![reply(query, 0, &records(&all, kind))],
            })
            .await;
            let started = std::time::Instant::now();
            let found = StubResolver::new([server]).addresses("half.test").await;
            assert_eq!(found.unwrap().len(), 1);
            assert!(started.elapsed() < Duration::from_secs(1));
        }
    }

    #[tokio::test]
    async fn a_reply_with_another_id_or_question_is_ignored() {
        let server = test_dns::serve(|query| {
            let forged = |change: usize| {
                let mut query = query.to_vec();
                query[change] ^= 1;
                reply(&query, 0, &[(1, vec![203, 0, 113, 66])])
            };
            // Another id, another name, then the real answer.
            vec![
                forged(1),
                forged(13),
                reply(query, 0, &[(1, vec![192, 0, 2, 1])]),
            ]
        })
        .await;
        let found = StubResolver::new([server])
            .lookup("example.test", RecordType::A)
            .await;
        assert_eq!(found.unwrap(), [Record::Text("192.0.2.1".into())]);
    }

    #[tokio::test]
    async fn a_truncated_reply_is_asked_again_over_tcp() {
        // The same port on both transports, as a DNS server has.
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (n, from) = udp.recv_from(&mut buffer).await.unwrap();
            let cut = reply(&buffer[..n], 0x0200, &[]);
            udp.send_to(&cut, from).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = usize::from(stream.read_u16().await.unwrap());
            stream.read_exact(&mut buffer[..len]).await.unwrap();
            let whole = reply(&buffer[..len], 0, &[(1, vec![192, 0, 2, 9])]);
            let len = u16::try_from(whole.len()).unwrap();
            stream.write_u16(len).await.unwrap();
            stream.write_all(&whole).await.unwrap();
        });
        let found = StubResolver::new([address])
            .lookup("big.test", RecordType::A)
            .await;
        assert_eq!(found.unwrap(), [Record::Text("192.0.2.9".into())]);
    }

    #[tokio::test]
    async fn a_failing_server_passes_the_question_to_the_next() {
        let refusing = test_dns::serve(|query| vec![reply(query, 5, &[])]).await;
        let working = test_dns::hosts(ips(&["192.0.2.1"])).await;
        let found = StubResolver::new([refusing, working])
            .lookup("example.test", RecordType::A)
            .await;
        assert_eq!(found.unwrap().len(), 1);
        let error = StubResolver::new([refusing])
            .lookup("example.test", RecordType::A)
            .await
            .unwrap_err();
        assert_eq!((error.kind(), error.io_kind()), (ErrorKind::Resolve, None));
        assert!(error.to_string().contains("code 5"), "{error}");
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_says_so() {
        let server = test_dns::serve(|query| vec![reply(query, 3, &[])]).await;
        let stub = StubResolver::new([server]);
        for error in [
            stub.lookup("gone.test", RecordType::Mx).await.unwrap_err(),
            stub.addresses("gone.test").await.unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::Resolve, "{error}");
            assert_eq!(error.io_kind(), Some(io::ErrorKind::NotFound));
        }
    }

    #[tokio::test]
    async fn localhost_is_this_machine_without_asking() {
        // No servers: asking would fail.
        let stub = StubResolver::new([]);
        for host in ["localhost", "LOCALHOST.", "app.localhost"] {
            let found = stub.addresses(host).await.unwrap();
            assert!(found.iter().all(IpAddr::is_loopback), "{host}: {found:?}");
        }
        assert!(stub.addresses("notlocalhost").await.is_err());
    }
}
