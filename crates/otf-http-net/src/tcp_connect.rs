//! Opening TCP connections: name resolution, the caller's connect check, Happy
//! Eyeballs, and the socket options every connection gets.
//!
//! Every resolved address is checked before any is tried. Then (RFC 8305) the
//! addresses are tried alternating between IPv6 and IPv4, each starting
//! [`ATTEMPT_DELAY`] after the one before, or at once when an attempt fails. The
//! first to connect wins and the others are closed, so neither a broken IPv6
//! route nor one dead address holds a connection up for long.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream};

use crate::dns::StubResolver;
use crate::{Error, ErrorKind};

/// How long one attempt has before the next starts beside it. RFC 8305 §5
/// recommends 250 ms and allows more.
const ATTEMPT_DELAY: Duration = Duration::from_millis(300);

/// How names become addresses. An IP address needs neither.
#[derive(Debug, Clone)]
pub enum Resolver {
    /// The operating system's resolver (`getaddrinfo`), with the hosts file and
    /// whatever else the system is configured to use.
    System,
    /// The project's own, which asks DNS servers directly and reads no file.
    Stub(StubResolver),
}

impl Resolver {
    /// The addresses of `host`, each once, in the order the resolver prefers.
    /// Never empty.
    async fn addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![canonical(SocketAddr::new(ip, port))]);
        }
        let found: Vec<SocketAddr> = match self {
            Resolver::System => tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| {
                    Error::new(ErrorKind::Resolve, format!("cannot resolve {host}: {e}"))
                        .with_io(e.kind())
                })?
                .collect(),
            Resolver::Stub(stub) => stub
                .addresses(host)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        };
        let mut addresses = Vec::with_capacity(found.len());
        for address in found.into_iter().map(canonical) {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if addresses.is_empty() {
            return Err(Error::new(
                ErrorKind::Resolve,
                format!("{host} has no addresses"),
            ));
        }
        Ok(addresses)
    }
}

/// An IPv4 address in its IPv6-mapped form (`::ffff:10.0.0.1`) as the IPv4
/// address a connection to it reaches, so that no check on ranges misses it.
fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => address,
        },
        SocketAddr::V4(_) => address,
    }
}

/// What a connection the check is asked about is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Purpose {
    /// The target itself.
    Target,
    /// The proxy the caller configured, on the way to a target.
    Proxy,
    /// A target given as an IP address, which a proxy will connect to for us. A
    /// target given by name is not asked about here: the proxy resolves it, and
    /// this machine never sees the address.
    ThroughProxy,
}

/// One address about to be connected to.
#[derive(Debug, Clone, Copy)]
pub struct Attempt<'a> {
    /// The host as the caller gave it: a name, or an address.
    pub host: &'a str,
    /// The address it resolved to. An IPv4-mapped IPv6 address is given as the
    /// IPv4 address it is.
    pub address: SocketAddr,
    /// What the connection is for.
    pub purpose: Purpose,
}

type Check = Arc<dyn Fn(&Attempt<'_>) -> bool + Send + Sync>;

/// Opens TCP connections: a resolver, the caller's check, and the deadlines.
/// Cheap to clone.
#[derive(Clone)]
pub struct Connector {
    resolver: Resolver,
    check: Option<Check>,
    timeout: Duration,
    keepalive: Duration,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector")
            .field("resolver", &self.resolver)
            .field("check", &self.check.is_some())
            .field("timeout", &self.timeout)
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

impl Connector {
    /// A connector resolving names through `resolver`, with no check, a 30 s
    /// deadline and 60 s keepalive.
    #[must_use]
    pub fn new(resolver: Resolver) -> Self {
        Connector {
            resolver,
            check: None,
            timeout: Duration::from_secs(30),
            keepalive: Duration::from_secs(60),
        }
    }

    /// Asks `check` about every address a host resolves to, before any of them
    /// is tried. One `false` refuses the whole connection, whatever it said of
    /// the others: a name that reaches both an allowed and a forbidden address
    /// is not to be trusted with either.
    #[must_use]
    pub fn with_check(
        mut self,
        check: impl Fn(&Attempt<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.check = Some(Arc::new(check));
        self
    }

    /// How long a connection may take, from resolving the name to the last
    /// address; for a tunnel, to the proxy's answer.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How long a connection is idle before it is probed, so that a peer that
    /// vanished without a word is noticed.
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Duration) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// Connects to `host`, a name or an IP address (IPv6 without brackets), at
    /// `port`.
    ///
    /// # Errors
    /// [`ErrorKind::Resolve`], [`ErrorKind::Denied`] or [`ErrorKind::Connect`].
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        self.within(host, port, self.dial(host, port, Purpose::Target))
            .await
    }

    /// `work`, held to this connector's deadline.
    pub(crate) async fn within<T>(
        &self,
        host: &str,
        port: u16,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::time::timeout(self.timeout, work)
            .await
            .unwrap_or_else(|_| {
                Err(Error::new(
                    ErrorKind::Connect,
                    format!(
                        "connecting to {host} port {port} took longer than {:?}",
                        self.timeout
                    ),
                )
                .with_io(io::ErrorKind::TimedOut))
            })
    }

    /// Resolves, checks and connects, with no deadline of its own.
    pub(crate) async fn dial(
        &self,
        host: &str,
        port: u16,
        purpose: Purpose,
    ) -> Result<TcpStream, Error> {
        let addresses = self.resolver.addresses(host, port).await?;
        for &address in &addresses {
            self.allow(host, address, purpose)?;
        }
        let stream = race(addresses, open).await.map_err(|failed| {
            let (address, e) = failed;
            Error::new(
                ErrorKind::Connect,
                format!("cannot connect to {host} ({address}): {e}"),
            )
            .with_io(e.kind())
        })?;
        // Set explicitly: a request written in pieces would otherwise wait on
        // the peer's delayed ACK (Nagle's algorithm).
        let _ = stream.set_nodelay(true);
        let _ = socket2::SockRef::from(&stream)
            .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(self.keepalive));
        Ok(stream)
    }

    /// Asks the check about a target a proxy will connect to, when `host` is an
    /// address and not a name. [`ProxyServer`](crate::ProxyServer) does this for
    /// the target it is given; a connection reused for forwarding to another
    /// target needs it for that one.
    ///
    /// # Errors
    /// [`ErrorKind::Denied`].
    pub fn check_through_proxy(&self, host: &str, port: u16) -> Result<(), Error> {
        match host.parse::<IpAddr>() {
            Ok(ip) => self.allow(
                host,
                canonical(SocketAddr::new(ip, port)),
                Purpose::ThroughProxy,
            ),
            Err(_) => Ok(()),
        }
    }

    fn allow(&self, host: &str, address: SocketAddr, purpose: Purpose) -> Result<(), Error> {
        let attempt = Attempt {
            host,
            address,
            purpose,
        };
        if self.check.as_ref().is_none_or(|check| check(&attempt)) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::Denied,
                format!("connecting to {host} ({address}) is not allowed"),
            ))
        }
    }
}

/// `addresses` alternating between the families, starting with the first one's,
/// and otherwise in their order (RFC 8305 §4).
fn alternate(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_is_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let count = addresses.len();
    let (first, second): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|a| a.is_ipv6() == first_is_v6);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        out.extend(first.next());
        out.extend(second.next());
    }
    out
}

async fn open(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = if address.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }?;
    socket.connect(address).await
}

/// Tries `addresses`, [alternating](alternate) between the families, starting each [`ATTEMPT_DELAY`] after the one
/// before, or at once when one fails. The first to succeed wins; the rest are
/// dropped, which closes them. When all fail, the first failure is returned, with
/// its address.
async fn race<T, E, A>(
    addresses: Vec<SocketAddr>,
    attempt: impl Fn(SocketAddr) -> A,
) -> Result<T, (SocketAddr, E)>
where
    A: Future<Output = Result<T, E>>,
    E: From<io::Error>,
{
    let mut waiting = alternate(addresses).into_iter();
    let mut running: Vec<(SocketAddr, Pin<Box<A>>)> = Vec::new();
    let mut failed = None;
    loop {
        if let Some(address) = waiting.next() {
            running.push((address, Box::pin(attempt(address))));
        } else if running.is_empty() {
            return Err(failed.unwrap_or_else(|| {
                let none = SocketAddr::from(([0, 0, 0, 0], 0));
                (none, io::Error::other("no address to connect to").into())
            }));
        }
        let ended = first_to_end(&mut running);
        let ended = if waiting.len() > 0 {
            tokio::time::timeout(ATTEMPT_DELAY, ended).await.ok()
        } else {
            Some(ended.await)
        };
        match ended {
            Some((_, Ok(connected))) => return Ok(connected),
            Some((address, Err(e))) => {
                failed.get_or_insert((address, e));
            }
            None => {}
        }
    }
}

/// The first of `running` to end, taken out of it.
async fn first_to_end<A: Future>(
    running: &mut Vec<(SocketAddr, Pin<Box<A>>)>,
) -> (SocketAddr, A::Output) {
    std::future::poll_fn(|cx| {
        let mut ended = None;
        for (i, (address, attempt)) in running.iter_mut().enumerate() {
            if let Poll::Ready(output) = attempt.as_mut().poll(cx) {
                ended = Some((i, *address, output));
                break;
            }
        }
        match ended {
            Some((i, address, output)) => {
                drop(running.remove(i));
                Poll::Ready((address, output))
            }
            None => Poll::Pending,
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::sync::Mutex;

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::Instant;

    use super::*;
    use crate::test_dns;

    fn system() -> Connector {
        Connector::new(Resolver::System)
    }

    async fn listen() -> (TcpListener, u16) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    fn addresses(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    // ---- connecting -------------------------------------------------------

    #[tokio::test]
    async fn a_literal_address_connects_without_resolving() {
        let (_listener, port) = listen().await;
        let stream = system().connect("127.0.0.1", port).await.unwrap();
        assert!(stream.nodelay().unwrap(), "Nagle must be off");
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap(), "keepalive must be on");
    }

    #[tokio::test]
    async fn localhost_resolves_through_the_system_resolver() {
        // `localhost` comes from the hosts file, which only the system
        // resolver reads.
        let (_listener, port) = listen().await;
        system().connect("localhost", port).await.unwrap();
    }

    #[tokio::test]
    async fn failures_carry_their_kinds() {
        let refused = system().connect("127.0.0.1", 1).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Connect, "{refused}");
        assert_eq!(refused.io_kind(), Some(io::ErrorKind::ConnectionRefused));
        assert!(refused.to_string().contains("127.0.0.1:1"), "{refused}");
        let unknown = system()
            .connect("no-such-host.invalid", 80)
            .await
            .unwrap_err();
        assert_eq!(unknown.kind(), ErrorKind::Resolve, "{unknown}");
    }

    #[tokio::test]
    async fn a_connection_has_a_deadline() {
        // A name server that never answers holds the resolver up for longer.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub = StubResolver::new([silent.local_addr().unwrap()]);
        let started = std::time::Instant::now();
        let error = Connector::new(Resolver::Stub(stub))
            .with_timeout(Duration::from_millis(50))
            .connect("slow.test", 80)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Connect, "{error}");
        assert_eq!(error.io_kind(), Some(io::ErrorKind::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // ---- the race ---------------------------------------------------------

    /// What an address does in a scripted race, and after how long.
    #[derive(Clone, Copy)]
    enum Act {
        Connect(u64),
        Fail(u64),
        Hang,
    }

    /// Runs a race over `script` on the paused clock. Returns the winner (or
    /// the address of the reported failure) and when each attempt started, in
    /// milliseconds.
    async fn scripted(
        script: &[(&str, Act)],
    ) -> (Result<SocketAddr, SocketAddr>, Vec<(SocketAddr, u128)>) {
        let begin = Instant::now();
        let started = RefCell::new(Vec::new());
        let acts: Vec<(SocketAddr, Act)> = script
            .iter()
            .map(|(address, act)| (address.parse().unwrap(), *act))
            .collect();
        let outcome = race(acts.iter().map(|(a, _)| *a).collect(), |address| {
            started
                .borrow_mut()
                .push((address, begin.elapsed().as_millis()));
            let act = acts.iter().find(|(a, _)| *a == address).unwrap().1;
            async move {
                let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
                match act {
                    Act::Connect(ms) => {
                        wait(ms).await;
                        Ok(address)
                    }
                    Act::Fail(ms) => {
                        wait(ms).await;
                        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                    }
                    Act::Hang => std::future::pending().await,
                }
            }
        })
        .await;
        (
            outcome.map_err(|(address, _)| address),
            started.into_inner(),
        )
    }

    fn at(list: &[(&str, u128)]) -> Vec<(SocketAddr, u128)> {
        list.iter()
            .map(|(address, ms)| (address.parse().unwrap(), *ms))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_first_address_does_not_hold_up_the_next() {
        // The same family twice: the next address of a family does not wait for
        // the one before it to give up.
        let (won, started) = scripted(&[
            ("192.0.2.1:80", Act::Hang),
            ("192.0.2.2:80", Act::Hang),
            ("192.0.2.3:80", Act::Connect(10)),
        ])
        .await;
        assert_eq!(won, Ok("192.0.2.3:80".parse().unwrap()));
        assert_eq!(
            started,
            at(&[
                ("192.0.2.1:80", 0),
                ("192.0.2.2:80", 300),
                ("192.0.2.3:80", 600)
            ])
        );
    }

    #[tokio::test]
    async fn a_dead_first_family_falls_back_after_the_delay() {
        // A blackholed IPv6 documentation address first, then the live one.
        let (_listener, port) = listen().await;
        let dead: SocketAddr = format!("[2001:db8::1]:{port}").parse().unwrap();
        let live: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let started = std::time::Instant::now();
        let stream = race(vec![dead, live], open).await.unwrap();
        assert!(stream.peer_addr().unwrap().is_ipv4());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn addresses_alternate_between_families() {
        let mixed = addresses(&[
            "[2001:db8::1]:80",
            "[2001:db8::2]:80",
            "[2001:db8::3]:80",
            "192.0.2.1:80",
            "192.0.2.2:80",
        ]);
        assert_eq!(
            alternate(mixed),
            addresses(&[
                "[2001:db8::1]:80",
                "192.0.2.1:80",
                "[2001:db8::2]:80",
                "192.0.2.2:80",
                "[2001:db8::3]:80",
            ])
        );
        // The resolver's first choice stays first, and one family stays as it is.
        let v4_first = addresses(&["192.0.2.1:80", "192.0.2.2:80", "[2001:db8::1]:80"]);
        assert_eq!(
            alternate(v4_first),
            addresses(&["192.0.2.1:80", "[2001:db8::1]:80", "192.0.2.2:80"])
        );
        let one_family = addresses(&["192.0.2.1:80", "192.0.2.2:80"]);
        assert_eq!(alternate(one_family.clone()), one_family);
        assert!(alternate(Vec::new()).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_alternate_between_families() {
        let (won, started) = scripted(&[
            ("[2001:db8::1]:80", Act::Hang),
            ("[2001:db8::2]:80", Act::Hang),
            ("192.0.2.1:80", Act::Hang),
            ("192.0.2.2:80", Act::Connect(10)),
        ])
        .await;
        assert_eq!(won, Ok("192.0.2.2:80".parse().unwrap()));
        assert_eq!(
            started,
            at(&[
                ("[2001:db8::1]:80", 0),
                ("192.0.2.1:80", 300),
                ("[2001:db8::2]:80", 600),
                ("192.0.2.2:80", 900)
            ])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_attempt_at_once() {
        let (won, started) = scripted(&[
            ("192.0.2.1:80", Act::Fail(20)),
            ("192.0.2.2:80", Act::Fail(5)),
            ("192.0.2.3:80", Act::Connect(10)),
        ])
        .await;
        assert_eq!(won, Ok("192.0.2.3:80".parse().unwrap()));
        assert_eq!(
            started,
            at(&[
                ("192.0.2.1:80", 0),
                ("192.0.2.2:80", 20),
                ("192.0.2.3:80", 25)
            ])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_earlier_attempt_may_still_win_and_all_failing_reports_the_first() {
        let (won, _) = scripted(&[
            ("192.0.2.1:80", Act::Connect(400)),
            ("192.0.2.2:80", Act::Hang),
        ])
        .await;
        assert_eq!(won, Ok("192.0.2.1:80".parse().unwrap()));
        let (failed, _) = scripted(&[
            ("192.0.2.1:80", Act::Fail(400)),
            ("192.0.2.2:80", Act::Fail(1)),
        ])
        .await;
        assert_eq!(failed, Err("192.0.2.2:80".parse().unwrap()));
    }

    #[tokio::test]
    async fn losing_attempts_are_closed() {
        // The first attempt connects to a real listener but is not ready to
        // win; the second wins. The first's socket must then close.
        let (loser, loser_port) = listen().await;
        let (_winner, winner_port) = listen().await;
        let slow = SocketAddr::from(([127, 0, 0, 1], loser_port));
        let quick = SocketAddr::from(([127, 0, 0, 1], winner_port));
        let connected = Cell::new(false);
        let won = race(vec![slow, quick], |address| {
            let connected = &connected;
            async move {
                let stream = open(address).await?;
                if address == slow {
                    connected.set(true);
                    std::future::pending::<()>().await;
                }
                Ok::<_, io::Error>(stream)
            }
        })
        .await
        .unwrap();
        assert_eq!(won.peer_addr().unwrap(), quick);
        assert!(connected.get(), "the losing attempt never connected");
        let (mut socket, _) = loser.accept().await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut [0u8; 1]))
            .await
            .expect("the losing connection was left open");
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    // ---- the connect check ------------------------------------------------

    #[tokio::test]
    async fn a_name_with_an_allowed_and_a_forbidden_address_is_refused() {
        for forbidden_first in [false, true] {
            let (listener, port) = listen().await;
            let mut answer = vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
            if forbidden_first {
                answer.reverse();
            }
            let stub = StubResolver::new([test_dns::hosts(answer).await]);
            let allow_one = |attempt: &Attempt<'_>| {
                attempt.address.ip() == "127.0.0.1".parse::<IpAddr>().unwrap()
            };
            let error = Connector::new(Resolver::Stub(stub.clone()))
                .with_check(allow_one)
                .connect("both.test", port)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
            assert!(error.to_string().contains("127.0.0.2"), "{error}");
            // Not even the allowed address was tried.
            let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept());
            assert!(accepted.await.is_err(), "a connection was made");
            // The same name connects when both are allowed.
            Connector::new(Resolver::Stub(stub))
                .with_check(|_| true)
                .connect("both.test", port)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn every_address_is_checked_before_any_is_tried() {
        // The first address is live. Were it tried before the last is checked,
        // the listener would have a connection by then.
        let (listener, port) = listen().await;
        let listener = listener.into_std().unwrap();
        let answer = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "::1"];
        let stub = StubResolver::new([test_dns::hosts(
            answer.iter().map(|ip| ip.parse().unwrap()).collect(),
        )
        .await]);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        Connector::new(Resolver::Stub(stub))
            .with_check(move |attempt| {
                assert!(listener.accept().is_err(), "tried before it was checked");
                assert_eq!(
                    (attempt.host, attempt.purpose),
                    ("many.test", Purpose::Target)
                );
                seen.lock().unwrap().push(attempt.address.ip().to_string());
                true
            })
            .connect("many.test", port)
            .await
            .unwrap();
        let mut asked = asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(asked, ["127.0.0.1", "127.0.0.2", "127.0.0.3", "::1"]);
    }

    #[tokio::test]
    async fn a_mapped_ipv4_address_is_checked_as_ipv4() {
        for host in ["::ffff:127.0.0.1", "127.0.0.1"] {
            let error = system()
                .with_check(|attempt| !attempt.address.ip().is_loopback())
                .connect(host, 1)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Denied, "{host}: {error}");
        }
        // And in an answer.
        let stub =
            StubResolver::new([test_dns::hosts(vec!["::ffff:127.0.0.1".parse().unwrap()]).await]);
        let error = Connector::new(Resolver::Stub(stub))
            .with_check(|attempt| !attempt.address.ip().is_loopback())
            .connect("mapped.test", 1)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
    }
}
