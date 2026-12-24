//! Outbound HTTP proxies: which targets go through one, and the connection to
//! it.
//!
//! An `http:` target is *forwarded* (the client sends its request to the proxy
//! in absolute form, over [`ProxyServer::forward`]'s connection); anything else
//! is *tunnelled* with `CONNECT` ([`ProxyServer::tunnel`]), and the target's own
//! TLS, if any, runs inside the tunnel.
//!
//! Credentials come from the proxy URL's userinfo and leave this module only
//! as a `Proxy-Authorization` value. Nothing here formats them: a
//! [`ProxyServer`] displays as `scheme://host:port`.

use std::net::{IpAddr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::{Connector, Error, ErrorKind, Purpose};

/// A byte stream to a target or a proxy: TCP, TLS over TCP, or TLS inside a
/// tunnel inside TLS. Boxed so every combination is one type to the clients.
pub trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// A boxed [`Wire`].
pub type BoxWire = Box<dyn Wire>;

/// The most of a `CONNECT` response head read before the proxy is taken to be
/// misbehaving. A real one is a status line and a few headers.
const HEAD_LIMIT: usize = 16 * 1024;

/// One proxy server: where it is, whether it is spoken to over TLS, and the
/// `Proxy-Authorization` value its URL's credentials make.
#[derive(Clone)]
pub struct ProxyServer {
    tls: bool,
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl std::fmt::Debug for ProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProxyServer({self})")
    }
}

/// `scheme://host:port`, never the credentials.
impl std::fmt::Display for ProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.tls { "https" } else { "http" };
        if self.host.contains(':') {
            write!(f, "{scheme}://[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{scheme}://{}:{}", self.host, self.port)
        }
    }
}

impl ProxyServer {
    /// Reads a proxy URL: `http://` or `https://`, optional `user:pass@`
    /// (percent-encoded), a host, an optional port (the scheme's default
    /// otherwise). An international host name must be in its `xn--` form.
    ///
    /// # Errors
    /// [`ErrorKind::Proxy`]. The message never repeats the URL, which may hold
    /// a password.
    pub fn parse(text: &str) -> Result<ProxyServer, Error> {
        let bad = |message: &str| Error::new(ErrorKind::Proxy, message);
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| bad("not a proxy URL: it must be http:// or https:// and a host"))?;
        let tls = if scheme.eq_ignore_ascii_case("http") {
            false
        } else if scheme.eq_ignore_ascii_case("https") {
            true
        } else {
            return Err(bad(
                "this kind of proxy is not supported; it must be http:// or https://",
            ));
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '\\', '?', '#']) {
            return Err(bad(
                "a proxy URL is a scheme, a host and a port; it has no path",
            ));
        }
        // The last `@`: a password may hold one that was not encoded.
        let (userinfo, place) = match rest.rsplit_once('@') {
            Some((userinfo, place)) => (userinfo, place),
            None => ("", rest),
        };
        let (host, port) = host_and_port(place).map_err(bad)?;
        let authorization = if matches!(userinfo, "" | ":") {
            None
        } else {
            let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            let mut credentials = percent_decode(user);
            credentials.push(b':');
            credentials.extend(percent_decode(pass));
            if std::str::from_utf8(&credentials).is_err() {
                return Err(bad("the URL's credentials are not valid UTF-8"));
            }
            Some(format!("Basic {}", base64(&credentials)))
        };
        Ok(ProxyServer {
            tls,
            host,
            port: port.unwrap_or(if tls { 443 } else { 80 }),
            authorization,
        })
    }

    /// The `Proxy-Authorization` value, when the URL carried credentials.
    #[must_use]
    pub fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }

    /// A connection to the proxy, for forwarding requests to the `http:` target
    /// `host:port` in absolute form: TCP, and TLS when it is an `https://`
    /// proxy, verified against `tls`, which offers no ALPN (the proxy is spoken
    /// to over HTTP/1.1).
    ///
    /// A connection reused for another target needs
    /// [`Connector::check_through_proxy`] first.
    ///
    /// # Errors
    /// What [`Connector::connect`] fails with, and [`ErrorKind::Tls`].
    pub async fn forward(
        &self,
        connector: &Connector,
        tls: &TlsConnector,
        host: &str,
        port: u16,
    ) -> Result<BoxWire, Error> {
        connector.check_through_proxy(host, port)?;
        connector
            .within(&self.host, self.port, self.reach(connector, tls))
            .await
    }

    /// A tunnel through the proxy to `host:port`: a connection to the proxy,
    /// then `CONNECT`, answered with a 2xx. The returned stream is the bytes
    /// to and from the target; the caller runs the target's TLS over it.
    ///
    /// # Errors
    /// What [`forward`](Self::forward) fails with, and [`ErrorKind::Proxy`]
    /// when the proxy refuses, [`ErrorKind::Protocol`] or [`ErrorKind::Limit`]
    /// when its answer is not one.
    pub async fn tunnel(
        &self,
        connector: &Connector,
        tls: &TlsConnector,
        host: &str,
        port: u16,
    ) -> Result<BoxWire, Error> {
        let authority = authority(host, port)?;
        connector.check_through_proxy(host, port)?;
        connector
            .within(&self.host, self.port, async {
                let wire = self.reach(connector, tls).await?;
                self.ask_for_tunnel(wire, &authority).await
            })
            .await
    }

    async fn reach(&self, connector: &Connector, tls: &TlsConnector) -> Result<BoxWire, Error> {
        let tcp = connector
            .dial(&self.host, self.port, Purpose::Proxy)
            .await
            .map_err(|e| e.context(format_args!("the proxy {self}")))?;
        if !self.tls {
            return Ok(Box::new(tcp));
        }
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| Error::tls(format!("the proxy {self} is not a name TLS can verify")))?;
        let stream = tls
            .connect(name, tcp)
            .await
            .map_err(|e| Error::tls(format!("TLS to the proxy {self}: {e}")).with_io(e.kind()))?;
        Ok(Box::new(stream))
    }

    async fn ask_for_tunnel(&self, mut wire: BoxWire, authority: &str) -> Result<BoxWire, Error> {
        let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = &self.authorization {
            head.push_str("Proxy-Authorization: ");
            head.push_str(auth);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let io = |e: std::io::Error| {
            Error::new(ErrorKind::Connect, format!("the proxy {self}: {e}")).with_io(e.kind())
        };
        wire.write_all(head.as_bytes()).await.map_err(io)?;
        wire.flush().await.map_err(io)?;
        // Byte by byte, so nothing past the head is consumed: after a 2xx the
        // next byte is the target's, and the target's TLS reads it.
        let mut answer = AnswerHead::default();
        let mut byte = [0u8; 1];
        loop {
            if wire.read(&mut byte).await.map_err(io)? == 0 {
                return Err(Error::new(
                    ErrorKind::Proxy,
                    format!("the proxy {self} closed the connection on CONNECT"),
                ));
            }
            match answer.push(byte[0]) {
                Some(true) => break,
                Some(false) => {}
                None => {
                    return Err(Error::new(
                        ErrorKind::Limit,
                        format!(
                            "the proxy {self} sent no end to its CONNECT response within \
                             {HEAD_LIMIT} bytes"
                        ),
                    ));
                }
            }
        }
        let Some((status, reason)) = answer.status() else {
            return Err(Error::new(
                ErrorKind::Protocol,
                format!("the proxy {self} did not answer CONNECT with HTTP"),
            ));
        };
        if !(200..300).contains(&status) {
            let hint = match status {
                407 if self.authorization.is_none() => {
                    "; it wants credentials, given as http://user:pass@host:port"
                }
                407 => "; it refused the credentials given",
                _ => "",
            };
            return Err(Error::new(
                ErrorKind::Proxy,
                format!(
                    "the proxy {self} refused a tunnel to {authority}: {status} {reason}{hint}"
                ),
            ));
        }
        Ok(wire)
    }
}

/// The head of the proxy's answer to `CONNECT`, taken a byte at a time.
#[derive(Default)]
struct AnswerHead(Vec<u8>);

impl AnswerHead {
    /// Adds a byte. Whether the head is now whole; `None` once it is longer
    /// than [`HEAD_LIMIT`].
    fn push(&mut self, byte: u8) -> Option<bool> {
        if self.0.len() >= HEAD_LIMIT {
            return None;
        }
        self.0.push(byte);
        Some(self.0.ends_with(b"\r\n\r\n"))
    }

    /// The status and reason, `None` when this is not HTTP/1.
    fn status(&self) -> Option<(u16, String)> {
        let text = String::from_utf8_lossy(&self.0);
        let mut parts = text.lines().next()?.splitn(3, ' ');
        if !parts.next()?.starts_with("HTTP/1.") {
            return None;
        }
        let status = parts.next()?.parse().ok().filter(|&status| status != 0)?;
        Some((status, parts.next().unwrap_or_default().trim().to_string()))
    }
}

/// Reads `bytes` as a proxy's answer to `CONNECT`. True when it held a whole
/// head with a status.
#[cfg(fuzzing)]
pub fn fuzz(bytes: &[u8]) -> bool {
    let mut head = AnswerHead::default();
    for &byte in bytes {
        match head.push(byte) {
            Some(true) => return head.status().is_some(),
            Some(false) => {}
            None => return false,
        }
    }
    false
}

/// `host:port` as `CONNECT` names it. `host` goes into a request line, so
/// anything but an address or the characters of a name is refused.
fn authority(host: &str, port: u16) -> Result<String, Error> {
    if host.parse::<Ipv6Addr>().is_ok() {
        Ok(format!("[{host}]:{port}"))
    } else if is_name(host) {
        Ok(format!("{host}:{port}"))
    } else {
        Err(Error::new(
            ErrorKind::Resolve,
            format!("{host:?} is not a host name or an address"),
        ))
    }
}

/// Whether `host` has only the characters of a name or an IPv4 address.
fn is_name(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// A proxy URL's host, in lower case and without brackets, and its port.
fn host_and_port(place: &str) -> Result<(String, Option<u16>), &'static str> {
    let (host, port) = if let Some(rest) = place.strip_prefix('[') {
        let (host, port) = rest.split_once(']').ok_or("an unclosed [ in the URL")?;
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| "the URL's host is not an IPv6 address")?;
        if !port.is_empty() && !port.starts_with(':') {
            return Err("the URL has something after its host");
        }
        (ip.to_string(), port.strip_prefix(':').unwrap_or(port))
    } else {
        let (host, port) = place.split_once(':').unwrap_or((place, ""));
        if host.is_empty() {
            return Err("the URL has no host");
        }
        if !is_name(host) {
            return Err(
                "the URL's host is not a name or an address; an international name goes in its \
                 xn-- form",
            );
        }
        (host.to_ascii_lowercase(), port)
    };
    let port = match port {
        "" => None,
        digits if digits.bytes().all(|b| b.is_ascii_digit()) => {
            Some(digits.parse().map_err(|_| "the URL's port is over 65535")?)
        }
        _ => return Err("the URL's port is not a number"),
    };
    Ok((host, port))
}

/// Percent-decodes a URL userinfo part. A `%` without two hex digits stands for
/// itself.
fn percent_decode(text: &str) -> Vec<u8> {
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        if let [b'%', high, low, after @ ..] = rest
            && let (Some(high), Some(low)) = (digit(*high), digit(*low))
        {
            out.push(high << 4 | low);
            rest = after;
        } else {
            out.push(*first);
            rest = after;
        }
    }
    out
}

/// RFC 4648 §4, padded, for `Basic` credentials.
fn base64(bytes: &[u8]) -> String {
    let digit = |six: u32| {
        char::from(match (six & 63) as u8 {
            n @ 0..=25 => b'A' + n,
            n @ 26..=51 => b'a' + n - 26,
            n @ 52..=61 => b'0' + n - 52,
            62 => b'+',
            _ => b'/',
        })
    };
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = chunk
            .iter()
            .chain(&[0, 0])
            .take(3)
            .fold(0u32, |bits, &b| bits << 8 | u32::from(b));
        out.push(digit(bits >> 18));
        out.push(digit(bits >> 12));
        out.push(if chunk.len() > 1 {
            digit(bits >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { digit(bits) } else { '=' });
    }
    out
}

/// Which proxy a target goes through: a server per target scheme, and the
/// targets that go direct. Loopback always goes direct.
#[derive(Debug, Clone)]
pub struct Proxies {
    /// For `http:` and `ws:` targets.
    http: Option<ProxyServer>,
    /// For `https:` and `wss:` targets.
    https: Option<ProxyServer>,
    bypass: Vec<Exception>,
}

impl Proxies {
    /// Proxies for `http:`/`ws:` targets and for `https:`/`wss:` targets, except
    /// those `bypass` lists. Each of its strings holds entries separated by
    /// commas or whitespace: `*` for every target; a domain, which covers its
    /// subdomains (`example.com`, `.example.com`, `*.example.com`); an IP
    /// address; or a CIDR block. A domain or an address may name a `:port`.
    ///
    /// # Errors
    /// [`ErrorKind::Proxy`] for an entry that is none of these.
    pub fn new(
        http: Option<ProxyServer>,
        https: Option<ProxyServer>,
        bypass: &[&str],
    ) -> Result<Proxies, Error> {
        Ok(Proxies {
            http,
            https,
            bypass: parse_exceptions(bypass).map_err(|e| Error::new(ErrorKind::Proxy, e))?,
        })
    }

    /// The proxy a `scheme://host:port` target goes through, `None` for
    /// direct. `scheme` is the target's: `http`/`ws` or `https`/`wss`.
    #[must_use]
    pub fn for_target(&self, scheme: &str, host: &str, port: u16) -> Option<&ProxyServer> {
        let server = match scheme {
            "http" | "ws" => self.http.as_ref(),
            "https" | "wss" => self.https.as_ref(),
            _ => None,
        }?;
        let host = normalize(host);
        if is_loopback(&host) || self.bypass.iter().any(|e| e.matches(&host, port)) {
            return None;
        }
        Some(server)
    }
}

/// Lowercase, brackets and a trailing dot removed: the form exceptions are
/// compared in.
fn normalize(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Loopback always goes direct: a proxy cannot reach this machine's
/// `localhost`, and nothing means to send it there.
fn is_loopback(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// One entry of a bypass list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Exception {
    /// `*`: nothing is proxied.
    All,
    /// A domain and its subdomains.
    Domain { name: String, port: Option<u16> },
    /// One IP address.
    Ip { ip: IpAddr, port: Option<u16> },
    /// An address block.
    Block { network: IpAddr, prefix: u8 },
}

impl Exception {
    fn matches(&self, host: &str, target_port: u16) -> bool {
        let port_ok = |port: &Option<u16>| port.is_none_or(|p| p == target_port);
        match self {
            Exception::All => true,
            Exception::Domain { name, port } => {
                port_ok(port)
                    && (host == name
                        || host
                            .strip_suffix(name.as_str())
                            .is_some_and(|rest| rest.ends_with('.')))
            }
            Exception::Ip { ip, port } => port_ok(port) && host.parse::<IpAddr>() == Ok(*ip),
            Exception::Block { network, prefix } => host
                .parse::<IpAddr>()
                .is_ok_and(|ip| in_block(ip, *network, *prefix)),
        }
    }
}

/// Parses exception lists: comma- or whitespace-separated, each entry `*`, a
/// domain (`example.com`, `.example.com`, `*.example.com`), an IP, a CIDR
/// block, any but `*` and a block optionally with `:port`.
fn parse_exceptions(lists: &[&str]) -> Result<Vec<Exception>, String> {
    let mut out = Vec::new();
    for entry in lists
        .iter()
        .flat_map(|list| list.split(|c: char| c == ',' || c.is_whitespace()))
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        out.push(parse_exception(entry).map_err(|e| format!("{entry}: {e}"))?);
    }
    Ok(out)
}

fn parse_exception(entry: &str) -> Result<Exception, String> {
    if entry == "*" {
        return Ok(Exception::All);
    }
    if let Some((network, prefix)) = entry.split_once('/') {
        let network: IpAddr = network
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| "a block is an IP address and a prefix length".to_string())?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|&p| p <= max)
            .ok_or_else(|| format!("the prefix length must be 0 to {max}"))?;
        return Ok(Exception::Block { network, prefix });
    }
    // An unbracketed IPv6 address is all colons, so try it whole first.
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Ok(Exception::Ip { ip, port: None });
    }
    let (host, port) = split_port(entry)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Exception::Ip { ip, port });
    }
    let name = normalize(host.trim_start_matches("*.").trim_start_matches('.'));
    if name.is_empty() || name.contains(['*', '/', '@']) {
        return Err("not a domain, an IP address or a block".to_string());
    }
    Ok(Exception::Domain { name, port })
}

/// `host[:port]`, with `[v6]:port` bracketed.
fn split_port(entry: &str) -> Result<(&str, Option<u16>), String> {
    let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, port)) => (host, port.strip_prefix(':')),
            None => return Err("an unclosed [".to_string()),
        }
    } else {
        match entry.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (entry, None),
        }
    };
    let port = port
        .map(|p| {
            p.parse::<u16>()
                .map_err(|_| "the port is not a number".to_string())
        })
        .transpose()?;
    Ok((host, port))
}

fn in_block(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod test_proxy {
    //! A forward proxy on loopback for the clients' tests: `CONNECT` tunnels,
    //! anything else is forwarded to the host in its absolute-form target.
    //! Every request head it receives is recorded.

    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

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
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n",
                )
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
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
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
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::test_pki::Ca;

    fn proxies(url: &str, no_proxy: &[&str]) -> Proxies {
        let server = ProxyServer::parse(url).unwrap();
        Proxies::new(Some(server.clone()), Some(server), no_proxy).unwrap()
    }

    #[test]
    fn a_proxy_url_is_http_or_https_with_a_default_port() {
        let http = ProxyServer::parse("http://proxy.corp").unwrap();
        assert_eq!(http.to_string(), "http://proxy.corp:80");
        let https = ProxyServer::parse("https://proxy.corp").unwrap();
        assert_eq!(https.to_string(), "https://proxy.corp:443");
        let v6 = ProxyServer::parse("http://[::1]:3128").unwrap();
        assert_eq!(v6.to_string(), "http://[::1]:3128");
        for bad in [
            "socks5://p:1080",
            "proxy.corp:3128",
            "http://p:3128/path",
            "ftp://p",
            "",
            "http://",
            "http://:3128",
            "http://p:http",
            "http://p:65536",
            "http://p:+80",
            "http://p?q",
            "http://p#f",
            "http://[::1",
            "http://[::1]3128",
            "http://[p]:1",
            "http://::1:3128",
            "http://a b",
            "http://p\r\nX: y",
            "http://bücher.example",
        ] {
            assert!(ProxyServer::parse(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn credentials_become_basic_and_are_never_displayed() {
        let server = ProxyServer::parse("http://al%40ice:s3cr%3At@proxy.corp:3128").unwrap();
        // base64("al@ice:s3cr:t")
        assert_eq!(server.authorization(), Some("Basic YWxAaWNlOnMzY3I6dA=="));
        assert_eq!(server.to_string(), "http://proxy.corp:3128");
        assert!(!format!("{server:?}").contains("s3cr"));
        for bad in [
            "socks5://u:hunter2@p:1",
            "u:hunter2@p:1",
            "http://u:hunter2@p:x",
            "http://u:hunter2@p/x",
            "http://u:hunter2@[p",
            "http://u:hunter2%ff@p",
        ] {
            let error = ProxyServer::parse(bad).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Proxy);
            assert!(!format!("{error} {error:?}").contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn a_proxy_url_is_read_as_url_parsers_do() {
        for (text, shown, credentials) in [
            ("HTTP://Proxy.Corp:3128/", "http://proxy.corp:3128", None),
            ("http://p:", "http://p:80", None),
            ("https://[2001:DB8:0::1]", "https://[2001:db8::1]:443", None),
            ("http://@p", "http://p:80", None),
            ("http://u@p", "http://p:80", Some("u:")),
            ("http://:p@p", "http://p:80", Some(":p")),
            ("http://u:a@b@p", "http://p:80", Some("u:a@b")),
            ("http://u:100%@p", "http://p:80", Some("u:100%")),
            ("http://u:%zz%4@p", "http://p:80", Some("u:%zz%4")),
        ] {
            let server = ProxyServer::parse(text).unwrap();
            assert_eq!(server.to_string(), shown, "{text}");
            let expected = credentials.map(|c| format!("Basic {}", base64(c.as_bytes())));
            assert_eq!(server.authorization(), expected.as_deref(), "{text}");
        }
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

    #[test]
    fn exceptions_match_domains_ips_blocks_and_ports() {
        let p = proxies(
            "http://p:3128",
            &[
                "example.com,.corp.internal",
                "*.svc.local",
                "10.0.0.0/8 192.168.1.5",
                "api.test:8443",
                "fd00::/8",
            ],
        );
        let direct = |host: &str, port: u16| p.for_target("https", host, port).is_none();
        assert!(direct("example.com", 443));
        assert!(direct("www.EXAMPLE.com.", 443));
        assert!(!direct("notexample.com", 443));
        assert!(direct("corp.internal", 443));
        assert!(direct("db.corp.internal", 443));
        assert!(direct("x.svc.local", 443));
        assert!(direct("10.1.2.3", 443));
        assert!(!direct("11.1.2.3", 443));
        assert!(direct("192.168.1.5", 443));
        assert!(direct("api.test", 8443));
        assert!(!direct("api.test", 443));
        assert!(direct("[fd12::1]", 443));
        assert!(!direct("other.org", 443));
    }

    #[test]
    fn loopback_always_goes_direct() {
        let p = proxies("http://p:3128", &[]);
        for host in [
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "127.9.9.9",
            "[::1]",
        ] {
            assert!(
                p.for_target("http", host, 80).is_none(),
                "{host} was proxied"
            );
        }
        assert!(p.for_target("http", "example.org", 80).is_some());
    }

    #[test]
    fn a_bad_exception_is_refused_by_name() {
        let error = Proxies::new(None, None, &["10.0.0.0/40"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Proxy);
        assert!(error.to_string().contains("10.0.0.0/40"), "{error}");
        let error = Proxies::new(None, None, &["host:port"]).unwrap_err();
        assert!(error.to_string().contains("not a number"), "{error}");
    }

    #[test]
    fn each_target_scheme_has_its_own_proxy() {
        let server = |url| Some(ProxyServer::parse(url).unwrap());
        let both = Proxies::new(server("http://plain:1"), server("http://secure:2"), &[]).unwrap();
        let through = |proxies: &Proxies, scheme: &str| {
            proxies
                .for_target(scheme, "a.org", 80)
                .map(ToString::to_string)
        };
        for (scheme, proxy) in [
            ("http", Some("http://plain:1")),
            ("ws", Some("http://plain:1")),
            ("https", Some("http://secure:2")),
            ("wss", Some("http://secure:2")),
            ("ftp", None),
        ] {
            assert_eq!(through(&both, scheme).as_deref(), proxy, "{scheme}");
        }
        let one = Proxies::new(None, server("http://secure:2"), &[]).unwrap();
        assert_eq!(through(&one, "http"), None);
        let off = Proxies::new(server("http://p:1"), None, &["*"]).unwrap();
        assert_eq!(through(&off, "http"), None);
    }

    fn system() -> Connector {
        Connector::new(crate::Resolver::System)
    }

    fn plain_tls() -> TlsConnector {
        trusting(&crate::TrustStore::bundled())
    }

    fn trusting(store: &crate::TrustStore) -> TlsConnector {
        let config = store.client_config(crate::TlsProfile::Default, &[]);
        TlsConnector::from(Arc::new(config.unwrap()))
    }

    #[tokio::test]
    async fn a_tunnel_carries_bytes_to_the_target() {
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let target_port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let proxy = test_proxy::start(test_proxy::Mode::Auth("Basic dTpw")).await;
        let server = ProxyServer::parse(&format!("http://u:p@127.0.0.1:{}", proxy.port)).unwrap();
        let mut wire = server
            .tunnel(&system(), &plain_tls(), "127.0.0.1", target_port)
            .await
            .unwrap();
        wire.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        wire.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        let heads = proxy.heads();
        assert!(heads[0].starts_with(&format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n")));
        assert!(heads[0].contains("Proxy-Authorization: Basic dTpw\r\n"));
    }

    #[tokio::test]
    async fn a_refused_tunnel_is_a_proxy_error() {
        let proxy = test_proxy::start(test_proxy::Mode::Refuse).await;
        let server = ProxyServer::parse(&format!("http://127.0.0.1:{}", proxy.port)).unwrap();
        let Err(error) = server
            .tunnel(&system(), &plain_tls(), "example.org", 443)
            .await
        else {
            panic!("a refused tunnel succeeded");
        };
        assert_eq!(error.kind(), ErrorKind::Proxy);
        assert!(error.to_string().contains("403 Forbidden"), "{}", error);
    }

    #[tokio::test]
    async fn a_407_says_the_proxy_wants_credentials() {
        let proxy = test_proxy::start(test_proxy::Mode::Auth("Basic x")).await;
        let server = ProxyServer::parse(&format!("http://127.0.0.1:{}", proxy.port)).unwrap();
        let Err(error) = server
            .tunnel(&system(), &plain_tls(), "example.org", 443)
            .await
        else {
            panic!("an unauthenticated tunnel succeeded");
        };
        assert_eq!(error.kind(), ErrorKind::Proxy);
        assert!(error.to_string().contains("wants credentials"), "{}", error);
    }

    #[tokio::test]
    async fn an_unreachable_proxy_is_named_without_its_credentials() {
        // Bound but never listening, and held for the test, so no test running
        // beside this one can be handed the port (a port bound and dropped can
        // be, and then this "unreachable" proxy is somebody else's test proxy).
        // What the connect gets is the OS's answer: Linux refuses it, and the
        // macOS runner reports a timeout. Either is a proxy that cannot be
        // reached, which is what this test is about.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();
        let server = ProxyServer::parse(&format!("http://u:hunter2@127.0.0.1:{port}")).unwrap();
        let Err(error) = server
            .tunnel(&system(), &plain_tls(), "example.org", 443)
            .await
        else {
            panic!("an unreachable proxy tunnelled");
        };
        assert!(
            matches!(
                error.io_kind(),
                Some(std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut)
            ),
            "{:?}: {}",
            error.io_kind(),
            error
        );
        assert!(
            error.to_string().contains(&format!("127.0.0.1:{port}")),
            "{}",
            error
        );
        assert!(!error.to_string().contains("hunter2"), "{}", error);
    }

    /// A target that echoes one message of four bytes.
    async fn echo() -> u16 {
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        port
    }

    #[tokio::test]
    async fn an_https_proxy_is_verified_and_tunnels() {
        let ca = Ca::new("Proxy CA");
        let target = echo().await;
        let proxy = test_proxy::start_tls(test_proxy::Mode::Open, ca.leaf(&["localhost"])).await;
        let server = ProxyServer::parse(&format!("https://localhost:{}", proxy.port)).unwrap();
        let mut wire = server
            .tunnel(&system(), &trusting(&ca.trust()), "127.0.0.1", target)
            .await
            .unwrap();
        wire.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        wire.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        // The same proxy, not trusted.
        let refused = server
            .tunnel(&system(), &plain_tls(), "127.0.0.1", target)
            .await;
        assert_eq!(refused.err().unwrap().kind(), ErrorKind::Tls);
    }

    #[tokio::test]
    async fn a_forwarded_request_goes_to_the_proxy_itself() {
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        });
        let proxy = test_proxy::start(test_proxy::Mode::Open).await;
        let server = ProxyServer::parse(&format!("http://127.0.0.1:{}", proxy.port)).unwrap();
        let mut wire = server
            .forward(&system(), &plain_tls(), "site.test", port)
            .await
            .unwrap();
        let head = format!("GET http://site.test:{port}/ HTTP/1.1\r\nHost: site.test\r\n\r\n");
        wire.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0u8; 12];
        wire.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 204");
        assert_eq!(proxy.heads(), [head]);
    }

    #[tokio::test]
    async fn the_check_is_told_of_the_proxy_and_of_a_target_address() {
        let target = echo().await;
        let proxy = test_proxy::start(test_proxy::Mode::Open).await;
        let server = ProxyServer::parse(&format!("http://127.0.0.1:{}", proxy.port)).unwrap();
        for forbidden in [Purpose::Proxy, Purpose::ThroughProxy] {
            let connector = system().with_check(move |attempt| attempt.purpose != forbidden);
            let tls = plain_tls();
            for error in [
                server
                    .tunnel(&connector, &tls, "127.0.0.1", target)
                    .await
                    .err(),
                server
                    .forward(&connector, &tls, "127.0.0.1", target)
                    .await
                    .err(),
            ] {
                let error = error.expect("a forbidden address was connected to");
                assert_eq!(error.kind(), ErrorKind::Denied, "{error}");
            }
        }
        assert!(proxy.heads().is_empty(), "the proxy was asked");
        // A target given by name is the proxy's to resolve.
        let by_name = system().with_check(|attempt| attempt.purpose == Purpose::Proxy);
        server
            .tunnel(&by_name, &plain_tls(), "site.test", target)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_host_cannot_add_to_the_connect_request() {
        let server = ProxyServer::parse("http://127.0.0.1:1").unwrap();
        for host in ["a\r\nX: y", "a b", "", "a/b", "a@b", "a:1", "[::1]"] {
            let refused = server.tunnel(&system(), &plain_tls(), host, 443).await;
            assert_eq!(
                refused.err().unwrap().kind(),
                ErrorKind::Resolve,
                "{host:?}"
            );
        }
        assert_eq!(authority("::1", 443).unwrap(), "[::1]:443");
    }

    /// A tunnel through a proxy that answers `CONNECT` with `answer`.
    async fn answered(answer: Vec<u8>) -> Result<BoxWire, Error> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // The whole request, so that closing does not reset the answer.
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            let _ = s.write_all(&answer).await;
        });
        ProxyServer::parse(&format!("http://127.0.0.1:{port}"))
            .unwrap()
            .tunnel(&system(), &plain_tls(), "example.org", 443)
            .await
    }

    #[tokio::test]
    async fn an_answer_that_is_not_one_has_its_kind() {
        for (answer, kind) in [
            (b"SSH-2.0-OpenSSH_9.9\r\n\r\n".to_vec(), ErrorKind::Protocol),
            (b"HTTP/1.1 ok\r\n\r\n".to_vec(), ErrorKind::Protocol),
            (b"HTTP/1.1 200 OK\r\n".to_vec(), ErrorKind::Proxy),
            (vec![b'a'; HEAD_LIMIT + 1], ErrorKind::Limit),
        ] {
            let error = answered(answer).await.err().unwrap();
            assert_eq!(error.kind(), kind, "{error}");
        }
    }

    #[tokio::test]
    async fn the_targets_first_bytes_are_left_in_the_tunnel() {
        let mut wire = answered(b"HTTP/1.1 200 OK\r\nVia: p\r\n\r\nhello".to_vec())
            .await
            .unwrap();
        let mut first = String::new();
        wire.read_to_string(&mut first).await.unwrap();
        assert_eq!(first, "hello");
    }

    #[tokio::test]
    async fn a_silent_proxy_meets_the_deadline() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let error = ProxyServer::parse(&format!("http://127.0.0.1:{port}"))
            .unwrap()
            .tunnel(
                &system().with_timeout(Duration::from_millis(50)),
                &plain_tls(),
                "example.org",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.io_kind(),
            Some(std::io::ErrorKind::TimedOut),
            "{error}"
        );
    }
}
