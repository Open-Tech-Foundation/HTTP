//! One connection to an origin: direct, through a tunnel, or to a proxy that
//! forwards, with the target's TLS on top when it has any.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use otf_http_net::rustls::ClientConfig;
use otf_http_net::rustls::pki_types::ServerName;
use otf_http_net::tokio_rustls::TlsConnector;
use otf_http_net::{BoxWire, Connector, Proxies, ProxyServer, TlsFacts, tls_facts};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::target::Origin;
use crate::{Error, ErrorKind};

/// `config`, offering `alpn` and nothing else.
pub(crate) fn connector(mut config: ClientConfig, alpn: &[&str]) -> TlsConnector {
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    TlsConnector::from(Arc::new(config))
}

/// How connections are made: resolving, TCP, the proxy and TLS, all within one
/// deadline.
#[derive(Clone)]
pub(crate) struct Dialer {
    pub(crate) connector: Connector,
    /// The targets' TLS, offering HTTP/2 and HTTP/1.1.
    pub(crate) tls: TlsConnector,
    /// The same with no ALPN: a WebSocket's upgrade is HTTP/1.1.
    pub(crate) websocket_tls: TlsConnector,
    pub(crate) proxies: Option<Arc<(Proxies, TlsConnector)>>,
    pub(crate) timeout: Duration,
}

impl Dialer {
    /// The proxy a request to `origin` is forwarded through: `http:` only,
    /// since anything else is tunnelled.
    pub(crate) fn forwarding(&self, origin: &Origin) -> Option<&ProxyServer> {
        let (proxies, _) = self.proxies.as_deref()?;
        if origin.secure {
            return None;
        }
        proxies.for_target("http", &origin.host, origin.port)
    }

    /// A connection for requests to `origin`.
    pub(crate) async fn connect(&self, origin: &Origin) -> Result<Conn, Error> {
        self.within(origin, async {
            if let Some(server) = self.forwarding(origin)
                && let Some(proxies) = self.proxies.as_deref()
            {
                // The request goes to the proxy in absolute form.
                let wire = server
                    .forward(&self.connector, &proxies.1, &origin.host, origin.port)
                    .await?;
                return Ok(Conn::boxed(wire, None));
            }
            self.reach(origin, &self.tls, "http").await
        })
        .await
    }

    /// A connection for a WebSocket to `origin`: a proxy is always asked for a
    /// tunnel, since an upgrade through a forwarding one is not reliable.
    pub(crate) async fn connect_websocket(&self, origin: &Origin) -> Result<Conn, Error> {
        self.within(origin, self.reach(origin, &self.websocket_tls, "ws"))
            .await
    }

    async fn within(
        &self,
        origin: &Origin,
        work: impl Future<Output = Result<Conn, Error>>,
    ) -> Result<Conn, Error> {
        tokio::time::timeout(self.timeout, work)
            .await
            .unwrap_or_else(|_| {
                Err(Error::new(
                    ErrorKind::Connect,
                    format!(
                        "no connection to {} port {} within {:?}",
                        origin.host, origin.port, self.timeout
                    ),
                )
                .with_io(std::io::ErrorKind::TimedOut))
            })
    }

    /// Directly or through a tunnel, with `tls` when the origin is secure.
    /// `scheme` is `http` or `ws`, as the proxies are asked about it.
    async fn reach(
        &self,
        origin: &Origin,
        tls: &TlsConnector,
        scheme: &str,
    ) -> Result<Conn, Error> {
        let Origin { secure, host, port } = origin;
        let secured = format!("{scheme}s");
        let scheme = if *secure { secured.as_str() } else { scheme };
        let tunnel = self
            .proxies
            .as_deref()
            .and_then(|(proxies, tls)| Some((proxies.for_target(scheme, host, *port)?, tls)));
        let Some((server, proxy_tls)) = tunnel else {
            let tcp = self.connector.connect(host, *port).await?;
            if !secure {
                return Ok(Conn::Plain(tcp));
            }
            let stream = handshake(tls, host, tcp).await?;
            let facts = tls_facts(stream.get_ref().1).map(Arc::new);
            return Ok(Conn::Tls(Box::new(stream), facts));
        };
        let wire = server
            .tunnel(&self.connector, proxy_tls, host, *port)
            .await?;
        if !secure {
            return Ok(Conn::boxed(wire, None));
        }
        let stream = handshake(tls, host, wire).await?;
        let facts = tls_facts(stream.get_ref().1).map(Arc::new);
        Ok(Conn::boxed(Box::new(stream), facts))
    }
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &TlsConnector,
    host: &str,
    wire: S,
) -> Result<otf_http_net::tokio_rustls::client::TlsStream<S>, Error> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| {
        Error::new(
            ErrorKind::Tls,
            format!("{host} is not a name TLS can verify"),
        )
    })?;
    tls.connect(name, wire)
        .await
        .map_err(|e| Error::new(ErrorKind::Tls, format!("TLS to {host}: {e}")).with_io(e.kind()))
}

/// A connection, plain or TLS, direct or through a proxy.
pub(crate) enum Conn {
    Plain(TcpStream),
    /// The stream, and what its handshake agreed. Boxed: a TLS session is a
    /// kilobyte, and the pool holds many plain connections too.
    Tls(
        Box<otf_http_net::tokio_rustls::client::TlsStream<TcpStream>>,
        Option<Arc<TlsFacts>>,
    ),
    /// Through a proxy: the stream, and what the target's handshake agreed,
    /// read before the stream was boxed, since a boxed wire no longer says.
    Proxied(Box<BoxWire>, Option<Arc<TlsFacts>>),
}

impl Conn {
    pub(crate) fn boxed(wire: BoxWire, facts: Option<Arc<TlsFacts>>) -> Self {
        Conn::Proxied(Box::new(wire), facts)
    }

    /// What the TLS handshake to the target agreed; `None` for cleartext,
    /// including a request forwarded through a proxy over TLS, whose TLS
    /// protects the hop to the proxy and not the request.
    pub(crate) fn tls(&self) -> Option<Arc<TlsFacts>> {
        match self {
            Conn::Plain(_) => None,
            Conn::Tls(_, facts) | Conn::Proxied(_, facts) => facts.clone(),
        }
    }

    /// Whether ALPN chose HTTP/2 for this connection.
    pub(crate) fn is_h2(&self) -> bool {
        self.tls()
            .is_some_and(|facts| facts.alpn.as_deref() == Some("h2"))
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Conn::Tls(io, _) => Pin::new(io.as_mut()).poll_read(cx, buf),
            Conn::Proxied(io, _) => Pin::new(io.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(io) => Pin::new(io).poll_write(cx, buf),
            Conn::Tls(io, _) => Pin::new(io.as_mut()).poll_write(cx, buf),
            Conn::Proxied(io, _) => Pin::new(io.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(io) => Pin::new(io).poll_flush(cx),
            Conn::Tls(io, _) => Pin::new(io.as_mut()).poll_flush(cx),
            Conn::Proxied(io, _) => Pin::new(io.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Conn::Tls(io, _) => Pin::new(io.as_mut()).poll_shutdown(cx),
            Conn::Proxied(io, _) => Pin::new(io.as_mut()).poll_shutdown(cx),
        }
    }
}
