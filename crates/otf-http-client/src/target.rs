//! Where a request goes.

use std::net::Ipv6Addr;

use otf_http_proto::fields::is_authority;

use crate::{Error, ErrorKind};

/// Where a request goes: a scheme, a host, a port and a path with its query.
///
/// The parts come from the caller's own URL parser, so there is one parser in
/// the program and no second opinion on what a URL means. They are checked
/// here, never rewritten, except that the host is lowercased.
///
/// It displays as `scheme://host:port`: the path and query may hold secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub(crate) origin: Origin,
    path: String,
}

/// Where a connection goes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    pub(crate) secure: bool,
    /// Without brackets.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Target {
    /// A target from the parts of a URL.
    ///
    /// `scheme` is `http` or `https`, or `ws` or `wss`, which mean the same
    /// connections. `host` is a name in its ASCII form (`xn--…`) or an IP
    /// address, IPv6 with or without brackets. `port` is `None` for the
    /// scheme's own. `path` is the path and query as the URL has them, starting
    /// with `/`; the fragment is not sent, and is refused.
    ///
    /// # Errors
    /// [`ErrorKind::Request`]. The message never repeats the path.
    pub fn new(scheme: &str, host: &str, port: Option<u16>, path: &str) -> Result<Target, Error> {
        let bad = |message: &str| Err(Error::new(ErrorKind::Request, message));
        let secure = match scheme {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return bad("a target must be http or https"),
        };
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let valid = if bare.contains(':') || bare.len() != host.len() {
            bare.parse::<Ipv6Addr>().is_ok()
        } else {
            !bare.is_empty() && is_authority(bare)
        };
        if !valid {
            return bad("the target's host is not a host name or an IP address");
        }
        if !path.starts_with('/')
            || path.contains('#')
            || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return bad(
                "the target's path must start with `/` and hold only visible ASCII, \
                 with no fragment",
            );
        }
        Ok(Target {
            origin: Origin {
                secure,
                host: bare.to_ascii_lowercase(),
                port: port.unwrap_or(if secure { 443 } else { 80 }),
            },
            path: path.to_string(),
        })
    }

    /// Whether the connection is TLS: `https` or `wss`.
    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.origin.secure
    }

    /// The host, lowercase, an IPv6 address without its brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.origin.host
    }

    /// The port, the scheme's own when none was given.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.origin.port
    }

    /// The path and query.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether both have the same scheme, host and port.
    #[must_use]
    pub fn same_origin(&self, other: &Target) -> bool {
        self.origin == other.origin
    }

    /// The `Host` value: the port only when it is not the scheme's own.
    pub(crate) fn authority(&self) -> String {
        let Origin { secure, host, port } = &self.origin;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if *port == if *secure { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{port}")
        }
    }

    fn scheme(&self) -> &'static str {
        if self.origin.secure { "https" } else { "http" }
    }

    /// The absolute form, as a forwarding proxy is sent it.
    pub(crate) fn absolute(&self) -> String {
        format!("{}://{}{}", self.scheme(), self.authority(), self.path)
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme(), self.authority())
    }
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Target({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(scheme: &str, host: &str, port: Option<u16>) -> Target {
        Target::new(scheme, host, port, "/").unwrap()
    }

    #[test]
    fn origins_compare_scheme_host_and_port() {
        let same = |a: Target, b: Target| a.same_origin(&b);
        assert!(same(
            target("http", "a", None),
            target("http", "a", Some(80))
        ));
        assert!(!same(target("http", "a", None), target("https", "a", None)));
        assert!(!same(target("http", "a", None), target("http", "b", None)));
        assert!(!same(
            target("http", "a", None),
            target("http", "a", Some(8080))
        ));
        assert!(same(
            target("https", "a", None),
            target("https", "a", Some(443))
        ));
        assert!(same(target("https", "A", None), target("wss", "a", None)));
        assert!(same(
            target("http", "[::1]", None),
            target("http", "::1", None)
        ));
    }

    #[test]
    fn only_web_targets_are_made() {
        for (scheme, host, path) in [
            ("ftp", "example.com", "/"),
            ("file", "", "/etc/passwd"),
            ("HTTP", "a", "/"),
            ("http", "", "/"),
            ("http", "a b", "/"),
            ("http", "a/b", "/"),
            ("http", "a:80", "/"),
            ("http", "u@a", "/"),
            ("http", "a%2fb", "/"),
            ("http", "bücher.example", "/"),
            ("http", "[a]", "/"),
            ("http", "[127.0.0.1]", "/"),
            ("http", "[::1", "/"),
            ("http", "fe80::1%eth0", "/"),
            ("http", "a", ""),
            ("http", "a", "x"),
            ("http", "a", "*"),
            ("http", "a", "/x#y"),
            ("http", "a", "/x y"),
            ("http", "a", "/x\r\nhost: b"),
            ("http", "a", "/é"),
        ] {
            let made = Target::new(scheme, host, None, path);
            let error = made.expect_err(&format!("{scheme} {host} {path}"));
            assert_eq!(error.kind(), ErrorKind::Request);
        }
    }

    #[test]
    fn a_target_never_displays_its_path() {
        let secret = Target::new("https", "[2001:DB8::1]", Some(8443), "/p?token=s3cret").unwrap();
        assert_eq!(secret.to_string(), "https://[2001:db8::1]:8443");
        assert!(!format!("{secret:?}").contains("s3cret"));
        assert_eq!(
            secret.absolute(),
            "https://[2001:db8::1]:8443/p?token=s3cret"
        );
        assert_eq!(target("http", "a.test", Some(80)).authority(), "a.test");
        assert_eq!(target("https", "a.test", Some(80)).authority(), "a.test:80");
    }
}
