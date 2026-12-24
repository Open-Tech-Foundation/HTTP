//! Fetches a page with only `otf-http-net` and `otf-http-client`, and writes its
//! body to standard output:
//!
//! ```sh
//! cargo run -p otf-http-client --example get -- https example.com /
//! ```
//!
//! What a program must decide for itself is all here: the resolver, what TLS
//! trusts, how a `Location` becomes a target, and the most it will read. This
//! one has no URL parser, so it takes a scheme, a host and a path, and follows
//! only redirects with an absolute `https:` URL or a path.

use std::io::Write;

use otf_http_client::{Client, Decision, Method, Redirect, Request, Target};
use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};

/// The most of a page to read.
const MOST: usize = 16 << 20;

fn next_target(redirect: &Redirect<'_>) -> Option<Target> {
    // A fragment is for the reader of the page, never sent.
    let location = redirect.location.to_str().ok()?.split('#').next()?;
    if let Some(rest) = location.strip_prefix("https://") {
        let (host, path) = match rest.split_once('/') {
            Some((host, path)) => (host, format!("/{path}")),
            None => (rest, "/".to_string()),
        };
        return Target::new("https", host, None, &path).ok();
    }
    let from = redirect.from;
    let scheme = if from.is_secure() { "https" } else { "http" };
    let absolute = location.starts_with('/') && !location.starts_with("//");
    absolute
        .then(|| Target::new(scheme, from.host(), Some(from.port()), location).ok())
        .flatten()
}

fn follow(redirect: &Redirect<'_>) -> Decision {
    match next_target(redirect) {
        Some(next) => Decision::Follow(next),
        None => Decision::Return,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [scheme, host, path] = &args[..] else {
        return Err("usage: get <http|https> <host> </path>".into());
    };

    let tls = TrustStore::bundled().client_config(TlsProfile::Default, &[])?;
    let client = Client::new(Connector::new(Resolver::System), tls);
    let request = Request::new(Method::GET, Target::new(scheme, host, None, path)?);
    let response = client.send(request.with_redirects(follow)).await?;

    eprintln!(
        "{} from {} over {:?} after {} redirects",
        response.status, response.target, response.version, response.redirects
    );
    for (name, value) in response.headers.iter() {
        eprintln!("{name}: {}", String::from_utf8_lossy(value.as_bytes()));
    }
    let body = response.body.bytes(MOST).await?;
    std::io::stdout().write_all(&body)?;
    Ok(())
}
