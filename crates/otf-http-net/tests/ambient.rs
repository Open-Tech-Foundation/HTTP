//! No environment variable and no operating-system certificate store is read
//! (docs/SPEC.md §1): only what the caller passes in counts.
//!
//! One test runs this binary again under an environment that names a proxy and,
//! as the operating system's store, a CA that signed the server it connects to.
//! The other reads the crate's source for ways to reach either.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use otf_http_net::rustls::pki_types::ServerName;
use otf_http_net::tokio_rustls::TlsConnector;
use otf_http_net::{
    Connector, Resolver, ServerTls, ServerTlsMaterial, TlsProfile, TrustStore, tls_facts,
};
use tokio::net::TcpListener;

/// Set in the second run, which does the connecting.
const CHILD: &str = "OTF_HTTP_AMBIENT_CHILD";

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/mldsa87")
}

#[test]
fn no_environment_variable_or_system_store_changes_a_connection() {
    let store = testdata();
    let run = |hostile: bool| {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "connecting_under_the_environment", "--nocapture"])
            .env(CHILD, "1");
        if hostile {
            // Where OpenSSL, and the crates that load the system's store, look.
            child
                .env("SSL_CERT_FILE", store.join("ca.pem"))
                .env("SSL_CERT_DIR", &store)
                .env("NODE_EXTRA_CA_CERTS", store.join("ca.pem"));
            for name in ["http_proxy", "https_proxy", "all_proxy"] {
                // Nothing listens there: going through it fails.
                child
                    .env(name, "http://127.0.0.1:1")
                    .env(name.to_uppercase(), "http://127.0.0.1:1");
            }
        }
        child.output().unwrap()
    };
    for hostile in [false, true] {
        let output = run(hostile);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("connected and judged"),
            "hostile: {hostile}\n{text}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Does nothing unless the test above started it.
#[tokio::test]
async fn connecting_under_the_environment() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let read = |name: &str| std::fs::read(testdata().join(name)).unwrap();
    let server = ServerTls::new(
        TlsProfile::Default,
        ServerTlsMaterial {
            cert: read("localhost.pem"),
            key: read("localhost.key"),
            ..Default::default()
        },
        &[],
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = server.acceptor().accept(tcp).await;
        }
    });
    let connects = async |store: TrustStore| {
        // Direct, whatever proxy the environment names.
        let tcp = Connector::new(Resolver::System)
            .connect("127.0.0.1", port)
            .await
            .unwrap();
        let config = store.client_config(TlsProfile::Default, &[]).unwrap();
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .map(|tls| tls_facts(tls.get_ref().1).unwrap().version)
    };
    // The same CA, passed in: trusted. Only in the system's store: not.
    let passed_in = TrustStore::bundled().with_ca(&read("ca.pem")).unwrap();
    assert_eq!(connects(passed_in).await.unwrap(), "1.3");
    let ambient = connects(TrustStore::bundled()).await;
    assert!(ambient.is_err(), "the system's store was trusted");
    println!("connected and judged");
}

/// Every Rust file under `dir`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_source_reads_no_environment_and_only_one_file() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 10, "the source was not found");
    let mut reads = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap();
            for ambient in [
                "env::",
                "getenv",
                "native_certs",
                "platform_verifier",
                "KeyLogFile",
                "/etc/ssl",
            ] {
                assert!(
                    !code.contains(ambient),
                    "{}:{}: {line}",
                    file.display(),
                    i + 1
                );
            }
            if code.contains("fs::") || code.contains("File::") {
                reads.push(code.trim().to_string());
            }
        }
    }
    // The name servers, and only when the caller asks for the system's.
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert!(reads[0].contains("/etc/resolv.conf"), "{reads:?}");
}
