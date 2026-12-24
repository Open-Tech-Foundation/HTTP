//! No environment variable and no operating-system certificate store is read
//! (docs/SPEC.md §1): only what the caller passes in counts. Nor does library
//! code build a tokio runtime (D14 in docs/DECISIONS.md): it runs on the caller's.
//!
//! One test runs this binary again under an environment that names a proxy and,
//! as the operating system's store, a CA that signed the server it connects to.
//! The others read every crate's source for ways to do any of these.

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

/// Every line of code under `crates/*/src`, without its comment, and where it
/// is. Tests inside `src` are held to the same rules.
fn library_code() -> Vec<(String, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        sources(&entry.unwrap().path().join("src"), &mut files);
    }
    assert!(files.len() > 20, "the source was not found");
    let mut lines = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap().trim();
            lines.push((format!("{}:{}", file.display(), i + 1), code.to_string()));
        }
    }
    lines
}

#[test]
fn the_source_reads_no_environment_and_only_one_file() {
    let mut reads = Vec::new();
    for (place, code) in library_code() {
        for ambient in [
            "env::",
            "getenv",
            "native_certs",
            "platform_verifier",
            "KeyLogFile",
            "/etc/ssl",
        ] {
            assert!(!code.contains(ambient), "{place}: {code}");
        }
        if code.contains("fs::") || code.contains("File::") {
            reads.push(code);
        }
    }
    // The name servers, and only when the caller asks for the system's.
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert!(reads[0].contains("/etc/resolv.conf"), "{reads:?}");
}

/// Whether `code` makes a tokio runtime, or needs one of its own to run.
fn builds_a_runtime(code: &str) -> bool {
    [
        "Runtime::new",
        "tokio::runtime",
        "new_current_thread",
        "new_multi_thread",
        "tokio::main",
        "block_on(",
    ]
    .iter()
    .any(|way| code.contains(way))
}

#[test]
fn no_crate_builds_a_tokio_runtime() {
    for (place, code) in library_code() {
        assert!(!builds_a_runtime(&code), "{place}: {code}");
    }
    // The check sees the usual ways to build one, and not a task on the
    // caller's.
    for code in [
        "let rt = tokio::runtime::Runtime::new()?;",
        "use tokio::runtime::{Builder, Runtime};",
        "let rt = Builder::new_current_thread().enable_all().build()?;",
        "#[tokio::main]",
        "handle.block_on(work)",
    ] {
        assert!(builds_a_runtime(code), "missed: {code}");
    }
    assert!(!builds_a_runtime("tokio::spawn(work);"));
}
