//! The requests, through reqwest, which is hyper with pools, TLS and decompression.
use bytes::Bytes;
use otf_http_bench::{HEADERS, PIECES, Plan, piece};

#[tokio::main]
async fn main() {
    let plan = Plan::read();
    let ca = std::fs::read(&plan.ca).unwrap();
    let ca = reqwest::Certificate::from_pem(&ca).unwrap();
    // No proxy, whatever the environment says: ours never asks it.
    let client = reqwest::Client::builder()
        .tls_certs_only([ca])
        .no_proxy()
        .build()
        .unwrap();
    let scheme = if plan.h2 { "https" } else { "http" };
    let (host, port, path) = (plan.host(), plan.port, plan.path());
    // Parsed once, as our target is made once.
    let url = reqwest::Url::parse(&format!("{scheme}://{host}:{port}{path}")).unwrap();
    plan.run(|| async {
        let mut request = if plan.upload {
            let pieces = (0..PIECES).map(|_| Ok::<_, std::io::Error>(Bytes::from(piece())));
            let body = reqwest::Body::wrap_stream(futures_util::stream::iter(pieces));
            client.post(url.clone()).body(body)
        } else {
            client.get(url.clone())
        };
        for (name, value) in HEADERS {
            request = request.header(name, value);
        }
        let response = request.send().await.unwrap();
        let http2 = response.version() == reqwest::Version::HTTP_2;
        assert_eq!(http2, plan.h2);
        response.bytes().await.unwrap()
    })
    .await;
}
