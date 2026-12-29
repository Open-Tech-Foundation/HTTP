//! The requests, through ES-Runtime's client.
use es_runtime_default_providers::client::{Body, HttpClient, Outbound, types::Method};
use es_runtime_default_providers::{TrustSource, TrustStore};
use futures_util::StreamExt;
use otf_http_bench::{HEADERS, PIECES, Plan, piece};

#[tokio::main]
async fn main() {
    let plan = Plan::read();
    let trust = TrustStore::load(&[TrustSource::parse(&plan.ca).unwrap()]).unwrap();
    let client = HttpClient::new(&trust);
    let scheme = if plan.h2 { "https" } else { "http" };
    let url = url::Url::parse(&format!(
        "{scheme}://{}:{}{}",
        plan.host(),
        plan.port,
        plan.path()
    ))
    .unwrap();
    plan.run(|| async {
        let mut request = Outbound::get(url.clone());
        request.headers = HEADERS
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .to_vec();
        if plan.upload {
            request.method = Method::POST;
            let pieces = (0..PIECES).map(|_| Ok(piece()));
            request.body = Body::Stream(futures_util::stream::iter(pieces).boxed());
        }
        let response = client.send(request).await.unwrap();
        response.bytes(4 << 20).await.unwrap()
    })
    .await;
}
