//! The requests, through otf-http-client.
use bytes::Bytes;
use futures_util::StreamExt;
use otf_http_bench::{HEADERS, PIECES, Plan, piece};
use otf_http_client::{Body, Client, HeaderName, HeaderValue, Method, Request, Target, Version};
use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};

#[tokio::main]
async fn main() {
    let plan = Plan::read();
    let ca = std::fs::read(&plan.ca).unwrap();
    let trust = TrustStore::bundled().with_ca(&ca).unwrap();
    let tls = trust.client_config(TlsProfile::Default, &[]).unwrap();
    let client = Client::new(Connector::new(Resolver::System), tls);
    let scheme = if plan.h2 { "https" } else { "http" };
    let target = Target::new(scheme, plan.host(), Some(plan.port), plan.path()).unwrap();
    plan.run(|| async {
        let mut request = Request::new(Method::GET, target.clone());
        for (name, value) in HEADERS {
            let value = HeaderValue::from_static(value);
            request.headers.append(HeaderName::from_static(name), value);
        }
        if plan.upload {
            request.method = Method::POST;
            let pieces = (0..PIECES).map(|_| Ok(Bytes::from(piece())));
            request.body = Body::Stream(futures_util::stream::iter(pieces).boxed());
        }
        let response = client.send(request).await.unwrap();
        assert_eq!(response.version == Version::Http2, plan.h2);
        response.body.bytes(4 << 20).await.unwrap()
    })
    .await;
}
