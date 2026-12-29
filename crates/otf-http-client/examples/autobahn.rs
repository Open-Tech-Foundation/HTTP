//! The client Autobahn's fuzzing server tests (`scripts/autobahn.sh`): echoes
//! every message of every case, then asks for the report.
//!
//! ```sh
//! cargo run -p otf-http-client --example autobahn -- <port> <agent>
//! ```

use otf_http_client::ws::{MAX_BUFFERED, Message};
use otf_http_client::{Client, Error, Target, WebSocketRequest};
use otf_http_net::{Connector, Resolver, TlsProfile, TrustStore};

/// Echoes what comes to `path` until it closes, and returns the last text.
async fn echo(client: &Client, port: u16, path: &str) -> Result<String, Error> {
    let target = Target::new("ws", "127.0.0.1", Some(port), path)?;
    let open = client.websocket(WebSocketRequest::new(target)).await?;
    let (tx, mut rx) = open.socket.split(MAX_BUFFERED);
    let mut last = String::new();
    while let Some(Ok(message)) = rx.recv().await {
        match &message {
            Message::Close { .. } => break,
            Message::Text(text) => last = text.to_string(),
            Message::Binary(_) => {}
        }
        if tx.send(message).await.is_err() {
            break;
        }
    }
    Ok(last)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [port, agent] = &args[..] else {
        return Err("usage: autobahn <port> <agent>".into());
    };
    let port = port.parse()?;
    let tls = TrustStore::bundled().client_config(TlsProfile::Default, &[])?;
    let client = Client::new(Connector::new(Resolver::System), tls);
    let cases: u32 = echo(&client, port, "/getCaseCount").await?.parse()?;
    for case in 1..=cases {
        // How a case ends is for Autobahn to judge.
        let _ = echo(
            &client,
            port,
            &format!("/runCase?case={case}&agent={agent}"),
        )
        .await;
    }
    echo(&client, port, &format!("/updateReports?agent={agent}")).await?;
    println!("{cases} cases");
    Ok(())
}
