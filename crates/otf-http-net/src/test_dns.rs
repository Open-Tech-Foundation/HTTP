//! A DNS server on loopback, for the resolver's and the connector's tests.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;

/// A response to `query` with `flags` (the response bit is added) and
/// `answers`, each a record type and its data.
pub(crate) fn reply(query: &[u8], flags: u16, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
    // The question ends with its type and class, after the name's zero byte.
    let end = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 5;
    let mut out = query[..2].to_vec();
    out.extend((0x8000 | flags).to_be_bytes());
    out.extend([0, 1]);
    out.extend(u16::try_from(answers.len()).unwrap().to_be_bytes());
    out.extend([0; 4]);
    out.extend(&query[12..end]);
    for (rtype, data) in answers {
        out.extend([0xc0, 12]);
        out.extend(rtype.to_be_bytes());
        out.extend([0, 1, 0, 0, 0, 60]);
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend(data);
    }
    out
}

/// The record type `query` asks for.
pub(crate) fn asked(query: &[u8]) -> u16 {
    let end = 12 + query[12..].iter().position(|&b| b == 0).unwrap();
    u16::from_be_bytes([query[end + 1], query[end + 2]])
}

/// A server sending every datagram `answer` makes of a query, in order.
pub(crate) async fn serve(
    answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static,
) -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buffer).await {
            for datagram in answer(&buffer[..n]) {
                let _ = socket.send_to(&datagram, from).await;
            }
        }
    });
    address
}

/// The records of type `rtype` among `ips`.
pub(crate) fn records(ips: &[IpAddr], rtype: u16) -> Vec<(u16, Vec<u8>)> {
    ips.iter()
        .filter_map(|ip| match (ip, rtype) {
            (IpAddr::V4(ip), 1) => Some((1, ip.octets().to_vec())),
            (IpAddr::V6(ip), 28) => Some((28, ip.octets().to_vec())),
            _ => None,
        })
        .collect()
}

/// A server for which every name has the addresses `ips`.
pub(crate) async fn hosts(ips: Vec<IpAddr>) -> SocketAddr {
    serve(move |query| vec![reply(query, 0, &records(&ips, asked(query)))]).await
}
