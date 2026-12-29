//! An HTTP/2 client for the server's tests, on otf-http-proto's connection
//! state machine: over a pipe, a socket or TLS, with prior knowledge.

use std::time::Duration;

use otf_http_net::BoxWire;
use otf_http_proto::h2::ErrorCode;
use otf_http_proto::h2::conn::{Config, Connection, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One connection's client end.
pub(crate) struct Peer {
    pub(crate) client: Connection,
    pub(crate) io: BoxWire,
    /// The server closed the connection.
    pub(crate) closed: bool,
    pub(crate) goaway: Option<ErrorCode>,
    unread: Vec<u8>,
}

impl Peer {
    pub(crate) fn new(client: Connection, io: BoxWire) -> Peer {
        Peer {
            client,
            io,
            closed: false,
            goaway: None,
            unread: Vec::new(),
        }
    }

    /// A cleartext connection to `port`.
    pub(crate) async fn connect(port: u16) -> Peer {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        Peer::new(Connection::client(Config::default()), Box::new(tcp))
    }

    /// Writes what the client owes.
    async fn write(&mut self) {
        let out = self.client.output().to_vec();
        self.client.consume_output(out.len());
        if !out.is_empty() && self.io.write_all(&out).await.is_err() {
            self.closed = true;
        }
    }

    /// Reads once, and returns what it brought.
    async fn read(&mut self) -> Vec<Event> {
        let mut chunk = [0u8; 64 * 1024];
        match self.io.read(&mut chunk).await {
            Ok(0) | Err(_) => self.closed = true,
            Ok(n) => self.unread.extend_from_slice(&chunk[..n]),
        }
        let used = self.client.receive(&self.unread).expect("valid HTTP/2");
        self.unread.drain(..used);
        let mut events = Vec::new();
        while let Some(event) = self.client.poll_event() {
            if let Event::GoAway { code, .. } = event {
                self.goaway = Some(code);
            }
            events.push(event);
        }
        // What the client owes back (ACKs, window updates).
        self.write().await;
        events
    }

    /// Writes what the client owes, then reads what the server says until it
    /// has been quiet for a moment.
    pub(crate) async fn exchange(&mut self) -> Vec<Event> {
        self.write().await;
        let mut events = Vec::new();
        while !self.closed {
            match tokio::time::timeout(Duration::from_millis(50), self.read()).await {
                Ok(more) => events.extend(more),
                Err(_) => break,
            }
        }
        events
    }

    /// Opens a stream with `method` for `path`, with `body` if it has any.
    pub(crate) fn open(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> u32 {
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", method.as_bytes()),
            (b":scheme", b"http"),
            (b":authority", b"example.test"),
            (b":path", path.as_bytes()),
        ];
        let headers = headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes()));
        fields.extend(headers);
        let stream = self.client.open_stream(fields, body.is_empty()).unwrap();
        if !body.is_empty() {
            let sent = self.client.send_data(stream, body, true).unwrap();
            assert_eq!(sent, body.len(), "a test body that fits the window");
        }
        stream
    }

    /// Reads until `stream`'s response is whole, taking its body as it comes.
    pub(crate) async fn response(&mut self, stream: u32) -> Reply {
        self.write().await;
        let mut reply = Reply::default();
        loop {
            for event in self.read().await {
                match event {
                    Event::Headers {
                        stream: s,
                        pseudo,
                        fields,
                        end_stream,
                    } if s == stream => {
                        reply.status = pseudo.status.unwrap();
                        reply.fields = text(fields);
                        reply.ended = end_stream;
                    }
                    Event::Data {
                        stream: s,
                        data,
                        end_stream,
                    } => {
                        self.client.release(s, data.len());
                        if s == stream {
                            reply.body.extend_from_slice(&data);
                            reply.ended = end_stream;
                        }
                    }
                    Event::Trailers { stream: s, fields } if s == stream => {
                        reply.trailers = Some(text(fields));
                        reply.ended = true;
                    }
                    Event::Reset { stream: s, .. } if s == stream => return reply,
                    _ => {}
                }
            }
            self.write().await;
            if reply.ended || self.closed {
                return reply;
            }
        }
    }

    /// One request and its whole response.
    pub(crate) async fn get(&mut self, path: &str) -> Reply {
        let stream = self.open("GET", path, &[], &[]);
        self.response(stream).await
    }
}

fn text(fields: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<(String, String)> {
    fields
        .into_iter()
        .map(|(n, v)| (String::from_utf8(n).unwrap(), String::from_utf8(v).unwrap()))
        .collect()
}

/// A response as the client got it.
#[derive(Debug, Default)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) trailers: Option<Vec<(String, String)>>,
    /// It ended as a whole response does.
    pub(crate) ended: bool,
}

impl Reply {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}
