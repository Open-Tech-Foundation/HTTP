//! An HTTP/2 server connection fed what a hostile client
//! could send: a valid preface, then arbitrary bytes in arbitrary pieces.
//! Beyond not panicking: it never claims more input than it was given, what it
//! owes the peer stays under the flood cap, and once it has ended the
//! connection it reads nothing more. The application side answers every
//! request it sees, so the response paths run too.
#![no_main]

use otf_http_proto::h2::conn::{Config, Connection, Event, MAX_PENDING_OUTPUT};
use otf_http_proto::h2::frame::{PREFACE, encode_settings};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};

// Reached: the application was handed a request.
fuzz_target!(|data: (Vec<u8>, &[u8])| record(run(&data.0, data.1)));

fn run(cuts: &[u8], wire: &[u8]) -> bool {
    let mut server = Connection::server(Config {
        max_concurrent_streams: 8,
        max_pending_resets: 4,
        ..Config::default()
    });
    let mut hello = PREFACE.to_vec();
    encode_settings(&mut hello, &[]);
    server.receive(&hello).unwrap();
    // What the opening itself reports is not the input's doing.
    while server.poll_event().is_some() {}
    let mut reached = false;

    let mut pending: Vec<u8> = Vec::new();
    let mut at = 0;
    let mut cut = cuts.iter().cycle();
    while at < wire.len() {
        let n = usize::from(*cut.next().unwrap_or(&255)).max(1).min(wire.len() - at);
        pending.extend_from_slice(&wire[at..at + n]);
        at += n;
        match server.receive(&pending) {
            Ok(used) => {
                assert!(used <= pending.len());
                pending.drain(..used);
            }
            Err(_) => {
                assert!(server.is_failed());
                assert!(server.receive(b"more").is_err());
                return reached;
            }
        }
        assert!(server.output().len() <= MAX_PENDING_OUTPUT + 64 * 1024);
        while let Some(event) = server.poll_event() {
            match event {
                Event::Headers { stream, end_stream, .. } => {
                    reached = true;
                    let _ = server.send_headers(stream, [(&b":status"[..], &b"200"[..])], false);
                    let _ = server.send_data(stream, b"ok", end_stream);
                }
                Event::Data { stream, data, .. } => server.release(stream, data.len()),
                Event::Reset { stream, .. } => server.done_with(stream),
                _ => {}
            }
        }
        let n = server.output().len();
        server.consume_output(n);
    }
    reached
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::h2_session)
});
