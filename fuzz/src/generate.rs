//! Well-formed (or nearly so) messages, each written from a random seed in the
//! byte layout its target reads.

use otf_http_proto::h2::ErrorCode;
use otf_http_proto::h2::frame::{
    Setting, encode_data, encode_goaway, encode_headers, encode_ping, encode_rst_stream,
    encode_settings, encode_settings_ack, encode_window_update,
};
use otf_http_proto::hpack::Encoder;

/// SplitMix64: small, and the same seed always writes the same message.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Rng(u64::from(seed))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number under `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a, T: ?Sized>(&mut self, of: &[&'a T]) -> &'a T {
        of[self.below(of.len())]
    }

    /// Up to `max` bytes, each from `from`.
    fn string(&mut self, from: &[u8], min: usize, max: usize) -> Vec<u8> {
        let len = min + self.below(max - min + 1);
        (0..len).map(|_| from[self.below(from.len())]).collect()
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

const TOKEN: &[u8] = b"abcxyzABCXYZ019!#$%&'*+-.^_`|~";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
const TARGET: &[u8] = b"abcxyz019/?&=%._~-:@!$'()*+,;";
const VALUE: &[u8] = b"abc XYZ 019\t,;=\"\\()/\x80\xff";

/// Ordinary fields, and those the parsers give a meaning.
fn field_lines(rng: &mut Rng, out: &mut Vec<u8>) {
    for _ in 0..rng.below(6) {
        match rng.below(8) {
            0 => out.extend_from_slice(b"Connection: close\r\n"),
            1 => out.extend_from_slice(b"connection: keep-alive, x\r\n"),
            2 => out.extend_from_slice(b"Accept:\r\n"),
            _ => {
                out.extend(rng.string(TOKEN, 1, 12));
                out.push(b':');
                out.extend(rng.string(b" \t", 0, 2));
                out.extend(rng.string(VALUE, 0, 24));
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}

fn number(rng: &mut Rng) -> String {
    match rng.below(4) {
        0 => "0".into(),
        1 => rng.next().to_string(),
        _ => rng.below(5000).to_string(),
    }
}

/// `http_h1_request`: a request head, sometimes with bytes after it.
pub fn request_head(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    if rng.one_in(8) {
        out.extend_from_slice(b"\r\n");
    }
    let mut upgrade = false;
    match rng.below(10) {
        0 => out.extend_from_slice(b"OPTIONS *"),
        1 => out.extend_from_slice(b"CONNECT example.com:443"),
        2 => {
            out.extend_from_slice(b"GET http://example.com/");
            out.extend(rng.string(TARGET, 0, 20));
        }
        3 => {
            upgrade = true;
            out.extend_from_slice(b"GET /ws");
        }
        4 => {
            out.extend(rng.string(TOKEN, 1, 8));
            out.extend_from_slice(b" /");
            out.extend(rng.string(TARGET, 0, 20));
        }
        _ => {
            out.extend_from_slice(rng.pick(&[&b"GET"[..], b"POST", b"HEAD", b"PUT", b"DELETE"]));
            out.extend_from_slice(b" /");
            out.extend(rng.string(TARGET, 0, 20));
        }
    }
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let before = rng.one_in(2);
    if before {
        field_lines(rng, &mut out);
    }
    out.extend_from_slice(rng.pick(&[&b"Host: "[..], b"host:", b"HOST:\t"]));
    out.extend_from_slice(rng.pick(&[&b"example.com"[..], b"h:80", b"[::1]:8080", b"127.0.0.1"]));
    out.extend_from_slice(b"\r\n");
    if upgrade {
        out.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: websocket\r\n");
    } else {
        match rng.below(5) {
            0 => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
            1 => out.extend_from_slice(format!("Content-Length: {}\r\n", number(rng)).as_bytes()),
            2 => out.extend_from_slice(b"Content-Length: 3\r\nExpect: 100-continue\r\n"),
            _ => {}
        }
    }
    if !before {
        field_lines(rng, &mut out);
    }
    out.extend_from_slice(b"\r\n");
    out.extend(rng.bytes(8));
    out
}

/// `http_h1_response`: whether it answers a HEAD, then a response head.
pub fn response_head(rng: &mut Rng) -> Vec<u8> {
    let mut out = vec![rng.below(2) as u8];
    let status = match rng.below(3) {
        0 => rng.pick(&["100", "101", "204", "304", "200"]).to_string(),
        _ => (100 + rng.below(900)).to_string(),
    };
    out.extend_from_slice(format!("HTTP/1.1 {status} ").as_bytes());
    out.extend(rng.string(b"OK not found\t\x80", 0, 16));
    out.extend_from_slice(b"\r\n");
    field_lines(rng, &mut out);
    match rng.below(4) {
        0 => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        1 => out.extend_from_slice(format!("Content-Length: {}\r\n", number(rng)).as_bytes()),
        _ => {}
    }
    out.extend_from_slice(b"\r\n");
    out.extend(rng.bytes(8));
    out
}

/// `http_h1_chunked`: chunks with extensions, then trailers, then more bytes.
pub fn chunked_body(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.below(5) {
        let data = rng.bytes(40);
        if data.is_empty() {
            continue;
        }
        let size = match rng.below(3) {
            0 => format!("{:X}", data.len()),
            1 => format!("000{:x}", data.len()),
            _ => format!("{:x}", data.len()),
        };
        out.extend_from_slice(size.as_bytes());
        for _ in 0..rng.below(3) {
            out.push(b';');
            out.extend(rng.string(TOKEN, 1, 6));
            match rng.below(3) {
                0 => {
                    out.push(b'=');
                    out.extend(rng.string(TOKEN, 1, 6));
                }
                1 => {
                    out.extend_from_slice(b"=\"");
                    out.extend(rng.string(b"ab ;=\t", 0, 6));
                    out.extend_from_slice(b"\\\"\"");
                }
                _ => {}
            }
        }
        out.extend_from_slice(b"\r\n");
        out.extend(data);
        out.extend_from_slice(b"\r\n");
    }
    // One in four stops here, for more to come.
    if !rng.one_in(4) {
        out.extend_from_slice(b"0\r\n");
        for _ in 0..rng.below(4) {
            out.extend(rng.string(TOKEN, 1, 8));
            out.extend_from_slice(b": ");
            out.extend(rng.string(b"abc019,;=", 0, 12));
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend(rng.bytes(8));
    }
    out
}

/// A list of bytes as `arbitrary` reads a `Vec<u8>` with more after it: an odd
/// byte before each one, an even byte at the end.
fn arbitrary_vec(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        out.extend([1, b]);
    }
    out.push(0);
}

const FIELDS: &[(&[u8], &[u8])] = &[
    (b"accept", b"*/*"),
    (b"content-type", b"text/plain"),
    (b"cookie", b"a=b"),
    (b"authorization", b"secret"),
    (b"user-agent", b"fuzz"),
];

fn h2_fields(rng: &mut Rng, list: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    for _ in 0..rng.below(5) {
        if rng.one_in(2) {
            let (n, v) = FIELDS[rng.below(FIELDS.len())];
            list.push((n.to_vec(), v.to_vec()));
        } else {
            let name = rng.string(LOWER, 1, 10);
            list.push((name, rng.string(b"abcXYZ019,;=/", 0, 20)));
        }
    }
}

fn h2_request(rng: &mut Rng) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut path = b"/".to_vec();
    path.extend(rng.string(TARGET, 0, 12));
    let mut list = vec![
        (
            b":method".to_vec(),
            rng.pick(&[&b"GET"[..], b"POST", b"HEAD", b"PATCH"])
                .to_vec(),
        ),
        (
            b":scheme".to_vec(),
            rng.pick(&[&b"https"[..], b"http"]).to_vec(),
        ),
        (b":path".to_vec(), path),
        (b":authority".to_vec(), b"example.com".to_vec()),
    ];
    h2_fields(rng, &mut list);
    list
}

fn block(encoder: &mut Encoder, list: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.encode(
        list.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        &mut out,
    );
    out
}

/// `hpack`: a table size, a field block written for that size, and the list
/// for the target's own round trip.
pub fn hpack(rng: &mut Rng) -> Vec<u8> {
    let table = rng.below(8192) as u16;
    let mut out = table.to_le_bytes().to_vec();
    let mut encoder = Encoder::new(usize::from(table));
    let mut wire = block(&mut encoder, &h2_request(rng));
    if rng.one_in(2) {
        // A second block, which indexes what the first added.
        wire.extend(block(&mut encoder, &h2_request(rng)));
    }
    arbitrary_vec(&mut out, &wire);
    out.extend(rng.bytes(40));
    out
}

/// `h2_server`: how to cut the bytes up, then a client's frames: requests in
/// order, with bodies, trailers and the frames that go around them.
pub fn h2_session(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    let cuts = rng.bytes(4);
    arbitrary_vec(&mut out, &cuts);
    h2_frames(rng, &mut out);
    out
}

/// `server_conn`: which protocol, then a client's requests over it.
pub fn server_session(rng: &mut Rng) -> Vec<u8> {
    let http2 = rng.one_in(2);
    let mut out = vec![u8::from(http2)];
    if http2 {
        h2_frames(rng, &mut out);
    } else {
        for _ in 0..1 + rng.below(3) {
            out.extend(request_head(rng));
        }
    }
    out
}

fn h2_frames(rng: &mut Rng, out: &mut Vec<u8>) {
    let mut encoder = Encoder::new(4096);
    let mut stream: u32 = 1;
    for _ in 0..1 + rng.below(8) {
        match rng.below(8) {
            0 => encode_settings_ack(out),
            1 => {
                let size = rng.next() as u32 & 0xffff;
                let setting = match rng.below(3) {
                    0 => Setting::InitialWindowSize(size),
                    1 => Setting::HeaderTableSize(size),
                    _ => Setting::MaxFrameSize(16_384 + size),
                };
                encode_settings(out, &[setting]);
            }
            2 => encode_ping(out, rng.one_in(4), rng.next().to_be_bytes()),
            3 => {
                let on = if rng.one_in(2) {
                    0
                } else {
                    stream.saturating_sub(2).max(1)
                };
                encode_window_update(out, on, 1 + rng.below(1 << 16) as u32);
            }
            4 => encode_goaway(out, 0, ErrorCode::NoError, b"bye"),
            _ => {
                let list = h2_request(rng);
                let wire = block(&mut encoder, &list);
                let ends = rng.one_in(3);
                // Small frames make CONTINUATIONs.
                let frame = if rng.one_in(3) { 16 } else { 16_384 };
                encode_headers(out, stream, &wire, ends, frame);
                if !ends {
                    for _ in 0..rng.below(3) {
                        encode_data(out, stream, &rng.bytes(32), false);
                    }
                    match rng.below(4) {
                        0 => encode_rst_stream(out, stream, ErrorCode::Cancel),
                        1 => {
                            let mut trailers = Vec::new();
                            h2_fields(rng, &mut trailers);
                            let wire = block(&mut encoder, &trailers);
                            encode_headers(out, stream, &wire, true, 16_384);
                        }
                        2 => encode_data(out, stream, b"end", true),
                        _ => {}
                    }
                }
                stream += 2;
            }
        }
    }
}

/// A proxy's answer to `CONNECT`, and perhaps the target's first bytes.
pub fn connect_answer(rng: &mut Rng) -> Vec<u8> {
    let mut out = format!("HTTP/1.{} {}", rng.below(2), 100 + rng.below(500)).into_bytes();
    if !rng.one_in(4) {
        out.push(b' ');
        out.extend(rng.string(VALUE, 0, 20));
    }
    out.extend(b"\r\n");
    field_lines(rng, &mut out);
    out.extend(b"\r\n");
    out.extend(rng.bytes(8));
    out
}

/// A DNS response whose question is the one the target asks, with records of
/// that type and others.
pub fn dns_response(rng: &mut Rng) -> Vec<u8> {
    const TYPES: [u16; 11] = [1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 257];
    let asked = TYPES[rng.below(TYPES.len())];
    let answers = 1 + rng.below(4);
    let mut out = vec![rng.below(256) as u8, rng.below(256) as u8];
    // A response, sometimes truncated or carrying a failure.
    out.push(0x80 | if rng.one_in(12) { 2 } else { 0 });
    out.push(if rng.one_in(12) {
        rng.below(16) as u8
    } else {
        0x80
    });
    out.extend([0, 1, 0, answers as u8, 0, 0, 0, 0]);
    dns_labels(rng, &mut out);
    out.push(0);
    out.extend(asked.to_be_bytes());
    out.extend([0, 1]);
    for _ in 0..answers {
        let kind = if rng.one_in(4) {
            TYPES[rng.below(TYPES.len())]
        } else {
            asked
        };
        dns_name(rng, &mut out);
        out.extend(kind.to_be_bytes());
        out.extend([0, 1, 0, 0, 0, 60]);
        let mut data = Vec::new();
        match kind {
            1 => data.extend((0..4).map(|_| rng.below(256) as u8)),
            28 => data.extend((0..16).map(|_| rng.below(256) as u8)),
            2 | 5 | 12 => dns_name(rng, &mut data),
            6 => {
                dns_name(rng, &mut data);
                dns_name(rng, &mut data);
                data.extend((0..20).map(|_| rng.below(256) as u8));
            }
            15 => {
                data.extend([0, 10]);
                dns_name(rng, &mut data);
            }
            16 => (0..1 + rng.below(3)).for_each(|_| dns_string(rng, &mut data)),
            33 => {
                data.extend([0, 1, 0, 2, 1, 187]);
                dns_name(rng, &mut data);
            }
            35 => {
                data.extend([0, 1, 0, 2]);
                (0..3).for_each(|_| dns_string(rng, &mut data));
                dns_name(rng, &mut data);
            }
            _ => {
                data.extend([if rng.one_in(2) { 128 } else { 0 }, 5]);
                data.extend(b"issue");
                data.extend(rng.string(VALUE, 0, 20));
            }
        }
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    out
}

fn dns_labels(rng: &mut Rng, out: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        dns_label(rng, out);
    }
}

fn dns_label(rng: &mut Rng, out: &mut Vec<u8>) {
    let label = rng.string(LOWER, 1, 12);
    out.push(label.len() as u8);
    out.extend(label);
}

/// A name: whole, or ending in a pointer to the question's.
fn dns_name(rng: &mut Rng, out: &mut Vec<u8>) {
    if rng.one_in(2) {
        dns_labels(rng, out);
        out.push(0);
    } else {
        (0..rng.below(3)).for_each(|_| dns_label(rng, out));
        out.extend([0xc0, 12]);
    }
}

fn dns_string(rng: &mut Rng, out: &mut Vec<u8>) {
    let text = rng.bytes(20);
    out.push(text.len() as u8);
    out.extend(text);
}

/// The coding, the size of the reads, and a body: text, noise, a run of one
/// byte or a mix, coded whole.
pub fn coded_body(rng: &mut Rng) -> Vec<u8> {
    let mut plain = Vec::new();
    for _ in 0..rng.below(6) {
        match rng.below(4) {
            0 => plain.extend((0..rng.below(300)).map(|_| rng.below(256) as u8)),
            1 => {
                let byte = rng.below(256) as u8;
                // Past the target's limit now and then.
                let len = [100, 1000, 100_000][rng.below(3)];
                plain.resize(plain.len() + rng.below(len), byte);
            }
            _ => {
                for _ in 0..rng.below(80) {
                    let word = ["the ", "quick ", "<div>", "\n", "fox", "{\"a\":", "0123"];
                    plain.extend_from_slice(word[rng.below(word.len())].as_bytes());
                }
            }
        }
    }
    let coding = rng.below(4);
    let level = otf_compress::Level::new([1, 6, 9][rng.below(3)]).unwrap();
    let body = match coding {
        0 => otf_compress::gzip::compress(&plain, level),
        1 => otf_compress::zlib::compress(&plain, level),
        2 => {
            let quality = otf_compress::brotli::Quality::new([1, 5][rng.below(2)]).unwrap();
            otf_compress::brotli::compress(&plain, quality)
        }
        _ => otf_compress::zstd::compress(&plain, otf_compress::zstd::Level::default()),
    };
    let mut out = vec![coding as u8, rng.below(256) as u8];
    out.extend(body.unwrap());
    out
}
