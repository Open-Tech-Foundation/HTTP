//! The two values an opening handshake proves itself with (RFC 6455 §1.3).

/// The GUID §1.3 appends to the key before hashing.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a key (§4.2.2): base64 of SHA-1 of key + GUID.
/// SHA-1 is what the RFC names, and proves nothing but that the server read the
/// key.
#[must_use]
pub fn accept_key(key: &[u8]) -> String {
    use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
    let mut sha = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    sha.update(key);
    sha.update(GUID);
    base64(sha.finish().as_ref())
}

/// A client's `Sec-WebSocket-Key` (§4.1): base64 of 16 fresh random bytes.
/// `None` when there is no randomness to be had.
#[must_use]
pub fn new_key() -> Option<String> {
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce).ok()?;
    Some(base64(&nonce))
}

/// Base64 as RFC 4648 §4 has it, padded.
fn base64(bytes: &[u8]) -> String {
    let digit = |six: u32| {
        char::from(match (six & 63) as u8 {
            n @ 0..=25 => b'A' + n,
            n @ 26..=51 => b'a' + n - 26,
            n @ 52..=61 => b'0' + n - 52,
            62 => b'+',
            _ => b'/',
        })
    };
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = chunk
            .iter()
            .chain(&[0, 0])
            .take(3)
            .fold(0u32, |bits, &b| bits << 8 | u32::from(b));
        for place in 0..4 {
            if place <= chunk.len() {
                out.push(digit(bits >> (18 - 6 * place)));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_is_rfc_6455s_example() {
        // §1.3.
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn a_new_key_is_one_a_server_accepts_and_never_the_same() {
        let (one, two) = (new_key().unwrap(), new_key().unwrap());
        assert_ne!(one, two);
        for key in [one, two] {
            let field = |name: &[u8]| match name {
                b"upgrade" => Some(&b"websocket"[..]),
                b"connection" => Some(&b"Upgrade"[..]),
                b"sec-websocket-version" => Some(&b"13"[..]),
                b"sec-websocket-key" => Some(key.as_bytes()),
                _ => None,
            };
            let accepted = otf_http_proto::ws::check_upgrade(b"GET", field, |_| false);
            assert_eq!(accepted, Ok(key.as_bytes()));
        }
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xbf]), "+/+/");
    }
}
