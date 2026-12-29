//! Text that many messages can share.

use std::ops::Deref;
use std::sync::Arc;

use bytes::Bytes;

/// The payload of a text message: a `String` that clones share. It is UTF-8 by
/// its type, so it is checked once at most, and neither making one from a `String`
/// nor cloning it copies the text.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Text(Arc<String>);

impl Text {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text as a `String` of its own: copied only when a clone still shares
    /// it, so never for a message just received.
    #[must_use]
    pub fn into_string(self) -> String {
        Arc::unwrap_or_clone(self.0)
    }
}

impl Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<String> for Text {
    fn from(text: String) -> Self {
        Text(Arc::new(text))
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Text::from(text.to_owned())
    }
}

/// Checks the bytes, and copies them only when something else shares them.
impl TryFrom<Bytes> for Text {
    type Error = std::string::FromUtf8Error;

    fn try_from(bytes: Bytes) -> Result<Self, Self::Error> {
        String::from_utf8(bytes.into()).map(Text::from)
    }
}

impl From<Text> for String {
    fn from(text: Text) -> Self {
        text.into_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_made_shared_and_taken_back_without_a_copy() {
        let text = "é".repeat(1000);
        let at = text.as_ptr();
        let text = Text::from(text);
        let clone = text.clone();
        assert_eq!(clone.as_ptr(), at);
        assert_eq!(clone, text);
        // Still shared, so this one is a copy; the last is not.
        let copied = clone.into_string();
        assert_ne!(copied.as_ptr(), at);
        let taken = text.into_string();
        assert_eq!(taken.as_ptr(), at);
    }

    #[test]
    fn text_is_only_ever_utf_8() {
        let whole = "aé€😀";
        assert_eq!(&*Text::try_from(Bytes::from(whole)).unwrap(), whole);
        // Cut inside a character, a lone surrogate, an overlong form, and a byte
        // UTF-8 never has.
        for bad in [
            &whole.as_bytes()[..2],
            b"\xed\xa0\x80",
            b"\xc0\xaf",
            b"ok\xff",
        ] {
            assert!(Text::try_from(Bytes::copy_from_slice(bad)).is_err());
        }
    }
}
