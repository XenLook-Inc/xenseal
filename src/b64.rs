//! Strict, canonical base64url (RFC 4648 §5) without padding.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
///
/// Rejects padding, the standard (`+`/`/`) alphabet, whitespace, and
/// non-canonical encodings whose unused trailing bits are not zero, so each
/// byte string has exactly one accepted encoding.
pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
        }
    }

    #[test]
    fn rejects_non_canonical() {
        assert!(decode("YQ==").is_none(), "padding");
        assert!(decode("+/8").is_none(), "standard alphabet");
        assert!(decode("YR").is_none(), "non-zero trailing bits");
        assert!(decode("Y Q").is_none(), "whitespace");
        assert!(decode("Y").is_none(), "impossible length");
        assert_eq!(decode("YQ").unwrap(), b"a");
    }
}
