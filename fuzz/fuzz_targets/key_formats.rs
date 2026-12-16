//! Untrusted key and signature encodings (raw, SPKI DER/PEM, PKCS#8 DER/PEM):
//! no panics, and accepted inputs re-encode to exactly the same bytes
//! (one encoding per key).
#![no_main]
use libfuzzer_sys::fuzz_target;
use xenseal::{CompositeSignature, KeyPair, PublicKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(pk) = PublicKey::from_bytes(data) {
        assert_eq!(pk.as_bytes(), data);
    }
    if let Ok(pk) = PublicKey::from_spki_der(data) {
        assert_eq!(pk.to_spki_der(), data);
    }
    if let Ok(kp) = KeyPair::from_pkcs8_der(data) {
        assert_eq!(kp.to_pkcs8_der().as_slice(), data);
    }
    let _ = CompositeSignature::from_bytes(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = PublicKey::from_pem(text);
        let _ = KeyPair::from_pkcs8_pem(text);
        let _ = PublicKey::from_base64(text);
    }
});
