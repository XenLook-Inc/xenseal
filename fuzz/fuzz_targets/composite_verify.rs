//! Verification with attacker-chosen signature bytes and context under a
//! fixed honest key must never panic and must never accept.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use xenseal::{CompositeSignature, KeyPair, PublicKey};

fn key() -> &'static PublicKey {
    static KEY: OnceLock<PublicKey> = OnceLock::new();
    KEY.get_or_init(|| KeyPair::from_secret_bytes(&[9u8; 64]).public_key())
}

fuzz_target!(|data: &[u8]| {
    // First byte = context length, then the context, then the signature.
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let n = (n as usize).min(rest.len());
    let (ctx, tail) = rest.split_at(n);
    // Pad/truncate to the exact signature size so the fuzzer reaches the
    // ML-DSA and Ed25519 verifiers instead of stopping at the length check.
    let mut sig = vec![0u8; xenseal::composite::MLDSA65_SIGNATURE_LEN + 64];
    let m = tail.len().min(sig.len());
    sig[..m].copy_from_slice(&tail[..m]);
    if let Ok(sig) = CompositeSignature::from_bytes(&sig) {
        assert!(
            key().verify(b"message", ctx, &sig).is_err(),
            "forged signature accepted"
        );
    }
});
