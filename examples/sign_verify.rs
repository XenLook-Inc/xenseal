//! Sign and verify a message with a composite ML-DSA-65 + Ed25519 key
//! (RFC 10073, `id-MLDSA65-Ed25519-SHA512`).
//!
//! Run with `cargo run --example sign_verify`.

use xenseal::{KeyPair, PublicKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyPair::generate()?;

    // Distribute the public key, e.g. as base64 in a config file.
    let public_b64 = keys.public_key().to_base64();
    println!(
        "public key fingerprint: {}",
        keys.public_key().fingerprint()
    );
    println!("public key length: {} base64 chars", public_b64.len());

    // The optional context string separates uses of the same key.
    let ctx = b"example/invoice/v1";
    let msg = b"invoice 42: 100.00 EUR";
    let sig = keys.sign(msg, ctx)?;

    // Verifier side: decode the key and check the signature.
    let public = PublicKey::from_base64(&public_b64)?;
    public.verify(msg, ctx, &sig)?;
    println!("signature verified ({} bytes)", sig.to_bytes().len());

    // A different message or context fails.
    assert!(public.verify(b"invoice 42: 999.00 EUR", ctx, &sig).is_err());
    assert!(public.verify(msg, b"example/other/v1", &sig).is_err());
    println!("tampered message rejected");
    Ok(())
}
