//! Interoperability check against an independent implementation (OpenSSL 3.5+).
//!
//! OpenSSL 3.5 implements ML-DSA-65 (FIPS 204) and Ed25519 but not the
//! RFC 10073 composite, so the composite is checked through its two
//! components. Both directions are exercised by `scripts/openssl-crosscheck.sh`:
//!
//! * `export <dir>`: xenseal signs; this writes the message representative
//!   `M'`, both component public keys as SPKI PEM and both component
//!   signatures, so OpenSSL can verify each half on its own.
//! * `verify <dir>`: OpenSSL signed `M'` with its own fresh keys; this
//!   assembles the composite public key and signature and checks that
//!   xenseal's composite verifier accepts them (and rejects a tampered copy).
//!
//! Run: `cargo run --example openssl_crosscheck -- export /tmp/x`

use sha2::{Digest, Sha512};
use std::{env, fs, path::Path, process::ExitCode};
use xenseal::composite::{
    CompositeSignature, KeyPair, PublicKey, ED25519_PUBLIC_KEY_LEN, LABEL, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN, PREFIX,
};

const MESSAGE: &[u8] = b"xenseal <-> OpenSSL interoperability check\n";
const CTX: &[u8] = b"xenseal/crosscheck/v1";

/// DER prefix of a SubjectPublicKeyInfo for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18).
const MLDSA65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// DER prefix of a SubjectPublicKeyInfo for id-Ed25519 (1.3.101.112).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// RFC 10073 message representative, rebuilt here from the published
/// constants so the check does not depend on library internals.
fn m_prime() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(CTX.len() as u8);
    m.extend_from_slice(CTX);
    m.extend_from_slice(&Sha512::digest(MESSAGE));
    m
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn strip_prefix<'a>(der: &'a [u8], prefix: &[u8], len: usize, what: &str) -> &'a [u8] {
    assert!(
        der.len() == prefix.len() + len && der.starts_with(prefix),
        "{what}: unexpected SPKI encoding"
    );
    &der[prefix.len()..]
}

fn export(dir: &Path) {
    let kp = KeyPair::generate().expect("keygen");
    let sig = kp.sign(MESSAGE, CTX).expect("sign");
    let pk = kp.public_key();
    let (pq_pk, ed_pk) = pk.as_bytes().split_at(MLDSA65_PUBLIC_KEY_LEN);
    let sig_bytes = sig.to_bytes();
    let (pq_sig, ed_sig) = sig_bytes.split_at(MLDSA65_SIGNATURE_LEN);

    let mut spki = MLDSA65_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pq_pk);
    fs::write(dir.join("mldsa.pub.pem"), pem("PUBLIC KEY", &spki)).unwrap();
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(ed_pk);
    fs::write(dir.join("ed25519.pub.pem"), pem("PUBLIC KEY", &spki)).unwrap();

    fs::write(dir.join("mprime.bin"), m_prime()).unwrap();
    fs::write(dir.join("mldsa.sig"), pq_sig).unwrap();
    fs::write(dir.join("ed25519.sig"), ed_sig).unwrap();
    fs::write(dir.join("label.txt"), LABEL).unwrap();
    println!(
        "exported xenseal composite signature components to {}",
        dir.display()
    );
}

fn verify(dir: &Path) -> bool {
    let read = |name: &str| fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let pq_der = read("ossl-mldsa.pub.der");
    let ed_der = read("ossl-ed25519.pub.der");
    let mut pk = strip_prefix(
        &pq_der,
        &MLDSA65_SPKI_PREFIX,
        MLDSA65_PUBLIC_KEY_LEN,
        "ML-DSA",
    )
    .to_vec();
    pk.extend_from_slice(strip_prefix(
        &ed_der,
        &ED25519_SPKI_PREFIX,
        ED25519_PUBLIC_KEY_LEN,
        "Ed25519",
    ));
    let mut sig = read("ossl-mldsa.sig");
    sig.extend_from_slice(&read("ossl-ed25519.sig"));

    let pk = PublicKey::from_bytes(&pk).expect("OpenSSL public keys form a valid composite key");
    let good = CompositeSignature::from_bytes(&sig).expect("signature length");
    let ok = pk.verify(MESSAGE, CTX, &good).is_ok();
    println!("xenseal verifies the OpenSSL-made composite signature: {ok}");

    let mut bad = sig.clone();
    bad[10] ^= 1;
    let bad = CompositeSignature::from_bytes(&bad).expect("signature length");
    let rejected = pk.verify(MESSAGE, CTX, &bad).is_err();
    println!("xenseal rejects a tampered copy: {rejected}");
    let wrong_ctx = pk.verify(MESSAGE, b"other", &good).is_err();
    println!("xenseal rejects the wrong context: {wrong_ctx}");
    ok && rejected && wrong_ctx
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1..3) {
        Some([cmd, dir]) if cmd == "export" => {
            export(Path::new(dir));
            ExitCode::SUCCESS
        }
        Some([cmd, dir]) if cmd == "mprime" => {
            fs::write(Path::new(dir).join("mprime.bin"), m_prime()).unwrap();
            fs::write(Path::new(dir).join("label.txt"), LABEL).unwrap();
            ExitCode::SUCCESS
        }
        Some([cmd, dir]) if cmd == "verify" => {
            if verify(Path::new(dir)) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!("usage: openssl_crosscheck (export|mprime|verify) <dir>");
            ExitCode::from(2)
        }
    }
}
