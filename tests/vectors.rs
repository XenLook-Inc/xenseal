//! Fixed test vectors for this crate.
//!
//! `tests/vectors.json` holds composite keys derived from fixed secret keys,
//! signatures, and one seal. Because ML-DSA signing is randomized,
//! signatures cannot be recomputed byte for byte; the vectors check that key
//! derivation is stable and that previously produced signatures and seals
//! still verify (and that tampered ones do not). They are meant for other
//! implementations of the seal format, too.
//!
//! Regenerate with `cargo test --test vectors -- --ignored regenerate`
//! (only when the format version changes).

use serde::{Deserialize, Serialize};
use xenseal::composite::SECRET_KEY_LEN;
use xenseal::{CompositeSignature, KeyPair, PublicKey, Seal, SealOptions};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.json");

#[derive(Serialize, Deserialize)]
struct Vectors {
    comment: String,
    signatures: Vec<SigVector>,
    seal: SealVector,
}

#[derive(Serialize, Deserialize)]
struct SigVector {
    secret_key: String,
    public_key: String,
    fingerprint: String,
    msg: String,
    ctx: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
struct SealVector {
    secret_key: String,
    content: String,
    seal_json: String,
}

fn sk(h: &str) -> [u8; SECRET_KEY_LEN] {
    hex::decode(h).unwrap().try_into().unwrap()
}

fn load() -> Vectors {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
fn key_derivation_is_stable() {
    for v in load().signatures {
        let kp = KeyPair::from_secret_bytes(&sk(&v.secret_key));
        assert_eq!(hex::encode(kp.public_key().as_bytes()), v.public_key);
        assert_eq!(kp.public_key().fingerprint(), v.fingerprint);
    }
}

#[test]
fn stored_signatures_verify() {
    for v in load().signatures {
        let pk = PublicKey::from_bytes(&hex::decode(&v.public_key).unwrap()).unwrap();
        let sig = CompositeSignature::from_bytes(&hex::decode(&v.signature).unwrap()).unwrap();
        let msg = hex::decode(&v.msg).unwrap();
        let ctx = hex::decode(&v.ctx).unwrap();
        pk.verify(&msg, &ctx, &sig).unwrap();

        // Flip one bit in every 97th byte, one position at a time.
        let raw = sig.to_bytes();
        for i in (0..raw.len()).step_by(97) {
            let mut bad = raw.clone();
            bad[i] ^= 0x01;
            let bad = CompositeSignature::from_bytes(&bad).unwrap();
            assert!(pk.verify(&msg, &ctx, &bad).is_err(), "byte {i}");
        }
    }
}

#[test]
fn stored_seal_verifies() {
    let v = load().seal;
    let pk = KeyPair::from_secret_bytes(&sk(&v.secret_key)).public_key();
    let content = hex::decode(&v.content).unwrap();
    let seal = Seal::from_json(&v.seal_json).unwrap();
    seal.verify_bytes(&pk, &content).unwrap();
    // Re-serialising gives back the stored document byte for byte.
    assert_eq!(seal.to_json(), v.seal_json);
    let mut other = content.clone();
    other.push(0);
    assert!(seal.verify_bytes(&pk, &other).is_err());
}

#[test]
#[ignore = "writes tests/vectors.json"]
fn regenerate() {
    let cases: [(&[u8], &[u8], u8); 3] = [
        (b"", b"", 0x00),
        (b"hello, world", b"example/v1", 0x11),
        (&[0xff; 1000], &[0x41; 255], 0x42),
    ];
    let mut signatures = Vec::new();
    for (msg, ctx, fill) in cases {
        let mut s = [0u8; SECRET_KEY_LEN];
        for (i, b) in s.iter_mut().enumerate() {
            *b = fill ^ (i as u8);
        }
        let kp = KeyPair::from_secret_bytes(&s);
        signatures.push(SigVector {
            secret_key: hex::encode(s),
            public_key: hex::encode(kp.public_key().as_bytes()),
            fingerprint: kp.public_key().fingerprint(),
            msg: hex::encode(msg),
            ctx: hex::encode(ctx),
            signature: hex::encode(kp.sign(msg, ctx).unwrap().to_bytes()),
        });
    }

    let s = [0x5au8; SECRET_KEY_LEN];
    let content = b"xenseal test content\n";
    let seal = Seal::sign_bytes(
        &KeyPair::from_secret_bytes(&s),
        content,
        SealOptions::new()
            .name("test.txt")
            .media_type("text/plain")
            .signed_at(1_800_000_000),
    )
    .unwrap();
    let out = Vectors {
        comment: "xenseal test vectors, algorithm id-MLDSA65-Ed25519-SHA512 (RFC 10073). \
                  Byte strings are lowercase hex. Secret keys are test values: never use \
                  them for real keys."
            .into(),
        signatures,
        seal: SealVector {
            secret_key: hex::encode(s),
            content: hex::encode(content),
            seal_json: seal.to_json(),
        },
    };
    std::fs::write(PATH, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
}
