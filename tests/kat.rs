//! Known-answer test for the Ed25519 half against RFC 8032, and strict
//! public key decoding.
//!
//! A composite secret key is the 32-byte ML-DSA-65 seed followed by the
//! 32-byte Ed25519 secret key (RFC 10073). Using the RFC 8032 "TEST 1"
//! secret key as the second half must reproduce the RFC 8032 public key as
//! the last 32 bytes of the composite public key.

use xenseal::composite::{KeyPair, PublicKey, MLDSA65_PUBLIC_KEY_LEN, SECRET_KEY_LEN};

const RFC8032_TEST1_SK: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_TEST1_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn kat_key() -> KeyPair {
    let mut sk = [0u8; SECRET_KEY_LEN];
    for (i, b) in sk[..32].iter_mut().enumerate() {
        *b = i as u8;
    }
    sk[32..].copy_from_slice(&hex::decode(RFC8032_TEST1_SK).unwrap());
    KeyPair::from_secret_bytes(&sk)
}

#[test]
fn ed25519_half_matches_rfc8032() {
    let pk = kat_key().public_key();
    assert_eq!(
        hex::encode(&pk.as_bytes()[MLDSA65_PUBLIC_KEY_LEN..]),
        RFC8032_TEST1_PK
    );
}

#[test]
fn rejects_non_canonical_and_small_order_ed25519_keys() {
    let mut bytes = kat_key().public_key().as_bytes().to_vec();
    let ed = MLDSA65_PUBLIC_KEY_LEN..;

    // y = 3 is a full-order point; encode it as y + p (still < 2^255), which
    // decompresses to the same point but is not the canonical encoding.
    let mut y = [0u8; 32];
    y[0] = 0xed + 3; // p = 2^255 - 19 = ed ff .. ff 7f (little-endian)
    y[1..31].fill(0xff);
    y[31] = 0x7f;
    bytes[ed.clone()].copy_from_slice(&y);
    assert!(PublicKey::from_bytes(&bytes).is_err(), "y + p encoding");

    let mut canon = [0u8; 32];
    canon[0] = 3;
    bytes[ed.clone()].copy_from_slice(&canon);
    assert!(PublicKey::from_bytes(&bytes).is_ok(), "canonical y = 3");

    let mut ident = [0u8; 32];
    ident[0] = 1;
    bytes[ed].copy_from_slice(&ident);
    assert!(PublicKey::from_bytes(&bytes).is_err(), "identity point");
}
