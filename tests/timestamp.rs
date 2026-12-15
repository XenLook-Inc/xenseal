//! RFC 3161 timestamp binding.
//!
//! `tests/data/timestamp.json` holds a seal and tokens issued for it by a
//! throwaway local test TSA (`openssl ts`). The SHA-512 token also passes
//! `openssl ts -verify -digest <imprintHex> -token_in` against the CA in the
//! fixture; xenseal itself only checks the binding.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use xenseal::composite::KeyPair;
use xenseal::seal::{Seal, SealError, SealOptions, MAX_TIMESTAMP_LEN};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    seal: serde_json::Value,
    content: String,
    imprint_hex: String,
    token_sha512: String,
    token_sha256: String,
}

fn load() -> (Seal, Fixture) {
    let f: Fixture =
        serde_json::from_str(include_str!("data/timestamp.json")).expect("fixture parses");
    let seal = Seal::from_json(&f.seal.to_string()).expect("seal parses");
    (seal, f)
}

fn token(b64: &str) -> Vec<u8> {
    STANDARD.decode(b64).unwrap()
}

#[test]
fn imprint_is_sha512_of_signature() {
    let (seal, f) = load();
    assert_eq!(hex::encode(seal.timestamp_imprint()), f.imprint_hex);
}

#[test]
fn attaches_matching_token_and_round_trips() {
    let (seal, f) = load();
    let tok = token(&f.token_sha512);
    let seal = seal.with_timestamp(&tok).expect("token matches");
    assert_eq!(seal.timestamp_token(), Some(&tok[..]));
    let gen = seal.timestamp_gen_time_unverified().unwrap();
    assert!(gen.len() >= 15 && gen.ends_with('Z'), "{gen}");

    let json = seal.to_json();
    assert!(json.contains("\"timestamp\""));
    let back = Seal::from_json(&json).expect("round trip");
    assert_eq!(back.timestamp_token(), Some(&tok[..]));

    // The seal itself still verifies; the token does not affect it.
    let keys = KeyPair::from_secret_bytes(&[7u8; 64]);
    back.verify_bytes(&keys.public_key(), f.content.as_bytes())
        .expect("seal verifies");
}

#[test]
fn rejects_token_for_another_seal() {
    let (_, f) = load();
    let keys = KeyPair::from_secret_bytes(&[7u8; 64]);
    let other = Seal::sign_bytes(&keys, b"other", SealOptions::new()).unwrap();
    // Same token pasted into another seal's JSON.
    let mut v: serde_json::Value = serde_json::from_str(&other.to_json()).unwrap();
    v["timestamp"] = URL_SAFE_NO_PAD.encode(token(&f.token_sha512)).into();
    // The seal still parses and verifies; the foreign token is reported.
    let pasted = Seal::from_json(&v.to_string()).expect("seal still parses");
    assert!(matches!(
        pasted.timestamp_status(),
        xenseal::TimestampStatus::Invalid(_)
    ));
    assert!(pasted.timestamp_token().is_none());
    assert!(pasted.timestamp_gen_time_unverified().is_none());
    pasted
        .verify_bytes(&keys.public_key(), b"other")
        .expect("seal verifies");

    assert!(matches!(
        other.with_timestamp(&token(&f.token_sha512)),
        Err(SealError::Format(_))
    ));
}

#[test]
fn rejects_non_sha512_imprint() {
    let (seal, f) = load();
    assert!(seal.with_timestamp(&token(&f.token_sha256)).is_err());
}

#[test]
fn rejects_damaged_tokens() {
    let (_, f) = load();
    let seal = || load().0;
    let tok = token(&f.token_sha512);
    assert!(seal().with_timestamp(&[]).is_err());
    assert!(seal().with_timestamp(&tok[..tok.len() - 1]).is_err());
    let mut extra = tok.clone();
    extra.push(0);
    assert!(seal().with_timestamp(&extra).is_err());
    // Flip every byte in turn. A flip inside the parts xenseal reads must be
    // rejected; a flip elsewhere (e.g. in the TSA's signature, which xenseal
    // does not check) may be accepted. Nothing may panic.
    let imprint = load().0.timestamp_imprint();
    for i in 0..tok.len() {
        let mut t = tok.clone();
        t[i] ^= 0x01;
        if let Ok(s) = seal().with_timestamp(&t) {
            assert_eq!(s.timestamp_imprint(), imprint);
            let pos = t.windows(64).position(|w| w == imprint);
            assert!(pos.is_some(), "accepted token lost the imprint (byte {i})");
        }
    }
    assert!(seal()
        .with_timestamp(&vec![0x30; MAX_TIMESTAMP_LEN + 1])
        .is_err());
}

/// DER TLV with a definite, minimal length.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}

/// Hand-built token for `imprint`. `signer_infos` is the content of the
/// signerInfos SET (empty = unsigned).
fn forged(imprint: &[u8], gen_time: &[u8], signer_infos: &[u8]) -> Vec<u8> {
    const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    const TST_INFO: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let alg = tlv(0x30, &tlv(0x06, SHA512));
    let tst = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            tlv(0x06, &[0x2a, 0x03]),
            tlv(0x30, &[alg.clone(), tlv(0x04, imprint)].concat()),
            tlv(0x02, &[0x2a]),
            tlv(0x18, gen_time),
        ]
        .concat(),
    );
    let encap = tlv(
        0x30,
        &[tlv(0x06, TST_INFO), tlv(0xa0, &tlv(0x04, &tst))].concat(),
    );
    let sd = tlv(
        0x30,
        &[
            tlv(0x02, &[3]),
            tlv(0x31, &alg),
            encap,
            tlv(0x31, signer_infos),
        ]
        .concat(),
    );
    tlv(0x30, &[tlv(0x06, SIGNED_DATA), tlv(0xa0, &sd)].concat())
}

#[test]
fn rejects_unsigned_and_malformed_forgeries() {
    let (seal, _) = load();
    let imprint = seal.timestamp_imprint();
    let dummy_signer = tlv(0x30, &tlv(0x02, &[1]));

    // No SignerInfo at all.
    assert!(load()
        .0
        .with_timestamp(&forged(&imprint, b"20261215093000Z", &[]))
        .is_err());
    // genTime that is not a GeneralizedTime.
    assert!(load()
        .0
        .with_timestamp(&forged(&imprint, b"\n<script>\x01 helloZ", &dummy_signer))
        .is_err());

    // Structurally complete token with a SignerInfo whose signature xenseal
    // does NOT check: accepted. This is the documented limit; verify the
    // TSA signature yourself before trusting the time.
    let s = load()
        .0
        .with_timestamp(&forged(&imprint, b"20261215093000Z", &dummy_signer))
        .expect("binding only");
    assert_eq!(s.timestamp_gen_time_unverified(), Some("20261215093000Z"));
}

#[test]
fn rejects_explicit_null_optional_fields() {
    let (seal, _) = load();
    for field in ["timestamp", "name", "media_type"] {
        let mut v: serde_json::Value = serde_json::from_str(&seal.to_json()).unwrap();
        v[field] = serde_json::Value::Null;
        assert!(Seal::from_json(&v.to_string()).is_err(), "{field}: null");
    }
}
