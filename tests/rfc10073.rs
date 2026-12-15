//! Official test vectors from the IETF LAMPS working group.
//!
//! `tests/data/rfc10073.json` is copied from
//! <https://github.com/lamps-wg/draft-composite-sigs> (`src/testvectors.json`
//! at the commit cited by RFC 10073; see the `source` field). It holds the
//! `id-MLDSA65-Ed25519-SHA512` composite entry and the plain `id-ML-DSA-65`
//! entry. Signing is randomized, so the published signatures cannot be
//! recomputed; instead we check that
//!
//! * the published secret key derives exactly the published public key,
//! * the published signatures verify (with and without context), and
//! * any change to message, context or signature makes them fail, and
//! * our PKCS#8 and SubjectPublicKeyInfo encodings match the published
//!   `sk_pkcs8` and the key inside the published certificate, whose
//!   composite self-signature verifies with our code.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use xenseal::composite::{
    CompositeSignature, KeyPair, PublicKey, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
    SECRET_KEY_LEN, SIGNATURE_LEN,
};
use xenseal::pkix::SPKI_DER_LEN;

#[derive(Deserialize)]
struct File {
    m: String,
    ctx: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: String,
    pk: String,
    sk: String,
    s: String,
    s_with_context: String,
    #[serde(default)]
    x5c: Option<String>,
    #[serde(default)]
    sk_pkcs8: Option<String>,
}

fn load() -> File {
    let raw = include_str!("data/rfc10073.json");
    serde_json::from_str(raw).unwrap()
}

fn case<'a>(f: &'a File, id: &str) -> &'a Case {
    f.tests.iter().find(|c| c.tc_id == id).expect(id)
}

fn d(s: &str) -> Vec<u8> {
    STANDARD.decode(s).unwrap()
}

#[test]
fn composite_mldsa65_ed25519_sha512() {
    let f = load();
    let c = case(&f, "id-MLDSA65-Ed25519-SHA512");
    let m = d(&f.m);
    let ctx = d(&f.ctx);

    let sk: [u8; SECRET_KEY_LEN] = d(&c.sk).try_into().unwrap();
    let kp = KeyPair::from_secret_bytes(&sk);
    assert_eq!(kp.public_key().as_bytes(), &d(&c.pk)[..], "pk from sk");

    let pk = PublicKey::from_bytes(&d(&c.pk)).unwrap();
    let s = CompositeSignature::from_bytes(&d(&c.s)).unwrap();
    let s_ctx = CompositeSignature::from_bytes(&d(&c.s_with_context)).unwrap();
    assert_eq!(s.to_bytes().len(), SIGNATURE_LEN);

    pk.verify(&m, b"", &s).expect("s, empty ctx");
    pk.verify(&m, &ctx, &s_ctx).expect("sWithContext");

    assert!(pk.verify(&m, &ctx, &s).is_err(), "s with ctx");
    assert!(
        pk.verify(&m, b"", &s_ctx).is_err(),
        "sWithContext without ctx"
    );
    let mut m2 = m.clone();
    m2[0] ^= 1;
    assert!(pk.verify(&m2, b"", &s).is_err(), "changed message");

    // Flip a bit in the ML-DSA part and in the Ed25519 part separately.
    for i in [
        0,
        MLDSA65_SIGNATURE_LEN / 2,
        MLDSA65_SIGNATURE_LEN,
        SIGNATURE_LEN - 1,
    ] {
        let mut raw = s.to_bytes();
        raw[i] ^= 1;
        let bad = CompositeSignature::from_bytes(&raw).unwrap();
        assert!(pk.verify(&m, b"", &bad).is_err(), "byte {i}");
    }

    // Our own signatures with this key verify too.
    let ours = kp.sign(&m, &ctx).unwrap();
    pk.verify(&m, &ctx, &ours).unwrap();
}

#[test]
fn plain_mldsa65_key_derivation_matches() {
    // The composite secret key starts with the ML-DSA-65 seed. Using the
    // official plain ML-DSA-65 seed must give the official ML-DSA-65 public
    // key as the first 1952 bytes of our composite public key.
    let f = load();
    let c = case(&f, "id-ML-DSA-65");
    let seed = d(&c.sk);
    assert_eq!(seed.len(), 32);
    let mut sk = [0u8; SECRET_KEY_LEN];
    sk[..32].copy_from_slice(&seed);
    sk[32..].fill(7);
    let pk = KeyPair::from_secret_bytes(&sk).public_key();
    assert_eq!(&pk.as_bytes()[..MLDSA65_PUBLIC_KEY_LEN], &d(&c.pk)[..]);
}

/// Splits one DER TLV off the front of `der`: returns (tag, whole TLV, value,
/// rest). Test helper only; supports the definite lengths a certificate uses.
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    let tag = der[0];
    let (len, hdr) = match der[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (der[2] as usize, 3),
        0x82 => (((der[2] as usize) << 8) | der[3] as usize, 4),
        other => panic!("unsupported DER length byte {other:#x}"),
    };
    (
        tag,
        &der[..hdr + len],
        &der[hdr..hdr + len],
        &der[hdr + len..],
    )
}

#[test]
fn pkcs8_matches_official_encoding() {
    let f = load();
    let c = case(&f, "id-MLDSA65-Ed25519-SHA512");
    let official = d(c.sk_pkcs8.as_ref().expect("skPkcs8 in test data"));
    let kp = KeyPair::try_from_secret_slice(&d(&c.sk)).unwrap();
    assert_eq!(&kp.to_pkcs8_der()[..], &official[..], "PKCS#8 bytes");
    let back = KeyPair::from_pkcs8_der(&official).unwrap();
    assert_eq!(back.public_key().as_bytes(), &d(&c.pk)[..]);
}

#[test]
fn official_certificate_spki_and_self_signature() {
    let f = load();
    let c = case(&f, "id-MLDSA65-Ed25519-SHA512");
    let cert = d(c.x5c.as_ref().expect("x5c in test data"));

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
    let (tag, _, body, rest) = tlv(&cert);
    assert!(tag == 0x30 && rest.is_empty());
    let (_, tbs, _, body) = tlv(body);
    let (_, _, _, body) = tlv(body); // signatureAlgorithm
    let (tag, _, sig_bits, rest) = tlv(body);
    assert!(tag == 0x03 && rest.is_empty() && sig_bits[0] == 0);

    // The certificate is self-signed with the published key, so our SPKI
    // encoding of that key must appear in the TBSCertificate.
    let pk = PublicKey::from_bytes(&d(&c.pk)).unwrap();
    let spki = pk.to_spki_der();
    assert_eq!(spki.len(), SPKI_DER_LEN);
    let at = tbs
        .windows(spki.len())
        .position(|w| w == &spki[..])
        .expect("our SPKI encoding inside the official certificate");
    let parsed = PublicKey::from_spki_der(&tbs[at..at + spki.len()]).unwrap();
    assert_eq!(parsed, pk);

    // X.509 signatures use the empty context.
    let sig = CompositeSignature::from_bytes(&sig_bits[1..]).unwrap();
    pk.verify(tbs, b"", &sig)
        .expect("certificate self-signature");
    let mut bad = tbs.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(pk.verify(&bad, b"", &sig).is_err());
}
