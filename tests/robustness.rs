//! Parsers must reject malformed input without panicking.
//!
//! A small deterministic mutation loop (no extra dependencies): start from a
//! valid encoding, flip, truncate, extend and splice bytes, and feed the
//! result to every parser. This is not a substitute for coverage-guided
//! fuzzing; it is a cheap, reproducible floor that runs in CI.

use xenseal::composite::{CompositeSignature, KeyPair, PublicKey};
use xenseal::seal::{Seal, SealOptions};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(5) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            2 => v.truncate(rng.below(v.len() + 1)),
            3 => v.push(rng.next() as u8),
            _ if !v.is_empty() => {
                let i = rng.below(v.len());
                v.insert(i, rng.next() as u8);
            }
            _ => {}
        }
    }
    v
}

fn keys() -> KeyPair {
    KeyPair::from_secret_bytes(&[3u8; 64])
}

const ROUNDS: usize = 3000;

#[test]
fn spki_and_pkcs8_der() {
    let k = keys();
    let spki = k.public_key().to_spki_der();
    let pkcs8 = k.to_pkcs8_der();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..ROUNDS {
        let m = mutate(&mut rng, &spki);
        if let Ok(pk) = PublicKey::from_spki_der(&m) {
            assert_eq!(pk.to_spki_der(), m, "accepted a non-canonical SPKI");
        }
        let m = mutate(&mut rng, &pkcs8);
        if let Ok(kp) = KeyPair::from_pkcs8_der(&m) {
            assert_eq!(
                &kp.to_pkcs8_der()[..],
                &m[..],
                "accepted a non-canonical PKCS#8"
            );
        }
    }
}

#[test]
fn pem() {
    let k = keys();
    let pub_pem = k.public_key().to_pem();
    let priv_pem = k.to_pkcs8_pem();
    let mut rng = Rng(42);
    for _ in 0..ROUNDS {
        let m = mutate(&mut rng, pub_pem.as_bytes());
        if let Ok(s) = std::str::from_utf8(&m) {
            let _ = PublicKey::from_pem(s);
        }
        let m = mutate(&mut rng, priv_pem.as_bytes());
        if let Ok(s) = std::str::from_utf8(&m) {
            let _ = KeyPair::from_pkcs8_pem(s);
        }
    }
}

#[test]
fn raw_keys_and_signatures() {
    let k = keys();
    let pk = k.public_key().as_bytes().to_vec();
    let sig = k.sign(b"m", b"").unwrap().to_bytes();
    let mut rng = Rng(7);
    for _ in 0..ROUNDS {
        let _ = PublicKey::from_bytes(&mutate(&mut rng, &pk));
        if let Ok(s) = CompositeSignature::from_bytes(&mutate(&mut rng, &sig)) {
            let _ = k.public_key().verify(b"m", b"", &s);
        }
    }
}

#[test]
fn seal_json() {
    let k = keys();
    let json = Seal::sign_bytes(&k, b"content", SealOptions::new().name("a.txt"))
        .unwrap()
        .to_json();
    let mut rng = Rng(1234);
    for _ in 0..ROUNDS {
        let m = mutate(&mut rng, json.as_bytes());
        if let Ok(s) = std::str::from_utf8(&m) {
            if let Ok(seal) = Seal::from_json(s) {
                // Whatever parsed must not verify unless it is still the
                // original seal over the original content.
                if seal.verify_bytes(&k.public_key(), b"content").is_ok() {
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(s).unwrap(),
                        serde_json::from_str::<serde_json::Value>(&json).unwrap()
                    );
                }
            }
        }
    }
}

#[test]
fn random_bytes() {
    let mut rng = Rng(99);
    for _ in 0..ROUNDS {
        let len = rng.below(2100);
        let v: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = PublicKey::from_spki_der(&v);
        let _ = KeyPair::from_pkcs8_der(&v);
        let _ = PublicKey::from_bytes(&v);
        let _ = CompositeSignature::from_bytes(&v);
        if let Ok(s) = std::str::from_utf8(&v) {
            let _ = Seal::from_json(s);
        }
    }
}
