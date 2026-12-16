//! ML-DSA-65 backend selection.
//!
//! The composite construction in [`crate::composite`] needs four ML-DSA-65
//! operations: key generation from the 32-byte seed `xi`, hedged signing
//! with a context string, public-key decoding, and verification with a
//! context string. This module provides them from one of three
//! implementations, chosen at compile time:
//!
//! | feature           | crate              | notes                                   |
//! |-------------------|--------------------|-----------------------------------------|
//! | *(default)*       | `ml-dsa` (RustCrypto) | pure Rust, all targets incl. wasm32 |
//! | `backend-libcrux` | `libcrux-ml-dsa`   | pure Rust, all targets incl. wasm32     |
//! | `backend-aws-lc`  | `aws-lc-rs`        | C/assembly via AWS-LC, native only      |
//!
//! If more than one backend feature is enabled, `backend-aws-lc` wins over
//! `backend-libcrux`, which wins over the default. The Ed25519 half and the
//! composite encoding do not depend on the backend; signatures and keys are
//! byte-for-byte interchangeable between backends (checked in the tests
//! below and in CI).

#![allow(dead_code)]

/// Length of an encoded ML-DSA-65 public key.
pub(crate) const PK_LEN: usize = 1952;
/// Length of an encoded ML-DSA-65 signature.
pub(crate) const SIG_LEN: usize = 3309;

/// The ML-DSA-65 implementation this build uses: `"rustcrypto"`,
/// `"libcrux"` or `"aws-lc"`.
#[cfg(feature = "backend-aws-lc")]
pub const NAME: &str = "aws-lc";
/// The ML-DSA-65 implementation this build uses: `"rustcrypto"`,
/// `"libcrux"` or `"aws-lc"`.
#[cfg(all(feature = "backend-libcrux", not(feature = "backend-aws-lc")))]
pub const NAME: &str = "libcrux";
/// The ML-DSA-65 implementation this build uses: `"rustcrypto"`,
/// `"libcrux"` or `"aws-lc"`.
#[cfg(not(any(feature = "backend-libcrux", feature = "backend-aws-lc")))]
pub const NAME: &str = "rustcrypto";

#[cfg(feature = "backend-aws-lc")]
pub(crate) use self::awslc::{Signer, Verifier};
#[cfg(all(feature = "backend-libcrux", not(feature = "backend-aws-lc")))]
pub(crate) use self::libcrux::{Signer, Verifier};
#[cfg(not(any(feature = "backend-libcrux", feature = "backend-aws-lc")))]
pub(crate) use self::rustcrypto::{Signer, Verifier};

/// RustCrypto `ml-dsa`. Always compiled: it is the default backend and the
/// reference the other backends are cross-checked against in tests.
pub(crate) mod rustcrypto {
    use super::PK_LEN;
    use ml_dsa::MlDsa65;

    pub(crate) struct Signer(Box<ml_dsa::SigningKey<MlDsa65>>);

    impl Signer {
        pub(crate) fn from_seed(xi: &[u8; 32]) -> (Self, [u8; PK_LEN]) {
            let seed = zeroize::Zeroizing::new(ml_dsa::Seed::from(*xi));
            let sk = Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed));
            let mut pk = [0u8; PK_LEN];
            pk.copy_from_slice(sk.expanded_key().verifying_key().encode().as_slice());
            (Self(sk), pk)
        }

        pub(crate) fn sign(&self, m: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
            let sig = self
                .0
                .expanded_key()
                .sign_randomized(m, ctx, &mut getrandom::SysRng)
                .ok()?;
            Some(sig.encode().to_vec())
        }
    }

    #[derive(Clone)]
    pub(crate) struct Verifier(Box<ml_dsa::VerifyingKey<MlDsa65>>);

    impl Verifier {
        pub(crate) fn from_bytes(pk: &[u8]) -> Option<Self> {
            let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(pk).ok()?;
            let vk = Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded));
            // Every ML-DSA public key byte string decodes; make sure it
            // encodes back to the same bytes so the key has exactly one
            // encoding.
            (vk.encode().as_slice() == pk).then_some(Self(vk))
        }

        pub(crate) fn verify(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
            match ml_dsa::Signature::<MlDsa65>::try_from(sig) {
                Ok(s) => self.0.verify_with_context(m, ctx, &s),
                Err(_) => false,
            }
        }
    }
}

/// Cryspen `libcrux-ml-dsa`.
#[cfg(feature = "backend-libcrux")]
pub(crate) mod libcrux {
    use super::{PK_LEN, SIG_LEN};
    use libcrux_ml_dsa::ml_dsa_65 as m65;
    use zeroize::Zeroize;

    pub(crate) struct Signer(m65::MLDSA65SigningKey);

    impl Drop for Signer {
        fn drop(&mut self) {
            self.0.as_mut_slice().zeroize();
        }
    }

    impl Signer {
        pub(crate) fn from_seed(xi: &[u8; 32]) -> (Self, [u8; PK_LEN]) {
            // libcrux takes the seed by value; the copy it makes cannot be
            // wiped from here (documented in the README).
            let mut kp = m65::generate_key_pair(*xi);
            let mut pk = [0u8; PK_LEN];
            pk.copy_from_slice(kp.verification_key.as_slice());
            let sk = core::mem::replace(&mut kp.signing_key, m65::MLDSA65SigningKey::zero());
            (Self(sk), pk)
        }

        pub(crate) fn sign(&self, m: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
            // Hedged signing (FIPS 204 Algorithm 2 with fresh `rnd`).
            let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut rnd[..]).ok()?;
            let sig = m65::sign(&self.0, m, ctx, *rnd).ok()?;
            Some(sig.as_slice().to_vec())
        }
    }

    #[derive(Clone)]
    pub(crate) struct Verifier(Box<m65::MLDSA65VerificationKey>);

    impl Verifier {
        pub(crate) fn from_bytes(pk: &[u8]) -> Option<Self> {
            // pk = rho (32) || t1 packed at 10 bits per coefficient with no
            // padding bits, so every 1952-byte string is the unique
            // encoding of exactly one key: no re-encoding check is needed.
            let pk: [u8; PK_LEN] = pk.try_into().ok()?;
            Some(Self(Box::new(m65::MLDSA65VerificationKey::new(pk))))
        }

        pub(crate) fn verify(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
            let Ok(sig) = <[u8; SIG_LEN]>::try_from(sig) else {
                return false;
            };
            m65::verify(&self.0, m, ctx, &m65::MLDSA65Signature::new(sig)).is_ok()
        }
    }
}

/// AWS-LC via `aws-lc-rs` (non-FIPS build).
///
/// The FIPS build of AWS-LC rejects a non-empty ML-DSA context string, and
/// RFC 10073 always signs with `ctx = Label`, so this backend uses the
/// regular (non-FIPS) AWS-LC and makes no FIPS claim.
#[cfg(feature = "backend-aws-lc")]
pub(crate) mod awslc {
    use super::{PK_LEN, SIG_LEN};
    use aws_lc_rs::signature::{
        KeyPair as _, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, ML_DSA_65, ML_DSA_65_SIGNING,
    };

    pub(crate) struct Signer(PqdsaKeyPair);

    impl Signer {
        pub(crate) fn from_seed(xi: &[u8; 32]) -> (Self, [u8; PK_LEN]) {
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, xi)
                .expect("ML-DSA-65 key generation from a 32-byte seed cannot fail");
            let mut pk = [0u8; PK_LEN];
            pk.copy_from_slice(kp.public_key().as_ref());
            (Self(kp), pk)
        }

        pub(crate) fn sign(&self, m: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
            let mut sig = vec![0u8; SIG_LEN];
            let n = self.0.sign_with_context(m, ctx, &mut sig).ok()?;
            (n == SIG_LEN).then_some(sig)
        }
    }

    #[derive(Clone)]
    pub(crate) struct Verifier(ParsedPublicKey);

    impl Verifier {
        pub(crate) fn from_bytes(pk: &[u8]) -> Option<Self> {
            if pk.len() != PK_LEN {
                return None;
            }
            ParsedPublicKey::new(&ML_DSA_65, pk).ok().map(Self)
        }

        pub(crate) fn verify(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
            match PqdsaVerifier::new(&self.0) {
                Ok(v) => v.verify_with_context(m, ctx, sig).is_ok(),
                Err(_) => false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Cross-checks every compiled backend against RustCrypto.

    use super::rustcrypto as rc;

    const CTX: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

    fn seeds() -> impl Iterator<Item = [u8; 32]> {
        (0u8..4).map(|i| [i.wrapping_mul(37).wrapping_add(1); 32])
    }

    #[test]
    fn selected_backend_matches_rustcrypto() {
        for xi in seeds() {
            let (rs, rpk) = rc::Signer::from_seed(&xi);
            let (s, pk) = super::Signer::from_seed(&xi);
            assert_eq!(pk, rpk, "public key differs for {}", super::NAME);

            let m = b"xenseal backend cross-check";
            let sig = s.sign(m, CTX).expect("sign");
            assert!(rc::Verifier::from_bytes(&rpk).unwrap().verify(m, CTX, &sig));
            assert!(!rc::Verifier::from_bytes(&rpk)
                .unwrap()
                .verify(m, b"other", &sig));

            let rsig = rs.sign(m, CTX).expect("sign");
            let v = super::Verifier::from_bytes(&pk).expect("decode");
            assert!(v.verify(m, CTX, &rsig));
            assert!(!v.verify(b"tampered", CTX, &rsig));
            assert!(!v.verify(m, b"other", &rsig));
            assert!(!v.verify(m, CTX, &rsig[..super::SIG_LEN - 1]));
        }
    }

    #[test]
    fn rejects_wrong_lengths() {
        assert!(super::Verifier::from_bytes(&[0u8; super::PK_LEN - 1]).is_none());
        assert!(super::Verifier::from_bytes(&[0u8; super::PK_LEN + 1]).is_none());
    }

    #[cfg(feature = "backend-libcrux")]
    #[test]
    fn libcrux_matches_rustcrypto() {
        use super::libcrux as lc;
        for xi in seeds() {
            let (_, rpk) = rc::Signer::from_seed(&xi);
            let (s, pk) = lc::Signer::from_seed(&xi);
            assert_eq!(pk, rpk);
            let sig = s.sign(b"m", CTX).unwrap();
            assert!(rc::Verifier::from_bytes(&rpk)
                .unwrap()
                .verify(b"m", CTX, &sig));
        }
    }

    #[cfg(feature = "backend-aws-lc")]
    #[test]
    fn awslc_matches_rustcrypto() {
        use super::awslc as aw;
        for xi in seeds() {
            let (_, rpk) = rc::Signer::from_seed(&xi);
            let (s, pk) = aw::Signer::from_seed(&xi);
            assert_eq!(pk, rpk);
            let sig = s.sign(b"m", CTX).unwrap();
            assert!(rc::Verifier::from_bytes(&rpk)
                .unwrap()
                .verify(b"m", CTX, &sig));
        }
    }
}
