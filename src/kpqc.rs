//! **EXPERIMENTAL** hybrid suites with the Korean post-quantum signature
//! HAETAE (KpqC competition winner), behind the Cargo feature
//! `kpqc-experimental` (off by default).
//!
//! **Do not use this module for anything that matters yet.**
//!
//! * The HAETAE implementation is the [`kpqc`](https://crates.io/crates/kpqc)
//!   crate, a machine translation (C2Rust) of the HAETAE reference code. It
//!   is not an official CryptoLab release and has **not** been audited.
//! * `kpqc` 0.3.0 does **not** reproduce the signature bytes of the official
//!   HAETAE 1.1.2 known-answer file: its signer uses a different Gaussian
//!   sampler (`sample_gauss83`) from the 1.1.2 reference (`sample_gauss16`
//!   with a 64-entry CDT). `tests/kpqc_haetae_kat.rs` checks what does
//!   match: on all 100 mode-3 records, keys equal the official file, the
//!   official signatures verify under `kpqc`, and `kpqc`'s own output equals
//!   KpqC/kpqc-test-vectors commit `d75490b`. The official 1.1.2 C verifier
//!   accepting `kpqc` signatures was checked once by hand (100/100), not in
//!   CI. Whether the sampler difference is intended is not known.
//! * Seals: [`crate::Seal::sign_reader_kpqc`] and
//!   [`crate::Seal::verify_reader_kpqc`]. Key files: [`keyfile`] (with the
//!   `encryption` feature). The command-line tool supports these suites only
//!   when built with its own `kpqc-experimental` feature.
//! * Nothing here is KCMVP-validated. HAETAE is not (yet) an approved
//!   algorithm for KCMVP, and this crate is not a validated module.
//! * The suites below are xenseal's own constructions, modelled on RFC 10073
//!   composites. They have **no OID**, no IETF or TTA specification, and
//!   the encodings may change in any release.
//! * HAETAE needs operating-system randomness from `/dev/urandom` (Unix) or
//!   `BCryptGenRandom` (Windows); other targets, including `wasm32`, fail.
//!
//! # Suites
//!
//! | Suite | Components | Public key | Secret key | Signature |
//! |---|---|---|---|---|
//! | [`Suite::Haetae3Ed25519`] | HAETAE mode 3 + Ed25519 | 1505 B | 2145 B | 2414 B |
//! | [`Suite::MlDsa65Haetae3Ed25519`] | ML-DSA-65 + HAETAE mode 3 + Ed25519 | 3457 B | 2177 B | 5723 B |
//!
//! A signature is valid only if **every** component verifies.
//!
//! # Encoding
//!
//! Every public key, secret key and signature starts with a one-byte suite
//! tag (`0xE1`, `0xE2`), so a verifier picks the suite from the key and
//! signature themselves and rejects a mismatch. The components follow in
//! the order ML-DSA-65 (if present), HAETAE, Ed25519:
//!
//! * public key: `tag || [mldsa65_pk] || haetae3_pk || ed25519_pk`
//! * secret key: `tag || [mldsa65_seed(32)] || haetae3_sk(2112) || ed25519_sk(32)`
//!   (the HAETAE secret key starts with its public key)
//! * signature: `tag || [mldsa65_sig] || haetae3_sig || ed25519_sig`
//!
//! As in RFC 10073, every component signs the same message representative
//!
//! ```text
//! M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || SHA-512(M)
//! ```
//!
//! where `Label` is the suite's [`Suite::label`]. ML-DSA-65 and HAETAE sign
//! `M'` with their own context string set to `Label`; Ed25519 signs `M'`.
//! Because each suite has its own label, a component signature cannot be
//! lifted out and accepted as an RFC 10073 `id-MLDSA65-Ed25519-SHA512`
//! signature or as a signature of the other suite.
//!
//! ```
//! use xenseal::kpqc::{KeyPair, PublicKey, Signature, Suite};
//!
//! let keys = KeyPair::generate(Suite::Haetae3Ed25519)?;
//! let sig = keys.sign(b"hello", b"example.com/v1")?;
//!
//! // The verifier learns the suite from the encodings.
//! let pk = PublicKey::from_bytes(keys.public_key().as_bytes())?;
//! let sig = Signature::from_bytes(&sig.to_bytes())?;
//! pk.verify(b"hello", b"example.com/v1", &sig)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

use ed25519_dalek::Signer as _;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::b64;
use crate::backend;
use crate::composite::{SignError, VerifyError, MAX_CONTEXT_LEN, PREFIX};

#[cfg(feature = "encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "encryption")))]
pub mod keyfile;

/// HAETAE mode 3 public key length.
pub const HAETAE3_PUBLIC_KEY_LEN: usize = 1472;
/// HAETAE mode 3 secret key length.
pub const HAETAE3_SECRET_KEY_LEN: usize = 2112;
/// HAETAE mode 3 signature length.
pub const HAETAE3_SIGNATURE_LEN: usize = 2349;

const MLDSA65_PK: usize = backend::PK_LEN;
const MLDSA65_SIG: usize = backend::SIG_LEN;
const MLDSA65_SEED: usize = 32;
const ED_PK: usize = 32;
const ED_SK: usize = 32;
const ED_SIG: usize = 64;

/// An experimental KpqC hybrid suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// HAETAE mode 3 + Ed25519 (tag `0xE1`).
    Haetae3Ed25519,
    /// ML-DSA-65 + HAETAE mode 3 + Ed25519 (tag `0xE2`).
    MlDsa65Haetae3Ed25519,
}

impl Suite {
    /// Every suite, in tag order.
    pub const ALL: [Suite; 2] = [Suite::Haetae3Ed25519, Suite::MlDsa65Haetae3Ed25519];

    /// The one-byte tag that starts every encoding of this suite.
    pub const fn tag(self) -> u8 {
        match self {
            Suite::Haetae3Ed25519 => 0xE1,
            Suite::MlDsa65Haetae3Ed25519 => 0xE2,
        }
    }

    /// Looks a suite up by its tag.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0xE1 => Some(Suite::Haetae3Ed25519),
            0xE2 => Some(Suite::MlDsa65Haetae3Ed25519),
            _ => None,
        }
    }

    /// The domain-separation label (also the suite's algorithm name).
    pub const fn label(self) -> &'static str {
        match self {
            Suite::Haetae3Ed25519 => "XENSEAL-EXP-HAETAE3-Ed25519-SHA512",
            Suite::MlDsa65Haetae3Ed25519 => "XENSEAL-EXP-MLDSA65-HAETAE3-Ed25519-SHA512",
        }
    }

    /// Looks a suite up by its [`Suite::label`].
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.label() == label)
    }

    /// Whether the suite includes an ML-DSA-65 component.
    pub const fn has_mldsa(self) -> bool {
        matches!(self, Suite::MlDsa65Haetae3Ed25519)
    }

    const fn mldsa(self, len: usize) -> usize {
        if self.has_mldsa() {
            len
        } else {
            0
        }
    }

    /// Public key length, including the tag.
    pub const fn public_key_len(self) -> usize {
        1 + self.mldsa(MLDSA65_PK) + HAETAE3_PUBLIC_KEY_LEN + ED_PK
    }

    /// Secret key length, including the tag.
    pub const fn secret_key_len(self) -> usize {
        1 + self.mldsa(MLDSA65_SEED) + HAETAE3_SECRET_KEY_LEN + ED_SK
    }

    /// Signature length, including the tag.
    pub const fn signature_len(self) -> usize {
        1 + self.mldsa(MLDSA65_SIG) + HAETAE3_SIGNATURE_LEN + ED_SIG
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

fn message_representative(suite: Suite, ctx: &[u8], ph: &[u8; 64]) -> Vec<u8> {
    let label = suite.label().as_bytes();
    let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(label);
    // Cast is lossless: callers check ctx.len() <= 255.
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(ph);
    m
}

fn sha512(msg: &[u8]) -> [u8; 64] {
    Sha512::digest(msg).into()
}

fn haetae_sign(m: &[u8], sk: &[u8], label: &[u8]) -> Result<Vec<u8>, SignError> {
    let sig = kpqc::haetae3
        .sign_with_context(m, sk, label)
        .map_err(|_| SignError::Haetae)?;
    if sig.len() != HAETAE3_SIGNATURE_LEN {
        return Err(SignError::Haetae);
    }
    Ok(sig)
}

fn haetae_verify(m: &[u8], sig: &[u8], pk: &[u8], label: &[u8]) -> bool {
    matches!(
        kpqc::haetae3.verify_with_context(m, sig, pk, label),
        Ok(true)
    )
}

/// An experimental hybrid signing key pair. Secret material is zeroized on
/// drop.
pub struct KeyPair {
    secret: Zeroizing<Vec<u8>>,
    mldsa: Option<backend::Signer>,
    ed25519: ed25519_dalek::SigningKey,
    public: PublicKey,
}

impl KeyPair {
    /// Generates a new key pair; every component key is generated
    /// independently from operating-system randomness.
    pub fn generate(suite: Suite) -> Result<Self, SignError> {
        let mut sk = Zeroizing::new(Vec::with_capacity(suite.secret_key_len()));
        sk.push(suite.tag());
        if suite.has_mldsa() {
            let mut seed = Zeroizing::new([0u8; MLDSA65_SEED]);
            getrandom::fill(seed.as_mut()).map_err(|_| SignError::Rng)?;
            sk.extend_from_slice(seed.as_ref());
        }
        let haetae = kpqc::haetae3
            .generate_key_pair()
            .map_err(|_| SignError::Haetae)?;
        sk.extend_from_slice(&haetae.secret_key);
        let mut ed = Zeroizing::new([0u8; ED_SK]);
        getrandom::fill(ed.as_mut()).map_err(|_| SignError::Rng)?;
        sk.extend_from_slice(ed.as_ref());

        let keys = Self::from_secret_bytes(&sk).map_err(|_| SignError::Haetae)?;
        if keys.haetae_public() != haetae.public_key.as_slice() {
            return Err(SignError::Haetae);
        }
        Ok(keys)
    }

    /// Loads a key pair from its tagged secret key encoding.
    ///
    /// The HAETAE secret key is checked with a sign-and-verify round trip
    /// (HAETAE secret keys cannot be re-derived from a seed), so a corrupted
    /// key is rejected here instead of producing bad signatures later.
    pub fn from_secret_bytes(sk: &[u8]) -> Result<Self, VerifyError> {
        let suite = sk
            .first()
            .copied()
            .and_then(Suite::from_tag)
            .ok_or(VerifyError::InvalidSecretKey)?;
        if sk.len() != suite.secret_key_len() {
            return Err(VerifyError::InvalidSecretKey);
        }
        let mut rest = &sk[1..];

        let mut pk = Vec::with_capacity(suite.public_key_len());
        pk.push(suite.tag());

        let mldsa = if suite.has_mldsa() {
            let mut xi = Zeroizing::new([0u8; MLDSA65_SEED]);
            xi.copy_from_slice(&rest[..MLDSA65_SEED]);
            rest = &rest[MLDSA65_SEED..];
            let (signer, mldsa_pk) = backend::Signer::from_seed(&xi);
            pk.extend_from_slice(&mldsa_pk);
            Some(signer)
        } else {
            None
        };

        let (haetae_sk, ed) = rest.split_at(HAETAE3_SECRET_KEY_LEN);
        pk.extend_from_slice(&haetae_sk[..HAETAE3_PUBLIC_KEY_LEN]);

        let mut ed_secret = Zeroizing::new([0u8; ED_SK]);
        ed_secret.copy_from_slice(ed);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed_secret);
        pk.extend_from_slice(ed25519.verifying_key().as_bytes());

        let public = PublicKey::from_bytes(&pk).map_err(|_| VerifyError::InvalidSecretKey)?;

        // Pairwise consistency check of the HAETAE component.
        let probe = b"xenseal kpqc-experimental pairwise check";
        let label = suite.label().as_bytes();
        let sig =
            haetae_sign(probe, haetae_sk, label).map_err(|_| VerifyError::InvalidSecretKey)?;
        if !haetae_verify(probe, &sig, public.haetae(), label) {
            return Err(VerifyError::InvalidSecretKey);
        }

        Ok(Self {
            secret: Zeroizing::new(sk.to_vec()),
            mldsa,
            ed25519,
            public,
        })
    }

    /// Returns the tagged secret key encoding. Store it as you would any
    /// private key.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.secret.clone()
    }

    /// The suite of this key pair.
    pub fn suite(&self) -> Suite {
        self.public.suite
    }

    /// Returns the public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn haetae_public(&self) -> &[u8] {
        self.public.haetae()
    }

    fn haetae_secret(&self) -> &[u8] {
        let start = 1 + self.suite().mldsa(MLDSA65_SEED);
        &self.secret[start..start + HAETAE3_SECRET_KEY_LEN]
    }

    /// Signs `msg` under the application context `ctx` (at most 255 bytes).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature, SignError> {
        self.sign_prehashed(&sha512(msg), ctx)
    }

    /// Signs a message given only its SHA-512 digest; identical to
    /// [`KeyPair::sign`] over the full message.
    pub fn sign_prehashed(
        &self,
        sha512_of_msg: &[u8; 64],
        ctx: &[u8],
    ) -> Result<Signature, SignError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(SignError::ContextTooLong);
        }
        let suite = self.suite();
        let label = suite.label().as_bytes();
        let m = message_representative(suite, ctx, sha512_of_msg);

        let mut out = Vec::with_capacity(suite.signature_len());
        out.push(suite.tag());
        if let Some(mldsa) = &self.mldsa {
            let sig = mldsa.sign(&m, label).ok_or(SignError::MlDsa)?;
            debug_assert_eq!(sig.len(), MLDSA65_SIG);
            out.extend_from_slice(&sig);
        }
        out.extend_from_slice(&haetae_sign(&m, self.haetae_secret(), label)?);
        out.extend_from_slice(&self.ed25519.sign(&m).to_bytes());
        debug_assert_eq!(out.len(), suite.signature_len());
        Ok(Signature { suite, bytes: out })
    }
}

impl Clone for KeyPair {
    fn clone(&self) -> Self {
        Self::from_secret_bytes(&self.secret).expect("secret key was valid when loaded")
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("suite", &self.suite())
            .field("fingerprint", &self.public.fingerprint())
            .finish_non_exhaustive()
    }
}

/// An experimental hybrid public key.
#[derive(Clone)]
pub struct PublicKey {
    suite: Suite,
    bytes: Vec<u8>,
    digest: [u8; 32],
    mldsa: Option<backend::Verifier>,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    /// Decodes a tagged public key. The suite comes from the tag.
    ///
    /// Rejects unknown tags, wrong lengths, non-canonical ML-DSA-65 keys and
    /// invalid, non-canonical or weak Ed25519 keys. HAETAE public keys are
    /// only length-checked.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        let suite = bytes
            .first()
            .copied()
            .and_then(Suite::from_tag)
            .ok_or(VerifyError::InvalidPublicKey)?;
        if bytes.len() != suite.public_key_len() {
            return Err(VerifyError::InvalidPublicKey);
        }
        let mut rest = &bytes[1..];
        let mldsa = if suite.has_mldsa() {
            let (pq, r) = rest.split_at(MLDSA65_PK);
            rest = r;
            Some(backend::Verifier::from_bytes(pq).ok_or(VerifyError::InvalidPublicKey)?)
        } else {
            None
        };
        let ed: &[u8; ED_PK] = rest[HAETAE3_PUBLIC_KEY_LEN..]
            .try_into()
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        if ed25519.is_weak() || ed25519.to_edwards().compress().as_bytes() != ed {
            return Err(VerifyError::InvalidPublicKey);
        }
        Ok(Self {
            suite,
            bytes: bytes.to_vec(),
            digest: Sha256::digest(bytes).into(),
            mldsa,
            ed25519,
        })
    }

    /// Decodes a tagged public key from unpadded base64url.
    pub fn from_base64(s: &str) -> Result<Self, VerifyError> {
        let bytes = b64::decode(s).ok_or(VerifyError::InvalidPublicKey)?;
        Self::from_bytes(&bytes)
    }

    /// The suite of this key.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Returns the tagged encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the tagged encoding as unpadded base64url.
    pub fn to_base64(&self) -> String {
        b64::encode(&self.bytes)
    }

    /// First 16 bytes of SHA-256 over the tagged encoding, as lowercase hex
    /// (same scheme as [`crate::PublicKey::fingerprint`]).
    pub fn fingerprint(&self) -> String {
        self.digest[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn haetae(&self) -> &[u8] {
        let start = 1 + self.suite.mldsa(MLDSA65_PK);
        &self.bytes[start..start + HAETAE3_PUBLIC_KEY_LEN]
    }

    /// Verifies `sig` over `msg` under `ctx`. Every component is always
    /// checked; the result is `Ok` only if all of them are valid and the
    /// signature's suite matches the key's.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        self.verify_prehashed(&sha512(msg), ctx, sig)
    }

    /// Verifies given only the SHA-512 digest of the message.
    pub fn verify_prehashed(
        &self,
        sha512_of_msg: &[u8; 64],
        ctx: &[u8],
        sig: &Signature,
    ) -> Result<(), VerifyError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(VerifyError::ContextTooLong);
        }
        if sig.suite != self.suite {
            return Err(VerifyError::InvalidSignature);
        }
        let suite = self.suite;
        let label = suite.label().as_bytes();
        let m = message_representative(suite, ctx, sha512_of_msg);

        let mut rest = &sig.bytes[1..];
        let pq_ok = match &self.mldsa {
            Some(v) => {
                let (s, r) = rest.split_at(MLDSA65_SIG);
                rest = r;
                v.verify(&m, label, s)
            }
            None => true,
        };
        let (h, ed) = rest.split_at(HAETAE3_SIGNATURE_LEN);
        let haetae_ok = haetae_verify(&m, h, self.haetae(), label);
        let ed_ok = match <&[u8; ED_SIG]>::try_from(ed) {
            Ok(ed) => self
                .ed25519
                .verify_strict(&m, &ed25519_dalek::Signature::from_bytes(ed))
                .is_ok(),
            Err(_) => false,
        };

        if pq_ok & haetae_ok & ed_ok {
            Ok(())
        } else {
            Err(VerifyError::InvalidSignature)
        }
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("suite", &self.suite)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// An experimental hybrid detached signature (tagged encoding).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    suite: Suite,
    bytes: Vec<u8>,
}

impl Signature {
    /// Decodes a tagged signature. Only the tag and length are checked here.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        let suite = bytes
            .first()
            .copied()
            .and_then(Suite::from_tag)
            .ok_or(VerifyError::MalformedSignature)?;
        if bytes.len() != suite.signature_len() {
            return Err(VerifyError::MalformedSignature);
        }
        Ok(Self {
            suite,
            bytes: bytes.to_vec(),
        })
    }

    /// Decodes a tagged signature from unpadded base64url.
    pub fn from_base64(s: &str) -> Result<Self, VerifyError> {
        let bytes = b64::decode(s).ok_or(VerifyError::MalformedSignature)?;
        Self::from_bytes(&bytes)
    }

    /// The suite of this signature.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Returns the tagged encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Returns the tagged encoding as unpadded base64url.
    pub fn to_base64(&self) -> String {
        b64::encode(&self.bytes)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("suite", &self.suite)
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_tags() {
        assert_eq!(Suite::Haetae3Ed25519.public_key_len(), 1505);
        assert_eq!(Suite::Haetae3Ed25519.secret_key_len(), 2145);
        assert_eq!(Suite::Haetae3Ed25519.signature_len(), 2414);
        assert_eq!(Suite::MlDsa65Haetae3Ed25519.public_key_len(), 3457);
        assert_eq!(Suite::MlDsa65Haetae3Ed25519.secret_key_len(), 2177);
        assert_eq!(Suite::MlDsa65Haetae3Ed25519.signature_len(), 5723);
        for s in Suite::ALL {
            assert_eq!(Suite::from_tag(s.tag()), Some(s));
            assert_eq!(Suite::from_label(s.label()), Some(s));
            assert!(s.label().len() <= MAX_CONTEXT_LEN);
            assert_ne!(s.label().as_bytes(), crate::composite::LABEL.as_slice());
        }
    }

    #[test]
    fn haetae_secret_key_starts_with_public_key() {
        let kp = kpqc::haetae3.generate_key_pair().unwrap();
        assert_eq!(kp.public_key.len(), HAETAE3_PUBLIC_KEY_LEN);
        assert_eq!(kp.secret_key.len(), HAETAE3_SECRET_KEY_LEN);
        assert_eq!(
            &kp.secret_key[..HAETAE3_PUBLIC_KEY_LEN],
            kp.public_key.as_slice()
        );
    }

    #[test]
    fn round_trip_every_suite() {
        for suite in Suite::ALL {
            let keys = KeyPair::generate(suite).unwrap();
            let pk = keys.public_key();
            assert_eq!(pk.as_bytes().len(), suite.public_key_len());
            assert_eq!(keys.to_secret_bytes().len(), suite.secret_key_len());

            let sig = keys.sign(b"msg", b"ctx").unwrap();
            assert_eq!(sig.to_bytes().len(), suite.signature_len());
            pk.verify(b"msg", b"ctx", &sig).unwrap();

            // Wrong message / context.
            assert_eq!(
                pk.verify(b"msh", b"ctx", &sig),
                Err(VerifyError::InvalidSignature)
            );
            assert_eq!(
                pk.verify(b"msg", b"ctX", &sig),
                Err(VerifyError::InvalidSignature)
            );

            // Encodings round-trip.
            let pk2 = PublicKey::from_base64(&pk.to_base64()).unwrap();
            let sig2 = Signature::from_base64(&sig.to_base64()).unwrap();
            pk2.verify(b"msg", b"ctx", &sig2).unwrap();
            let keys2 = KeyPair::from_secret_bytes(&keys.to_secret_bytes()).unwrap();
            assert_eq!(keys2.public_key(), pk);
            pk.verify(b"m2", b"", &keys2.sign(b"m2", b"").unwrap())
                .unwrap();
        }
    }

    #[test]
    fn every_component_is_checked() {
        for suite in Suite::ALL {
            let keys = KeyPair::generate(suite).unwrap();
            let pk = keys.public_key();
            let sig = keys.sign(b"msg", b"").unwrap().to_bytes();
            let mut offsets = vec![1]; // first component
            if suite.has_mldsa() {
                offsets.push(1 + MLDSA65_SIG); // HAETAE
            }
            offsets.push(sig.len() - 1); // Ed25519
            for off in offsets {
                let mut bad = sig.clone();
                bad[off] ^= 0x01;
                let bad = Signature::from_bytes(&bad).unwrap();
                assert_eq!(
                    pk.verify(b"msg", b"", &bad),
                    Err(VerifyError::InvalidSignature),
                    "{suite} offset {off}"
                );
            }
        }
    }

    #[test]
    fn suites_do_not_mix() {
        let a = KeyPair::generate(Suite::Haetae3Ed25519).unwrap();
        let b = KeyPair::generate(Suite::MlDsa65Haetae3Ed25519).unwrap();
        let sig_a = a.sign(b"m", b"").unwrap();
        assert_eq!(
            b.public_key().verify(b"m", b"", &sig_a),
            Err(VerifyError::InvalidSignature)
        );
        // A retagged signature fails on length.
        let mut retag = sig_a.to_bytes();
        retag[0] = Suite::MlDsa65Haetae3Ed25519.tag();
        assert_eq!(
            Signature::from_bytes(&retag),
            Err(VerifyError::MalformedSignature)
        );
        // Unknown tags and the plain RFC 10073 encodings are rejected.
        assert!(PublicKey::from_bytes(&[0u8; 1505]).is_err());
        assert!(Signature::from_bytes(&[0xE3; 2414]).is_err());
        let rfc = crate::KeyPair::from_secret_bytes(&[7; 64]);
        assert!(PublicKey::from_bytes(rfc.public_key().as_bytes()).is_err());
    }

    #[test]
    fn corrupted_secret_key_is_rejected() {
        let keys = KeyPair::generate(Suite::Haetae3Ed25519).unwrap();
        let mut sk = keys.to_secret_bytes().to_vec();
        // Flip a byte in the HAETAE secret part (after its embedded public key).
        sk[1 + HAETAE3_PUBLIC_KEY_LEN + 10] ^= 0x55;
        assert!(KeyPair::from_secret_bytes(&sk).is_err());
        assert!(KeyPair::from_secret_bytes(&sk[..100]).is_err());
        sk[0] = 0x00;
        assert!(KeyPair::from_secret_bytes(&sk).is_err());
    }
}
