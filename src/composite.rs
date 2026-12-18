//! Composite ML-DSA-65 + Ed25519 signatures as specified in
//! [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)
//! (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`).
//!
//! # Construction (RFC 10073, Section 4)
//!
//! For a message `M` and an application context `ctx` (at most 255 bytes):
//!
//! ```text
//! M' = Prefix || Label || len(ctx) as u8 || ctx || SHA-512(M)
//!
//! Prefix = "CompositeAlgorithmSignatures2025"
//! Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"
//!
//! mldsa_sig = ML-DSA-65.Sign(mldsa_sk, M', ctx = Label)   (FIPS 204, hedged)
//! ed_sig    = Ed25519.Sign(ed_sk, M')                       (RFC 8032, pure)
//! ```
//!
//! Encodings (no length prefixes, ML-DSA first):
//!
//! | value       | layout                                   | bytes |
//! |-------------|------------------------------------------|-------|
//! | public key  | `mldsa65_pk (1952) \|\| ed25519_pk (32)` | 1984  |
//! | secret key  | `mldsa65_seed (32) \|\| ed25519_sk (32)` | 64    |
//! | signature   | `mldsa65_sig (3309) \|\| ed25519_sig (64)` | 3373  |
//!
//! A signature is valid only if **both** component signatures verify.
//! Interoperability is checked against the official RFC 10073 test vectors
//! in `tests/rfc10073.rs`.
//!
//! ## Differences from a bare reading of the RFC
//!
//! These make verification stricter, never looser:
//!
//! * Ed25519 verification uses
//!   [`ed25519_dalek::VerifyingKey::verify_strict`], which also rejects
//!   small-order `R` points and non-canonical `S` values that RFC 8032
//!   verifiers may accept.
//! * Public keys whose Ed25519 part is a weak (small-order) point or a
//!   non-canonical encoding are rejected, so every accepted key has exactly
//!   one byte encoding.
//!
//! Standard `SubjectPublicKeyInfo` and PKCS#8 encodings are in
//! [`crate::pkix`]. Not implemented: the other eighteen composite
//! algorithms in the RFC.

use core::fmt;

use crate::backend;
use ed25519_dalek::Signer as _;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::b64;

/// RFC 10073 signature prefix (`"CompositeAlgorithmSignatures2025"`).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for this algorithm, also used as the ML-DSA context.
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Algorithm name as registered in RFC 10073.
pub const ALGORITHM: &str = "id-MLDSA65-Ed25519-SHA512";
/// Object identifier of the algorithm (dotted decimal).
pub const OID: &str = "1.3.6.1.5.5.7.6.48";

/// Length of an ML-DSA-65 public key in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an Ed25519 public key in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an encoded composite public key in bytes.
pub const PUBLIC_KEY_LEN: usize = MLDSA65_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;

/// Length of an ML-DSA-65 signature in bytes.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of an encoded composite signature in bytes.
pub const SIGNATURE_LEN: usize = MLDSA65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

/// Length of an encoded composite secret key in bytes
/// (32-byte ML-DSA seed `ξ` followed by the 32-byte Ed25519 secret key).
pub const SECRET_KEY_LEN: usize = 64;

/// Maximum length of the application context string in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Error returned when creating keys or signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The operating system random number generator failed.
    Rng,
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// ML-DSA signing failed.
    MlDsa,
    /// An input value was rejected.
    InvalidInput(&'static str),
    /// HAETAE key generation or signing failed (experimental KpqC suites).
    #[cfg(feature = "kpqc-experimental")]
    Haetae,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("operating system random number generator failed"),
            Self::ContextTooLong => f.write_str("context string longer than 255 bytes"),
            Self::MlDsa => f.write_str("ML-DSA signing failed"),
            Self::InvalidInput(what) => write!(f, "invalid input: {what}"),
            #[cfg(feature = "kpqc-experimental")]
            Self::Haetae => f.write_str("HAETAE key generation or signing failed"),
        }
    }
}

impl std::error::Error for SignError {}

/// Error returned when decoding keys or verifying signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The public key has the wrong length or is not a valid key.
    InvalidPublicKey,
    /// The secret key has the wrong length.
    InvalidSecretKey,
    /// The signature has the wrong length or encoding.
    MalformedSignature,
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// At least one of the two component signatures did not verify.
    InvalidSignature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKey => "invalid composite public key",
            Self::InvalidSecretKey => "invalid composite secret key",
            Self::MalformedSignature => "malformed composite signature",
            Self::ContextTooLong => "context string longer than 255 bytes",
            Self::InvalidSignature => "composite signature verification failed",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Builds `M' = Prefix || Label || len(ctx) || ctx || PH(M)`.
fn message_representative(ctx: &[u8], ph: &[u8; 64]) -> Vec<u8> {
    debug_assert!(ctx.len() <= MAX_CONTEXT_LEN);
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    // Cast is lossless: callers check ctx.len() <= 255.
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(ph);
    m
}

fn sha512(msg: &[u8]) -> [u8; 64] {
    Sha512::digest(msg).into()
}

/// A composite ML-DSA-65 + Ed25519 signing key pair.
///
/// Secret material is zeroized on drop. `Debug` output shows only the public
/// key fingerprint.
pub struct KeyPair {
    secret: Zeroizing<[u8; SECRET_KEY_LEN]>,
    mldsa: backend::Signer,
    ed25519: ed25519_dalek::SigningKey,
    public: PublicKey,
}

impl KeyPair {
    /// Generates a new key pair. Both component keys are generated
    /// independently from the operating system random number generator
    /// (RFC 10073 forbids reusing component keys).
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::KeyPair;
    ///
    /// let keys = KeyPair::generate()?;
    /// println!("key {}", keys.public_key().fingerprint());
    /// # Ok::<(), xenseal::SignError>(())
    /// ```
    pub fn generate() -> Result<Self, SignError> {
        let mut sk = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        getrandom::fill(sk.as_mut()).map_err(|_| SignError::Rng)?;
        Ok(Self::from_secret_bytes(&sk))
    }

    /// Loads a key pair from its RFC 10073 secret key encoding:
    /// bytes `0..32` are the ML-DSA-65 key generation seed `ξ`
    /// (FIPS 204, Algorithm 6) and bytes `32..64` are the Ed25519 secret key.
    ///
    /// Every 64-byte string is a valid secret key. It must come from a
    /// cryptographically secure random source and be kept secret.
    pub fn from_secret_bytes(sk: &[u8; SECRET_KEY_LEN]) -> Self {
        let mut xi = Zeroizing::new([0u8; 32]);
        xi.copy_from_slice(&sk[..32]);
        let (mldsa, mldsa_pk) = backend::Signer::from_seed(&xi);

        let mut ed_secret = Zeroizing::new([0u8; 32]);
        ed_secret.copy_from_slice(&sk[32..]);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed_secret);

        let mut pk = Vec::with_capacity(PUBLIC_KEY_LEN);
        pk.extend_from_slice(&mldsa_pk);
        pk.extend_from_slice(ed25519.verifying_key().as_bytes());
        let public = PublicKey::from_bytes(&pk)
            .expect("public key derived from a secret key is always valid");

        Self {
            secret: Zeroizing::new(*sk),
            mldsa,
            ed25519,
            public,
        }
    }

    /// Like [`KeyPair::from_secret_bytes`], but takes a slice and checks its
    /// length.
    pub fn try_from_secret_slice(sk: &[u8]) -> Result<Self, VerifyError> {
        let sk: Zeroizing<[u8; SECRET_KEY_LEN]> =
            Zeroizing::new(sk.try_into().map_err(|_| VerifyError::InvalidSecretKey)?);
        Ok(Self::from_secret_bytes(&sk))
    }

    /// Returns the 64-byte RFC 10073 secret key encoding. Store it as you
    /// would any private key.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        self.secret.clone()
    }

    /// Returns the composite public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Signs `msg` under the application context `ctx` (at most 255 bytes;
    /// use `b""` for none).
    ///
    /// Use a distinct `ctx` per purpose (for example `b"example.com/invoice/v1"`)
    /// so that a signature made for one purpose is never valid for another.
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::KeyPair;
    ///
    /// let keys = KeyPair::generate()?;
    /// let sig = keys.sign(b"hello", b"example.com/greeting/v1")?;
    /// assert!(keys.public_key().verify(b"hello", b"example.com/greeting/v1", &sig).is_ok());
    /// // The same signature under another context is rejected.
    /// assert!(keys.public_key().verify(b"hello", b"other", &sig).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<CompositeSignature, SignError> {
        self.sign_prehashed(&sha512(msg), ctx)
    }

    /// Signs a message given only its SHA-512 digest.
    ///
    /// The result is identical to [`KeyPair::sign`] over the full message
    /// (RFC 10073, Section 10.5), so large files can be hashed in a stream.
    pub fn sign_prehashed(
        &self,
        sha512_of_msg: &[u8; 64],
        ctx: &[u8],
    ) -> Result<CompositeSignature, SignError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(SignError::ContextTooLong);
        }
        let m = message_representative(ctx, sha512_of_msg);

        // ML-DSA signing is hedged: fresh randomness is mixed into every
        // signature, as FIPS 204 recommends.
        let mldsa = self.mldsa.sign(&m, LABEL).ok_or(SignError::MlDsa)?;
        debug_assert_eq!(mldsa.len(), MLDSA65_SIGNATURE_LEN);
        let ed25519 = self.ed25519.sign(&m).to_bytes();

        Ok(CompositeSignature { mldsa, ed25519 })
    }
}

/// Cloning re-derives both keys from the secret key.
impl Clone for KeyPair {
    fn clone(&self) -> Self {
        Self::from_secret_bytes(&self.secret)
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("fingerprint", &self.public.fingerprint())
            .finish_non_exhaustive()
    }
}

/// A composite ML-DSA-65 + Ed25519 public key.
#[derive(Clone)]
pub struct PublicKey {
    bytes: Vec<u8>,
    digest: [u8; 32],
    mldsa: backend::Verifier,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    /// Decodes a public key from its [`PUBLIC_KEY_LEN`]-byte RFC 10073
    /// encoding (`mldsa65_pk || ed25519_pk`).
    ///
    /// Rejects keys of the wrong length, Ed25519 points that do not
    /// decompress, non-canonical Ed25519 encodings and weak (small-order)
    /// Ed25519 keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(VerifyError::InvalidPublicKey);
        }
        let (pq, ed) = bytes.split_at(MLDSA65_PUBLIC_KEY_LEN);

        let mldsa = backend::Verifier::from_bytes(pq).ok_or(VerifyError::InvalidPublicKey)?;

        let ed: &[u8; ED25519_PUBLIC_KEY_LEN] =
            ed.try_into().map_err(|_| VerifyError::InvalidPublicKey)?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        if ed25519.is_weak() || ed25519.to_edwards().compress().as_bytes() != ed {
            return Err(VerifyError::InvalidPublicKey);
        }

        Ok(Self {
            bytes: bytes.to_vec(),
            digest: Sha256::digest(bytes).into(),
            mldsa,
            ed25519,
        })
    }

    /// Decodes a public key from unpadded base64url.
    pub fn from_base64(s: &str) -> Result<Self, VerifyError> {
        let bytes = b64::decode(s).ok_or(VerifyError::InvalidPublicKey)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the [`PUBLIC_KEY_LEN`]-byte encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the encoding as unpadded base64url.
    pub fn to_base64(&self) -> String {
        b64::encode(&self.bytes)
    }

    /// Returns a short identifier for display and logging: the first 16
    /// bytes of SHA-256 over the encoded key, as lowercase hex.
    ///
    /// This is a xenseal convenience, not part of RFC 10073. Use it to look
    /// keys up or compare them by eye; always verify with the full key.
    ///
    /// # Examples
    ///
    /// ```
    /// let keys = xenseal::KeyPair::generate()?;
    /// let fp = keys.public_key().fingerprint();
    /// assert_eq!(fp.len(), 32);
    /// # Ok::<(), xenseal::SignError>(())
    /// ```
    pub fn fingerprint(&self) -> String {
        self.digest[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Verifies a composite signature over `msg` under the context `ctx`.
    ///
    /// Both component signatures are always checked; the result is `Ok` only
    /// if both are valid.
    ///
    /// # Examples
    ///
    /// Send the public key and signature as base64 and check them elsewhere:
    ///
    /// ```
    /// use xenseal::{CompositeSignature, KeyPair, PublicKey};
    ///
    /// let keys = KeyPair::generate()?;
    /// let pk_b64 = keys.public_key().to_base64();
    /// let sig_b64 = keys.sign(b"report.pdf bytes", b"")?.to_base64();
    ///
    /// // On the verifying side:
    /// let pk = PublicKey::from_base64(&pk_b64)?;
    /// let sig = CompositeSignature::from_base64(&sig_b64)?;
    /// pk.verify(b"report.pdf bytes", b"", &sig)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &CompositeSignature,
    ) -> Result<(), VerifyError> {
        self.verify_prehashed(&sha512(msg), ctx, sig)
    }

    /// Verifies a composite signature given only the SHA-512 digest of the
    /// message. Equivalent to [`PublicKey::verify`] over the full message.
    pub fn verify_prehashed(
        &self,
        sha512_of_msg: &[u8; 64],
        ctx: &[u8],
        sig: &CompositeSignature,
    ) -> Result<(), VerifyError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(VerifyError::ContextTooLong);
        }
        let m = message_representative(ctx, sha512_of_msg);

        let pq_ok = self.mldsa.verify(&m, LABEL, &sig.mldsa);
        let ed_ok = self
            .ed25519
            .verify_strict(&m, &ed25519_dalek::Signature::from_bytes(&sig.ed25519))
            .is_ok();

        if pq_ok & ed_ok {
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
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// A detached composite signature (`mldsa65_sig || ed25519_sig`).
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeSignature {
    mldsa: Vec<u8>,
    ed25519: [u8; ED25519_SIGNATURE_LEN],
}

impl CompositeSignature {
    /// Decodes a signature from its [`SIGNATURE_LEN`]-byte encoding.
    ///
    /// Only the length is checked here; the contents are checked by
    /// [`PublicKey::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(VerifyError::MalformedSignature);
        }
        let (pq, ed) = bytes.split_at(MLDSA65_SIGNATURE_LEN);
        let ed25519 = ed.try_into().map_err(|_| VerifyError::MalformedSignature)?;
        Ok(Self {
            mldsa: pq.to_vec(),
            ed25519,
        })
    }

    /// Decodes a signature from unpadded base64url.
    pub fn from_base64(s: &str) -> Result<Self, VerifyError> {
        let bytes = b64::decode(s).ok_or(VerifyError::MalformedSignature)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the [`SIGNATURE_LEN`]-byte encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&self.mldsa);
        out.extend_from_slice(&self.ed25519);
        out
    }

    /// Returns the encoding as unpadded base64url.
    pub fn to_base64(&self) -> String {
        b64::encode(&self.to_bytes())
    }
}

impl fmt::Debug for CompositeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSignature")
            .field("len", &SIGNATURE_LEN)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: u8) -> KeyPair {
        KeyPair::from_secret_bytes(&[n; SECRET_KEY_LEN])
    }

    #[test]
    fn sizes_match_rfc_10073() {
        let kp = keys(1);
        assert_eq!(kp.public_key().as_bytes().len(), 1984);
        assert_eq!(kp.sign(b"m", b"").unwrap().to_bytes().len(), 3373);
        assert_eq!(kp.to_secret_bytes().len(), 64);
        assert_eq!(PREFIX.len() + LABEL.len(), 62);
    }

    #[test]
    fn sign_verify_round_trip() {
        let kp = keys(1);
        let sig = kp.sign(b"hello", b"test").unwrap();
        kp.public_key().verify(b"hello", b"test", &sig).unwrap();
    }

    #[test]
    fn prehashed_matches_full_message() {
        let kp = keys(1);
        let pk = kp.public_key();
        let sig = kp.sign(b"hello", b"c").unwrap();
        pk.verify_prehashed(&sha512(b"hello"), b"c", &sig).unwrap();
        let sig2 = kp.sign_prehashed(&sha512(b"hello"), b"c").unwrap();
        pk.verify(b"hello", b"c", &sig2).unwrap();
    }

    #[test]
    fn signing_is_hedged() {
        let kp = keys(1);
        let a = kp.sign(b"m", b"").unwrap();
        let b = kp.sign(b"m", b"").unwrap();
        // Ed25519 is deterministic; the ML-DSA part is randomized.
        assert_eq!(a.ed25519, b.ed25519);
        assert_ne!(a.mldsa, b.mldsa);
    }

    #[test]
    fn rejects_wrong_message_context_or_key() {
        let kp = keys(1);
        let sig = kp.sign(b"hello", b"ctx").unwrap();
        let pk = kp.public_key();
        for (m, c) in [
            (&b"hellO"[..], &b"ctx"[..]),
            (b"hello", b"ctX"),
            (b"hello", b""),
        ] {
            assert_eq!(pk.verify(m, c, &sig), Err(VerifyError::InvalidSignature));
        }
        assert_eq!(
            keys(2).public_key().verify(b"hello", b"ctx", &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn both_components_are_required() {
        let kp = keys(1);
        let pk = kp.public_key();
        let good = kp.sign(b"m", b"c").unwrap();

        let mut bad_ed = good.clone();
        bad_ed.ed25519[0] ^= 1;
        assert_eq!(
            pk.verify(b"m", b"c", &bad_ed),
            Err(VerifyError::InvalidSignature)
        );

        let mut bad_pq = good.clone();
        bad_pq.mldsa[100] ^= 1;
        assert_eq!(
            pk.verify(b"m", b"c", &bad_pq),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn component_signatures_are_not_plain_signatures() {
        // The Ed25519 component signs M', not the message itself, so it does
        // not verify as a stand-alone Ed25519 signature over the message.
        let kp = keys(4);
        let sig = kp.sign(b"m", b"").unwrap();
        let ed_pk = kp.ed25519.verifying_key();
        assert!(ed_pk
            .verify_strict(b"m", &ed25519_dalek::Signature::from_bytes(&sig.ed25519))
            .is_err());
    }

    #[test]
    fn context_limit() {
        let kp = keys(1);
        let long = [0u8; 256];
        assert_eq!(kp.sign(b"m", &long).unwrap_err(), SignError::ContextTooLong);
        let max = [0u8; 255];
        let sig = kp.sign(b"m", &max).unwrap();
        kp.public_key().verify(b"m", &max, &sig).unwrap();
        assert_eq!(
            kp.public_key().verify(b"m", &long, &sig),
            Err(VerifyError::ContextTooLong)
        );
    }

    #[test]
    fn encodings_round_trip_and_reject_bad_lengths() {
        let kp = keys(3);
        let pk = kp.public_key();
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);
        assert!(PublicKey::from_bytes(&pk.as_bytes()[1..]).is_err());

        let sig = kp.sign(b"m", b"").unwrap();
        assert_eq!(
            CompositeSignature::from_base64(&sig.to_base64()).unwrap(),
            sig
        );
        assert!(CompositeSignature::from_bytes(&sig.to_bytes()[1..]).is_err());

        let back = KeyPair::try_from_secret_slice(kp.to_secret_bytes().as_ref()).unwrap();
        assert_eq!(back.public_key(), pk);
        assert_eq!(
            KeyPair::try_from_secret_slice(&[0u8; 63]).unwrap_err(),
            VerifyError::InvalidSecretKey
        );
    }

    #[test]
    fn rejects_weak_ed25519_key() {
        let mut bytes = keys(1).public_key().as_bytes().to_vec();
        // Identity point: a small-order (weak) Ed25519 key.
        let mut id = [0u8; 32];
        id[0] = 1;
        bytes[MLDSA65_PUBLIC_KEY_LEN..].copy_from_slice(&id);
        assert_eq!(
            PublicKey::from_bytes(&bytes),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn debug_does_not_print_secrets() {
        let kp = keys(9);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("fingerprint"));
        assert!(!dbg.contains("0909"));
        assert!(!dbg.contains("secret"));
    }
}
