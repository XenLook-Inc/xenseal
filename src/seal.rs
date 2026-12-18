//! Detached, long-lived signatures over files and byte strings ("seals").
//!
//! A [`Seal`] is a small JSON document stored next to the content it covers
//! (for example `report.pdf` and `report.pdf.xenseal.json`). It records the
//! content length and SHA-512 digest, who signed it (a public key
//! fingerprint), when the signer *claims* it was signed, and an RFC 10073
//! composite ML-DSA-65 + Ed25519 signature over all of that.
//!
//! A forger has to break both ML-DSA-65 and Ed25519 (or steal the secret
//! key), so a seal is meant to keep its meaning for years, including after
//! large quantum computers break Ed25519. See the crate-level security notes
//! for what this does and does not cover.
//!
//! ```
//! use xenseal::{KeyPair, Seal, SealOptions};
//!
//! let keys = KeyPair::generate().unwrap();
//! let contract = b"%PDF-1.7 ... signed contract ...";
//!
//! let seal = Seal::sign_bytes(&keys, contract, SealOptions::new().name("contract.pdf")).unwrap();
//! let json = seal.to_json();
//!
//! // Later, possibly years later, with only the public key:
//! let seal = Seal::from_json(&json).unwrap();
//! seal.verify_bytes(&keys.public_key(), contract).unwrap();
//! assert!(seal.verify_bytes(&keys.public_key(), b"tampered").is_err());
//! ```
//!
//! # What a seal does not do
//!
//! * `signed_at` is the signer's own clock reading. It is signed, so it cannot
//!   be changed afterwards, but the signer could have lied about it. For a
//!   time vouched for by a third party, attach an RFC 3161 timestamp (see
//!   [Trusted time](#trusted-time-rfc-3161)).
//! * It does not say whether the key was still trusted at that time. Key
//!   distribution, rotation and revocation are up to you.
//! * The seal format is defined by xenseal, not by a standards body. The
//!   signature inside it is standard RFC 10073; the exact bytes that are
//!   signed are specified below so that other implementations can verify it.
//!
//! # Trusted time (RFC 3161)
//!
//! A seal can carry an RFC 3161 `TimeStampToken` from a time-stamping
//! authority (TSA) of your choice. The TSA timestamps
//! [`Seal::timestamp_imprint`], the SHA-512 of the seal's signature, so the
//! token proves the seal existed at the TSA's time:
//!
//! ```text
//! openssl ts -query -sha512 -digest <timestamp_imprint as hex> -cert -out req.tsq
//! curl -H 'Content-Type: application/timestamp-query' --data-binary @req.tsq <TSA URL> -o resp.tsr
//! openssl ts -reply -in resp.tsr -token_out -out token.der
//! ```
//!
//! [`Seal::with_timestamp`] then attaches `token.der`. xenseal checks only
//! that the token is a well-formed `TimeStampToken` whose message imprint is
//! SHA-512 of *this* seal's signature. It does **not** check the TSA's
//! signature, certificate chain or revocation status, because which TSAs to
//! trust is a policy decision. Do that with a standard tool, for example
//!
//! ```text
//! openssl ts -verify -token_in -in token.der -digest <timestamp_imprint as hex> -CAfile tsa-ca.pem -untrusted tsa.crt
//! ```
//!
//! Note that today's TSAs sign with classical algorithms (RSA or ECDSA), so
//! the timestamp is only as long-lived as the TSA's algorithm; the composite
//! signature on the seal itself does not depend on it. The token is added
//! after signing and is not covered by the seal signature; tampering with it
//! can only remove the time proof, not forge the seal.
//!
//! # Format (version 1)
//!
//! JSON object, unknown or duplicate fields rejected:
//!
//! | field            | type                    | meaning                                  |
//! |------------------|-------------------------|------------------------------------------|
//! | `xenseal`        | number, `1`             | format version                           |
//! | `alg`            | string                  | `"id-MLDSA65-Ed25519-SHA512"`            |
//! | `signer`         | string, 32 hex          | [`PublicKey::fingerprint`]               |
//! | `signed_at`      | number                  | Unix seconds, claimed by the signer      |
//! | `content_length` | number                  | content length in bytes                  |
//! | `content_sha512` | string, 128 lowercase hex | SHA-512 of the content                 |
//! | `name`           | string, optional        | file name, at most 1024 bytes            |
//! | `media_type`     | string, optional        | e.g. `application/pdf`, at most 255 bytes|
//! | `signature`      | string                  | composite signature, unpadded base64url  |
//! | `timestamp`      | string, optional        | RFC 3161 TimeStampToken DER, unpadded base64url, at most 32 KiB |
//!
//! Numbers are at most 2^53 - 1 so that every JSON parser reads them exactly.
//!
//! The signature is `Composite-Sign(sk, S, ctx = "xenseal.seal.v1")` where
//! the statement `S` is the concatenation of:
//!
//! ```text
//! "xenseal.seal.v1"                 15 bytes
//! 0x01                              version
//! SHA-256(composite public key)     32 bytes (binds the full key)
//! signed_at                         u64 big-endian
//! content_length                    u64 big-endian
//! SHA-512(content)                  64 bytes
//! name:       0x00 | 0x01 || u32 big-endian length || UTF-8 bytes
//! media_type: 0x00 | 0x01 || u32 big-endian length || UTF-8 bytes
//! ```

use core::fmt;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::composite::{CompositeSignature, KeyPair, PublicKey, SignError, VerifyError, ALGORITHM};

/// Context string passed to the composite signature for seals.
pub const SEAL_CONTEXT: &[u8] = b"xenseal.seal.v1";
/// Current seal format version.
pub const SEAL_VERSION: u8 = 1;
/// Maximum length of [`SealOptions::name`] in bytes.
pub const MAX_NAME_LEN: usize = 1024;
/// Maximum length of [`SealOptions::media_type`] in bytes.
pub const MAX_MEDIA_TYPE_LEN: usize = 255;
/// Maximum accepted size of a seal JSON document in bytes.
pub const MAX_SEAL_JSON_LEN: usize = 64 * 1024;
/// What [`Seal::timestamp_status`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampStatus {
    /// No timestamp is attached.
    Absent,
    /// A structurally valid RFC 3161 token for this seal is attached. Its
    /// TSA signature has **not** been checked.
    Attached,
    /// A token is attached but is malformed or was issued for other data.
    /// The seal itself is unaffected.
    Invalid(&'static str),
}

/// The signature inside a seal. Without the `kpqc-experimental` feature
/// only the RFC 10073 composite exists, so seals are unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SealSignature {
    Composite(CompositeSignature),
    #[cfg(feature = "kpqc-experimental")]
    Kpqc(crate::kpqc::Signature),
}

impl SealSignature {
    fn alg(&self) -> &'static str {
        match self {
            Self::Composite(_) => ALGORITHM,
            #[cfg(feature = "kpqc-experimental")]
            Self::Kpqc(s) => s.suite().label(),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Composite(s) => s.to_bytes(),
            #[cfg(feature = "kpqc-experimental")]
            Self::Kpqc(s) => s.to_bytes(),
        }
    }

    fn to_base64(&self) -> String {
        match self {
            Self::Composite(s) => s.to_base64(),
            #[cfg(feature = "kpqc-experimental")]
            Self::Kpqc(s) => s.to_base64(),
        }
    }

    /// Checks `alg` and decodes `signature` for it.
    fn parse(alg: &str, signature: &str) -> Result<Self, SealError> {
        if alg == ALGORITHM {
            return CompositeSignature::from_base64(signature)
                .map(Self::Composite)
                .map_err(|_| SealError::Format("signature"));
        }
        #[cfg(feature = "kpqc-experimental")]
        if let Some(suite) = crate::kpqc::Suite::from_label(alg) {
            return match crate::kpqc::Signature::from_base64(signature) {
                Ok(s) if s.suite() == suite => Ok(Self::Kpqc(s)),
                _ => Err(SealError::Format("signature")),
            };
        }
        Err(SealError::Format("unsupported algorithm"))
    }

    fn is_supported(alg: &str) -> bool {
        #[cfg(feature = "kpqc-experimental")]
        if crate::kpqc::Suite::from_label(alg).is_some() {
            return true;
        }
        alg == ALGORITHM
    }
}

/// Maximum size in bytes of an attached RFC 3161 timestamp token.
pub const MAX_TIMESTAMP_LEN: usize = 32 * 1024;
/// Largest integer that JSON parsers based on IEEE 754 doubles read exactly.
const MAX_JSON_INT: u64 = (1 << 53) - 1;

/// Error returned when creating, parsing or verifying a seal.
#[derive(Debug)]
#[non_exhaustive]
pub enum SealError {
    /// Reading the content failed.
    Io(std::io::Error),
    /// Signing failed.
    Sign(SignError),
    /// The seal document is not a valid version 1 seal.
    Format(&'static str),
    /// The seal was made with a different key than the one supplied.
    WrongKey,
    /// The content does not match the length or digest in the seal.
    ContentMismatch,
    /// The signature does not verify.
    InvalidSignature,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "reading content failed: {e}"),
            Self::Sign(e) => write!(f, "signing failed: {e}"),
            Self::Format(what) => write!(f, "invalid seal: {what}"),
            Self::WrongKey => f.write_str("seal was made with a different key"),
            Self::ContentMismatch => f.write_str("content does not match the seal"),
            Self::InvalidSignature => f.write_str("seal signature is invalid"),
        }
    }
}

impl std::error::Error for SealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sign(e) => Some(e),
            _ => None,
        }
    }
}

/// Optional metadata and settings for [`Seal::sign_reader`].
#[derive(Debug, Clone, Default)]
pub struct SealOptions {
    name: Option<String>,
    media_type: Option<String>,
    signed_at: Option<u64>,
}

impl SealOptions {
    /// Creates empty options: no name, no media type, current time.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a file name (at most [`MAX_NAME_LEN`] bytes) in the seal.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Records a media type such as `application/pdf`
    /// (at most [`MAX_MEDIA_TYPE_LEN`] bytes).
    pub fn media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }

    /// Sets `signed_at` (Unix seconds) instead of reading the system clock.
    pub fn signed_at(mut self, unix_seconds: u64) -> Self {
        self.signed_at = Some(unix_seconds);
        self
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealJson {
    xenseal: u8,
    alg: String,
    signer: String,
    signed_at: u64,
    content_length: u64,
    content_sha512: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    media_type: Option<String>,
    signature: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    timestamp: Option<String>,
}

/// Optional fields are either absent or a string; an explicit `null` is
/// rejected so that each seal has exactly one accepted JSON form.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// A detached seal over some content. See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    signer: String,
    signed_at: u64,
    content_length: u64,
    content_sha512: [u8; 64],
    name: Option<String>,
    media_type: Option<String>,
    signature: SealSignature,
    timestamp: Option<Vec<u8>>,
}

fn signature_result(result: Result<(), VerifyError>) -> Result<(), SealError> {
    match result {
        Ok(()) => Ok(()),
        Err(VerifyError::InvalidSignature) => Err(SealError::InvalidSignature),
        Err(_) => Err(SealError::Format("signature")),
    }
}

fn hash_reader<R: Read>(mut reader: R) -> std::io::Result<(u64, [u8; 64])> {
    let mut hasher = Sha512::new();
    let mut len: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
    }
    Ok((len, hasher.finalize().into()))
}

fn check_text(value: &Option<String>, max: usize, what: &'static str) -> Result<(), &'static str> {
    match value {
        Some(s) if s.len() > max => Err(what),
        Some(s) if s.chars().any(|c| c.is_control() || is_bidi_control(c)) => Err(what),
        _ => Ok(()),
    }
}

/// Unicode bidirectional formatting characters, which can make a displayed
/// name differ from its bytes (e.g. `"a\u{202e}fdp.exe"` shows as
/// `aexe.pdf`). They are not `char::is_control`.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn push_opt(out: &mut Vec<u8>, value: &Option<String>) {
    match value {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            // Lengths are limited to MAX_NAME_LEN, so this cannot truncate.
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

impl Seal {
    /// Signs everything `reader` yields. The content is hashed in a stream,
    /// so files of any size use constant memory.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use xenseal::{KeyPair, Seal, SealOptions};
    ///
    /// let keys = KeyPair::generate()?;
    /// let content = b"contract text";
    /// let seal = Seal::sign_reader(&keys, Cursor::new(content), SealOptions::new().name("contract.txt"))?;
    /// // Store `seal.to_json()` next to the file, e.g. as `contract.txt.xenseal`.
    /// seal.verify_reader(&keys.public_key(), Cursor::new(content))?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn sign_reader<R: Read>(
        keys: &KeyPair,
        reader: R,
        options: SealOptions,
    ) -> Result<Self, SealError> {
        let public = keys.public_key();
        let mut seal = Self::unsigned(public.fingerprint(), reader, options)?;
        let statement = seal.statement(public.as_bytes());
        seal.signature = SealSignature::Composite(
            keys.sign(&statement, SEAL_CONTEXT)
                .map_err(SealError::Sign)?,
        );
        Ok(seal)
    }

    /// Checks the options, hashes the content and returns a seal whose
    /// signature is a placeholder that the caller must replace.
    fn unsigned<R: Read>(
        signer: String,
        reader: R,
        options: SealOptions,
    ) -> Result<Self, SealError> {
        check_text(
            &options.name,
            MAX_NAME_LEN,
            "name too long or contains control or bidi characters",
        )
        .map_err(|w| SealError::Sign(SignError::InvalidInput(w)))?;
        check_text(
            &options.media_type,
            MAX_MEDIA_TYPE_LEN,
            "media type too long or contains control or bidi characters",
        )
        .map_err(|w| SealError::Sign(SignError::InvalidInput(w)))?;

        let signed_at = match options.signed_at {
            Some(t) => t,
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| SealError::Sign(SignError::InvalidInput("system clock before 1970")))?
                .as_secs(),
        };
        if signed_at > MAX_JSON_INT {
            return Err(SealError::Sign(SignError::InvalidInput(
                "signed_at too large",
            )));
        }

        let (content_length, content_sha512) = hash_reader(reader).map_err(SealError::Io)?;
        if content_length > MAX_JSON_INT {
            return Err(SealError::Sign(SignError::InvalidInput(
                "content too large",
            )));
        }

        Ok(Self {
            signer,
            signed_at,
            content_length,
            content_sha512,
            name: options.name,
            media_type: options.media_type,
            // Placeholder, replaced by the caller.
            signature: SealSignature::Composite(
                CompositeSignature::from_bytes(&[0u8; crate::composite::SIGNATURE_LEN])
                    .expect("length is correct"),
            ),
            timestamp: None,
        })
    }

    /// Signs a byte string. Same as [`Seal::sign_reader`] over `content`.
    pub fn sign_bytes(
        keys: &KeyPair,
        content: &[u8],
        options: SealOptions,
    ) -> Result<Self, SealError> {
        Self::sign_reader(keys, content, options)
    }

    /// Checks that the seal was made by `public` over exactly the content
    /// that `reader` yields.
    ///
    /// The signature is checked before the content is read, so a forged
    /// seal is rejected without hashing a possibly large file.
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::{KeyPair, Seal, SealOptions};
    ///
    /// let keys = KeyPair::generate()?;
    /// let seal = Seal::sign_bytes(&keys, b"v1", SealOptions::new())?;
    /// assert!(seal.verify_reader(&keys.public_key(), &b"v1"[..]).is_ok());
    /// // Changed content is rejected.
    /// assert!(seal.verify_reader(&keys.public_key(), &b"v2"[..]).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify_reader<R: Read>(&self, public: &PublicKey, reader: R) -> Result<(), SealError> {
        if self.signer != public.fingerprint() {
            return Err(SealError::WrongKey);
        }
        // Single-arm without the `kpqc-experimental` feature.
        #[allow(clippy::infallible_destructuring_match)]
        let signature = match &self.signature {
            SealSignature::Composite(s) => s,
            #[cfg(feature = "kpqc-experimental")]
            SealSignature::Kpqc(_) => return Err(SealError::WrongKey),
        };
        let statement = self.statement(public.as_bytes());
        signature_result(public.verify(&statement, SEAL_CONTEXT, signature))?;
        self.check_content(reader)
    }

    /// Hashes `reader` and compares it with the length and digest in the
    /// seal.
    fn check_content<R: Read>(&self, reader: R) -> Result<(), SealError> {
        // Read at most one byte more than the seal promises, so an endless
        // or oversized reader fails fast instead of being hashed to the end.
        let limit = self.content_length.saturating_add(1);
        let (len, digest) = hash_reader(reader.take(limit)).map_err(SealError::Io)?;
        if len != self.content_length || digest != self.content_sha512 {
            return Err(SealError::ContentMismatch);
        }
        Ok(())
    }

    /// Checks the seal against a byte string.
    pub fn verify_bytes(&self, public: &PublicKey, content: &[u8]) -> Result<(), SealError> {
        self.verify_reader(public, content)
    }

    /// The signed statement `S` described in the module docs.
    fn statement(&self, public_key_bytes: &[u8]) -> Vec<u8> {
        let mut s = Vec::with_capacity(15 + 1 + 32 + 8 + 8 + 64 + 2 + 64);
        s.extend_from_slice(SEAL_CONTEXT);
        s.push(SEAL_VERSION);
        s.extend_from_slice(&Sha256::digest(public_key_bytes));
        s.extend_from_slice(&self.signed_at.to_be_bytes());
        s.extend_from_slice(&self.content_length.to_be_bytes());
        s.extend_from_slice(&self.content_sha512);
        push_opt(&mut s, &self.name);
        push_opt(&mut s, &self.media_type);
        s
    }

    /// Serializes the seal as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        let doc = SealJson {
            xenseal: SEAL_VERSION,
            alg: self.signature.alg().to_owned(),
            signer: self.signer.clone(),
            signed_at: self.signed_at,
            content_length: self.content_length,
            content_sha512: hex_lower(&self.content_sha512),
            name: self.name.clone(),
            media_type: self.media_type.clone(),
            signature: self.signature.to_base64(),
            timestamp: self.timestamp.as_deref().map(crate::b64::encode),
        };
        serde_json::to_string_pretty(&doc).expect("seal serializes") + "\n"
    }

    /// Parses a seal from JSON. This checks the format only; call
    /// [`Seal::verify_reader`] or [`Seal::verify_bytes`] to check it.
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::{KeyPair, Seal, SealOptions};
    ///
    /// let keys = KeyPair::generate()?;
    /// let json = Seal::sign_bytes(&keys, b"data", SealOptions::new())?.to_json();
    ///
    /// let seal = Seal::from_json(&json)?;
    /// seal.verify_bytes(&keys.public_key(), b"data")?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_json(json: &str) -> Result<Self, SealError> {
        if json.len() > MAX_SEAL_JSON_LEN {
            return Err(SealError::Format("document too large"));
        }
        let doc: SealJson =
            serde_json::from_str(json).map_err(|_| SealError::Format("not a version 1 seal"))?;
        if doc.xenseal != SEAL_VERSION {
            return Err(SealError::Format("unsupported version"));
        }
        if !SealSignature::is_supported(&doc.alg) {
            return Err(SealError::Format("unsupported algorithm"));
        }
        if doc.signer.len() != 32
            || !doc
                .signer
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SealError::Format("signer"));
        }
        if doc.signed_at > MAX_JSON_INT || doc.content_length > MAX_JSON_INT {
            return Err(SealError::Format("number out of range"));
        }
        let content_sha512 =
            parse_hex64(&doc.content_sha512).ok_or(SealError::Format("content_sha512"))?;
        check_text(&doc.name, MAX_NAME_LEN, "name").map_err(SealError::Format)?;
        check_text(&doc.media_type, MAX_MEDIA_TYPE_LEN, "media_type").map_err(SealError::Format)?;
        let signature = SealSignature::parse(&doc.alg, &doc.signature)?;
        // The timestamp is not covered by the seal signature, so a broken or
        // foreign token must not make an otherwise valid seal unreadable. It
        // is kept as-is and reported by `timestamp_status`.
        let timestamp = match &doc.timestamp {
            None => None,
            Some(t) if t.len() > MAX_TIMESTAMP_LEN.div_ceil(3) * 4 => {
                return Err(SealError::Format("timestamp too large"))
            }
            Some(t) => Some(crate::b64::decode(t).ok_or(SealError::Format("timestamp"))?),
        };
        Ok(Self {
            signer: doc.signer,
            signed_at: doc.signed_at,
            content_length: doc.content_length,
            content_sha512,
            name: doc.name,
            media_type: doc.media_type,
            signature,
            timestamp,
        })
    }

    /// The value an RFC 3161 time-stamping authority should timestamp for
    /// this seal: SHA-512 of the composite signature bytes. See
    /// [Trusted time](self#trusted-time-rfc-3161).
    pub fn timestamp_imprint(&self) -> [u8; 64] {
        Sha512::digest(self.signature.to_bytes()).into()
    }

    /// Attaches an RFC 3161 `TimeStampToken` (DER `ContentInfo`), replacing
    /// any earlier one.
    ///
    /// Fails unless the token's message imprint is SHA-512 of
    /// [`Seal::timestamp_imprint`]'s input, i.e. unless it was issued for
    /// this seal. The TSA's signature and certificate are **not** checked;
    /// see [Trusted time](self#trusted-time-rfc-3161).
    pub fn with_timestamp(mut self, token: &[u8]) -> Result<Self, SealError> {
        self.check_timestamp(token).map_err(SealError::Format)?;
        self.timestamp = Some(token.to_vec());
        Ok(self)
    }

    fn check_timestamp(&self, token: &[u8]) -> Result<(), &'static str> {
        if token.len() > MAX_TIMESTAMP_LEN {
            return Err("timestamp too large");
        }
        let info =
            crate::der::parse_timestamp_token(token).ok_or("timestamp is not an RFC 3161 token")?;
        if info.hash_oid != crate::der::OID_SHA512 {
            return Err("timestamp imprint is not SHA-512");
        }
        if info.hashed_message != self.timestamp_imprint() {
            return Err("timestamp was issued for another seal");
        }
        Ok(())
    }

    /// Builds an RFC 3161 `TimeStampReq` (DER) for this seal, to send to a
    /// time-stamping authority with `Content-Type: application/timestamp-query`.
    /// Pass the reply to [`Seal::with_timestamp_response`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn post(_url: &str, _body: &[u8]) -> Vec<u8> { unimplemented!() }
    /// use xenseal::{KeyPair, Seal, SealOptions};
    ///
    /// let keys = KeyPair::generate()?;
    /// let seal = Seal::sign_bytes(&keys, b"data", SealOptions::new())?;
    /// let request = seal.timestamp_request()?;
    /// // POST `request` to a TSA with Content-Type: application/timestamp-query.
    /// let reply = post("https://freetsa.org/tsr", &request);
    /// let seal = seal.with_timestamp_response(&reply)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn timestamp_request(&self) -> Result<Vec<u8>, SealError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| SealError::Sign(SignError::Rng))?;
        Ok(crate::der::timestamp_request(
            &self.timestamp_imprint(),
            &nonce,
        ))
    }

    /// Attaches the token from an RFC 3161 `TimeStampResp` (the body a TSA
    /// returns, `application/timestamp-reply`). Same checks as
    /// [`Seal::with_timestamp`]; fails if the TSA did not grant the request.
    pub fn with_timestamp_response(self, response: &[u8]) -> Result<Self, SealError> {
        let token = crate::der::token_from_response(response).map_err(SealError::Format)?;
        self.with_timestamp(token)
    }

    /// Whether a timestamp is attached and whether it is structurally an
    /// RFC 3161 token issued for this seal. A seal read with
    /// [`Seal::from_json`] keeps a malformed or foreign token instead of
    /// failing, because the token is not covered by the seal signature.
    pub fn timestamp_status(&self) -> TimestampStatus {
        match self.timestamp.as_deref() {
            None => TimestampStatus::Absent,
            Some(t) => match self.check_timestamp(t) {
                Ok(()) => TimestampStatus::Attached,
                Err(why) => TimestampStatus::Invalid(why),
            },
        }
    }

    /// The attached RFC 3161 token, if it is structurally valid and was
    /// issued for this seal. Its TSA signature has not been checked by
    /// xenseal.
    pub fn timestamp_token(&self) -> Option<&[u8]> {
        let t = self.timestamp.as_deref()?;
        self.check_timestamp(t).ok().map(|()| t)
    }

    /// The `genTime` written in the attached token (GeneralizedTime, e.g.
    /// `20261215093000Z`), **as claimed by the token and not verified**.
    /// Trust it only after verifying the token's TSA signature yourself.
    pub fn timestamp_gen_time_unverified(&self) -> Option<&str> {
        let token = self.timestamp_token()?;
        let info = crate::der::parse_timestamp_token(token)?;
        core::str::from_utf8(info.gen_time).ok()
    }

    /// Fingerprint of the signing key ([`PublicKey::fingerprint`]).
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// Unix seconds claimed by the signer. Not a trusted timestamp.
    pub fn signed_at(&self) -> u64 {
        self.signed_at
    }

    /// Length of the sealed content in bytes.
    pub fn content_length(&self) -> u64 {
        self.content_length
    }

    /// SHA-512 digest of the sealed content.
    pub fn content_sha512(&self) -> &[u8; 64] {
        &self.content_sha512
    }

    /// File name recorded by the signer, if any.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Media type recorded by the signer, if any.
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }
}

/// **Experimental** seals with the KpqC suites of [`crate::kpqc`]
/// (feature `kpqc-experimental`). The seal format is the same; `alg` is the
/// suite's [`label`](crate::kpqc::Suite::label) and `signature` is the
/// tagged suite signature. Verifiers without the feature reject such seals
/// as `unsupported algorithm`.
#[cfg(feature = "kpqc-experimental")]
impl Seal {
    /// Like [`Seal::sign_reader`], with an experimental KpqC suite key.
    pub fn sign_reader_kpqc<R: Read>(
        keys: &crate::kpqc::KeyPair,
        reader: R,
        options: SealOptions,
    ) -> Result<Self, SealError> {
        let public = keys.public_key();
        let mut seal = Self::unsigned(public.fingerprint(), reader, options)?;
        let statement = seal.statement(public.as_bytes());
        seal.signature = SealSignature::Kpqc(
            keys.sign(&statement, SEAL_CONTEXT)
                .map_err(SealError::Sign)?,
        );
        Ok(seal)
    }

    /// Like [`Seal::sign_bytes`], with an experimental KpqC suite key.
    pub fn sign_bytes_kpqc(
        keys: &crate::kpqc::KeyPair,
        content: &[u8],
        options: SealOptions,
    ) -> Result<Self, SealError> {
        Self::sign_reader_kpqc(keys, content, options)
    }

    /// Like [`Seal::verify_reader`], for a seal made with an experimental
    /// KpqC suite. A composite seal is rejected as [`SealError::WrongKey`].
    pub fn verify_reader_kpqc<R: Read>(
        &self,
        public: &crate::kpqc::PublicKey,
        reader: R,
    ) -> Result<(), SealError> {
        if self.signer != public.fingerprint() {
            return Err(SealError::WrongKey);
        }
        let SealSignature::Kpqc(signature) = &self.signature else {
            return Err(SealError::WrongKey);
        };
        let statement = self.statement(public.as_bytes());
        signature_result(public.verify(&statement, SEAL_CONTEXT, signature))?;
        self.check_content(reader)
    }

    /// Like [`Seal::verify_bytes`], for an experimental KpqC suite seal.
    pub fn verify_bytes_kpqc(
        &self,
        public: &crate::kpqc::PublicKey,
        content: &[u8],
    ) -> Result<(), SealError> {
        self.verify_reader_kpqc(public, content)
    }

    /// The experimental suite of this seal, or `None` for an RFC 10073
    /// composite seal.
    pub fn kpqc_suite(&self) -> Option<crate::kpqc::Suite> {
        match &self.signature {
            SealSignature::Kpqc(s) => Some(s.suite()),
            SealSignature::Composite(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::SECRET_KEY_LEN;

    fn keys(n: u8) -> KeyPair {
        KeyPair::from_secret_bytes(&[n; SECRET_KEY_LEN])
    }

    fn opts() -> SealOptions {
        SealOptions::new()
            .name("report.pdf")
            .media_type("application/pdf")
            .signed_at(1_800_000_000)
    }

    #[test]
    fn endless_reader_is_rejected_quickly() {
        let kp = keys(1);
        let seal = Seal::sign_bytes(&kp, b"content", opts()).unwrap();
        // `repeat` never ends; verification must stop after length + 1 bytes.
        let err = seal
            .verify_reader(&kp.public_key(), std::io::repeat(b'c'))
            .unwrap_err();
        assert!(matches!(err, SealError::ContentMismatch));
    }

    #[test]
    fn round_trip_through_json() {
        let kp = keys(1);
        let seal = Seal::sign_bytes(&kp, b"content", opts()).unwrap();
        let back = Seal::from_json(&seal.to_json()).unwrap();
        assert_eq!(back, seal);
        back.verify_bytes(&kp.public_key(), b"content").unwrap();
        assert_eq!(back.name(), Some("report.pdf"));
        assert_eq!(back.signed_at(), 1_800_000_000);
        assert_eq!(back.content_length(), 7);
    }

    #[test]
    fn rejects_bidi_controls_in_names() {
        let kp = keys(1);
        for bad in ["a\u{202e}fdp.exe", "x\u{2066}y", "\u{200f}z"] {
            assert!(Seal::sign_bytes(&kp, b"c", SealOptions::new().name(bad)).is_err());
        }
        assert!(Seal::sign_bytes(&kp, b"c", SealOptions::new().name("계약서 v2.pdf")).is_ok());
    }

    #[test]
    fn rejects_other_content_and_other_key() {
        let kp = keys(1);
        let seal = Seal::sign_bytes(&kp, b"content", opts()).unwrap();
        assert!(matches!(
            seal.verify_bytes(&kp.public_key(), b"Content"),
            Err(SealError::ContentMismatch)
        ));
        assert!(matches!(
            seal.verify_bytes(&kp.public_key(), b"content!"),
            Err(SealError::ContentMismatch)
        ));
        assert!(matches!(
            seal.verify_bytes(&keys(2).public_key(), b"content"),
            Err(SealError::WrongKey)
        ));
    }

    #[test]
    fn every_field_is_signed() {
        let kp = keys(1);
        let pk = kp.public_key();
        let json = Seal::sign_bytes(&kp, b"content", opts()).unwrap().to_json();
        let edits: [(&str, &str); 4] = [
            ("1800000000", "1800000001"),
            ("report.pdf", "report2.pdf"),
            ("application/pdf", "application/zip"),
            ("\"content_length\": 7", "\"content_length\": 8"),
        ];
        for (from, to) in edits {
            assert!(json.contains(from), "{from}");
            let seal = Seal::from_json(&json.replacen(from, to, 1)).unwrap();
            assert!(
                matches!(
                    seal.verify_bytes(&pk, b"content"),
                    Err(SealError::InvalidSignature)
                ),
                "{from}"
            );
        }
        // Removing an optional field also breaks the signature.
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut obj = v.as_object().unwrap().clone();
        obj.remove("name");
        let seal = Seal::from_json(&serde_json::to_string(&obj).unwrap()).unwrap();
        assert!(matches!(
            seal.verify_bytes(&pk, b"content"),
            Err(SealError::InvalidSignature)
        ));
    }

    #[test]
    fn parser_is_strict() {
        let kp = keys(1);
        let json = Seal::sign_bytes(&kp, b"x", opts()).unwrap().to_json();
        for (from, to) in [
            ("\"xenseal\": 1", "\"xenseal\": 2"),
            ("id-MLDSA65-Ed25519-SHA512", "id-MLDSA87-Ed448-SHAKE256"),
            ("\"xenseal\": 1", "\"xenseal\": 1, \"extra\": 0"),
            ("\"xenseal\": 1", "\"xenseal\": 1, \"xenseal\": 1"),
            ("report.pdf", "report\\n.pdf"),
        ] {
            assert!(json.contains(from));
            assert!(
                Seal::from_json(&json.replacen(from, to, 1)).is_err(),
                "{to}"
            );
        }
        let upper = {
            let v: serde_json::Value = serde_json::from_str(&json).unwrap();
            let h = v["content_sha512"].as_str().unwrap().to_owned();
            json.replace(&h, &h.to_uppercase())
        };
        assert!(Seal::from_json(&upper).is_err());
        assert!(Seal::from_json(&" ".repeat(MAX_SEAL_JSON_LEN + 1)).is_err());
    }

    #[test]
    fn rejects_bad_options() {
        let kp = keys(1);
        assert!(Seal::sign_bytes(&kp, b"", SealOptions::new().name("a".repeat(1025))).is_err());
        assert!(Seal::sign_bytes(&kp, b"", SealOptions::new().name("a\u{0}b")).is_err());
        assert!(Seal::sign_bytes(&kp, b"", SealOptions::new().signed_at(1 << 53)).is_err());
        Seal::sign_bytes(&kp, b"", SealOptions::new()).unwrap();
    }

    #[test]
    fn streams_large_content() {
        let kp = keys(1);
        let data = vec![0xabu8; 300_000];
        let seal = Seal::sign_reader(&kp, &data[..], opts()).unwrap();
        seal.verify_reader(&kp.public_key(), &data[..]).unwrap();
        assert_eq!(seal.content_length(), 300_000);
        assert_eq!(
            seal.content_sha512(),
            &<[u8; 64]>::from(Sha512::digest(&data))
        );
    }

    #[cfg(feature = "kpqc-experimental")]
    #[test]
    fn kpqc_seals_round_trip_and_stay_separate() {
        use crate::kpqc::{KeyPair as KKeyPair, Suite};
        for suite in Suite::ALL {
            let kk = KKeyPair::generate(suite).unwrap();
            let seal = Seal::sign_bytes_kpqc(&kk, b"content", opts()).unwrap();
            let json = seal.to_json();
            assert!(json.contains(suite.label()));
            let back = Seal::from_json(&json).unwrap();
            assert_eq!(back, seal);
            assert_eq!(back.kpqc_suite(), Some(suite));
            back.verify_bytes_kpqc(&kk.public_key(), b"content")
                .unwrap();
            assert!(matches!(
                back.verify_bytes_kpqc(&kk.public_key(), b"other"),
                Err(SealError::ContentMismatch)
            ));
            // A KpqC seal is never accepted by the composite verifier.
            assert!(matches!(
                back.verify_bytes(&keys(1).public_key(), b"content"),
                Err(SealError::WrongKey)
            ));
            // Another key of the same suite is rejected.
            let other = KKeyPair::generate(suite).unwrap();
            assert!(matches!(
                back.verify_bytes_kpqc(&other.public_key(), b"content"),
                Err(SealError::WrongKey)
            ));
            // Relabelling the seal as the other suite is rejected.
            let other_suite = Suite::ALL.into_iter().find(|s| *s != suite).unwrap();
            let relabelled = json.replace(suite.label(), other_suite.label());
            assert!(matches!(
                Seal::from_json(&relabelled),
                Err(SealError::Format("signature"))
            ));
        }
        // A composite seal is not accepted by the KpqC verifier.
        let kp = keys(1);
        let seal = Seal::sign_bytes(&kp, b"content", opts()).unwrap();
        assert_eq!(seal.kpqc_suite(), None);
        let kk = KKeyPair::generate(Suite::Haetae3Ed25519).unwrap();
        assert!(matches!(
            seal.verify_bytes_kpqc(&kk.public_key(), b"content"),
            Err(SealError::WrongKey)
        ));
    }
}
