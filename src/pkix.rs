//! Standard ASN.1 key encodings from RFC 10073, Section 5:
//! `SubjectPublicKeyInfo` (RFC 5280) for public keys and PKCS#8
//! `OneAsymmetricKey` (RFC 5958) for secret keys, as DER or PEM.
//!
//! These are the encodings other RFC 10073 implementations (for example in
//! X.509 certificates) use, so keys can move between xenseal and other
//! tools. They are checked against the `x5c` certificate and `sk_pkcs8`
//! value of the official test vectors in `tests/rfc10073.rs`.
//!
//! For `id-MLDSA65-Ed25519-SHA512` both structures have a fixed size and
//! layout: the algorithm identifier is the OID with parameters absent, the
//! public key is the raw 1984-byte composite key in a `BIT STRING`, and the
//! private key is the raw 64-byte composite secret key in the `privateKey`
//! `OCTET STRING`. Decoding is strict: any other layout, any trailing data,
//! or a PKCS#8 version other than `v1` (0) is rejected.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::composite::{KeyPair, PublicKey, VerifyError, PUBLIC_KEY_LEN, SECRET_KEY_LEN};

/// DER of `AlgorithmIdentifier { id-MLDSA65-Ed25519-SHA512 }` (parameters
/// absent).
const ALG_ID: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30,
];

/// `SEQUENCE (2001) { ALG_ID, BIT STRING (1985) { 0 unused bits, pk } }`.
const SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x07, 0xd1, // SEQUENCE, 2001 bytes
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30, // ALG_ID
    0x03, 0x82, 0x07, 0xc1, // BIT STRING, 1985 bytes
    0x00, // no unused bits
];

/// `SEQUENCE (81) { INTEGER 0, ALG_ID, OCTET STRING (64) { sk } }`.
const PKCS8_PREFIX: [u8; 19] = [
    0x30, 0x51, // SEQUENCE, 81 bytes
    0x02, 0x01, 0x00, // version v1 (0)
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30, // ALG_ID
    0x04, 0x40, // OCTET STRING, 64 bytes
];

/// Length in bytes of a DER `SubjectPublicKeyInfo` for this algorithm.
pub const SPKI_DER_LEN: usize = SPKI_PREFIX.len() + PUBLIC_KEY_LEN;
/// Length in bytes of a DER PKCS#8 private key for this algorithm.
pub const PKCS8_DER_LEN: usize = PKCS8_PREFIX.len() + SECRET_KEY_LEN;

const PEM_PUBLIC: &str = "PUBLIC KEY";
const PEM_PRIVATE: &str = "PRIVATE KEY";

// Keep ALG_ID and the copies inside the prefixes in sync.
const _: () = {
    let mut i = 0;
    while i < ALG_ID.len() {
        assert!(SPKI_PREFIX[4 + i] == ALG_ID[i]);
        assert!(PKCS8_PREFIX[5 + i] == ALG_ID[i]);
        i += 1;
    }
};

impl PublicKey {
    /// Encodes the key as a DER `SubjectPublicKeyInfo` (RFC 10073 §5).
    pub fn to_spki_der(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SPKI_DER_LEN);
        out.extend_from_slice(&SPKI_PREFIX);
        out.extend_from_slice(self.as_bytes());
        out
    }

    /// Decodes a DER `SubjectPublicKeyInfo` for `id-MLDSA65-Ed25519-SHA512`.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, VerifyError> {
        match der.strip_prefix(&SPKI_PREFIX[..]) {
            Some(pk) if der.len() == SPKI_DER_LEN => Self::from_bytes(pk),
            _ => Err(VerifyError::InvalidPublicKey),
        }
    }

    /// Encodes the key as PEM (`-----BEGIN PUBLIC KEY-----`).
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::{KeyPair, PublicKey};
    ///
    /// let keys = KeyPair::generate()?;
    /// let pem = keys.public_key().to_pem();
    /// assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
    /// assert_eq!(PublicKey::from_pem(&pem)?, keys.public_key());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_PUBLIC, &self.to_spki_der())
    }

    /// Decodes a PEM `PUBLIC KEY` block holding a `SubjectPublicKeyInfo`.
    pub fn from_pem(pem: &str) -> Result<Self, VerifyError> {
        let der = pem_decode(PEM_PUBLIC, pem).ok_or(VerifyError::InvalidPublicKey)?;
        Self::from_spki_der(&der)
    }
}

impl KeyPair {
    /// Encodes the secret key as DER PKCS#8 `OneAsymmetricKey` v1
    /// (RFC 10073 §5). The result holds secret material and is zeroized on
    /// drop.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PKCS8_DER_LEN));
        out.extend_from_slice(&PKCS8_PREFIX);
        out.extend_from_slice(&self.to_secret_bytes()[..]);
        out
    }

    /// Decodes a DER PKCS#8 private key for `id-MLDSA65-Ed25519-SHA512`.
    ///
    /// Only version `v1` (0) without attributes or an embedded public key
    /// is accepted, which is the form RFC 10073 implementations produce.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, VerifyError> {
        match der.strip_prefix(&PKCS8_PREFIX[..]) {
            Some(sk) if der.len() == PKCS8_DER_LEN => Self::try_from_secret_slice(sk),
            _ => Err(VerifyError::InvalidSecretKey),
        }
    }

    /// Encodes the secret key as PEM (`-----BEGIN PRIVATE KEY-----`),
    /// unencrypted. Protect the result like the key itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::KeyPair;
    ///
    /// let keys = KeyPair::generate()?;
    /// let pem = keys.to_pkcs8_pem();
    /// let again = KeyPair::from_pkcs8_pem(&pem)?;
    /// assert_eq!(again.public_key(), keys.public_key());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(pem_encode(PEM_PRIVATE, &self.to_pkcs8_der()))
    }

    /// Decodes an unencrypted PEM `PRIVATE KEY` block.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, VerifyError> {
        let der = pem_decode(PEM_PRIVATE, pem).ok_or(VerifyError::InvalidSecretKey)?;
        let der = Zeroizing::new(der);
        Self::from_pkcs8_der(&der)
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = Zeroizing::new(STANDARD.encode(der));
    let mut out = String::with_capacity(body.len() + body.len() / 64 + 2 * label.len() + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in body.as_bytes().chunks(64) {
        // base64 output is ASCII, so every chunk is valid UTF-8.
        out.push_str(core::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decodes exactly one PEM block with the given label. Leading and trailing
/// whitespace around the block and whitespace inside the body are allowed;
/// anything else (other labels, explanatory text, headers) is rejected.
fn pem_decode(label: &str, pem: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let rest = pem
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .strip_prefix(begin.as_str())?;
    let body = rest.strip_suffix(end.as_str())?;
    if body.contains('-') || body.contains(':') {
        return None;
    }
    let compact = Zeroizing::new(
        body.chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    STANDARD.decode(compact.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_round_trip_and_strictness() {
        let kp = KeyPair::generate().unwrap();
        let pk = kp.public_key();
        let der = pk.to_spki_der();
        assert_eq!(der.len(), SPKI_DER_LEN);
        assert_eq!(PublicKey::from_spki_der(&der).unwrap(), pk);
        assert_eq!(PublicKey::from_pem(&pk.to_pem()).unwrap(), pk);

        let mut longer = der.clone();
        longer.push(0);
        assert!(PublicKey::from_spki_der(&longer).is_err(), "trailing data");
        assert!(PublicKey::from_spki_der(&der[..der.len() - 1]).is_err());
        let mut other_oid = der.clone();
        other_oid[15] ^= 1;
        assert!(PublicKey::from_spki_der(&other_oid).is_err(), "other OID");
    }

    #[test]
    fn pkcs8_round_trip_and_strictness() {
        let kp = KeyPair::generate().unwrap();
        let der = kp.to_pkcs8_der();
        assert_eq!(der.len(), PKCS8_DER_LEN);
        let back = KeyPair::from_pkcs8_der(&der).unwrap();
        assert_eq!(back.public_key(), kp.public_key());
        let back = KeyPair::from_pkcs8_pem(&kp.to_pkcs8_pem()).unwrap();
        assert_eq!(back.public_key(), kp.public_key());

        let mut v2 = der.to_vec();
        v2[4] = 1;
        assert!(KeyPair::from_pkcs8_der(&v2).is_err(), "version 2");
        let mut longer = der.to_vec();
        longer.push(0);
        assert!(KeyPair::from_pkcs8_der(&longer).is_err(), "trailing data");
    }

    #[test]
    fn pem_rejects_wrong_label_and_headers() {
        let kp = KeyPair::generate().unwrap();
        let pem = kp.public_key().to_pem();
        assert!(KeyPair::from_pkcs8_pem(&pem).is_err(), "wrong label");
        let with_header = pem.replacen("-----\n", "-----\nProc-Type: 4,ENCRYPTED\n", 1);
        assert!(PublicKey::from_pem(&with_header).is_err());
        let crlf = pem.replace('\n', "\r\n");
        assert!(PublicKey::from_pem(&crlf).is_ok(), "CRLF line endings");
        assert!(PublicKey::from_pem("").is_err());
    }
}
