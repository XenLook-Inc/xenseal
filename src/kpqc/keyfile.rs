//! PEM key files for the experimental suites (features `kpqc-experimental`
//! and `encryption`).
//!
//! The suites have no OID, so their keys cannot be standard PKCS#8 or SPKI.
//! The files use their own PEM labels instead, which no other tool reads,
//! so they are never mistaken for RFC 10073 keys:
//!
//! | File | PEM label | Body |
//! |---|---|---|
//! | public key | `XENSEAL EXPERIMENTAL KPQC PUBLIC KEY` | tagged public key |
//! | secret key | `XENSEAL EXPERIMENTAL KPQC PRIVATE KEY` | tagged secret key |
//! | encrypted secret key | `XENSEAL EXPERIMENTAL KPQC ENCRYPTED PRIVATE KEY` | DER `EncryptedPrivateKeyInfo` |
//!
//! The encrypted form reuses the PBES2 scheme of [`crate::encrypted`]
//! (scrypt N = 2^17, r = 8, p = 1, AES-256-CBC) and its work-factor limits.
//! Its plaintext is the tagged secret key itself, not a PKCS#8 structure.
//! Loading a secret key runs the HAETAE pairwise check of
//! [`KeyPair::from_secret_bytes`], so a wrong passphrase that happens to
//! leave valid padding is still rejected.

use pkcs8::der::pem::{self, LineEnding};
use pkcs8::der::{asn1::OctetString, Decode as _, Encode as _};
use pkcs8::pkcs5::EncryptionScheme;
use pkcs8::{EncryptedPrivateKeyInfoOwned, EncryptedPrivateKeyInfoRef};
use zeroize::Zeroizing;

use super::{KeyPair, PublicKey};
use crate::encrypted::{check_work_factor, scrypt_aes256cbc, KeyFileError, SCRYPT_LOG_N};

/// PEM label of an experimental public key.
pub const PUBLIC_KEY_LABEL: &str = "XENSEAL EXPERIMENTAL KPQC PUBLIC KEY";
/// PEM label of an unencrypted experimental secret key.
pub const PRIVATE_KEY_LABEL: &str = "XENSEAL EXPERIMENTAL KPQC PRIVATE KEY";
/// PEM label of a passphrase-encrypted experimental secret key.
pub const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "XENSEAL EXPERIMENTAL KPQC ENCRYPTED PRIVATE KEY";

fn decode_pem(text: &str) -> Result<(String, Zeroizing<Vec<u8>>), KeyFileError> {
    let (label, body) =
        pem::decode_vec(text.trim().as_bytes()).map_err(|_| KeyFileError::Format("not PEM"))?;
    Ok((label.to_string(), Zeroizing::new(body)))
}

fn encode_pem(label: &str, body: &[u8]) -> Result<String, KeyFileError> {
    pem::encode_string(label, LineEnding::LF, body)
        .map_err(|_| KeyFileError::Format("PEM encoding failed"))
}

/// The PEM label of `text`, if it is PEM. Use it to tell key kinds apart
/// before asking for a passphrase.
pub fn pem_label(text: &str) -> Option<String> {
    let first = text.trim_start().lines().next()?;
    let label = first.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
    Some(label.to_string())
}

impl PublicKey {
    /// Encodes the key as PEM (`XENSEAL EXPERIMENTAL KPQC PUBLIC KEY`).
    pub fn to_pem(&self) -> String {
        // Encoding a short byte string into PEM cannot fail.
        encode_pem(PUBLIC_KEY_LABEL, self.as_bytes()).unwrap_or_default()
    }

    /// Decodes a key written by [`PublicKey::to_pem`].
    pub fn from_pem(text: &str) -> Result<Self, KeyFileError> {
        let (label, body) = decode_pem(text)?;
        if label != PUBLIC_KEY_LABEL {
            return Err(KeyFileError::Format(
                "PEM label is not XENSEAL EXPERIMENTAL KPQC PUBLIC KEY",
            ));
        }
        Self::from_bytes(&body).map_err(|_| KeyFileError::Format("invalid public key"))
    }
}

impl KeyPair {
    /// Encodes the secret key as unencrypted PEM
    /// (`XENSEAL EXPERIMENTAL KPQC PRIVATE KEY`). Prefer
    /// [`KeyPair::to_encrypted_pem`].
    pub fn to_pem(&self) -> Zeroizing<String> {
        let sk = self.to_secret_bytes();
        Zeroizing::new(encode_pem(PRIVATE_KEY_LABEL, &sk).unwrap_or_default())
    }

    /// Decodes a key written by [`KeyPair::to_pem`].
    pub fn from_pem(text: &str) -> Result<Self, KeyFileError> {
        let (label, body) = decode_pem(text)?;
        if label != PRIVATE_KEY_LABEL {
            return Err(KeyFileError::Format(
                "PEM label is not XENSEAL EXPERIMENTAL KPQC PRIVATE KEY",
            ));
        }
        Self::from_secret_bytes(&body).map_err(|_| KeyFileError::Format("invalid secret key"))
    }

    /// Encrypts the secret key with `passphrase` as PEM
    /// (`XENSEAL EXPERIMENTAL KPQC ENCRYPTED PRIVATE KEY`).
    ///
    /// ```
    /// use xenseal::kpqc::{KeyPair, Suite};
    ///
    /// let keys = KeyPair::generate(Suite::Haetae3Ed25519)?;
    /// let pem = keys.to_encrypted_pem(b"correct horse battery staple")?;
    /// let again = KeyPair::from_encrypted_pem(&pem, b"correct horse battery staple")?;
    /// assert_eq!(again.public_key(), keys.public_key());
    /// assert!(KeyPair::from_encrypted_pem(&pem, b"wrong").is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_encrypted_pem(&self, passphrase: &[u8]) -> Result<String, KeyFileError> {
        self.encrypt_pem_with_cost(passphrase, SCRYPT_LOG_N)
    }

    #[doc(hidden)]
    pub fn encrypt_pem_with_cost(
        &self,
        passphrase: &[u8],
        log_n: u8,
    ) -> Result<String, KeyFileError> {
        let params = scrypt_aes256cbc(log_n)?;
        let sk = self.to_secret_bytes();
        let ciphertext = params
            .encrypt(passphrase, &sk)
            .map_err(|_| KeyFileError::Format("encryption failed"))?;
        let info = EncryptedPrivateKeyInfoOwned {
            encryption_algorithm: EncryptionScheme::Pbes2(params),
            encrypted_data: OctetString::new(ciphertext)
                .map_err(|_| KeyFileError::Format("DER encoding failed"))?,
        };
        let der = info
            .to_der()
            .map_err(|_| KeyFileError::Format("DER encoding failed"))?;
        // The PEM holds only ciphertext, so it does not need zeroizing.
        encode_pem(ENCRYPTED_PRIVATE_KEY_LABEL, &der)
    }

    /// Decrypts a key written by [`KeyPair::to_encrypted_pem`].
    pub fn from_encrypted_pem(text: &str, passphrase: &[u8]) -> Result<Self, KeyFileError> {
        let (label, der) = decode_pem(text)?;
        if label != ENCRYPTED_PRIVATE_KEY_LABEL {
            return Err(KeyFileError::Format(
                "PEM label is not XENSEAL EXPERIMENTAL KPQC ENCRYPTED PRIVATE KEY",
            ));
        }
        let info = EncryptedPrivateKeyInfoRef::from_der(&der)
            .map_err(|_| KeyFileError::Format("not an encrypted key"))?;
        check_work_factor(&info.encryption_algorithm)?;
        let plain = Zeroizing::new(
            info.encryption_algorithm
                .decrypt(passphrase, info.encrypted_data.as_bytes())
                .map_err(|_| KeyFileError::WrongPassphrase)?,
        );
        Self::from_secret_bytes(&plain).map_err(|_| KeyFileError::WrongPassphrase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kpqc::Suite;

    // Low scrypt cost keeps the tests fast; the format is the same.
    const TEST_LOG_N: u8 = 10;

    #[test]
    fn public_key_pem_round_trip() {
        for suite in Suite::ALL {
            let keys = KeyPair::generate(suite).unwrap();
            let pem = keys.public_key().to_pem();
            assert!(pem.starts_with("-----BEGIN XENSEAL EXPERIMENTAL KPQC PUBLIC KEY-----\n"));
            assert_eq!(pem_label(&pem).as_deref(), Some(PUBLIC_KEY_LABEL));
            assert_eq!(PublicKey::from_pem(&pem).unwrap(), keys.public_key());
        }
    }

    #[test]
    fn secret_key_pem_round_trip() {
        for suite in Suite::ALL {
            let keys = KeyPair::generate(suite).unwrap();
            let plain = keys.to_pem();
            assert_eq!(
                KeyPair::from_pem(&plain).unwrap().public_key(),
                keys.public_key()
            );
            let enc = keys
                .encrypt_pem_with_cost(b"passphrase", TEST_LOG_N)
                .unwrap();
            assert_eq!(
                pem_label(&enc).as_deref(),
                Some(ENCRYPTED_PRIVATE_KEY_LABEL)
            );
            let again = KeyPair::from_encrypted_pem(&enc, b"passphrase").unwrap();
            assert_eq!(again.public_key(), keys.public_key());
            assert_eq!(*again.to_secret_bytes(), *keys.to_secret_bytes());
        }
    }

    #[test]
    fn wrong_passphrase_and_wrong_labels_are_rejected() {
        let keys = KeyPair::generate(Suite::Haetae3Ed25519).unwrap();
        let enc = keys
            .encrypt_pem_with_cost(b"passphrase", TEST_LOG_N)
            .unwrap();
        assert_eq!(
            KeyPair::from_encrypted_pem(&enc, b"wrong").err(),
            Some(KeyFileError::WrongPassphrase)
        );
        // Labels are not interchangeable.
        let pub_pem = keys.public_key().to_pem();
        assert!(KeyPair::from_pem(&pub_pem).is_err());
        assert!(KeyPair::from_encrypted_pem(&pub_pem, b"passphrase").is_err());
        assert!(PublicKey::from_pem(&keys.to_pem()).is_err());
        assert!(KeyPair::from_pem(&enc).is_err());
        // RFC 10073 key files are not experimental keys.
        let rfc = crate::KeyPair::generate().unwrap();
        assert!(PublicKey::from_pem(&rfc.public_key().to_pem()).is_err());
        assert!(KeyPair::from_pem(&rfc.to_pkcs8_pem()).is_err());
    }

    #[test]
    fn hostile_work_factor_is_rejected() {
        // N = 2^21 exceeds the decryption limit of 2^20. The limit is checked
        // before any decryption, so the ciphertext does not matter.
        let mut params = scrypt_aes256cbc(TEST_LOG_N).unwrap();
        match &mut params.kdf {
            pkcs8::pkcs5::pbes2::Kdf::Scrypt(s) => s.cost_parameter = 1 << 21,
            _ => panic!("expected scrypt"),
        }
        let info = EncryptedPrivateKeyInfoOwned {
            encryption_algorithm: EncryptionScheme::Pbes2(params),
            encrypted_data: OctetString::new(vec![0u8; 32]).unwrap(),
        };
        let pem = encode_pem(ENCRYPTED_PRIVATE_KEY_LABEL, &info.to_der().unwrap()).unwrap();
        assert_eq!(
            KeyPair::from_encrypted_pem(&pem, b"x").err(),
            Some(KeyFileError::Format("scrypt work factor too high"))
        );
    }
}
