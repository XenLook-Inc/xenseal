//! Passphrase-encrypted secret keys (feature `encryption`).
//!
//! The secret key is the RFC 10073 PKCS#8 structure from [`crate::pkix`],
//! wrapped in a standard PKCS#8 `EncryptedPrivateKeyInfo` (RFC 5958) with
//! PBES2 (RFC 8018): scrypt (N = 2^17, r = 8, p = 1, 16-byte salt) and
//! AES-256-CBC. The PEM label is `ENCRYPTED PRIVATE KEY`, the same as
//! `openssl pkcs8 -topk8 -scrypt` writes, so OpenSSL can decrypt the file.
//!
//! Decryption also accepts PBES2 with PBKDF2 (as written by OpenSSL by
//! default). Work factors are capped so that a hostile key file cannot make
//! decryption take minutes or gigabytes; PBES1 is rejected.

use pkcs8::der::pem::LineEnding;
use pkcs8::pkcs5::{self, pbes2};
use pkcs8::{EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef, SecretDocument};
use zeroize::Zeroizing;

use crate::composite::KeyPair;

const PEM_LABEL: &str = "ENCRYPTED PRIVATE KEY";
/// scrypt cost used when encrypting: N = 2^17 (128 MiB of memory).
pub(crate) const SCRYPT_LOG_N: u8 = 17;
/// Highest scrypt N accepted when decrypting (2^20, 1 GiB).
const MAX_SCRYPT_LOG_N: u32 = 20;
/// Highest PBKDF2 iteration count accepted when decrypting.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Errors from encrypting or decrypting a secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The passphrase is wrong, or the file is damaged. The two cannot be
    /// told apart.
    WrongPassphrase,
    /// The input is not a key this crate can read.
    Format(&'static str),
    /// The system random number generator failed.
    Rng,
}

impl core::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongPassphrase => f.write_str("wrong passphrase or damaged key file"),
            Self::Format(m) => write!(f, "invalid key file: {m}"),
            Self::Rng => f.write_str("system random number generator failed"),
        }
    }
}

impl std::error::Error for KeyFileError {}

impl KeyPair {
    /// Encrypts the secret key with `passphrase` as DER
    /// `EncryptedPrivateKeyInfo`.
    pub fn to_encrypted_pkcs8_der(&self, passphrase: &[u8]) -> Result<Vec<u8>, KeyFileError> {
        self.encrypt_with_cost(passphrase, SCRYPT_LOG_N)
            .map(|d| d.as_bytes().to_vec())
    }

    /// Encrypts the secret key with `passphrase` as PEM
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`).
    ///
    /// # Examples
    ///
    /// ```
    /// use xenseal::KeyPair;
    ///
    /// let keys = KeyPair::generate()?;
    /// let pem = keys.to_encrypted_pkcs8_pem(b"correct horse battery staple")?;
    /// let again = KeyPair::from_encrypted_pkcs8_pem(&pem, b"correct horse battery staple")?;
    /// assert_eq!(again.public_key(), keys.public_key());
    /// assert!(KeyPair::from_encrypted_pkcs8_pem(&pem, b"wrong").is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_encrypted_pkcs8_pem(&self, passphrase: &[u8]) -> Result<String, KeyFileError> {
        let doc = self.encrypt_with_cost(passphrase, SCRYPT_LOG_N)?;
        // The PEM holds only ciphertext, so it does not need zeroizing.
        let pem = doc
            .to_pem(PEM_LABEL, LineEnding::LF)
            .map_err(|_| KeyFileError::Format("PEM encoding failed"))?;
        Ok(pem.to_string())
    }

    #[doc(hidden)]
    pub fn encrypt_with_cost(
        &self,
        passphrase: &[u8],
        log_n: u8,
    ) -> Result<SecretDocument, KeyFileError> {
        let params = scrypt_aes256cbc(log_n)?;
        let der = self.to_pkcs8_der();
        let info = PrivateKeyInfoRef::try_from(der.as_slice())
            .map_err(|_| KeyFileError::Format("PKCS#8 encoding failed"))?;
        info.encrypt_with_params(params, passphrase)
            .map_err(|_| KeyFileError::Format("encryption failed"))
    }

    /// Decrypts a DER `EncryptedPrivateKeyInfo`.
    pub fn from_encrypted_pkcs8_der(der: &[u8], passphrase: &[u8]) -> Result<Self, KeyFileError> {
        let info = EncryptedPrivateKeyInfoRef::try_from(der)
            .map_err(|_| KeyFileError::Format("not an encrypted PKCS#8 key"))?;
        check_work_factor(&info.encryption_algorithm)?;
        let plain = info
            .decrypt(passphrase)
            .map_err(|_| KeyFileError::WrongPassphrase)?;
        // A wrong passphrase can still decrypt to valid padding by chance;
        // the strict PKCS#8 parser then rejects the garbage.
        KeyPair::from_pkcs8_der(plain.as_bytes()).map_err(|_| KeyFileError::WrongPassphrase)
    }

    /// Decrypts a PEM `ENCRYPTED PRIVATE KEY`.
    pub fn from_encrypted_pkcs8_pem(pem: &str, passphrase: &[u8]) -> Result<Self, KeyFileError> {
        let (label, doc) =
            pkcs8::Document::from_pem(pem.trim()).map_err(|_| KeyFileError::Format("not PEM"))?;
        if label != PEM_LABEL {
            return Err(KeyFileError::Format(
                "PEM label is not ENCRYPTED PRIVATE KEY",
            ));
        }
        Self::from_encrypted_pkcs8_der(doc.as_bytes(), passphrase)
    }
}

/// Whether `pem` looks like an encrypted secret key (by its PEM label).
pub fn is_encrypted_pem(pem: &str) -> bool {
    pem.trim_start()
        .starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

/// PBES2 parameters with scrypt (N = 2^`log_n`, r = 8, p = 1), a fresh
/// 16-byte salt and AES-256-CBC with a fresh IV.
pub(crate) fn scrypt_aes256cbc(log_n: u8) -> Result<pbes2::Parameters, KeyFileError> {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| KeyFileError::Rng)?;
    getrandom::fill(&mut iv).map_err(|_| KeyFileError::Rng)?;
    let cost = pkcs5::scrypt::Params::new(log_n, 8, 1)
        .map_err(|_| KeyFileError::Format("bad scrypt parameters"))?;
    pbes2::Parameters::generate_scrypt_aes256cbc(cost, &salt, iv)
        .map_err(|_| KeyFileError::Format("bad PBES2 parameters"))
}

pub(crate) fn check_work_factor(scheme: &pkcs5::EncryptionScheme) -> Result<(), KeyFileError> {
    let pkcs5::EncryptionScheme::Pbes2(params) = scheme else {
        return Err(KeyFileError::Format("only PBES2 encryption is supported"));
    };
    if let Some(s) = params.kdf.scrypt() {
        let n: u64 = s.cost_parameter;
        if !n.is_power_of_two()
            || n.trailing_zeros() > MAX_SCRYPT_LOG_N
            || s.block_size > 16
            || s.parallelization > 4
        {
            return Err(KeyFileError::Format("scrypt work factor too high"));
        }
    } else if let Some(p) = params.kdf.pbkdf2() {
        if p.iteration_count > MAX_PBKDF2_ITERATIONS {
            return Err(KeyFileError::Format("PBKDF2 iteration count too high"));
        }
    } else {
        return Err(KeyFileError::Format("unsupported key derivation function"));
    }
    Ok(())
}

/// Zeroizing helper for callers that read passphrases into a `String`.
pub type Passphrase = Zeroizing<String>;
