#![cfg(feature = "encryption")]
use xenseal::{KeyFileError, KeyPair};

#[test]
fn encrypted_pem_roundtrip_and_wrong_passphrase() {
    let kp = KeyPair::generate().unwrap();
    let pem = kp.to_encrypted_pkcs8_pem(b"correct horse").unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    assert!(xenseal::encrypted::is_encrypted_pem(&pem));
    let back = KeyPair::from_encrypted_pkcs8_pem(&pem, b"correct horse").unwrap();
    assert_eq!(
        back.public_key().as_bytes().to_vec(),
        kp.public_key().as_bytes().to_vec()
    );
    assert_eq!(
        KeyPair::from_encrypted_pkcs8_pem(&pem, b"wrong").unwrap_err(),
        KeyFileError::WrongPassphrase
    );
}

#[test]
fn rejects_excessive_work_factor() {
    let kp = KeyPair::generate().unwrap();
    let doc = kp.encrypt_with_cost(b"pw", 21).ok();
    // Encrypting with log_n 21 may itself be refused by scrypt params; if it
    // succeeds, decryption must refuse it without running the KDF.
    if let Some(doc) = doc {
        let e = KeyPair::from_encrypted_pkcs8_der(doc.as_bytes(), b"pw").unwrap_err();
        assert!(matches!(e, KeyFileError::Format(_)), "{e:?}");
    }
}

#[test]
fn rejects_plain_key_and_garbage() {
    let kp = KeyPair::generate().unwrap();
    assert!(KeyPair::from_encrypted_pkcs8_der(&kp.to_pkcs8_der(), b"pw").is_err());
    assert!(KeyPair::from_encrypted_pkcs8_pem("hello", b"pw").is_err());
}
