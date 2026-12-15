//! WebAssembly bindings for the xenseal browser UI.
//!
//! Everything runs locally in the page: no function here performs network
//! access. Results are returned as JSON strings so the JavaScript side needs
//! no extra glue.

use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use xenseal::encrypted::is_encrypted_pem;
use xenseal::{KeyFileError, KeyPair, PublicKey, Seal, SealError, SealOptions, TimestampStatus};

fn err(code: &str, detail: impl ToString) -> JsValue {
    JsValue::from_str(&json!({ "code": code, "detail": detail.to_string() }).to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generates a key pair. With a non-empty passphrase the secret key is
/// written as encrypted PKCS#8 (scrypt + AES-256-CBC).
#[wasm_bindgen]
pub fn keygen(passphrase: &str) -> Result<String, JsValue> {
    let kp = KeyPair::generate().map_err(|e| err("rng", e))?;
    let secret = if passphrase.is_empty() {
        kp.to_pkcs8_pem().to_string()
    } else {
        kp.to_encrypted_pkcs8_pem(passphrase.as_bytes())
            .map_err(|e| err("rng", e))?
    };
    let public = kp.public_key();
    Ok(json!({
        "secret_pem": secret,
        "public_pem": public.to_pem(),
        "fingerprint": public.fingerprint(),
        "encrypted": !passphrase.is_empty(),
    })
    .to_string())
}

/// Whether a secret key file needs a passphrase.
#[wasm_bindgen]
pub fn key_needs_passphrase(secret_pem: &str) -> bool {
    is_encrypted_pem(secret_pem)
}

fn load_secret(secret_pem: &str, passphrase: &str) -> Result<KeyPair, JsValue> {
    if is_encrypted_pem(secret_pem) {
        KeyPair::from_encrypted_pkcs8_pem(secret_pem, passphrase.as_bytes()).map_err(|e| match e {
            KeyFileError::WrongPassphrase => err("wrong_passphrase", e),
            other => err("bad_key", other),
        })
    } else {
        KeyPair::from_pkcs8_pem(secret_pem).map_err(|e| err("bad_key", e))
    }
}

/// Fingerprint of a public key PEM, or of the public half of a secret key.
#[wasm_bindgen]
pub fn fingerprint(pem: &str) -> Result<String, JsValue> {
    PublicKey::from_pem(pem)
        .map(|p| p.fingerprint())
        .map_err(|e| err("bad_key", e))
}

/// Signs `content` and returns the seal JSON.
#[wasm_bindgen]
pub fn sign(
    secret_pem: &str,
    passphrase: &str,
    content: &[u8],
    name: &str,
    media_type: &str,
    now_unix: f64,
) -> Result<String, JsValue> {
    let kp = load_secret(secret_pem, passphrase)?;
    let mut opts = SealOptions::new().signed_at(now_unix.max(0.0) as u64);
    if !name.is_empty() {
        opts = opts.name(name);
    }
    if !media_type.is_empty() {
        opts = opts.media_type(media_type);
    }
    let seal = Seal::sign_bytes(&kp, content, opts).map_err(|e| err("sign", e))?;
    Ok(json!({
        "seal_json": seal.to_json(),
        "fingerprint": kp.public_key().fingerprint(),
    })
    .to_string())
}

fn describe(seal: &Seal) -> Value {
    let (ts, ts_detail) = match seal.timestamp_status() {
        TimestampStatus::Absent => ("absent", String::new()),
        TimestampStatus::Attached => (
            "attached",
            seal.timestamp_gen_time_unverified()
                .unwrap_or("")
                .to_string(),
        ),
        TimestampStatus::Invalid(why) => ("invalid", why.to_string()),
    };
    json!({
        "signer": seal.signer(),
        "signed_at": seal.signed_at(),
        "name": seal.name(),
        "media_type": seal.media_type(),
        "content_length": seal.content_length(),
        "content_sha512": hex(seal.content_sha512()),
        "algorithm": "ML-DSA-65 + Ed25519 (RFC 10073)",
        "timestamp": ts,
        "timestamp_detail": ts_detail,
    })
}

/// Parses a seal without verifying it.
#[wasm_bindgen]
pub fn inspect(seal_json: &str) -> Result<String, JsValue> {
    let seal = Seal::from_json(seal_json).map_err(|e| err("bad_seal", e))?;
    Ok(describe(&seal).to_string())
}

/// Verifies `content` against a seal and a public key. Always returns a
/// report; `ok` says whether the seal is valid.
#[wasm_bindgen]
pub fn verify(public_pem: &str, seal_json: &str, content: &[u8]) -> Result<String, JsValue> {
    let public = PublicKey::from_pem(public_pem).map_err(|e| err("bad_key", e))?;
    let seal = Seal::from_json(seal_json).map_err(|e| err("bad_seal", e))?;
    let mut report = describe(&seal);
    let (ok, reason) = match seal.verify_bytes(&public, content) {
        Ok(()) => (true, ""),
        Err(SealError::WrongKey) => (false, "wrong_key"),
        Err(SealError::ContentMismatch) => (false, "content_mismatch"),
        Err(SealError::InvalidSignature) => (false, "invalid_signature"),
        Err(_) => (false, "format"),
    };
    report["ok"] = json!(ok);
    report["reason"] = json!(reason);
    report["key_fingerprint"] = json!(public.fingerprint());
    Ok(report.to_string())
}
