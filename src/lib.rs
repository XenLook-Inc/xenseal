//! # xenseal
//!
//! Long-lived, post-quantum signatures for files, documents and other
//! artifacts that must stay verifiable for years.
//!
//! The signature algorithm is the IETF standard composite
//! **ML-DSA-65 + Ed25519** (RFC 10073, `id-MLDSA65-Ed25519-SHA512`). A
//! composite signature is valid only if **both** the ML-DSA-65 (FIPS 204)
//! and the Ed25519 component verify, so forging one requires breaking both
//! algorithms. The intent is that a signature made today survives a large
//! quantum computer breaking Ed25519, and also a mathematical weakness found
//! in ML-DSA. It does not protect against a stolen secret key or an
//! implementation bug that leaks one, and RFC 10073 composites are not
//! strongly unforgeable (SUF-CMA); see the README's Security section.
//!
//! The crate has two layers:
//!
//! * [`composite`]: RFC 10073 keys and detached signatures ([`KeyPair`],
//!   [`PublicKey`], [`CompositeSignature`]), checked against the official
//!   IETF test vectors.
//! * [`seal`]: a detached "seal" document ([`Seal`]) that records the
//!   content digest, the signer and a claimed signing time, signed with the
//!   composite algorithm. The seal format is specified in the module docs.
//!
//! ```
//! use xenseal::{KeyPair, Seal, SealOptions};
//!
//! let keys = KeyPair::generate().unwrap();
//! let seal = Seal::sign_bytes(&keys, b"release artifact", SealOptions::new()).unwrap();
//!
//! let seal = Seal::from_json(&seal.to_json()).unwrap();
//! seal.verify_bytes(&keys.public_key(), b"release artifact").unwrap();
//! ```
//!
//! ## Status
//!
//! This crate has **not** been independently audited, and neither has the
//! `ml-dsa` crate it uses. Read `SECURITY.md` and the README before relying
//! on it.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod b64;
pub mod backend;
pub mod composite;
mod der;
#[cfg(feature = "encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "encryption")))]
pub mod encrypted;
#[cfg(feature = "kpqc-experimental")]
#[cfg_attr(docsrs, doc(cfg(feature = "kpqc-experimental")))]
pub mod kpqc;
pub mod pkix;
pub mod seal;

pub use composite::{CompositeSignature, KeyPair, PublicKey, SignError, VerifyError};
#[cfg(feature = "encryption")]
pub use encrypted::KeyFileError;
pub use seal::{Seal, SealError, SealOptions, TimestampStatus};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
