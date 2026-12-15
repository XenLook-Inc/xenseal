//! Seal a file and verify it later.
//!
//! Run with `cargo run --example seal_file -- <path>`.
//! Without a path, the example seals its own source file.

use std::fs::File;

use xenseal::{KeyPair, Seal, SealOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/examples/seal_file.rs").into());

    // In real use the key pair is generated once and the 64-byte secret key
    // is kept in a secret store; only the public key is published.
    let keys = KeyPair::generate()?;

    let seal = Seal::sign_reader(
        &keys,
        File::open(&path)?,
        SealOptions::new().name("example"),
    )?;
    let json = seal.to_json();
    println!("{json}");

    // Later, anyone with the public key can check the file against the seal.
    let seal = Seal::from_json(&json)?;
    seal.verify_reader(&keys.public_key(), File::open(&path)?)?;
    println!("seal verified: {} bytes", seal.content_length());
    Ok(())
}
