//! Untrusted RFC 3161 bytes from a time-stamping authority: attaching a
//! token or a full TimeStampResp must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use xenseal::{KeyPair, Seal, SealOptions};

fn seal() -> &'static Seal {
    static SEAL: OnceLock<Seal> = OnceLock::new();
    SEAL.get_or_init(|| {
        let keys = KeyPair::from_secret_bytes(&[7u8; 64]);
        Seal::sign_bytes(&keys, b"fuzz", SealOptions::new().signed_at(1)).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(stamped) = seal().clone().with_timestamp(data) {
        let _ = stamped.timestamp_status();
        let _ = stamped.timestamp_gen_time_unverified();
    }
    let _ = seal().clone().with_timestamp_response(data);
});
