//! Untrusted `.xseal` JSON: parsing must never panic, and anything that
//! parses must survive a serialise/parse round trip unchanged.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xenseal::Seal;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(seal) = Seal::from_json(text) {
        let again = Seal::from_json(&seal.to_json()).expect("re-encoded seal must parse");
        assert_eq!(again.to_json(), seal.to_json());
    }
});
