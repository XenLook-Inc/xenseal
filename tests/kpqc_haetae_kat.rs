//! HAETAE mode-3 known-answer checks for the `kpqc` crate used by the
//! experimental `kpqc-experimental` suites.
//!
//! This regenerates all 100 records of `PQCsignKAT_haetae_mode3.rsp` with
//! `kpqc`, drawing inputs exactly like the HAETAE 1.1.2 reference generator
//! (`reference_implementation/kat/PQCgenKAT_sign.c`, CryptoLabInc/HAETAE
//! commit 743c31d) from the NIST AES-256 CTR_DRBG:
//!
//! * request file: `init(0..48)`, then per record `seed(48)`, `msg(33*(i+1))`;
//! * per record: `init(seed)`, key generation seed (32), signing randomness
//!   (32), `ctxlen` (1), `ctx` (`ctxlen`), and signs with `pre = ctxlen || ctx`.
//!
//! The `ctx` is not written to the `.rsp` file, so it is re-derived here.
//! `kpqc`'s test-only entropy hook (feature `kat-internal`) replays the key
//! generation seed and the signing randomness.
//!
//! # What is and is not checked
//!
//! `kpqc` 0.3.0 does **not** reproduce the official 1.1.2 signature bytes:
//! its HAETAE signer uses a different Gaussian sampler (`sample_gauss83`,
//! 26 random bytes per sample) from the 1.1.2 reference (`sample_gauss16`
//! with a 64-entry CDT, 17 bytes per sample). Signing is randomised, so both
//! produce valid signatures, but the bytes differ. The checks are therefore:
//!
//! 1. every line except `sig = ` (seed, msg, pk, sk, siglen) is byte-identical
//!    to the official file: key generation matches the reference;
//! 2. official 1.1.2 signatures verify under `kpqc` (records 0-2 are
//!    embedded; set `XENSEAL_HAETAE_KAT_RSP=/path/to/PQCsignKAT_haetae_mode3.rsp`
//!    to check all 100), and a corrupted one does not;
//! 3. the whole regenerated file, signatures included, is byte-identical to
//!    `haetae/mode3/kat.rsp` in KpqC/kpqc-test-vectors commit
//!    d75490bf824faa4b148cd0b901a2eb13198fe0da, pinning `kpqc`'s own output.
//!
//! The reverse direction (official C verifier accepts all 100 `kpqc`
//! signatures) was checked once outside this test with the 1.1.2 C sources.
#![cfg(feature = "kpqc-experimental")]

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::Mutex;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha256};

/// SHA-256 of the official 1.1.2 `PQCsignKAT_haetae_mode3.rsp` with every
/// `sig = ` line removed (the full file hashes to
/// `7417b971ab5b28875479c8df3c70aca9d9d85e435b4473ace8347cac44081053`).
const OFFICIAL_WITHOUT_SIG_SHA256: &str =
    "779fd426a46e89595af2fed2175da7b7bab75bde8cca8e1d2d60e606faee9216";

/// SHA-256 of `haetae/mode3/kat.rsp` in KpqC/kpqc-test-vectors d75490b.
const KPQC_VECTORS_RSP_SHA256: &str =
    "bb388a12deeb953205429ad1281b38467678f9ebc21aa9d8c8486f20bd02d31a";

/// Official 1.1.2 signatures for records 0-2.
const OFFICIAL_SIGS_0_2: &str = include_str!("data/haetae3_official_1_1_2_sig_0-2.txt");

/// NIST SP 800-90A AES-256 CTR_DRBG without derivation function, as in the
/// NIST PQC `rng.c`.
struct CtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl CtrDrbg {
    fn new(entropy: &[u8; 48]) -> Self {
        // SP 800-90A 10.2.1.3.1: instantiate starts from Key = 0 and V = 0,
        // then mixes in the seed. This replays the public NIST KAT seeds; it
        // is not a secret key.
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy));
        d
    }

    fn increment(&mut self) {
        for b in self.v.iter_mut().rev() {
            if *b == 0xff {
                *b = 0;
            } else {
                *b += 1;
                break;
            }
        }
    }

    fn block(&self) -> [u8; 16] {
        let cipher = aes::Aes256::new(&self.key.into());
        let mut block = aes::Block::from(self.v);
        cipher.encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for i in 0..3 {
            self.increment();
            temp[16 * i..16 * (i + 1)].copy_from_slice(&self.block());
        }
        if let Some(p) = provided {
            for (t, p) in temp.iter_mut().zip(p) {
                *t ^= p;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            self.increment();
            let b = self.block();
            let take = (n - out.len()).min(16);
            out.extend_from_slice(&b[..take]);
        }
        // rng.c always runs the update step, even for zero-length requests.
        self.update(None);
        out
    }
}

static REPLAY: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());

fn replay_source(out: &mut [u8]) -> i32 {
    let mut q = REPLAY.lock().unwrap();
    if q.len() < out.len() {
        return -1;
    }
    for b in out.iter_mut() {
        *b = q.pop_front().unwrap();
    }
    0
}

struct Record {
    msg: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
}

fn regenerate() -> (String, Vec<Record>) {
    // Request file.
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut req = CtrDrbg::new(&entropy);
    let mut inputs = Vec::with_capacity(100);
    for i in 0..100usize {
        let seed: [u8; 48] = req.bytes(48).try_into().unwrap();
        let msg = req.bytes(33 * (i + 1));
        inputs.push((seed, msg));
    }

    let alg = kpqc::haetae3;
    let mut rsp = String::from("# haetae_mode3\n\n");
    let mut records = Vec::with_capacity(100);
    for (count, (seed, msg)) in inputs.into_iter().enumerate() {
        let mut drbg = CtrDrbg::new(&seed);
        let keygen_seed = drbg.bytes(32);
        let rnd = drbg.bytes(32);
        let ctxlen = drbg.bytes(1)[0] as usize;
        let ctx = drbg.bytes(ctxlen);

        {
            let mut q = REPLAY.lock().unwrap();
            q.clear();
            q.extend(keygen_seed.iter().copied());
            q.extend(rnd.iter().copied());
        }
        let kp = alg.generate_key_pair().expect("keygen");
        let sig = alg
            .sign_with_context(&msg, &kp.secret_key, &ctx)
            .expect("sign");
        assert!(
            REPLAY.lock().unwrap().is_empty(),
            "count {count}: kpqc did not consume exactly keygen seed + rnd"
        );
        assert!(
            alg.verify_with_context(&msg, &sig, &kp.public_key, &ctx)
                .unwrap(),
            "count {count}: kpqc signature does not verify under kpqc"
        );

        writeln!(rsp, "count = {count}").unwrap();
        writeln!(rsp, "seed = {}", hex::encode_upper(seed)).unwrap();
        writeln!(rsp, "mlen = {}", msg.len()).unwrap();
        writeln!(rsp, "msg = {}", hex::encode_upper(&msg)).unwrap();
        writeln!(rsp, "pk = {}", hex::encode_upper(&kp.public_key)).unwrap();
        writeln!(rsp, "sk = {}", hex::encode_upper(&kp.secret_key)).unwrap();
        writeln!(rsp, "siglen = {}", sig.len()).unwrap();
        writeln!(rsp, "sig = {}", hex::encode_upper(&sig)).unwrap();
        rsp.push('\n');
        records.push(Record {
            msg,
            ctx,
            pk: kp.public_key.clone(),
        });
    }
    (rsp, records)
}

fn without_sig_lines(rsp: &str) -> String {
    rsp.lines()
        .filter(|l| !l.starts_with("sig = "))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// Parses `count = N` / `sig = HEX` pairs.
fn parse_sigs(text: &str) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut count = None;
    for line in text.lines() {
        if let Some(c) = line.strip_prefix("count = ") {
            count = Some(c.trim().parse().unwrap());
        } else if let Some(s) = line.strip_prefix("sig = ") {
            out.push((count.take().unwrap(), hex::decode(s.trim()).unwrap()));
        }
    }
    out
}

fn verify_official(records: &[Record], sigs: &[(usize, Vec<u8>)]) {
    let alg = kpqc::haetae3;
    for (count, sig) in sigs {
        let r = &records[*count];
        assert!(
            alg.verify_with_context(&r.msg, sig, &r.pk, &r.ctx).unwrap(),
            "count {count}: official 1.1.2 signature rejected by kpqc"
        );
    }
}

#[test]
fn haetae_mode3_kat_100_records() {
    // SAFETY (kpqc contract): installed once, before any kpqc call in this
    // test binary, and only this test runs in it.
    let installed = unsafe { kpqc::testing::install_random_source(replay_source) };
    assert!(installed, "random source already installed");

    let (rsp, records) = regenerate();

    // 1. Everything but the signature bytes matches the official file.
    let no_sig = hex::encode(Sha256::digest(without_sig_lines(&rsp).as_bytes()));
    assert_eq!(
        no_sig, OFFICIAL_WITHOUT_SIG_SHA256,
        "seed/msg/pk/sk/siglen lines differ from official HAETAE 1.1.2"
    );

    // 2. Official signatures verify under kpqc; a corrupted one does not.
    let embedded = parse_sigs(OFFICIAL_SIGS_0_2);
    assert_eq!(
        embedded.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    verify_official(&records, &embedded);
    let mut bad = embedded[0].1.clone();
    bad[100] ^= 1;
    let r = &records[0];
    assert!(
        !kpqc::haetae3
            .verify_with_context(&r.msg, &bad, &r.pk, &r.ctx)
            .unwrap_or(false),
        "corrupted official signature accepted"
    );
    if let Ok(path) = std::env::var("XENSEAL_HAETAE_KAT_RSP") {
        let official = std::fs::read_to_string(path).unwrap();
        let all = parse_sigs(&official);
        assert_eq!(all.len(), 100);
        verify_official(&records, &all);
    }

    // 3. Full output, signatures included, matches KpqC/kpqc-test-vectors.
    let full = hex::encode(Sha256::digest(rsp.as_bytes()));
    assert_eq!(
        full, KPQC_VECTORS_RSP_SHA256,
        "kpqc output differs from KpqC/kpqc-test-vectors d75490b"
    );
}
