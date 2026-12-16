# XenSeal threat model

This document lists what XenSeal defends, against whom, and where the
limits are. The short version is in the README's
[Security](../README.md#security) section; this is the longer one.

XenSeal has **not** been independently audited.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Secret key (64-byte seed) | encrypted PKCS#8 file, or memory while signing | whoever holds it can sign |
| Public key | SPKI / PEM / base64, published by the signer | verifiers decide trust from it |
| Seal | `.xseal` JSON next to the file | the evidence that must not be forged |
| Release binaries and packages | GitHub Releases, crates.io, npm, Homebrew, winget | a tampered build defeats everything above |

## Attackers

1. **Forger** without the secret key, now or in the future, including one
   with a cryptographically relevant quantum computer. Goal: a seal that
   verifies for content the signer never signed.
2. **Tamperer** who changes a sealed file, its name, media type or claimed
   time, or swaps a timestamp token.
3. **Malicious input author** who hands a verifier a crafted seal, key,
   PEM file or RFC 3161 token, hoping to crash it, make it hang, or make
   it accept something it should reject.
4. **Supply-chain attacker** who tries to alter source, CI, dependencies or
   release artifacts.

## Defenses and how they are checked

| Threat | Defense | Evidence |
|---|---|---|
| Forgery, classical or quantum | RFC 10073 composite ML-DSA-65 + Ed25519; both parts must verify | official RFC 10073 vectors in `tests/`, OpenSSL 3.5 cross-check ([INTEROP.md](INTEROP.md)) |
| Tampering with content or metadata | the signed statement covers length, SHA-512, name, media type and claimed time | unit and integration tests |
| Crafted input (attacker 3) | strict DER/JSON/PEM parsers that reject non-canonical encodings | `tests/robustness.rs`, cargo-fuzz targets ([FUZZING.md](FUZZING.md)) |
| Timestamp swap | the token's message imprint must match this seal | tests with tokens for other seals and damaged tokens |
| Supply chain | `Cargo.lock` with `--locked`, `cargo deny`, actions pinned to commit SHAs, release built in CI from the tag, `SHA256SUMS`, build-provenance attestation, CycloneDX SBOM, OpenSSF Scorecard | [REPRODUCIBLE-BUILDS.md](REPRODUCIBLE-BUILDS.md), workflow files |

## Trust boundaries

* **Everything a verifier reads is untrusted**: the seal, the public key
  file, the timestamp token. Parsing must fail cleanly, never panic.
* **The public key is trusted only by the verifier's own decision.** XenSeal
  shows a fingerprint; it does not run a PKI.
* **A TSA is trusted only after the verifier checks its certificate.**
  XenSeal checks that the token is well formed and belongs to this seal.
  It does **not** check the TSA's signature or certificate; do that with
  your own trust store (for example `openssl ts -verify`).
* **The web app** runs the same library in WebAssembly in the browser. Files
  and keys stay in the page; nothing is uploaded. The page itself is served
  by GitHub Pages, so you trust GitHub and the repository's `main` branch
  for the code you run there. For high-value keys use the CLI.

## Out of scope

* A stolen or misused secret key, or a weak passphrase on the key file.
* A compromised machine at signing or verification time.
* A verifier who trusts the wrong public key.
* Side channels in the underlying crates (`ml-dsa`, `ed25519-dalek`).
  `ml-dsa` had a signing timing issue
  ([RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html)),
  fixed before the version XenSeal requires. We have not measured side
  channels ourselves.
* Strong unforgeability (SUF-CMA) against a quantum adversary, which RFC
  10073 composites do not provide. Do not rely on signature uniqueness.
* Denial of service by very large files: hashing is linear in file size,
  by design.

## Known gaps

* No third-party audit. We welcome one: see the pinned issue
  "External security review welcome".
* Bit-for-bit reproducible release builds are not yet demonstrated.
* Fuzzing of the RFC 3161 parser starts without a corpus of real TSA
  tokens, so its coverage is lower than the other targets.
