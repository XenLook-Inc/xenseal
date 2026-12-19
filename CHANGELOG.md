# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Release process: the npm launcher's `VERSION` was left at 0.1.2 when the
  0.1.3 tag was cut, so the release-triggered npm publish stopped before
  publishing (`SHA256SUMS has no entry for xenseal-v0.1.2-...`). Nothing broken
  reached npm. `npm/pin-checksums.js` now takes the version from
  `npm/package.json`, CI checks that the crate, npm package and launcher
  versions match, and npm 0.1.3 was published from this fix.

## [0.1.3] - 2026-12-19

### Added

- **Experimental**, off by default: Cargo feature `kpqc-experimental` with
  two hybrid suites using the Korean signature HAETAE mode 3 (`kpqc` crate):
  HAETAE + Ed25519 (tag `0xE1`) and ML-DSA-65 + HAETAE + Ed25519 (`0xE2`),
  as `xenseal::kpqc` and `Seal::{sign,verify}_{reader,bytes}_kpqc`. No OID,
  no specification, unaudited, not KCMVP-validated; encodings may change.
- Experimental key files for these suites, `xenseal::kpqc::keyfile` (with
  `encryption`): PEM with their own `XENSEAL EXPERIMENTAL KPQC` labels,
  passphrase-encrypted with the same PBES2 scrypt + AES-256-CBC settings and
  work-factor limits as standard keys.
- Command-line tool: opt-in feature `kpqc-experimental` (not in released
  binaries) adds `--suite` to `keygen`, `sign` and `pubkey`. Experimental
  keys get separate file names (`xenseal-haetae3.*`,
  `xenseal-mldsa65-haetae3.*`); `verify` picks the default public key by the
  seal's algorithm and reports a seal/key algorithm mismatch as such. A
  standard build explains how to read experimental keys and seals.
- HAETAE mode-3 known-answer test (`tests/kpqc_haetae_kat.rs`). `kpqc`
  0.3.0 matches the official HAETAE 1.1.2 keys and accepts its signatures,
  but does not reproduce its signature bytes (different Gaussian sampler);
  its full output is pinned to KpqC/kpqc-test-vectors `d75490b` instead.
  The acceptance gate for the HAETAE suites is therefore two-way
  verification rather than byte-identical signatures; the sampler
  difference is reported as KpqC/kpqc-test-vectors#1.

### Changed

- `tests/vectors.rs` now also checks that the stored seal re-serialises
  byte for byte. Without the new feature the seal format and behaviour are
  unchanged.

## [0.1.2] - 2026-12-17

### Fixed

- npm: the `xenseal` launcher in 0.1.1 still pinned the 0.1.0 binary
  checksums, so it refused to run the 0.1.1 binaries ("checksum mismatch").
  The npm publish job now fills the checksums in from the release's
  `SHA256SUMS` (`npm/pin-checksums.js`) and runs the launcher once before
  publishing. The Rust crates and release binaries of 0.1.1 were not
  affected.

## [0.1.1] - 2026-12-17

### Added

- Coverage-guided fuzzing with cargo-fuzz: four targets (seal JSON, key
  formats, RFC 3161 tokens, composite verification), run in CI.
- OpenSSL 3.5 interoperability check in both directions, run in CI.
- CycloneDX SBOM attached to releases and covered by `SHA256SUMS` and the
  provenance attestation.
- OpenSSF Scorecard workflow and badge.
- CodeQL static analysis (Rust and workflow files).
- Releases attach the provenance bundle (`xenseal-<tag>.intoto.jsonl`).
- Docs: threat model, fuzzing, interop and release verification.
- Optional ML-DSA backends behind Cargo features: `backend-libcrux`
  (Cryspen libcrux-ml-dsa, also on wasm32) and `backend-aws-lc` (aws-lc-rs,
  native only, non-FIPS build). The default is unchanged (RustCrypto
  `ml-dsa`). `xenseal::backend::NAME` names the backend in use. CI tests each
  backend and cross-checks it against the default.
- Docs: an FAQ that explains every CLI error message, a docs index
  (`docs/README.md`), a Korean README (`README.ko.md`), the Contributor
  Covenant 2.1 code of conduct, and runnable examples on the main public
  functions of `composite`, `seal`, `pkix` and `encrypted`.
- docs.rs builds with the `encryption` feature and marks feature-gated items.
- CI checks Markdown links: repository links on every change, external links
  weekly.

### Changed

- All GitHub Actions are pinned to commit SHAs; the interop container image is pinned by digest.

### Fixed

- Broken wasm-pack link in `web/README.md`.

## [0.1.0]

### Added

- `composite`: RFC 10073 composite signatures for one algorithm,
  `id-MLDSA65-Ed25519-SHA512` (ML-DSA-65 + Ed25519, raw key and signature
  formats), tested against the official IETF LAMPS test vectors.
- `seal`: version 1 detached seals (JSON) over content of any size, covering
  content length, SHA-512, optional name and media type, signer fingerprint
  and claimed signing time.
- `pkix`: RFC 10073 key encodings, `SubjectPublicKeyInfo` and PKCS#8, as
  DER or PEM, checked against the certificate and PKCS#8 key in the official
  vectors.
- Seals can carry an RFC 3161 timestamp token over SHA-512 of the seal
  signature (`Seal::timestamp_imprint`, `Seal::with_timestamp`). xenseal
  checks the token's structure and binding only; the TSA's signature is left
  to the caller, so an unverified token proves nothing.
- Test vectors in `tests/vectors.json`, and known-answer tests against
  RFC 8032 (Ed25519) and the RFC 10073 vectors.
- Randomized mutation tests for every parser.
- Encrypted secret keys (`encryption` feature): PKCS#8 PBES2 with scrypt
  and AES-256-CBC.
- `verify_reader` stops reading one byte past the length recorded in the
  seal.
- `xenseal-cli`: the `xenseal` command (`keygen`, `sign`, `verify`,
  `inspect`, `pubkey`, `timestamp`) with plain-language results and exit
  codes 0/1/2.
- `web/`: a local, offline single-page app (WebAssembly) to create keys,
  sign and verify files.
- Release workflow: binaries for Linux, macOS and Windows with `SHA256SUMS`
  and a GitHub build-provenance attestation.

[Unreleased]: https://github.com/XenLook-Inc/xenseal/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/XenLook-Inc/xenseal/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/XenLook-Inc/xenseal/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/XenLook-Inc/xenseal/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/XenLook-Inc/xenseal/releases/tag/v0.1.0
