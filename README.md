<p align="center">
  <a href="https://xenlook.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/www/brand/xenlook-lockup-dark.svg">
      <img src="web/www/brand/xenlook-lockup-light.svg" alt="XenLook" height="40">
    </picture>
  </a>
</p>

# XenSeal

Long-lived post-quantum signatures for files, in Rust, on the command line
and in the browser: RFC 10073 composite ML-DSA-65 + Ed25519 signatures, and
detached "seals" for files.

[![CI](https://github.com/XenLook-Inc/xenseal/actions/workflows/ci.yml/badge.svg)](https://github.com/XenLook-Inc/xenseal/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/xenseal.svg)](https://crates.io/crates/xenseal)
[![docs.rs](https://docs.rs/xenseal/badge.svg)](https://docs.rs/xenseal)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/XenLook-Inc/xenseal/badge)](https://scorecard.dev/viewer/?uri=github.com/XenLook-Inc/xenseal)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18267/badge)](https://www.bestpractices.dev/projects/18267)
[![Interop: OpenSSL 3.5](https://github.com/XenLook-Inc/xenseal/actions/workflows/interop.yml/badge.svg)](docs/INTEROP.md)
[![Fuzz](https://github.com/XenLook-Inc/xenseal/actions/workflows/fuzz.yml/badge.svg)](docs/FUZZING.md)

**English** · [한국어](README.ko.md) · [Docs](docs/README.md) · [FAQ](docs/FAQ.md) · [Design paper](docs/paper-en.md) ([한국어](docs/paper-ko.md))

**[Try it in your browser →](https://xenlook-inc.github.io/xenseal/)** Nothing is
uploaded; signing and verifying run locally in WebAssembly.

<img src="docs/demo.gif" alt="XenSeal web demo: a sample file is signed and verified (valid), then one letter is changed and the check fails" width="720">

```console
$ curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh
$ xenseal keygen                    # once: creates your key pair
$ xenseal sign contract.pdf         # writes contract.pdf.xenseal.json
$ xenseal verify contract.pdf --pub alice.pub
  ✓ VALID  contract.pdf
```

> **Status: early, not audited.** xenseal has not been reviewed by a third
> party. Its ML-DSA implementation, the RustCrypto
> [`ml-dsa`](https://crates.io/crates/ml-dsa) crate, is pre-1.0 and has not
> been independently audited either. Read [Security](#security) before using
> it for anything that matters.

## Why

A signature on a contract, a release artifact or an archived record may need
to be checked ten or twenty years from now. Ed25519 and other classical
signatures would be forgeable by a large quantum computer, so a signature
made today with Ed25519 alone may not mean much then. ML-DSA (FIPS 204) is
designed to resist quantum attacks, but it is young.

A **composite** signature uses both. It is accepted only if both parts
verify, so a forger has to break ML-DSA-65 *and* Ed25519. Short-lived
signatures (login tokens, API requests) gain little from this today; data
that must stay verifiable for years is where it matters.

## What it is

* **`composite`**: an implementation of
  [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) for one algorithm,
  `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`). Keys and
  signatures use the raw byte formats from the RFC, and the crate is tested
  against the official test vectors published by the IETF LAMPS working
  group.
* **`seal`**: a detached signature file for content of any size, for example
  `report.pdf` + `report.pdf.xenseal.json`. It records the content length,
  SHA-512 digest, optional name and media type, the signer's key
  fingerprint and claimed signing time, all covered by one composite
  signature. The format is documented below so that other implementations
  can verify it. A seal can also carry an RFC 3161 timestamp token from a
  timestamp authority (TSA), as proof of *when* it existed.
* **`pkix`**: the standard ASN.1 key encodings from RFC 10073:
  `SubjectPublicKeyInfo` for public keys and PKCS#8 for secret keys, as DER
  or PEM, so keys can move between xenseal and other RFC 10073
  implementations. Checked against the certificate and PKCS#8 key in the
  official test vectors.

## What it is not

* Not a timestamp authority. `signed_at` in a seal is what the signer's
  clock said. To prove *when*, attach a token from an RFC 3161 TSA (see
  [Trusted time](#trusted-time-rfc-3161)); xenseal binds the token to the
  seal but does not check the TSA's signature (use `openssl ts -verify`).
* Not a PKI. It does not issue certificates, distribute keys or revoke them.
  You decide which public keys you trust.
* Not a certificate library or CMS. xenseal reads and writes the RFC 10073
  key encodings (SPKI, PKCS#8) but does not build or validate X.509
  certificates, and does not produce CMS `SignedData`. See
  [Why not CMS](#why-not-cms-yet).
* Not encryption or key exchange. For confidentiality against
  "harvest now, decrypt later", use a TLS stack with hybrid ML-KEM key
  exchange (for example rustls with `X25519MLKEM768`).

## Quick start

### Command line

```sh
# macOS / Linux
curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh
# Windows (PowerShell)
irm https://xenlook-inc.github.io/xenseal/install.ps1 | iex
# Homebrew (macOS / Linux)
brew install xenlook-inc/tap/xenseal
# Node.js, no global install (any OS)
npx xenseal --version
# or, with Rust 1.89+: cargo install xenseal-cli
```

No install at all: [open the web app](https://xenlook-inc.github.io/xenseal/).

In GitHub Actions, [`XenLook-Inc/setup-xenseal@v1`](https://github.com/XenLook-Inc/setup-xenseal)
installs XenSeal and can verify seals in the same step:

```yaml
- uses: XenLook-Inc/setup-xenseal@v1
  with:
    verify: dist/app.tar.gz
    public-key: keys/release.pub
```

```console
$ xenseal keygen                   # once; asks for a passphrase
$ xenseal sign report.pdf          # writes report.pdf.xenseal.json
$ xenseal verify report.pdf        # exit code 0 = valid, 1 = invalid
  ✓ VALID  report.pdf
```

`verify` looks for `report.pdf.xenseal.json` and your own public key by
default; give `--pub` for someone else's key. If the file has changed, or
the seal was made with a different key, it says so in plain words and exits
with 1. See [cli/README.md](cli/README.md) for every command, exit codes,
environment variables and release-binary verification.

### In the browser

[`web/`](web/) is a small single-page app (WebAssembly, no server, no
network requests, no analytics) that creates keys, signs and verifies files
with the same code. Use the hosted copy at
<https://xenlook-inc.github.io/xenseal/> or build it yourself as described in
[web/README.md](web/README.md). It reads each file fully into memory, so
use the command line for very large files.

### In Rust

See [Usage](#usage) below.

## Goals

What xenseal tries to be best at, and how we check it:

| Goal | Check |
| --- | --- |
| Exactly the standard | Composite signatures, SPKI and PKCS#8 match the official RFC 10073 test vectors byte for byte (tests in CI). |
| Easy to use | Three commands from install to a verified seal; plain-language failure messages; exit codes 0/1/2. |
| Built to last | A documented, versioned seal format that can be verified without xenseal; optional RFC 3161 timestamps. |
| Light | Verifying a 1 GiB file took 0.97 s and 3.4 MB of memory on our test machine (see [Sizes and cost](#sizes-and-cost)). |

These are goals, not claims of being more secure than other tools. Being
early and unaudited, xenseal is not.

## How it compares

As of December 2026, to the best of our knowledge (corrections welcome):

| Tool | Post-quantum signatures | Composite (PQ + classical) | Audited, widely deployed |
| --- | --- | --- | --- |
| **xenseal** | ML-DSA-65 | Yes, RFC 10073 | **No** |
| [minisign] | No (Ed25519) | No | Widely used |
| [`ssh-keygen -Y sign`][ssh] | Not in a release we know of; ML-DSA and composite SSH drafts exist | Draft only | Yes |
| [cosign / Sigstore][sigstore] | Planned (ML-DSA); algorithm-agility work under way | No | Yes |
| [OpenSSL 3.5+][openssl] | ML-DSA, SLH-DSA | Not in the default provider | Yes |
| [GnuPG] | Not for signatures in stable releases we know of | No | Yes |

Choose minisign, SSH signatures or Sigstore if you want mature, audited
tools and classical signatures are enough for you. Choose OpenSSL if you
need plain ML-DSA inside existing X.509/CMS tooling. xenseal is for the
narrower case where a signature must stay checkable for many years and you
want it to survive a break of *either* ML-DSA or Ed25519, with a tool that
is simple to run.

[minisign]: https://jedisct1.github.io/minisign/
[ssh]: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
[sigstore]: https://blog.sigstore.dev/post-quantum-2025/
[openssl]: https://openssl-library.org/news/openssl-3.5-notes
[GnuPG]: https://gnupg.org/

## Usage

```toml
[dependencies]
xenseal = "0.1"
```

### Seal a file

```rust
use std::io::Cursor;
use xenseal::{KeyPair, Seal, SealOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate once; keep `keys.to_secret_bytes()` (64 bytes) secret and
    // publish `keys.public_key().to_base64()`.
    let keys = KeyPair::generate()?;

    let file = b"%PDF-1.7 ... contract ...".to_vec();
    let seal = Seal::sign_reader(
        &keys,
        Cursor::new(&file),
        SealOptions::new().name("contract.pdf").media_type("application/pdf"),
    )?;
    let json = seal.to_json(); // store next to the file

    // Years later, with the file, the seal and the public key:
    let seal = Seal::from_json(&json)?;
    seal.verify_reader(&keys.public_key(), Cursor::new(&file))?;
    Ok(())
}
```

`sign_reader` and `verify_reader` stream the content, so files of any size
work with constant memory (the command-line tool uses them; the web app
does not). Use `std::fs::File` instead of `Cursor`. `verify_reader` stops
reading one byte past the length recorded in the seal, so an endless or
oversized input fails quickly.

A seal looks like this (digest and signature shortened):

```json
{
  "xenseal": 1,
  "alg": "id-MLDSA65-Ed25519-SHA512",
  "signer": "3f0c9d6b1a2e4c5d8e7f60718293a4b5",
  "signed_at": 1800000000,
  "content_length": 25,
  "content_sha512": "6b1f…",
  "name": "contract.pdf",
  "media_type": "application/pdf",
  "signature": "Rk9P…"
}
```

### Plain composite signatures

```rust
use xenseal::{KeyPair, PublicKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyPair::generate()?;
    let sig = keys.sign(b"invoice 42", b"example/invoice/v1")?;

    let public = PublicKey::from_base64(&keys.public_key().to_base64())?;
    public.verify(b"invoice 42", b"example/invoice/v1", &sig)?;
    Ok(())
}
```

The second argument is the RFC 10073 application context (at most 255
bytes, may be empty). Use a different one for every purpose, so that a
signature made for one purpose is never accepted for another.

### Key files (PEM)

```rust
use xenseal::{KeyPair, PublicKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyPair::generate()?;
    let secret_pem = keys.to_pkcs8_pem(); // "-----BEGIN PRIVATE KEY-----"; keep secret
    let public_pem = keys.public_key().to_pem(); // "-----BEGIN PUBLIC KEY-----"

    let keys2 = KeyPair::from_pkcs8_pem(&secret_pem)?;
    let public = PublicKey::from_pem(&public_pem)?;
    assert_eq!(keys2.public_key(), public);
    Ok(())
}
```

DER variants are `to_spki_der` / `from_spki_der` and `to_pkcs8_der` /
`from_pkcs8_der`. Parsing is strict: any other layout or trailing data is
rejected.

### Trusted time (RFC 3161)

`signed_at` is only the signer's claim. To prove that a seal existed at a
certain time, have a timestamp authority of your choice timestamp
`seal.timestamp_imprint()` (SHA-512 of the seal's signature) and attach the
token:

```text
openssl ts -query -sha512 -digest <imprint hex> -cert -out req.tsq
curl -H 'Content-Type: application/timestamp-query' --data-binary @req.tsq <TSA URL> -o resp.tsr
openssl ts -reply -in resp.tsr -token_out -out token.der
```

```rust,ignore
let seal = seal.with_timestamp(&std::fs::read("token.der")?)?;
let json = seal.to_json(); // now has a "timestamp" field
```

`with_timestamp` accepts the token only if it is structurally an RFC 3161
`TimeStampToken` (SignedData with at least one SignerInfo, a valid
`genTime`) whose imprint is SHA-512 of *this* seal's signature.
`Seal::from_json` does not fail on a bad token, because the token is not
covered by the seal signature; check `seal.timestamp_status()`, which is
`Absent`, `Attached` or `Invalid(reason)`. `timestamp_token()` returns only
a token that passed these checks. Because the TSA signature is not checked, anyone who holds a seal
can attach a forged token with any time; it proves nothing until verified. xenseal does **not** verify the TSA's signature,
certificate chain or revocation, because which TSAs to trust is your policy;
check that with `openssl ts -verify` or your PKI. Today's TSAs sign with
classical algorithms, so the time proof is only as long-lived as the TSA's
algorithm; the seal's own composite signature does not depend on it. The
token is not covered by the seal signature: removing or damaging it removes
the time proof, but cannot forge the seal.

More in [`examples/`](examples): `cargo run --example sign_verify`,
`cargo run --example seal_file -- <path>`.

## Sizes and cost

| Item | Bytes |
| --- | --- |
| Secret key | 64 (ML-DSA-65 seed 32 + Ed25519 seed 32) |
| Public key | 1,984 (ML-DSA-65 1,952 + Ed25519 32) |
| Signature | 3,373 (ML-DSA-65 3,309 + Ed25519 64) |
| Seal JSON | about 4,900 characters |

On one core of an Arm server CPU (Cortex-X925/A725, thread not pinned;
release build, average of 300 runs, 1 KiB message) we measured about
0.56 ms per signature, 0.07 ms per verification and 0.38 ms per key
generation. ML-DSA signing time varies from call to call. For large files,
hashing the content takes longer than the signature itself. Measure on your
own hardware if it matters.

With the command-line tool on the same machine (20 cores, release build,
wall-clock time of one run each): signing a small file took 0.20 s and
about 134 MB of memory, almost all of it scrypt decrypting the secret key;
signing a 1 GiB file took 1.12 s; verifying it took 0.97 s and 3.4 MB.

## Construction

### Composite signature (RFC 10073)

For message `M` and context `ctx`:

```text
Prefix = "CompositeAlgorithmSignatures2025"
Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"
M'     = Prefix || Label || len(ctx) (1 byte) || ctx || SHA-512(M)

mldsa_sig = ML-DSA-65.Sign(mldsa_sk, M', ctx = Label)     (hedged)
ed_sig    = Ed25519.Sign(ed_sk, M')
signature = mldsa_sig || ed_sig
```

Verification checks both and accepts only if both are valid. This follows
the RFC; see its Security Considerations for what the construction does and
does not guarantee.

Choices xenseal makes within the RFC:

* Ed25519 is verified with `ed25519-dalek`'s `verify_strict`: small-order
  and non-canonical public keys and signatures are rejected. Some other
  implementations accept a few of these, so in rare edge cases a signature
  that another library accepts can be rejected by xenseal. Honest signers
  never produce such signatures.
* ML-DSA-65 public keys must re-encode to exactly the same bytes.
* Secret keys are zeroized on drop.
* `PublicKey::fingerprint` (first 16 bytes of SHA-256 of the public key, in
  hex) is a xenseal convenience, not part of the RFC.

### Seal format (version 1)

JSON object; unknown or duplicate fields are rejected and the whole
document is limited to 64 KiB.

| field | type | meaning |
| --- | --- | --- |
| `xenseal` | number, `1` | format version |
| `alg` | string | `"id-MLDSA65-Ed25519-SHA512"` |
| `signer` | string, 32 hex | public key fingerprint |
| `signed_at` | number | Unix seconds, claimed by the signer |
| `content_length` | number | content length in bytes |
| `content_sha512` | string, 128 lowercase hex | SHA-512 of the content |
| `name` | string, optional | at most 1024 bytes, no control characters |
| `media_type` | string, optional | at most 255 bytes, no control characters |
| `signature` | string | composite signature, unpadded base64url |
| `timestamp` | string, optional | RFC 3161 `TimeStampToken` (DER, at most 32 KiB), unpadded base64url; not signed, see [Trusted time](#trusted-time-rfc-3161) |

Numbers are at most 2^53 − 1 so that every JSON parser reads them exactly.

The signature is `Composite-Sign(sk, S, ctx = "xenseal.seal.v1")` over the
statement `S`:

```text
"xenseal.seal.v1"                 15 bytes
0x01                              version
SHA-256(composite public key)     32 bytes
signed_at                         u64 big-endian
content_length                    u64 big-endian
SHA-512(content)                  64 bytes
name:       0x00, or 0x01 || u32 big-endian length || UTF-8 bytes
media_type: 0x00, or 0x01 || u32 big-endian length || UTF-8 bytes
```

The JSON is only a container: the signed bytes are `S`, so whitespace and
field order in the JSON do not matter.

Verification order: the `signer` fingerprint must match the given public
key, then the signature over `S` must verify, then the content must match
`content_length` and `content_sha512`.

Test vectors: [`tests/data/rfc10073.json`](tests/data/rfc10073.json) (the
official RFC 10073 vectors, under the IETF Trust's Revised BSD License, see
[`tests/data/LICENSE-IETF.txt`](tests/data/LICENSE-IETF.txt)) and [`tests/vectors.json`](tests/vectors.json)
(xenseal keys, signatures and a seal).

### ML-DSA backends

The ML-DSA-65 half can come from one of three implementations, chosen at
build time. Ed25519 always comes from `ed25519-dalek`. Every backend gives
the same keys from the same seed and the same wire format, so a seal signed
with one verifies with the others.

| Cargo feature | Implementation | Notes |
|---|---|---|
| *(default)* | RustCrypto [`ml-dsa`](https://crates.io/crates/ml-dsa) | Pure Rust, works on wasm32. |
| `backend-libcrux` | Cryspen [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) | Its authors formally verified the field arithmetic, NTT and serialization code with hax (see that project for the exact scope); the rest is tested, not proven. Still 0.0.x. Works on wasm32. Copies of key material made inside libcrux during key generation are not wiped by xenseal. |
| `backend-aws-lc` | [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) (`unstable` API) | Native targets only; needs a C compiler. Uses the non-FIPS build of AWS-LC, because RFC 10073 signs with a non-empty ML-DSA context. xenseal makes no FIPS 140-3 claim for any backend. |

If more than one is enabled, `backend-aws-lc` wins over `backend-libcrux`.
`xenseal::backend::NAME` reports which one is in use. CI runs the full test
suite, including the RFC 10073 vectors, on each backend, and a cross-check
that keys and signatures agree with the default.

```toml
xenseal = { version = "0.1", features = ["backend-libcrux"] }
```

The default stays RustCrypto for now.

### Experimental: Korean HAETAE suites (`kpqc-experimental`)

Off by default and **not for production**. The feature adds two hybrid
suites with HAETAE mode 3 (a KpqC competition winner): HAETAE + Ed25519
and ML-DSA-65 + HAETAE + Ed25519 (`xenseal::kpqc`, `Seal::sign_reader_kpqc`;
with `encryption` also `xenseal::kpqc::keyfile` for PEM key files). They are xenseal's own constructions modelled on
RFC 10073, with no OID and no specification; the encodings may change in
any release. HAETAE comes from the unaudited [`kpqc`](https://crates.io/crates/kpqc)
crate, a C2Rust translation. Nothing here is KCMVP-validated.

Known-answer status: `kpqc` 0.3.0 produces the official HAETAE 1.1.2 keys,
and accepts the official signatures, but its signature bytes differ from
the official file because it uses a different Gaussian sampler. See
`src/kpqc.rs` and `tests/kpqc_haetae_kat.rs`.

Acceptance gate for these suites (since 0.1.3): two-way verification, not
byte-identical signatures. Key generation reproduces all 100 official
records; all 100 official signatures verify under `kpqc` (records 0-2 in
CI, all 100 with `XENSEAL_HAETAE_KAT_RSP`); and all 100 `kpqc` signatures
verify under the official 1.1.2 C verifier (checked once by hand, not in
CI). Reported upstream as
[KpqC/kpqc-test-vectors#1](https://github.com/KpqC/kpqc-test-vectors/issues/1).

Without the feature, `kpqc` is not compiled in and seals using these
suites are rejected as `unsupported algorithm`.

The command-line tool has the same opt-in feature. Released binaries are
built without it; build your own to try the suites:

```sh
cargo install --path cli --features kpqc-experimental
xenseal keygen --suite haetae3-ed25519          # ~/.xenseal/xenseal-haetae3.{key,pub}
xenseal sign report.pdf --suite haetae3-ed25519
xenseal verify report.pdf                       # picks the key file by the seal's algorithm
```

`--suite` takes `mldsa65-ed25519` (the default), `haetae3-ed25519` or
`mldsa65-haetae3-ed25519`. Experimental keys use their own PEM labels
(`XENSEAL EXPERIMENTAL KPQC ...`), so a standard build refuses them with a
hint instead of misreading them.

## Security

### What a valid seal shows

The holder of the secret key for that public key signed exactly this
content (length and SHA-512), with this name, media type and claimed time.
It stays meaningful as long as at least one of ML-DSA-65 and Ed25519 is not
broken, and the secret key was not leaked.

### What it does not show

* **When** it was signed. `signed_at` is the signer's claim. An attached
  RFC 3161 token shows when it existed only after you have verified the
  TSA's signature and decided to trust that TSA.
* **Whether the key was trusted** at that time. Keep a record of which keys
  were valid when, and of revocations.
* **Who** the signer is in the real world. That is a key distribution
  problem.

### Threat model

xenseal is meant to protect against:

* someone changing a sealed file, or its name, media type or claimed time;
* someone forging a seal without the secret key, including, later, an
  attacker with a large quantum computer (as long as ML-DSA-65 holds) or
  one who breaks ML-DSA (as long as Ed25519 holds and no quantum computer
  is available).

It does not protect against a stolen or misused secret key, a compromised
machine at signing or verification time, or a verifier who trusts the
wrong public key.

### Key management

* `xenseal keygen` stores the secret key as encrypted PKCS#8 (PBES2, scrypt
  N=2^17, r=8, p=1, AES-256-CBC), readable as a standard format.
  OpenSSL 3.0 refuses it by default ("memory limit exceeded", 32 MB scrypt
  cap); decrypting needs about 134 MB.
* The secret key is only 64 bytes. Keep an offline backup; a lost key
  cannot sign again, but old seals stay verifiable with the public key.
* Publish the public key, or its fingerprint, somewhere the verifier
  already trusts (your website over HTTPS, a release note, a contract).

### Known limitations

* No independent audit of xenseal or of `ml-dsa`.
* The `ml-dsa` crate had a timing side-channel in signing
  ([RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html),
  CVE-2026-22705), fixed in `0.1.0-rc.3`. xenseal requires `ml-dsa >= 0.1.3`.
  Side-channel resistance of the dependencies has not been verified by us.
* As RFC 10073 explains, composite signatures are not strongly unforgeable
  (SUF-CMA) against a quantum adversary and provide only weak
  non-separability. Do not rely on signature uniqueness.
* The seal container (JSON and the signed statement) is defined by xenseal,
  not by a standards body. The signature inside it is standard RFC 10073,
  and the format is fully specified above with test vectors, so it can be
  verified without xenseal.
* Some intermediate copies of secret material may not be zeroized; Rust does
  not guarantee that moved values are wiped.
* The seal format may change before 1.0. Any change will use a new version
  number, never silently.

### Stability

* The seal format is versioned (`"xenseal": 1`). A version 1 seal will keep
  verifying in every later xenseal release; a new format gets a new number.
* The library follows Semantic Versioning; before 1.0, minor versions may
  change the Rust API.
* Command-line exit codes (0 valid, 1 invalid, 2 error) are stable.

### Why not CMS (yet)

CMS `SignedData` is the standard container for detached signatures, and the
IETF is defining how to use composite ML-DSA in it
([draft-ietf-lamps-cms-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-cms-composite-sigs/)).
That document is still an Internet-Draft, and we have no second
implementation to test interoperability against. Shipping a CMS encoding
now would mean guessing at a moving target. We plan to add it once it is
published as an RFC and can be tested against another implementation.

### How this was built and verified

* Most of the code was written by an AI coding assistant (Claude) at
  XenLook's direction, as the commit trailers show. No human cryptographer
  has reviewed it line by line. Treat it like any other unaudited code and
  judge it by the tests and vectors below.
* The composite signature, SPKI and PKCS#8 encodings are checked against the
  official RFC 10073 test vectors, including a signature verified from the
  official X.509 certificate; Ed25519 against RFC 8032.
* RFC 3161 handling is tested with tokens from a local test TSA (OpenSSL),
  including tokens for another seal, other hash algorithms and damaged
  tokens.
* OpenSSL 3.5, an independent implementation, verifies XenSeal's ML-DSA-65
  and Ed25519 component signatures, and XenSeal verifies a composite built
  from OpenSSL's signatures, with negative controls, in CI
  ([docs/INTEROP.md](docs/INTEROP.md)).
* Coverage-guided fuzzing (cargo-fuzz) of the seal JSON, key formats,
  RFC 3161 tokens and composite verification runs in CI
  ([docs/FUZZING.md](docs/FUZZING.md)). Dependency-free mutation tests
  (`tests/robustness.rs`) also run with plain `cargo test`.
* The command-line tool and the web app are thin layers over the same
  library functions; the web app is the library compiled to WebAssembly.
* CI runs the tests on Linux, macOS and Windows, the MSRV, clippy, rustdoc,
  `cargo deny`, a WebAssembly build and a publish dry-run. Every action is
  pinned to a commit SHA and the repository is scored by OpenSSF Scorecard.
  Release binaries are built by GitHub Actions from the tagged commit, with
  `SHA256SUMS`, a build-provenance attestation and a CycloneDX SBOM
  ([docs/REPRODUCIBLE-BUILDS.md](docs/REPRODUCIBLE-BUILDS.md)).
* The full threat model is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

### Reporting a vulnerability

See [SECURITY.md](SECURITY.md). Please do not open a public issue.

## Minimum supported Rust version

Rust **1.89**, set by the `keccak` 0.2 dependency (used by `ml-dsa`). CI
tests it.

## Credits

* Producing, planning, design and review: **Hyunwoo Nam (Prof.)**, XenLook
* Coding: **Claude Opus 5.5** (Anthropic), under that direction

Details in [AUTHORS.md](AUTHORS.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this crate by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

Copyright (c) 2026 [XenLook](https://xenlook.com). The XenLook name and logo
are not covered by the licenses above; see [NOTICE](NOTICE).
