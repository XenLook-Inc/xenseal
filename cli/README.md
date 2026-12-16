# xenseal (command-line tool)

Sign files with a post-quantum hybrid signature (ML-DSA-65 + Ed25519,
[RFC 10073]) and verify them later. One key pair, one seal file per signed
file, three commands.

> **Status: early (0.1.x), not audited.** Read the
> [Security section](../README.md#security) of the main README before relying
> on it.

## Install

One line, no Rust needed:

```sh
curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh     # macOS / Linux
irm https://xenlook-inc.github.io/xenseal/install.ps1 | iex          # Windows PowerShell
```

The script downloads the release binary for your platform and checks it
against `SHA256SUMS` before installing.

Pre-built binaries for Linux (x86_64, aarch64), macOS (Apple silicon, Intel)
and Windows (x86_64) are attached to each
[GitHub release](https://github.com/XenLook-Inc/xenseal/releases), together
with `SHA256SUMS` and a GitHub build-provenance attestation:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify xenseal-<version>-<target>.tar.gz --repo XenLook-Inc/xenseal
```

Or build from source (Rust 1.89 or newer):

```sh
cargo install xenseal-cli            # installs the `xenseal` binary
cargo install xenseal-cli --no-default-features   # without the built-in HTTP client
```

## Quick start

```console
$ xenseal keygen
  New passphrase:
  Repeat passphrase:
  Encrypting key (scrypt, a second or two)…

  ✓ Key pair created
  ──────────────────────────────────────────────
  Secret key  ~/.xenseal/xenseal.key
              encrypted with your passphrase · never share
  Public key  ~/.xenseal/xenseal.pub
              share this file so others can verify you
  Fingerprint e5a1 ba08 5885 3b4c 2d7e 47cb b8f1 a7be

$ xenseal sign report.pdf
  ✓ Signed  report.pdf  → report.pdf.xenseal.json  (6 bytes)

$ xenseal verify report.pdf
  ✓ VALID  report.pdf
  ──────────────────────────────────────────────
  Signer      e5a1 ba08 5885 3b4c 2d7e 47cb b8f1 a7be  (your key)
  Signed at   2026-12-15 14:14:16 UTC  (signer's clock)
  Name        report.pdf
  Content     6 bytes · SHA-512 e7c22b994c59d9cf…
  Algorithm   ML-DSA-65 + Ed25519 (RFC 10073)
  Timestamp   none
```

Someone else checks your file with your public key:

```console
$ xenseal verify report.pdf --pub alice.pub
```

If the file was changed, or the seal was made with another key, the result is
`✗ INVALID` with the reason, and the exit code is 1:

```text
  ✗ INVALID  report.pdf
  ──────────────────────────────────────────────
  Reason      the file has changed since it was signed
```

(Output above is from a real run, with the key path shortened; the passphrase is not echoed. Colors are
turned off when output is not a terminal or `NO_COLOR` is set.)

## Commands

| Command | What it does |
|---|---|
| `xenseal keygen [-d DIR] [--no-passphrase] [--force]` | Create `xenseal.key` (secret, passphrase-encrypted) and `xenseal.pub` (share it). |
| `xenseal sign FILE... [-k KEY] [-o SEAL] [--media-type TYPE] [--no-name] [--force]` | Write `FILE.xenseal.json` next to each file. Never overwrites a seal unless `--force`. |
| `xenseal verify FILE [-p PUBKEY] [-s SEAL] [-q]` | Check the file against its seal and a public key (your own by default). |
| `xenseal inspect SEAL` | Show what a seal claims. **Does not verify anything.** |
| `xenseal pubkey [KEY]` | Print a public key (PEM) and its fingerprint. Accepts the secret key file too. |
| `xenseal timestamp SEAL (--tsa URL \| --request TSQ \| --response TSR)` | Attach an RFC 3161 timestamp token to a seal. |

`xenseal <command> --help` shows every option.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (for `verify`: the seal is valid) |
| 1 | `verify`: the seal is **not** valid |
| 2 | Usage error, missing file, wrong passphrase, I/O error |

For scripts: `xenseal verify -q FILE -p signer.pub && deploy FILE`.

### Environment

| Variable | Effect |
|---|---|
| `XENSEAL_HOME` | Key directory (default `~/.xenseal`). |
| `XENSEAL_PASSPHRASE` | Passphrase for `keygen`/`sign` when there is no terminal (CI). Prefer your CI's secret store; anything that can read the process environment can read it. |
| `NO_COLOR` | Disable colors. |

## Keys

- The secret key is a standard PKCS#8 file (`ENCRYPTED PRIVATE KEY`, PBES2 with
  scrypt N=2^17, r=8, p=1 and AES-256-CBC). Unlocking it takes about 0.2 s and
  128 MiB of memory on purpose, to slow down passphrase guessing.
- **OpenSSL 3.0 cannot open these files.** Its default scrypt memory limit is
  32 MB, so it fails with `memory limit exceeded`. (OpenSSL also does not
  implement this composite algorithm, so it could not use the key anyway.)
- Keep a backup of `xenseal.key` and its passphrase. A lost key cannot be
  recovered; a stolen key with a weak passphrase can be guessed offline.
- There is no key revocation or key server. Tell people your fingerprint
  through a channel they already trust, and compare fingerprints on both
  sides.

## Trusted timestamps

`Signed at` is the signer's own clock: anyone with the key can write any date.
To prove a seal existed at a time, attach a token from an RFC 3161
time-stamping authority (TSA). Only the hash of the seal's signature is sent.

```sh
# online (built-in HTTP client, feature "tsa", on by default)
xenseal timestamp report.pdf --tsa https://freetsa.org/tsr

# offline / air-gapped
xenseal timestamp report.pdf --request req.tsq
curl -H 'Content-Type: application/timestamp-query' \
     --data-binary @req.tsq https://freetsa.org/tsr -o resp.tsr
xenseal timestamp report.pdf --response resp.tsr
```

xenseal checks that the token is well formed and covers this seal's
signature. **It does not check the TSA's own signature or certificate.** Until
you do that yourself (for example with `openssl ts -verify`), the token proves
nothing. The TSA signature is classical (RSA/ECDSA), not post-quantum.

## Seal format

A seal is a small JSON file (about 4.9 KB) described in the
[main README](../README.md#seal-format-version-1). It is stable for format version 1.

[RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073
