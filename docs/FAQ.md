# FAQ and troubleshooting

Answers to the questions and error messages people run into most often.
Each error below is quoted exactly as the `xenseal` command prints it.

## Errors

### `error: … xenseal.key: No such file or directory` / `hint: create a key pair first: xenseal keygen`

You have not created a key pair on this machine yet, or it lives somewhere
else. Run `xenseal keygen` once, or point to your key with `-k PATH` or the
`XENSEAL_HOME` variable.

### `wrong passphrase or damaged key file`

The passphrase does not unlock `xenseal.key`. Passphrases are case-sensitive
and there is no recovery: if it is lost, create a new key pair and tell people
your new fingerprint. If you are sure the passphrase is right, the file may be
damaged; restore it from your backup.

### `cannot read the passphrase` / `hint: set XENSEAL_PASSPHRASE when no terminal is available`

`keygen` and `sign` ask for the passphrase on the terminal. In CI, cron jobs
or pipes there is no terminal, so pass it through the `XENSEAL_PASSPHRASE`
environment variable from your CI's secret store:

```yaml
- run: xenseal sign dist/app.tar.gz
  env:
    XENSEAL_PASSPHRASE: ${{ secrets.XENSEAL_PASSPHRASE }}
```

Anything that can read the process environment can read this value, so do
not print it and do not set it in a shared shell profile.

### `hint: sign the file first, or pass the seal with -s`

`verify` looks for `FILE.xenseal.json` next to the file. If the seal was
renamed or kept elsewhere, give it explicitly: `xenseal verify FILE -s SEAL`.

### `✗ INVALID` — `the file has changed since it was signed`

The bytes of the file are not the bytes that were signed. Even a changed line
ending or a re-saved image counts. Get the original file again from its
source. XenSeal cannot tell you *what* changed, only that something did.

### `✗ INVALID` — `the seal was made with a different key`

The seal is intact but was signed by someone other than the public key you
gave. The output shows both fingerprints. Make sure you have the signer's
real `xenseal.pub` (compare its fingerprint with the signer over a channel
you already trust), and pass it with `-p SIGNER.pub`. Without `-p`, `verify`
uses **your own** public key.

### `✗ INVALID` — `the seal's signature is not valid (forged or damaged)`

The seal file itself was edited or corrupted. Do not trust the file. Ask the
signer for a fresh seal.

### `… already exists` / `hint: use --force to replace it`

XenSeal never overwrites a key or a seal silently. For `keygen`, `--force`
destroys the old secret key; seals made with it can then only be verified
with the old public key, so keep a copy of `xenseal.pub`.

### `this build has no HTTP client` / `hint: use --request and --response with curl`

The CLI was built without the `tsa` feature. Use the offline timestamp flow
below, or install a release build (they include it).

## Questions

### Is XenSeal "quantum-safe"?

It signs with a composite of ML-DSA-65 (FIPS 204, post-quantum) and Ed25519
(classical), as specified in RFC 10073. A forgery has to break **both**. That
protects against a future quantum computer breaking Ed25519, and against a
flaw being found in the much newer ML-DSA. It is not a guarantee: see the
[threat model](THREAT-MODEL.md) for what is and is not covered.

### Does the web app upload my file or key?

No. The page runs the same Rust code compiled to WebAssembly, and its
Content-Security-Policy (`default-src 'self'`, `connect-src 'self'`) blocks
requests to any other host. You can confirm it in the browser's network tab,
or [build and host it yourself](../web/README.md).

### How do I share my public key safely?

Send `xenseal.pub` any way you like; it is not secret. What matters is that
the receiver knows it is really yours. Run `xenseal pubkey` and read the
fingerprint to them over a channel they already trust (in person, a call, a
signed release page). There is no key server and no revocation list.

### Can I prove *when* something was signed?

The `created` time inside a seal is whatever the signer's clock said. For
proof that a third party saw the seal at a given time, attach an RFC 3161
timestamp. Only the seal's hash is sent to the timestamp authority, never the
file:

```sh
# online
xenseal timestamp report.pdf.xenseal.json --tsa https://freetsa.org/tsr

# offline / air-gapped: create the request, send it from another machine, attach the reply
xenseal timestamp report.pdf.xenseal.json --request req.tsq
curl -H 'Content-Type: application/timestamp-query' --data-binary @req.tsq \
     https://freetsa.org/tsr -o resp.tsr
xenseal timestamp report.pdf.xenseal.json --response resp.tsr
```

### Windows: where are my keys? How do I write paths?

Keys go to `%USERPROFILE%\.xenseal\` unless `XENSEAL_HOME` is set. Both
`C:\path\file.pdf` and `C:/path/file.pdf` work. In PowerShell, quote paths
with spaces: `xenseal sign "C:\My Files\report.pdf"`.

### Can OpenSSL read my key or seal?

The key file is standard PKCS#8, but OpenSSL cannot open it with its default
scrypt memory limit (32 MB), and no OpenSSL release implements the RFC 10073
composite as one algorithm. OpenSSL 3.5+ can check each half (ML-DSA-65 and
Ed25519) of a XenSeal signature separately; CI does this on every change. See
[INTEROP.md](INTEROP.md).

### Is the code audited?

Not by an outside firm yet. What exists today: the official RFC 10073 test
vectors, OpenSSL interop tests, fuzzing, CodeQL, OpenSSF Scorecard, and an
open security-review issue. See [SECURITY.md](../SECURITY.md) to report a
problem.

### Which Rust versions and platforms are supported?

Rust 1.89 or newer. CI runs on Linux, macOS and Windows, plus a
`wasm32-unknown-unknown` build for the web app.

Still stuck? [Open an issue](https://github.com/XenLook-Inc/xenseal/issues/new/choose)
with the exact command and output (never include your secret key or
passphrase).
