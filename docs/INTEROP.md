# Interoperability check with OpenSSL

OpenSSL 3.5 and later implement ML-DSA-65 and Ed25519. XenSeal's composite
signature is defined in RFC 10073 from those two primitives, so OpenSSL can
check each half independently. This catches a whole class of bugs that
self-consistent tests miss: when the same code signs and verifies, a wrong
message encoding still "works".

## What is checked

`scripts/openssl-crosscheck.sh` runs these steps:

1. **XenSeal → OpenSSL.** XenSeal generates a key and signs a message.
   OpenSSL verifies the ML-DSA-65 part (with the RFC 10073 label as
   context string) and the Ed25519 part, both over the RFC 10073 `M'`.
2. **OpenSSL → XenSeal.** OpenSSL generates the two keys and signs `M'`.
   XenSeal combines them into a composite public key and signature and
   verifies them.
3. **Negative controls.** OpenSSL must reject the ML-DSA signature under a
   wrong context string, and XenSeal must reject both a tampered composite
   signature and a wrong context string. If any of these is accepted, the
   script fails.

## Run it

You need OpenSSL 3.5 or later. Debian 13 (trixie) ships it, so the easiest
way is Docker:

```sh
docker run --rm -v "$PWD":/src -w /src debian:trixie sh -c '
  apt-get update -qq && apt-get install -y -qq openssl ca-certificates curl build-essential >/dev/null &&
  curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal &&
  . "$HOME/.cargo/env" && sh scripts/openssl-crosscheck.sh'
```

Or, with a local OpenSSL 3.5+:

```sh
sh scripts/openssl-crosscheck.sh
```

Set `CROSSCHECK_BIN` to a prebuilt `openssl_crosscheck` example binary to
skip `cargo run`.

## In CI

`.github/workflows/interop.yml` runs this script in a `debian:trixie`
container on every push and pull request, and weekly.

## Limits

* This checks the two component signatures and the key encodings. It does
  not check the seal container format, which is XenSeal's own.
* OpenSSL does not yet implement composite ML-DSA as one algorithm. When a
  released implementation does, we will add a direct composite check.
