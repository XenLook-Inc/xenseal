# Fuzzing

XenSeal uses [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(libFuzzer, coverage-guided) on every parser that reads untrusted input.

| Target | Input | What it asserts |
|---|---|---|
| `seal_json` | seal JSON | no panic; a parsed seal re-serializes to equal JSON |
| `key_formats` | raw keys, SPKI, PKCS#8, PEM, base64 | no panic; anything accepted re-encodes to exactly the same bytes (canonical encodings only) |
| `timestamp` | RFC 3161 token or TimeStampResp | no panic when attached to a seal or inspected |
| `composite_verify` | composite signature bytes and context | no panic; a random signature never verifies |

## Run it

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz run seal_json -- -max_total_time=60
```

Replace `seal_json` with any target above. Crashes are written to
`fuzz/artifacts/<target>/`; please report them privately as described in
[SECURITY.md](../SECURITY.md).

## In CI

`.github/workflows/fuzz.yml` runs each target for 2 minutes on every push
and pull request, and for 30 minutes weekly. Crash inputs are uploaded as
workflow artifacts.

## Limits

* The `timestamp` target starts without real TSA tokens, so it explores
  less of the parser than the others.
* We do not run continuous fuzzing (OSS-Fuzz). Short CI runs find shallow
  bugs, not deep ones.
* `tests/robustness.rs` keeps dependency-free mutation tests that run with
  plain `cargo test`.
