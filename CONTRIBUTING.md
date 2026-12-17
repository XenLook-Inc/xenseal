# Contributing to XenSeal

Thanks for your interest. Bug reports, test vectors from other
implementations, documentation fixes and interoperability reports are the
most useful contributions right now.

## Before you start

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
By taking part you agree to it.

- **Security issues:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Larger changes** (new formats, new algorithms, API changes): please open an
  issue first so we can agree on the design. XenSeal follows published
  standards (RFC 10073 and RFC 3161); we avoid inventing new cryptography.

## Development

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

## Tests are required

New functionality and bug fixes must come with tests in the same pull
request: a unit test, a test vector in `tests/`, or a fuzz target in
`fuzz/` where that fits better. CI runs all of them on every pull request.

The web demo is in `web/`; see [web/README.md](web/README.md) to build it.

Minimum supported Rust version is 1.89. Please do not raise it without
discussion.

## License

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be dual licensed as MIT OR Apache-2.0, without any additional
terms or conditions.
