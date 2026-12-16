# Verifying a release

What you can check about a XenSeal release, and what we do not claim.

## What every release has

* **Built by GitHub Actions from the tagged commit.** No binaries are built
  on a developer's machine. See `.github/workflows/release.yml`.
* **Locked dependencies.** Builds use `Cargo.lock` with `--locked`.
* **Pinned CI actions.** Every third-party action is pinned to a commit SHA.
* **`SHA256SUMS`** for every archive and the SBOM.
* **Build-provenance attestation** (Sigstore, through GitHub) for every
  archive and the SBOM. From v0.1.1 on, the Sigstore bundle is also attached
  to the release as `xenseal-<tag>.intoto.jsonl`, for offline verification
  (`gh attestation verify <file> --bundle xenseal-<tag>.intoto.jsonl --repo XenLook-Inc/xenseal`).
* **SBOM** in CycloneDX JSON (`xenseal-<tag>.cdx.json`), listing the crates
  in the CLI's dependency tree. Releases from v0.1.1 on.

## Check a download

```sh
# 1. checksum
sha256sum -c SHA256SUMS --ignore-missing

# 2. provenance: built by this repository's release workflow
gh attestation verify xenseal-v0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo XenLook-Inc/xenseal
```

`install.sh` and `install.ps1` check the SHA-256 automatically.

## Build it yourself

```sh
git clone https://github.com/XenLook-Inc/xenseal
cd xenseal
git checkout v0.1.0
cargo build --locked --release -p xenseal-cli
```

The minimum supported Rust version is 1.89. Or install from crates.io:
`cargo install xenseal-cli --locked`.

## What we do not claim

Release binaries are **not yet bit-for-bit reproducible**: we have not shown
that building the same tag twice gives identical bytes (paths, timestamps
and toolchain versions can differ). The attestation proves *where* a binary
was built, not that you would get the same bytes. If you need that, build
from source as above.
