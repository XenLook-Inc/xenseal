#!/bin/sh
# xenseal installer for Linux and macOS.
#
#   curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh
#
# Downloads the prebuilt `xenseal` binary for this machine from the GitHub
# release, checks it against the release's SHA256SUMS, and puts it in
# $XENSEAL_INSTALL_DIR (default: ~/.local/bin). Nothing runs as root.
#
# Options (environment variables):
#   XENSEAL_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   XENSEAL_INSTALL_DIR  where to put the binary (default: $HOME/.local/bin)
#
# Prefer to read before you run? Download this file, read it, then `sh install.sh`.

set -eu

REPO="XenLook-Inc/xenseal"
INSTALL_DIR="${XENSEAL_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "xenseal-install: $*"; }
die() { printf '%s\n' "xenseal-install: error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not found"; }

need uname
need tar
need mkdir

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
  fetch_stdout() { curl -fsSL --proto '=https' --tlsv1.2 "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
  fetch_stdout() { wget -q --https-only -O - "$1"; }
else
  die "need curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "need sha256sum or shasum to verify the download"
fi

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux) os_part="unknown-linux-gnu" ;;
  Darwin) os_part="apple-darwin" ;;
  *) die "unsupported OS '$os'. On Windows use install.ps1; otherwise: cargo install xenseal-cli" ;;
esac
case "$arch" in
  x86_64 | amd64) arch_part="x86_64" ;;
  aarch64 | arm64) arch_part="aarch64" ;;
  *) die "unsupported CPU '$arch'. Try: cargo install xenseal-cli" ;;
esac
# A shell running under Rosetta reports x86_64 on Apple silicon; prefer native.
if [ "$os" = "Darwin" ] && [ "$arch_part" = "x86_64" ] &&
  [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
  arch_part="aarch64"
fi
target="${arch_part}-${os_part}"

tag="${XENSEAL_VERSION:-}"
if [ -z "$tag" ]; then
  tag="$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" |
    sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  if [ -z "$tag" ] && command -v curl >/dev/null 2>&1; then
    # API rate-limited: follow the /releases/latest redirect instead.
    tag="$(curl -fsSL --proto '=https' -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null | sed -n 's#.*/tag/##p')"
  fi
  [ -n "$tag" ] || die "could not find the latest release. Set XENSEAL_VERSION=v0.1.0 and retry"
fi
case "$tag" in v*) ;; *) tag="v$tag" ;; esac

name="xenseal-${tag}-${target}"
base="https://github.com/$REPO/releases/download/$tag"

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t xenseal)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "installing xenseal $tag for $target"
fetch "$base/$name.tar.gz" "$tmp/$name.tar.gz" || die "download failed: $base/$name.tar.gz"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

expected="$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")"
[ -n "$expected" ] || die "$name.tar.gz is not listed in SHA256SUMS"
actual="$(sha256 "$tmp/$name.tar.gz")"
[ "$expected" = "$actual" ] || die "checksum mismatch for $name.tar.gz (expected $expected, got $actual)"
say "checksum OK"

tar xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$INSTALL_DIR"
cp "$tmp/$name/xenseal" "$INSTALL_DIR/xenseal.tmp"
chmod 755 "$INSTALL_DIR/xenseal.tmp"
mv -f "$INSTALL_DIR/xenseal.tmp" "$INSTALL_DIR/xenseal"

say "installed: $INSTALL_DIR/xenseal"
"$INSTALL_DIR/xenseal" --version || die "the installed binary did not run"

case ":$PATH:" in
  *":$INSTALL_DIR:"*)
    say "done. Try: xenseal keygen" ;;
  *)
    say "$INSTALL_DIR is not on your PATH. Add this line to your shell profile:"
    printf '\n    export PATH="%s:$PATH"\n\n' "$INSTALL_DIR"
    say "then open a new terminal and try: xenseal keygen" ;;
esac
