#!/usr/bin/env sh
# Cross-checks xenseal's RFC 10073 composite against OpenSSL 3.5+ (ML-DSA-65
# and Ed25519 are verified and produced by OpenSSL, an independent
# implementation). Needs: cargo, openssl >= 3.5.
set -eu
OPENSSL=${OPENSSL:-openssl}
"$OPENSSL" version
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
if [ -n "${CROSSCHECK_BIN:-}" ]; then
  run() { "$CROSSCHECK_BIN" "$@"; }
else
  run() { cargo run --quiet --locked --example openssl_crosscheck -- "$@"; }
fi

echo "== 1. xenseal signs, OpenSSL verifies each component"
run export "$dir"
ctx=$(cat "$dir/label.txt")
"$OPENSSL" pkeyutl -verify -rawin -in "$dir/mprime.bin" -pubin -inkey "$dir/mldsa.pub.pem" \
  -sigfile "$dir/mldsa.sig" -pkeyopt "context-string:$ctx"
"$OPENSSL" pkeyutl -verify -rawin -in "$dir/mprime.bin" -pubin -inkey "$dir/ed25519.pub.pem" \
  -sigfile "$dir/ed25519.sig"
# Negative control: OpenSSL must reject a different context string.
if "$OPENSSL" pkeyutl -verify -rawin -in "$dir/mprime.bin" -pubin -inkey "$dir/mldsa.pub.pem" \
  -sigfile "$dir/mldsa.sig" -pkeyopt "context-string:wrong" >/dev/null 2>&1; then
  echo "FAIL: OpenSSL accepted the wrong context"; exit 1
fi

echo "== 2. OpenSSL signs with fresh keys, xenseal verifies the composite"
run mprime "$dir"
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$dir/ossl-mldsa.pem"
"$OPENSSL" genpkey -algorithm ED25519 -out "$dir/ossl-ed25519.pem"
"$OPENSSL" pkey -in "$dir/ossl-mldsa.pem" -pubout -outform DER -out "$dir/ossl-mldsa.pub.der"
"$OPENSSL" pkey -in "$dir/ossl-ed25519.pem" -pubout -outform DER -out "$dir/ossl-ed25519.pub.der"
"$OPENSSL" pkeyutl -sign -rawin -in "$dir/mprime.bin" -inkey "$dir/ossl-mldsa.pem" \
  -pkeyopt "context-string:$ctx" -out "$dir/ossl-mldsa.sig"
"$OPENSSL" pkeyutl -sign -rawin -in "$dir/mprime.bin" -inkey "$dir/ossl-ed25519.pem" \
  -out "$dir/ossl-ed25519.sig"
run verify "$dir"
echo "OK: xenseal and OpenSSL agree in both directions"
