# xenseal web

A single-page browser UI for xenseal: create a key pair, sign a file, verify a
seal. The cryptography runs in WebAssembly compiled from the same `xenseal`
crate as the command-line tool, so seals made here and with the CLI are
interchangeable.

**Everything runs locally in the browser.** The page loads only its own files
(enforced by its Content-Security-Policy: `default-src 'self'`,
`connect-src 'self'`), never uploads your file or key, and has no analytics.
Check this yourself in the browser's network tab.

## Build and run

Requires Rust, the `wasm32-unknown-unknown` target and
[wasm-pack](https://rustwasm.github.io/wasm-pack/):

```sh
rustup target add wasm32-unknown-unknown
wasm-pack build web --target web --out-dir www/pkg --release
python3 -m http.server -d web/www 8000     # any static file server works
# open http://127.0.0.1:8000
```

`web/www/` is a plain static site (HTML, CSS, one ES module, and the generated
`pkg/`). Host it anywhere that serves `.wasm` as `application/wasm`. Opening
`index.html` from `file://` does not work, because browsers block module and
WebAssembly loading there.

## Limits

- The selected file is read fully into memory, so very large files (several
  GB) may fail in the browser. Use the CLI for those; it streams.
- Keys created in the page are offered as downloads. The page stores nothing
  except your language choice (`localStorage`); keys and files are not kept, so store `xenseal.key` and its passphrase safely.
- Unlocking a passphrase-protected key takes about a second and 128 MiB of
  memory (scrypt), slower on phones.
- A browser is a weaker place for a long-term secret key than a dedicated
  machine: extensions and a compromised page can read what you type. For keys
  that matter, use the CLI on a machine you trust.

This crate (`xenseal-web`) is not published to crates.io.
