# xenseal (npm)

Run [XenSeal](https://github.com/XenLook-Inc/xenseal) — post-quantum file
signatures (RFC 10073 composite ML-DSA-65 + Ed25519) — with `npx`:

```sh
npx xenseal keygen          # key pair in ~/.xenseal/
npx xenseal sign report.pdf   # writes report.pdf.xenseal.json
npx xenseal verify report.pdf
```

On first run this package downloads the XenSeal release binary for your
platform from GitHub Releases, checks its SHA-256 against a hash pinned in the
package, and caches it. It has no dependencies and no install scripts.

Prebuilt for macOS (Apple silicon, Intel), Linux (x86_64, arm64) and Windows
(x86_64). Elsewhere: `cargo install xenseal-cli`.

Set `XENSEAL_CACHE_DIR` to change where the binary is cached.

Docs, web app, security notes: <https://github.com/XenLook-Inc/xenseal>

---

© 2026 XenLook. Licensed under MIT or Apache-2.0, at your option.
