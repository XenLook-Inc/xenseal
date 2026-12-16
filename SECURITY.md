# Security policy

## Supported versions

Only the latest `0.1.x` release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**[Report a vulnerability](https://github.com/XenLook-Inc/xenseal/security/advisories/new)**.

Do not open a public issue, pull request or discussion for a suspected
vulnerability.

Include what you can: affected version, a description, and a proof of
concept or test case.

We aim to acknowledge a report within 7 days and to agree on a fix and a
disclosure date with you. Fixed issues are published as GitHub security
advisories and submitted to the RustSec advisory database.

## Scope

In scope: the `xenseal` library, the `xenseal` command-line tool
(`xenseal-cli`), the web app in `web/`, the RFC 10073 implementation, the
documented seal format and the release binaries.

Vulnerabilities in dependencies (`ml-dsa`, `ed25519-dalek`, `sha2`, ...)
should go to their maintainers; tell us as well if xenseal is affected.

## Status

xenseal has not been independently audited. See the
[threat model](docs/THREAT-MODEL.md) and the [README](README.md#security)
for known limitations. An independent review is welcome; see the pinned
issue "External security review welcome".
