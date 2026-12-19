#!/usr/bin/env node
// Copyright (c) 2026 XenLook. Licensed under MIT OR Apache-2.0.
//
// Release helper (not shipped in the npm package): copies the SHA-256 of every
// release archive from the release's SHA256SUMS into the TARGETS table of
// bin/xenseal.js, so the launcher always pins the hashes of the release it
// downloads. Fails if any target is missing from SHA256SUMS.
//
//   node npm/pin-checksums.js path/to/SHA256SUMS
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const sumsPath = process.argv[2];
if (!sumsPath) {
  console.error("usage: node npm/pin-checksums.js <SHA256SUMS>");
  process.exit(2);
}
const launcher = path.join(__dirname, "bin", "xenseal.js");
let src = fs.readFileSync(launcher, "utf8");
// package.json is the single source of the version: the launcher's VERSION is
// rewritten here so a release bump cannot leave it behind (0.1.3 did).
const version = require(path.join(__dirname, "package.json")).version;
src = src.replace(/const VERSION = "[^"]+";/, `const VERSION = "${version}";`);

const sums = new Map();
for (const line of fs.readFileSync(sumsPath, "utf8").split("\n")) {
  const m = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
  if (m) sums.set(m[2], m[1]);
}

let count = 0;
src = src.replace(/\["([^"]+)", "(tar\.gz|zip)", "[0-9a-f]{64}"\]/g, (_, target, ext) => {
  const name = `xenseal-v${version}-${target}.${ext}`;
  const hash = sums.get(name);
  if (!hash) {
    console.error(`SHA256SUMS has no entry for ${name}`);
    process.exit(1);
  }
  count++;
  return `["${target}", "${ext}", "${hash}"]`;
});
if (count === 0) {
  console.error("no TARGETS entries found in bin/xenseal.js");
  process.exit(1);
}
fs.writeFileSync(launcher, src);
console.log(`pinned ${count} checksums for v${version}`);
