#!/usr/bin/env node
// Copyright (c) 2026 XenLook. Licensed under MIT OR Apache-2.0.
//
// Thin launcher: on first run it downloads the XenSeal release binary for this
// platform from GitHub Releases, checks its SHA-256 against the hash pinned
// below, unpacks it into a per-user cache, then runs it. No install scripts.
"use strict";
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const VERSION = "0.1.1";
const TARGETS = {
  "darwin-arm64": ["aarch64-apple-darwin", "tar.gz", "1f3618302593155e4fa41b7db92c389a5702a02e5bf23fc786bf436b90cfa273"],
  "darwin-x64": ["x86_64-apple-darwin", "tar.gz", "db035ffd5f9f5e0fddbb05b65c27d1d9d463cfd605bc4b7537a76f5201154990"],
  "linux-arm64": ["aarch64-unknown-linux-gnu", "tar.gz", "b7a43fd0c0d79cd566c3022a0471e2a41112bf2888f3e17a33090e7a41283a20"],
  "linux-x64": ["x86_64-unknown-linux-gnu", "tar.gz", "cf11d8779d4baf401cbf19a7c056bc75d253c5d18e82b751916ed41d64036c81"],
  "win32-x64": ["x86_64-pc-windows-msvc", "zip", "bd1412ca96cca8fd37cd3d753632522bbeb043919b06f6c17eea4e4281ebebca"],
};

function die(msg) {
  process.stderr.write(`xenseal (npm): ${msg}\n`);
  process.exit(2);
}

function cacheRoot() {
  if (process.env.XENSEAL_CACHE_DIR) return process.env.XENSEAL_CACHE_DIR;
  if (process.platform === "win32") return path.join(process.env.LOCALAPPDATA || os.homedir(), "xenseal", "cache");
  if (process.platform === "darwin") return path.join(os.homedir(), "Library", "Caches", "xenseal");
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "xenseal");
}

async function ensureBinary() {
  const key = `${process.platform}-${process.arch}`;
  const t = TARGETS[key];
  if (!t) die(`no prebuilt binary for ${key}. Install with Rust instead: cargo install xenseal-cli`);
  const [target, ext, sha256] = t;
  const exe = process.platform === "win32" ? "xenseal.exe" : "xenseal";
  const dir = path.join(cacheRoot(), `v${VERSION}-${target}`);
  const bin = path.join(dir, exe);
  if (fs.existsSync(bin)) return bin;

  const name = `xenseal-v${VERSION}-${target}`;
  const url = `https://github.com/XenLook-Inc/xenseal/releases/download/v${VERSION}/${name}.${ext}`;
  process.stderr.write(`xenseal (npm): downloading ${name}.${ext} (first run only)\n`);
  let res;
  try {
    res = await fetch(url, { redirect: "follow" });
  } catch (e) {
    die(`download failed: ${e.message}`);
  }
  if (!res.ok) die(`download failed: HTTP ${res.status} for ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const got = crypto.createHash("sha256").update(buf).digest("hex");
  if (got !== sha256) die(`checksum mismatch for ${name}.${ext}: expected ${sha256}, got ${got}. Not running it.`);

  fs.mkdirSync(path.dirname(dir), { recursive: true });
  const tmp = fs.mkdtempSync(path.join(path.dirname(dir), ".tmp-"));
  try {
    const archive = path.join(tmp, `${name}.${ext}`);
    fs.writeFileSync(archive, buf);
    // bsdtar (macOS, Windows 10+) and GNU tar both read .tar.gz; bsdtar also reads .zip.
    // On Windows, run System32 tar.exe by absolute path so a tar.exe planted in the
    // current directory or earlier on PATH is never picked up.
    const tar =
      process.platform === "win32"
        ? path.join(process.env.SystemRoot || "C:\\Windows", "System32", "tar.exe")
        : "tar";
    const r = spawnSync(tar, ["-xf", archive, "-C", tmp], { stdio: "inherit", cwd: tmp });
    if (r.error || r.status !== 0) die(`could not unpack ${archive} with tar`);
    const out = path.join(tmp, "out");
    fs.renameSync(path.join(tmp, name), out);
    if (process.platform !== "win32") fs.chmodSync(path.join(out, exe), 0o755);
    try {
      fs.renameSync(out, dir);
    } catch (e) {
      if (!fs.existsSync(bin)) throw e; // another process won the race
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return bin;
}

ensureBinary().then(
  (bin) => {
    const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
    if (r.error) die(r.error.message);
    if (r.signal) process.kill(process.pid, r.signal);
    process.exit(r.status === null ? 1 : r.status);
  },
  (e) => die(e.message),
);
