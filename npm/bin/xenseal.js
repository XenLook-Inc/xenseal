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

const VERSION = "0.1.2";
const TARGETS = {
  "darwin-arm64": ["aarch64-apple-darwin", "tar.gz", "f07bba46a7abc9165aed886fb0e18928d3d7b53624e26ee81cf4d01d59ac36f9"],
  "darwin-x64": ["x86_64-apple-darwin", "tar.gz", "fe3d239ba744e26390ed8fd892a21b6db67f4812ff9b6d1ff812b8a1553f4f17"],
  "linux-arm64": ["aarch64-unknown-linux-gnu", "tar.gz", "75e615b08c0d07e679a5e34b3f9368f79115ff6a79d641e236da27de2361aa59"],
  "linux-x64": ["x86_64-unknown-linux-gnu", "tar.gz", "104d92bc12adcd1f7e90b685d27eec649ec37f84ea5846f9becf50dcfe4cea84"],
  "win32-x64": ["x86_64-pc-windows-msvc", "zip", "1f9e8a5e28fadf8a96211a99fcc715afc00ea59c2447ad4cf0b1780969d00572"],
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
