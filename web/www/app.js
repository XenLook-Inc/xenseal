// xenseal browser UI. Everything happens in this page: files are read with
// the File API and handed to the WebAssembly module. Nothing is uploaded.
import init, * as xs from "./pkg/xenseal_web.js";
import { T, LANGS } from "./i18n.js";


const CODES = LANGS.map(([c]) => c);
const pickLang = (v) => { v = String(v || "").toLowerCase().slice(0, 2); return CODES.includes(v) ? v : null; };
let lang = pickLang(localStorage.getItem("xenseal.lang"))
  || (navigator.languages || [navigator.language]).map(pickLang).find(Boolean) || "en";
const t = (k) => T[lang]?.[k] ?? T.en[k] ?? k;
const LOCALE = { en: "en-GB", zh: "zh-CN", pt: "pt-BR" };

const ICON = {
  file: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M6 2.8h8l4.2 4.2V21H6z"/><path d="M14 2.8V7h4.2"/></svg>',
  seal: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M12 2.5 20 6v6c0 4.6-3.3 8.2-8 9.5C7.3 20.2 4 16.6 4 12V6z"/></svg>',
  key: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="15" r="4.2"/><path d="m11 12 8.5-8.5M16.5 6.5l2.5 2.5M14 9l2 2"/></svg>',
  ok: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  bad: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/></svg>',
  info: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 11v6M12 7.5v.01"/></svg>',
};
const SLOT_ICON = { file: "file", sfile: "file", seal: "seal", pub: "key", key: "key", fpkey: "key" };

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const group = (hex) => hex.replace(/(.{4})(?=.)/g, "$1 ");
const size = (n) => {
  if (n < 1024) return `${n} ${t("bytes")}`;
  const u = ["KB", "MB", "GB", "TB"]; let v = n, i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < u.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
};
const when = (secs) => new Intl.DateTimeFormat(LOCALE[lang] || lang, {
  year: "numeric", month: "short", day: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short",
}).format(new Date(secs * 1000));
const decode = (bytes) => new TextDecoder("utf-8", { fatal: false }).decode(bytes);
const parseErr = (e) => { try { return JSON.parse(e).code; } catch { return null; } };
const tick = () => new Promise((r) => setTimeout(r, 30));

/* ---------- state ---------- */
const slots = {}; // slot -> { name, bytes, text }

function setSlot(slot, entry, keepDemo = false) {
  if (!keepDemo && ["file", "seal", "pub"].includes(slot)) demo = null;
  if (entry) slots[slot] = entry; else delete slots[slot];
  const el = $(`.drop[data-slot="${slot}"]`);
  el.classList.toggle("filled", !!entry);
  const dv = $(".dv", el);
  let sub = $(".sub", el);
  if (entry) {
    dv.textContent = entry.name;
    dv.title = entry.name;
    if (!sub) { sub = document.createElement("span"); sub.className = "sub"; el.append(sub); }
    sub.textContent = entry.fp ? group(entry.fp).slice(0, 19) + "…" : size(entry.bytes.length);
  } else {
    dv.textContent = t("slot_empty"); dv.removeAttribute("title");
    sub?.remove();
  }
  refresh();
}

async function readFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  return { name: file.name, type: file.type, bytes };
}

const isPub = (txt) => /-----BEGIN PUBLIC KEY-----/.test(txt);
const isSecret = (txt) => /-----BEGIN (ENCRYPTED )?PRIVATE KEY-----/.test(txt);
function isSeal(txt) { try { xs.inspect(txt); return true; } catch { return false; } }

async function place(slot, file) {
  const entry = await readFile(file);
  if (["seal", "pub", "key", "fpkey"].includes(slot)) entry.text = decode(entry.bytes);
  if (slot === "pub" || slot === "fpkey") {
    try { entry.fp = xs.fingerprint(entry.text); } catch { flash(slot, t("e_bad_key")); return; }
  }
  if (slot === "seal" && !isSeal(entry.text)) { flash(slot, t("e_bad_seal")); return; }
  if (slot === "key" && !isSecret(entry.text)) { flash(slot, t("e_bad_key")); return; }
  setSlot(slot, entry);
  if (slot === "fpkey") showFingerprint(entry);
}

function flash(slot, msg) {
  const out = { pub: "verify-out", seal: "verify-out", file: "verify-out", key: "sign-out", sfile: "sign-out", fpkey: "fp-out" }[slot];
  $("#" + out).innerHTML = card("bad", msg, "", []);
}

// Sort files dropped anywhere on the page into the right slots.
async function sortDrop(files) {
  if (!currentTab()) go("verify");
  const tab = currentTab();
  for (const f of files) {
    const small = f.size < 256 * 1024;
    const txt = small ? decode(new Uint8Array(await f.slice(0, 256 * 1024).arrayBuffer())) : "";
    if (tab === "verify") {
      if (small && isPub(txt)) await place("pub", f);
      else if (small && txt.trimStart().startsWith("{") && isSeal(txt)) await place("seal", f);
      else await place("file", f);
    } else if (tab === "sign") {
      if (small && isSecret(txt)) await place("key", f);
      else await place("sfile", f);
    } else {
      await place("fpkey", f);
    }
  }
}

/* ---------- rendering ---------- */
function card(kind, title, why, rows, actions = "") {
  const dl = rows.length
    ? `<dl>${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("")}</dl>` : "";
  return `<div class="card ${kind}"><div class="head"><span class="badge">${ICON[kind === "ok" ? "ok" : kind === "bad" ? "bad" : "info"]}</span>
    <div><div class="title">${esc(title)}</div>${why ? `<div class="why">${esc(why)}</div>` : ""}</div></div>${dl}${actions}</div>`;
}

function sealRows(r) {
  const rows = [[t("signer"), `<span class="mono">${esc(group(r.signer))}</span>`]];
  if (r.key_fingerprint && r.key_fingerprint !== r.signer)
    rows.push([t("your_key"), `<span class="mono">${esc(group(r.key_fingerprint))}</span>`]);
  rows.push([t("signed_at"), `${esc(when(r.signed_at))} <span class="note">· ${esc(t("signed_at_note"))}</span>`]);
  if (r.name) rows.push([t("name"), esc(r.name)]);
  if (r.media_type) rows.push([t("type"), esc(r.media_type)]);
  rows.push([t("content"), `${esc(size(r.content_length))} <span class="note mono">SHA-512 ${esc(r.content_sha512.slice(0, 16))}…</span>`]);
  rows.push([t("algorithm"), esc(r.algorithm)]);
  const ts = r.timestamp === "attached"
    ? `${esc(t("ts_attached"))}${r.timestamp_detail ? ` <span class="mono">${esc(r.timestamp_detail)}</span>` : ""}<div class="note">${esc(t("ts_attached_note"))}</div>`
    : r.timestamp === "invalid" ? `${esc(t("ts_invalid"))} <span class="note">(${esc(r.timestamp_detail)})</span>` : esc(t("ts_absent"));
  rows.push([t("timestamp"), ts]);
  return rows;
}

async function busy(btn, fn) {
  btn.classList.add("busy"); btn.disabled = true;
  await tick();
  try { await fn(); } finally { btn.classList.remove("busy"); btn.disabled = false; refresh(); }
}

function download(name, text, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

/* ---------- actions ---------- */
let lastVerify = null;
let demo = null; // null | "fresh" | "tampered"
function doVerify() {
  try {
    lastVerify = JSON.parse(xs.verify(slots.pub.text, slots.seal.text, slots.file.bytes));
  } catch (e) {
    lastVerify = { error: parseErr(e) || "bad_seal" };
  }
  lastVerify.checked_at = Math.floor(Date.now() / 1000);
  lastVerify.file_name = slots.file.name;
  lastVerify.file_bytes = slots.file.bytes;
  renderVerify();
}
function renderVerify() {
  const out = $("#verify-out"), r = lastVerify;
  if (!r) { out.innerHTML = ""; return; }
  const acts = [];
  if (!r.error) acts.push(`<button class="btn ghost small" data-act="receipt">${esc(t("receipt"))}</button>`);
  if (demo === "fresh") acts.unshift(`<button class="btn primary small" data-act="tamper">${esc(t("demo_tamper"))}</button>`);
  const foot = acts.length ? `<div class="foot-actions">${acts.join("")}</div>` : "";
  const note = demo ? card("info", t(demo === "fresh" ? "demo_done" : "demo_tampered"), "", []) : "";
  out.innerHTML = note + (r.error
    ? card("bad", t("invalid"), t("e_" + r.error), [])
    : r.ok
      ? card("ok", t("valid"), t("valid_why"), sealRows(r), foot)
      : card("bad", t("invalid"), t("r_" + r.reason), sealRows(r), foot));
}

const enc = (s) => new TextEncoder().encode(s);
function runDemo() {
  go("verify");
  const kp = JSON.parse(xs.keygen(""));
  const bytes = enc("Hello from XenSeal.\n");
  const s = JSON.parse(xs.sign(kp.secret_pem, "", bytes, "hello.txt", "text/plain", Math.floor(Date.now() / 1000)));
  demo = "fresh";
  setSlot("file", { name: "hello.txt", type: "text/plain", bytes }, true);
  setSlot("seal", { name: "hello.txt.xenseal.json", bytes: enc(s.seal_json), text: s.seal_json }, true);
  setSlot("pub", { name: "demo.pub", bytes: enc(kp.public_pem), text: kp.public_pem, fp: xs.fingerprint(kp.public_pem) }, true);
  doVerify();
}
function tamperDemo() {
  demo = "tampered";
  setSlot("file", { name: "hello.txt", type: "text/plain", bytes: enc("Hello from XenSeaL.\n") }, true);
  doVerify();
}

async function receipt() {
  const r = lastVerify; if (!r || r.error) return;
  let sha = "";
  try {
    sha = [...new Uint8Array(await crypto.subtle.digest("SHA-512", r.file_bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch { sha = "(n/a)"; }
  const L = [
    t("rc_title"), "=".repeat(40),
    `${t("rc_result")}: ${r.ok ? t("valid") : t("invalid")}`,
    `${t("rc_reason")}: ${r.ok ? t("valid_why") : t("r_" + r.reason)}`,
    `${t("rc_file")}: ${r.file_name} (${r.file_bytes.length} ${t("bytes")})`,
    `SHA-512 (${t("rc_file")}): ${sha}`,
    `${t("signer")}: ${group(r.signer)}`,
    `${t("signed_at")}: ${when(r.signed_at)} (${new Date(r.signed_at * 1000).toISOString()})`,
    `${t("algorithm")}: ${r.algorithm}`,
    `${t("timestamp")}: ${r.timestamp}${r.timestamp_detail ? " " + r.timestamp_detail : ""}`,
    `${t("rc_checked")}: ${when(r.checked_at)} (${new Date(r.checked_at * 1000).toISOString()})`,
    `XenSeal web — ${location.origin}${location.pathname}`,
    "", t("rc_note"), "",
  ];
  download(`${r.file_name}.xenseal-receipt.txt`, L.join("\n"), "text/plain;charset=utf-8");
}

let lastSeal = null;
function doSign() {
  const out = $("#sign-out");
  const key = slots.key.text;
  const pass = $("#sign-pass").value;
  if (xs.key_needs_passphrase(key) && !pass) { out.innerHTML = card("bad", t("e_need_pass"), "", []); $("#sign-pass").focus(); return; }
  const f = slots.sfile;
  try {
    const r = JSON.parse(xs.sign(key, pass, f.bytes, $("#sign-name").checked ? f.name : "", f.type || "", Math.floor(Date.now() / 1000)));
    lastSeal = { name: `${f.name}.xenseal.json`, json: r.seal_json, fp: r.fingerprint };
    download(lastSeal.name, lastSeal.json, "application/json");
    renderSigned();
  } catch (e) {
    const code = parseErr(e) || "sign";
    out.innerHTML = card("bad", t("e_" + code), "", []);
    if (code === "wrong_passphrase") $("#sign-pass").select();
  }
}
function renderSigned() {
  if (!lastSeal) return;
  $("#sign-out").innerHTML = card("ok", t("signed"), t("signed_why"),
    [["Seal", `<span class="mono">${esc(lastSeal.name)}</span>`], [t("seal_with"), `<span class="mono">${esc(group(lastSeal.fp))}</span>`]],
    `<div class="foot-actions"><button class="btn ghost small" data-act="dl-seal">${esc(t("download_seal"))}</button></div>`);
}

let lastKeys = null;
function doKeygen() {
  const out = $("#keys-out");
  const p1 = $("#kg-pass").value, p2 = $("#kg-pass2").value;
  if (p1 !== p2) { out.innerHTML = card("bad", t("e_pass_mismatch"), "", []); return; }
  if (p1 && [...p1].length < 8) { out.innerHTML = card("bad", t("e_pass_short"), "", []); return; }
  try {
    lastKeys = JSON.parse(xs.keygen(p1));
    $("#kg-pass").value = $("#kg-pass2").value = "";
    renderKeys();
  } catch (e) {
    out.innerHTML = card("bad", t("e_" + (parseErr(e) || "rng")), "", []);
  }
}
function renderKeys() {
  if (!lastKeys) return;
  $("#keys-out").innerHTML = card("ok", t("keys_done"), t("keys_why"),
    [[t("fingerprint"), `<span class="mono">${esc(group(lastKeys.fingerprint))}</span>`]],
    `<div class="foot-actions">
      <button class="btn primary small" data-act="dl-secret">${esc(t("dl_secret"))}</button>
      <button class="btn ghost small" data-act="dl-public">${esc(t("dl_public"))}</button>
    </div>${lastKeys.encrypted ? "" : `<div class="foot-actions"><div class="warn">${esc(t("keys_plain_warn"))}</div></div>`}`);
}
function showFingerprint(entry) {
  $("#fp-out").innerHTML = card("info", t("fingerprint"), "", [[entry.name, `<span class="mono">${esc(group(entry.fp))}</span>`]]);
}

/* ---------- wiring ---------- */
const TABS = ["verify", "sign", "keys"];
const currentTab = () => $("#p-home").hidden ? TABS.find((n) => $(`#tab-${n}`).getAttribute("aria-selected") === "true") : undefined;
function route(name) {
  const home = !TABS.includes(name);
  $("#p-home").hidden = !home;
  $(".tabs").hidden = home;
  if (home) { TABS.forEach((n) => { $(`#p-${n}`).hidden = true; }); return; }
  selectTab(name);
}
function go(name) {
  if (location.hash.slice(1) !== name) history.pushState(null, "", name === "home" ? location.pathname + location.search : "#" + name);
  route(name);
}
function selectTab(name) {
  TABS.forEach((n, i) => {
    const on = n === name;
    $(`#tab-${n}`).setAttribute("aria-selected", on);
    $(`#tab-${n}`).tabIndex = on ? 0 : -1;
    $(`#p-${n}`).hidden = !on;
    if (on) $(".tab-ink").style.transform = `translateX(${i * 100}%)`;
  });
  history.replaceState(null, "", "#" + name);
}

function refresh() {
  $("#do-verify").disabled = !(slots.file && slots.seal && slots.pub);
  $("#do-sign").disabled = !(slots.sfile && slots.key);
  $("#sign-pass-row").hidden = !(slots.key && xs.key_needs_passphrase(slots.key.text));
}

function applyLang() {
  document.documentElement.lang = lang;
  $$("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  $("#lang").value = lang;
  Object.keys(slots).forEach((s) => setSlot(s, slots[s]));
  $$(".drop").forEach((el) => { if (!el.classList.contains("filled")) $(".dv", el).textContent = t("slot_empty"); });
  renderVerify();
  renderSigned(); renderKeys();
  if (slots.fpkey) showFingerprint(slots.fpkey);
}

function wire() {
  $$(".drop").forEach((el) => {
    const slot = el.dataset.slot;
    $(".ico", el).innerHTML = ICON[SLOT_ICON[slot]];
    $("input", el).addEventListener("change", (e) => { const f = e.target.files[0]; if (f) place(slot, f); e.target.value = ""; });
    el.addEventListener("dragover", (e) => { e.preventDefault(); e.stopPropagation(); el.classList.add("over"); });
    el.addEventListener("dragleave", () => el.classList.remove("over"));
    el.addEventListener("drop", (e) => {
      e.preventDefault(); e.stopPropagation(); el.classList.remove("over"); document.body.classList.remove("dragging");
      const files = [...e.dataTransfer.files];
      if (files.length === 1) place(slot, files[0]); else sortDrop(files);
    });
  });
  let depth = 0;
  addEventListener("dragenter", (e) => { if (e.dataTransfer?.types?.includes("Files")) { depth++; document.body.classList.add("dragging"); } });
  addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; document.body.classList.remove("dragging"); } });
  addEventListener("dragover", (e) => e.preventDefault());
  addEventListener("drop", (e) => { e.preventDefault(); depth = 0; document.body.classList.remove("dragging"); sortDrop([...e.dataTransfer.files]); });

  TABS.forEach((n, i) => {
    const b = $(`#tab-${n}`);
    b.addEventListener("click", () => selectTab(n));
    b.addEventListener("keydown", (e) => {
      const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
      if (d) { const nx = TABS[(i + d + 3) % 3]; selectTab(nx); $(`#tab-${nx}`).focus(); }
    });
  });
  $("#lang").innerHTML = LANGS.map(([c, n]) => `<option value="${c}">${esc(n)}</option>`).join("");
  $("#lang").addEventListener("change", (e) => { lang = e.target.value; localStorage.setItem("xenseal.lang", lang); applyLang(); });
  $$("[data-icon]").forEach((el) => { el.innerHTML = ICON[el.dataset.icon]; });
  $$("[data-go]").forEach((b) => b.addEventListener("click", () => go(b.dataset.go)));
  $("#go-home").addEventListener("click", (e) => { e.preventDefault(); go("home"); });
  $(".keys-link").addEventListener("click", (e) => { e.preventDefault(); go("keys"); });
  $("#demo").addEventListener("click", (e) => busy(e.currentTarget, runDemo));
  $("#guide-ok").addEventListener("click", () => {
    try { localStorage.setItem("xenseal.guide", "done"); } catch {}
    $("#guide").hidden = true;
  });
  addEventListener("popstate", () => route(location.hash.slice(1)));
  let installEvt = null;
  addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); installEvt = e; $("#install").hidden = false; });
  $("#install").addEventListener("click", async () => { if (!installEvt) return; installEvt.prompt(); await installEvt.userChoice; installEvt = null; $("#install").hidden = true; });

  $("#do-verify").addEventListener("click", (e) => busy(e.currentTarget, doVerify));
  $("#do-sign").addEventListener("click", (e) => busy(e.currentTarget, doSign));
  $("#do-keygen").addEventListener("click", (e) => busy(e.currentTarget, doKeygen));
  $("#sign-pass").addEventListener("keydown", (e) => { if (e.key === "Enter" && !$("#do-sign").disabled) $("#do-sign").click(); });
  $("#clear-verify").addEventListener("click", () => { ["file", "seal", "pub"].forEach((s) => setSlot(s)); lastVerify = null; demo = null; $("#verify-out").innerHTML = ""; });
  $("#clear-sign").addEventListener("click", () => { ["sfile", "key"].forEach((s) => setSlot(s)); $("#sign-pass").value = ""; lastSeal = null; $("#sign-out").innerHTML = ""; });
  document.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]")?.dataset.act;
    if (act === "receipt") receipt();
    if (act === "tamper" && demo === "fresh") tamperDemo();
    if (act === "dl-seal" && lastSeal) download(lastSeal.name, lastSeal.json, "application/json");
    if (act === "dl-secret" && lastKeys) download("xenseal.key", lastKeys.secret_pem);
    if (act === "dl-public" && lastKeys) download("xenseal.pub", lastKeys.public_pem);
  });
}

(async () => {
  wire();
  try { $("#guide").hidden = localStorage.getItem("xenseal.guide") === "done"; } catch { $("#guide").hidden = false; }
  applyLang();
  route(location.hash.slice(1));
  try { await init(); } catch { $("#verify-out").innerHTML = card("bad", t("e_load"), "", []); route("verify"); }
  refresh();
  if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("sw.js").catch(() => {});
})();
