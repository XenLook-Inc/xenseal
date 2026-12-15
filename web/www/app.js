// xenseal browser UI. Everything happens in this page: files are read with
// the File API and handed to the WebAssembly module. Nothing is uploaded.
import init, * as xs from "./pkg/xenseal_web.js";

const T = {
  en: {
    tagline: "Post-quantum file signatures",
    local: "Runs locally",
    local_title: "Files never leave this page. No uploads, no tracking.",
    tab_verify: "Verify", tab_sign: "Sign", tab_keys: "Keys",
    verify_lead: "Drop the file, its seal and the signer's public key. Drop all three at once if you like — xenseal sorts them.",
    sign_lead: "Choose a file and your secret key. Nothing is uploaded — the seal downloads to your computer.",
    keys_lead: "Create a key pair. Share the public key; keep the secret key to yourself.",
    fp_lead: "Check a key's fingerprint:",
    slot_file: "File", slot_seal: "Seal (.xenseal.json)", slot_pub: "Public key (.pub)", slot_key: "Secret key (.key)",
    slot_empty: "Drop or choose",
    btn_verify: "Verify", btn_sign: "Sign", btn_clear: "Clear", btn_keygen: "Create key pair",
    passphrase: "Passphrase", passphrase_new: "Passphrase (recommended, 8+ characters)", passphrase_again: "Passphrase again",
    record_name: "Record the file name in the seal",
    foot_alg: "ML-DSA-65 + Ed25519 composite signature, RFC 10073", foot_audit: "Not independently audited",
    foot_license: "Code licensed under MIT or Apache-2.0. The XenLook name and logo are not covered by that license.",
    drop_here: "Drop files",
    valid: "Valid seal", invalid: "Invalid seal",
    valid_why: "Signed by this key, and the file is unchanged.",
    r_content_mismatch: "The file has changed since it was signed.",
    r_wrong_key: "The seal was made with a different key.",
    r_invalid_signature: "The signature is not valid. The seal was altered or forged.",
    r_format: "The seal could not be checked.",
    signer: "Signer", your_key: "Your key", signed_at: "Signed at", signed_at_note: "signer's own clock",
    name: "Name", type: "Type", content: "Content", algorithm: "Algorithm", timestamp: "Timestamp",
    ts_absent: "None", ts_attached: "RFC 3161 token attached", ts_attached_note: "TSA signature not checked here — verify it with openssl ts -verify.",
    ts_invalid: "Attached but not usable",
    signed: "Seal created", signed_why: "The seal file has been downloaded.",
    download_seal: "Download seal again", seal_with: "Signed with key",
    keys_done: "Key pair created", keys_why: "Download both files now. They are not stored anywhere.",
    keys_plain_warn: "No passphrase: anyone who gets the secret key file can sign as you.",
    dl_secret: "Download secret key", dl_public: "Download public key",
    fingerprint: "Fingerprint",
    e_wrong_passphrase: "Wrong passphrase, or the key file is damaged.",
    e_bad_key: "This is not a xenseal key file.",
    e_bad_seal: "This is not a valid xenseal seal.",
    e_rng: "The browser's random number generator failed.",
    e_sign: "Signing failed.",
    e_pass_short: "Use at least 8 characters, or leave both fields empty.",
    e_pass_mismatch: "The passphrases do not match.",
    e_need_pass: "This key is protected. Enter its passphrase.",
    e_load: "Could not load the WebAssembly module.",
    working: "Working…",
    bytes: "bytes",
  },
  ko: {
    tagline: "양자내성 파일 서명",
    local: "내 컴퓨터에서만 실행",
    local_title: "파일은 이 페이지 밖으로 나가지 않습니다. 업로드·추적 없음.",
    tab_verify: "확인", tab_sign: "서명", tab_keys: "키",
    verify_lead: "파일, 봉인(seal), 서명한 사람의 공개키를 놓으세요. 세 개를 한 번에 놓아도 알아서 나눕니다.",
    sign_lead: "파일과 내 비밀키를 고르세요. 아무것도 올라가지 않고, 봉인 파일은 내 컴퓨터로 내려받아집니다.",
    keys_lead: "키 한 쌍을 만듭니다. 공개키는 나눠 주고, 비밀키는 나만 가지고 있으세요.",
    fp_lead: "키 지문 확인:",
    slot_file: "파일", slot_seal: "봉인 (.xenseal.json)", slot_pub: "공개키 (.pub)", slot_key: "비밀키 (.key)",
    slot_empty: "끌어다 놓거나 고르기",
    btn_verify: "확인", btn_sign: "서명", btn_clear: "지우기", btn_keygen: "키 만들기",
    passphrase: "암호", passphrase_new: "암호 (권장, 8자 이상)", passphrase_again: "암호 다시",
    record_name: "봉인에 파일 이름 기록",
    foot_alg: "ML-DSA-65 + Ed25519 복합 서명, RFC 10073", foot_audit: "외부 보안 감사 받지 않음",
    foot_license: "코드는 MIT 또는 Apache-2.0 라이선스. XenLook 이름과 로고는 이 라이선스에 포함되지 않습니다.",
    drop_here: "여기에 놓기",
    valid: "올바른 봉인", invalid: "올바르지 않은 봉인",
    valid_why: "이 키로 서명했고, 파일은 바뀌지 않았습니다.",
    r_content_mismatch: "서명한 뒤 파일이 바뀌었습니다.",
    r_wrong_key: "다른 키로 만든 봉인입니다.",
    r_invalid_signature: "서명이 맞지 않습니다. 봉인이 고쳐졌거나 위조됐습니다.",
    r_format: "봉인을 확인할 수 없습니다.",
    signer: "서명한 키", your_key: "확인한 키", signed_at: "서명 시각", signed_at_note: "서명한 사람 컴퓨터 시계",
    name: "이름", type: "형식", content: "내용", algorithm: "알고리즘", timestamp: "타임스탬프",
    ts_absent: "없음", ts_attached: "RFC 3161 토큰 붙어 있음", ts_attached_note: "기관(TSA) 서명은 여기서 확인하지 않습니다 — openssl ts -verify로 확인하세요.",
    ts_invalid: "붙어 있지만 쓸 수 없음",
    signed: "봉인을 만들었습니다", signed_why: "봉인 파일을 내려받았습니다.",
    download_seal: "봉인 다시 내려받기", seal_with: "서명한 키",
    keys_done: "키를 만들었습니다", keys_why: "지금 두 파일을 모두 내려받으세요. 어디에도 저장되지 않습니다.",
    keys_plain_warn: "암호 없음: 비밀키 파일을 가진 사람은 누구나 내 이름으로 서명할 수 있습니다.",
    dl_secret: "비밀키 내려받기", dl_public: "공개키 내려받기",
    fingerprint: "지문",
    e_wrong_passphrase: "암호가 틀렸거나 키 파일이 손상됐습니다.",
    e_bad_key: "xenseal 키 파일이 아닙니다.",
    e_bad_seal: "올바른 xenseal 봉인이 아닙니다.",
    e_rng: "브라우저 난수 생성기가 실패했습니다.",
    e_sign: "서명에 실패했습니다.",
    e_pass_short: "8자 이상 쓰거나, 두 칸 모두 비워 두세요.",
    e_pass_mismatch: "두 암호가 다릅니다.",
    e_need_pass: "암호로 보호된 키입니다. 암호를 넣으세요.",
    e_load: "WebAssembly 모듈을 불러오지 못했습니다.",
    working: "처리 중…",
    bytes: "바이트",
  },
};

let lang = (localStorage.getItem("xenseal.lang") || (navigator.language || "en")).startsWith("ko") ? "ko" : "en";
const t = (k) => T[lang][k] ?? T.en[k] ?? k;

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
const when = (secs) => new Intl.DateTimeFormat(lang === "ko" ? "ko-KR" : "en-GB", {
  year: "numeric", month: "short", day: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short",
}).format(new Date(secs * 1000));
const decode = (bytes) => new TextDecoder("utf-8", { fatal: false }).decode(bytes);
const parseErr = (e) => { try { return JSON.parse(e).code; } catch { return null; } };
const tick = () => new Promise((r) => setTimeout(r, 30));

/* ---------- state ---------- */
const slots = {}; // slot -> { name, bytes, text }

function setSlot(slot, entry) {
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
function doVerify() {
  try {
    lastVerify = JSON.parse(xs.verify(slots.pub.text, slots.seal.text, slots.file.bytes));
  } catch (e) {
    lastVerify = { error: parseErr(e) || "bad_seal" };
  }
  renderVerify();
}
function renderVerify() {
  const out = $("#verify-out"), r = lastVerify;
  if (!r) { out.innerHTML = ""; return; }
  out.innerHTML = r.error
    ? card("bad", t("invalid"), t("e_" + r.error), [])
    : r.ok
      ? card("ok", t("valid"), t("valid_why"), sealRows(r))
      : card("bad", t("invalid"), t("r_" + r.reason), sealRows(r));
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
const currentTab = () => TABS.find((n) => $(`#tab-${n}`).getAttribute("aria-selected") === "true");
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
  $$(".lang button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.lang === lang));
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
  $$(".lang button").forEach((b) => b.addEventListener("click", () => {
    lang = b.dataset.lang; localStorage.setItem("xenseal.lang", lang); applyLang();
  }));

  $("#do-verify").addEventListener("click", (e) => busy(e.currentTarget, doVerify));
  $("#do-sign").addEventListener("click", (e) => busy(e.currentTarget, doSign));
  $("#do-keygen").addEventListener("click", (e) => busy(e.currentTarget, doKeygen));
  $("#sign-pass").addEventListener("keydown", (e) => { if (e.key === "Enter" && !$("#do-sign").disabled) $("#do-sign").click(); });
  $("#clear-verify").addEventListener("click", () => { ["file", "seal", "pub"].forEach((s) => setSlot(s)); lastVerify = null; $("#verify-out").innerHTML = ""; });
  $("#clear-sign").addEventListener("click", () => { ["sfile", "key"].forEach((s) => setSlot(s)); $("#sign-pass").value = ""; lastSeal = null; $("#sign-out").innerHTML = ""; });
  document.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]")?.dataset.act;
    if (act === "dl-seal" && lastSeal) download(lastSeal.name, lastSeal.json, "application/json");
    if (act === "dl-secret" && lastKeys) download("xenseal.key", lastKeys.secret_pem);
    if (act === "dl-public" && lastKeys) download("xenseal.pub", lastKeys.public_pem);
  });
}

(async () => {
  wire();
  applyLang();
  selectTab(TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "verify");
  try { await init(); } catch { $("#verify-out").innerHTML = card("bad", t("e_load"), "", []); }
  refresh();
})();
