// XenSeal offline support. Network first, so a new release is picked up at once;
// the cached copy is used only when the network is unavailable. Nothing you sign
// or check is ever sent anywhere or stored here: only the app's own files are cached.
const CACHE = "xenseal-v1";
const FILES = [
  "./", "index.html", "app.js", "i18n.js", "style.css", "favicon.svg",
  "icon-192.png", "icon-512.png", "manifest.webmanifest",
  "brand/xenlook-lockup-light.svg", "brand/xenlook-lockup-dark.svg",
  "pkg/xenseal_web.js", "pkg/xenseal_web_bg.wasm",
];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET" || new URL(req.url).origin !== location.origin) return;
  e.respondWith(fetch(req).then((res) => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
    return res;
  }).catch(() => caches.match(req, { ignoreSearch: true }).then((r) => r || caches.match("index.html"))));
});
