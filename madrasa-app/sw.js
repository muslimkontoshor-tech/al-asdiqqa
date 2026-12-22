/* Madrasa app PWA service worker: cache-first for own files only.
   Activation server calls are never cached. */
var CACHE = "madrasa-app-v1.3";
var CORE = [
  "./",
  "./index.html",
  "./gate.js",
  "./activation-config.json",
  "./manifest.webmanifest",
  "./icon.svg",
  "./madrasa/index.html",
  "./madrasa/local-backend.js"
];

self.addEventListener("install", function (e) {
  e.waitUntil(
    caches.open(CACHE).then(function (c) { return c.addAll(CORE); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener("activate", function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        return k === CACHE ? null : caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener("fetch", function (e) {
  var url = new URL(e.request.url);
  // Never cache activation server calls or non-GET requests.
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;
  // APK download: always network.
  if (url.pathname.endsWith(".apk")) return;
  e.respondWith(
    caches.match(e.request).then(function (hit) {
      var net = fetch(e.request).then(function (res) {
        if (res && res.ok) {
          var copy = res.clone();
          caches.open(CACHE).then(function (c) { c.put(e.request, copy); });
        }
        return res;
      }).catch(function () { return hit; });
      return hit || net;
    })
  );
});
