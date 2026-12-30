// erzeugt von bauen.mjs
const NAME = 'probe-aa99e6ea4a05';
const DATEIEN = ["./","index.html","app.js","krypto.js","stil.css","manifest.webmanifest","icon-192.png","icon-512.png","jose/jwe/compact/decrypt.js","jose/jwe/compact/encrypt.js","jose/lib/buffer_utils.js","jose/lib/content_encryption.js","jose/lib/deflate.js","jose/lib/jwe_algorithms.js","jose/lib/jwe_decrypt.js","jose/lib/jwe_encrypt.js","jose/lib/key.js","jose/lib/key_descriptor.js","jose/lib/key_management.js","jose/lib/validate.js","jose/util/base64url.js","jose/util/errors.js","stand.js"];
self.addEventListener('install', (e) => e.waitUntil(caches.open(NAME).then((c) => c.addAll(DATEIEN.map((d) => new Request(d, { cache: 'reload' })))).then(() => self.skipWaiting())));
self.addEventListener('activate', (e) => e.waitUntil(caches.keys()
  .then((k) => Promise.all(k.filter((n) => n.startsWith('probe-') && n !== NAME).map((n) => caches.delete(n))))
  .then(() => self.clients.claim())));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  e.respondWith(caches.open(NAME).then((c) => c.match(e.request, { ignoreSearch: true })).then((t) => t ?? fetch(e.request)));
});
