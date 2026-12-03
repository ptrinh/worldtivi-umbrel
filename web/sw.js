// World Tivi web app: keeps the app shell for offline start. Only the app's own files (/, /index.html, /web-assets/,
// icons, manifest) — the relay's routes (/p, /r, /api, /tv, billing…) and every stream or playlist go to the network
// untouched.
const CACHE = 'worldtivi-web-v1';
const SHELL = /^\/(index\.html|manifest\.webmanifest|icon[-\w.]*|apple-touch-icon\.png)?$/;

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(['/', '/manifest.webmanifest', '/icon-192.png'])).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/web-assets/')) {
    // Hashed names: the cached copy is always right.
    e.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((r) => (r.ok && caches.open(CACHE).then((c) => c.put(req, r.clone())), r))),
    );
  } else if (SHELL.test(url.pathname)) {
    // The page: network first (a new version shows at once), the cached one offline.
    e.respondWith(
      fetch(req)
        .then((r) => (r.ok && caches.open(CACHE).then((c) => c.put(url.pathname === '/index.html' ? '/' : req, r.clone())), r))
        .catch(() => caches.match(req).then((hit) => hit || caches.match('/'))),
    );
  }
});
