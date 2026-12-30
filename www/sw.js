const CACHE_NAME = 'wad-hameeda-public-v5';
const PUBLIC_ASSETS = [
  '/',
  '/index.html',
  '/manifest.json',
  '/tailwindcss.min.js',
  '/icon-192.png',
  '/icon-512.png',
  '/assets/brake_pads.jpg',
  '/assets/car_battery.jpg',
  '/assets/spark_plugs.jpg',
  '/assets/oil_filter.jpg',
  '/assets/engine_oil.jpg',
  '/assets/headlight_led.jpg'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PUBLIC_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  // NEVER cache API responses, health checks, or the protected admin route
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/admin') || url.pathname === '/health') return;
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request).catch(() => cached))
  );
});
