const CACHE_NAME = 'hy2scale-portal-static-v1';
const STATIC_FILE = /\.(?:css|js|svg|png|webp|woff2?|json)$/i;

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(
      keys.filter((key) => key.startsWith('hy2scale-portal-static-') && key !== CACHE_NAME)
        .map((key) => caches.delete(key)),
    )).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin ||
      url.pathname.includes('/api/') || url.pathname.includes('/sub/') ||
      url.pathname.endsWith('/portal-manifest.json') || url.pathname.endsWith('/portal-brand-icon') ||
      !STATIC_FILE.test(url.pathname)) return;

  event.respondWith(caches.open(CACHE_NAME).then(async (cache) => {
    const cached = await cache.match(request);
    if (cached) return cached;
    const response = await fetch(request);
    if (response.ok) await cache.put(request, response.clone());
    return response;
  }));
});
