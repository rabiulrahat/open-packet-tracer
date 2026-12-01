const CACHE_NAME = 'openpt-shell-v2';
const SHELL_ASSETS = ['./', './index.html'];
const CDN_ASSETS = ['https://cdn.tailwindcss.com/3.4.17'];
const BYPASS_HOSTS = new Set([
  'generativelanguage.googleapis.com',
  'openrouter.ai',
  'api.openai.com',
  'api.groq.com'
]);

async function fetchCdnWithFallback(url) {
  try {
    const res = await fetch(url);
    if (res && res.ok) return res;
  } catch (_) {
    // Fall back to opaque no-cors fetch below
  }
  return fetch(new Request(url, { mode: 'no-cors' }));
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await cache.addAll(SHELL_ASSETS);
    await Promise.allSettled(
      CDN_ASSETS.map(async (url) => {
        const res = await fetchCdnWithFallback(url);
        if (res && (res.ok || res.type === 'opaque')) {
          await cache.put(url, res.clone());
        }
      })
    );
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter((k) => k.startsWith('openpt-shell-') && k !== CACHE_NAME)
        .map((k) => caches.delete(k))
    );
    await self.clients.claim();
  })());
});

function shouldBypass(request, url) {
  if (request.method !== 'GET') return true;
  if (BYPASS_HOSTS.has(url.hostname)) return true;
  if (request.headers.has('Authorization') || request.headers.has('x-goog-api-key')) return true;
  return false;
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (shouldBypass(event.request, url)) return;

  const isSameOrigin = url.origin === self.location.origin;
  const isShellHtml =
    event.request.mode === 'navigate' ||
    (isSameOrigin && (url.pathname.endsWith('/') || url.pathname.endsWith('/index.html')));

  if (isShellHtml) {
    event.respondWith((async () => {
      try {
        const netRes = await fetch(event.request);
        if (netRes && netRes.ok) {
          const cache = await caches.open(CACHE_NAME);
          cache.put(event.request, netRes.clone()).catch(() => {});
        }
        return netRes;
      } catch (_) {
        const cached = await caches.match(event.request);
        if (cached) return cached;
        return caches.match('./index.html');
      }
    })());
    return;
  }

  if (url.hostname === 'cdn.tailwindcss.com') {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(event.request);
      const revalidate = (async () => {
        try {
          const res = await fetchCdnWithFallback(event.request.url);
          if (res && (res.ok || res.type === 'opaque')) {
            await cache.put(event.request, res.clone());
          }
          return res;
        } catch (_) {
          return null;
        }
      })();
      if (cached) {
        event.waitUntil(revalidate);
        return cached;
      }
      const fresh = await revalidate;
      if (fresh) return fresh;
      return fetch(event.request);
    })());
  }
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'CLEAR_SW_CACHE') {
    event.waitUntil((async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k.startsWith('openpt-shell-'))
          .map((k) => caches.delete(k))
      );
      if (event.ports && event.ports[0]) {
        event.ports[0].postMessage({ cleared: true });
      }
    })());
  }
});
