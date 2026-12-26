// Root-scoped Service Worker script served by /api/plugins/st-iphonie-companion/push/sw.js
// with `Service-Worker-Allowed: /`.
// iOS Safari requirement: every push event MUST display a visible notification.

export const SW_VERSION = '1.1.0';

export function buildServiceWorkerScript() {
  return `/* ST-iPhonie Web Push Service Worker v${SW_VERSION} */
const DEFAULT_ICON = '/img/apple-icon-192x192.png';

self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let payload = {};
  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === 'object') payload = parsed;
      else payload = { body: String(parsed ?? '') };
    } catch {
      try {
        payload = { body: event.data.text() };
      } catch {
        payload = {};
      }
    }
  }

  const title = String(payload.title || 'ST-iPhonie').slice(0, 120);
  const body = String(payload.body || '收到一条新消息').slice(0, 400);
  const rawData = payload.data && typeof payload.data === 'object' ? payload.data : {};
  const icon = typeof payload.icon === 'string' && payload.icon.startsWith('/') ? payload.icon : DEFAULT_ICON;
  const tag = payload.tag ? String(payload.tag).slice(0, 64) : (rawData.id ? 'stip-' + String(rawData.id).slice(0, 48) : undefined);

  const options = {
    body,
    icon,
    badge: DEFAULT_ICON,
    ...(tag ? { tag } : {}),
    data: {
      id: rawData.id ? String(rawData.id) : '',
      kind: rawData.kind ? String(rawData.kind) : 'push',
      character: rawData.character ? String(rawData.character) : '',
      threadId: rawData.threadId ? String(rawData.threadId) : '',
      url: typeof rawData.url === 'string' && rawData.url.startsWith('/') ? rawData.url : '',
    },
  };

  // Always show a visible notification (mandatory on iOS Safari Web Push).
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const data = event.notification?.data && typeof event.notification.data === 'object'
    ? event.notification.data
    : {};
  const targetUrl = data.url || ('/?stip_push=' + encodeURIComponent(data.id || '1'));

  event.waitUntil((async () => {
    const windowClients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windowClients) {
      try {
        const clientUrl = new URL(client.url);
        if (clientUrl.origin === self.location.origin) {
          client.postMessage({ type: 'st-iphonie-push:open', data });
          if (typeof client.focus === 'function') {
            await client.focus();
          }
          return;
        }
      } catch {
        // Ignore unparsable client URLs
      }
    }
    if (typeof self.clients.openWindow === 'function') {
      await self.clients.openWindow(targetUrl);
    }
  })());
});
`;
}
