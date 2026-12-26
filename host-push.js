// Browser host integration for ST-iPhonie PWA Web Push (iOS 16.4+ & desktop browsers).
// Keeps Notification.requestPermission() strictly synchronous inside the user click gesture chain,
// registers the companion-served Service Worker at root scope (`/`), syncs heartbeats/reminders,
// and delivers server-side `push/inbox` messages idempotently via `phoneReceipts`.

export const PUSH_SW_PATH = '/api/plugins/st-iphonie-companion/push/sw.js';

function base64UrlToUint8Array(base64Url) {
  const raw = String(base64Url || '').replace(/\s+/g, '');
  const pad = '='.repeat((4 - (raw.length % 4)) % 4);
  const b64 = (raw + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function uint8ArrayToBase64Url(bytes) {
  if (!bytes || !bytes.length) return '';
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function sha256HexFallback(endpoint) {
  // Fast deterministic hash only used to compare endpoint equality locally; server owns canonical id.
  let h = 2166136261;
  const s = String(endpoint || '');
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

async function endpointId(win, endpoint) {
  try {
    if (win?.crypto?.subtle) {
      const digest = await win.crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(endpoint || '')));
      return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
    }
  } catch { /* fallback below */ }
  return sha256HexFallback(endpoint);
}

function guessDeviceName(nav) {
  const ua = String(nav?.userAgent || '');
  if (/iPhone/i.test(ua)) return 'iPhone PWA';
  if (/iPad/i.test(ua) || (nav?.platform === 'MacIntel' && (nav?.maxTouchPoints || 0) > 1)) return 'iPad PWA';
  if (/Android/i.test(ua)) return 'Android';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'Mac';
  if (/Windows/i.test(ua)) return 'Windows';
  return '浏览器设备';
}

export function createPushHost({
  win = globalThis.window,
  doc = globalThis.document,
  context,
  backend,
  notice = () => {},
  openThread = () => {},
  openApp = () => {},
  storyClock = null,
}) {
  let cachedServer = null;
  let started = false;
  let disposed = false;
  let hbTimer = null;
  let delivering = null;
  let unsubBackend = null;

  function detectEnv() {
    const nav = win?.navigator || {};
    const ua = String(nav.userAgent || '');
    const isIOS = /iPhone|iPad|iPod/i.test(ua) || (nav.platform === 'MacIntel' && (nav.maxTouchPoints || 0) > 1);
    const isStandalone = Boolean(win?.matchMedia?.('(display-mode: standalone)')?.matches || nav.standalone === true);
    const hasNotification = typeof win?.Notification !== 'undefined';
    const hasSW = Boolean(nav.serviceWorker);
    const hasPushManager = typeof win?.PushManager !== 'undefined';
    return {
      isSecureContext: Boolean(win?.isSecureContext),
      hasSW,
      hasPushManager,
      hasNotification,
      permission: hasNotification ? String(win.Notification.permission || 'default') : 'unsupported',
      isIOS,
      isStandalone,
      defaultDeviceName: guessDeviceName(nav),
    };
  }

  async function hasPushCapability({ force = false } = {}) {
    const h = await backend.companionHealth({ force }).catch(() => null);
    return {
      connected: Boolean(h?.connected),
      hasPush: Boolean(h?.connected && Array.isArray(h.capabilities) && h.capabilities.includes('push')),
      health: h,
    };
  }

  async function getExistingRegistration() {
    const nav = win?.navigator;
    if (!nav?.serviceWorker) return null;
    try {
      const reg = await nav.serviceWorker.getRegistration('/');
      return reg || null;
    } catch {
      return null;
    }
  }

  async function ensureServiceWorker() {
    const env = detectEnv();
    if (!env.isSecureContext || !env.hasSW) {
      throw new Error('当前环境不支持 Service Worker（需要受信任的 HTTPS 地址）');
    }
    const nav = win.navigator;
    await nav.serviceWorker.register(PUSH_SW_PATH, { scope: '/' });
    return nav.serviceWorker.ready;
  }

  async function readLocalSubscription() {
    const reg = await getExistingRegistration();
    if (!reg?.pushManager) return null;
    try {
      const sub = await reg.pushManager.getSubscription();
      if (!sub) return null;
      return {
        sub,
        endpoint: String(sub.endpoint || ''),
        id: await endpointId(win, sub.endpoint),
      };
    } catch {
      return null;
    }
  }

  async function status({ force = false } = {}) {
    const env = detectEnv();
    const cap = await hasPushCapability({ force });
    const local = await readLocalSubscription();
    if (!cap.hasPush) {
      return {
        available: false,
        connected: cap.connected,
        env,
        localId: local?.id || '',
        localEndpoint: local?.endpoint || '',
        error: cap.connected
          ? '伴侣后端版本较旧，尚未包含 PWA 推送模块（请先到「伴侣后端」一键更新）'
          : (cap.health?.error || '未连接到伴侣后端'),
      };
    }
    try {
      const server = await backend.companionRequest('/push/status', { timeoutMs: 8000 });
      cachedServer = server;
      const localSubscribed = Boolean(
        local?.id && Array.isArray(server.subscriptions) && server.subscriptions.some(s => s.id === local.id),
      );
      return {
        available: true,
        connected: true,
        env,
        localId: local?.id || '',
        localSubscribed,
        ...server,
      };
    } catch (err) {
      return {
        available: false,
        connected: cap.connected,
        env,
        localId: local?.id || '',
        error: err?.message || '读取推送状态失败',
      };
    }
  }

  function subscribe({ deviceName = '' } = {}) {
    const env = detectEnv();
    // CRITICAL iOS Safari requirement: requestPermission MUST run synchronously
    // inside the click event handler before ANY `await`.
    let permPromise = null;
    if (env.hasNotification && env.permission === 'default') {
      try {
        permPromise = Promise.resolve(win.Notification.requestPermission());
      } catch (err) {
        return Promise.reject(err);
      }
    }

    return (async () => {
      if (!env.isSecureContext) {
        throw new Error('当前页面不是 HTTPS 安全上下文，无法开启推送通知');
      }
      if (env.isIOS && !env.isStandalone) {
        throw new Error('iPhone/iPad 请先在 Safari 点「分享 → 添加到主屏幕」，再从主屏幕图标打开酒馆后开启推送');
      }
      if (!env.hasSW || !env.hasPushManager || !env.hasNotification) {
        throw new Error('当前浏览器不支持 Web Push 推送（iOS 需要 16.4+ 并从主屏幕 PWA 打开）');
      }

      const perm = permPromise ? await permPromise : env.permission;
      if (perm !== 'granted') {
        throw new Error(perm === 'denied'
          ? '系统已拒绝通知权限，请在系统设置 → 通知里允许本应用后重试'
          : '未获得通知权限，请重试并点击「允许」');
      }

      const reg = await ensureServiceWorker();
      let vapidPublicKey = cachedServer?.vapidPublicKey || '';
      if (!vapidPublicKey) {
        const srv = await backend.companionRequest('/push/status', { timeoutMs: 8000 });
        cachedServer = srv;
        vapidPublicKey = String(srv?.vapidPublicKey || '');
      }
      if (!vapidPublicKey) {
        throw new Error('伴侣后端尚未生成 VAPID 推送密钥，请检查伴侣后端日志');
      }

      const appServerKey = base64UrlToUint8Array(vapidPublicKey);
      let sub = await reg.pushManager.getSubscription();
      if (sub) {
        const existingKey = sub.options?.applicationServerKey
          ? uint8ArrayToBase64Url(new Uint8Array(sub.options.applicationServerKey))
          : '';
        if (existingKey && existingKey !== vapidPublicKey) {
          await sub.unsubscribe().catch(() => {});
          sub = null;
        }
      }
      if (!sub) {
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: appServerKey,
        });
      }

      const jsonSub = sub.toJSON ? sub.toJSON() : JSON.parse(JSON.stringify(sub));
      await backend.companionRequest('/push/subscribe', {
        method: 'POST',
        body: {
          subscription: jsonSub,
          deviceName: String(deviceName || env.defaultDeviceName).trim().slice(0, 60) || env.defaultDeviceName,
          userAgent: String(win?.navigator?.userAgent || '').slice(0, 220),
          standalone: env.isStandalone,
        },
      });
      return status({ force: false });
    })();
  }

  async function unsubscribe(id = '') {
    const local = await readLocalSubscription();
    const targetId = String(id || local?.id || '').trim();
    if (local?.sub && (!id || id === local.id)) {
      await local.sub.unsubscribe().catch(() => {});
    }
    if (targetId) {
      await backend.companionRequest(`/push/subscriptions/${encodeURIComponent(targetId)}`, { method: 'DELETE' }).catch(() => {});
    }
    return status({ force: false });
  }

  async function saveConfig(patch) {
    await backend.companionRequest('/push/config', { method: 'PUT', body: patch || {} });
    return status({ force: false });
  }

  async function sendTest(payload = {}) {
    const res = await backend.companionRequest('/push/test', { method: 'POST', body: payload || {} });
    return res;
  }

  async function triggerProactive(payload = {}) {
    const res = await backend.companionRequest('/push/trigger', { method: 'POST', body: payload || {}, timeoutMs: 35000 });
    await deliverInbox().catch(() => {});
    return res;
  }

  async function collectPendingReminders() {
    try {
      const notes = await backend.library.listNotes();
      return (Array.isArray(notes) ? notes : [])
        .filter(n => n?.remind && !n.remind.done && Number.isFinite(Number(n.remind.at)))
        .map(n => ({
          id: String(n.id),
          title: String(n.title || ''),
          text: String(n.text || ''),
          at: Number(n.remind.at),
          from: String(n.remind.from || ''),
        }));
    } catch {
      return [];
    }
  }

  async function sendHeartbeat({ includeReminders = true } = {}) {
    if (disposed) return;
    const cap = await hasPushCapability();
    if (!cap.hasPush) return;
    const ctx = context?.();
    const activeChar = ctx?.characters?.[ctx?.characterId]?.name || '';
    const userName = ctx?.name1 || '你';
    const activeCardKey = backend.cardKey?.() || '';
    const body = {
      activeCharacter: String(activeChar || ''),
      activeCardKey: String(activeCardKey || ''),
      userName: String(userName || '你'),
    };
    if (includeReminders) {
      body.reminders = await collectPendingReminders();
    }
    await backend.companionRequest('/push/heartbeat', { method: 'POST', body, timeoutMs: 8000 }).catch(() => {});
  }

  function scheduleHeartbeat(delayMs = 1500) {
    if (disposed) return;
    clearTimeout(hbTimer);
    hbTimer = setTimeout(() => {
      hbTimer = null;
      sendHeartbeat({ includeReminders: true }).catch(() => {});
    }, delayMs);
    hbTimer?.unref?.();
  }

  async function deliverInbox({ focusId = '', focusCharacter = '' } = {}) {
    if (disposed) return { delivered: 0 };
    if (delivering) return delivering;
    delivering = (async () => {
      const cap = await hasPushCapability();
      if (!cap.hasPush) return { delivered: 0 };
      const res = await backend.companionRequest('/push/inbox', { params: { status: 'pending' }, timeoutMs: 10000 }).catch(() => null);
      const items = Array.isArray(res?.items) ? res.items : [];
      if (!items.length) return { delivered: 0 };

      const ackIds = [];
      let focusThreadId = '';

      for (const item of items) {
        if (!item?.id) continue;
        const charName = String(item.character || '').trim();
        const rawLines = Array.isArray(item.lines) && item.lines.length
          ? item.lines.map(x => String(x || '').trim()).filter(Boolean)
          : (item.body ? [String(item.body).trim()] : []);

        if (charName && rawLines.length) {
          try {
            const threads = await backend.threads();
            let thread = threads.find(t => t.type === 'dm' && Array.isArray(t.members) && t.members.includes(charName));
            if (!thread) {
              thread = await backend.chatMutate(null, () => backend.chats.create({
                type: 'dm',
                members: [charName],
                ...backend.spaceTag(),
              }));
            }
            const rawMsgs = item.kind === 'reminder'
              ? [{ from: charName, kind: 'notice', target: 'me', text: `提醒{对方}：${rawLines.join(' ')}` }]
              : rawLines.map(text => ({ from: charName, kind: 'text', text }));
            const stamped = storyClock?.stamp ? storyClock.stamp(rawMsgs) : rawMsgs;
            await backend.chatMutate(thread.id, () => backend.chats.append(thread.id, stamped, { receipt: `push:${item.id}` }));
            backend.emit('chat', {
              threadId: thread.id,
              incoming: {
                from: charName,
                text: rawLines.at(-1) || item.body || '',
                kind: item.kind === 'reminder' ? 'notice' : 'text',
                count: stamped.length,
              },
            });
            if ((focusId && focusId === item.id) || (focusCharacter && focusCharacter === charName)) {
              focusThreadId = thread.id;
            }
            ackIds.push(item.id);
          } catch {
            // Keep pending if writing failed transiently
          }
        } else {
          if (item.body) notice(`${item.title || '提醒'}：${item.body}`);
          ackIds.push(item.id);
        }
      }

      if (ackIds.length) {
        await backend.companionRequest('/push/inbox/ack', { method: 'POST', body: { ids: ackIds }, timeoutMs: 8000 }).catch(() => {});
      }
      if (focusThreadId) {
        openThread(focusThreadId);
      } else if (focusId) {
        openApp('chat');
      }
      return { delivered: ackIds.length };
    })().finally(() => {
      delivering = null;
    });
    return delivering;
  }

  function onSwMessage(event) {
    const msg = event?.data;
    if (msg?.type === 'st-iphonie-push:open') {
      const data = msg.data && typeof msg.data === 'object' ? msg.data : {};
      deliverInbox({ focusId: String(data.id || ''), focusCharacter: String(data.character || '') }).catch(() => {});
    }
  }

  function onVisibility() {
    if (disposed || doc?.hidden) return;
    deliverInbox().catch(() => {});
    scheduleHeartbeat(1200);
  }

  function checkLaunchParam() {
    try {
      const url = new URL(win.location.href);
      const pushParam = url.searchParams.get('stip_push');
      if (!pushParam) return '';
      url.searchParams.delete('stip_push');
      win.history.replaceState(win.history.state, '', url.pathname + url.search + url.hash);
      return pushParam;
    } catch {
      return '';
    }
  }

  function start() {
    if (started || disposed) return;
    started = true;
    win?.navigator?.serviceWorker?.addEventListener?.('message', onSwMessage);
    doc?.addEventListener?.('visibilitychange', onVisibility);
    unsubBackend = backend.subscribe?.(evt => {
      if (evt?.type === 'notes' || evt?.type === 'library') scheduleHeartbeat(1500);
    }) || null;

    const launchPushId = checkLaunchParam();
    hasPushCapability().then(cap => {
      if (disposed || !cap.hasPush) return;
      ensureServiceWorker().catch(() => {});
      deliverInbox({ focusId: launchPushId && launchPushId !== 'test' && launchPushId !== 'hooks' ? launchPushId : '' }).catch(() => {});
      scheduleHeartbeat(2500);
    }).catch(() => {});
  }

  function dispose() {
    disposed = true;
    clearTimeout(hbTimer);
    hbTimer = null;
    win?.navigator?.serviceWorker?.removeEventListener?.('message', onSwMessage);
    doc?.removeEventListener?.('visibilitychange', onVisibility);
    unsubBackend?.();
    unsubBackend = null;
  }

  return {
    start,
    dispose,
    status,
    subscribe,
    unsubscribe,
    saveConfig,
    sendTest,
    triggerProactive,
    deliverInbox,
    onUserActivity: () => scheduleHeartbeat(2000),
    onChatChanged: () => scheduleHeartbeat(1500),
  };
}
