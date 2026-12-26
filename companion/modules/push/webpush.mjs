// Zero-dependency RFC 8291 (aes128gcm) + RFC 8292 (VAPID ES256) Web Push sender for ST-iPhonie Companion.
// Uses only Node.js built-ins (crypto, http, https, tls) and supports HTTP CONNECT proxies (e.g. Mihomo)
// without requiring global NODE_USE_ENV_PROXY=1.
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { assertPublicUrl } from '../../lib/http.mjs';

const DEFAULT_VAPID_SUBJECT = 'https://github.com/ginhoor/ST-iPhone';
const RECORD_SIZE = 4096;
const MAX_PAYLOAD_BYTES = 3500;
const SAFE_TOPIC = /^[A-Za-z0-9_-]{1,32}$/;

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  return buf.toString('base64url');
}

export function base64UrlDecode(str) {
  const clean = String(str || '').replace(/\s+/g, '');
  if (!clean) return Buffer.alloc(0);
  return Buffer.from(clean, 'base64url');
}

function pad32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  return Buffer.concat([Buffer.alloc(32 - buf.length), buf]);
}

function uncompressedPublicFromJwk(jwk) {
  return Buffer.concat([
    Buffer.from([0x04]),
    pad32(base64UrlDecode(jwk.x)),
    pad32(base64UrlDecode(jwk.y)),
  ]);
}

export async function ensureVapidKeys(store, { subject = DEFAULT_VAPID_SUBJECT } = {}) {
  const saved = await store.readJson('secrets', 'push-vapid', null);
  if (saved?.jwk && saved.jwk.kty === 'EC' && saved.jwk.crv === 'P-256' && saved.jwk.d && saved.jwk.x && saved.jwk.y) {
    const privateKeyObject = crypto.createPrivateKey({ key: saved.jwk, format: 'jwk' });
    const publicKey = typeof saved.publicKey === 'string' && saved.publicKey.length >= 80
      ? saved.publicKey
      : base64UrlEncode(uncompressedPublicFromJwk(saved.jwk));
    return {
      publicKey,
      privateKeyObject,
      subject: String(saved.subject || subject),
    };
  }

  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = privateKey.export({ format: 'jwk' });
  const publicKey = base64UrlEncode(uncompressedPublicFromJwk(jwk));
  const record = {
    jwk,
    publicKey,
    subject: String(subject || DEFAULT_VAPID_SUBJECT),
    createdAt: Date.now(),
  };
  await store.writeJson('secrets', 'push-vapid', record, { mode: 0o600 });
  return {
    publicKey,
    privateKeyObject: privateKey,
    subject: record.subject,
  };
}

export function createVapidAuthHeader({ endpoint, vapid, nowSec = Math.floor(Date.now() / 1000), expSec = 12 * 3600 }) {
  const aud = new URL(String(endpoint)).origin;
  const headerB64 = base64UrlEncode(Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' }), 'utf8'));
  const payloadB64 = base64UrlEncode(Buffer.from(JSON.stringify({
    aud,
    exp: Math.floor(nowSec + expSec),
    sub: String(vapid.subject || DEFAULT_VAPID_SUBJECT),
  }), 'utf8'));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign('sha256', Buffer.from(signingInput, 'ascii'), {
    key: vapid.privateKeyObject,
    dsaEncoding: 'ieee-p1363',
  });
  return `vapid t=${signingInput}.${base64UrlEncode(sig)}, k=${vapid.publicKey}`;
}

export function encryptAes128Gcm({ payload, userPublicKey, userAuthSecret, salt = null, senderPrivateKey = null }) {
  const uaPublic = Buffer.isBuffer(userPublicKey) ? userPublicKey : base64UrlDecode(userPublicKey);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error('无效的订阅公钥（需要 65 字节未压缩 P-256 点）');
  }
  const authSecret = Buffer.isBuffer(userAuthSecret) ? userAuthSecret : base64UrlDecode(userAuthSecret);
  if (authSecret.length !== 16) {
    throw new Error('无效的订阅 auth 密钥（需要 16 字节）');
  }

  const ecdh = crypto.createECDH('prime256v1');
  if (senderPrivateKey) {
    const privBuf = Buffer.isBuffer(senderPrivateKey) ? senderPrivateKey : base64UrlDecode(senderPrivateKey);
    ecdh.setPrivateKey(pad32(privBuf));
  } else {
    ecdh.generateKeys();
  }
  const asPublic = ecdh.getPublicKey();
  const ecdhSecret = ecdh.computeSecret(uaPublic);
  const saltBuf = salt
    ? (Buffer.isBuffer(salt) ? salt : base64UrlDecode(salt))
    : crypto.randomBytes(16);
  if (saltBuf.length !== 16) {
    throw new Error('无效的 salt（需要 16 字节）');
  }

  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'ascii'), uaPublic, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, saltBuf, Buffer.from('Content-Encoding: aes128gcm\0', 'ascii'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, saltBuf, Buffer.from('Content-Encoding: nonce\0', 'ascii'), 12));

  const plaintextBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  const padded = Buffer.concat([plaintextBuf, Buffer.from([0x02])]);

  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const ciphertext = Buffer.concat([encrypted, authTag]);

  const rsBuf = Buffer.alloc(4);
  rsBuf.writeUInt32BE(RECORD_SIZE, 0);
  const idLenBuf = Buffer.from([asPublic.length]);
  const header = Buffer.concat([saltBuf, rsBuf, idLenBuf, asPublic]);

  return {
    header,
    ciphertext,
    body: Buffer.concat([header, ciphertext]),
  };
}

function ipv4ToInt(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some(n => n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function matchNoProxy(hostname, noProxy) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || !noProxy) return false;
  const hostIp = ipv4ToInt(host);
  for (const raw of String(noProxy).split(',')) {
    const entry = raw.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    if (entry.includes('/')) {
      const [base, bitsStr] = entry.split('/');
      const baseIp = ipv4ToInt(base);
      const bits = Number(bitsStr);
      if (hostIp !== null && baseIp !== null && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
        const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
        if ((hostIp & mask) === (baseIp & mask)) return true;
      }
      continue;
    }
    const bare = entry.replace(/:\d+$/, '');
    if (bare.startsWith('.')) {
      if (host.endsWith(bare) || host === bare.slice(1)) return true;
    } else if (host === bare || host.endsWith('.' + bare)) {
      return true;
    }
  }
  return false;
}

export function shouldUseProxy(targetUrl, proxyUrl, noProxy = '') {
  const cleanProxy = String(proxyUrl || '').trim();
  if (!cleanProxy) return false;
  try {
    const p = new URL(cleanProxy);
    if (!['http:', 'https:'].includes(p.protocol)) return false;
  } catch {
    return false;
  }
  return !matchNoProxy(targetUrl.hostname, noProxy);
}

function postViaHttpProxy({ targetUrl, proxyUrl, headers, body, timeoutMs }) {
  const proxy = new URL(proxyUrl);
  const proxyPort = Number(proxy.port) || (proxy.protocol === 'https:' ? 443 : 80);
  const targetPort = Number(targetUrl.port) || 443;
  const authority = `${targetUrl.hostname}:${targetPort}`;

  const connectHeaders = { Host: authority };
  if (proxy.username || proxy.password) {
    const creds = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
    connectHeaders['Proxy-Authorization'] = `Basic ${Buffer.from(creds, 'utf8').toString('base64')}`;
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let connectReq = null;
    let tlsSocket = null;
    let pushReq = null;

    const cleanup = () => {
      clearTimeout(timer);
      try { connectReq?.destroy(); } catch {}
      try { pushReq?.destroy(); } catch {}
      try { tlsSocket?.destroy(); } catch {}
    };

    const fail = err => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => fail(new Error('推送网关连接超时')), timeoutMs);

    const transport = proxy.protocol === 'https:' ? https : http;
    connectReq = transport.request({
      host: proxy.hostname,
      port: proxyPort,
      method: 'CONNECT',
      path: authority,
      headers: connectHeaders,
    });

    connectReq.on('error', err => fail(new Error(`代理连接失败: ${err.message}`)));
    connectReq.on('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        fail(new Error(`代理隧道建立失败（HTTP ${res.statusCode}）`));
        return;
      }
      if (head && head.length) socket.unshift(head);

      tlsSocket = tls.connect({
        socket,
        servername: targetUrl.hostname,
      });
      tlsSocket.on('error', err => fail(new Error(`推送 TLS 握手失败: ${err.message}`)));
      tlsSocket.once('secureConnect', () => {
        const agent = new https.Agent({ keepAlive: false });
        agent.createConnection = () => tlsSocket;
        pushReq = https.request({
          hostname: targetUrl.hostname,
          port: targetPort,
          path: `${targetUrl.pathname}${targetUrl.search}`,
          method: 'POST',
          headers,
          agent,
        }, pushRes => {
          const chunks = [];
          pushRes.on('data', chunk => {
            if (chunks.length < 16) chunks.push(chunk);
          });
          pushRes.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8').slice(0, 300);
            finish({ status: pushRes.statusCode || 0, text });
          });
          pushRes.on('error', err => fail(new Error(`读取推送响应失败: ${err.message}`)));
        });
        pushReq.on('error', err => fail(new Error(`发送推送请求失败: ${err.message || err.code || err.name}`)));
        pushReq.end(body);
      });
    });

    connectReq.end();
  });
}

function truncateUtf8(str, maxBytes) {
  const s = String(str ?? '');
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  const chars = [...s];
  let out = '';
  let used = 0;
  for (const ch of chars) {
    const len = Buffer.byteLength(ch, 'utf8');
    if (used + len > maxBytes) break;
    out += ch;
    used += len;
  }
  return out;
}

export function serializePushPayload(payload) {
  const obj = payload && typeof payload === 'object' ? { ...payload } : { title: 'ST-iPhonie', body: String(payload || '') };
  let json = JSON.stringify(obj);
  if (Buffer.byteLength(json, 'utf8') <= MAX_PAYLOAD_BYTES) return json;
  if (typeof obj.body === 'string') {
    const overhead = Buffer.byteLength(JSON.stringify({ ...obj, body: '' }), 'utf8');
    const budget = Math.max(60, MAX_PAYLOAD_BYTES - overhead - 4);
    obj.body = truncateUtf8(obj.body, budget) + '…';
    json = JSON.stringify(obj);
  }
  return json;
}

export async function sendWebPush({
  subscription,
  payload,
  vapid,
  ttl = 86400,
  urgency = 'normal',
  topic = '',
  timeoutMs = 15000,
  fetcher = null,
  proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy || '',
  noProxy = process.env.NO_PROXY || process.env.no_proxy || '',
}) {
  const endpoint = String(subscription?.endpoint || '').trim();
  const p256dh = String(subscription?.keys?.p256dh || '').trim();
  const auth = String(subscription?.keys?.auth || '').trim();
  if (!endpoint || !p256dh || !auth) {
    return { ok: false, status: 0, gone: false, retryable: false, error: '推送订阅信息不完整' };
  }

  let targetUrl;
  try {
    targetUrl = assertPublicUrl(endpoint);
    if (targetUrl.protocol !== 'https:') {
      throw new Error('推送端点必须使用 HTTPS');
    }
  } catch (err) {
    return { ok: false, status: 400, gone: false, retryable: false, error: err?.message || '推送端点不安全' };
  }

  const serialized = serializePushPayload(payload);
  let encrypted;
  try {
    encrypted = encryptAes128Gcm({
      payload: serialized,
      userPublicKey: p256dh,
      userAuthSecret: auth,
    });
  } catch (err) {
    return { ok: false, status: 0, gone: false, retryable: false, error: `加密失败: ${err?.message || '未知错误'}` };
  }

  const headers = {
    Authorization: createVapidAuthHeader({ endpoint: targetUrl.href, vapid }),
    TTL: String(Math.max(0, Math.min(2419200, Math.round(Number(ttl) || 86400)))),
    Urgency: ['very-low', 'low', 'normal', 'high'].includes(urgency) ? urgency : 'normal',
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(encrypted.body.byteLength),
  };
  const cleanTopic = String(topic || '').trim();
  if (cleanTopic && SAFE_TOPIC.test(cleanTopic)) {
    headers.Topic = cleanTopic;
  }

  try {
    let status = 0;
    let text = '';
    if (typeof fetcher === 'function') {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(new Error('推送请求超时')), timeoutMs);
      try {
        const res = await fetcher(targetUrl.href, {
          method: 'POST',
          headers,
          body: encrypted.body,
          signal: controller.signal,
        });
        status = res.status;
        text = await res.text().catch(() => '');
      } finally {
        clearTimeout(timer);
      }
    } else if (shouldUseProxy(targetUrl, proxyUrl, noProxy)) {
      const result = await postViaHttpProxy({
        targetUrl,
        proxyUrl,
        headers,
        body: encrypted.body,
        timeoutMs,
      });
      status = result.status;
      text = result.text;
    } else {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(new Error('推送请求超时')), timeoutMs);
      try {
        const res = await globalThis.fetch(targetUrl.href, {
          method: 'POST',
          headers,
          body: encrypted.body,
          signal: controller.signal,
        });
        status = res.status;
        text = await res.text().catch(() => '');
      } finally {
        clearTimeout(timer);
      }
    }

    const ok = status >= 200 && status < 300;
    const gone = status === 404 || status === 410;
    const retryable = status === 429 || status >= 500;
    return {
      ok,
      status,
      gone,
      retryable,
      error: ok ? '' : `推送网关返回 HTTP ${status}${text ? `: ${text.slice(0, 120)}` : ''}`,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      gone: false,
      retryable: true,
      error: String(err?.message || '发送推送失败').slice(0, 200),
    };
  }
}
