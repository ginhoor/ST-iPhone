import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { createCompanionCore } from '../companion/core.mjs';
import {
  base64UrlDecode,
  base64UrlEncode,
  createVapidAuthHeader,
  encryptAes128Gcm,
  ensureVapidKeys,
  sendWebPush,
  serializePushPayload,
  shouldUseProxy,
} from '../companion/modules/push/webpush.mjs';
import { createStore } from '../companion/lib/store.mjs';
import { cleanStoryText, parsePngChara } from '../companion/modules/push/tavern-context.mjs';
import { normalizePushConfig } from '../companion/modules/push/index.mjs';
import { readPushDraftFromDom } from '../ui/push-settings.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const COMPANION_ROOT = path.resolve(TEST_DIR, '..', 'companion');

function makePngWithChara(cardObj) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4);
    return Buffer.concat([len, t, data, crc]);
  };
  const b64 = Buffer.from(JSON.stringify(cardObj), 'utf8').toString('base64');
  const textData = Buffer.concat([Buffer.from('chara\0', 'latin1'), Buffer.from(b64, 'latin1')]);
  return Buffer.concat([
    sig,
    makeChunk('IHDR', Buffer.alloc(13)),
    makeChunk('tEXt', textData),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function decryptAes128GcmForTest(body, uaPrivateKey, uaPublicKey, authSecret) {
  const salt = body.subarray(0, 16);
  const rs = body.readUInt32BE(16);
  assert.equal(rs, 4096);
  const idLen = body[20];
  assert.equal(idLen, 65);
  const asPublic = body.subarray(21, 21 + idLen);
  const ciphertext = body.subarray(21 + idLen);
  const enc = ciphertext.subarray(0, ciphertext.length - 16);
  const tag = ciphertext.subarray(ciphertext.length - 16);

  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(uaPrivateKey);
  const ecdhSecret = ecdh.computeSecret(asPublic);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'ascii'), uaPublicKey, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'ascii'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'ascii'), 12));

  const decipher = crypto.createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(tag);
  const padded = Buffer.concat([decipher.update(enc), decipher.final()]);
  assert.equal(padded.at(-1), 0x02);
  return padded.subarray(0, padded.length - 1);
}

async function invokeRouter(core, method, urlPath, bodyObj = undefined) {
  const payload = bodyObj !== undefined ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
  const req = payload ? Readable.from([payload]) : Readable.from([]);
  req.method = method;
  req.url = urlPath;
  req.headers = payload
    ? { 'content-type': 'application/json', 'content-length': String(payload.length) }
    : {};

  let statusCode = 200;
  const headers = {};
  const chunks = [];
  const res = {
    headersSent: false,
    writableEnded: false,
    get statusCode() { return statusCode; },
    set statusCode(v) { statusCode = v; },
    setHeader(k, v) { headers[k.toLowerCase()] = String(v); },
    getHeader(k) { return headers[k.toLowerCase()]; },
    end(data) {
      if (data) chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
      this.headersSent = true;
      this.writableEnded = true;
    },
  };
  await core.handle(req, res);
  const text = Buffer.concat(chunks).toString('utf8');
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: statusCode, headers, text, json };
}

test('RFC 8291 Appendix A exact encryption vector matches byte-for-byte', () => {
  const plaintext = 'When I grow up, I want to be a watermelon';
  const asPrivate = 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw';
  const uaPublic = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
  const authSecret = 'BTBZMqHH6r4Tts7J_aSIgg';
  const salt = 'DGv6ra1nlYgDCS1FRnbzlw';

  const { header, ciphertext } = encryptAes128Gcm({
    payload: plaintext,
    userPublicKey: uaPublic,
    userAuthSecret: authSecret,
    salt,
    senderPrivateKey: asPrivate,
  });

  assert.equal(
    base64UrlEncode(header),
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8',
  );
  assert.equal(
    base64UrlEncode(ciphertext),
    '8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ',
  );
});

test('Web Push random-key round-trip encrypt/decrypt and UTF-8 payload truncation', () => {
  const ua = crypto.createECDH('prime256v1');
  ua.generateKeys();
  const authSecret = crypto.randomBytes(16);
  const sample = JSON.stringify({ title: '星璃', body: '晚安啦，今天别熬夜！' });

  const { body } = encryptAes128Gcm({
    payload: sample,
    userPublicKey: ua.getPublicKey(),
    userAuthSecret: authSecret,
  });
  const decrypted = decryptAes128GcmForTest(body, ua.getPrivateKey(), ua.getPublicKey(), authSecret);
  assert.equal(decrypted.toString('utf8'), sample);

  const huge = serializePushPayload({ title: '测试', body: '你好世界'.repeat(2000) });
  assert.ok(Buffer.byteLength(huge, 'utf8') <= 3550);
  const parsed = JSON.parse(huge);
  assert.ok(parsed.body.endsWith('…'));
});

test('RFC 8292 VAPID ES256 JWT verifies cleanly with public key', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-vapid-'));
  try {
    const store = createStore(tmp);
    const vapid = await ensureVapidKeys(store);
    assert.equal(vapid.publicKey.length, 87);

    const authHeader = createVapidAuthHeader({
      endpoint: 'https://web.push.apple.com/test-sub-1',
      vapid,
      nowSec: 1700000000,
    });
    const m = /^vapid t=([^,]+), k=(.+)$/.exec(authHeader);
    assert.ok(m);
    const [h, p, sig] = m[1].split('.');
    const payload = JSON.parse(base64UrlDecode(p).toString('utf8'));
    assert.equal(payload.aud, 'https://web.push.apple.com');
    assert.equal(payload.exp, 1700043200);
    assert.equal(m[2], vapid.publicKey);

    const pubBytes = base64UrlDecode(vapid.publicKey);
    const pubJwk = {
      kty: 'EC',
      crv: 'P-256',
      x: base64UrlEncode(pubBytes.subarray(1, 33)),
      y: base64UrlEncode(pubBytes.subarray(33, 65)),
    };
    const pubKeyObj = crypto.createPublicKey({ key: pubJwk, format: 'jwk' });
    const ok = crypto.verify(
      'sha256',
      Buffer.from(`${h}.${p}`, 'ascii'),
      { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
      base64UrlDecode(sig),
    );
    assert.equal(ok, true);

    // Reloading from disk returns the exact same keypair
    const reloaded = await ensureVapidKeys(store);
    assert.equal(reloaded.publicKey, vapid.publicKey);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
});

test('SSRF guard blocks HTTP and private push endpoints; proxy matcher honors NO_PROXY', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-ssrf-'));
  try {
    const vapid = await ensureVapidKeys(createStore(tmp));
    const ua = crypto.createECDH('prime256v1');
    ua.generateKeys();
    const keys = {
      p256dh: base64UrlEncode(ua.getPublicKey()),
      auth: base64UrlEncode(crypto.randomBytes(16)),
    };

    for (const endpoint of [
      'http://web.push.apple.com/abc',
      'https://127.0.0.1/push',
      'https://192.168.1.10/push',
      'https://localhost/push',
    ]) {
      const res = await sendWebPush({
        subscription: { endpoint, keys },
        payload: { title: 't', body: 'b' },
        vapid,
        fetcher: async () => { throw new Error('should not call fetcher'); },
      });
      assert.equal(res.ok, false);
    }

    assert.equal(shouldUseProxy(new URL('https://web.push.apple.com/x'), 'http://host.docker.internal:7890', '127.0.0.1,192.168.0.0/16,.ts.net'), true);
    assert.equal(shouldUseProxy(new URL('https://fcm.googleapis.com/x'), 'http://host.docker.internal:7890', '127.0.0.1,192.168.0.0/16,.ts.net'), true);
    assert.equal(shouldUseProxy(new URL('https://power-box.tail93d7fc.ts.net:8000/'), 'http://host.docker.internal:7890', '127.0.0.1,192.168.0.0/16,.ts.net'), false);
    assert.equal(shouldUseProxy(new URL('https://192.168.2.10/'), 'http://host.docker.internal:7890', '127.0.0.1,192.168.0.0/16,.ts.net'), false);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
});

test('PNG chara parser and story text sanitizer strip frontend HTML/MVU tags', () => {
  const png = makePngWithChara({
    spec: 'chara_card_v2',
    data: { name: '星璃', description: '星港领航员', personality: '冷静温柔' },
  });
  const card = parsePngChara(png);
  assert.equal(card.name, '星璃');
  assert.equal(card.description, '星港领航员');

  const cleaned = cleanStoryText('<think>内部思考</think>你好！<game_ui>{"hp":100}</game_ui><UpdateVariable>x=1</UpdateVariable><div>今晚一起看星星？</div>');
  assert.equal(cleaned, '你好！ 今晚一起看星星？');
});

test('Companion push module handles sw.js, subscribe/test/410-prune, reminders, trigger, skip, quiet-hours and dailyMax', async () => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-data-'));
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-st-'));
  let core = null;
  try {
    // Seed mock SillyTavern userDataDir
    await fs.mkdir(path.join(userDataDir, 'characters'), { recursive: true });
    await fs.mkdir(path.join(userDataDir, 'chats', '星璃'), { recursive: true });
    await fs.writeFile(
      path.join(userDataDir, 'characters', '星璃.png'),
      makePngWithChara({
        data: { name: '星璃', description: '星港夜行领航员', personality: '温柔细心', scenario: '空间站夜市' },
      }),
    );
    await fs.writeFile(
      path.join(userDataDir, 'chats', '星璃', '2026-12-26.jsonl'),
      [
        JSON.stringify({ user_name: '阿明', character_name: '星璃' }),
        JSON.stringify({ name: '阿明', is_user: true, mes: '刚才在甲板吹了会儿风。' }),
        JSON.stringify({ name: '星璃', is_user: false, mes: '<think>想着阿明</think>别着凉了呀。<game_ui>{"mood":"warm"}</game_ui>' }),
      ].join('\n'),
    );
    await fs.writeFile(
      path.join(userDataDir, 'settings.json'),
      JSON.stringify({
        oai_settings: { custom_url: 'https://llm.example.test/v1', custom_model: 'group/sillytavern' },
      }),
    );
    await fs.writeFile(
      path.join(userDataDir, 'secrets.json'),
      JSON.stringify({
        api_key_custom: [{ id: '1', active: true, value: 'sk-SUPER-SECRET-SHOULD-NOT-LEAK' }],
      }),
    );

    const ua = crypto.createECDH('prime256v1');
    ua.generateKeys();
    const authSecret = crypto.randomBytes(16);
    const sub1 = {
      endpoint: 'https://web.push.apple.com/device-1',
      keys: { p256dh: base64UrlEncode(ua.getPublicKey()), auth: base64UrlEncode(authSecret) },
    };
    const subGone = {
      endpoint: 'https://web.push.apple.com/device-gone',
      keys: { p256dh: base64UrlEncode(ua.getPublicKey()), auth: base64UrlEncode(authSecret) },
    };

    const pushCalls = [];
    const llmCalls = [];
    let nextLlmReply = '刚泡好热茶\n你要不要过来坐坐？';
    let fakeNow = Date.UTC(2026, 11, 26, 0, 30, 0); // 08:30 Asia/Shanghai

    const mockFetcher = async (url, init) => {
      if (url.startsWith('https://web.push.apple.com/')) {
        pushCalls.push({ url, headers: init.headers, body: init.body });
        if (url.endsWith('/device-gone')) return new Response('Gone', { status: 410 });
        return new Response('', { status: 201 });
      }
      if (url === 'https://llm.example.test/v1/chat/completions') {
        const parsed = JSON.parse(init.body);
        llmCalls.push({ url, headers: init.headers, body: parsed });
        return new Response(JSON.stringify({
          choices: [{ message: { content: nextLlmReply } }],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    core = await createCompanionCore({
      pluginRoot: COMPANION_ROOT,
      dataDir,
      userDataDir,
      now: () => fakeNow,
      fetcher: mockFetcher,
    });

    // 1. sw.js headers
    const swRes = await invokeRouter(core, 'GET', '/push/sw.js');
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers['content-type'], 'application/javascript; charset=utf-8');
    assert.equal(swRes.headers['service-worker-allowed'], '/');
    assert.match(swRes.text, /showNotification/);

    // 2. status leaks no secrets
    const stRes = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stRes.status, 200);
    assert.equal(stRes.json.vapidPublicKey.length, 87);
    assert.equal(stRes.json.llm.configured, true);
    assert.equal(stRes.json.llm.model, 'group/sillytavern');
    assert.equal(stRes.json.characters[0].name, '星璃');
    assert.equal(stRes.text.includes('sk-SUPER-SECRET'), false);
    assert.equal(stRes.text.includes('"d":'), false);

    // 3. subscribe two devices, test push prunes 410 gone device
    const s1 = await invokeRouter(core, 'POST', '/push/subscribe', { subscription: sub1, deviceName: 'iPhone', standalone: true });
    assert.equal(s1.status, 200);
    const s2 = await invokeRouter(core, 'POST', '/push/subscribe', { subscription: subGone, deviceName: 'OldPhone' });
    assert.equal(s2.status, 200);
    assert.equal(s2.json.count, 2);

    const testRes = await invokeRouter(core, 'POST', '/push/test', { title: '测试', body: '你好 PWA' });
    assert.equal(testRes.status, 200);
    assert.equal(testRes.json.sent, 1);
    assert.equal(testRes.json.failed, 1);
    assert.equal(testRes.json.expiredRemoved, 1);

    const decryptedTest = JSON.parse(decryptAes128GcmForTest(pushCalls[0].body, ua.getPrivateKey(), ua.getPublicKey(), authSecret).toString('utf8'));
    assert.equal(decryptedTest.title, '测试');
    assert.equal(decryptedTest.body, '你好 PWA');
    assert.ok(pushCalls[0].headers.Authorization.startsWith('vapid t='));

    // Verify gone device was removed
    const stAfterPrune = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterPrune.json.subscriptions.length, 1);
    assert.equal(stAfterPrune.json.subscriptions[0].deviceName, 'iPhone');

    // 4. heartbeat reminder triggers once idempotently and acks cleanly
    const pushApi = core.shared.getModule('push').api;
    await invokeRouter(core, 'POST', '/push/heartbeat', {
      activeCharacter: '星璃',
      userName: '阿明',
      reminders: [{ id: 'rem-1', title: '喝水啦', text: '别忘了补充水分', at: fakeNow - 1000, from: '星璃' }],
    });
    const tick1 = await pushApi.runTick(fakeNow);
    assert.equal(tick1.remindersSent, 1);
    const tick2 = await pushApi.runTick(fakeNow + 1000);
    assert.equal(tick2.remindersSent, 0);

    const inboxRes = await invokeRouter(core, 'GET', '/push/inbox?status=pending');
    assert.equal(inboxRes.json.items.length, 1);
    assert.equal(inboxRes.json.items[0].kind, 'reminder');
    const ackRes = await invokeRouter(core, 'POST', '/push/inbox/ack', { ids: [inboxRes.json.items[0].id] });
    assert.equal(ackRes.json.acked, 1);
    const inboxAfterAck = await invokeRouter(core, 'GET', '/push/inbox?status=pending');
    assert.equal(inboxAfterAck.json.items.length, 0);

    // 5. trigger proactive message strips <game_ui> and <think> from story context
    const trigRes = await invokeRouter(core, 'POST', '/push/trigger', { character: '星璃', cue: 'manual' });
    assert.equal(trigRes.status, 200);
    assert.equal(trigRes.json.skipped, false);
    assert.deepEqual(trigRes.json.item.lines, ['刚泡好热茶', '你要不要过来坐坐？']);
    assert.equal(trigRes.json.delivery.sent, 1);
    const promptSent = JSON.stringify(llmCalls.at(-1).body.messages);
    assert.equal(promptSent.includes('别着凉了呀'), true);
    assert.equal(promptSent.includes('game_ui'), false);
    assert.equal(promptSent.includes('想着阿明'), false);
    assert.equal(llmCalls.at(-1).headers.Authorization, 'Bearer sk-SUPER-SECRET-SHOULD-NOT-LEAK');

    // 6. quiet hours block proactive tick; morning slot runs outside quiet hours; [SKIP] does not consume dailyMax
    await invokeRouter(core, 'PUT', '/push/config', {
      proactive: { enabled: true, dailyMax: 1, quietStartHour: 1, quietEndHour: 7 },
    });
    const quietTime = Date.UTC(2026, 11, 25, 19, 0, 0); // 03:00 Asia/Shanghai
    const quietTick = await pushApi.runTick(quietTime);
    assert.equal(quietTick.proactiveCue, '');

    nextLlmReply = '[SKIP]';
    const morningTime = Date.UTC(2026, 11, 26, 0, 40, 0); // 08:40 Asia/Shanghai
    const skipTick = await pushApi.runTick(morningTime);
    assert.equal(skipTick.proactiveCue, 'morning');
    const stAfterSkip = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterSkip.json.state.sentCount, 0);

    // Second tick same morning should NOT retry morning slot
    const repeatMorning = await pushApi.runTick(morningTime + 60_000);
    assert.equal(repeatMorning.proactiveCue, '');

    // Night slot fires and consumes dailyMax=1
    nextLlmReply = '早点休息哦';
    const nightTime = Date.UTC(2026, 11, 26, 14, 30, 0); // 22:30 Asia/Shanghai
    const nightTick = await pushApi.runTick(nightTime);
    assert.equal(nightTick.proactiveCue, 'night');
    const stAfterNight = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterNight.json.state.sentCount, 1);
  } finally {
    if (core) await core.dispose().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(userDataDir, { recursive: true, force: true });
  }
});

test('Standalone mode starts cleanly without SillyTavern userDataDir', async () => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-standalone-'));
  const nonexistent = path.join(dataDir, 'does-not-exist');
  let core = null;
  try {
    core = await createCompanionCore({
      pluginRoot: COMPANION_ROOT,
      dataDir,
      userDataDir: nonexistent,
    });
    const health = await invokeRouter(core, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.capabilities.includes('push'), true);
    assert.equal(health.json.capabilities.includes('push.webpush'), true);

    const status = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(status.status, 200);
    assert.equal(status.json.llm.configured, false);
    assert.deepEqual(status.json.characters, []);
  } finally {
    if (core) await core.dispose().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
  }
});

test('Proactive unread circuit breaker (maxUnreadProactive): compat default, threshold trip, zero LLM/log spam, reminder/ack exclusion, and 0=disabled', async () => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-cb-data-'));
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-cb-st-'));
  let core = null;
  try {
    // (5) Pre-seed legacy config on disk WITHOUT maxUnreadProactive to verify backward-compatible default = 2
    const store = createStore(dataDir);
    await store.writeJson('push', 'config', {
      remindersEnabled: true,
      proactive: {
        enabled: true,
        timezone: 'Asia/Shanghai',
        quietStartHour: 1,
        quietEndHour: 7,
        dailyMax: 10,
      },
    });

    await fs.mkdir(path.join(userDataDir, 'characters'), { recursive: true });
    await fs.writeFile(
      path.join(userDataDir, 'characters', '林知夏.png'),
      makePngWithChara({
        data: { name: '林知夏', description: '自由插画设计师', personality: '温和慢热', scenario: '天目里咖啡馆' },
      }),
    );
    await fs.writeFile(
      path.join(userDataDir, 'settings.json'),
      JSON.stringify({
        oai_settings: { custom_url: 'https://llm.example.test/v1', custom_model: 'group/sillytavern' },
      }),
    );
    await fs.writeFile(
      path.join(userDataDir, 'secrets.json'),
      JSON.stringify({ api_key_custom: 'sk-test-cb' }),
    );

    const ua = crypto.createECDH('prime256v1');
    ua.generateKeys();
    const authSecret = crypto.randomBytes(16);
    const sub = {
      endpoint: 'https://web.push.apple.com/device-1',
      keys: { p256dh: base64UrlEncode(ua.getPublicKey()), auth: base64UrlEncode(authSecret) },
    };

    let llmCallCount = 0;
    let fakeNow = Date.UTC(2026, 11, 26, 0, 15, 0); // 2026-12-26 08:15 Asia/Shanghai (morning slot)
    const mockFetcher = async (url) => {
      if (url.startsWith('https://web.push.apple.com/')) {
        return new Response('', { status: 201 });
      }
      if (url === 'https://llm.example.test/v1/chat/completions') {
        llmCallCount++;
        return new Response(JSON.stringify({
          choices: [{ message: { content: `早安问候 #${llmCallCount}` } }],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    core = await createCompanionCore({
      pluginRoot: COMPANION_ROOT,
      dataDir,
      userDataDir,
      now: () => fakeNow,
      fetcher: mockFetcher,
    });
    const pushApi = core.shared.getModule('push').api;

    // Verify legacy config resolved maxUnreadProactive = 2 & partial PUT preserves it & clamps out-of-range
    const stInit = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stInit.json.config.proactive.maxUnreadProactive, 2);
    const clampHigh = await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: 99 } });
    assert.equal(clampHigh.json.config.proactive.maxUnreadProactive, 20);
    const clampLow = await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: -5 } });
    assert.equal(clampLow.json.config.proactive.maxUnreadProactive, 0);
    const resetDefault = await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: 2 } });
    assert.equal(resetDefault.json.config.proactive.maxUnreadProactive, 2);
    const partialPatch = await invokeRouter(core, 'PUT', '/push/config', { proactive: { dailyMax: 8 } });
    assert.equal(partialPatch.json.config.proactive.maxUnreadProactive, 2);

    await invokeRouter(core, 'POST', '/push/subscribe', { subscription: sub, deviceName: 'iPhone PWA', standalone: true });

    // (3) Pending reminders and one-shot schedules do NOT count toward maxUnreadProactive
    await invokeRouter(core, 'POST', '/push/heartbeat', {
      activeCharacter: '林知夏',
      userName: '大帅',
      reminders: [
        { id: 'rem-a', title: '取咖啡豆', text: '下午顺路取', at: fakeNow - 2000, from: '林知夏' },
        { id: 'rem-b', title: '接女儿下课', text: '15:55', at: fakeNow - 1000, from: '林知夏' },
      ],
    });
    await invokeRouter(core, 'POST', '/push/schedule', {
      at: fakeNow - 500,
      character: '林知夏',
      title: '定时提醒',
      body: '稿子发完啦',
    });

    // (1) Tick 1 (Day 1 morning): 2 reminders + 1 schedule become pending first, still pendingProactiveCount = 0 (< 2) -> proactive morning fires!
    const tDay1Morning = await pushApi.runTick(fakeNow);
    assert.equal(tDay1Morning.remindersSent, 2);
    assert.equal(tDay1Morning.schedulesSent, 1);
    assert.equal(tDay1Morning.pendingProactiveCount, 0);
    assert.equal(tDay1Morning.proactiveSkippedReason, '');
    assert.equal(tDay1Morning.proactiveCue, 'morning');
    assert.equal(llmCallCount, 1);

    // Tick 2 (Day 1 night, 22:20 Asia/Shanghai): pendingProactiveCount is 1 (< 2) -> proactive night fires!
    fakeNow = Date.UTC(2026, 11, 26, 14, 20, 0);
    const tDay1Night = await pushApi.runTick(fakeNow);
    assert.equal(tDay1Night.pendingProactiveCount, 1);
    assert.equal(tDay1Night.proactiveSkippedReason, '');
    assert.equal(tDay1Night.proactiveCue, 'night');
    assert.equal(llmCallCount, 2);

    // (2) Tick 3 (Day 2 morning, 08:20 Asia/Shanghai): pendingProactiveCount is now 2 (>= 2) -> circuit breaker trips!
    fakeNow = Date.UTC(2026, 11, 27, 0, 20, 0);
    const stBeforeTrip = await invokeRouter(core, 'GET', '/push/status');
    const logsBeforeTrip = stBeforeTrip.json.logs.length;
    assert.equal(stBeforeTrip.json.state.pendingProactiveCount, 2);
    assert.equal(stBeforeTrip.json.state.pendingInboxCount, 5); // 2 reminders + 1 schedule + 2 proactive

    const tDay2Trip1 = await pushApi.runTick(fakeNow);
    assert.equal(tDay2Trip1.proactiveCue, '');
    assert.equal(tDay2Trip1.proactiveSkippedReason, 'unread_circuit_breaker');
    assert.equal(tDay2Trip1.pendingProactiveCount, 2);
    assert.equal(llmCallCount, 2); // zero upstream LLM call

    // Repeated 60s tick while still unread: zero LLM call and zero log spam
    const tDay2Trip2 = await pushApi.runTick(fakeNow + 60_000);
    assert.equal(tDay2Trip2.proactiveCue, '');
    assert.equal(tDay2Trip2.proactiveSkippedReason, 'unread_circuit_breaker');
    assert.equal(llmCallCount, 2);
    const stAfterTrip = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterTrip.json.logs.length, logsBeforeTrip);

    // (3 cont.) Ack 1 proactive message -> pendingProactiveCount drops to 1 (< 2) -> morning slot unblocks and fires immediately!
    const pendingItems = (await invokeRouter(core, 'GET', '/push/inbox?status=pending')).json.items;
    const firstProactive = pendingItems.find(i => i.kind === 'proactive');
    assert.ok(firstProactive);
    await invokeRouter(core, 'POST', '/push/inbox/ack', { ids: [firstProactive.id] });

    const tDay2Unblocked = await pushApi.runTick(fakeNow + 120_000);
    assert.equal(tDay2Unblocked.pendingProactiveCount, 1);
    assert.equal(tDay2Unblocked.proactiveSkippedReason, '');
    assert.equal(tDay2Unblocked.proactiveCue, 'morning');
    assert.equal(llmCallCount, 3); // now pendingProactiveCount is 2 again

    // (4) Setting maxUnreadProactive = 0 disables circuit breaker even with 2 pending proactive items
    const disableCb = await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: 0 } });
    assert.equal(disableCb.json.config.proactive.maxUnreadProactive, 0);
    // Partial update of another field must keep maxUnreadProactive === 0!
    const keepZero = await invokeRouter(core, 'PUT', '/push/config', { proactive: { dailyMax: 9 } });
    assert.equal(keepZero.json.config.proactive.maxUnreadProactive, 0);

    fakeNow = Date.UTC(2026, 11, 27, 14, 30, 0); // Day 2 night
    const tDay2NightNoCb = await pushApi.runTick(fakeNow);
    assert.equal(tDay2NightNoCb.pendingProactiveCount, 2);
    assert.equal(tDay2NightNoCb.proactiveSkippedReason, '');
    assert.equal(tDay2NightNoCb.proactiveCue, 'night');
    assert.equal(llmCallCount, 4);

    // (6) Re-enable circuit breaker via POST /push/config (POST/PUT parity), verify reminders/schedules/manual trigger still work while circuit-broken
    const postEnableCb = await invokeRouter(core, 'POST', '/push/config', { proactive: { maxUnreadProactive: 2 } });
    assert.equal(postEnableCb.status, 200);
    assert.equal(postEnableCb.json.config.proactive.maxUnreadProactive, 2);

    // Whitespace / array / invalid values in POST/PUT must fall back to current value (2), NOT coerce to 0
    const blankPatch = await invokeRouter(core, 'POST', '/push/config', { proactive: { maxUnreadProactive: '   ' } });
    assert.equal(blankPatch.json.config.proactive.maxUnreadProactive, 2);

    // Non-proactive or already expired/delivered items in inbox must NEVER count toward maxUnreadProactive
    const rawInbox = await store.readJson('push', 'inbox', []);
    rawInbox.push(
      { id: 'exp-1', kind: 'proactive', status: 'expired', body: '旧过期消息' },
      { id: 'del-1', kind: 'proactive', status: 'delivered', body: '已读消息' },
      { id: 'sys-1', kind: 'system', status: 'pending', body: '系统通知' },
    );
    await store.writeJson('push', 'inbox', rawInbox);
    const stCheckCounts = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stCheckCounts.json.state.pendingProactiveCount, 3); // only the 3 pending proactive items

    // Day 3 morning (pendingProactiveCount is 3 >= 2): proactive slot is circuit-broken, BUT due reminder, schedule, and manual trigger ALL succeed
    fakeNow = Date.UTC(2026, 11, 28, 0, 25, 0);
    await invokeRouter(core, 'POST', '/push/heartbeat', {
      activeCharacter: '林知夏',
      userName: '大帅',
      reminders: [{ id: 'rem-day3', title: '早间站会', text: '08:30', at: fakeNow - 500, from: '林知夏' }],
    });
    await invokeRouter(core, 'POST', '/push/schedule', {
      at: fakeNow - 300,
      character: '林知夏',
      title: '交稿提醒',
      body: '初版色卡已导出',
    });

    const tDay3 = await pushApi.runTick(fakeNow);
    assert.equal(tDay3.remindersSent, 1);
    assert.equal(tDay3.schedulesSent, 1);
    assert.equal(tDay3.proactiveCue, '');
    assert.equal(tDay3.proactiveSkippedReason, 'unread_circuit_breaker');
    assert.equal(llmCallCount, 4); // schedule used custom body, proactive skipped -> 0 new LLM calls

    const manualWhileBroken = await invokeRouter(core, 'POST', '/push/trigger', { character: '林知夏', cue: 'manual' });
    assert.equal(manualWhileBroken.status, 200);
    assert.equal(manualWhileBroken.json.skipped, false);
    assert.equal(llmCallCount, 5);
  } finally {
    if (core) await core.dispose().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(userDataDir, { recursive: true, force: true });
  }
});

test('UI readPushDraftFromDom & normalizePushConfig audit: 0=disabled, blank/whitespace fallback, negative/huge clamping, and checkbox serialization', () => {
  const makeFakeRoot = (fields = {}, checkedBoxes = {}, chars = []) => ({
    querySelector(sel) {
      const m = /^\[data-field=([^\]]+)\]$/.exec(sel);
      if (!m) return null;
      const key = m[1];
      if (Object.prototype.hasOwnProperty.call(fields, key)) {
        return { value: fields[key], checked: Boolean(checkedBoxes[key]) };
      }
      if (Object.prototype.hasOwnProperty.call(checkedBoxes, key)) {
        return { value: '', checked: Boolean(checkedBoxes[key]) };
      }
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '[data-push-char]:checked') {
        return chars.map(name => ({ dataset: { pushChar: name } }));
      }
      return [];
    },
  });

  const baseCfg = normalizePushConfig({ proactive: { enabled: true, dailyMax: 5, maxUnreadProactive: 3 } });

  // 1) User explicitly enters "0" -> preserves 0 (disables circuit breaker), NOT fallback
  const draftZero = readPushDraftFromDom(
    makeFakeRoot({ 'push-max-unread': '0', 'push-daily-max': '0' }, { 'push-proactive': true }),
    baseCfg,
  );
  assert.equal(draftZero.proactive.maxUnreadProactive, 0);
  assert.equal(draftZero.proactive.dailyMax, 0);
  const savedZero = normalizePushConfig(draftZero, baseCfg);
  assert.equal(savedZero.proactive.maxUnreadProactive, 0);
  assert.equal(savedZero.proactive.dailyMax, 0);

  // 2) User clears input ("" or "   ") -> falls back to current config value (3), NOT Number("") === 0!
  const draftEmpty = readPushDraftFromDom(
    makeFakeRoot({ 'push-max-unread': '', 'push-daily-max': '   ', 'push-idle-hours': '' }),
    baseCfg,
  );
  assert.equal(draftEmpty.proactive.maxUnreadProactive, 3);
  assert.equal(draftEmpty.proactive.dailyMax, 5);
  assert.equal(draftEmpty.proactive.idle.hours, 6);

  // 3) Negative, float, and huge numbers clamp cleanly to [0..20] integers
  const draftOut = readPushDraftFromDom(
    makeFakeRoot({ 'push-max-unread': '-7', 'push-daily-max': '999', 'push-quiet-start': '25', 'push-quiet-end': '-2' }),
    baseCfg,
  );
  assert.equal(draftOut.proactive.maxUnreadProactive, 0);
  assert.equal(draftOut.proactive.dailyMax, 20);
  assert.equal(draftOut.proactive.quietStartHour, 23);
  assert.equal(draftOut.proactive.quietEndHour, 0);

  // 4) normalizePushConfig ignores non-numeric garbage (arrays, booleans, whitespace, NaN) without losing existing 0 or non-zero setting
  assert.equal(normalizePushConfig({ proactive: { maxUnreadProactive: [] } }, baseCfg).proactive.maxUnreadProactive, 3);
  assert.equal(normalizePushConfig({ proactive: { maxUnreadProactive: false } }, baseCfg).proactive.maxUnreadProactive, 3);
  assert.equal(normalizePushConfig({ proactive: { maxUnreadProactive: 'abc' } }, savedZero).proactive.maxUnreadProactive, 0);
});

test('Proactive idle exponential backoff (backoffEnabled / maxHours): legacy defaults, doubling across midnight, heartbeat/ack reset, breaker/error safety, and fixed mode', async () => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-backoff-'));
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-backoff-st-'));
  let core = null;
  let shouldFailLlm = false;
  let llmCalls = 0;

  // Base day 1 at 10:00 Asia/Shanghai (UTC 02:00)
  const day1_10 = Date.UTC(2026, 11, 20, 2, 0, 0);
  let fakeNow = day1_10;

  try {
    await fs.mkdir(path.join(userDataDir, 'characters'), { recursive: true });
    await fs.writeFile(
      path.join(userDataDir, 'characters', '林知夏.png'),
      makePngWithChara({
        data: { name: '林知夏', description: '自由插画设计师', personality: '温和慢热', scenario: '天目里咖啡馆' },
      }),
    );
    await fs.writeFile(path.join(userDataDir, 'settings.json'), JSON.stringify({
      oai_settings: { custom_url: 'https://llm.example.test/v1', custom_model: 'test-model' },
    }));
    await fs.writeFile(path.join(userDataDir, 'secrets.json'), JSON.stringify({
      api_key_custom: [{ active: true, value: 'k-test' }],
    }));
    const store = createStore(dataDir);
    // Legacy config WITHOUT backoffEnabled or maxHours
    await store.writeJson('push', 'config', {
      remindersEnabled: true,
      proactive: {
        enabled: true,
        timezone: 'Asia/Shanghai',
        quietStartHour: 1,
        quietEndHour: 7,
        dailyMax: 10,
        maxUnreadProactive: 0,
        morning: { enabled: false },
        night: { enabled: false },
        idle: { enabled: true, hours: 6, startHour: 9, endHour: 22 },
        allowSkip: true,
        characters: ['林知夏'],
      },
    });

    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    const sub = {
      endpoint: 'https://web.push.apple.com/backoff-test',
      keys: {
        p256dh: ecdh.getPublicKey(null, 'uncompressed').toString('base64url'),
        auth: crypto.randomBytes(16).toString('base64url'),
      },
    };

    core = await createCompanionCore({
      pluginRoot: COMPANION_ROOT,
      dataDir,
      userDataDir,
      now: () => fakeNow,
      fetcher: async (url) => {
        if (String(url).startsWith('https://web.push.apple.com')) {
          return new Response('', { status: 201 });
        }
        if (String(url).includes('/chat/completions')) {
          llmCalls++;
          if (shouldFailLlm) return new Response('boom', { status: 500 });
          return new Response(JSON.stringify({ choices: [{ message: { content: '忙完啦？' } }] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });
    const pushApi = core.shared.getModule('push').api;

    // 1) Legacy defaults normalized to backoffEnabled=true, maxHours=24
    const st0 = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(st0.json.config.proactive.idle.backoffEnabled, true);
    assert.equal(st0.json.config.proactive.idle.maxHours, 24);
    assert.equal(st0.json.state.idleBackoffLevel, 0);
    assert.equal(st0.json.state.effectiveIdleHours, 6);

    await invokeRouter(core, 'POST', '/push/subscribe', { subscription: sub, deviceName: 'iPhone', standalone: true });
    await invokeRouter(core, 'POST', '/push/heartbeat', { activeCharacter: '林知夏' });

    // Day 1 16:30 (+6.5h >= 6h) -> idle fires! backoffLevel 0 -> 1 (next 12h)
    fakeNow = day1_10 + 6.5 * 3600_000;
    const t1 = await pushApi.runTick(fakeNow);
    assert.equal(t1.proactiveCue, 'idle');
    assert.equal(t1.idleBackoffLevel, 1);
    assert.equal(t1.effectiveIdleHours, 12);
    assert.equal(llmCalls, 1);

    // Midnight rollover to Day 2 03:00 -> /push/status preserves backoffLevel=1
    fakeNow = Date.UTC(2026, 11, 20, 19, 0, 0);
    const stMidnight = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stMidnight.json.state.idleBackoffLevel, 1);
    assert.equal(stMidnight.json.state.effectiveIdleHours, 12);

    // Day 2 10:00 LLM error -> must NOT bump level!
    fakeNow = Date.UTC(2026, 11, 21, 2, 0, 0);
    shouldFailLlm = true;
    const tErr = await pushApi.runTick(fakeNow);
    assert.equal(tErr.proactiveCue, 'idle');
    assert.equal(tErr.idleBackoffLevel, 1);
    shouldFailLlm = false;

    // Day 3 10:00 unread circuit breaker -> must NOT bump backoff level
    await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: 1 } });
    fakeNow = Date.UTC(2026, 11, 22, 2, 0, 0);
    const tCb = await pushApi.runTick(fakeNow);
    assert.equal(tCb.proactiveSkippedReason, 'unread_circuit_breaker');
    assert.equal(tCb.idleBackoffLevel, 1);

    // Disable unread CB and trigger Day 3 10:00 -> succeeds, bumps level 1 -> 2 (effectiveIdleHours = 24)
    await invokeRouter(core, 'PUT', '/push/config', { proactive: { maxUnreadProactive: 0 } });
    const t2 = await pushApi.runTick(fakeNow);
    assert.equal(t2.proactiveCue, 'idle');
    assert.equal(t2.idleBackoffLevel, 2);
    assert.equal(t2.effectiveIdleHours, 24);

    // Day 4 09:00 (+23h since Day 3 10:00 < 24h) -> must stay quiet!
    fakeNow = Date.UTC(2026, 11, 23, 1, 0, 0);
    const tQuiet = await pushApi.runTick(fakeNow);
    assert.equal(tQuiet.proactiveCue, '');

    // Day 4 11:00 (+25h >= 24h) -> fires & caps at maxHours=24
    fakeNow = Date.UTC(2026, 11, 23, 3, 0, 0);
    const t3 = await pushApi.runTick(fakeNow);
    assert.equal(t3.proactiveCue, 'idle');
    assert.equal(t3.idleBackoffLevel, 3);
    assert.equal(t3.effectiveIdleHours, 24);

    // /inbox/ack resets idleBackoffLevel to 0
    const pending = (await invokeRouter(core, 'GET', '/push/inbox?status=pending')).json.items;
    assert.ok(pending.length > 0);
    await invokeRouter(core, 'POST', '/push/inbox/ack', { ids: [pending[0].id] });
    const stAck = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAck.json.state.idleBackoffLevel, 0);
    assert.equal(stAck.json.state.effectiveIdleHours, 6);

    // backoffEnabled=false keeps fixed 6h interval AND does NOT bump idleBackoffLevel
    await invokeRouter(core, 'PUT', '/push/config', { proactive: { idle: { backoffEnabled: false } } });
    fakeNow = Date.UTC(2026, 11, 24, 2, 0, 0);
    const tFixed = await pushApi.runTick(fakeNow);
    assert.equal(tFixed.proactiveCue, 'idle');
    assert.equal(tFixed.effectiveIdleHours, 6);
    assert.equal(tFixed.idleBackoffLevel, 0);

    // Reminder-only /inbox/ack must NOT reset backoff level
    await invokeRouter(core, 'PUT', '/push/config', { proactive: { idle: { backoffEnabled: true } } });
    fakeNow = Date.UTC(2026, 11, 25, 2, 0, 0);
    const tBump = await pushApi.runTick(fakeNow);
    assert.equal(tBump.idleBackoffLevel, 1);
    await invokeRouter(core, 'POST', '/push/heartbeat', {
      activeCharacter: '林知夏',
      reminders: [{ id: 'rem-only', title: '喝水', text: '提醒', at: fakeNow - 1000, from: '林知夏' }],
    });
    // Re-bump after heartbeat reset
    fakeNow = Date.UTC(2026, 11, 26, 2, 0, 0);
    const tBump2 = await pushApi.runTick(fakeNow);
    assert.equal(tBump2.idleBackoffLevel, 1);
    // Add a pending reminder directly and ack ONLY the reminder -> backoff stays 1
    const inboxNow = await store.readJson('push', 'inbox', []);
    inboxNow.push({ id: 'rem-direct-1', kind: 'reminder', status: 'pending', body: '备忘' });
    await store.writeJson('push', 'inbox', inboxNow);
    await invokeRouter(core, 'POST', '/push/inbox/ack', { ids: ['rem-direct-1'] });
    const stAfterRemAck = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterRemAck.json.state.idleBackoffLevel, 1);

    // /heartbeat resets backoffLevel back to 0
    await invokeRouter(core, 'POST', '/push/heartbeat', { activeCharacter: '林知夏' });
    const stAfterHb = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfterHb.json.state.idleBackoffLevel, 0);
  } finally {
    if (core) await core.dispose().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(userDataDir, { recursive: true, force: true });
  }
});

test('UI readPushDraftFromDom preserves idle backoffEnabled & maxHours fields', () => {
  const fields = new Map([
    ['[data-field=push-idle-backoff]', { checked: false }],
    ['[data-field=push-idle-max-hours]', { value: '36' }],
  ]);
  const fakeRoot = {
    querySelector: (sel) => fields.get(sel) || null,
    querySelectorAll: () => [],
  };
  const draft = readPushDraftFromDom(fakeRoot, { proactive: { idle: { hours: 6, backoffEnabled: true, maxHours: 24 } } });
  assert.equal(draft.proactive.idle.backoffEnabled, false);
  assert.equal(draft.proactive.idle.maxHours, 36);

  // Blank maxHours falls back to current config (never coerces to 0!)
  fields.set('[data-field=push-idle-max-hours]', { value: '   ' });
  const draftBlank = readPushDraftFromDom(fakeRoot, { proactive: { idle: { hours: 6, backoffEnabled: true, maxHours: 24 } } });
  assert.equal(draftBlank.proactive.idle.maxHours, 24);
});

test('Concurrent /push/heartbeat during in-flight idle runTick is not lost-updated', async () => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-race-'));
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'stip-push-race-st-'));
  let core = null;
  let resolveLlm;
  let notifyLlmStarted;
  const llmStarted = new Promise(resolve => { notifyLlmStarted = resolve; });
  const llmGate = new Promise(resolve => { resolveLlm = resolve; });
  const t0 = Date.UTC(2026, 11, 20, 2, 0, 0); // Day 1 10:00 Asia/Shanghai
  let fakeNow = t0;

  try {
    await fs.mkdir(path.join(userDataDir, 'characters'), { recursive: true });
    await fs.writeFile(
      path.join(userDataDir, 'characters', '林知夏.png'),
      makePngWithChara({ data: { name: '林知夏', description: '设计师' } }),
    );
    await fs.writeFile(path.join(userDataDir, 'settings.json'), JSON.stringify({
      oai_settings: { custom_url: 'https://llm.example.test/v1', custom_model: 'test-model' },
    }));
    await fs.writeFile(path.join(userDataDir, 'secrets.json'), JSON.stringify({
      api_key_custom: [{ active: true, value: 'k-race' }],
    }));
    const store = createStore(dataDir);
    await store.writeJson('push', 'config', {
      remindersEnabled: true,
      proactive: {
        enabled: true,
        timezone: 'Asia/Shanghai',
        quietStartHour: 1,
        quietEndHour: 7,
        dailyMax: 10,
        maxUnreadProactive: 0,
        morning: { enabled: false },
        night: { enabled: false },
        idle: { enabled: true, hours: 6, backoffEnabled: true, maxHours: 24, startHour: 9, endHour: 22 },
        allowSkip: true,
        characters: ['林知夏'],
      },
    });

    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    const sub = {
      endpoint: 'https://web.push.apple.com/race-test',
      keys: {
        p256dh: ecdh.getPublicKey(null, 'uncompressed').toString('base64url'),
        auth: crypto.randomBytes(16).toString('base64url'),
      },
    };

    core = await createCompanionCore({
      pluginRoot: COMPANION_ROOT,
      dataDir,
      userDataDir,
      now: () => fakeNow,
      fetcher: async (url) => {
        if (String(url).startsWith('https://web.push.apple.com')) {
          return new Response('', { status: 201 });
        }
        if (String(url).includes('/chat/completions')) {
          notifyLlmStarted();
          await llmGate;
          return new Response(JSON.stringify({ choices: [{ message: { content: '在忙吗？' } }] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });
    const pushApi = core.shared.getModule('push').api;
    await invokeRouter(core, 'POST', '/push/subscribe', { subscription: sub, deviceName: 'iPhone', standalone: true });
    await invokeRouter(core, 'POST', '/push/heartbeat', { activeCharacter: '林知夏' });

    // Start in-flight idle tick at +7h
    fakeNow = t0 + 7 * 3600_000;
    const tickPromise = pushApi.runTick(fakeNow);
    await llmStarted;

    // While runTick awaits LLM, user opens app and sends heartbeat at +7h + 5s!
    fakeNow = t0 + 7 * 3600_000 + 5_000;
    const hbTime = fakeNow;
    await invokeRouter(core, 'POST', '/push/heartbeat', { activeCharacter: '苏晚' });

    // Now let LLM finish
    resolveLlm();
    const tickRes = await tickPromise;
    assert.equal(tickRes.proactiveCue, 'idle');
    assert.equal(tickRes.idleBackoffLevel, 0);

    const stAfter = await invokeRouter(core, 'GET', '/push/status');
    assert.equal(stAfter.json.state.lastSeenAt, hbTime);
    assert.equal(stAfter.json.state.activeCharacter, '苏晚');
    assert.equal(stAfter.json.state.idleBackoffLevel, 0);
  } finally {
    if (core) await core.dispose().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(userDataDir, { recursive: true, force: true });
  }
});
