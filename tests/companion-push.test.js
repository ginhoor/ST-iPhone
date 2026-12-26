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
