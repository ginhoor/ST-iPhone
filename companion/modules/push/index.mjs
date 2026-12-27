// Web Push (RFC 8291/8292) & 24/7 background proactive notification module for ST-iPhonie Companion.
// Zero external npm dependencies; strictly keeps secrets server-side and writes new messages only to `push/inbox`
// (frontend delivers them into IndexedDB via `backend.chats.append(..., { receipt: 'push:' + item.id })`).
import crypto from 'node:crypto';
import { createHttpError } from '../../lib/router.mjs';
import { assertPublicUrl } from '../../lib/http.mjs';
import { ensureVapidKeys, sendWebPush } from './webpush.mjs';
import { buildServiceWorkerScript, SW_VERSION } from './sw-script.mjs';
import {
  generateProactiveMessage,
  listCharacters,
  publicLlmView,
  readLlmConfig,
  readRecentContext,
  readSyncedNotes,
  resolveUserDataDir,
} from './tavern-context.mjs';

const SW_ROUTE_PATH = '/api/plugins/st-iphonie-companion/push/sw.js';
const MAX_LOGS = 40;
const MAX_INBOX = 200;
const MAX_NOTIFIED_REMINDERS = 500;
const MAX_SCHEDULES = 100;
const LATE_REMINDER_MS = 12 * 3600_000;

export function defaultPushConfig() {
  return {
    remindersEnabled: true,
    proactive: {
      enabled: false,
      timezone: 'Asia/Shanghai',
      quietStartHour: 1,
      quietEndHour: 7,
      dailyMax: 3,
      maxUnreadProactive: 2,
      morning: { enabled: true, startHour: 7, endHour: 10 },
      night: { enabled: true, startHour: 22, endHour: 24 },
      idle: { enabled: true, hours: 6, backoffEnabled: true, maxHours: 24, startHour: 9, endHour: 22 },
      allowSkip: true,
      characters: [],
    },
  };
}

function clampHour(v, fallback, max = 24) {
  if (v === undefined || v === null || typeof v === 'boolean') return fallback;
  if (typeof v !== 'number' && typeof v !== 'string') return fallback;
  if (typeof v === 'string' && v.trim() === '') return fallback;
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0, Math.min(max, n));
}

function clampBoundedInt(v, fallback, min = 0, max = 20) {
  if (v === undefined || v === null || typeof v === 'boolean') return fallback;
  if (typeof v !== 'number' && typeof v !== 'string') return fallback;
  if (typeof v === 'string' && v.trim() === '') return fallback;
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

export function computeEffectiveIdleHours(idleCfg, backoffLevel = 0) {
  const baseHours = Math.max(1, Math.min(72, Number(idleCfg?.hours) || 6));
  if (idleCfg?.backoffEnabled === false) return baseHours;
  const maxHours = Math.max(baseHours, Math.min(168, Number(idleCfg?.maxHours) || 24));
  const lvl = Math.max(0, Math.min(5, Math.round(Number(backoffLevel) || 0)));
  return Math.min(maxHours, baseHours * Math.pow(2, lvl));
}

function countPendingProactive(inbox) {
  if (!Array.isArray(inbox)) return 0;
  let count = 0;
  for (const item of inbox) {
    if (item && item.status === 'pending' && item.kind === 'proactive') count++;
  }
  return count;
}

function validTimezone(tz) {
  const clean = String(tz || 'Asia/Shanghai').trim() || 'Asia/Shanghai';
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: clean }).format(new Date());
    return clean;
  } catch {
    return 'Asia/Shanghai';
  }
}

export function normalizePushConfig(raw, current = defaultPushConfig()) {
  const base = current && typeof current === 'object' ? current : defaultPushConfig();
  const p = raw?.proactive && typeof raw.proactive === 'object' ? raw.proactive : {};
  const bp = base.proactive || defaultPushConfig().proactive;
  const baseMaxUnread = clampBoundedInt(bp.maxUnreadProactive, 2, 0, 20);
  const characters = Array.isArray(p.characters)
    ? [...new Set(p.characters.map(c => String(c || '').trim().slice(0, 60)).filter(Boolean))].slice(0, 20)
    : (Array.isArray(bp.characters) ? bp.characters : []);
  return {
    remindersEnabled: raw?.remindersEnabled !== undefined ? Boolean(raw.remindersEnabled) : base.remindersEnabled !== false,
    ...(raw?.llmUrl ? { llmUrl: String(raw.llmUrl).trim().slice(0, 200) } : (base.llmUrl ? { llmUrl: base.llmUrl } : {})),
    ...(raw?.llmModel ? { llmModel: String(raw.llmModel).trim().slice(0, 120) } : (base.llmModel ? { llmModel: base.llmModel } : {})),
    proactive: {
      enabled: p.enabled !== undefined ? Boolean(p.enabled) : Boolean(bp.enabled),
      timezone: p.timezone !== undefined ? validTimezone(p.timezone) : validTimezone(bp.timezone),
      quietStartHour: clampHour(p.quietStartHour ?? bp.quietStartHour, 1, 23),
      quietEndHour: clampHour(p.quietEndHour ?? bp.quietEndHour, 7, 23),
      dailyMax: clampBoundedInt(p.dailyMax, clampBoundedInt(bp.dailyMax, 3, 0, 20), 0, 20),
      maxUnreadProactive: clampBoundedInt(p.maxUnreadProactive, baseMaxUnread, 0, 20),
      morning: {
        enabled: p.morning?.enabled !== undefined ? Boolean(p.morning.enabled) : bp.morning?.enabled !== false,
        startHour: clampHour(p.morning?.startHour ?? bp.morning?.startHour, 7, 23),
        endHour: clampHour(p.morning?.endHour ?? bp.morning?.endHour, 10, 24),
      },
      night: {
        enabled: p.night?.enabled !== undefined ? Boolean(p.night.enabled) : bp.night?.enabled !== false,
        startHour: clampHour(p.night?.startHour ?? bp.night?.startHour, 22, 23),
        endHour: clampHour(p.night?.endHour ?? bp.night?.endHour, 24, 24),
      },
      idle: (() => {
        const bi = bp.idle || {};
        const pi = p.idle || {};
        const hours = clampBoundedInt(pi.hours, clampBoundedInt(bi.hours, 6, 1, 72), 1, 72);
        const rawMax = clampBoundedInt(pi.maxHours, clampBoundedInt(bi.maxHours, 24, 1, 168), 1, 168);
        return {
          enabled: pi.enabled !== undefined ? Boolean(pi.enabled) : bi.enabled !== false,
          hours,
          backoffEnabled: pi.backoffEnabled !== undefined ? Boolean(pi.backoffEnabled) : bi.backoffEnabled !== false,
          maxHours: Math.max(hours, rawMax),
          startHour: clampHour(pi.startHour ?? bi.startHour, 9, 23),
          endHour: clampHour(pi.endHour ?? bi.endHour, 22, 24),
        };
      })(),
      allowSkip: p.allowSkip !== undefined ? Boolean(p.allowSkip) : bp.allowSkip !== false,
      characters,
    },
  };
}

function localClockParts(ts, timeZone) {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: validTimezone(timeZone),
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  const map = {};
  for (const part of fmt.formatToParts(new Date(ts))) {
    map[part.type] = part.value;
  }
  const rawHour = Number(map.hour);
  const hour = rawHour === 24 ? 0 : rawHour;
  return {
    day: `${map.year}-${map.month}-${map.day}`,
    hour,
    minute: Number(map.minute) || 0,
    nowText: `${map.year}-${map.month}-${map.day} ${String(hour).padStart(2, '0')}:${map.minute}`,
  };
}

function inHourRange(hour, start, end) {
  if (start === end) return false;
  if (start < end) return hour >= start && hour < end;
  return hour >= start || hour < end;
}

function endpointHost(endpoint) {
  try { return new URL(String(endpoint || '')).host; } catch { return ''; }
}

function subscriptionId(endpoint) {
  return crypto.createHash('sha256').update(String(endpoint || '')).digest('hex').slice(0, 16);
}

function sanitizeSub(sub) {
  return {
    id: sub.id,
    deviceName: sub.deviceName || '未命名设备',
    endpointHost: endpointHost(sub.endpoint),
    standalone: Boolean(sub.standalone),
    createdAt: sub.createdAt || 0,
    lastSuccessAt: sub.lastSuccessAt || 0,
    lastError: sub.lastError || '',
    lastErrorAt: sub.lastErrorAt || 0,
  };
}

function makeInboxId(nowMs) {
  return `p-${nowMs.toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
}

export async function registerPushModule(router, ctx) {
  const userDataDir = resolveUserDataDir(ctx.pluginRoot, ctx.userDataDir || null);
  const nowFn = typeof ctx.now === 'function' ? ctx.now : () => Date.now();
  const injectedFetcher = ctx.fetcher && ctx.fetcher !== globalThis.fetch ? ctx.fetcher : null;
  const webPushFetcher = injectedFetcher || null;
  const llmFetcher = injectedFetcher || globalThis.fetch;

  let vapid = null;
  let vapidError = '';
  try {
    vapid = await ensureVapidKeys(ctx.store);
  } catch (err) {
    vapidError = String(err?.message || '无法初始化 VAPID 密钥');
  }

  async function ensureVapid() {
    if (vapid) return vapid;
    vapid = await ensureVapidKeys(ctx.store);
    vapidError = '';
    return vapid;
  }

  const readConfig = async () => normalizePushConfig(await ctx.store.readJson('push', 'config', defaultPushConfig()), defaultPushConfig());
  const readSubs = async () => {
    const saved = await ctx.store.readJson('push', 'subscriptions', []);
    return Array.isArray(saved) ? saved : [];
  };
  const writeSubs = list => ctx.store.writeJson('push', 'subscriptions', list);
  const readState = async (day = '') => {
    const saved = await ctx.store.readJson('push', 'state', {});
    const state = saved && typeof saved === 'object' ? saved : {};
    const out = {
      day: String(state.day || day || ''),
      sentCount: Number(state.sentCount) || 0,
      attemptedSlots: Array.isArray(state.attemptedSlots) ? state.attemptedSlots : [],
      lastSeenAt: Number(state.lastSeenAt) || 0,
      idleBackoffLevel: clampBoundedInt(state.idleBackoffLevel, 0, 0, 5),
      lastIdleSentAt: Number(state.lastIdleSentAt) || 0,
      activeCharacter: String(state.activeCharacter || ''),
      activeCardKey: String(state.activeCardKey || ''),
      userName: String(state.userName || '你'),
      notifiedReminderIds: Array.isArray(state.notifiedReminderIds) ? state.notifiedReminderIds : [],
    };
    if (day && out.day !== day) {
      out.day = day;
      out.sentCount = 0;
      out.attemptedSlots = [];
      // Preserve idleBackoffLevel and lastIdleSentAt across midnight rollover!
    }
    return out;
  };
  let stateLock = Promise.resolve();
  function withStateLock(fn) {
    const next = stateLock.then(fn, fn);
    stateLock = next.catch(() => {});
    return next;
  }

  const writeState = state => ctx.store.writeJson('push', 'state', {
    ...state,
    notifiedReminderIds: (state.notifiedReminderIds || []).slice(-MAX_NOTIFIED_REMINDERS),
    attemptedSlots: (state.attemptedSlots || []).slice(-20),
  });
  const readInbox = async () => {
    const saved = await ctx.store.readJson('push', 'inbox', []);
    return Array.isArray(saved) ? saved : [];
  };
  const appendInbox = async item => {
    const list = await readInbox();
    list.push(item);
    await ctx.store.writeJson('push', 'inbox', list.slice(-MAX_INBOX));
    return item;
  };
  const readLogs = async () => {
    const saved = await ctx.store.readJson('push', 'logs', []);
    return Array.isArray(saved) ? saved : [];
  };
  const appendLog = async entry => {
    const list = await readLogs();
    list.unshift({ at: nowFn(), ...entry });
    await ctx.store.writeJson('push', 'logs', list.slice(0, MAX_LOGS));
  };
  const readSchedules = async () => {
    const saved = await ctx.store.readJson('push', 'schedules', []);
    return Array.isArray(saved) ? saved : [];
  };
  const writeSchedules = list => ctx.store.writeJson('push', 'schedules', list.slice(-MAX_SCHEDULES));
  const readReminders = async () => {
    const saved = await ctx.store.readJson('push', 'reminders', []);
    return Array.isArray(saved) ? saved : [];
  };

  async function sendToAll(payload, { subscriptionId: onlyId = '', ttl = 86400, urgency = 'normal', topic = '' } = {}) {
    const keys = await ensureVapid();
    const subs = await readSubs();
    const targets = onlyId ? subs.filter(s => s.id === onlyId) : subs;
    const now = nowFn();
    const results = [];
    const goneIds = new Set();
    let sent = 0;
    let failed = 0;

    for (const sub of targets) {
      const outcome = await sendWebPush({
        subscription: { endpoint: sub.endpoint, keys: sub.keys },
        payload,
        vapid: keys,
        ttl,
        urgency,
        topic,
        fetcher: webPushFetcher,
      });
      if (outcome.ok) {
        sent++;
        sub.lastSuccessAt = now;
        sub.lastError = '';
        sub.lastErrorAt = 0;
      } else {
        failed++;
        sub.lastError = outcome.error;
        sub.lastErrorAt = now;
        if (outcome.gone) goneIds.add(sub.id);
      }
      results.push({
        id: sub.id,
        deviceName: sub.deviceName || '未命名设备',
        endpointHost: endpointHost(sub.endpoint),
        ...outcome,
      });
    }

    const nextSubs = goneIds.size ? subs.filter(s => !goneIds.has(s.id)) : subs;
    if (targets.length) await writeSubs(nextSubs);

    ctx.events.emit('push.notification', {
      title: payload?.title || 'ST-iPhonie',
      body: payload?.body || '',
      data: payload?.data || {},
      sent,
      failed,
    });

    await appendLog({
      kind: String(payload?.data?.kind || 'push'),
      character: String(payload?.data?.character || ''),
      title: String(payload?.title || '').slice(0, 80),
      body: String(payload?.body || '').slice(0, 140),
      sent,
      failed,
      expiredRemoved: goneIds.size,
      status: sent > 0 ? 'sent' : (targets.length ? 'failed' : 'no-subscribers'),
      error: results.find(r => !r.ok)?.error || '',
    });

    return { sent, failed, expiredRemoved: goneIds.size, results };
  }

  async function pickTargetCharacter(requestedName, config, state) {
    const chars = await listCharacters(userDataDir);
    if (requestedName) {
      return chars.find(c => c.name === requestedName) || {
        name: requestedName,
        file: '',
        avatarUrl: '',
        description: '',
        personality: '',
        scenario: '',
        firstMes: '',
        lastChatAt: 0,
      };
    }
    const allowed = Array.isArray(config?.proactive?.characters) && config.proactive.characters.length
      ? chars.filter(c => config.proactive.characters.includes(c.name))
      : chars;
    if (state.activeCharacter) {
      const activeMatch = allowed.find(c => c.name === state.activeCharacter);
      if (activeMatch) return activeMatch;
    }
    return allowed[0] || chars[0] || null;
  }

  async function dispatchProactive({ characterName = '', cue = 'manual', customText = '', customHint = '', countAsDaily = false, stateRef = null } = {}) {
    const now = nowFn();
    const config = await readConfig();
    const clock = localClockParts(now, config.proactive.timezone);
    const state = stateRef || await readState(clock.day);
    const character = await pickTargetCharacter(characterName, config, state);
    if (!character) {
      throw createHttpError(400, '没有找到可用的角色卡，请先在酒馆导入角色或手动指定角色名');
    }

    let lines = [];
    let skipped = false;
    const cleanCustom = String(customText || '').trim();
    if (cleanCustom) {
      lines = cleanCustom.split(/\r?\n+/).map(x => x.trim()).filter(Boolean).slice(0, 2);
    } else {
      const llm = await readLlmConfig(userDataDir, config);
      if (!llm.configured) {
        throw createHttpError(400, '尚未配置可用的对话模型（请在酒馆 OAI Custom API 配置网关与模型）');
      }
      const recent = await readRecentContext(userDataDir, character.name);
      const generated = await generateProactiveMessage({
        llm,
        character,
        userName: state.userName || '你',
        recentStory: recent.recentStory,
        recentPhone: recent.recentPhone,
        cue,
        allowSkip: cue === 'manual' ? false : config.proactive.allowSkip,
        customHint,
        nowText: clock.nowText,
        fetcher: llmFetcher,
      });
      skipped = generated.skipped;
      lines = generated.lines;
    }

    if (skipped || !lines.length) {
      await appendLog({
        kind: cue,
        character: character.name,
        title: character.name,
        body: '（模型判断当前不适合打扰，已跳过）',
        sent: 0,
        failed: 0,
        expiredRemoved: 0,
        status: 'skipped',
        error: '',
      });
      return { ok: true, skipped: true, character: character.name, item: null, delivery: null };
    }

    const body = lines.join('\n').slice(0, 240);
    const item = {
      id: makeInboxId(now),
      kind: cue === 'schedule' ? 'schedule' : 'proactive',
      cue,
      character: character.name,
      title: character.name,
      body,
      lines,
      createdAt: now,
      status: 'pending',
    };
    await appendInbox(item);

    const delivery = await sendToAll({
      title: character.name,
      body,
      icon: character.avatarUrl || '/img/apple-icon-192x192.png',
      data: {
        id: item.id,
        kind: item.kind,
        character: character.name,
        url: `/?stip_push=${encodeURIComponent(item.id)}`,
      },
    }, { topic: `char-${cue}` });

    if (countAsDaily) {
      await withStateLock(async () => {
        const fresh = await readState(clock.day);
        fresh.sentCount = (fresh.sentCount || 0) + 1;
        await writeState(fresh);
        if (stateRef) stateRef.sentCount = fresh.sentCount;
      });
    }

    return { ok: true, skipped: false, character: character.name, item, delivery };
  }

  let ticking = false;
  async function runTick(nowOverride = null) {
    if (ticking) return { busy: true };
    ticking = true;
    const summary = {
      remindersSent: 0,
      schedulesSent: 0,
      proactiveCue: '',
      proactiveSkippedReason: '',
      pendingProactiveCount: 0,
      idleBackoffLevel: 0,
      effectiveIdleHours: 0,
    };
    try {
      const now = nowOverride !== null ? Number(nowOverride) : nowFn();
      const config = await readConfig();
      const clock = localClockParts(now, config.proactive.timezone);
      const state = await readState(clock.day);
      const subs = await readSubs();
      let stateDirty = false;
      summary.idleBackoffLevel = state.idleBackoffLevel;
      summary.effectiveIdleHours = computeEffectiveIdleHours(config.proactive.idle, state.idleBackoffLevel);

      // 1. Reminders (heartbeat-synced + st-iphonie-notes.json)
      if (config.remindersEnabled && subs.length > 0) {
        const [hbReminders, fileNotes] = await Promise.all([
          readReminders(),
          readSyncedNotes(userDataDir),
        ]);
        const merged = new Map();
        for (const r of [...fileNotes, ...hbReminders]) {
          if (!r?.id || !Number.isFinite(Number(r.at))) continue;
          merged.set(String(r.id), r);
        }
        const notified = new Set(state.notifiedReminderIds || []);
        for (const r of merged.values()) {
          const id = String(r.id);
          const at = Number(r.at);
          if (notified.has(id) || at > now) continue;
          notified.add(id);
          state.notifiedReminderIds = [...notified];
          stateDirty = true;
          if (now - at > LATE_REMINDER_MS) continue;
          const who = String(r.from || '').trim();
          const title = who ? `${who}提醒你` : '备忘录提醒';
          const body = String(r.title || r.text || '时间到了').slice(0, 200);
          const item = {
            id: makeInboxId(now),
            kind: 'reminder',
            cue: 'reminder',
            character: who,
            title,
            body,
            lines: [body],
            createdAt: now,
            status: 'pending',
          };
          await appendInbox(item);
          await sendToAll({
            title,
            body,
            data: { id: item.id, kind: 'reminder', character: who, url: `/?stip_push=${encodeURIComponent(item.id)}` },
          }, { urgency: 'high' });
          summary.remindersSent++;
        }
      }

      // 2. One-shot schedules
      const schedules = await readSchedules();
      if (schedules.length > 0) {
        const remaining = [];
        let changed = false;
        for (const s of schedules) {
          if (s.at <= now) {
            changed = true;
            if (subs.length > 0 && now - s.at <= LATE_REMINDER_MS) {
              try {
                if (s.body) {
                  await dispatchProactive({
                    characterName: s.character || '',
                    cue: 'schedule',
                    customText: s.body,
                  });
                } else {
                  await dispatchProactive({
                    characterName: s.character || '',
                    cue: 'schedule',
                    customHint: s.promptHint || s.title || '',
                  });
                }
                summary.schedulesSent++;
              } catch (err) {
                await appendLog({
                  kind: 'schedule',
                  character: s.character || '',
                  title: s.title || '定时推送',
                  body: '',
                  sent: 0,
                  failed: 1,
                  expiredRemoved: 0,
                  status: 'error',
                  error: String(err?.message || '定时推送失败').slice(0, 200),
                });
              }
            }
          } else {
            remaining.push(s);
          }
        }
        if (changed) await writeSchedules(remaining);
      }

      // 3. Proactive clock slots (with consecutive unread proactive circuit breaker)
      if (
        config.proactive.enabled &&
        subs.length > 0 &&
        !inHourRange(clock.hour, config.proactive.quietStartHour, config.proactive.quietEndHour) &&
        (config.proactive.dailyMax <= 0 || state.sentCount < config.proactive.dailyMax)
      ) {
        const inbox = await readInbox();
        const pendingProactiveCount = countPendingProactive(inbox);
        summary.pendingProactiveCount = pendingProactiveCount;
        const maxUnread = config.proactive.maxUnreadProactive;

        if (maxUnread > 0 && pendingProactiveCount >= maxUnread) {
          summary.proactiveSkippedReason = 'unread_circuit_breaker';
        } else {
          const attempted = new Set(state.attemptedSlots || []);
          let cue = '';
          if (
            config.proactive.morning.enabled &&
            inHourRange(clock.hour, config.proactive.morning.startHour, config.proactive.morning.endHour) &&
            !attempted.has('morning')
          ) {
            cue = 'morning';
          } else if (
            config.proactive.night.enabled &&
            inHourRange(clock.hour, config.proactive.night.startHour, config.proactive.night.endHour) &&
            !attempted.has('night')
          ) {
            cue = 'night';
          } else if (
            config.proactive.idle.enabled &&
            inHourRange(clock.hour, config.proactive.idle.startHour, config.proactive.idle.endHour) &&
            !attempted.has('idle')
          ) {
            const chars = await listCharacters(userDataDir);
            const newestChat = Math.max(0, state.lastSeenAt || 0, ...chars.map(c => c.lastChatAt || 0));
            const effectiveIdleHours = computeEffectiveIdleHours(config.proactive.idle, state.idleBackoffLevel);
            summary.effectiveIdleHours = effectiveIdleHours;
            const referenceTs = state.lastIdleSentAt > newestChat ? state.lastIdleSentAt : newestChat;
            const idleMs = effectiveIdleHours * 3600_000;
            if (newestChat > 0 && now - referenceTs >= idleMs) {
              cue = 'idle';
            }
          }

          if (cue) {
            await withStateLock(async () => {
              const fresh = await readState(clock.day);
              const freshAttempted = new Set(fresh.attemptedSlots || []);
              freshAttempted.add(cue);
              fresh.attemptedSlots = [...freshAttempted];
              await writeState(fresh);
              Object.assign(state, fresh);
            });
            stateDirty = false;
            summary.proactiveCue = cue;
            const lastSeenBeforeDispatch = state.lastSeenAt || 0;
            try {
              const res = await dispatchProactive({ cue, countAsDaily: true, stateRef: state });
              if (cue === 'idle' && res && !res.skipped) {
                const deliveredCount = Number(res.delivery?.sent || 0);
                await withStateLock(async () => {
                  const fresh = await readState(clock.day);
                  if (deliveredCount > 0) {
                    fresh.lastIdleSentAt = now;
                    if (
                      config.proactive.idle.backoffEnabled !== false &&
                      (fresh.lastSeenAt || 0) <= lastSeenBeforeDispatch
                    ) {
                      fresh.idleBackoffLevel = Math.min(5, (fresh.idleBackoffLevel || 0) + 1);
                    }
                  }
                  await writeState(fresh);
                  summary.idleBackoffLevel = fresh.idleBackoffLevel;
                  summary.effectiveIdleHours = computeEffectiveIdleHours(config.proactive.idle, fresh.idleBackoffLevel);
                });
              }
            } catch (err) {
              await appendLog({
                kind: cue,
                character: state.activeCharacter || '',
                title: `主动消息（${cue}）`,
                body: '',
                sent: 0,
                failed: 1,
                expiredRemoved: 0,
                status: 'error',
                error: String(err?.message || '生成失败').slice(0, 200),
              });
            }
          }
        }
      }

      if (stateDirty) await writeState(state);
      return summary;
    } finally {
      ticking = false;
    }
  }

  // ---------- HTTP Routes ----------
  router.get('/sw.js', ({ res }) => {
    const script = buildServiceWorkerScript();
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Service-Worker-Allowed', '/');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.end(script);
  });

  router.get('/status', async ({ json }) => {
    const now = nowFn();
    const config = await readConfig();
    const clock = localClockParts(now, config.proactive.timezone);
    const [subs, llm, chars, state, inbox, logs, schedules] = await Promise.all([
      readSubs(),
      readLlmConfig(userDataDir, config),
      listCharacters(userDataDir),
      readState(clock.day),
      readInbox(),
      readLogs(),
      readSchedules(),
    ]);
    let pubKey = vapid?.publicKey || '';
    if (!pubKey && !vapidError) {
      try { pubKey = (await ensureVapid()).publicKey; } catch (err) { vapidError = String(err?.message || ''); }
    }
    json({
      ok: true,
      swPath: SW_ROUTE_PATH,
      swVersion: SW_VERSION,
      vapidPublicKey: pubKey,
      ...(vapidError ? { vapidError } : {}),
      config,
      subscriptions: subs.map(sanitizeSub),
      llm: publicLlmView(llm),
      characters: chars.map(({ name, file, avatarUrl, lastChatAt }) => ({ name, file, avatarUrl, lastChatAt })),
      state: {
        day: state.day,
        sentCount: state.sentCount,
        lastSeenAt: state.lastSeenAt,
        idleBackoffLevel: state.idleBackoffLevel,
        effectiveIdleHours: computeEffectiveIdleHours(config.proactive.idle, state.idleBackoffLevel),
        lastIdleSentAt: state.lastIdleSentAt,
        activeCharacter: state.activeCharacter,
        pendingInboxCount: inbox.filter(i => i.status === 'pending').length,
        pendingProactiveCount: countPendingProactive(inbox),
        scheduleCount: schedules.length,
      },
      logs: logs.slice(0, 20),
    });
  });

  router.post('/subscribe', async ({ readJson, json }) => {
    const body = await readJson();
    const sub = body?.subscription && typeof body.subscription === 'object' ? body.subscription : body;
    const endpoint = String(sub?.endpoint || '').trim();
    const p256dh = String(sub?.keys?.p256dh || '').trim();
    const auth = String(sub?.keys?.auth || '').trim();
    if (!endpoint || !p256dh || !auth) {
      throw createHttpError(400, '缺少有效的 Web Push 订阅字段（endpoint / keys.p256dh / keys.auth）');
    }
    const url = assertPublicUrl(endpoint);
    if (url.protocol !== 'https:') {
      throw createHttpError(400, '推送端点必须为 HTTPS 地址');
    }

    const id = subscriptionId(endpoint);
    const list = await readSubs();
    const existing = list.find(s => s.id === id);
    const entry = {
      id,
      endpoint: url.href,
      keys: { p256dh, auth },
      deviceName: String(body?.deviceName || existing?.deviceName || '我的设备').trim().slice(0, 60) || '我的设备',
      userAgent: String(body?.userAgent || existing?.userAgent || '').slice(0, 220),
      standalone: Boolean(body?.standalone),
      createdAt: existing?.createdAt || nowFn(),
      lastSuccessAt: existing?.lastSuccessAt || 0,
      lastError: '',
      lastErrorAt: 0,
    };
    const next = [...list.filter(s => s.id !== id), entry];
    await writeSubs(next);
    json({ ok: true, id, count: next.length, subscription: sanitizeSub(entry) });
  });

  router.delete('/subscriptions/:id', async ({ params, json }) => {
    const targetId = String(params.id || '').trim();
    const list = await readSubs();
    const next = list.filter(s => s.id !== targetId);
    await writeSubs(next);
    json({ ok: true, removed: next.length < list.length, count: next.length });
  });

  const saveConfigRoute = async ({ readJson, json }) => {
    const body = await readJson();
    const current = await readConfig();
    const next = normalizePushConfig(body, current);
    await ctx.store.writeJson('push', 'config', next);
    json({ ok: true, config: next });
  };
  router.put('/config', saveConfigRoute);
  router.post('/config', saveConfigRoute);

  router.post('/heartbeat', async ({ readJson, json }) => {
    const body = await readJson().catch(() => ({}));
    const now = nowFn();
    const config = await readConfig();
    const clock = localClockParts(now, config.proactive.timezone);
    await withStateLock(async () => {
      const state = await readState(clock.day);
      state.lastSeenAt = now;
      state.idleBackoffLevel = 0;
      if (typeof body?.activeCharacter === 'string') {
        state.activeCharacter = body.activeCharacter.trim().slice(0, 60);
      }
      if (typeof body?.activeCardKey === 'string') {
        state.activeCardKey = body.activeCardKey.trim().slice(0, 120);
      }
      if (typeof body?.userName === 'string' && body.userName.trim()) {
        state.userName = body.userName.trim().slice(0, 40);
      }
      await writeState(state);
    });

    if (Array.isArray(body?.reminders)) {
      const cleaned = body.reminders
        .filter(r => r && r.id && Number.isFinite(Number(r.at)))
        .slice(0, 100)
        .map(r => ({
          id: String(r.id).slice(0, 120),
          title: String(r.title || '').slice(0, 120),
          text: String(r.text || '').slice(0, 300),
          at: Number(r.at),
          from: String(r.from || '').slice(0, 60),
        }));
      await ctx.store.writeJson('push', 'reminders', cleaned);
    }
    json({ ok: true, lastSeenAt: now });
  });

  router.post('/test', async ({ readJson, json }) => {
    const body = await readJson().catch(() => ({}));
    const title = String(body?.title || 'ST-iPhonie 测试通知').slice(0, 120);
    const msg = String(body?.body || '离线 PWA Web Push 已打通！点开即可回到小手机。').slice(0, 400);
    const delivery = await sendToAll({
      title,
      body: msg,
      data: {
        id: 'test-' + nowFn().toString(36),
        kind: 'test',
        url: '/?stip_push=test',
      },
    }, { subscriptionId: String(body?.subscriptionId || '') });
    json({ ok: true, ...delivery });
  });

  router.post('/trigger', async ({ readJson, json }) => {
    const body = await readJson().catch(() => ({}));
    const result = await dispatchProactive({
      characterName: String(body?.character || '').trim(),
      cue: ['morning', 'night', 'idle', 'manual', 'schedule'].includes(body?.cue) ? body.cue : 'manual',
      customText: typeof body?.customText === 'string' ? body.customText : '',
      customHint: typeof body?.customHint === 'string' ? body.customHint : '',
      countAsDaily: false,
    });
    json(result);
  });

  router.get('/inbox', async ({ query, json }) => {
    const list = await readInbox();
    const statusFilter = String(query.status || '').trim();
    const items = statusFilter ? list.filter(i => i.status === statusFilter) : list;
    json({ ok: true, items });
  });

  router.post('/inbox/ack', async ({ readJson, json }) => {
    const body = await readJson().catch(() => ({}));
    const ids = new Set((Array.isArray(body?.ids) ? body.ids : []).map(x => String(x)));
    const list = await readInbox();
    const now = nowFn();
    let acked = 0;
    let proactiveAcked = 0;
    for (const item of list) {
      if (ids.has(String(item.id)) && item.status !== 'delivered') {
        item.status = 'delivered';
        item.deliveredAt = now;
        acked++;
        if (item.kind === 'proactive') proactiveAcked++;
      }
    }
    if (acked > 0) {
      await ctx.store.writeJson('push', 'inbox', list);
      if (proactiveAcked > 0) {
        await withStateLock(async () => {
          const config = await readConfig();
          const clock = localClockParts(now, config.proactive.timezone);
          const state = await readState(clock.day);
          if (state.idleBackoffLevel > 0) {
            state.idleBackoffLevel = 0;
            await writeState(state);
          }
        });
      }
    }
    json({ ok: true, acked });
  });

  router.get('/schedule', async ({ json }) => {
    json({ ok: true, items: await readSchedules() });
  });

  router.post('/schedule', async ({ readJson, json }) => {
    const body = await readJson();
    const at = Number(body?.at);
    if (!Number.isFinite(at) || at <= 0) {
      throw createHttpError(400, '缺少有效的触发时间戳 at');
    }
    const list = await readSchedules();
    const item = {
      id: `sch-${nowFn().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
      at: Math.round(at),
      character: String(body?.character || '').trim().slice(0, 60),
      title: String(body?.title || '').trim().slice(0, 100),
      body: String(body?.body || '').trim().slice(0, 300),
      promptHint: String(body?.promptHint || '').trim().slice(0, 240),
      createdAt: nowFn(),
    };
    list.push(item);
    await writeSchedules(list);
    json({ ok: true, item });
  });

  router.delete('/schedule/:id', async ({ params, json }) => {
    const id = String(params.id || '').trim();
    const list = await readSchedules();
    const next = list.filter(s => s.id !== id);
    await writeSchedules(next);
    json({ ok: true, removed: next.length < list.length });
  });

  // Register lifecycle-managed 60s background tick (cleared automatically on hot-reload / shutdown).
  ctx.scheduler.every('push.tick', 60_000, () => runTick());

  return {
    id: 'push',
    name: 'PWA 离线推送与主动消息',
    version: '1.1.0',
    mountPath: 'push',
    capabilities: ['push', 'push.webpush', 'push.proactive', 'push.reminders'],
    api: {
      sendToAll,
      runTick,
      getPublicKey: async () => (await ensureVapid()).publicKey,
    },
  };
}
