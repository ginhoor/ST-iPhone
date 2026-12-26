// Read-only SillyTavern server-side context loader & OpenAI-compatible proactive message generator.
// Never modifies SillyTavern chats, settings, secrets, or ST-iPhonie sync files.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export function resolveUserDataDir(pluginRoot, overrideDir = null) {
  if (overrideDir) return path.resolve(overrideDir);
  if (!pluginRoot) return null;
  const candidate = path.join(path.resolve(pluginRoot, '..', '..'), 'data', 'default-user');
  try {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) return candidate;
  } catch { /* standalone mode */ }
  return null;
}

async function readJsonSafe(filePath, fallback = null) {
  try {
    const raw = await fsp.readFile(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function extractApiKey(secretEntry) {
  if (typeof secretEntry === 'string') return secretEntry.trim();
  if (Array.isArray(secretEntry)) {
    const active = secretEntry.find(item => item && item.active && typeof item.value === 'string' && item.value.trim());
    if (active) return active.value.trim();
    const first = secretEntry.find(item => item && typeof item.value === 'string' && item.value.trim());
    if (first) return first.value.trim();
  }
  return '';
}

function normalizeBaseUrl(raw) {
  return String(raw || '').trim().replace(/\/+$/, '').replace(/\/chat\/completions$/i, '');
}

export async function readLlmConfig(userDataDir, pushConfig = {}) {
  const settings = userDataDir ? await readJsonSafe(path.join(userDataDir, 'settings.json'), {}) : {};
  const secrets = userDataDir ? await readJsonSafe(path.join(userDataDir, 'secrets.json'), {}) : {};
  const oai = settings?.oai_settings && typeof settings.oai_settings === 'object' ? settings.oai_settings : {};

  const overrideUrl = normalizeBaseUrl(pushConfig?.llmUrl);
  const overrideModel = String(pushConfig?.llmModel || '').trim();
  const baseUrl = overrideUrl || normalizeBaseUrl(oai.custom_url);
  const model = overrideModel || String(oai.custom_model || '').trim();
  const apiKey = extractApiKey(secrets?.api_key_custom);
  const source = overrideUrl || overrideModel ? 'push-override' : (baseUrl ? 'sillytavern-oai' : 'none');

  const configured = Boolean(baseUrl && model && /^https?:\/\//i.test(baseUrl));
  return {
    configured,
    baseUrl,
    model,
    apiKey,
    source,
    personaDescription: cleanStoryText(settings?.persona_description || '').slice(0, 300),
  };
}

export function publicLlmView(llm) {
  let urlHost = '';
  if (llm?.baseUrl) {
    try { urlHost = new URL(llm.baseUrl).host; } catch { urlHost = ''; }
  }
  return {
    configured: Boolean(llm?.configured),
    model: String(llm?.model || ''),
    urlHost,
    source: String(llm?.source || 'none'),
  };
}

/** Pure-Node PNG parser extracting Tavern Card V3 (`ccv3`) or V2 (`chara`) base64 JSON metadata. */
export function parsePngChara(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || []);
  if (buf.length < 16 || !buf.subarray(0, 8).equals(PNG_SIG)) return null;
  const chunks = Object.create(null);

  for (let off = 8; off + 8 <= buf.length;) {
    const length = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString('ascii');
    const dataStart = off + 8;
    const dataEnd = dataStart + length;
    if (dataEnd > buf.length) break;
    const data = buf.subarray(dataStart, dataEnd);

    if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') {
      const zero = data.indexOf(0);
      if (zero > 0) {
        const keyword = data.subarray(0, zero).toString('latin1').toLowerCase();
        if (keyword === 'chara' || keyword === 'ccv3') {
          try {
            let textBuf = null;
            if (type === 'tEXt') {
              textBuf = data.subarray(zero + 1);
            } else if (type === 'zTXt') {
              const comp = data.subarray(zero + 2);
              textBuf = zlib.inflateSync(comp);
            } else if (type === 'iTXt') {
              const compressed = data[zero + 1];
              const rest = data.subarray(zero + 3);
              const langEnd = rest.indexOf(0);
              const afterLang = langEnd >= 0 ? rest.subarray(langEnd + 1) : Buffer.alloc(0);
              const transEnd = afterLang.indexOf(0);
              const payload = transEnd >= 0 ? afterLang.subarray(transEnd + 1) : Buffer.alloc(0);
              textBuf = compressed ? zlib.inflateSync(payload) : payload;
            }
            if (textBuf) {
              chunks[keyword] = textBuf.toString('utf8').trim();
            }
          } catch {
            // Skip malformed chunk
          }
        }
      }
    }
    if (type === 'IEND') break;
    off = dataEnd + 4; // skip CRC
  }

  const rawB64 = chunks.ccv3 || chunks.chara;
  if (!rawB64) return null;
  try {
    const jsonText = Buffer.from(rawB64, 'base64').toString('utf8');
    const parsed = JSON.parse(jsonText);
    const data = parsed?.data && typeof parsed.data === 'object' ? parsed.data : parsed;
    if (!data || typeof data !== 'object') return null;
    return {
      name: String(data.name || parsed.name || '').trim(),
      description: String(data.description || parsed.description || '').trim(),
      personality: String(data.personality || parsed.personality || '').trim(),
      scenario: String(data.scenario || parsed.scenario || '').trim(),
      firstMes: String(data.first_mes || parsed.first_mes || '').trim(),
    };
  } catch {
    return null;
  }
}

export function cleanStoryText(raw) {
  let s = String(raw || '');
  s = s.replace(/<(think_nya|report_nya|think|thinking|reasoning|thought|analysis|game_ui|style|script|details|UpdateVariable|statusbar)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, ' ');
  s = s.replace(/<(think_nya|report_nya|think|thinking|reasoning|thought|analysis|game_ui|style|script|UpdateVariable|statusbar)\b[^>]*>[\s\S]*$/gi, ' ');
  s = s.replace(/<!--[\s\S]*?-->/g, ' ');
  s = s.replace(/<[^>]+>/g, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  return s;
}

async function newestChatInfo(chatsDir, candidates) {
  let dirs;
  try { dirs = await fsp.readdir(chatsDir, { withFileTypes: true }); }
  catch { return { filePath: '', mtimeMs: 0 }; }

  const wants = new Set(candidates.map(c => String(c || '').toLowerCase()).filter(Boolean));
  let best = { filePath: '', mtimeMs: 0 };
  for (const d of dirs) {
    if (!d.isDirectory()) continue;
    if (!wants.has(d.name.toLowerCase())) continue;
    const sub = path.join(chatsDir, d.name);
    let files;
    try { files = await fsp.readdir(sub, { withFileTypes: true }); }
    catch { continue; }
    for (const f of files) {
      if (!f.isFile() || !f.name.endsWith('.jsonl')) continue;
      const full = path.join(sub, f.name);
      const st = await fsp.stat(full).catch(() => null);
      if (st && st.mtimeMs > best.mtimeMs) {
        best = { filePath: full, mtimeMs: st.mtimeMs };
      }
    }
  }
  return best;
}

export async function listCharacters(userDataDir) {
  if (!userDataDir) return [];
  const charsDir = path.join(userDataDir, 'characters');
  const chatsDir = path.join(userDataDir, 'chats');
  let entries;
  try { entries = await fsp.readdir(charsDir, { withFileTypes: true }); }
  catch { return []; }

  const results = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.toLowerCase().endsWith('.png')) continue;
    const stem = entry.name.replace(/\.png$/i, '');
    const fullPath = path.join(charsDir, entry.name);
    let card = null;
    try {
      const buf = await fsp.readFile(fullPath);
      card = parsePngChara(buf);
    } catch { /* ignore unreadable card */ }
    const name = card?.name || stem;
    const chatInfo = await newestChatInfo(chatsDir, [name, stem]);
    results.push({
      name,
      file: entry.name,
      avatarUrl: `/thumbnail?type=avatar&file=${encodeURIComponent(entry.name)}`,
      description: cleanStoryText(card?.description || '').slice(0, 600),
      personality: cleanStoryText(card?.personality || '').slice(0, 300),
      scenario: cleanStoryText(card?.scenario || '').slice(0, 300),
      firstMes: cleanStoryText(card?.firstMes || '').slice(0, 260),
      lastChatAt: Math.round(chatInfo.mtimeMs || 0),
    });
  }
  results.sort((a, b) => (b.lastChatAt || 0) - (a.lastChatAt || 0) || a.name.localeCompare(b.name, 'zh'));
  return results;
}

export async function readRecentContext(userDataDir, charName, { maxStory = 10, maxPhone = 8 } = {}) {
  const empty = { recentStory: [], recentPhone: [], lastChatAt: 0 };
  if (!userDataDir || !charName) return empty;

  const chars = await listCharacters(userDataDir);
  const target = chars.find(c => c.name === charName) || chars.find(c => c.name.toLowerCase() === charName.toLowerCase());
  const stem = target ? target.file.replace(/\.png$/i, '') : '';
  const chatInfo = await newestChatInfo(path.join(userDataDir, 'chats'), [charName, stem]);

  const recentStory = [];
  if (chatInfo.filePath) {
    try {
      const raw = await fsp.readFile(chatInfo.filePath, 'utf8');
      const lines = raw.split(/\r?\n/).filter(Boolean);
      for (const line of lines.slice(Math.max(0, lines.length - (maxStory + 6)))) {
        let obj;
        try { obj = JSON.parse(line); } catch { continue; }
        if (typeof obj?.mes !== 'string' || obj.is_system) continue;
        const text = cleanStoryText(obj.mes).slice(0, 360);
        if (!text) continue;
        recentStory.push({
          name: String(obj.name || (obj.is_user ? '你' : charName)),
          isUser: Boolean(obj.is_user),
          text,
          sendDate: String(obj.send_date || ''),
        });
      }
    } catch { /* ignore unreadable jsonl */ }
  }

  const recentPhone = [];
  const phoneChats = await readJsonSafe(path.join(userDataDir, 'user', 'files', 'st-iphonie-chats.json'), []);
  if (Array.isArray(phoneChats)) {
    const dm = phoneChats
      .filter(t => t && t.type === 'dm' && Array.isArray(t.members) && t.members.some(m => String(m).toLowerCase() === charName.toLowerCase()))
      .sort((a, b) => (Number(b.updatedAt) || 0) - (Number(a.updatedAt) || 0))[0];
    if (dm && Array.isArray(dm.messages)) {
      for (const m of dm.messages.slice(-maxPhone)) {
        if (!m || m.kind === 'system' || m.kind === 'recall') continue;
        const text = cleanStoryText(m.kind === 'voice' ? (m.translation || m.text) : m.text).slice(0, 180);
        if (!text) continue;
        recentPhone.push({
          from: m.from === 'me' ? 'user' : String(m.from || charName),
          text,
          at: Number(m.at) || 0,
        });
      }
    }
  }

  return {
    recentStory: recentStory.slice(-maxStory),
    recentPhone,
    lastChatAt: Math.round(chatInfo.mtimeMs || 0),
  };
}

export async function readSyncedNotes(userDataDir) {
  if (!userDataDir) return [];
  const notes = await readJsonSafe(path.join(userDataDir, 'user', 'files', 'st-iphonie-notes.json'), []);
  if (!Array.isArray(notes)) return [];
  return notes
    .filter(n => n && n.remind && !n.remind.done && Number.isFinite(Number(n.remind.at)))
    .map(n => ({
      id: String(n.id || ''),
      title: String(n.title || '').slice(0, 100),
      text: String(n.text || '').slice(0, 300),
      at: Number(n.remind.at),
      from: String(n.remind.from || '').slice(0, 60),
    }))
    .filter(n => n.id && n.at > 0);
}

const CUE_PROMPTS = Object.freeze({
  morning: '现在是早上，发一条自然的早安问候或日常开场。',
  night: '现在是睡前时段，发一条温和或符合性格的晚安/催睡消息。',
  idle: '距离上次聊天已经过去了好几个小时，发一条想念、关心或近况分享消息。',
  manual: '用户正在测试后台主动推送，请发一条符合你性格的简短手机问候。',
  schedule: '这是一条按计划触发的提醒消息，请结合提示自然地发消息提醒对方。',
});

function parseGeneratedLines(raw) {
  let s = String(raw || '');
  s = s.replace(/<(think_nya|report_nya|think|thinking|reasoning|thought|analysis)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '');
  s = s.trim();
  if (!s) return { skipped: true, lines: [], preview: '' };
  if (/^\s*\[?\s*SKIP\s*\]?\s*$/i.test(s) || /^\[?不发\]?$/.test(s)) {
    return { skipped: true, lines: [], preview: '' };
  }
  const lines = s
    .split(/\r?\n+/)
    .map(line => line.replace(/^[-*•\d.]+\s+/, '').replace(/^[「『"“]+|[」』"”]+$/g, '').trim())
    .filter(Boolean)
    .slice(0, 2)
    .map(line => line.slice(0, 80));
  if (!lines.length) return { skipped: true, lines: [], preview: '' };
  const preview = lines.join(' / ').slice(0, 120);
  return { skipped: false, lines, preview };
}

export async function generateProactiveMessage({
  llm,
  character,
  userName = '你',
  recentStory = [],
  recentPhone = [],
  cue = 'manual',
  allowSkip = true,
  customHint = '',
  nowText = '',
  fetcher = globalThis.fetch,
}) {
  if (!llm?.configured) {
    throw new Error('尚未配置可用对话模型（请在酒馆 OAI Custom API 配置网关与模型）');
  }
  const charName = String(character?.name || '角色').trim();
  const systemParts = [
    `你正在扮演「${charName}」，通过手机消息给「${userName}」发一条简短的主动消息。`,
    character?.description ? `角色设定：${character.description}` : '',
    character?.personality ? `性格特点：${character.personality}` : '',
    character?.scenario ? `背景情境：${character.scenario}` : '',
    '输出要求：',
    '1. 像真实微信/短信一样自然，只输出 1 到 2 条极短消息，每条占一行，总字数不超过 80 字。',
    '2. 绝对不要输出 HTML、Markdown、JSON、状态栏、标签、动作描写括号或引号前缀。',
    allowSkip ? '3. 如果最近剧情正处于激烈战斗、生死危机等明显不适合闲聊打扰的瞬间，请只输出 [SKIP]。' : '',
  ].filter(Boolean);

  const userParts = [
    nowText ? `当前现实时间：${nowText}` : '',
    `触发场景：${CUE_PROMPTS[cue] || CUE_PROMPTS.manual}`,
    customHint ? `补充提示：${String(customHint).slice(0, 240)}` : '',
  ];
  if (recentStory.length) {
    userParts.push('最近主线剧情摘要（仅作记忆参考）：');
    for (const r of recentStory.slice(-8)) {
      userParts.push(`- ${r.isUser ? userName : r.name}：${r.text.slice(0, 160)}`);
    }
  }
  if (recentPhone.length) {
    userParts.push('最近小手机私聊：');
    for (const m of recentPhone.slice(-6)) {
      userParts.push(`- ${m.from === 'user' ? userName : m.from}：${m.text}`);
    }
  }
  userParts.push('请直接写出你要发出的 1-2 行消息（不适合打扰时仅回复 [SKIP]）：');

  const url = `${llm.baseUrl}/chat/completions`;
  const headers = { 'Content-Type': 'application/json' };
  if (llm.apiKey) headers.Authorization = `Bearer ${llm.apiKey}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('生成主动消息超时')), 25000);
  let res;
  try {
    res = await fetcher(url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: llm.model,
        messages: [
          { role: 'system', content: systemParts.join('\n') },
          { role: 'user', content: userParts.filter(Boolean).join('\n') },
        ],
        max_tokens: 220,
        temperature: 0.85,
      }),
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`模型接口返回 HTTP ${res.status}${errText ? `: ${errText.slice(0, 120)}` : ''}`);
  }
  const data = await res.json();
  const content = data?.choices?.[0]?.message?.content || '';
  return parseGeneratedLines(content);
}
