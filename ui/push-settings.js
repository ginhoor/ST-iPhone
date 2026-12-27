// PWA Web Push & background proactive notifications settings sheet.
// Uses ONLY icons verified in ui/icons.js and calls api.pushSubscribe() synchronously
// inside the click event handler to satisfy iOS Safari's user gesture requirement.
import { btn, esc, field, groupTitle, input, toggle } from './common.js';
import { icon } from './icons.js';

export function pushNote(st) {
  if (!st) return '点此配置离线推送';
  if (!st.available) return st.connected ? '需升级伴侣后端' : '需先连接伴侣后端';
  if (st.env?.isIOS && !st.env?.isStandalone) return '请从主屏幕 PWA 打开';
  const count = Array.isArray(st.subscriptions) ? st.subscriptions.length : 0;
  if (st.localSubscribed) return `已开启 · ${count} 台设备`;
  if (count > 0) return `已有 ${count} 台设备 · 本机未订阅`;
  return '未开启 · 点此订阅';
}

function fmtTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  } catch {
    return '—';
  }
}

export function readPushDraftFromDom(root, currentConfig = null) {
  const cfg = currentConfig && typeof currentConfig === 'object' ? currentConfig : {};
  const p = cfg.proactive && typeof cfg.proactive === 'object' ? cfg.proactive : {};
  const num = (sel, fallback, min, max) => {
    const raw = root?.querySelector?.(sel)?.value;
    if (raw === undefined || raw === null || String(raw).trim() === '') return fallback;
    const v = Math.round(Number(raw));
    if (!Number.isFinite(v)) return fallback;
    return Math.max(min, Math.min(max, v));
  };
  const chk = (sel, fallback) => {
    const el = root?.querySelector?.(sel);
    return el ? Boolean(el.checked) : fallback;
  };
  const chars = [...(root?.querySelectorAll?.('[data-push-char]:checked') || [])]
    .map(el => el?.dataset?.pushChar)
    .filter(Boolean);
  return {
    remindersEnabled: chk('[data-field=push-reminders]', cfg.remindersEnabled !== false),
    proactive: {
      enabled: chk('[data-field=push-proactive]', Boolean(p.enabled)),
      timezone: p.timezone || 'Asia/Shanghai',
      quietStartHour: num('[data-field=push-quiet-start]', p.quietStartHour ?? 1, 0, 23),
      quietEndHour: num('[data-field=push-quiet-end]', p.quietEndHour ?? 7, 0, 23),
      dailyMax: num('[data-field=push-daily-max]', p.dailyMax ?? 3, 0, 20),
      maxUnreadProactive: num('[data-field=push-max-unread]', p.maxUnreadProactive ?? 2, 0, 20),
      morning: {
        enabled: chk('[data-field=push-morning]', p.morning?.enabled !== false),
        startHour: p.morning?.startHour ?? 7,
        endHour: p.morning?.endHour ?? 10,
      },
      night: {
        enabled: chk('[data-field=push-night]', p.night?.enabled !== false),
        startHour: p.night?.startHour ?? 22,
        endHour: p.night?.endHour ?? 24,
      },
      idle: {
        enabled: chk('[data-field=push-idle]', p.idle?.enabled !== false),
        hours: num('[data-field=push-idle-hours]', p.idle?.hours ?? 6, 1, 72),
        backoffEnabled: chk('[data-field=push-idle-backoff]', p.idle?.backoffEnabled !== false),
        maxHours: num('[data-field=push-idle-max-hours]', p.idle?.maxHours ?? 24, 1, 168),
        startHour: p.idle?.startHour ?? 9,
        endHour: p.idle?.endHour ?? 22,
      },
      allowSkip: chk('[data-field=push-allow-skip]', p.allowSkip !== false),
      characters: chars,
    },
  };
}

export function openPushSheet(ctx, { onChanged = () => {}, over = false } = {}) {
  const { api } = ctx;
  const d = ctx.dialog('PWA 推送通知', '', { over });
  let st = null;
  let busy = '';

  function readDraftFromDom() {
    return readPushDraftFromDom(d.body, st?.config);
  }

  function paint() {
    if (!d.live) return;
    if (!st) {
      d.body.innerHTML = `<div class="group pad"><p class="hint" style="margin:0">正在检测推送服务状态…</p></div>`;
      return;
    }
    if (!st.available) {
      d.body.innerHTML = `<div class="group pad">
        <strong>${icon('alert')} 暂不可用</strong>
        <p class="hint" style="margin:8px 0 10px">${esc(st.error || '请确认伴侣后端已升级到 v1.1.0+ 并保持运行')}</p>
        <div class="actions" style="justify-content:flex-start">${btn('push-refresh', icon('refresh') + '重新检测', 'secondary small', busy ? 'disabled' : '')}</div>
      </div>`;
      return;
    }

    const env = st.env || {};
    const subs = Array.isArray(st.subscriptions) ? st.subscriptions : [];
    const chars = Array.isArray(st.characters) ? st.characters : [];
    const cfg = st.config || {};
    const pro = cfg.proactive || {};
    const selectedChars = new Set(Array.isArray(pro.characters) ? pro.characters : []);
    const logs = Array.isArray(st.logs) ? st.logs : [];
    const iosNeedsInstall = env.isIOS && !env.isStandalone;

    const envChips = [
      `<span class="plate">${env.isSecureContext ? 'HTTPS ✓' : '非 HTTPS'}</span>`,
      `<span class="plate">${env.hasSW ? 'SW ✓' : '无 SW'}</span>`,
      `<span class="plate">${env.hasPushManager ? 'Push ✓' : '无 Push'}</span>`,
      `<span class="plate">权限：${esc({ granted: '已允许', denied: '已拒绝', default: '未询问' }[env.permission] || env.permission)}</span>`,
      env.isIOS ? `<span class="plate">${env.isStandalone ? '主屏幕 PWA ✓' : 'Safari 标签页'}</span>` : '',
    ].filter(Boolean).join(' ');

    const deviceCard = groupTitle('本机设备') + `<div class="group pad">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <strong>${st.localSubscribed ? `${icon('check')} 本机已开启离线推送` : `${icon('nfc')} 本机尚未订阅`}</strong>
        ${btn('push-refresh', icon('refresh') + '刷新', 'secondary small', busy ? 'disabled' : '')}
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px">${envChips}</div>
      ${iosNeedsInstall ? `<p class="hint" style="margin:8px 0 0"><strong>iPhone/iPad 使用步骤：</strong>先在 Safari 点击底部「分享 → 添加到主屏幕」，然后从桌面图标打开酒馆，再点击下方「开启本机推送」。</p>` : ''}
      ${!st.localSubscribed ? `<div style="margin-top:10px">${field('设备名称', input('push-device', env.defaultDeviceName || '我的设备', 'text', 'maxlength="40" autocomplete="off"'))}</div>` : ''}
      <div class="actions" style="margin-top:10px;justify-content:flex-start;flex-wrap:wrap">
        ${st.localSubscribed
          ? btn('push-unsub', icon('trash') + (busy === 'unsub' ? '正在取消…' : '取消本机订阅'), 'secondary small', busy ? 'disabled' : '')
          : btn('push-sub', icon('nfc') + (busy === 'sub' ? '正在订阅…' : '开启本机推送'), 'primary small', busy ? 'disabled' : '')}
        ${subs.length ? btn('push-test', icon('send') + (busy === 'test' ? '发送中…' : '发送测试推送'), 'secondary small', busy ? 'disabled' : '') : ''}
      </div>
    </div>`;

    const subsCard = subs.length
      ? groupTitle(`已订阅设备（${subs.length}）`) + `<div class="group">
          ${subs.map(sub => `<div class="list-row" style="cursor:default">
            <span class="set-ico" aria-hidden="true">${icon(sub.id === st.localId ? 'check' : 'nfc')}</span>
            <span style="min-width:0;flex:1">
              <strong>${esc(sub.deviceName)}${sub.id === st.localId ? '（本机）' : ''}</strong>
              <small>${esc(sub.endpointHost || '')} · 最近成功：${esc(fmtTime(sub.lastSuccessAt))}${sub.lastError ? ` · 错误：${esc(sub.lastError)}` : ''}</small>
            </span>
            ${btn('push-del', icon('trash'), 'icon-button', `data-id="${esc(sub.id)}" aria-label="移除设备"`)}
          </div>`).join('')}
        </div>`
      : '';

    const llmInfo = st.llm?.configured
      ? `已自动复用酒馆模型：${esc(st.llm.model)}${st.llm.urlHost ? `（${esc(st.llm.urlHost)}）` : ''}`
      : '尚未检测到酒馆自定义对话模型（请先在酒馆 OAI Custom API 配置网关）';

    const charList = chars.length
      ? `<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px">
          ${chars.map(c => `<label style="display:inline-flex;align-items:center;gap:5px;padding:5px 9px;border-radius:999px;background:var(--card2);font-size:13px;cursor:pointer">
            <input type="checkbox" data-push-char="${esc(c.name)}"${selectedChars.has(c.name) ? ' checked' : ''}>
            <span>${esc(c.name)}</span>
          </label>`).join('')}
        </div>
        <p class="hint" style="margin:6px 0 0">都不勾选时，默认优先跟随最近聊过天的角色。</p>`
      : `<p class="hint" style="margin:6px 0 0">暂未读取到角色卡。</p>`;

    const scheduleCard = groupTitle('24 小时后台主动消息与提醒') + `<div class="group pad">
      <p class="hint" style="margin:0 0 8px">${icon('sliders')} ${llmInfo} · 今日已发 ${st.state?.sentCount || 0} / ${pro.dailyMax || '不限'} · 待投递收件箱 ${st.state?.pendingInboxCount || 0}</p>
      ${toggle('push-reminders', '备忘录到点自动推送', cfg.remindersEnabled !== false, '网页关掉后，备忘录提醒仍由 PowerBox 后台按时推送到手机。')}
      ${toggle('push-proactive', '开启后台主动消息', Boolean(pro.enabled), '关闭网页后由伴侣后端定时调用模型生成简短问候并推送（会消耗对应模型额度）。')}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px">
        ${field('每日上限', input('push-daily-max', pro.dailyMax ?? 3, 'number', 'min="0" max="20"'))}
        ${field('未读熔断（0=不限）', input('push-max-unread', pro.maxUnreadProactive ?? 2, 'number', 'min="0" max="20"'))}
        ${field('久未聊阈值（小时）', input('push-idle-hours', pro.idle?.hours ?? 6, 'number', 'min="1" max="72"'))}
        ${field('退避上限（小时）', input('push-idle-max-hours', pro.idle?.maxHours ?? 24, 'number', 'min="1" max="168"'))}
        ${field('免打扰开始（时）', input('push-quiet-start', pro.quietStartHour ?? 1, 'number', 'min="0" max="23"'))}
        ${field('免打扰结束（时）', input('push-quiet-end', pro.quietEndHour ?? 7, 'number', 'min="0" max="23"'))}
      </div>
      <div style="margin-top:8px">
        ${toggle('push-morning', '早安问候（07:00–10:00）', pro.morning?.enabled !== false)}
        ${toggle('push-night', '睡前问候（22:00–24:00）', pro.night?.enabled !== false)}
        ${toggle('push-idle', '久未聊关心（09:00–22:00）', pro.idle?.enabled !== false)}
        ${toggle('push-idle-backoff', '静默指数退避（未回应自动拉长间隔）', pro.idle?.backoffEnabled !== false, '连续无人回应时按 2 倍拉长久未聊提醒间隔，直到退避上限；打开小手机或已读消息后自动归零。')}
        ${toggle('push-allow-skip', '剧情紧张时允许跳过（[SKIP]）', pro.allowSkip !== false, '避免在激烈冲突或关键剧情中发日常问候导致出戏。')}
      </div>
      <div style="margin-top:10px"><strong style="font-size:13px">允许主动联系的角色</strong>${charList}</div>
      <div class="actions" style="margin-top:12px;justify-content:flex-start;flex-wrap:wrap">
        ${btn('push-save', icon('check') + (busy === 'save' ? '保存中…' : '保存后台配置'), 'primary small', busy ? 'disabled' : '')}
        ${btn('push-trigger', icon('chat') + (busy === 'trigger' ? '生成中…' : '试发一条角色主动消息'), 'secondary small', busy ? 'disabled' : '')}
      </div>
    </div>`;

    const logsCard = logs.length
      ? groupTitle('最近推送日志') + `<div class="group">
          ${logs.slice(0, 10).map(l => `<div class="list-row" style="cursor:default">
            <span class="set-ico" aria-hidden="true">${icon(l.status === 'sent' ? 'check' : l.status === 'skipped' ? 'clock' : 'alert')}</span>
            <span style="min-width:0;flex:1">
              <strong>${esc(l.title || l.character || l.kind || '推送')}</strong>
              <small>${esc(fmtTime(l.at))} · ${esc(l.status)}${l.body ? ` · ${esc(l.body)}` : ''}${l.error ? ` · ${esc(l.error)}` : ''}</small>
            </span>
          </div>`).join('')}
        </div>`
      : '';

    d.body.innerHTML = deviceCard + subsCard + scheduleCard + logsCard;
  }

  async function refresh(force = false) {
    try {
      st = await api.pushStatus({ force });
    } catch (err) {
      st = { available: false, connected: false, error: err?.message || '检测失败' };
    }
    paint();
    onChanged(st);
  }

  d.body.addEventListener('click', e => {
    const el = e.target.closest('[data-action]');
    if (!el || busy) return;
    const act = el.dataset.action;

    // IMPORTANT: invoke api.pushSubscribe() synchronously before any async boundary
    // so iOS Safari preserves the user gesture for Notification.requestPermission().
    if (act === 'push-sub') {
      const deviceName = d.body.querySelector('[data-field=push-device]')?.value.trim() || '';
      busy = 'sub';
      let p;
      try {
        p = api.pushSubscribe({ deviceName });
      } catch (err) {
        busy = '';
        paint();
        ctx.notify(err?.message || '订阅失败', { error: true });
        return;
      }
      paint();
      p.then(next => {
        st = next;
        busy = '';
        paint();
        onChanged(st);
        ctx.notify('本机已开启 PWA 离线推送');
      }).catch(err => {
        busy = '';
        paint();
        ctx.notify(err?.message || '订阅失败', { error: true });
      });
      return;
    }

    (async () => {
      try {
        if (act === 'push-refresh') {
          busy = 'refresh';
          paint();
          await refresh(true);
          busy = '';
          paint();
        } else if (act === 'push-unsub') {
          busy = 'unsub';
          paint();
          st = await api.pushUnsubscribe();
          busy = '';
          paint();
          onChanged(st);
          ctx.notify('已取消本机推送订阅');
        } else if (act === 'push-del') {
          busy = 'del';
          paint();
          st = await api.pushUnsubscribe(el.dataset.id || '');
          busy = '';
          paint();
          onChanged(st);
          ctx.notify('已移除该设备');
        } else if (act === 'push-test') {
          busy = 'test';
          paint();
          const res = await api.pushTest({});
          await refresh(false);
          busy = '';
          paint();
          ctx.notify(res.sent > 0 ? `测试推送已发出（成功 ${res.sent} 台${res.failed ? `，失败 ${res.failed} 台` : ''}）` : `没有成功送达（失败 ${res.failed || 0} 台）`, res.sent > 0 ? {} : { error: true });
        } else if (act === 'push-save') {
          const draft = readDraftFromDom();
          busy = 'save';
          paint();
          st = await api.pushSaveConfig(draft);
          busy = '';
          paint();
          onChanged(st);
          ctx.notify('已保存后台推送配置');
        } else if (act === 'push-trigger') {
          const draft = readDraftFromDom();
          const firstChar = draft.proactive.characters[0] || '';
          busy = 'trigger';
          paint();
          const res = await api.pushTrigger({ character: firstChar, cue: 'manual' });
          await refresh(false);
          busy = '';
          paint();
          if (res?.skipped) ctx.notify('模型判断当前剧情不适合打扰，已跳过');
          else ctx.notify(`${res?.character || '角色'}已试发主动消息（送达 ${res?.delivery?.sent || 0} 台）`);
        }
      } catch (err) {
        busy = '';
        paint();
        ctx.notify(err?.message || '操作失败', { error: true });
      }
    })();
  });

  paint();
  refresh(true);
  return d;
}
