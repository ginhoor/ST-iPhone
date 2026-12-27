import test from 'node:test';
import assert from 'node:assert/strict';
import { FREE_FORMAT, isPlaceholderRole, shortVoiceFormat } from '../core/protocol.js';
import { insertVoiced, isNoVoiceReply, voicedRows, voicePlanRule } from '../core/voice-plan.js';

const FREE_SHORT = shortVoiceFormat(FREE_FORMAT);

test('isPlaceholderRole rejects bare pronouns and player meta-names without blocking NPCs', () => {
  for (const name of ['你', '我', '您', '玩家', '主角', '本人', '用户', '{{user}}', 'user', 'you', 'me', 'player', 'USER']) {
    assert.equal(isPlaceholderRole(name), true, `expected placeholder: ${name}`);
  }
  for (const name of ['苏晚', '周明宇', '女儿', '黑框眼镜男生', '大帅']) {
    assert.equal(isPlaceholderRole(name), false, `expected valid speaker: ${name}`);
  }
});

test('voicedRows and insertVoiced skip pronoun and excluded player persona lines while keeping NPCs', () => {
  const prose = '手机屏幕亮了一下，苏晚发来一条微信：“记着呢，山里那张照片等你发。周六城西见。” 你顺手回了个“好”字，大帅笑道：“走吧。”';
  const reply = [
    '记着呢，山里那张照片等你发。周六城西见。 ⇒ <i-tts>苏晚|礼貌客气略显疏离|记着呢，山里那张照片等你发。周六城西见。</i-tts>',
    '好 ⇒ <i-tts>你|平静简短|好</i-tts>',
    '走吧。 ⇒ <i-tts>大帅|平静|走吧。</i-tts>',
  ].join('\n');

  const rows = voicedRows(reply, FREE_SHORT, { excludeRoles: ['大帅'] });
  assert.equal(rows.length, 1);
  assert.match(rows[0][1], /^<i-tts>苏晚\|/);

  const inserted = insertVoiced(prose, reply, FREE_SHORT, {}, { excludeRoles: ['大帅'] });
  assert.equal(inserted.count, 1);
  assert.match(inserted.text, /<i-tts>苏晚\|/);
  assert.doesNotMatch(inserted.text, /<i-tts>你\|/);
  assert.doesNotMatch(inserted.text, /<i-tts>大帅\|/);
});

test('voicedRows strips excluded speaker inside mixed multi-tag row', () => {
  const reply = '走吧 ⇒ <i-tts>苏晚|平静|先走一步</i-tts><i-tts>大帅|平静|好</i-tts>';
  const rows = voicedRows(reply, FREE_SHORT, { excludeRoles: ['大帅'] });
  assert.equal(rows.length, 1);
  assert.equal(rows[0][1], '<i-tts>苏晚|平静|先走一步</i-tts>');
});

test('voicePlanRule explicitly forbids voicing player/protagonist replies', () => {
  const rule = voicePlanRule(FREE_SHORT);
  assert.match(rule, /严禁给玩家\/主角本人/);
});

test('isNoVoiceReply recognizes explicit empty-dialogue answers without matching valid or malformed rows', () => {
  for (const ans of ['无', '无。', '【台词】\n无', '没有台词', 'none']) {
    assert.equal(isNoVoiceReply(ans), true, `expected true: ${ans}`);
  }
  for (const ans of ['', '记着呢 ⇒ <i-tts>苏晚|平静|记着呢</i-tts>', '乱写的一段回复']) {
    assert.equal(isNoVoiceReply(ans), false, `expected false: ${ans}`);
  }
});
