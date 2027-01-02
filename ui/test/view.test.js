/* What the page says (ui/view.js), state by state.   node --test ui/test/
 * Nothing here needs a browser, a build or sheepdog itself.
 * The sentences are checked as a person in Japan reads them (the page in Japanese: ui/lang.js);
 * the other languages have ui/test/lang.test.js. */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const V = require('../view.js');
const LANG = require('../lang.js');
V.lang('ja');

const UI = path.join(__dirname, '..');
const T = 1800000000;                       /* the "now" of every sample */
/* 「隔離」 is not here: it is the word other products use for putting a file away, and the page uses it for that alone
 * (the PC being cut off from the network is 「切り離す」, see the test of the isolated state) */
const JARGON = ['アラート', 'エージェント', 'Isolate', 'Kill', 'Dashboard', 'テナント', 'トークン'];

function sample(name) { return JSON.parse(fs.readFileSync(path.join(UI, 'samples', name + '.json'), 'utf8')); }
function samples() { return fs.readdirSync(path.join(UI, 'samples')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)); }
function ok(over) { return Object.assign(sample('ok'), over || {}); }
/* every piece of text in a value, joined: what a person could read */
function words(x) {
  if (x == null) return '';
  if (typeof x === 'string') return x + '\n';
  if (typeof x !== 'object') return '';
  return (Array.isArray(x) ? x : Object.keys(x).map((k) => x[k])).map(words).join('');
}
function text(parts) { return parts.map((p) => (typeof p === 'string' ? p : p.t || p.mut || '')).join(''); }
function row(rows, name) { const r = rows.find((x) => x[0] === name); return r ? text(r[1]) : null; }
const det = (over) => Object.assign({ t: T - 600, act: 0, test: 0, level: 'high', id: 'r1', cat: 'process_creation', ja: '見つけた動き', title: 'A rule',
  image: 'C:\\x\\a.exe', parent: '', target: '' }, over || {});

test('numbers and times as text', () => {
  assert.equal(V.comma(0), '0');
  assert.equal(V.comma(999), '999');
  assert.equal(V.comma(1000), '1,000');
  assert.equal(V.comma(1234567), '1,234,567');
  assert.equal(V.since(0, T), 'まだありません');
  assert.equal(V.since(T - 40, T), '1 分以内');
  assert.equal(V.since(T - 3600, T), '60 分前');
  assert.equal(V.since(T - 3 * 3600, T), '3 時間前');
  assert.equal(V.since(T - 4 * 86400, T), '4 日前');
  assert.equal(V.age(-1), 'まだありません');
  assert.equal(V.age(2), 'たった今');
  assert.equal(V.age(4), '4 秒前');
  assert.equal(V.age(180), '3 分前');
  assert.match(V.day(T - 60, T), /^今日 \d+:\d\d$/);
  assert.match(V.day(T - 3 * 86400, T), /^\d+ 月 \d+ 日 \d+:\d\d$/);
  assert.equal(V.day(0, T), '');
  assert.equal(V.clock(0), '-');
  assert.match(V.clock(T), /^\d+:\d\d:\d\d$/);
  assert.equal(V.baseName('C:\\Windows\\System32\\cmd.exe'), 'cmd.exe');
  assert.equal(V.baseName('/usr/bin/x'), 'x');
  assert.equal(V.baseName('bare.exe'), 'bare.exe');
  assert.equal(V.baseName(''), '');
});

test('one line of the log is a sentence', () => {
  const s = (g, who, what, n) => V.feedSentence({ g, who, what, n: n || 1 });
  assert.equal(s(0, 'chrome.exe', 'explorer.exe'), 'chrome.exe が起動しました (explorer.exe から)');
  assert.equal(s(0, 'chrome.exe', ''), 'chrome.exe が起動しました');
  assert.equal(s(1, 'd.exe', 'lsass.exe'), 'd.exe が lsass.exe にアクセスしました');
  assert.equal(s(1, 'd.exe', ''), 'd.exe が ほかのアプリ にアクセスしました');
  assert.equal(s(2, 'svchost.exe', '', 4), 'svchost.exe が Windows の設定を書き換えました ×4');
  assert.equal(s(3, 'a.exe', ''), 'a.exe がファイルを作成、または名前を変更しました');
  assert.equal(s(4, 'a.exe', 'b.dll'), 'a.exe が b.dll を読み込みました');
  assert.equal(s(4, 'x.sys', ''), 'ドライバ x.sys が読み込まれました');
  assert.equal(s(5, 'a.exe', ''), 'a.exe が通信しました');
  assert.equal(s(6, '', ''), '名前の分からないアプリ のそのほかの動き');
  assert.equal(s(99, 'a.exe', ''), 'a.exe のそのほかの動き');
});

test('protected: it shows the watching, four tiles in order, nothing to do', () => {
  const v = V.view(ok());
  assert.equal(v.home.state.big, 'このパソコンは守られています');
  assert.equal(v.home.state.cls, 'ok');
  assert.equal(v.home.state.warn, false);
  assert.deepEqual(v.home.tiles.map((t) => [t.ok, t.name, t.value]), [
    [true, '見守り', '動いています'], [true, '検出の定義データ', '最新です'], [true, '管理サーバ', 'つながっています'], [true, '検出 (この 24 時間)', '重要 0 件']]);
  assert.equal(v.home.tiles[0].more, '専用ドライバで見ています');
  assert.deepEqual(v.home.tiles.map((t) => t.ic), ['eye', 'rules', 'server', 'hist'], 'the picture of each: a name app.js draws by');
  assert.deepEqual(v.home.tiles.map((t) => [t.to, t.tab]), [['log', ''], ['log', 'sus'], ['about', undefined], ['hist', undefined]],
    'each leads to the part that shows it; the rules lead to what they found');
  assert.ok(v.home.tiles.every((t) => t.go && /を見る$/.test(t.go)), 'and says where it leads');
  assert.equal(v.home.tiles[1].more, '2026.12.26.3 版');
  assert.equal(v.home.tiles[2].more, '最後の連絡: 1 分以内');
  assert.equal(v.home.live.seen, '48,213');
  assert.equal(v.home.live.age, '3 秒前');
  assert.equal(v.home.live.bars.length, 30);
  assert.equal(Math.max(...v.home.live.bars.map((b) => b.pct)), 100, 'the busiest minute is full height');
  assert.ok(v.home.live.bars.every((b) => b.pct >= 2));
  assert.equal(v.home.live.bars[29].title.startsWith('この 1 分: '), true);
  assert.equal(v.home.live.bars[0].title.startsWith('29 分前: '), true);
  assert.deepEqual(v.home.live.groups.filter((g) => !g.show).map((g) => g.label), ['そのほか'], 'a kind with nothing in it is not listed');
  assert.equal(v.home.contact.name, '佐藤さん');
  assert.equal(v.home.contact.lead, '困ったとき');
  assert.equal(v.home.quiet, '');
  assert.equal(v.home.notice, null);
  assert.equal(v.home.last.length, 0);
  assert.equal(v.nav.hist, null, 'no count beside the history when there is nothing in it');
  assert.equal(v.nav.guard, 0);
  assert.equal(v.hist.length, 0);
  assert.equal(v.log.tabs.sus, null);
  assert.equal(v.log.tabs.kil, 0);
  assert.equal(v.home.test.disabled, false);
});

test('the log: a sentence a line, a match marked, a repeat counted, newest first', () => {
  const s = ok();
  s.live.f = [{ t: T - 4, g: 3, h: 0, n: 4, who: '<b>.exe', what: '' }, { t: T - 6, g: 1, h: 1, n: 1, who: 'd.exe', what: 'lsass.exe' },
    { t: T - 60, g: 2, h: 0, n: 1, who: 'svchost.exe', what: '' }, { t: T - 120, g: 0, h: 0, n: 1, who: 'chrome.exe', what: 'explorer.exe' }];
  const rows = V.view(s).log.feed.rows;
  assert.deepEqual(rows.map((r) => r.s), ['<b>.exe がファイルを作成、または名前を変更しました ×4', 'd.exe が lsass.exe にアクセスしました',
    'svchost.exe が Windows の設定を書き換えました', 'chrome.exe が起動しました (explorer.exe から)']);
  assert.deepEqual(rows.map((r) => r.cls), ['k3', 'k1 hit', 'k2', 'k0']);
  assert.deepEqual(rows.map((r) => r.res), ['問題なし', '記録しました', '問題なし', '問題なし']);
  /* the program's picture, by the key the tray found for its name; nothing where it found none */
  assert.deepEqual(rows.map((r) => r.pic), ['', '', '', '']);
  s.live.f[1].ic = 'feedfacefeedface';
  s.live.f[2].ic = '"><img src=x>';
  s.live.f[3].ic = 12;
  assert.deepEqual(V.view(s).log.feed.rows.map((r) => r.pic), ['', 'feedfacefeedface', '', ''], 'a key is taken only when it is one');
  s.live.f = [];
  assert.equal(V.view(s).log.feed.none, 'まだ何も確かめていません。');
  s.live.f = [{ t: T, g: 42, h: 0, n: 1, who: '', what: '' }];
  assert.equal(V.view(s).log.feed.rows[0].cls, 'k6', 'a kind out of range goes under the last heading');
});

test('without counts (an older service) the page shows no numbers and no log', () => {
  const v = V.view(sample('nocounts'));
  assert.equal(v.home.live, null);
  assert.equal(v.log.feed.rows, null);
  assert.equal(v.log.feed.none, 'いまは記録を出せません。');
  assert.equal(v.home.tiles[0].more, 'Windows の記録 (Sysmon) で見ています');
  assert.equal(v.home.tiles[1].value, '使っています');
  assert.match(v.home.tiles[1].more, /^\d+ 年 \d+ 月 \d+ 日の版$/, 'rules that state no issue: the date of the file');
  assert.equal(v.guard.none, 'まだ確かめていません。起動して少しすると出ます。');
  assert.equal(row(v.about.rows, '見守りの方式'), 'Windows の記録 (Sysmon)');
  assert.equal(row(v.about.rows, '見張りの点検'), null, 'without the driver there is nothing to say about it');
  assert.equal(row(v.about.rows, '検出の定義データの版'), null);
});

test('the server has been silent: said so, and the watching goes on', () => {
  let v = V.view(ok({ server_ok: T - 3600 }));
  assert.deepEqual([v.home.tiles[2].ok, v.home.tiles[2].value, v.home.tiles[2].more], [false, 'つながっていません', '最後の連絡: 60 分前']);
  assert.equal(v.home.state.big, 'このパソコンは守られています');
  assert.equal(v.home.quiet, '');
  v = V.view(ok({ server_ok: T - 4 * 86400 }));
  assert.match(v.home.quiet, /^管理サーバと 4 日つながっていません。/);
});

test('what became of a detection at the admin page', () => {
  const s = sample('attention');
  const set = (codes) => { const c = JSON.parse(JSON.stringify(s)); codes.forEach((x, i) => { if (x) { c.recent[i].res = x; c.recent[i].got = c.recent[i].t + 4; c.recent[i].judged = c.recent[i].t + 52; } }); return c; };
  let v = V.view(set(['o', '', 'i', 'b', 'h']));
  assert.deepEqual(v.hist.map((d) => [d.badge.cls, d.badge.text]),
    [['fine', '問題なし (自動)'], ['tst', 'テスト'], ['fine', '問題なし (AI)'], ['fine', '問題なし (担当者)'], ['blkx', '対応済み (担当者)']]);
  assert.deepEqual(v.log.sus.map((r) => r.badge.text), v.hist.map((d) => d.badge.text), 'the list of the log says the same');
  assert.deepEqual([v.home.tiles[3].value, v.log.tabs.sus.hi], ['重要 0 件', false], 'an important one that is settled is not counted as one that waits');
  /* a test detection stays a test; a letter this page does not know changes nothing */
  v = V.view(set(['z', 'a']));
  assert.deepEqual(v.hist.slice(0, 2).map((d) => d.badge.text), ['重要', 'テスト']);
  assert.deepEqual(v.hist[0].steps, []);
  /* being read, waiting, only recorded: not settled, so it says how grave it is as before */
  ['r', 'c', 'w', 'n'].forEach((c) => assert.equal(V.view(set([c])).hist[0].badge.text, '重要', c));
  /* one person's own PC: there is no administrator to name */
  v = V.view(Object.assign(set(['b', '', 'h', 'u', 'a']), { solo: true }));
  assert.deepEqual(v.hist.map((d) => d.badge.text), ['問題なし (本人)', 'テスト', '対応済み (本人)', '対応済み (本人)', '問題なし (自動)']);
  assert.equal(v.hist[0].steps[2].head, 'あなたが確認');
  assert.equal(strings(v.hist.map((d) => d.steps)).some((w) => /担当者/.test(w)), false);
  V.view(s);      /* (the next test starts from an organization's PC) */
});
function strings(x) { return typeof x === 'string' ? [x] : x && typeof x === 'object' ? Object.values(x).flatMap(strings) : []; }

test('the steps of a detection: found, sent, judged, the result, and by whose word', () => {
  const s = sample('attention');
  const at = (c, more) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[0], c ? { res: c, got: x.recent[0].t + 4, judged: 'rwn'.includes(c) ? 0 : x.recent[0].t + 52 } : {}, more); return V.view(x).hist[0].steps; };
  const line = (c, more) => at(c, more).map((k) => k.head);
  const st = (c, more) => at(c, more).map((k) => k.st).join(' ');
  assert.deepEqual(line('i'), ['検出', '送信', 'AI が確認', '問題なし']);
  assert.deepEqual(line('b'), ['検出', '送信', '担当者が確認', '問題なし']);
  assert.deepEqual(line('h'), ['検出', '送信', '担当者が確認', '対応済み']);
  assert.deepEqual(line('u'), ['検出', '送信', 'あなたが確認', '対応済み']);
  assert.equal(st('i'), 'on on on on');
  assert.deepEqual(at('i')[2].sub, ['届いて 48 秒後']);
  assert.deepEqual(at('i', { judged: s.recent[0].t + 4 })[2].sub, ['届いてすぐ']);
  assert.deepEqual(at('i', { judged: s.recent[0].t + 604 })[2].sub, ['届いて 10 分後']);
  assert.deepEqual(at('i', { judged: s.recent[0].t + 9999 })[2].sub, [], 'long after: the time of the result says it');
  /* by itself: whose word it goes back to is always said */
  const by = { q: '元の判断: 担当者 (今後も問題なし)', p: '元の判断: 担当者', k: '元の判断: AI', m: '元の判断: AI (続けて問題なし)', o: '元の判断: sheepdog DB', a: '元の判断: 前に問題なしとした種類' };
  Object.keys(by).forEach((c) => { assert.deepEqual(line(c), ['検出', '送信', '自動で照合', '問題なし']); assert.equal(at(c)[2].by.text, by[c]); });
  assert.equal(at('i')[2].by, null);
  /* nobody has settled it yet */
  assert.deepEqual([line('w'), st('w'), at('w')[2].sub], [['検出', '送信', '確認待ち', '結果はまだです'], 'on on now off', ['担当者が決めます']]);
  assert.deepEqual([line('r'), st('r')], [['検出', '送信', 'AI が確認中', '結果はまだです'], 'on on now off']);
  assert.deepEqual([line('c'), st('c'), at('c')[3].sub], [['検出', '送信', 'AI が確認', '結果はまだです'], 'on on on now', ['担当者が決めます']]);
  assert.deepEqual([line('n'), st('n')], [['検出', '送信', '判定は不要', '記録のみ'], 'on on rec rec']);
  /* the console has not said anything: on its way when it was found after the last answer, else nothing is claimed */
  assert.deepEqual([line('', { way: 1, t: s.server_ok + 5 }), st('', { way: 1, t: s.server_ok + 5 })], [['検出', '送信中', '判定', '結果はまだです'], 'on now off off']);
  assert.deepEqual(at('', { way: 1, t: s.server_ok - 3600 }), []);
  assert.deepEqual(at('', { t: s.server_ok + 5 }), [], 'a line an older version wrote');
  assert.deepEqual(at('', { way: 1, t: s.server_ok + 5, id: 'user_stop' }), [], 'what the person stopped here stays on this PC');
  /* an answer without the times (a console of before) */
  assert.deepEqual(at('b', { got: 0, judged: 0 }).map((k) => k.sub.length), [2, 1, 0, 0]);
});

test('a block by sheepdog is its own step, right after "found"', () => {
  const s = sample('attention');
  const at = (i, c) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[i], { res: c, got: x.recent[i].t + 4, judged: x.recent[i].t + 52 }); return V.view(x).hist[i].steps; };
  /* recent[3] was stopped (act 1), recent[4] could not be (act 2) */
  assert.deepEqual(at(3, 'b').map((k) => k.head), ['検出', 'ブロック', '送信', '担当者が確認', '問題なし']);
  assert.equal(at(3, 'b')[1].st, 'blk');
  assert.deepEqual(at(4, 'b').map((k) => k.head), ['検出', '失敗', '送信', '担当者が確認', '問題なし']);
  assert.equal(at(4, 'b')[1].st, 'blk');
  /* it was known to be bad from the start: found and sent are red as well, whatever is said of it later */
  for (const i of [3, 4]) {
    assert.deepEqual(at(i, 'b').map((k) => k.st), ['blk', 'blk', 'blk', 'on', 'on']);
    assert.deepEqual(at(i, 'w').map((k) => k.st), ['blk', 'blk', 'blk', 'now', 'off']);
  }
  assert.deepEqual(at(0, 'w').map((k) => k.st), ['on', 'on', 'now', 'off'], 'only recorded: the calm colour');
  /* one sheepdog only recorded (act 0) keeps the four steps */
  assert.deepEqual(at(0, 'b').map((k) => k.head), ['検出', '送信', '担当者が確認', '問題なし']);
});

test('a script that was stopped before it ran is a block of its own', () => {
  const s = sample('attention');
  const at = (act, more) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[0], { act, level: 'high', got: x.recent[0].t + 4, judged: x.recent[0].t + 52 }, more); return V.view(x).hist[0]; };
  for (const [act, sub] of [[3, '動く前に'], [4, 'スクリプトだけ']]) {
    const d = at(act, { res: 'w' });
    assert.deepEqual([d.badge.cls, d.steps[1].head, d.steps[1].sub[0], d.steps[1].st], ['blk', 'ブロック', sub, 'blk']);
    assert.deepEqual(d.steps.map((k) => k.st), ['blk', 'blk', 'blk', 'now', 'off']);
    assert.equal(at(act, { res: 'i' }).badge.text, '対応済み (AI)', 'not "no problem" on the word of the AI');
  }
  assert.notDeepEqual(at(3, { res: 'w' }), at(4, { res: 'w' }), 'whether the app was closed is said');
});

test('"dealt with" has the colour of the badge, in the steps as well', () => {
  const s = sample('attention');
  const at = (more) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[0], { act: 0, got: x.recent[0].t + 4, judged: x.recent[0].t + 52 }, more); const d = V.view(x).hist[0]; return [d.badge.cls, d.steps[d.steps.length - 1].st]; };
  for (const res of ['h', 'u']) {
    assert.deepEqual(at({ res, act: 1, level: 'medium' }), ['blk', 'blk']);
    assert.deepEqual(at({ res, act: 2, level: 'medium' }), ['blkx', 'blk']);
    assert.deepEqual(at({ res, level: 'high' }), ['hi', 'blk']);
    assert.deepEqual(at({ res, level: 'medium' }), ['mid', 'chk']);
    assert.deepEqual(at({ res, level: 'low' }), ['lo', 'inf']);
  }
  /* stopped by sheepdog: not "no problem" on the word of the AI or of the comparing, only on a person's */
  const words = (more) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[0], { got: x.recent[0].t + 4, judged: x.recent[0].t + 52, level: 'high' }, more); const d = V.view(x).hist[0]; return [d.badge.text, d.badge.cls, d.steps[d.steps.length - 1].head, d.steps[d.steps.length - 1].st]; };
  assert.deepEqual(words({ res: 'i', act: 1 }), ['対応済み (AI)', 'blk', '対応済み', 'on']);
  for (const res of 'aqpkmos') assert.deepEqual(words({ res, act: 1 }), ['対応済み (自動)', 'blk', '対応済み', 'on']);
  const end = (more) => { const x = JSON.parse(JSON.stringify(s)); Object.assign(x.recent[0], { act: 1, got: x.recent[0].t + 4, judged: x.recent[0].t + 52 }, more); return V.view(x).hist[0].steps[4].sub; };
  assert.equal(end({ res: 'i' })[0], '危険は見つかりませんでした', 'not by the colour alone');
  assert.equal(end({ res: 'h' }).length, 1);
  assert.deepEqual(words({ res: 'b', act: 1 }), ['問題なし (担当者)', 'fine', '問題なし', 'on']);
  assert.deepEqual(words({ res: 'i', act: 0 }), ['問題なし (AI)', 'fine', '問題なし', 'on']);
  assert.deepEqual(words({ res: 'i', act: 2 }), ['問題なし (AI)', 'fine', '問題なし', 'on'], 'it could not be stopped: nothing was done about it');
  /* ended by the AI, and not as an ordinary operation: never "no problem" */
  for (const act of [0, 1]) assert.deepEqual(words({ res: 'e', act }), ['対応済み (AI)', act ? 'blk' : 'hi', '対応済み', 'on']);
  assert.deepEqual(words({ res: 'd', act: 1 }), ['対応済み (AI)', 'blk', '対応済み', 'blk']);
  assert.equal(end({ res: 'e' })[0], 'はっきりした危険は見つかりませんでした');
  assert.equal(end({ res: 'd' })[0], '危険と判断、停止済み');
  /* "no problem" is the calm colour, whatever it was */
  assert.deepEqual(at({ res: 'b', level: 'high' }), ['fine', 'on']);
});

test('something was found', () => {
  const v = V.view(sample('attention'));
  assert.equal(v.home.state.big, '不審な動きを見つけました');
  assert.equal(v.home.state.cls, 'warn');
  assert.equal(text(v.home.state.text), '担当の佐藤さんに記録を送りました。連絡があるまで、そのまま使っていてかまいません。この表示は、担当者が確かめると消えます。 見つけたものは検出の履歴にあります。');
  assert.deepEqual(v.home.state.text.filter((p) => p.a).map((p) => p.a), ['#hist']);
  assert.equal(v.home.contact.lead, '担当者');
  assert.deepEqual([v.home.tiles[3].ok, v.home.tiles[3].value, v.home.tiles[3].more], [false, '重要 1 件', 'そのほかの記録 1 件'],
    'the tile counts the last 24 hours, and not the test');
  assert.deepEqual(v.nav.hist, { n: 4, hi: true }, 'a test detection is not counted as something found');
  assert.deepEqual(v.log.tabs, { sus: { n: 4, hi: true }, kil: 2 });
  assert.deepEqual(v.home.last.map((r) => [r.badge.text, r.who]), [['重要', 'd.exe'], ['テスト', 'cmd.exe'], ['確認', 'setup.exe']]);
  /* the history */
  assert.equal(v.hist.length, 5);
  assert.deepEqual(v.hist.map((d) => d.open), [true, false, false, false, false], 'the newest is open; older ones wait for a click');
  assert.deepEqual(v.hist[0].rows.map((r) => r[0]), ['見つけた時刻', 'アプリ', '相手のアプリ', '行ったこと', '当てはまった定義']);
  assert.equal(v.hist[0].rows[2][1], 'C:\\Windows\\System32\\lsass.exe');
  assert.equal(v.hist[0].rows[4][1], 'LSASS memory read (sd-lsass-access)');
  assert.equal(v.hist[1].badge.cls, 'tst');
  assert.match(v.hist[1].rows.find((r) => r[0] === '行ったこと')[1], /^テスト検知を記録しました。/);
  assert.equal(v.hist[2].rows.find((r) => r[0] === 'ファイル')[1].endsWith('upd.lnk'), true, 'a file detection names the file');
  assert.equal(v.hist[3].rows.find((r) => r[0] === '起動したもの')[1].endsWith('WINWORD.EXE'), true);
  assert.match(v.hist[3].rows.find((r) => r[0] === '行ったこと')[1], /^このアプリを止めました。/);
  assert.match(v.hist[4].rows.find((r) => r[0] === '行ったこと')[1], /止められませんでした/);
  /* the log's third and fourth tab */
  assert.equal(v.log.sus.length, 5);
  assert.equal(v.log.sus[3].what, '文書を開いたら、命令を実行するアプリが動きました (このアプリを止めました)');
  assert.equal(v.log.sus[3].prog, 'powershell.exe');
  assert.deepEqual(v.log.kil.map((r) => [r.prog, r.res]), [['powershell.exe', '止めました'], ['enc.exe', '止められませんでした']]);
  /* the message from the contact */
  assert.equal(v.home.notice.title, '担当の佐藤さんからのお知らせ');
  assert.equal(v.home.notice.text, '1 月 15 日の午後、点検のためにパソコンをお借りします。');
});

test('an important detection of the last 24 hours is open without a click; an older one is closed', () => {
  const s = ok({ kind: 'attention', recent: [det({ t: T - 60, level: 'low' }), det({ t: T - 3600, level: 'critical' }), det({ t: T - 2 * 86400, level: 'high' })] });
  assert.deepEqual(V.view(s).hist.map((d) => d.open), [true, true, false]);
  assert.deepEqual(V.view(s).hist.map((d) => d.badge.text), ['参考', '重要', '重要']);
  assert.equal(V.view(s).home.tiles[3].value, '重要 1 件', 'an old detection is not counted as today\'s');
});

test('what takes the warning down is said only when it is so: a server that does not say whether it was dealt with promises nothing', () => {
  const v = V.view(ok({ kind: 'attention', held: 0, recent: [det()] }));
  assert.match(text(v.home.state.text), /^担当の佐藤さんに記録を送りました。連絡があるまで、そのまま使っていてかまいません。 見つけたもの/);
  assert.doesNotMatch(text(v.home.state.text), /消えます/);
  assert.match(text(V.view(ok({ kind: 'attention', held: 1, recent: [det()] })).home.state.text), /この表示は、担当者が確かめると消えます。/);
});

test('found, but the record has not reached the server: the page does not say it was sent', () => {
  const v = V.view(ok({ kind: 'attention', delivering: 0, recent: [det()] }));
  assert.match(text(v.home.state.text), /^いまは管理サーバにつながらず、記録がまだ届いていません。担当の佐藤さんに知らせてください。/);
  assert.doesNotMatch(text(v.home.state.text), /送りました/);
});

test('stopped: no counts, no log, no answers about the PC, even if old ones are still readable; the history stays', () => {
  const v = V.view(sample('stopped'));
  assert.equal(v.home.state.big, '見守りが止まっています');
  assert.equal(v.home.live, null);
  assert.equal(v.log.feed.rows, null);
  assert.equal(v.log.feed.none, '見守りが止まっているので、記録はありません。');
  assert.deepEqual([v.home.tiles[0].ok, v.home.tiles[0].value], [false, '止まっています']);
  assert.deepEqual([v.home.tiles[1].ok, v.home.tiles[1].value], [false, '使われていません']);
  assert.equal(v.guard.none, '見守りが止まっているので、確かめられません。');
  assert.equal(v.nav.guard, 0);
  assert.equal(v.hist.length, 2);
  assert.equal(v.home.test.disabled, true, 'no test detection can be asked for: nobody would notice it');
  assert.equal(v.about.diag.disabled, true);
  assert.equal(row(v.about.rows, '見守りの方式'), '止まっています');
  assert.equal(row(v.about.rows, '見張りの点検'), null);
});

test('not registered, registration refused, cut off from the network', () => {
  let v = V.view(sample('not_enrolled'));
  assert.equal(v.home.state.big, 'まだ登録されていません');
  assert.deepEqual([v.home.tiles[2].ok, v.home.tiles[2].value], [false, '登録されていません']);
  assert.equal(v.home.contact, null);
  assert.equal(v.about.diag.disabled, true);
  assert.equal(row(v.about.rows, '管理者向け'), null);
  assert.deepEqual([v.home.reg.btn, v.home.reg.disabled], ['登録する', false], 'never registered: the button that opens the setup window');
  v = V.view(ok({ kind: 'not_enrolled', auth_rejected: 1 }));
  assert.equal(v.home.state.big, '登録が無効になっています');
  assert.equal(v.home.tiles[2].value, '登録されていません');
  /* taken off the list in the console: the page says how to come back, and has the button */
  assert.match(v.home.state.text.join(''), /新しい登録コード.*登録し直す/);
  assert.deepEqual([v.home.reg.title, v.home.reg.btn, v.home.reg.cls], ['登録し直す', '登録し直す', '']);
  assert.match(v.home.reg.msg, /管理者の確認/);
  v = V.view(ok({ kind: 'not_enrolled', auth_rejected: 1 }), { regAt: ok().now - 5 });
  assert.match(v.home.reg.msg, /窓を開きました/);
  assert.equal(v.home.reg.disabled, false, 'the prompt may have been declined: it can be pressed again');
  v = V.view(ok({ kind: 'not_enrolled', auth_rejected: 1 }), { regErr: true });
  assert.deepEqual([v.home.reg.cls, /いまは開けません/.test(v.home.reg.msg)], ['ng', true]);
  assert.equal(V.view(ok()).home.reg, null, 'a registered PC has nothing to type');
  assert.equal(V.view(sample('stopped')).home.reg, null);
  v = V.view(sample('isolated'));
  assert.equal(v.home.state.big, 'ネットワークから切り離しています');
  assert.equal(v.home.state.cls, 'bad');
  assert.equal(text(v.home.state.text), '電源は切らずに、担当の佐藤さんに電話してください。');
  v = V.view(Object.assign(sample('isolated'), { contact_name: '' }));
  assert.equal(text(v.home.state.text), '電源は切らずに、担当者に連絡してください。');
});

test('the test detection button', () => {
  const at = T - 5;
  let v = V.view(ok(), { testAt: at });
  assert.deepEqual([v.home.test.disabled, v.home.test.msg], [true, '確かめています…']);
  v = V.view(ok({ recent: [det({ t: at + 1, test: 1, level: 'low', id: 'sheepdog_test_detection' })] }), { testAt: at });
  assert.deepEqual([v.home.test.cls, v.home.test.msg, v.home.test.disabled], ['ok', 'テスト検知を記録しました。見守りは働いています。', false]);
  v = V.view(ok({ recent: [det({ t: at - 600, test: 1 })] }), { testAt: at });
  assert.equal(v.home.test.msg, '確かめています…', 'an older test detection is not this one');
  v = V.view(ok({ now: at + 25 }), { testAt: at });
  assert.deepEqual([v.home.test.cls, v.home.test.msg], ['ng', '合図を出しましたが、記録されませんでした。担当者に知らせてください。']);
  v = V.view(ok({ now: at + 400 }), { testAt: at });
  assert.equal(v.home.test.cls, '', 'long after, the box is as at the start');
  v = V.view(ok(), { testErr: true });
  assert.equal(v.home.test.cls, 'ng');
});

test('sending diagnostic information', () => {
  const at = T - 5;
  let v = V.view(ok());
  assert.equal(v.about.diag.disabled, false);
  assert.match(v.about.diag.msg, /文書やメールの中身、開いたページは入りません。$/);
  v = V.view(ok({ diag_at: T - 7200 }));
  assert.match(v.about.diag.msg, /最後に送ったのは 今日 \d+:\d\d です。$|最後に送ったのは \d+ 月 \d+ 日 \d+:\d\d です。$/);
  v = V.view(ok({ diag_at: T - 7200, diag_failed: 1 }));
  assert.doesNotMatch(v.about.diag.msg, /最後に送った/, 'not sent: the page does not say it was');
  v = V.view(ok(), { diagAt: at });
  assert.deepEqual([v.about.diag.disabled, v.about.diag.msg], [true, '送っています…']);
  v = V.view(ok({ diag_at: at + 3 }), { diagAt: at });
  assert.deepEqual([v.about.diag.cls, v.about.diag.msg], ['ok', '診断情報を送りました。担当者に、送ったことを伝えてください。']);
  v = V.view(ok({ diag_at: at + 3, diag_failed: 1 }), { diagAt: at });
  assert.equal(v.about.diag.cls, 'ng');
  v = V.view(ok({ now: at + 50 }), { diagAt: at });
  assert.equal(v.about.diag.cls, 'ng');
});

test('a message from the contact, also without a name for the contact', () => {
  let v = V.view(ok({ notice: '1 月 15 日の午後、<b>点検</b>をします。', notice_at: T - 60 }));
  assert.equal(v.home.notice.title, '担当の佐藤さんからのお知らせ');
  assert.equal(v.home.notice.text, '1 月 15 日の午後、<b>点検</b>をします。');
  v = V.view(ok({ notice: 'x', notice_at: T - 60, contact_name: '' }));
  assert.equal(v.home.notice.title, '担当者からのお知らせ');
  assert.equal(V.view(ok({ notice: 'x', notice_at: 0 })).home.notice, null);
});

test('how the watching is doing', () => {
  let v = V.view(ok());
  assert.equal(row(v.about.rows, '専用ドライバの版'), '1.1.0.0');
  assert.match(row(v.about.rows, '見張りの点検'), /^異常はありません。/);
  assert.equal(row(v.about.rows, '取りこぼし'), 'ありません。');
  v = V.view(ok({ check_at: 0, drv_ver: '', drv_dropped: -1 }));
  assert.match(row(v.about.rows, '見張りの点検'), /^まだ行っていません。/);
  assert.equal(row(v.about.rows, '専用ドライバの版'), null, 'a driver that does not say its version is not given one');
  assert.equal(row(v.about.rows, '取りこぼし'), null, 'no count of dropped events when it is not known');
  v = V.view(ok({ check_bad: 1 }));
  assert.match(row(v.about.rows, '見張りの点検'), /見張りの一部が働いていないことが分かりました/);
  v = V.view(sample('guard'));
  assert.match(row(v.about.rows, '見張りの点検'), /^点検が止まっています/);
  assert.match(row(v.about.rows, '取りこぼし'), /^1280 件 \(パソコンを起動してから\)/);
  assert.equal(row(v.about.rows, '最後の連絡'), '4 日前');
  assert.equal(row(V.view(ok()).about.rows, 'パソコン名'), 'PC-TANAKA');
  assert.equal(row(V.view(ok()).about.rows, 'バージョン'), '1.0.2.9');
});

test('the admin link is a link only to a web address', () => {
  const link = (server) => { const r = V.view(ok({ server })).about.rows.find((x) => x[0] === '管理者向け'); return r ? r[1][0].a : null; };
  assert.equal(link('https://sheepdog.example.test'), 'https://sheepdog.example.test/lang/ja?next=%2F');
  assert.equal(link('http://127.0.0.1:8099'), 'http://127.0.0.1:8099/lang/ja?next=%2F');
  assert.equal(link('javascript:alert(1)'), null);
  assert.equal(link('data:text/html,x'), null);
  assert.equal(link(' https://x'), null);
});

test('the PC\'s own protection', () => {
  let v = V.view(ok());
  assert.deepEqual(v.guard.win.map((r) => r.state), ['y', 'y', 'y', 'y']);
  assert.deepEqual(v.guard.win.map((r) => r.ic), ['shield', 'wall', 'update', 'guard']);
  assert.equal(v.guard.fine, true);
  assert.equal(v.guard.risky.length, 1);
  assert.equal(v.guard.win[2].text, '6 日前に更新が入りました。');
  assert.equal(v.home.guardNote, 0);
  v = V.view(sample('guard'));
  assert.equal(v.guard.count, 10);
  assert.equal(v.nav.guard, 10);
  assert.equal(v.home.guardNote, 10);
  assert.deepEqual(v.guard.win.map((r) => r.state), ['n', 'n', 'n', 'n']);
  assert.equal(v.guard.risky.length, 5);
  assert.equal(v.guard.fine, false);
  assert.match(v.guard.win[2].text, /^63 日前から更新が入っていません。.*パソコンを再起動してください。$/, 'the sentence is whole');
  const p = (over, on) => { const s = ok(); Object.assign(s.posture, over); Object.assign(s.posture.on, on || {}); return V.view(s).guard; };
  assert.deepEqual(p({ av: -1, fw: -1, wu_days: -1, enc: -1 }).win.map((r) => r.state), ['q', 'q', 'q', 'q'],
    'not known is said as not known, not as fine and not as wrong');
  assert.equal(p({ av: -1, fw: -1, wu_days: -1, enc: -1 }).count, 0);
  assert.equal(p({ wu_days: 0 }).win[2].text, '今日、更新が入りました。');
  assert.equal(p({ wu_days: 40 }).win[2].state, 'y');
  assert.equal(p({ wu_days: 41 }, { wu: 1 }).win[2].state, 'n');
  assert.equal(p({ wu_days: -1 }, { reboot: 1 }).win[2].state, 'n');
  assert.equal(p({ enc: 2 }).win[3].state, 'n');
  assert.match(p({ enc: 2 }).win[3].text, /いまは保護が止まっています/);
  assert.match(V.view(ok()).guard.at, /^最後に確かめたのは 今日 \d+:\d\d です。$|^最後に確かめたのは \d+ 月 \d+ 日/);
});

test('whatever the state says, the view is made and the page stays in plain words', () => {
  for (const name of samples()) {
    const s = sample(name);
    const mine = name === 'markup' ? JSON.stringify(s) : '';
    for (const ui of [{}, { testAt: T - 3, diagAt: T - 3 }, { testErr: true, diagErr: true }]) {
      let all = words(V.view(s, ui));
      if (mine) all = all.split(s.host).join('');          /* what the sample itself put in is not the page's wording */
      for (const j of JARGON) assert.equal(all.includes(j), false, name + ' says ' + j);
    }
  }
  const html = fs.readFileSync(path.join(UI, 'index.html'), 'utf8');
  for (const j of JARGON) assert.equal(html.includes(j), false, 'index.html says ' + j);
  /* nothing at all, and nonsense, still make a page */
  for (const s of [undefined, null, {}, { recent: 'x', live: 3, posture: 'y' }, { kind: 'nonsense', recent: [{}], live: { f: [{}] }, posture: {} }]) {
    const v = V.view(s);
    assert.equal(typeof v.home.state.big, 'string');
    assert.equal(v.home.tiles.length, 4);
  }
});

test('names with markup in them are handed on as they are: text, for the page to set as text', () => {
  const s = sample('markup');
  const v = V.view(s);
  const x = s.host;
  assert.equal(row(v.about.rows, 'パソコン名'), x);
  assert.equal(v.home.notice.text, x);
  assert.equal(v.home.contact.phone, x);
  assert.equal(v.hist[0].title, x);
  assert.equal(v.log.feed.rows[0].s.startsWith(x), true);
  assert.equal(v.about.rows.find((r) => r[0] === '管理者向け'), undefined, 'javascript: is not something to click');
  /* a link is only ever one the view itself wrote */
  const links = [];
  (function walk(o) { if (o && typeof o === 'object') { if (typeof o.a === 'string') links.push(o.a); Object.keys(o).forEach((k) => walk(o[k])); } })(v);
  assert.deepEqual(links, ['#hist']);
});

/* ---- the programs that are running (/api/apps) ---- */
const appsSample = () => JSON.parse(fs.readFileSync(path.join(UI, 'sample-apps.json'), 'utf8'));
const app = (over) => Object.assign({ s: 2, k: 0, c: 1, t: T - 100, f: T - 40 * 86400, b: 0, p: 'C:\\Program Files\\A\\a.exe', n: 'A', o: 'A Corp' }, over || {});
const list = (apps, over) => Object.assign({ now: T, new_days: 7, at: T - 3, since: T - 60 * 86400, hidden: 0, cut: 0, apps }, over || {});

test('running programs: the sample is shown whole, each in the lists it belongs to', () => {
  const v = V.apps(appsSample());
  assert.equal(v.none, '');
  assert.equal(v.sum[0], 'いま 13 種類のアプリが動いています (そのうち 3 種類は Windows の部品)。');
  assert.deepEqual(v.lists.win.map((r) => r.name), ['Host Process for Windows Services', 'Runtime Broker', 'エクスプローラー']);
  assert.equal(v.lists.main.length, 10, 'every running program that is not a part of Windows');
  assert.equal(v.lists.main.some((r) => r.state === 'いまは動いていません'), false, 'only what runs now');
  assert.deepEqual(v.tabs, { check: 5, main: 10, fresh: 7, unk: 5, win: 3, mine: 0 }, 'the number at each list is its length');
  /* where the page opens: of what runs now, what deserves a look - nobody can name who made it, or it is new here */
  assert.deepEqual(v.lists.check.map((r) => r.name), v.lists.main.filter((r) => r.flag).map((r) => r.name));
  assert.equal(v.lists.check.every((r) => r.count > 0 && (r.trust === 'unk' || r.badges.some((b) => b.text === '初めて'))), true);
  assert.equal(v.lists.check[0].trust, 'unk', 'the ones nobody can name come first');
  assert.equal(v.stale, false);
  assert.equal(v.at, '最後の確認: 4 秒前');
  for (const bad of JARGON) assert.equal(words(v).includes(bad), false, bad);
});

test('running programs: who made it, in words', () => {
  const one = (over) => V.apps(list([app(over)])).lists;
  assert.equal(one({}).main[0].maker, 'A Corp');
  assert.equal(one({ o: '' }).main[0].maker, '名前のない発行元');
  assert.equal(one({ k: 1, o: 'Microsoft Corporation' }).main[0].maker, 'Microsoft Corporation');
  assert.equal(one({ k: 2, o: 'Microsoft Corporation' }).win[0].maker, 'Microsoft (Windows の部品)');
  assert.equal(one({ k: 2 }).main.length, 0, 'a part of Windows is in its own list');
  assert.equal(one({ k: 3, o: 'B Inc' }).main[0].maker, 'B Inc (Microsoft Store などから入れたアプリ)');
  assert.equal(one({ k: 3, o: 'B Inc' }).main[0].badges.length, 0, 'a program from a package is not one nobody can name');
  assert.equal(one({ s: 1, o: '' }).main[0].maker, '分かりません (署名がありません)');
  assert.equal(one({ s: 3, o: '' }).main[0].maker, '分かりません (署名はありますが、Windows が認めていません)');
  assert.equal(one({ s: 0, o: '' }).main[0].maker, '確かめられませんでした');
  assert.equal(one({ s: 1, k: 2, o: '' }).main.length, 1, 'no signature: never taken for a part of Windows, whatever else is said');
  /* the row says it once, in its second line (no badge beside it that says the same) */
  assert.deepEqual([one({ s: 1 }).main[0].badges, one({ s: 1 }).main[0].pub, one({ s: 1 }).main[0].trust], [[], '発行元が分かりません', 'unk']);
  assert.equal(one({ s: 3 }).main[0].pub, '発行元が分かりません');
  assert.equal(one({ s: 0 }).main[0].pub, '発行元を確かめられませんでした');
  assert.deepEqual([one({}).main[0].pub, one({ o: '' }).main[0].pub, one({ k: 3, o: 'B Inc' }).main[0].pub, one({ k: 2 }).win[0].pub],
    ['A Corp', '名前のない発行元', 'B Inc', 'Windows の部品'], 'the short form: the name alone');
  assert.equal(one({ s: 1 }).check.length, 1, 'nobody can name who made it: on the list the page opens with');
  assert.equal(one({}).check.length, 0, 'a program with a publisher that was here before: not on it');
  assert.equal(one({ s: 1, c: 0 }).check.length, 0, 'only what runs now');
  assert.deepEqual(one({ s: 3 }).unk.length, 1);
  assert.deepEqual(one({ s: 0 }).main[0].badges, [], 'a file that could not be read is not called unsigned');
  assert.equal(one({ s: 0 }).unk.length, 0);
});

test('running programs: the name, the file, the folder, how many', () => {
  const r = (over) => V.apps(list([app(over)])).lists.main[0];
  assert.deepEqual([r({}).name, r({}).file, r({}).where], ['A', 'a.exe', 'C:\\Program Files\\A']);
  assert.deepEqual([r({ n: '' }).name, r({ n: '' }).file], ['a.exe', ''], 'no description: the file name, once');
  assert.equal(r({ n: 'a.exe' }).file, '');
  assert.equal(r({ c: 1 }).state, '動いています');
  assert.equal(r({ c: 14 }).state, '14 個 動いています');
  assert.equal(V.apps(list([app({ c: 0, f: T - 100 })])).lists.fresh[0].state, 'いまは動いていません');
  assert.equal(V.apps(list([app({ c: 0, f: T - 100 })])).lists.main.length, 0);
});

test('running programs: first seen', () => {
  const v = (over, l) => V.apps(list([app(over)], l));
  assert.match(v({ f: T - 3600 }).lists.main[0].first, /^今日 \d+:\d\d$/);
  assert.deepEqual(v({ f: T - 3600 }).lists.main[0].badges.map((b) => b.text), ['初めて']);
  assert.equal(v({ f: T - 3600 }).tabs.fresh, 1);
  assert.equal(v({ f: T - 8 * 86400 }).tabs.fresh, 0, 'after seven days it is not new any more');
  assert.equal(v({ f: T - 2 * 86400 }, { new_days: 1 }).tabs.fresh, 0, 'the tray says how long');
  assert.equal(v({ f: T - 3600, b: 1 }).tabs.fresh, 0, 'what was there when the record began is not called new');
  assert.equal(v({ f: T - 3600, b: 1 }).lists.main[0].first, '記録を始める前から');
  assert.equal(v({ f: 0 }).lists.main[0].first, '');
  assert.equal(v({ f: 0 }).tabs.fresh, 0);
  /* the order: nobody can name the publisher, then new here, then by name */
  const order = V.apps(list([app({ n: 'b' }), app({ n: 'a' }), app({ n: 'z', f: T - 60 }), app({ n: 'y', s: 1 })])).lists.main.map((r) => r.name);
  assert.deepEqual(order, ['y', 'z', 'a', 'b']);
  const fresh = V.apps(list([app({ n: 'old', f: T - 5000 }), app({ n: 'new', f: T - 50, c: 0 })])).lists.fresh.map((r) => r.name);
  assert.deepEqual(fresh, ['new', 'old'], 'newest first, running or not');
});

test('running programs: what the page says around the list', () => {
  assert.equal(V.apps(list([app()])).sum.length, 1);
  assert.equal(V.apps(list([app()])).sum[0], 'いま 1 種類のアプリが動いています。');
  assert.match(V.apps(list([app()], { since: T - 86400 })).sum[1], /^この記録を始めたのは .+ です。/);
  assert.equal(V.apps(list([app()], { hidden: 3 })).sum[1], 'ほかの人のフォルダにあるアプリ 3 種類は、ここには出していません。');
  assert.equal(V.apps(list([app()], { cut: 9 })).sum[1], '数が多いので、9 種類は出していません。');
  assert.match(V.apps(list([app()], { at: T - 600 })).at, /^アプリの確認が止まっています \(最後は 10 分前\)。/);
  assert.equal(V.apps(list([app()], { at: 0 })).at, '');
  assert.equal(V.apps(list([])).lists.main.length, 0);
  assert.match(V.apps(list([])).empty.fresh, /^この 7 日のあいだに/);
});

test('running programs: no list (stopped, an older service, nonsense) is said, never made up', () => {
  for (const d of [null, undefined, {}, { apps: null }, { now: T, apps: 'x' }, 7, 'x']) {
    const v = V.apps(d);
    assert.match(v.none, /^いまは出せません。/);
    assert.deepEqual(v.lists, { check: [], main: [], fresh: [], unk: [], win: [] });
  }
  const v = V.apps({ now: T, apps: [null, 3, 'x', {}, { p: 7 }, { p: 'C:\\x\\ok.exe' }] });
  assert.deepEqual(v.lists.fresh.concat(v.lists.main, v.lists.unk, v.lists.win).map((r) => r.name), [], 'rows that are not rows are left out; one with nothing but a path is not running');
  assert.equal(V.apps({ now: T, apps: [{ p: 'C:\\x\\ok.exe', c: 2 }] }).lists.main[0].maker, '確かめられませんでした');
});

test('running programs: names with markup in them are handed on as they are', () => {
  const v = V.apps(appsSample());
  const r = v.lists.fresh.find((x) => x.name === '<b>請求書</b>');
  assert.equal(r.file, '<img src=x onerror=alert(1)>.exe');
  assert.equal(r.where, 'C:\\Users\\tanaka\\Downloads');
});

test('running programs: what a card is made from', () => {
  const r = (over) => { const l = V.apps(list([app(over)])).lists; return l.main[0] || l.win[0] || l.fresh[0]; };
  assert.deepEqual([r({}).trust, r({ k: 1 }).trust, r({ k: 2 }).trust, r({ k: 3 }).trust, r({ s: 1 }).trust, r({ s: 3 }).trust, r({ s: 0 }).trust],
    ['ok', 'ms', 'ms', 'store', 'unk', 'unk', 'na']);
  assert.equal(r({ n: 'google Chrome' }).mark, 'G');
  assert.equal(r({ n: '  会計くん' }).mark, '会');
  assert.equal(r({ n: '😀 app' }).mark, '😀', 'a character of two halves is not cut in two');
  assert.equal(r({ n: '', p: 'C:\\x\\tool.exe' }).mark, 'T');
  assert.deepEqual([r({ c: 1 }).short, r({ c: 14 }).short, r({ c: 0, f: T - 60 }).short], ['動作中', '14 個', '終了']);
  assert.deepEqual([r({}).flag, r({ s: 1 }).flag, r({ f: T - 60 }).flag], [false, true, true], 'unsigned or new here: worth a look');
  assert.equal(r({}).key, 'C:\\Program Files\\A\\a.exe');
  assert.match(r({ t: T - 3600 }).since, /^今日 /);
  assert.equal(r({ c: 0, f: T - 60, t: T - 3600 }).since, '', 'a program that has ended is not running since anything');
  assert.equal(V.apps(list([app()], { at: T - 600 })).stale, true);
});

test('running programs: narrowing the list down', () => {
  const rows = V.apps(appsSample()).lists.main;
  assert.equal(V.appsFind(rows, '').length, rows.length);
  assert.equal(V.appsFind(rows, '   ').length, rows.length);
  assert.deepEqual(V.appsFind(rows, 'chrome').map((r) => r.name), ['Google Chrome']);
  assert.deepEqual(V.appsFind(rows, 'GOOGLE llc').map((r) => r.name), ['Google Chrome'], 'every word, in any case, anywhere in the row');
  assert.deepEqual(V.appsFind(rows, 'downloads').map((r) => r.name), ['PDF Tool Setup'], 'also by where it is');
  assert.equal(V.appsFind(rows, 'microsoft corporation').length, 2);
  assert.equal(V.appsFind(rows, 'store').length, 1, 'also by what is said about the publisher');
  assert.deepEqual(V.appsFind(rows, 'no-such-thing'), []);
  assert.deepEqual(V.appsFind(null, 'x'), []);
  assert.equal(V.appsFind(rows, '<img').length, 0);
});

/* ---- what the person asks at a program: do not let it start, put it away (src/ask.c) ---- */
test('running programs: what may be asked at a program, and for which ones', () => {
  const K = '0123456789abcdef', K2 = 'fedcba9876543210';
  const mine = { last: 0, last_name: '', stops: [], kept: [] };
  let v = V.apps(list([app({ i: K }), app({ p: 'C:\\Windows\\explorer.exe', n: 'Explorer', k: 2, i: K2, x: 1 })], { mine }));
  assert.equal(v.mine.can, true);
  assert.equal(v.lists.main[0].act, K, 'a program: by the key that came with it');
  assert.equal(v.lists.win[0].act, '', 'a part of Windows: nothing to ask');
  v = V.apps(list([app({ i: K })]));
  assert.equal(v.mine.can, false);
  assert.equal(v.lists.main[0].act, '', 'nobody to ask (no monitoring process, or an older one): no buttons');
  v = V.apps(list([app()], { mine }));
  assert.equal(v.lists.main[0].act, '', 'no key, nothing to point at');
});

test('running programs: the lists of what is stopped and what is put away', () => {
  const K = '0123456789abcdef';
  const mine = { last: T - 50, last_name: 'a.exe',
    stops: [{ i: K, p: 'c:\\program files\\a\\A.EXE', a: T - 86400, n: 3, l: T - 50 }, { i: 'zz', p: 'C:\\x.exe' }, { i: K, p: '' }, null,
            { i: 'aaaaaaaaaaaaaaaa', p: 'C:\\tools\\<b>.exe', a: T - 10, n: 0, l: 0 }],
    kept: [{ i: '6641e98cc6cde73e', p: 'C:\\Users\\tanaka\\Downloads\\setup.exe', a: T - 3600, z: 254464, m: 1 }, { i: '../x', p: 'C:\\y.exe' }] };
  const v = V.apps(list([app({ i: K, c: 0 })], { mine }));
  assert.deepEqual(v.mine.stops.map((s) => [s.id, s.name, s.where]), [[K, 'A.EXE', 'c:\\program files\\a'], ['aaaaaaaaaaaaaaaa', '<b>.exe', 'C:\\tools']]);
  assert.match(v.mine.stops[0].times, /^3 回 止めました/);
  assert.equal(v.mine.stops[1].times, 'それから、まだ起動していません');
  assert.deepEqual(v.mine.kept.map((s) => [s.id, s.name, s.size]), [['6641e98cc6cde73e', 'setup.exe', '249 KB']]);
  assert.equal(v.tabs.mine, 3);
  const row = V.apps(list([app({ i: K })], { mine })).lists.main[0];
  assert.equal(row.stopId, K, 'the program in the list of running ones knows it is on the list, whatever the capitals');
  assert.equal(row.badges.some((b) => b.text === '起動させない'), true);
  /* their pictures: the keys a newer tray sends by id; a file that was put away has none */
  assert.deepEqual(v.mine.stops.map((s) => [s.mark, s.pic]), [['A', ''], ['<', '']], 'no pictures from a tray that sends no keys: the first letter stands in');
  const P = 'feedfacefeedface';
  const w = V.apps(list([app({ i: K, c: 0 })], { mine, mpics: { [K]: P, aaaaaaaaaaaaaaaa: '"><img src=x>', '6641e98cc6cde73e': P } })).mine;
  assert.deepEqual(w.stops.map((s) => s.pic), [P, ''], 'a key is taken only when it is one');
  assert.equal(w.kept[0].pic, '', 'a file that was put away has no picture');
  for (const bad of [null, 'x', 3, [], { [K]: null }, { [K]: {} }])
    assert.doesNotThrow(() => V.apps(list([app()], { mine, mpics: bad })));
  for (const bad of [null, 'x', 3, { stops: 'x', kept: {} }, { stops: [1, 'a', {}] }, { org: 'x' }, { org: [null, 1, { i: 'zz', p: 'C:\\x.exe' }] }])
    assert.doesNotThrow(() => V.apps(list([app()], { mine: bad })));
});

test('running programs: what the contact stopped from the console is shown, with nothing to press', () => {
  const K = '0123456789abcdef', O = 'fedcba9876543210';
  const p = app({ i: K }).p;
  const mine = { last: 0, last_name: '', stops: [{ i: K, p: p, a: T - 86400, n: 0, l: 0 }], kept: [],
    org: [{ i: O, p: p.toUpperCase(), a: T - 7200, n: 2, l: T - 60 }, { i: 'zz', p: 'C:\\x.exe' }, null, { i: O, p: '' }] };
  const v = V.apps(list([app({ i: K })], { mine }));
  assert.deepEqual(v.mine.org.map((s) => [s.id, s.name]), [[O, p.toUpperCase().split('\\').pop()]]);
  assert.match(v.mine.org[0].times, /^2 回 止めました/);
  assert.equal(v.tabs.mine, 2, 'counted with the person\'s own');
  const row = v.lists.main[0];
  assert.deepEqual(row.badges.filter((b) => /止め|起動させない/.test(b.text)).map((b) => b.text), ['担当者が止めています'], 'the contact\'s entry is the one named');
  assert.equal(V.apps(list([app({ i: K })], { mine: { stops: [], kept: [] } })).mine.org.length, 0, 'an older monitoring process says nothing of it');
});

test('running programs: the question before it is done, and the answer in words', () => {
  const q = V.doAsk('stop', 'メモ帳', 2);
  assert.match(q.title, /メモ帳.*起動させない/);
  assert.match(q.text, /いま動いている 2 個も止めます/);
  assert.match(q.note, /あなたが起動したものだけ/);
  assert.equal(V.doAsk('stop', 'A', 0).text.includes('いま動いている'), false);
  assert.match(V.doAsk('keep', 'A', 1).text, /元の場所に戻せます/);
  assert.equal(V.doAsk('delete', 'A', 1), null);
  assert.match(V.said(true, 'stops: on 0123456789abcdef stopped=2'), /起動させないようにしました。いま動いていた 2 個も止めました/);
  assert.equal(V.said(true, 'stops: on 0123456789abcdef stopped=0'), '起動させないようにしました。解除するときは、「止めているもの」から。');
  assert.match(V.said(true, 'stops: off 0123456789abcdef'), /解除しました/);
  assert.match(V.said(true, 'vault: put 6641e98cc6cde73e ' + 'ab'.repeat(32) + ' 254464 stopped=1'), /^隔離しました。動いていた 1 個も止めました。/);
  assert.match(V.said(true, 'vault: back 6641e98cc6cde73e'), /元の場所に戻しました/);
  assert.match(V.said(false, 'vault: no such file, or not yours to move'), /あなたの権限では.*担当者/);
  assert.match(V.said(false, 'vault: not yours to put back'), /ここへは戻せません/);
  assert.match(V.said(false, 'stops: part of Windows'), /Windows の部品/);
  assert.match(V.said(false, 'stops: shows this page'), /この画面を出しているブラウザ/);
  assert.match(V.said(false, 'vault: in use (err=32)'), /いま使われていて/);
  assert.match(V.said(false, 'vault: could not be opened (err=5)'), /^できませんでした。 \(vault: could not be opened \(err=5\)\)$/);
  assert.equal(V.said(false, ''), 'できませんでした。');
  assert.equal(V.said(false, undefined), 'できませんでした。');
});

test('a program stopped because the person asked: said as their own doing, and that it stays on this PC', () => {
  const s = sample('ok');
  s.recent = [det({ id: 'user_stop', level: 'low', act: 1, ja: '「起動させない」にしてあるアプリが起動したので、止めました' })];
  const d = V.view(s).hist[0];
  assert.match(row(d.rows.map((r) => [r[0], [String(r[1])]]), '行ったこと'), /あなたが「起動させない」にした.*このパソコンの中だけ/);
  assert.equal(d.badge.text, '参考');
});

/* ---- the pictures of the files (/api/icon/<key>) ---- */
test('a file\'s picture: only a key the PC gave is passed on', () => {
  const K = '0123456789abcdef';
  const one = (i) => V.apps(list([app({ i: i })])).lists.main[0].pic;
  assert.equal(one(K), K);
  for (const bad of [undefined, null, '', 'C:\\Windows\\explorer.exe', '../app.js', '0123456789ABCDEF', K + '0', K.slice(1), K + '/x', 'javascript:alert(1)', 12, {}, [K]])
    assert.equal(one(bad), '', JSON.stringify(bad));
  const s = sample('ok');
  s.recent = [det({ ic: K }), det({ t: T - 700, ic: 'https://example.com/a.ico' }), det({ t: T - 800 })];
  const v = V.view(s);
  assert.deepEqual(v.hist.map((d) => d.pic), [K, '', '']);
  assert.deepEqual(v.home.last.map((d) => d.pic), [K, '', '']);
  assert.equal(JSON.stringify(v).includes('example.com'), false, 'an address is never passed on as a picture');
});

/* ---- the devices on the network (/api/net) ---- */
const netSample = () => JSON.parse(fs.readFileSync(path.join(UI, 'sample-net.json'), 'utf8'));

test('running programs: which program started which', () => {
  const C = 'c1a0de0000000001', B = 'ba5400000000000b', A = 'a3c000000000000a', X = 'eeee00000000000e';
  const rows = [
    app({ p: 'C:\\Users\\a\\AppData\\Roaming\\Claude\\claude.exe', n: 'Claude', o: 'Anthropic, PBC', i: C }),
    app({ p: 'C:\\Program Files\\Git\\usr\\bin\\bash.exe', n: '', s: 1, o: '', i: B, y: [C] }),
    app({ p: 'C:\\Program Files\\Git\\usr\\bin\\awk.exe', n: '', s: 1, o: '', i: A, y: [B, C, X] }),
  ];
  const by = (name) => { const l = V.apps(list(rows)).lists; return l.main.concat(l.win).find((r) => r.name === name); };
  assert.deepEqual(by('Claude').by, [], 'nothing known: nothing said');
  assert.equal(by('Claude').line, '');
  assert.deepEqual(by('bash.exe').by, [{ name: 'Claude', file: 'claude.exe', pic: C }]);
  assert.equal(by('bash.exe').line, '', 'one step is said by the row itself');
  assert.deepEqual(by('awk.exe').by.map((w) => w.name), ['bash.exe', 'Claude'], 'the one noticed last first; one that is not on the list is not named');
  assert.equal(by('awk.exe').line, 'Claude → bash.exe → awk.exe');
  /* in the row: what started it, in words; and where the line begins (under whose name it is folded) */
  assert.deepEqual([by('Claude').from, by('bash.exe').from, by('awk.exe').from], ['', 'Claude から起動', 'bash.exe ほか 1 から起動']);
  assert.deepEqual([by('Claude').root, by('bash.exe').root, by('awk.exe').root], [null, { name: 'Claude', pic: C }, { name: 'Claude', pic: C }]);
  /* nonsense from the PC: no row names itself, none twice, nothing loops, three at most */
  const odd = V.apps(list([app({ i: C, n: 'self', y: [C, C] }), app({ p: 'C:\\x\\p.exe', i: B, n: 'p', y: [A] }), app({ p: 'C:\\x\\q.exe', i: A, n: 'q', y: [B, B, 7, null, 'zz'] })])).lists.main;
  assert.deepEqual(odd.find((r) => r.name === 'self').by, []);
  assert.deepEqual(odd.find((r) => r.name === 'q').by.map((w) => w.name), ['p']);
  assert.equal(odd.find((r) => r.name === 'q').line, '', 'two that name each other: no line of them');
  for (const y of [null, 7, 'x', {}, [[]], [{}]]) assert.deepEqual(V.apps(list([app({ i: C, y })])).lists.main[0].by, []);
  /* a name with markup in it stays text */
  const m = V.apps(list([app({ i: C, n: '<b>x</b>' }), app({ p: 'C:\\x\\c.exe', n: 'child', i: B, y: [C] })])).lists.main.find((r) => r.name === 'child');
  assert.equal(m.by[0].name, '<b>x</b>');
});

test('running programs: a part of Windows that only hands a start over is not named as what started it', () => {
  const O = '0be0000000000001', E = 'e8b1000000000002', D = 'de7e000000000003', S = '5e70000000000004', P = '9ef0000000000005', W = '70ad000000000006';
  const rows = [
    app({ p: 'C:\\Windows\\explorer.exe', n: 'エクスプローラー', s: 2, k: 2, x: 1, i: E }),
    app({ p: 'C:\\Windows\\System32\\OpenWith.exe', n: 'アプリの選択', s: 2, k: 2, x: 1, i: O, y: [E] }),
    app({ p: 'C:\\Program Files\\Microsoft Visual Studio\\devenv.exe', n: 'Microsoft Visual Studio 2022', s: 2, k: 1, i: D, y: [O] }),
    app({ p: 'C:\\Program Files\\Microsoft Visual Studio\\ServiceHub.exe', n: 'Microsoft.ServiceHub.Controller', s: 2, k: 1, i: S, y: [D] }),
    app({ p: 'C:\\Program Files\\Microsoft Visual Studio\\PerfWatson2.exe', n: '', s: 2, k: 1, i: P, y: [D] }),
    app({ p: 'C:\\Program Files\\Editor\\word.exe', n: 'Editor', s: 2, k: 0, i: W }),
  ];
  const all = (rs) => { const l = V.apps(list(rs)).lists; return l.main.concat(l.win); };
  const by = (name) => all(rows).find((r) => r.name === name);
  /* the program the person chose stands by itself: 「アプリの選択」 and the desktop behind it started nothing of their own */
  assert.deepEqual([by('Microsoft Visual Studio 2022').by, by('Microsoft Visual Studio 2022').from, by('Microsoft Visual Studio 2022').root], [[], '', null]);
  /* what it started is under ITS name */
  assert.deepEqual(by('Microsoft.ServiceHub.Controller').root, { name: 'Microsoft Visual Studio 2022', pic: D });
  assert.equal(by('PerfWatson2.exe').from, 'Microsoft Visual Studio 2022 から起動');
  assert.equal(by('PerfWatson2.exe').line, '', 'the line does not go on to the part that handed over');
  const g = V.appsGroup(all(rows)).filter((e) => e.group).map((e) => [e.group.name, e.group.rows.length]);
  assert.deepEqual(g, [['Microsoft Visual Studio 2022', 2]]);
  /* a program opened from another one through 「アプリの選択」: the other one is what started it */
  const via = rows.slice();
  via[1] = app({ p: 'C:\\Windows\\System32\\OpenWith.exe', n: 'アプリの選択', s: 2, k: 2, x: 1, i: O, y: [W] });
  assert.deepEqual(all(via).find((r) => r.name === 'Microsoft Visual Studio 2022').by.map((w) => w.name), ['Editor']);
  assert.equal(all(via).find((r) => r.name === 'PerfWatson2.exe').line, 'Editor → Microsoft Visual Studio 2022 → PerfWatson2.exe');
  /* only the real part of Windows is passed over: a file that merely has its name is named */
  const fake = rows.slice();
  fake[1] = app({ p: 'C:\\Users\\a\\Downloads\\OpenWith.exe', n: '', s: 1, k: 0, i: O });
  assert.equal(all(fake).find((r) => r.name === 'Microsoft Visual Studio 2022').from, 'OpenWith.exe から起動');
  /* parts that name each other do not go round for ever */
  const loop = rows.slice();
  loop[0] = app({ p: 'C:\\Windows\\explorer.exe', n: 'エクスプローラー', s: 2, k: 2, x: 1, i: E, y: [O] });
  assert.deepEqual(all(loop).find((r) => r.name === 'Microsoft Visual Studio 2022').by, []);
});

test('running programs: what one program started is folded under its name', () => {
  const C = 'c1a0de0000000001', G = '91700000000000aa', K = (n) => ('000000000000000' + n.toString(16)).slice(-16).replace(/^0/, 'f');
  const tool = (name, i, y, over) => app(Object.assign({ p: 'C:\\Program Files\\Git\\usr\\bin\\' + name, n: '', s: 1, o: '', i: K(i), y: y }, over));
  const d = list([
    app({ p: 'C:\\Users\\a\\AppData\\Local\\Claude\\claude.exe', n: 'Claude', i: C }),
    app({ p: 'C:\\Program Files\\Git\\git.exe', n: 'Git for Windows', i: G }),
    tool('bash.exe', 1, [C]), tool('awk.exe', 2, [K(1)]), tool('sed.exe', 3, [K(1)]),
    tool('iconv.exe', 4, [G]), tool('ssh.exe', 5, [G], { s: 2, o: 'Somebody', f: T - 60 }),
    app({ p: 'C:\\Users\\a\\Downloads\\alone.exe', n: '', s: 1, o: '', i: K(6) }),
    tool('once.exe', 7, [K(6)]),
  ]);
  const g = V.appsGroup(V.apps(d).lists.check);
  /* the rows that stand alone first (nothing started them, or they are the only one of their line), then the groups, the largest first */
  assert.deepEqual(g.map((x) => x.row ? x.row.name : x.group.name + ':' + x.group.rows.map((r) => r.name).join(',')),
    ['alone.exe', 'once.exe', 'Claude:awk.exe,bash.exe,sed.exe', 'Git for Windows:iconv.exe,ssh.exe']);
  const claude = g[2].group, git = g[3].group;
  assert.deepEqual([claude.count, claude.note, claude.pic, claude.mark], ['3 種類', 'どれも発行元が分かりません', C, 'C']);
  assert.deepEqual([git.count, git.note], ['2 種類', 'うち 1 種類は発行元が分かりません']);
  assert.equal(g.reduce((n, x) => n + (x.row ? 1 : x.group.rows.length), 0), V.apps(d).tabs.check, 'nothing is left out: the number at the list is every row, folded or not');
  assert.deepEqual(V.appsGroup([]), []);
  assert.deepEqual(V.appsGroup(null), []);
  /* narrowing down goes by what started it, too */
  assert.deepEqual(V.appsFind(V.apps(d).lists.check, 'windows から起動').map((r) => r.name).sort(), ['iconv.exe', 'ssh.exe']);
});

test('devices: who is here, who is new, who is gone', () => {
  const v = V.net(netSample());
  assert.equal(v.none, '');
  assert.deepEqual(v.tabs, { here: 9, fresh: 4, gone: 2, blocked: 0 });
  assert.equal(v.head, 'いま 9 台の機器が、このパソコンと同じネットワークにつながっています。');
  assert.equal(v.at, '最後の確認: 40 秒前');
  /* here: the new ones first, then the router, this PC, the rest by address */
  assert.deepEqual(v.lists.here.map((r) => r.ip.split('.')[3]), ['61', '64', '66', '1', '57', '19', '21', '23', '30']);
  const router = v.lists.here[3], self = v.lists.here[4], phone = v.lists.here[0], nameless = v.lists.here[7];
  assert.deepEqual([router.name, router.sub, router.icon, router.trust, router.badges.map((b) => b.text)], ['RTR830', 'YAMAHA CORPORATION', 'router', 'ms', ['ルーター']]);
  assert.deepEqual([self.icon, self.badges.map((b) => b.text), self.fresh], ['pc', ['このパソコン'], false]);
  assert.deepEqual([phone.name, phone.icon, phone.trust, phone.badges.map((b) => b.text)], ['名前の分からない機器', 'phone', 'unk', ['初めて']]);
  assert.match(phone.vendor, /^分かりません \(機器が自分で決めた番号/);
  assert.deepEqual([nameless.name, nameless.sub, nameless.first], ['I-O DATA DEVICE,INC.', '', 'もとからある機器'], 'no name of its own: the maker stands for it');
  assert.deepEqual(v.lists.fresh.map((r) => r.ip.split('.')[3]), ['61', '64', '66', '70'], 'the newest first; one that has left again is still one that was new');
  assert.deepEqual(v.lists.gone.map((r) => [r.ip.split('.')[3], r.trust, r.short, r.fresh]), [['70', 'unk', 'いまはいません', true], ['242', 'na', 'いまはいません', false]]);
  assert.equal(v.lists.gone.some((r) => r.last === ''), false, 'when each was last seen is said');
  assert.equal(v.lists.here.find((r) => r.ip.endsWith('.66')).name, '<img src=x onerror=alert(1)>', 'a name is text, whatever it looks like');
  assert.match(v.notes[0], /^初めて見る機器がつながると/);
  assert.match(v.notes[1], /ルーターは 192\.168\.200\.1 です。$/);
});

test('devices: the ones this PC is not to talk with', () => {
  const d = netSample();
  const cam = d.devs.find((x) => x.i.endsWith('.23')), disk = d.devs.find((x) => x.i.endsWith('.19')), gone = d.devs.find((x) => x.i.endsWith('.242'));
  /* no list of them (an older monitoring process, or it cannot be asked now): no button anywhere */
  const without = V.net(d);
  assert.equal(without.canBlock, false);
  assert.equal(without.lists.here.concat(without.lists.gone).some((r) => r.canBlock || r.block), false);
  /* an empty list: a button at every device but this PC and the router */
  const none = V.net(Object.assign({}, d, { blocked: [] }));
  assert.deepEqual(none.lists.here.filter((r) => !r.canBlock).map((r) => r.badges.map((b) => b.text).join()).sort(), ['このパソコン', 'ルーター']);
  assert.equal(none.lists.gone.every((r) => r.canBlock), true, 'a device that is away can be put on the list too');
  assert.equal(none.tabs.blocked, 0);
  assert.equal(none.empty.blocked, 'ブロックしている機器はありません。');
  const v = V.net(Object.assign({}, d, { blocked: [
    { i: '00000000000000a1', m: cam.m, n: 'cam', t: d.now - 7200, w: 0, x: 0, a: [cam.i, 'fe80::23'] },
    { i: '00000000000000a2', m: cam.m.toUpperCase(), n: 'cam', t: d.now - 90000, w: 1, x: 0, a: [cam.i] },
    { i: '00000000000000b1', m: disk.m, n: 'disk', t: d.now - 60, w: 1, x: 0, a: [disk.i] },
    { i: '00000000000000c1', m: gone.m, n: 'old', t: d.now - 60, w: 2, x: 0, a: [] },
    { i: '00000000000000d1', m: '00:11:22:33:44:55', n: '<b>box</b>', t: d.now - 60, w: 0, x: 0, a: [] },
    { i: '00000000000000e1', m: d.devs.find((x) => x.r).m, n: 'router', t: d.now - 60, w: 1, x: 1, a: [] },
    { i: 'nonsense', m: cam.m, w: 0 }, { i: '00000000000000f1', m: 'not a mac', w: 0 }, null, 5, 'x'] }));
  assert.equal(v.tabs.blocked, 5, 'one line a device, however many put it on the list; what is no entry is passed over');
  const at = (n) => v.lists.here.concat(v.lists.gone).find((r) => r.ip.endsWith('.' + n));
  /* yours and the contact's: you can take yours off */
  assert.deepEqual([at(23).block.id, at(23).block.on, at(23).block.cant, at(23).canBlock], ['00000000000000a1', true, '', false]);
  assert.equal(at(23).block.who, 'あなたと、担当者がブロックしました (' + V.day(d.now - 90000, d.now) + ')。', 'who, and since the earlier of the two');
  assert.equal(at(23).block.state, 'このパソコンとのあいだの通信を止めています。');
  assert.equal(at(23).badges.some((b) => b.text === 'ブロック中' && b.cls === 'hi'), true);
  /* the contact's alone: nothing to press here, it is blocked already */
  assert.deepEqual([at(19).block.id, at(19).block.cant, at(19).canBlock], ['', '担当者がブロックした機器は、ここでは解除できません。', false]);
  assert.match(at(19).block.who, /^担当者がブロックしました/);
  /* somebody else's, and the device is away */
  assert.deepEqual([at(242).block.id, at(242).block.on, at(242).block.cant], ['', false, 'ブロックした人か、担当者が解除できます。']);
  assert.match(at(242).block.who, /^このパソコンのほかの人がブロックしました/);
  assert.match(at(242).block.state, /^いまはつながっていないので/);
  /* the router on the contact's list: said to be left alone, and no button */
  const router = v.lists.here.find((r) => r.router);
  assert.deepEqual([router.block.kept, router.block.on, router.canBlock], [true, false, false]);
  assert.match(router.block.state, /^いまは止めていません。/);
  assert.equal(router.badges.some((b) => b.text === 'ブロック (保留)'), true);
  /* a device the list of devices no longer has: a line of its own, by what it was called */
  const lost = v.lists.blocked.find((r) => r.mac === '00:11:22:33:44:55');
  assert.deepEqual([lost.name, lost.ip, lost.block.id, lost.here, lost.canBlock, lost.line], ['<b>box</b>', '', '00000000000000d1', false, false, '00:11:22:33:44:55'], 'a name is text');
  assert.deepEqual(v.lists.blocked.map((r) => r.mac), [cam.m, disk.m, gone.m, '00:11:22:33:44:55', router.mac], 'in the order they were put on the list');
  /* the question, and the answers */
  const q = V.doAsk('block', 'カメラ', 0);
  assert.equal(q.title, '「カメラ」を、ブロックしますか');
  assert.equal(q.yes, 'ブロックする');
  assert.match(q.text, /いつでも、解除できます。$/);
  assert.match(q.note, /このパソコンとのあいだだけ/);
  assert.match(V.said(true, 'netblock: on 0123456789abcdef addrs=2'), /^ブロックしました。/);
  assert.match(V.said(true, 'netblock: on 0123456789abcdef addrs=0'), /つながったときから止めます。$/);
  assert.match(V.said(true, 'netblock: on 0123456789abcdef addrs=0 err=0x00000005'), /いまは止められていません/);
  assert.equal(V.said(true, 'netblock: off 0123456789abcdef'), 'ブロックを解除しました。');
  for (const [say, re] of [['netblock: this PC itself', /このパソコン自身/], ['netblock: the way out of the network', /必要な機器なので、ブロックできません/],
    ['netblock: not a device of this network', /いまの一覧にない機器/], ['netblock: the network cannot be read now', /少し待って/], ['netblock: already on the list', /すでにブロック/],
    ["netblock: the contact's entry", /担当者がブロックした機器なので/], ['netblock: not yours to take off', /ほかの人がブロックした/], ['netblock: list is full', /いっぱいです/],
    ['netblock: not on the list', /もう一覧にありません/]]) assert.match(V.said(false, say), re, say);
});

test('devices: what to do about the ones nobody has vouched for', () => {
  const d = netSample(), at = (n) => d.devs.find((x) => x.i.endsWith('.' + n));
  const pol = (p, blocked) => V.net(Object.assign({}, d, { blocked: blocked || [], pol: p }));
  assert.equal(V.net(d).pol, null, 'an older monitoring process, or it cannot be asked now: nothing to choose');
  /* the four, each with what it would block now: the agent has worked it out (c), the page counts */
  let v = pol({ m: 0, w: 0, o: 0, r: 1, a: [] });
  assert.deepEqual([v.pol.rule, v.pol.org, v.pol.name, v.pol.who, v.pol.allowed.length], [0, false, '知らせるだけ', '', 0]);
  assert.deepEqual(v.pol.opts.map((o) => [o.k, o.n, o.best]), [[0, 0, false], [1, 1, true], [2, 4, false], [3, 1, false]]);
  assert.equal(v.pol.opts[0].sum, '');
  assert.equal(v.pol.opts[1].sum, 'この設定だと、いま 1 台がブロックされます。');
  assert.deepEqual(v.pol.opts[1].devs, ['名前の分からない機器 (192.168.200.61)'], 'which ones, by name and address');
  assert.match(v.pol.opts[2].devs.join(), /<img src=x onerror=alert\(1\)> \(192\.168\.200\.66\)/, 'a name is text');
  const many = Object.assign({}, d, { pol: { m: 0, w: 0, r: 1, a: [] }, devs: d.devs.concat([1, 2, 3, 4, 5, 6, 7, 8].map((k) => Object.assign({}, at(61), { i: '192.168.200.10' + k, m: '9a:00:00:00:00:0' + k }))) });
  assert.deepEqual([V.net(many).pol.opts[1].n, V.net(many).pol.opts[1].devs.length, V.net(many).pol.opts[1].more], [9, 6, 'ほか 3 台']);
  assert.equal(V.net(Object.assign({}, d, { pol: { m: 0, r: 1 }, devs: d.devs.map((x) => Object.assign({}, x, { c: 0 })) })).pol.opts[1].sum, 'この設定だと、いまブロックされる機器はありません。');
  /* one the rule blocks: said so, and the way back */
  const auto = { i: '00000000000000aa', m: at(61).m, n: '', t: d.now - 60, w: 3, x: 0, a: ['192.168.200.61'] };
  const row = (x, n) => x.lists.here.concat(x.lists.gone).find((r) => r.ip.endsWith('.' + n));
  v = pol({ m: 1, w: 0, o: 1, r: 1, a: [] }, [auto]);
  let r = row(v, 61);
  assert.match(r.block.who, /^自動でブロックしました \(.+\)。$/);
  assert.deepEqual([r.block.allow, r.block.id, r.block.cant, r.canBlock, v.tabs.blocked, v.pol.name], [true, '', '', false, 1, '新しく現れた、正体の分からない機器をブロックする']);
  /* blocked by a person as well: their own entry is what the button takes off */
  r = row(pol({ m: 1, w: 0, r: 1, a: [] }, [auto, { i: '00000000000000ab', m: at(61).m, n: '', t: d.now - 60, w: 0, x: 0, a: [] }]), 61);
  assert.deepEqual([r.block.id, r.block.allow], ['00000000000000ab', false]);
  /* allowed: marked, can be taken back, and not counted any more */
  v = pol({ m: 2, w: 0, r: 1, a: [{ m: at(61).m, n: 'phone', w: 0 }, { m: '00:11:22:33:44:55', n: 'old <b>', w: 0 }, { m: 'x' }, null] });
  r = row(v, 61);
  assert.deepEqual([r.badges.some((b) => b.text === '許可済み'), r.canUnallow, r.canBlock, r.allowed !== ''], [true, true, true, true]);
  assert.deepEqual(v.pol.opts.map((o) => o.n), [0, 0, 3, 0]);
  assert.deepEqual(v.pol.allowed.map((a) => [a.name, a.ip, a.mine, a.by]), [['名前の分からない機器', '192.168.200.61', true, ''], ['old <b>', '', true, '']], 'also one the list of devices no longer has');
  assert.equal(row(pol({ m: 0, w: 0, r: 1, a: [{ m: at(61).m, n: '', w: 0 }] }), 61).allowed, '', 'while nothing is blocked automatically, "allowed" means nothing and is not shown');
  /* the organisation's */
  v = pol({ m: 1, w: 1, r: 0, a: [{ m: at(64).m, n: 'p', w: 1 }, { m: at(66).m, n: 'q', w: 0 }] }, [auto]);
  assert.deepEqual([v.pol.org, v.pol.who], [true, '担当者が決めた設定です。']);
  assert.deepEqual([row(v, 61).block.allow, row(v, 61).block.cant], [false, 'この機器を解除できるのは、担当者だけです。']);
  assert.deepEqual([row(v, 64).allowed !== '', row(v, 64).canUnallow, row(v, 66).allowed], [true, false, ''], "the contact's holds; the person's does not while people may not allow");
  assert.deepEqual(v.pol.allowed.map((a) => [a.mine, a.by]), [[false, '担当者が許可'], [false, '']]);
  assert.match(pol({ m: 1, w: 1, r: 1, a: [] }).pol.who, /ここでも解除できます。$/);
  assert.equal(pol({ m: 9, w: 0, r: 1, a: 'x' }).pol.rule, 0, 'a rule the page does not know is read as none');
  /* the answers */
  for (const [ok, say, re] of [[true, 'netpolicy: allowed', /^ブロックを解除しました。/], [true, 'netpolicy: no longer allowed', /^許可を取り消しました。/], [true, 'netpolicy: rule 0', /自動でブロックする機器はありません/],
    [true, 'netpolicy: rule 2', /^保存しました。この設定に/], [false, 'netpolicy: only the contact allows devices', /担当者だけが/], [false, 'netpolicy: the contact decides', /担当者が決めた設定/],
    [false, 'netpolicy: not a device of this network', /いまの一覧にない/], [false, 'netpolicy: list is full', /いっぱいです/], [false, 'netpolicy: not on the list', /もう一覧にありません/]]) assert.match(V.said(ok, say), re, say);
});

test('devices: what a device says of itself - its kind, its model, its own page', () => {
  const v = V.net(netSample());
  const at = (n) => v.lists.here.concat(v.lists.gone).find((r) => r.ip.endsWith('.' + n));
  assert.deepEqual([at(23).kind, at(23).model, at(23).page, at(23).icon, at(23).line],
    ['カメラ', 'CAM-0110W', 'http://192.168.200.23/index.htm', 'cam', '192.168.200.23 ・ カメラ ・ CAM-0110W']);
  assert.deepEqual([at(19).kind, at(19).icon, at(19).line], ['ネットワーク上のディスク (NAS)', 'disk', '192.168.200.19 ・ ネットワーク上のディスク ・ NAS-TA4'], 'the part before the dot is the kind');
  assert.deepEqual([at(1).icon, at(1).page, at(1).line], ['router', 'http://192.168.200.1', '192.168.200.1 ・ ルーター・ネットワーク機器'], 'a model that is the name is not said twice');
  assert.deepEqual([at(66).kind, at(66).icon, at(66).model, at(66).page], ['', 'dev', '<i>model</i>', ''], 'a kind nobody knows is no kind; a page on another address is none; a model is text');
  assert.deepEqual([at(64).kind, at(64).page], ['プリンター', ''], 'what is no web address is no page');
  assert.deepEqual([at(70).kind, at(70).page], ['カメラ', ''], 'a device that is gone has no page to open');
  assert.deepEqual([at(57).kind, at(57).model, at(57).page, at(57).line], ['', '', '', '192.168.200.57'], 'one that says nothing');
});

test('devices: a page is a link only when it is a web address on the device itself', () => {
  const ip = '192.168.200.23';
  for (const u of ['http://192.168.200.23', 'http://192.168.200.23/', 'https://192.168.200.23/index.htm', 'http://192.168.200.23:8080/a?b=c&d=e#f']) assert.equal(V.netPage(u, ip), u, u);
  for (const u of ['http://192.168.200.230/', 'http://192.168.200.2/', 'http://192.168.200.23.evil.example/', 'http://192.168.200.23@evil.example/', 'http://evil.example/192.168.200.23',
    'javascript:alert(1)', 'JAVASCRIPT:alert(1)', 'data:text/html,x', 'file://192.168.200.23/c$', '//192.168.200.23/', ' http://192.168.200.23/', 'http://192.168.200.23/a b',
    'http://192.168.200.23/"onmouseover="x', "http://192.168.200.23/'", 'http://192.168.200.23/<b>', 'http://192.168.200.23:/', 'http://192.168.200.23:123456/', 'http://192.168.200.23/\n',
    'http://192.168.200.23/' + 'a'.repeat(120), '', null, 5, {}]) assert.equal(V.netPage(u, ip), '', String(u));
  assert.equal(V.netPage('http://evil.example/', 'evil.example'), '', 'the address itself has to be an IP address');
});

test('devices: when there is no list to show', () => {
  const d = netSample();
  assert.match(V.net({ now: 5, devs: null }).none, /^いまは出せません/);
  assert.match(V.net(Object.assign({}, d, { state: 3, devs: [] })).none, /パブリック ネットワーク/);
  assert.match(V.net(Object.assign({}, d, { state: 2, devs: [] })).none, /調べられるネットワークにつながっていません/);
  assert.match(V.net(Object.assign({}, d, { state: 0, devs: [] })).none, /^まだ調べていません/);
  assert.match(V.net(undefined).none, /^いまは出せません/);
  const learning = V.net(Object.assign({}, d, { learn: 1500 }));
  assert.match(learning.notes[0], /^このネットワークを覚えているところです \(あと 25 分\)/);
  const old = V.net(Object.assign({}, d, { at: d.now - 7200 }));
  assert.equal(old.stale, true);
  assert.match(old.at, /^しばらく調べられていません/);
  assert.deepEqual(V.net(Object.assign({}, d, { devs: [{ i: 5, m: null, v: {}, n: [], f: 'x', h: 1 }] })).lists.here.map((r) => [r.name, r.ip, r.mac]), [['名前の分からない機器', '', '']],
    'values of the wrong kind are nothing, not an error');
});

test('a detection of a device: the device stands where a program would', () => {
  const s = sample('ok');
  s.recent = [{ t: s.now - 60, act: 0, test: 0, level: 'medium', id: 'net_new_device', cat: 'network_device', ja: '初めて見る機器が、このパソコンと同じネットワークにつながりました',
    title: 'Device seen on the network for the first time', image: '', parent: '', target: '192.168.200.61  9a:10:20:30:40:50' }];
  const v = V.view(s);
  assert.equal(v.home.last[0].who, '192.168.200.61  9a:10:20:30:40:50');
  assert.deepEqual(v.hist[0].rows.map((r) => r[0]), ['見つけた時刻', '見つけた機器', '行ったこと', '当てはまった定義']);
  assert.equal(v.hist[0].badge.text, '確認');
});

test('a detection of the browser\'s saved passwords being read: the program, and the file that was read', () => {
  const s = sample('ok');
  s.recent = [{ t: s.now - 60, act: 0, test: 0, level: 'high', id: 'browser_store_theft', cat: 'credential_read', ja: 'ブラウザーが覚えているパスワードやログインの情報が、ほかのアプリにまとめて読まれました',
    title: 'Browser\'s saved passwords and logins read in one sweep', image: 'C:\\Users\\a\\AppData\\Local\\Temp\\upd.exe', parent: '',
    target: 'C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data' }];
  const v = V.view(s);
  assert.equal(v.home.last[0].who, 'upd.exe');
  assert.deepEqual(v.hist[0].rows.map((r) => r[0]), ['見つけた時刻', 'アプリ', '読まれたファイル', '行ったこと', '当てはまった定義']);
  assert.equal(v.hist[0].badge.text, '重要');
});

test('a detection by a rule made from someone else\'s names its author', () => {
  const s = sample('ok');
  const one = { t: s.now - 60, act: 0, test: 0, level: 'low', id: 'sigma_0b7889b4-5577-4521-a60a-3376ee7f9f7b', cat: 'process_creation',
    ja: '見つからないようにするときに使われる方法が使われました', title: 'Some Sigma Rule', image: 'C:\\Windows\\System32\\x.exe', parent: '', target: '' };
  s.recent = [Object.assign({ author: 'A. Person (Some Lab), B. Other' }, one), one];
  const v = V.view(s);
  assert.deepEqual(v.hist[0].rows.map((r) => r[0]), ['見つけた時刻', 'アプリ', '行ったこと', '当てはまった定義', '定義の作者']);
  assert.equal(v.hist[0].rows[4][1], 'A. Person (Some Lab), B. Other (公開されている検出の定義 Sigma をもとにしています)');
  assert.ok(!v.hist[1].rows.some((r) => r[0] === '定義の作者'), 'one of our own rules names nobody');
  s.solo = 1;
  assert.equal(V.view(s).hist[0].rows[4][1], v.hist[0].rows[4][1], 'the author is not reworded for one who uses it alone');
});

/* ---- one person's own PC (state.solo): no 「担当者」 to send the person to ---- */
test('alone: nothing the page says names a contact, in any state', () => {
  const apps = JSON.parse(fs.readFileSync(path.join(UI, 'sample-apps.json'), 'utf8'));
  const net = JSON.parse(fs.readFileSync(path.join(UI, 'sample-net.json'), 'utf8'));
  for (const name of samples()) {
    const s = Object.assign(sample(name), { solo: 1, contact_name: '', contact_phone: '', notice: '', notice_at: 0 });
    for (const ui of [{}, { testAt: T - 30 }, { diagAt: T - 5 }]) {
      const all = words(V.view(s, ui));
      assert.ok(!all.includes('担当'), name + ': ' + (all.split('\n').find((l) => l.includes('担当')) || ''));
    }
    const org = Object.assign({}, net, { blocked: [{ i: '00000000000000aa', m: net.devs[6].m, n: '', t: net.now, w: 3, x: 0, a: [] }], pol: { m: 1, w: 1, r: 0, a: [{ m: net.devs[7].m, n: '', w: 1 }] } });
    const rest = words(V.apps(apps)) + words(V.net(net)) + words(V.net(org)) + words(V.net(Object.assign({}, org, { pol: Object.assign({}, org.pol, { r: 1 }) })));
    assert.ok(!rest.includes('担当'), name + ' (apps / net): ' + (rest.split('\n').find((l) => l.includes('担当')) || ''));
  }
  V.view(ok(), {});      /* (the next test starts as an organisation's PC again) */
});

test('alone: every sentence of ours that names a contact has its other wording', () => {
  /* the sentences of view.js, of app.js and of the page, in Japanese (lang.test.js: they have no others) */
  const lits = Object.keys(LANG.ja.words).map((k) => LANG.ja.words[k]).filter((l) => l.includes('担当'));
  assert.ok(lits.length > 40, 'the sentences were found');
  for (const l of lits) {
    /* said with the contact's name, or as the heading of the contact's own message: an
     * organisation's only (alone there is neither); 「担当者」 alone is a label the code picks itself */
    if (/担当の\{name\}さん|^担当者からのお知らせ$|^担当者?$/.test(l)) continue;
    const said = V.soloText(l);
    assert.ok(!said.includes('担当'), 'no wording for: ' + l);
    assert.ok(!/。。|、。|^。/.test(said) && said.trim().length > 0, 'reads badly: ' + said);
  }
});

test('every way to the console opens it in the language the page is read in', () => {
  const outs = (x, got) => { if (x && typeof x === 'object') for (const k of Object.keys(x)) { if (typeof x[k] === 'string' && x[k].startsWith('https://sheepdog.example.test')) got.push(x[k]); else outs(x[k], got); } return got; };
  try {
    for (const code of ['ja', 'en', 'ko']) {
      V.lang(code);
      const all = outs(V.view(Object.assign(sample('solo'), { server: 'https://sheepdog.example.test/' }), {}), []);
      assert.ok(all.length >= 4, String(all.length));
      for (const a of all) {
        const u = new URL(a);
        assert.equal(u.pathname, '/lang/' + code, a);
        assert.ok(['/', '/settings?s=plan'].includes(u.searchParams.get('next')), a);
      }
    }
  } finally { V.lang('ja'); }
});

test('alone: the home page sends the person to the console, and says what the plan would add', () => {
  const v = V.view(sample('solo'), {});
  const st = text(v.home.state.text);
  assert.equal(v.home.state.big, '不審な動きを見つけました');
  assert.ok(st.includes('管理画面に記録を送りました') && st.includes('管理画面で対応済みにすると消えます') && !st.includes('連絡があるまで'), st);
  assert.deepEqual(v.home.state.text.filter((p) => p.a && /^https:/.test(p.a)).map((p) => [p.a, p.t]), [['https://sheepdog.example.test/lang/ja?next=%2F', '管理画面']]);
  assert.equal(v.home.contact, null);
  assert.equal(v.home.notice, null);
  assert.equal(v.home.invite.link.a, 'https://sheepdog.example.test/lang/ja?next=%2Fsettings%3Fs%3Dplan');
  assert.equal(v.home.invite.title, 'AI による分析は、現在利用できません (無料プラン)');
  assert.ok(v.home.invite.text.includes('標準プランなら、AI が分析し、問題のない操作は自動で対応済みにします。'));
  /* what the plan adds, not a threat: the watching is the same without it */
  assert.ok(!/最新の保護|守られません|危険です|保護が受けられ/.test(words(v.home.invite)));

  /* and a fifth tile says the reading is not in use: no mark of fine or wrong (off); it leads out, to the plan */
  const ai = v.home.tiles[4];
  assert.equal(v.home.tiles.length, 5);
  assert.deepEqual([ai.ic, ai.ok, ai.off, ai.tag, ai.name, ai.value, ai.more, ai.href, ai.go, ai.to],
    ['ai', false, true, '無料プラン', 'AI による分析', '使っていません', '不審な動きは手動で確認してください', 'https://sheepdog.example.test/lang/ja?next=%2Fsettings%3Fs%3Dplan', '標準プランを見る', undefined]);
  /* nothing is waiting: the same tile */
  const calm = V.view(Object.assign(sample('ok'), { solo: 1, ai_invite: 1 }), {}).home.tiles;
  assert.deepEqual([calm.length, calm[4].off, calm[4].value], [5, true, '使っていません']);
  assert.equal(calm.slice(0, 4).some((t) => t.off), false, 'the four tiles of the watching are as they were');
  assert.ok(!/最新の保護|守られません|危険です|保護が受けられ/.test(words(ai)));
  for (const o of [{ ai_invite: 0 }, { solo: 0 }, { server: '' }, { server: 'javascript:alert(1)' }])
    assert.equal(V.view(Object.assign(sample('solo'), o), {}).home.tiles.length, 4, JSON.stringify(o));

  /* nothing to offer: the console did not say so, or it is an organisation's PC (its people do not decide) */
  assert.equal(V.view(Object.assign(sample('solo'), { ai_invite: 0 }), {}).home.invite, null);
  assert.equal(V.view(Object.assign(sample('solo'), { solo: 0 }), {}).home.invite, null);
  assert.equal(V.view(sample('attention'), {}).home.invite, null);
  /* an organisation's PC keeps its words */
  const org = V.view(sample('attention'), {});
  assert.ok(text(org.home.state.text).includes('担当の佐藤さんに記録を送りました'));
  assert.ok(words(V.apps(JSON.parse(fs.readFileSync(path.join(UI, 'sample-apps.json'), 'utf8')))).length > 0);
});

test('alone: names and places from the PC are not reworded', () => {
  const s = Object.assign(sample('solo'), { recent: [det({ image: 'C:\\担当者に相談\\担当者に知らせてください.exe', ja: '担当者が「起動させない」にしているアプリが起動したので、止めました' })] });
  const v = V.view(s, {});
  assert.equal(v.hist[0] && v.log.sus[0].prog, '担当者に知らせてください.exe');
  assert.ok(v.log.sus[0].what.startsWith('管理画面で「起動させない」にしているアプリが起動したので'));
  V.view(ok(), {});
});

/* ---- alone: what was found can be marked as dealt with on the PC's own page ---- */
test('alone: "all of it is dealt with" is offered where the warning is up, takes two presses, and leaves a line for a day', () => {
  const s = sample('solo'), now = s.now;
  let d = V.view(s, {}).home.deal;
  assert.equal(d.title, '不審な動きを、すべて対応済みにする');
  assert.equal(d.btn, 'すべて対応済みにする');
  assert.ok(!d.disabled && !d.cancel && d.msg.includes('検出の履歴を確かめて'), d.msg);
  /* the first press only asks */
  d = V.view(s, { dealAsk: true }).home.deal;
  assert.equal(d.btn, '対応済みにする');
  assert.ok(d.cancel && d.msg.includes('記録は消えません') && d.msg.includes('先に検出の履歴を確かめてください'), d.msg);
  /* the second: waiting for the server's answer, and nothing to press */
  d = V.view(s, { dealtAt: now - 3 }).home.deal;
  assert.ok(d.disabled && d.msg === '管理サーバに伝えています…', d.msg);
  /* the answer did not come */
  d = V.view(s, { dealtAt: now - 60 }).home.deal;
  assert.ok(d.cls === 'ng' && !d.disabled && d.msg.includes('できませんでした'), d.msg);
  /* the server did not do it */
  d = V.view(Object.assign(sample('solo'), { dealt_at: now - 2, dealt_n: -1 }), { dealtAt: now - 3 }).home.deal;
  assert.ok(d.cls === 'ng' && d.btn === 'すべて対応済みにする', d.msg);
  /* the tray would not take it */
  d = V.view(s, { dealtErr: true }).home.deal;
  assert.ok(d.cls === 'ng' && d.msg.includes('いまはできません'), d.msg);
  /* done: the warning is down, no button, and the line that says it was done from here */
  const done = Object.assign(sample('solo'), { kind: 'ok', dealt_at: now - 2, dealt_n: 3 });
  d = V.view(done, { dealtAt: now - 3 }).home.deal;
  assert.equal(d.title, 'まとめて対応済みにしました');
  assert.ok(d.btn === '' && d.msg.includes('このパソコンの画面から 3 件をまとめて対応済みにしました') && d.msg.includes('押した覚えがないとき'), d.msg);
  /* ...also for somebody who did not press (a page opened later), for a day */
  assert.ok(V.view(done, {}).home.deal.msg.includes('3 件'));
  assert.equal(V.view(Object.assign({}, done, { dealt_at: now - 86401 }), {}).home.deal, null);
  /* while the next warning is up, the button is back and the line stays beside it */
  d = V.view(Object.assign(sample('solo'), { dealt_at: now - 600, dealt_n: 3 }), {}).home.deal;
  assert.ok(d.btn === 'すべて対応済みにする' && d.msg.includes('このパソコンの画面から 3 件'), d.msg);
});

test('"all of it is dealt with" is not offered on an organization\'s PC, nor where there is nothing to mark', () => {
  const now = sample('solo').now;
  for (const o of [{ solo: 0 }, { server: '' }, { server: 'javascript:alert(1)' }, { held: 0 }, { delivering: 0 }, { kind: 'ok' }, { kind: 'stopped' }, { kind: 'isolated' }])
    assert.equal(V.view(Object.assign(sample('solo'), o), {}).home.deal, null, JSON.stringify(o));
  /* an organization's PC says nothing of it even if its status had such a line */
  assert.equal(V.view(Object.assign(sample('attention'), { dealt_at: now - 5, dealt_n: 2 }), { dealtAt: now - 6 }).home.deal, null);
  assert.equal(V.view(sample('ok'), {}).home.deal, null);
  /* a status file from before this (no dealt_at): nothing breaks */
  const old = sample('solo'); delete old.dealt_at; delete old.dealt_n;
  assert.equal(V.view(old, {}).home.deal.btn, 'すべて対応済みにする');
});

/* ---- whether support may look at what was found (src/share.c) ---- */
test('helping improve detection: one person alone is asked on the home until it is answered, with two equal answers', () => {
  const s = sample('solo'), now = s.now;
  let b = V.view(s, {}).home.share;
  assert.equal(b.title, '検出の改善に協力しますか?');
  assert.deepEqual(b.buttons.map((x) => [x.use, x.t]), [['1', '協力する'], ['0', '協力しない']]);
  assert.equal(b.disabled, false);
  assert.match(b.warn, /可能な限り匿名にしてから/);
  assert.match(b.note, /協力しなくても、同じ守りが届きます。/);
  b = V.view(s, { shareAt: now - 3 }).home.share;
  assert.ok(b.disabled && /伝えています/.test(b.msg), b.msg);
  b = V.view(s, { shareAt: now - 60 }).home.share;
  assert.ok(!b.disabled && b.cls === 'ng', 'no answer came: it can be pressed again');
  b = V.view(s, { shareErr: true }).home.share;
  assert.ok(!b.disabled && b.cls === 'ng');
  b = V.view(Object.assign({}, s, { share_at: now - 1, share_bad: 1 }), { shareAt: now - 3 }).home.share;
  assert.ok(b.buttons.length === 2 && b.cls === 'ng', 'the server did not take it: said, and still asked');
  const yes = Object.assign({}, s, { share: '1', share_at: now - 1 });
  b = V.view(yes, { shareAt: now - 3 }).home.share;
  assert.ok(b.short && /ありがとう/.test(b.msg) && b.state === '協力しています。' && !b.buttons.length);
  assert.equal(V.view(yes, {}).home.share, null, 'answered: the home does not go on about it');
  assert.equal(V.view(Object.assign({}, s, { share: '0' }), {}).home.share, null, '"no" is an answer too: not asked again');
  assert.deepEqual(V.view(yes, {}).about.share.buttons.map((x) => x.use), ['0']);
  assert.deepEqual(V.view(Object.assign({}, s, { share: '0' }), {}).about.share.buttons.map((x) => x.use), ['1']);
  for (const k of ['stopped', 'isolated', 'not_enrolled']) assert.equal(V.view(Object.assign({}, s, { kind: k }), {}).home.share, null, k);
});
test('helping improve detection: an organization\'s PC says how it stands and has no button; a server without it, nothing', () => {
  const on = V.view(sample('attention'), {}), off = V.view(sample('ok'), {});
  for (const v of [on, off]) { assert.equal(v.home.share, null); assert.equal(v.about.share.buttons.length, 0); }
  assert.equal(on.about.share.state, 'お使いの組織は協力しています。');
  assert.equal(off.about.share.state, 'お使いの組織は協力していません。');
  assert.match(off.about.share.note, /管理画面で決めます/);
  assert.equal(V.view(Object.assign(sample('ok'), { share: 'ask' }), {}).home.share, null, 'never asked of an organization\'s people');
  for (const x of ['', undefined, 'x']) for (const n of ['ok', 'solo']) {
    const v = V.view(Object.assign(sample(n), { share: x }), {});
    assert.ok(v.home.share === null && v.about.share === null);
  }
});

/* ---- the definitions: "up to date" is the server's word, never a guess ---- */
test('the definitions are called up to date only when the server says so; their number is under the details', () => {
  const tile = (over) => { const t = V.view(ok(over), {}).home.tiles[1]; return [t.ok, t.name, t.value, t.more]; };
  const inUse = LANG.ja.words['In use'];
  assert.deepEqual(tile({ rules_now: 1 }), [true, '検出の定義データ', '最新です', '2026.12.26.3 版']);
  assert.deepEqual(tile({ rules_now: 0 }), [true, '検出の定義データ', inUse, '2026.12.26.3 版']);
  assert.deepEqual(tile({ rules_now: undefined }), [true, '検出の定義データ', inUse, '2026.12.26.3 版'], 'a sheepdog that does not say');
  assert.equal(tile({ rules_now: 1, kind: 'stopped' })[2], LANG.ja.words['Not in use']);
  const live = Object.assign({}, ok().live, { rules: 1100 });
  assert.equal(row(V.view(ok({ live }), {}).about.rows, '検出の定義データの版'), '2026.12.26.3 1,100 件の手口や不審な動きを見分けます。');
});

/* ---- used without registering (state.local): everything stays on this PC ---- */
test('without registering: what was found is dealt with here, and nothing is said to be sent', () => {
  const s = sample('local'), v = V.view(s, {});
  assert.ok(text(v.home.state.text).startsWith('記録はこのパソコンの中にあります。'));
  assert.deepEqual(v.home.tiles.map((t) => [t.name, t.value, !!t.off]).slice(1, 3), [['検出の定義データ', '最新です', false], ['登録', '登録なし', true]]);
  assert.equal(v.home.tiles[2].more, '記録はこのパソコンの中だけ');
  assert.equal(v.home.quiet, '');
  assert.equal(V.view(Object.assign({}, s, { kind: 'ok', server_ok: T - 40 * 86400 }), {}).home.quiet, '', 'no warning about a server it does not belong to');
  assert.ok(v.home.deal && v.home.deal.btn && !v.home.deal.cancel, 'one press, and then the question');
  assert.ok(V.view(s, { dealAsk: true }).home.deal.cancel);
  assert.equal(V.view(Object.assign({}, s, { kind: 'ok', dealt_at: T - 5, dealt_n: 3 }), { dealtAt: T - 6 }).home.deal.title, 'まとめて対応済みにしました');
  assert.equal(v.home.reg.btn, '登録する');
  assert.ok(text(v.about.rows.find((r) => /^集める/.test(r[0]))[1]).includes('このパソコンの中だけに置き、送りません'));
  /* registered since: the page speaks of the console again */
  assert.ok(words(V.view(sample('solo'), {})).includes('管理画面'));
  assert.equal(V.view(sample('solo'), {}).home.reg, null);
});

/* ---- what this PC is mainly used for (src/purpose.c) ---- */
test('the main use: one person alone is asked on the home, after the question about helping, and may put it off', () => {
  const s = sample('solo'), now = s.now;
  assert.equal(V.view(s, {}).home.use, null, 'one question at a time: helping comes first');
  const q = Object.assign({}, s, { share: '0' });
  let b = V.view(q, {}).home.use;
  assert.equal(b.title, 'このパソコンは、主に何に使いますか?');
  assert.deepEqual(b.cards.map((c) => [c.use, c.ic, c.name, c.on]), [['1', 'doc', '通常の業務', false], ['2', 'code', '開発・制作', false], ['3', 'tool', 'システム管理', false]]);
  assert.equal(b.skip, 'あとで決める');
  assert.match(b.tip, /Git が入っています/);
  assert.match(b.lead, /「重要」のお知らせは、どれを選んでも同じように届きます。/);
  assert.equal(V.view(Object.assign({}, q, { dev_app: '' }), {}).home.use.tip, '', 'no development app: nothing is suggested');
  b = V.view(q, { useAt: now - 2 }).home.use;
  assert.ok(b.disabled && /設定しています/.test(b.msg));
  assert.ok(V.view(q, { useAt: now - 60 }).home.use.cls === 'ng' && V.view(q, { useErr: true }).home.use.cls === 'ng', 'no answer: said, and still asked');
  assert.equal(V.view(Object.assign({}, q, { purpose_at: now - 1, purpose_bad: 1 }), { useAt: now - 2 }).home.use.cls, 'ng', 'not taken');
  const done = Object.assign({}, q, { purpose: '2', purpose_ask: 0, purpose_at: now - 1 });
  b = V.view(done, { useAt: now - 2 }).home.use;
  assert.ok(b.short && b.msg === '「開発・制作」にしました。', b.msg);
  assert.equal(V.view(done, {}).home.use, null, 'answered: the home does not go on about it');
  b = V.view(done, {}).about.use;
  assert.deepEqual(b.cards.map((c) => c.on), [false, true, false]);
  assert.ok(!b.skip && !b.tip);
  for (const k of ['stopped', 'isolated', 'not_enrolled']) assert.equal(V.view(Object.assign({}, q, { kind: k }), {}).home.use, null, k);
});
test('the main use: used without registering, and in an organization, it is asked too', () => {
  const l = sample('local');
  assert.ok(V.view(l, {}).home.use && V.view(l, {}).about.use, 'no server is needed for it');
  assert.equal(V.view(Object.assign({}, l, { purpose: '1', purpose_ask: 0 }), {}).home.use, null);
  const o = sample('ok'), now = o.now;
  assert.equal(V.view(o, {}).home.use, null, 'answered');
  let b = V.view(Object.assign({}, o, { purpose_ask: 1 }), {}).home.use;
  assert.ok(b.skip && /担当者も変更できます。/.test(b.note) && /くわしい情報/.test(b.note));
  b = V.view(Object.assign({}, o, { purpose: '2', purpose_at: now - 1 }), { useAt: now - 2 });
  assert.equal(b.home.use.msg, '「開発・制作」にしました。');
  assert.ok(b.about.use.cards[1].on && b.about.use.msg === '保存しました。' && b.about.use.note === '担当者も変更できます。');
  assert.equal(V.view(sample('solo'), {}).about.use.note, '', 'one person alone has no administrator to speak of');
  for (const x of ['', undefined, '9']) assert.equal(V.view(Object.assign(sample('ok'), { purpose: x }), {}).about.use, null, 'a server without it: nothing');
});
test('the main use: once an administrator chose, the person can only ask for another', () => {
  const o = Object.assign(sample('ok'), { purpose_held: 1 }), now = o.now;
  assert.equal(V.view(Object.assign({}, o, { purpose_ask: 1 }), {}).home.use, null, 'not asked');
  let b = V.view(o, {}).about.use;
  assert.ok(/担当者に希望が伝わります/.test(b.note) && b.cards[0].on && b.cards[0].tag === 'いまの設定');
  const w = Object.assign({}, o, { purpose_wish: '2', purpose_at: now - 1 });
  b = V.view(w, { useAt: now - 2 }).about.use;
  assert.ok(b.cards[0].on && !b.cards[1].on && b.cards[1].tag === '希望を伝えました' && !b.tip && /希望が伝わりました/.test(b.msg));
  assert.match(V.view(w, { useAt: now - 2 }).home.use.msg, /希望が伝わりました/, 'chosen by an administrator while the question was open: not said to hold');
});
test('a notice that went by the main use says so', () => {
  const s = sample('settled'), r = Object.assign({}, s.recent[0], { res: 's', got: s.now - 50, judged: s.now - 50 });
  const h = V.view(Object.assign({}, s, { recent: [r] }), {}).hist[0];
  assert.match(JSON.stringify(h), /元の判断: このパソコンの主な使い方/);
});
