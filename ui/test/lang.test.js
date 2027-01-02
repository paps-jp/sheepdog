/* The page in its three languages (ui/lang.js): English as it is written, Japanese and Korean.
 * node --test ui/test/        Nothing here needs a browser, a build or sheepdog itself. */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const V = require('../view.js');
const LANG = require('../lang.js');

const UI = path.join(__dirname, '..');
const ROOT = path.join(UI, '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');
const KANA = /[\u3040-\u30ff]/;                    /* Japanese writing (Chinese characters alone may be a person's name) */
const HANGUL = /[\uac00-\ud7a3]/;
/* words the people who use the page are not asked to know, in any language (the Japanese ones: view.test.js) */
const JARGON = [/\bagents?\b/i, /\balerts?\b/i, /\btenants?\b/i, /\btokens?\b/i, /\bkill(ed|s)?\b/i, /\bisolat/i, /\bdashboard/i, /\bendpoint/i,
  /에이전트/, /테넌트/, /토큰/, /대시보드/, /얼럿|알럿/];

/* every sentence the page can say, as it is written: L('..'), N('..'), P('..') in view.js,
 * V.t('..') and V.parts('..') in app.js, and the text and the two worded attributes of index.html */
function written() {
  const out = new Set();
  const lits = (src, re) => { let m; while ((m = re.exec(src))) out.add(m[1]); };
  lits(read('ui', 'view.js'), /\b[LNP]\('((?:[^'\\\n]|\\.)*)'/g);
  lits(read('ui', 'app.js'), /V\.(?:t|parts)\('((?:[^'\\\n]|\\.)*)'/g);
  const html = read('ui', 'index.html');
  const body = html.slice(html.indexOf('<body')).replace(/<!--[\s\S]*?-->/g, '').replace(/<noscript>[\s\S]*?<\/noscript>/g, '');
  body.split(/<[^>]+>/).filter((t) => /[A-Za-z]{2}/.test(t)).forEach((t) => out.add(t));      /* (not: a number, a bracket, a dash) */
  lits(body, /(?:aria-label|placeholder)="([^"]*)"/g);
  /* not sentences: the product's name, and each language's own name for itself */
  ['sheepdog', 'English'].forEach((x) => out.delete(x));
  return [...out];
}
const holes = (s) => (s.match(/\{([a-z]+)(?:\|[^}]*)?\}/g) || []).map((h) => h.replace(/[{}]|\|.*/g, '')).sort();
const both = (w) => (typeof w === 'string' ? [w] : w);
function sample(name) { return JSON.parse(fs.readFileSync(path.join(UI, 'samples', name + '.json'), 'utf8')); }
function samples() { return fs.readdirSync(path.join(UI, 'samples')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)); }
/* every piece of text in a value: what a person could read. What the PC brings (names, places) is left out */
const BROUGHT = { name: 1, who: 1, prog: 1, pic: 1, key: 1, mac: 1, ip: 1, p: 1, path: 1, line: 1, devName: 1, a: 1, vendor: 1, model: 1, page: 1, image: 1, parent: 1, target: 1, publisher: 1, q: 1 };
function words(x, into) {
  if (typeof x === 'string') into.push(x);
  else if (Array.isArray(x)) x.forEach((y) => words(y, into));
  else if (x && typeof x === 'object') Object.keys(x).forEach((k) => { if (!BROUGHT[k]) words(x[k], into); });
  return into;
}

test('the page has its three languages, and picks the one the person reads', () => {
  assert.deepEqual(V.langs().sort(), ['en', 'ja', 'ko']);
  assert.equal(V.pickLang('', ['ja-JP', 'en-US']), 'ja');
  assert.equal(V.pickLang('', ['ko']), 'ko');
  assert.equal(V.pickLang('', ['fr-FR', 'ko-KR', 'ja']), 'ko', 'the first of theirs that the page has');
  assert.equal(V.pickLang('', ['fr-FR', 'de']), 'en', 'none of theirs: English');
  assert.equal(V.pickLang('', []), 'en');
  assert.equal(V.pickLang('', undefined), 'en');
  assert.equal(V.pickLang('ko', ['ja-JP']), 'ko', 'what they picked in the page comes first');
  assert.equal(V.pickLang('xx', ['ja-JP']), 'ja', 'a language the page does not have is no choice');
  assert.equal(V.pickLang('constructor', ['ja']), 'ja');
  assert.equal(V.lang('zz'), 'en');
  assert.equal(V.lang('ko'), 'ko');
});

test('every sentence the page can say is there in Japanese and in Korean', () => {
  const all = written();
  assert.ok(all.length > 430, 'the sentences were found: ' + all.length);
  for (const lang of ['ja', 'ko']) {
    const have = LANG[lang].words;
    for (const s of all) {
      assert.ok(Object.prototype.hasOwnProperty.call(have, s), lang + ' has no wording for: ' + s);
    }
    /* and nothing is left behind from a sentence that was taken out or reworded */
    for (const k of Object.keys(have)) assert.ok(all.includes(k), lang + ' has a wording nothing says: ' + k);
  }
  for (const k of Object.keys(LANG.en.words)) assert.ok(all.includes(k), 'en has a second wording nothing says: ' + k);
});

test('a wording puts in the same values as its sentence, and is of its own language', () => {
  for (const lang of ['ja', 'ko', 'en']) {
    for (const k of Object.keys(LANG[lang].words)) {
      for (const w of both(LANG[lang].words[k])) {
        const need = [...new Set(holes(k))].filter((h) => h !== 'mon'), got = [...new Set(holes(w))];
        for (const h of got) assert.ok(holes(k).includes(h) || (h === 'm' && holes(k).includes('mon')), lang + ': {' + h + '} is not a value of: ' + k);
        for (const h of need) assert.ok(got.includes(h) || (h === 'w' && /\{w\|/.test(k)), lang + ': {' + h + '} is not said in: ' + w);
        assert.ok(w.trim().length > 0, lang + ': empty: ' + k);
        if (lang === 'ko') assert.ok(!KANA.test(w), 'Japanese in the Korean: ' + w);
        if (lang === 'en') assert.ok(!KANA.test(w) && !HANGUL.test(w), 'not English: ' + w);
        if (lang === 'ja') assert.ok(!HANGUL.test(w), 'Korean in the Japanese: ' + w);
        if (lang !== 'ja') for (const j of JARGON) assert.ok(!j.test(w), lang + ': a word people are not asked to know (' + j + '): ' + w);
      }
    }
  }
  for (const s of written()) for (const j of JARGON) assert.ok(!j.test(s), 'a word people are not asked to know (' + j + '): ' + s);
});

test('a sentence that sends the person to an administrator has a second wording for one person\'s own PC', () => {
  const ADMIN = { en: /\badministrators?\b/i, ko: /담당자/ };
  /* said with the administrator's name, the heading of their message, or the label itself: an organisation's only */
  const ONLY = /\{name\}, your administrator|^Message from your administrator$|^Administrator$|^your administrator$|^For administrators$/;
  let n = 0;
  for (const k of written()) {
    if (ONLY.test(k)) continue;
    /* ("as an administrator", "administrator approval": Windows's own, there on any PC) */
    const plain = k.replace(/started as an administrator|administrator approval|belong to other people or administrators/g, '');
    if (!ADMIN.en.test(plain)) continue;
    n++;
    const en = LANG.en.words[k], ko = LANG.ko.words[k];
    assert.ok(Array.isArray(en) && en.length === 2 && en[0] === k, 'English has no second wording for: ' + k);
    assert.ok(!ADMIN.en.test(en[1].replace(/started as an administrator|administrator approval|belong to other people or administrators/g, '')), 'the second wording still names one: ' + en[1]);
    assert.ok(Array.isArray(ko) && ko.length === 2, 'Korean has no second wording for: ' + k);
    assert.ok(ADMIN.ko.test(ko[0]) && !ADMIN.ko.test(ko[1]), 'Korean: ' + ko.join(' / '));
  }
  assert.ok(n > 40, 'the sentences were found: ' + n);
  for (const lang of ['en', 'ko']) for (const k of Object.keys(LANG[lang].words)) {
    const w = LANG[lang].words[k];
    if (Array.isArray(w)) assert.ok(w.length === 2 && w[0] !== w[1], lang + ': two wordings that are one: ' + k);
  }
});

test('used without registering: the same sentences have their own wording in all three languages', () => {
  const all = written(), keys = Object.keys(LANG.en.local);
  assert.ok(keys.length > 15);
  const CONSOLE = { en: /admin page|management server|your administrator/i, ja: /管理画面|管理サーバ|担当/, ko: /관리 화면|관리 서버|담당자/ };
  for (const lang of ['en', 'ja', 'ko']) {
    assert.deepEqual(Object.keys(LANG[lang].local).sort(), keys.slice().sort(), lang);
    for (const k of keys) {
      const w = LANG[lang].local[k];
      assert.ok(all.includes(k), lang + ' has a wording nothing says: ' + k);
      assert.deepEqual([...new Set(holes(w))], [...new Set(holes(k))], w);
      /* (the page of a device on the network has a button of that name) */
      if (!/^This shows the devices/.test(k)) assert.ok(!CONSOLE[lang].test(w), lang + ' still speaks of a console: ' + w);
      if (lang === 'ko') assert.ok(!KANA.test(w), w); else if (lang === 'en') assert.ok(!KANA.test(w) && !HANGUL.test(w), w); else assert.ok(!HANGUL.test(w), w);
      for (const j of JARGON) assert.ok(!j.test(w) || lang === 'ja', w);
    }
  }
});

test('used without registering: nothing the page says speaks of a console, in any state and language', () => {
  const CONSOLE = { en: /admin page|management server|your administrator/i, ja: /管理画面|管理サーバ|担当/, ko: /관리 화면|관리 서버|담당자/ };
  for (const lang of ['en', 'ja', 'ko']) {
    V.lang(lang);
    for (const name of samples()) {
      const s0 = sample(name);
      if (s0.kind === 'not_enrolled') continue;           /* it has a number, so it is not "not registered" */
      const recent = (s0.recent || []).map((r) => Object.assign({}, r, { res: '', way: 0, got: 0, judged: 0 }))
        .concat([['user_stop', 1, 0], ['x', 2, 0], ['x', 1, 0], ['x', 0, 1]].map((x) => ({ t: s0.now - 60, act: x[1], test: x[2], level: 'high', id: x[0], cat: 'process_creation', ja: '', title: 'T', image: 'C:\\a.exe', parent: '', target: '' })));
      const s = Object.assign(s0, { recent, local: 1, solo: 1, server: '', delivering: 0, held: 1, ai_invite: 0, share: '', contact_name: '', contact_phone: '', notice: '', notice_at: 0 });
      for (const ui of [{}, { dealAsk: true }, { dealtAt: s.now - 5 }, { dealtAt: s.now - 60 }, { testAt: s.now - 100 }, { regAt: s.now }, { dealtErr: true }]) {
        const bad = words(V.view(s, ui), []).filter((w) => CONSOLE[lang].test(w));
        assert.deepEqual(bad, [], lang + ' ' + name);
      }
      const v = V.view(s, {});
      assert.ok(v.home.reg && v.about.diag.disabled && !v.home.share && !v.home.invite, 'it can register; nothing can be sent');
      assert.ok(!JSON.stringify(v).includes('https://'), 'no way to a console');
    }
    /* what the page and app.js hold (the sentences of an organization's settings are never drawn here) */
    for (const act of ['stop', 'keep', 'block']) assert.ok(!CONSOLE[lang].test(words(V.doAsk(act, 'x', 1), []).join(' ')));
    const html = read('ui', 'index.html');
    html.slice(html.indexOf('<body')).replace(/<!--[\s\S]*?-->/g, '').replace(/<(noscript|script)[\s\S]*?<\/\1>/g, '').split(/<[^>]+>/).filter((t) => /[A-Za-z]{2}/.test(t))
      .forEach((t) => { if (!/^This shows the devices/.test(t)) assert.ok(!CONSOLE[lang].test(V.t(t)), lang + ': ' + V.t(t)); });
  }
  V.lang('ja'); V.view(sample('ok'), {});
});

test('what a rule found is said in each language: the sentences of the rules sheepdog comes with', () => {
  const said = new Set((read('rules', 'sheepdog.rules').match(/^\s*ja\s*=\s*.+$/gm) || []).map((l) => l.replace(/^\s*ja\s*=\s*/, '').trim()));
  /* and the four the agent words itself */
  for (const f of ['ksource.c', 'stops.c', 'gatekeep.c']) for (const m of read('src', f).matchAll(/ja, sizeof r(?:\[\d\]|->)?\.?ja, "([^"]+)"\)/g)) said.add(m[1]);
  assert.ok(said.size >= 83, 'the sentences were found: ' + said.size);
  for (const lang of ['en', 'ko']) {
    for (const ja of said) {
      const w = LANG[lang].rules[ja];
      assert.ok(w, lang + ' has no wording for the rule sentence: ' + ja);
      for (const x of both(w)) {
        assert.ok(!KANA.test(x) && (lang === 'ko' || !HANGUL.test(x)), lang + ': ' + x);
        for (const j of JARGON) assert.ok(!j.test(x), lang + ': a word people are not asked to know (' + j + '): ' + x);
      }
      assert.equal(Array.isArray(w), ja.includes('担当'), 'two wordings exactly where the sentence names the administrator: ' + ja);
    }
    for (const k of Object.keys(LANG[lang].rules)) assert.ok(said.has(k), lang + ' words a rule sentence no rule says: ' + k);
  }
  const d = { t: 1, act: 0, test: 0, level: 'high', id: 'r1', cat: 'process_creation', image: 'C:\\x\\a.exe', parent: '', target: '' };
  const first = (lang, over) => { V.lang(lang); return V.view(Object.assign(sample('ok'), { recent: [Object.assign({}, d, over)] }), {}).hist[0].title; };
  const ja = 'Windows のバックアップの記録を消す命令が実行されました';
  assert.equal(first('ja', { ja: ja, title: 'T' }), ja);
  assert.equal(first('en', { ja: ja, title: 'T' }), 'A command that deletes the Windows backup records was run');
  assert.equal(first('ko', { ja: ja, title: 'T' }), 'Windows 백업 기록을 지우는 명령이 실행되었습니다');
  /* a rule that came later (a newer pack of rules): by its title, never in a language the person did not pick */
  assert.equal(first('en', { ja: 'あとから来た決まりの文', title: 'A later rule' }), 'A later rule');
  assert.equal(first('ko', { ja: 'あとから来た決まりの文', title: 'A later rule' }), 'A later rule');
  assert.equal(first('ja', { ja: 'あとから来た決まりの文', title: 'A later rule' }), 'あとから来た決まりの文');
  assert.equal(first('en', { ja: '', title: '' }), 'r1');
  V.lang('en');
});

test('in English and in Korean nothing of the page is left in Japanese, in any state', () => {
  const states = samples();
  assert.ok(states.length >= 6);
  for (const lang of ['en', 'ko']) {
    V.lang(lang);
    for (const name of states) {
      const s = sample(name);
      /* (what the sample itself brings in Japanese - a rule sentence sheepdog does not come with, a person's message - is not the page's) */
      (s.recent || []).forEach((r) => { if (!LANG[lang].rules[r.ja]) r.ja = ''; });
      s.notice = ''; s.contact_name = s.contact_name ? 'Sato' : s.contact_name;
      const v = V.view(s, {});
      const parts = [v, V.apps(s.apps_sample || null, s), V.net(null, s)];
      for (const w of words(parts, [])) {
        assert.ok(!KANA.test(w), lang + ', ' + name + ': Japanese is left: ' + w);
        if (lang === 'en') assert.ok(!HANGUL.test(w), 'en, ' + name + ': ' + w);
        assert.ok(!/\{[a-z]+[|}]/.test(w), lang + ', ' + name + ': a value was not put in: ' + w);
      }
      if (s.solo) for (const w of words(v, [])) assert.ok(!/your administrator|담당자/.test(w), lang + ', ' + name + ' (one person\'s own PC): ' + w);
    }
  }
  V.lang('en');
});

test('English counts one and many; a date is written the way of the language', () => {
  V.lang('en');
  assert.equal(V.since(1800000000 - 7200, 1800000000), '2 hours ago');
  assert.equal(V.since(1800000000 - 3 * 86400, 1800000000), '3 days ago');
  assert.equal(V.t('{n} {n|byte|bytes}', { n: 1 }), '1 byte');
  assert.equal(V.t('{n} {n|byte|bytes}', { n: 0 }), '0 bytes');
  assert.equal(V.t('{n} {n|kind of app is|kinds of apps are} running now.', { n: 1 }), '1 kind of app is running now.');
  assert.equal(V.t('{n} {n|kind of app is|kinds of apps are} running now.', { n: 12 }), '12 kinds of apps are running now.');
  const d = V.day(1800000000 - 40 * 86400, 1800000000);
  assert.match(d, /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d+, \d+:\d\d$/, d);
  V.lang('ko');
  assert.match(V.day(1800000000 - 40 * 86400, 1800000000), /^\d+월 \d+일 \d+:\d\d$/);
  assert.equal(V.since(1800000000 - 7200, 1800000000), '2시간 전');
  V.lang('ja');
  assert.match(V.day(1800000000 - 40 * 86400, 1800000000), /^\d+ 月 \d+ 日 \d+:\d\d$/);
  V.lang('en');
});

test('the page words its own sentences, and lets the person pick the language', () => {
  const html = read('ui', 'index.html'), js = read('ui', 'app.js');
  assert.match(html, /^<!doctype html>\s*<html lang=en>/i);
  /* the first thing under "Details": a person who cannot read the page has little to read past */
  assert.match(html, /<section class=tab data-k=about>\s*<h2>Details<\/h2>\s*<div class="ask lang">/);
  assert.match(html, /<select id=lang aria-label="Language"><option value="">Automatic<\/option><option value=en lang=en>English<\/option><option value=ja lang=ja>日本語<\/option><option value=ko lang=ko>한국어<\/option><\/select>/);
  /* but for the names of the languages (each in its own), the page's file is English only */
  assert.ok(!KANA.test(html.replace('>日本語<', '><')) && !HANGUL.test(html.replace('>한국어<', '><')));
  assert.ok(js.includes("V.lang(V.pickLang(langKept(), navigator.languages || [navigator.language]))") && js.includes('document.documentElement.lang ='));
  const code = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '');       /* (a comment may quote what a person in Japan sees) */
  assert.ok(!KANA.test(code(js)) && !KANA.test(code(read('ui', 'view.js'))), 'the sentences are written in English; the other languages are in lang.js');
});

/* ---- the agent's own windows, the menu of the icon and its notifications (src/lang.c) ---- */

/* the C sources without their comments */
const csrc = (name) => read('src', name).replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
const CFILES = fs.readdirSync(path.join(ROOT, 'src')).filter((f) => f.endsWith('.c'));
/* a table of src/lang.c: [English, Japanese, Korean] as they are written (\" and \n as in C) */
function ctable(name, lit) {
  const c = read('src', 'lang.c');
  const from = c.indexOf(name + '[] = {');
  const body = c.slice(from, c.indexOf('\n};', from));
  const q = lit + '"((?:[^"\\\\\\n]|\\\\.)*)"';
  const re = new RegExp('\\{ ' + q + ',\\s*' + q + ',\\s*' + q + ' \\}', 'g');
  const rows = [];
  let m;
  while ((m = re.exec(body))) rows.push([m[1], m[2], m[3]]);
  return rows;
}
const said = (re) => {
  const out = new Set();
  for (const f of CFILES) { if (f === 'lang.c') continue; const s = csrc(f); let m; while ((m = re.exec(s))) out.add(m[1]); }
  return [...out];
};
const takes = (s) => s.match(/%(?:\.\d+)?(?:ls|s|d)/g) || [];
const shown = (s) => s.replace(/\\n/g, '\n').replace(/\\"/g, '"');      /* as a person reads it */

test('every sentence of the windows, the menu and the notifications is there in Japanese and in Korean', () => {
  for (const [name, lit, re] of [['WIDE', 'L', /\bsd_tw\(L"((?:[^"\\\n]|\\.)*)"\)/g], ['NARROW', '', /\bsd_t\("((?:[^"\\\n]|\\.)*)"\)/g]]) {
    const rows = ctable(name, lit);
    const have = new Set(rows.map((r) => r[0]));
    const want = said(re);
    assert.ok(want.length > 10 || name === 'NARROW', name + ': the sentences were found in the sources');
    assert.equal(have.size, rows.length, name + ': a sentence is in the table twice');
    for (const s of want) assert.equal(have.has(s), true, 'src/lang.c (' + name + ') has no wording for: ' + s);
    for (const s of have) assert.equal(want.includes(s), true, 'src/lang.c (' + name + ') has a wording nothing says: ' + s);
    for (const [en, ja, ko] of rows) {
      /* the values go in by their order (printf): every language takes the same ones in the same order */
      assert.deepEqual(takes(ja), takes(en), 'the Japanese takes other values: ' + en);
      assert.deepEqual(takes(ko), takes(en), 'the Korean takes other values: ' + en);
      assert.equal(KANA.test(en) || HANGUL.test(en) || /[\u4e00-\u9fff]/.test(en), false, 'written in English: ' + en);
      if (/[A-Za-z]{3}/.test(en.replace(/sheepdog|%\w+/g, ''))) {
        assert.equal(/[\u3040-\u30ff\u4e00-\u9fff]/.test(ja), true, 'not Japanese: ' + ja);
        assert.equal(HANGUL.test(ko), true, 'not Korean: ' + ko);
      }
      assert.equal(KANA.test(ko), false, 'Japanese in the Korean: ' + ko);
      for (const j of JARGON) for (const w of [en, ko]) assert.equal(j.test(w), false, 'a word people are not asked to know: ' + w);
      for (const j of ['アラート', 'エージェント', 'テナント', 'トークン', 'プログラム']) assert.equal(ja.includes(j), false, j + ': ' + ja);
    }
  }
});

test('the windows and the notifications are written in English only: the other languages are in src/lang.c', () => {
  /* (what a rule found is the rule's own sentence, in Japanese: ksource.c, stops.c and gatekeep.c bring the
   * built-in ones; the installer that stands by itself carries its few sentences: setupstub.c) */
  for (const f of CFILES) {
    if (['lang.c', 'ksource.c', 'stops.c', 'gatekeep.c', 'setupstub.c'].includes(f)) continue;
    const m = csrc(f).match(/"(?:[^"\\\n]|\\.)*[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7a3](?:[^"\\\n]|\\.)*"/);
    assert.equal(m, null, 'src/' + f + ' says something that is not English: ' + (m && m[0]));
  }
  /* setupstub.c: each of its sentences in the three, through stub_w(English, Japanese, Korean) */
  const stub = csrc('setupstub.c');
  const lits = stub.match(/L"(?:[^"\\\n]|\\.)*[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7a3](?:[^"\\\n]|\\.)*"/g) || [];
  const ja = lits.filter((l) => KANA.test(l)).length, ko = lits.filter((l) => HANGUL.test(l)).length;
  assert.ok(ja >= 5 && ja === ko, 'setupstub.c: as many Japanese pieces as Korean ones (' + ja + ', ' + ko + ')');
  assert.equal((stub.match(/stub_w\(/g) || []).length, 6, 'setupstub.c: stub_w itself and its five sentences');
});

test('a notification fits where Windows shows it: 63 characters of title, 255 of text', () => {
  const wide = ctable('WIDE', 'L'), narrow = ctable('NARROW', '');
  const row = (t, en) => { const r = t.find((x) => x[0] === en); assert.ok(r, 'in the table: ' + en); return r.map(shown); };
  /* titles of a notification, and what the icon says under the pointer */
  for (const en of ['A device seen for the first time connected to the network', 'An app was stopped from starting',
    'This PC was disconnected from the network', 'Message from your administrator', 'sheepdog: needs attention', 'sheepdog: protected']) {
    for (const w of row(wide, en)) assert.ok(w.length <= 63, 'too long for a title (' + w.length + '): ' + w);
  }
  for (const en of ['The test detection was recorded', 'Suspicious activity was found', 'There was activity to check']) {
    for (const w of row(narrow, en)) assert.ok(w.length <= 63, 'too long for a title (' + w.length + '): ' + w);
  }
  /* a name in a title: the organisation's contact, of whatever length - the title is cut, and still says whose message it is */
  for (const w of row(wide, 'Message from %s, your administrator')) assert.ok(w.replace('%s', '山田 太郎').length <= 63, w);
  /* texts with a name in them: an app's file name of 40 characters, a person's name of 30 */
  const app = 'x'.repeat(40), who = 'y'.repeat(30), phone = '000-0000-0000';
  for (const [en] of wide.filter((r) => /Prevent from starting/.test(r[0]))) {
    for (const w of row(wide, en)) assert.ok(w.replace('%ls', app).length <= 255, 'too long (' + w.replace('%ls', app).length + '): ' + w);
  }
  for (const [en] of wide.filter((r) => /Do not turn (it )?off/.test(r[0]))) {
    for (const w of row(wide, en)) assert.ok(w.replace('%s', who).replace('%s', phone).length <= 255, w);
  }
  /* what is said after what was found: with it, the app's name, "stopped" and "N more", 255 leave room for what was found */
  const tails = narrow.filter((r) => /^(The record|Recorded)/.test(r[0]));
  assert.equal(tails.length, 10, 'important and reaching, important and not reaching, to check; each for a named contact, an unnamed one, and one person; and one for a PC used without registering');
  for (let lang = 0; lang < 3; lang++) {
    const fixed = Math.max(...tails.map((r) => shown(r[lang]).replace('%s', who).length))
      + shown(row(narrow, 'This app was stopped.')[lang]).length + shown(row(narrow, 'There are %d more.')[lang]).length + 40 + 12;
    assert.ok(255 - fixed >= 40, ['English', 'Japanese', 'Korean'][lang] + ': ' + (255 - fixed) + ' characters are left for what was found');
  }
});

test('what a rule found is said by the notification as the page says it: src/lang_rules.inc is made from ui/lang.js', () => {
  const made = require('../../tools/lang_rules.js').text();
  assert.equal(read('src', 'lang_rules.inc').replace(/\r\n/g, '\n'), made, 'run  node tools/lang_rules.js  (ui/lang.js was changed)');
  assert.equal(read('src', 'lang.c').includes('#include "lang_rules.inc"'), true);
});

test('the page tells the icon which language was picked, and takes the icon\'s when they differ', () => {
  const app = read('ui', 'app.js'), c = read('src', 'localui.c'), lang = read('src', 'lang.c');
  assert.match(app, /fetch\('\/api\/lang\/' \+ \(code \|\| 'auto'\), \{ method: 'POST'/);
  assert.match(app, /typeof d\.lang !== 'string'/, 'an older tray says nothing about it: the page keeps its own');
  assert.match(c, /"POST \/api\/lang\/", 15\) == 0\) \{\s*if \(origin_is_ours\(req\) && fetch_site_ok\(req\)\) lang_asked/, 'only this page can ask');
  assert.match(c, /\\"lang\\":\\"%s\\"/, 'the state says what is kept');
  for (const code of Object.keys(LANG)) assert.equal(lang.includes('"' + code + '"'), true, 'src/lang.c knows "' + code + '"');
  assert.match(lang, /HKEY_CURRENT_USER/, 'kept for the person, not for the PC');
});

test('the licence of the setup window: the version it says is the one that is recorded, and the translations have every point', () => {
  const ver = /#define SD_TERMS_VER "([0-9-]+)"/.exec(read('src', 'sheepdog.h'))[1];
  const rc = read('src', 'sheepdog.rc');
  const ja = read('src', 'terms', 'ja.txt');
  const points = (s) => s.split('\n').map((l) => (/^\d+\. /.test(l) ? l.match(/^\d+/)[0] : /^[・-]/.test(l) ? '-' : '')).join('');
  for (const l of ['en', 'ja', 'ko']) {
    const s = read('src', 'terms', l + '.txt');
    assert.ok(s.includes(ver), l + ': the date of the version (SD_TERMS_VER)');
    assert.equal(points(s), points(ja), l + ': the same points in the same order as in Japanese');
    assert.ok(rc.includes('terms\\\\' + l + '.txt'), l + ': is in the exe');
  }
  assert.equal(/運営|プログラム/.test(ja), false, 'words we do not use');
  assert.equal(KANA.test(read('src', 'terms', 'ko.txt')) || KANA.test(read('src', 'terms', 'en.txt')), false, 'Japanese in a translation');
});
