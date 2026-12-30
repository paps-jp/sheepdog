/* The page's files themselves: that nothing in them could turn a name into markup or a
 * script, and that the preview sends what the tray sends.   node --test ui/test/ */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');

test('app.js and view.js put nothing on the page as markup', () => {
  for (const f of ['app.js', 'view.js']) {
    const js = read('ui', f).replace(/\/\*[\s\S]*?\*\//g, '');         /* the comments may name what is not used */
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'DOMParser',
      'createContextualFragment', 'srcdoc', 'javascript:', '.cssText', "setAttribute('style'", "setAttribute('on", 'setTimeout("', "setTimeout('"])
      assert.equal(js.includes(bad), false, f + ' uses ' + bad);
  }
  /* (its sentences may speak of "documents": the page itself is document.something, or window) */
  assert.equal(/\b(document|window)\s*[.\[]/.test(read('ui', 'view.js').replace(/\/\*[\s\S]*?\*\//g, '').replace("typeof window !== 'undefined' ? window : this", '')), false, 'view.js does not touch the page');
  assert.equal(/\b(document|window)\s*[.\[]|\bfunction\s+\w+\s*\(/.test(read('ui', 'lang.js').replace(/\/\*[\s\S]*?\*\//g, '').replace("typeof window !== 'undefined' ? window : this", '')), false, 'lang.js is words only');
});

test('index.html has no script and no style written into it', () => {
  const html = read('ui', 'index.html').replace(/<!--[\s\S]*?-->/g, '');
  assert.deepEqual(html.match(/<script[^>]*>/g), ['<script src="/lang.js">', '<script src="/view.js">', '<script src="/app.js">']);
  assert.equal(/<script[^>]*>[^<]/.test(html), false, 'a script with something in it');
  assert.equal(/<style/i.test(html), false);
  assert.equal(/\sstyle\s*=/i.test(html), false);
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'an on...= handler');
  assert.equal(/https?:\/\//i.test(html), false, 'nothing is loaded from anywhere else');
  assert.deepEqual(html.match(/<link[^>]*>/g), ['<link rel=stylesheet href="/app.css">']);
});

test('the page does not show that a browser draws it', () => {
  const js = read('ui', 'app.js');
  for (const n of ['contextmenu', 'dragstart', 'dragover', 'drop']) assert.equal(js.includes("'" + n + "'"), true, n);
  assert.match(js, /addEventListener\('contextmenu', function \(e\) \{\s*e\.preventDefault\(\);/);
  assert.equal(/setAttribute\('href', '#(?!i-)/.test(js), false, 'a link inside the page has no href (Edge would show its address)');
  assert.match(read('ui', 'index.html'), /<meta name=google content=notranslate>/);
});

test('app.css loads nothing from anywhere', () => {
  const css = read('ui', 'app.css');
  assert.equal(/url\(|@import|expression\(/i.test(css), false);
});

test('the preview sends the headers the tray sends', () => {
  const c = read('src', 'localui.c');
  const block = c.slice(c.indexOf('#define SD_UI_HEADERS'), c.indexOf('static void send_all'));
  const tray = {};
  (block.match(/"([^"]*)"/g) || []).map((s) => s.slice(1, -1)).join('').split('\\r\\n').filter(Boolean).forEach((line) => {
    const i = line.indexOf(': ');
    tray[line.slice(0, i)] = line.slice(i + 2);
  });
  const py = read('tools', 'ui_preview.py');
  const dict = py.slice(py.indexOf('HEADERS = {'), py.indexOf('\n}\n', py.indexOf('HEADERS = {')));
  const preview = {};
  const re = /"([A-Za-z-]+)":\s*((?:"[^"]*"\s*)+)/g;
  let m;
  while ((m = re.exec(dict))) preview[m[1]] = m[2].match(/"([^"]*)"/g).map((s) => s.slice(1, -1)).join('');
  assert.deepEqual(preview, tray);
  const csp = tray['Content-Security-Policy'];
  assert.equal(csp.includes('unsafe'), false, 'no unsafe-inline, no unsafe-eval');
  for (const need of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"])
    assert.equal(csp.includes(need), true, need);
});

test('the files the exe carries are the files the page asks for', () => {
  const rc = read('src', 'sheepdog.rc');
  const c = read('src', 'localui.c');
  for (const [id, name, file] of [[201, 'SD_UI_INDEX', 'index.html'], [202, 'SD_UI_CSS', 'app.css'], [203, 'SD_UI_VIEW', 'view.js'], [204, 'SD_UI_APP', 'app.js'], [206, 'SD_UI_LANG', 'lang.js']]) {
    assert.equal(rc.includes(id + ' RCDATA "..\\\\ui\\\\' + file + '"'), true, 'sheepdog.rc: ' + file);
    assert.equal(new RegExp('#define ' + name + '\\s+' + id + '\\b').test(c), true, 'localui.c: ' + name);
  }
  assert.equal(/^207 RCDATA "sheepdog\.ico"/m.test(rc) && /#define SD_UI_ICON\s+207\b/.test(c), true, 'the shield in the window\'s title');
  assert.equal(/"version"|SD_VERSION/.test(c), true);
});

test('an open page keeps every time it measures an age from: what /api/live sends, the page takes', () => {
  /* (it once took the clock and not the times: five minutes on, a PC that was fine read
   * 「管理サーバ つながっていません」 and 「点検が止まっています」) */
  const c = read('src', 'localui.c');
  const body = c.slice(c.indexOf('static void build_live_json'), c.indexOf('static void json_posture'));
  const sent = (body.match(/\\"([a-z_]+)\\":/g) || []).map((s) => s.replace(/[^a-z_]/g, ''));
  assert.deepEqual(sent.sort(), ['check_at', 'live', 'now', 'server_ok', 'sig']);
  const js = read('ui', 'app.js');
  for (const k of sent) if (k !== 'sig') assert.equal(new RegExp('S\\.' + k + ' = d\\.' + k + '\\b').test(js), true, k);
  /* ...and they are the times view.js compares with the clock */
  const v = read('ui', 'view.js');
  for (const k of ['server_ok', 'check_at']) assert.equal(new RegExp('now - s\\.' + k + '\\b').test(v), true, k);
});

test('every sample is a state the tray could send', () => {
  const dir = path.join(ROOT, 'ui', 'samples');
  const keys = Object.keys(JSON.parse(read('ui', 'samples', 'ok.json'))).sort();
  for (const f of fs.readdirSync(dir)) {
    const s = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    assert.deepEqual(Object.keys(s).sort(), keys, f);
    assert.equal(['ok', 'attention', 'isolated', 'not_enrolled', 'stopped'].includes(s.kind), true, f);
  }
  /* ...and has the keys src/localui.c writes */
  const c = read('src', 'localui.c');
  const body = c.slice(c.indexOf('static void build_state_json'), c.indexOf('static long long rules_changed_at'));
  const written = new Set((body.match(/\\"([a-z_]+)\\":|bkey\(b, "([a-z_]+)"/g) || []).map((s) => s.replace(/[^a-z_]/g, '').replace(/^bkeyb/, '')));
  for (const k of keys.filter((k) => k !== '_about')) assert.equal(written.has(k), true, 'localui.c does not write "' + k + '"');
});

test('the sample of running programs is an answer the tray could send', () => {
  const d = JSON.parse(read('ui', 'sample-apps.json'));
  const c = read('src', 'localui.c');
  const body = c.slice(c.indexOf('static void build_apps_json'), c.indexOf('static void profile_dirs'));
  const written = new Set((body.match(/\\"([a-z_]+)\\":/g) || []).map((s) => s.replace(/[^a-z_]/g, '')));
  for (const k of Object.keys(d).filter((k) => k !== '_about')) assert.equal(written.has(k), true, 'localui.c does not write "' + k + '"');
  assert.equal(Array.isArray(d.apps) && d.apps.length > 0, true);
  for (const a of d.apps) {
    assert.deepEqual(Object.keys(a).sort(), ['b', 'c', 'f', 'k', 'n', 'o', 'p', 's', 't']);
    for (const k of Object.keys(a)) assert.equal(written.has(k), true, 'localui.c does not write "' + k + '" in a row');
    assert.equal([0, 1, 2, 3].includes(a.s) && [0, 1, 2, 3].includes(a.k), true);
    if (a.s !== 2) assert.deepEqual([a.o, a.k], ['', 0], 'only a signature Windows accepts names a publisher');
  }
  /* the days a program counts as new: one number, in the agent */
  const hdr = read('src', 'sheepdog.h');
  assert.equal(new RegExp('#define SD_APP_NEW_DAYS\\s+' + d.new_days + '\\b').test(hdr), true);
  assert.equal(read('tools', 'ui_preview.py').includes('"/api/apps"'), true, 'the preview answers it too');
  assert.equal(read('ui', 'app.js').includes("'/api/apps'"), true);
});

test('every picture a page asks for by name is drawn in index.html', () => {
  const html = read('ui', 'index.html');
  const drawn = new Set([...html.matchAll(/<symbol id=i-([a-z]+) /g)].map((m) => m[1]));
  const asked = new Set([...html.matchAll(/href="#i-([a-z]+)"/g)].map((m) => m[1]));
  for (const src of [read('ui', 'app.js'), read('ui', 'view.js')]) {
    for (const m of src.matchAll(/icon\('([a-z]+)'/g)) asked.add(m[1]);
    for (const m of src.matchAll(/\bic: '([a-z]+)'/g)) asked.add(m[1]);
  }
  assert.ok(asked.size >= 15, 'the names were found');
  for (const n of asked) assert.ok(drawn.has(n), 'a picture named ' + n);
  assert.equal(/<symbol[^>]*>[\s\S]*?(<script|href=|style=|on[a-z]+=)[\s\S]*?<\/symbol>/i.test(html), false, 'drawings only');
});

test('the sample of the devices is what the tray answers, and both sides know the address', () => {
  const d = JSON.parse(read('ui', 'sample-net.json'));
  assert.ok(Array.isArray(d.devs) && d.devs.length >= 8);
  for (const x of d.devs) {
    assert.deepEqual(Object.keys(x).sort(), ['b', 'c', 'f', 'h', 'i', 'k', 'l', 'm', 'n', 'o', 'p', 'r', 's', 'u', 'v']);
    assert.match(x.i, /^\d+\.\d+\.\d+\.\d+$/);
    assert.match(x.m, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/);
  }
  assert.equal(read('tools', 'ui_preview.py').includes('"/api/net"'), true, 'the preview answers it too');
  assert.equal(read('ui', 'app.js').includes("'/api/net'"), true);
  /* GET /api/<name>: the table of the lists the page reads (PAGES) */
  assert.match(read('src', 'localui.c'), /static const PageJson PAGES\[\] = \{[^;]*\{ "net", build_net_answer \}/);
});

test('the list on the left: every part has a picture and its name in a piece of its own', () => {
  /* in a narrow window the list is its pictures only and the name comes out beside the
   * picture (app.css): that needs the name in a .nm of its own, and it must stay in the page
   * (see-through, not taken away) so that a screen reader still says where a link leads */
  const html = read('ui', 'index.html');
  const nav = html.slice(html.indexOf('<nav>'), html.indexOf('</nav>'));
  const links = nav.match(/<a [^>]*>[\s\S]*?<\/a>/g) || [];
  assert.equal(links.length >= 7, true, 'the parts of the page');
  for (const a of links)
    assert.match(a, /^<a href="#[a-z]+"[^>]*><svg class=ic aria-hidden=true><use href="#i-[a-z]+"><\/use><\/svg><span class=nm>[^<]+<\/span>(<span class=cnt [^>]*><\/span>)?<\/a>$/, a);
  const css = read('ui', 'app.css');
  const rail = css.slice(css.indexOf('@media(max-width:760px){\n  .app{grid-template-columns:56px'));
  const nm = (rail.match(/nav a \.nm\{[^}]*\}/) || [''])[0];
  assert.equal(nm.includes('opacity:0') && !nm.includes('display:none') && !nm.includes('visibility'), true, 'the name is hidden from the eye only');
  assert.match(rail, /nav a:hover \.nm,nav a:focus-visible \.nm\{opacity:1\}/, 'the pointer and the keyboard both bring the name out');
});

test("the icon's menu names a state in the words of the page's headline", () => {
  /* src/traymenu.c (sd_traymenu_status) and ui/view.js: one state, one wording. Both are written
   * in English; the Japanese and the Korean of the menu are in src/lang.c, the page's in ui/lang.js */
  const c = read('src', 'traymenu.c');
  const fn = c.slice(c.indexOf('void sd_traymenu_status('), c.indexOf('void sd_traymenu_quiet('));
  const said = (fn.match(/sd_tw\(L"([^"]+)"\)/g) || []).map((x) => x.slice(8, -2));
  assert.equal(said.length, 6, 'ok, attention, isolated, not registered (two), stopped');
  const LANG = require('../lang.js');
  const view = read('ui', 'view.js');
  const table = read('src', 'lang.c');
  for (const s of said) {
    assert.equal(view.includes("'" + s + "'"), true, 'the page has no headline "' + s + '"');
    const row = table.match(new RegExp('\\{ L"' + s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '",\\s*L"([^"]*)",\\s*L"([^"]*)" \\}'));
    assert.ok(row, 'src/lang.c has no Japanese and Korean for "' + s + '"');
    /* in Japanese the menu says it shorter (the page: "このパソコンは守られています") */
    assert.equal(LANG.ja.words[s].endsWith(row[1]), true, 'the Japanese of the menu and of the page differ: ' + s);
    assert.equal(LANG.ko.words[s], row[2], 'the Korean of the menu and of the page differ: ' + s);
  }
  for (const bad of ['終了', '一時停止', '保護を止め', 'Quit', 'Exit', 'Pause', '종료', '일시 중지']) {
    assert.equal(c.replace(/\/\*[\s\S]*?\*\//g, '').includes(bad), false, 'the menu offers no way to stop the monitoring: ' + bad);
  }
});
