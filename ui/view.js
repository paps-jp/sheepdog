/* What the page says, as plain data: view(state, ui) takes the state the tray gives
 * (/api/state, see src/localui.c) and returns every sentence, number and list the page shows.
 * No DOM here, so it runs under node as well (ui/test/view.test.js) - app.js puts the result
 * on the screen, as text.
 *
 * Rich text is a list of parts: a string, {a: '#hist', t: 'words'} (a link) or {mut: 'words'}. */
(function (root) {
  'use strict';

  /* ---- the language of the page ----
   * Every sentence is written here in English, and is said through L(): as written, or - on a
   * page in Japanese or Korean - as ui/lang.js has it under that same sentence (one it does not
   * have stays English; ui/test/lang.test.js fails for it). In a sentence, {name} is a value put
   * in and {n|app|apps} the word for one or for more of n. */
  var LANGS = (typeof module !== 'undefined' && module.exports) ? require('./lang.js') : root.SdLang;
  var LANG = 'en', WORDS = LANGS.en;
  function has(code) { return typeof code === 'string' && Object.prototype.hasOwnProperty.call(LANGS, code); }
  function setLang(code) {
    LANG = has(code) ? code : 'en';
    WORDS = LANGS[LANG];
    return LANG;
  }
  /* Which language, for a person who has not chosen one: the first of the languages their browser
   * asks for that the page has; English when it has none of them. chosen = what they picked in the
   * page ('' or anything else = not chosen), list = navigator.languages. */
  function pickLang(chosen, list) {
    var i, c;
    if (has(chosen)) return chosen;
    for (i = 0; i < (list || []).length; i++) {
      c = String(list[i]).slice(0, 2).toLowerCase();
      if (has(c)) return c;
    }
    return 'en';
  }
  function fill(text, p) {
    return text.replace(/\{([a-z]+)(?:\|([^|}]*)\|([^}]*))?\}/g, function (all, k, one, more) {
      if (!p || !(k in p)) return all;
      return one === undefined ? String(p[k]) : (+p[k] === 1 ? one : more);
    });
  }
  /* the sentence in the page's language, before anything is put in. lang.js may hold two
   * wordings: [for an organisation's PC, for one person's own] (see SOLO below) */
  function worded(text) {
    if (LOCAL && Object.prototype.hasOwnProperty.call(WORDS.local, text)) return WORDS.local[text];
    var w = Object.prototype.hasOwnProperty.call(WORDS.words, text) ? WORDS.words[text] : null;
    if (w && typeof w !== 'string') w = SOLO ? w[1] : w[0];
    return w || text;
  }
  function L(text, p) { return fill(worded(text), p); }
  /* a sentence that is only named here and said later (a table made before the language is known) */
  function N(text) { return text; }
  /* a sentence with a link in it, as rich text: a value that is an object stands where its {name} is */
  function P(text, p) {
    var w = SOLO ? soloText(worded(text)) : worded(text), out = [], at = 0, re = /\{([a-z]+)\}/g, m;
    while ((m = re.exec(w))) {
      if (!p[m[1]] || typeof p[m[1]] !== 'object') continue;
      if (m.index > at) out.push(fill(w.slice(at, m.index), p));
      out.push(p[m[1]]);
      at = re.lastIndex;
    }
    if (at < w.length) out.push(fill(w.slice(at), p));
    return out;
  }
  /* whole sentences, one after another: a language written with spaces has one between them */
  function joined() {
    var out = [], i;
    for (i = 0; i < arguments.length; i++) if (arguments[i]) out.push(arguments[i]);
    return out.join(WORDS.space);
  }
  function month(d) { return WORDS.months[d.getMonth()] || ''; }
  /* What a rule found, in a sentence. The rule brings it in Japanese, and its title in English:
   * lang.js has, under the Japanese sentences of the rules that sheepdog comes with, what they
   * are in the other languages; a rule that came later is said by its title. */
  function ruleWords(ja, title) {
    var w = Object.prototype.hasOwnProperty.call(WORDS.rules, ja) ? WORDS.rules[ja] : null;
    if (w && typeof w !== 'string') w = SOLO ? w[1] : w[0];
    return LANG === 'ja' ? (ja || title) : (w || title || ja);
  }

  var GROUPS = [N('App starts'), N('Access to other apps'), N('Windows settings changes'),
    N('Files created or renamed'), N('Drivers and components loaded'), N('Network activity'), N('Other')];
  var DAY = 24 * 60 * 60;

  /* ---- numbers and times as text ---- */
  function comma(v) {
    var s = String(Math.max(0, Math.floor(+v || 0))), out = '', i;
    for (i = 0; i < s.length; i++) {
      if (i && (s.length - i) % 3 === 0) out += ',';
      out += s[i];
    }
    return out;
  }
  function two(n) { return n < 10 ? '0' + n : '' + n; }
  function date(t) { return t > 0 && t <= 32503680000 ? new Date(t * 1000) : null; }
  /* "12:03:15" */
  function clock(t) {
    var d = date(t);
    return d ? d.getHours() + ':' + two(d.getMinutes()) + ':' + two(d.getSeconds()) : '-';
  }
  /* "today 9:02" / "Dec 24, 9:02", in the words of the language shown */
  function day(t, now) {
    var a = date(t), b = date(now);
    if (!a || !b) return '';
    if (a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate())
      return L('Today {t}', { t: a.getHours() + ':' + two(a.getMinutes()) });
    return L('{mon} {d}, {t}', { m: a.getMonth() + 1, d: a.getDate(), t: a.getHours() + ':' + two(a.getMinutes()), mon: month(a) });
  }
  function since(t, now) {
    var d = now - t;
    if (!(t > 0)) return L('Not yet');
    if (d < 120) return L('under a minute ago');
    if (d < 7200) return L('{n} min ago', { n: Math.floor(d / 60) });
    if (d < 172800) return L('{n} {n|hour|hours} ago', { n: Math.floor(d / 3600) });
    return L('{n} {n|day|days} ago', { n: Math.floor(d / 86400) });
  }
  function age(a) {
    if (a < 0) return L('Not yet');
    if (a < 3) return L('just now');
    if (a < 120) return L('{n} sec ago', { n: a });
    return L('{n} min ago', { n: Math.floor(a / 60) });
  }
  function baseName(p) {
    var s = String(p || ''), i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    return i >= 0 ? s.slice(i + 1) : s;
  }
  function str(x) { return typeof x === 'string' ? x : ''; }
  function num(x) { return typeof x === 'number' && isFinite(x) ? x : 0; }

  /* ---- the state ---- */
  /* A page of the console, opened in the language this page is read in: /lang/<code> there keeps the
   * language in the browser and goes on to `path` - so it is still the language after a log in (a
   * ?lang= on the page itself would be lost on the way). '' = the PC has no console at a web address:
   * nothing else may become something to click. */
  function adminAt(s, path) {
    var at = str(s.server);
    return /^https?:\/\//i.test(at) ? at.replace(/\/+$/, '') + '/lang/' + LANG + '?next=' + encodeURIComponent(path) : '';
  }
  function connected(s, now) {
    return !!s.server && !s.auth_rejected && s.server_ok > 0 && now - s.server_ok <= 300;
  }
  /* whole days since the server last answered; 0 = recently, or never yet */
  function quietDays(s, now) {
    if (!s.server || !(s.server_ok > 0)) return 0;
    var d = Math.floor((now - s.server_ok) / 86400);
    return d > 0 ? Math.min(d, 999) : 0;
  }
  /* the self-check of the monitoring process: 0 = none yet, 1 = fine, 2 = it did not see what
   * it should have, 3 = it has not been done for a while */
  function checkState(s, now) {
    if (!(s.check_at > 0)) return 0;
    if (s.check_bad) return 2;
    return now - s.check_at > ((s.limits && s.limits.check_stale) || 300) ? 3 : 1;
  }
  function important(level) { level = str(level).toLowerCase(); return level === 'high' || level === 'critical'; }
  /* What became of a detection at the admin page (the PC is told with the server's answer; the
   * letter is the server's: app/attention.py). null = nothing known: it is as it was found. */
  function settledOf(r) {
    var c = str(r.res), d = dealtWith(r);
    if (c && AUTO.indexOf(c) >= 0) return d ? L('Dealt with · automatic') : L('OK · automatic');
    if (c === 'e' || c === 'd') return L('Dealt with · AI');
    if (c === 'i') return d ? L('Dealt with · AI') : L('OK · AI');
    /* (one person's own PC: the dictionary's second wording says "you") */
    if (c === 'b') return L('OK · administrator');
    if (c === 'h') return L('Dealt with · administrator');
    if (c === 'u') return L('Dealt with · you');
    return '';
  }
  /* The colour a detection had when it was found - of its badge, and of "dealt with" in its steps:
   * blk = sheepdog stopped it (act 1 the app, 3 a script before it ran and the app with it, 4 the script alone), blkx = could not, else how grave it is (hi / mid / lo). A "Prevent from
   * starting" of the person or the administrator is not sheepdog's own stop: those say their own thing. */
  function script(r) { return r.act === 3 || r.act === 4; }
  function colourOf(r) {
    var id = str(r.id), own = id !== 'user_stop' && id !== 'org_stop';
    return own && (r.act === 1 || script(r)) ? 'blk' : own && r.act === 2 ? 'blkx'
      : important(r.level) ? 'hi' : str(r.level).toLowerCase() === 'medium' ? 'mid' : 'lo';
  }
  /* Whether its end is "dealt with" and not "no problem". Where sheepdog stopped the app, the AI or the
   * comparing finding nothing bad in it ends the matter, but "no problem" would read as if nothing had
   * been stopped. What the AI ended without calling it ordinary (e), or calls dangerous and was stopped (d),
   * is never "no problem". A person who says "no problem" of it means just that, and it stays their word. */
  function dealtWith(r) {
    var c = str(r.res);
    return c === 'h' || c === 'u' || c === 'e' || c === 'd' || (colourOf(r) === 'blk' && !!c && (c === 'i' || AUTO.indexOf(c) >= 0));
  }
  /* The same as four steps: found -> sent -> judged -> the result, so that it can be seen by whose
   * word something is no problem. r.res is the console's letter (server: app/attention.py, way), r.got
   * and r.judged when it arrived there and when it was judged. A step: st "on" = done, "now" = being
   * waited for, "off" = not come to yet, "rec" = nothing to do there, "blk" = red, "chk" = amber and
   * "inf" = grey (the colour the detection had); by = whose word an automatic judgement goes back to. [] = the console has said nothing of this line and is not about to. */
  var AUTO = 'aqpkmos';
  function took(a, b) {
    var n = b - a;
    if (!(a > 0) || !(b > 0) || n < 0 || n >= 3600) return '';
    return n < 2 ? L('right on arrival') : n < 60 ? L('{n} sec after arrival', { n: n }) : L('{n} min after arrival', { n: Math.floor(n / 60) });
  }
  function stepsOf(r, s, now) {
    var c = str(r.res), got = +r.got || 0, at = +r.judged || 0, auto = !!c && AUTO.indexOf(c) >= 0, by = null, judge, end;
    function step(st, ic, head, sub, by) { return { st: st, ic: ic, head: head, sub: sub.filter(Boolean), by: by || null }; }
    if (str(r.id) === 'user_stop') return [];                /* it stays on this PC */
    /* sheepdog stopped it (or tried to), right after it was found: a step of its own, between "found"
     * and "sent". Not for an administrator's "Prevent from starting" (that is a different thing). */
    var blk = str(r.id) !== 'org_stop' && (r.act === 1 ? step('blk', 'shield', L('Blocked the app'), [L('on this PC')])
      : script(r) ? step('blk', 'shield', L('Blocked the script'), [r.act === 3 ? L('before it ran') : L('the script only')])
      : r.act === 2 ? step('blk', 'warn', L('Could not stop'), [L('on this PC')]) : null);
    /* what was to be stopped was known to be bad when it was found, and when it was sent: both are red too */
    var did = blk ? 'blk' : 'on', found = step(did, 'eye', L('Found'), [L('on this PC'), day(r.t, now)]);
    if (!c) {
      /* found after the console was last heard (or just before): it is on its way */
      if (!r.way || !str(s.server) || s.kind === 'not_enrolled' || r.t < s.server_ok - 90) return [];
      return [found, blk, step('now', 'server', L('Sending'), [L('waiting for the answer')]), step('off', 'me', L('Judgement'), []), step('off', 'help', L('No result yet'), [])].filter(Boolean);
    }
    if (!auto && 'iedbhurcwn'.indexOf(c) < 0) return [];       /* a letter of a newer console */
    if (c === 'q') by = { ic: 'me', text: L('Going by your administrator: "no problem from now on"') };
    else if (c === 'p') by = { ic: 'me', text: L('Going by an earlier judgement of your administrator') };
    else if (c === 'k') by = { ic: 'ai', text: L('Going by an earlier judgement of the AI') };
    else if (c === 'm') by = { ic: 'ai', text: L('Going by the AI, which judged it so several times in a row') };
    else if (c === 'o') by = { ic: 'shield', text: L('Going by the sheepdog DB') };
    else if (c === 's') by = { ic: 'pc', text: L('Going by the main use of this PC') };
    else if (auto) by = { ic: 'hist', text: L('Going by an earlier judgement') };
    judge = auto ? step('on', 'auto', L('Matched automatically'), [took(got, at)], by)
      : c === 'd' ? step('blk', 'ai', L('Checked by the AI'), [took(got, at)])
      : c === 'i' || c === 'e' || c === 'c' ? step('on', 'ai', L('Checked by the AI'), [took(got, at)])
      : c === 'r' ? step('now', 'ai', L('The AI is checking'), [])
      : c === 'u' ? step('on', 'me', L('Checked by you'), [took(got, at)])
      : c === 'b' || c === 'h' ? step('on', 'me', L('Checked by your administrator'), [took(got, at)])
      : c === 'n' ? step('rec', 'log', L('Nothing to judge'), [])
      : step('now', 'me', L('Waiting for a check'), [L('Your administrator decides')]);      /* whom it waits for: nothing else ends it */
    end = c === 'n' ? step('rec', 'log', L('Kept on record'), [])
      : c === 'r' || c === 'w' ? step('off', 'help', L('No result yet'), [])
      : c === 'c' ? step('now', 'help', L('No result yet'), [L('Your administrator decides')])
      : c === 'd' ? step('blk', 'ok', L('Dealt with'), [L('Dangerous, and already stopped'), at ? day(at, now) : ''])
      : c === 'e' ? step('on', 'ok', L('Dealt with'), [L('No clear danger was found'), at ? day(at, now) : ''])
      /* the same words for two things: what the AI or the comparing found nothing bad in is the calm colour and says so
       * (not "it is safe": they can err); what a person dealt with keeps the colour it was found with */
      : dealtWith(r) && c !== 'h' && c !== 'u' ? step('on', 'ok', L('Dealt with'), [L('No danger was found'), at ? day(at, now) : ''])
      : dealtWith(r) ? step({ mid: 'chk', lo: 'inf' }[colourOf(r)] || 'blk', 'ok', L('Dealt with'), [at ? day(at, now) : ''])
      : step('on', 'ok', L('No problem'), [at ? day(at, now) : '']);
    return [found, blk, step(did, 'server', L('Sent'), [L('to the management server'), got ? day(got, now) : '']), judge, end].filter(Boolean);
  }
  function badge(r) {
    var done = settledOf(r), dealt = dealtWith(r), cls = colourOf(r);
    if (r.test) return { cls: 'tst', text: L('Test') };
    /* a plain "no problem" is the calm colour; "dealt with" was a real threat, so it keeps the
     * colour it had and only says it was handled - it is not repainted to the calm colour. */
    if (done) return { cls: dealt ? cls : 'fine', text: done };
    return { cls: cls,
      text: cls === 'blk' ? (script(r) ? L('Blocked the script') : L('Blocked the app')) : cls === 'blkx' ? L('Could not stop')
        : cls === 'hi' ? L('Important') : cls === 'mid' ? L('Check') : L('Info') };
  }
  function what(r) { return ruleWords(str(r.ja), str(r.title)) || str(r.id); }

  /* One line of the log as a sentence. */
  function feedSentence(it) {
    var who = str(it.who) || L('An app with no known name'), w = str(it.what), s;
    switch (it.g) {
      case 0: s = w ? L('{who} started (from {w})', { who: who, w: w }) : L('{who} started', { who: who }); break;
      case 1: s = L('{who} accessed {w}', { who: who, w: w || L('another app') }); break;
      case 2: s = L('{who} changed a Windows setting', { who: who }); break;
      case 3: s = L('{who} created or renamed a file', { who: who }); break;
      case 4: s = w ? L('{who} loaded {w}', { who: who, w: w }) : L('Driver {who} was loaded', { who: who }); break;
      case 5: s = L('{who} used the network', { who: who }); break;
      default: s = L('Other activity by {who}', { who: who });
    }
    return it.n > 1 ? s + ' ×' + it.n : s;
  }

  /* ---- one person's own PC (state.solo, said by the console) ----
   * There is no administrator to send the person to: they look at the console themselves. A
   * sentence that names one has a second wording: in English and Korean lang.js holds both and
   * L() picks; in Japanese it is put in afterwards, piece by piece (lang.js, ja.solo) - the
   * functions below are written for an organisation and their answers pass through soloText. */
  var SOLO = false;
  /* ...and one that is used without registering (state.local, with solo): there is no console
   * either, what is found stays on this PC. The sentences that would send the person to the
   * console, or say that something was sent there, have their wording for it in lang.js, `local`. */
  var LOCAL = false;
  function soloText(t) {
    var i, pairs = WORDS.solo;
    if (typeof t !== 'string' || !pairs) return t;
    for (i = 0; i < pairs.length; i++) if (t.indexOf(pairs[i][0]) >= 0) t = t.split(pairs[i][0]).join(pairs[i][1]);
    return t;
  }
  /* (names and places that come from the PC are left as they are: they are not sentences of ours) */
  var SOLO_SKIP = { name: 1, who: 1, prog: 1, pic: 1, key: 1, mac: 1, ip: 1, p: 1, path: 1, line: 1, devName: 1, a: 1, vendor: 1, model: 1, page: 1 };
  function soloAll(x) {
    var k;
    if (typeof x === 'string') return soloText(x);
    if (Array.isArray(x)) return x.map(soloAll);
    if (x && typeof x === 'object') for (k in x) if (!SOLO_SKIP[k]) x[k] = soloAll(x[k]);
    return x;
  }
  function forSolo(f) { return function () { var r = f.apply(null, arguments); return SOLO ? soloAll(r) : r; }; }
  /* a sentence written in the page itself or in app.js */
  function t(text, p) { var w = L(text, p); return SOLO ? soloText(w) : w; }

  /* ---- the parts ---- */
  function homeState(s, now, nrc) {
    var name = str(s.contact_name), ask = false, o = { cls: 'warn', warn: true, big: '', text: [], lead: L('Need help?') };
    switch (s.kind) {
      case 'isolated':
        o.cls = 'bad'; o.big = L('This PC is disconnected from the network'); ask = true;
        o.text = [name ? L('Leave the PC on and call {name}, your administrator.', { name: name }) : L('Leave the PC on and contact your administrator.')];
        break;
      case 'stopped':
        o.big = L('Monitoring has stopped'); ask = true;
        o.text = [L('Please let your administrator know.')];
        break;
      case 'not_enrolled':
        o.big = s.auth_rejected ? L('The registration is no longer valid') : L('Not registered yet');
        o.text = [s.auth_rejected ? L('When you get a new registration code from your administrator, you can register again with "Register again" below.')
                                  : L('When you get a registration code from your administrator, you can register with "Register" below.')];
        break;
      case 'attention':
        o.big = L('Suspicious activity was found'); ask = true;
        if (LOCAL)
          o.text = [joined(L('The record is on this PC. If you recognize what was found, you can mark it as handled below.'),
            L('An app you do not recognize can be prevented from starting or quarantined under "Running apps".'))];
        else if (s.delivering)
          o.text = [joined(name ? L('The record was sent to {name}, your administrator.', { name: name }) : L('The record was sent to your administrator.'),
            L('You can keep using the PC until you hear from them.'),
            /* (a server that says whether it was dealt with: nothing else takes the warning down) */
            s.held ? L('This notice goes away once your administrator has checked it.') : '')];
        else
          o.text = [joined(L('The management server cannot be reached right now, so the record has not arrived yet.'),
            name ? L('Please tell {name}, your administrator.', { name: name }) : L('Please tell your administrator.'))];
        if (nrc) o.text = o.text.concat(P(' What was found is listed in {a}.', { a: { a: '#hist', t: L('Detection history') } }));
        /* alone, the one who deals with it is the one who reads this: the way there */
        if (s.solo && adminAt(s, '/')) o.text = o.text.concat(P(' You can handle it on the {a}.', { a: { a: adminAt(s, '/'), t: L('admin page') } }));
        break;
      default:
        o.cls = 'ok'; o.warn = false; o.big = L('This PC is protected');
        o.text = [L('There is nothing you need to do.')];
    }
    if (ask && !LOCAL) o.lead = s.solo ? L('Admin page') : L('Administrator');
    return o;
  }

  /* Alone, and the AI's reading is there to be had (the console says so, nothing else): what it
   * would take off the person's hands, said where they look. Said as what the plan adds - the
   * watching is the same without it. */
  function inviteBox(s, waiting) {
    if (!s.solo || !s.ai_invite || !adminAt(s, '/')) return null;
    return {
      title: L('AI analysis is not available right now (Free plan)'),
      text: joined(waiting ? L('Suspicious activity has been found.') : L('When suspicious activity is found, you have to check each item yourself to see whether it is dangerous.'),
        L('With the Standard plan, AI analyzes it and automatically marks harmless actions as handled.')),
      link: { a: adminAt(s, '/settings?s=plan'), t: L('See the Standard plan') }
    };
  }

  /* Each tile leads to the part of the page that shows what it sums up: to = the part (a name
   * of index.html's sections), tab = which of the log's lists ('' = all of it). */
  function tiles(s, now, counts) {
    var stopped = s.kind === 'stopped', lv = s.live, out = [], more = '', d;
    out.push(stopped ? { ic: 'eye', ok: false, name: L('Monitoring'), value: L('Stopped'), more: L('Please let your administrator know') }
      : { ic: 'eye', ok: true, name: L('Monitoring'), value: L('Running'),
          more: s.sensor === 'kernel' ? L('Watching with its own driver') : L('Watching through Windows records (Sysmon)') });

    if (str(s.rules_ver)) more = L('Version {v}', { v: s.rules_ver });
    else if ((d = date(s.rules_at))) more = L('Version of {mon} {d}, {y}', { y: d.getFullYear(), m: d.getMonth() + 1, d: d.getDate(), mon: month(d) });
    /* "up to date" only while the server says so (state.rules_now); how many there are is under "Details" */
    out.push({ ic: 'rules', ok: !stopped, name: L('Detection definitions'), value: stopped ? L('Not in use') : s.rules_now ? L('Up to date') : L('In use'), more: more });

    more = L('Last contact: {when}', { when: since(s.server_ok, now) });
    if (LOCAL) out.push({ ic: 'server', ok: false, off: true, name: L('Registration'), value: L('Used without registering'), more: L('The record stays on this PC') });
    else if (!s.server || s.auth_rejected) out.push({ ic: 'server', ok: false, name: L('Management server'), value: L('Not registered'), more: s.solo ? L('You can register with "Register" below') : L('Please let your administrator know') });
    else if (connected(s, now)) out.push({ ic: 'server', ok: true, name: L('Management server'), value: L('Connected'), more: more });
    else out.push({ ic: 'server', ok: false, name: L('Management server'), value: L('Not connected'), more: more });

    out.push({ ic: 'hist', ok: counts.important === 0, name: L('Detections (last 24 hours)'), value: L('{n} important', { n: counts.important }),
               more: L('{n} other {n|record|records}', { n: counts.other }) });
    out[0].to = 'log'; out[0].tab = ''; out[0].go = L('View the activity log');
    out[1].to = 'log'; out[1].tab = 'sus'; out[1].go = L('View the suspicious activity found');
    out[2].to = 'about'; out[2].go = L('View details');
    out[3].to = 'hist'; out[3].go = L('View the detection history');
    /* The AI's reading is not in use and could be had (the same asking as inviteBox): a fifth tile
     * that says so. `off`: neither fine nor wrong, so it carries no mark of either; where the
     * mark would be it names the plan the person is on (`tag`: the console offers the reading
     * only to one who uses sheepdog without paying). It leads out, to the plan's page. */
    if (inviteBox(s, false)) out.push({ ic: 'ai', ok: false, off: true, tag: L('Free plan'), name: L('AI analysis'), value: L('Off'),
                                        more: L('Check suspicious activity yourself'), href: inviteBox(s, false).link.a, go: L('See the Standard plan') });
    return out;
  }

  /* a button that asks the tray for something and waits for the state to show the answer */
  function asked(at, now) { return at > 0 && now - at <= 300; }

  function testBox(s, ui, now, newestTest) {
    var stopped = s.kind === 'stopped';
    var o = { disabled: stopped, cls: '',
              msg: stopped ? L('Monitoring has stopped, so this cannot be done right now.')
                           : L('This sends a harmless signal and checks that monitoring notices it. It takes a few seconds.') };
    if (stopped) return o;
    if (ui.testErr) { o.cls = 'ng'; o.msg = L('This cannot be done right now. Wait a moment and press again.'); return o; }
    if (!asked(ui.testAt, now)) return o;
    if (newestTest >= ui.testAt - 2) { o.cls = 'ok'; o.msg = L('The test detection was recorded. Monitoring is working.'); }
    else if (now - ui.testAt > 20) { o.cls = 'ng'; o.msg = L('The signal was sent, but it was not recorded. Please tell your administrator.'); }
    else { o.disabled = true; o.msg = L('Checking…'); }
    return o;
  }

  /* A PC without a registration the server accepts (never registered, or taken off the list in
   * the console): the button that opens the setup window, where the new code is typed. null =
   * not shown. */
  function regBox(s, ui, now) {
    var again = !!s.auth_rejected, o;
    if (s.kind !== 'not_enrolled' && !LOCAL) return null;
    o = { title: again ? L('Register again') : L('Register'), btn: again ? L('Register again') : L('Register'), disabled: false, cls: '',
          msg: L('This opens the window for registering. Before it opens, Windows asks for administrator approval.') };
    if (ui.regErr) { o.cls = 'ng'; o.msg = L('It cannot be opened right now. Wait a moment and press again.'); return o; }
    if (asked(ui.regAt, now)) o.msg = L('The window is open. Go on in it.');
    return o;
  }

  function diagBox(s, ui, now) {
    var can = s.kind !== 'stopped' && s.kind !== 'not_enrolled' && !!s.server && !LOCAL;
    var o = { disabled: !can, cls: '', msg: '' };
    if (!can) { o.msg = L('Monitoring has stopped or this PC is not registered with the management server, so nothing can be sent right now.'); return o; }
    o.msg = joined(L('This sends the state of sheepdog itself and the last part of its own operation log to the management server.'),
            L('Your administrator and support use it to find the cause. It does not include the contents of documents or emails, or the pages you opened.'));
    if (s.diag_at > 0 && !s.diag_failed) o.msg += L(' Last sent: {when}.', { when: day(s.diag_at, now) });
    if (ui.diagErr) { o.cls = 'ng'; o.msg = L('It cannot be sent right now. Wait a moment and press again.'); return o; }
    if (!asked(ui.diagAt, now)) return o;
    if (s.diag_at >= ui.diagAt - 2) {
      if (!s.diag_failed) { o.cls = 'ok'; o.msg = L('The diagnostic information was sent. Please tell your administrator that you sent it.'); }
      else { o.cls = 'ng'; o.msg = L('It could not be sent. Check that the PC is connected to the internet and press again.'); }
    } else if (now - ui.diagAt > 45) { o.cls = 'ng'; o.msg = L('It could not be sent. Wait a moment and press again.'); }
    else { o.disabled = true; o.msg = L('Sending…'); }
    return o;
  }

  /* Whether support may look at what was found here (src/share.c). In an organization the admin
   * page decides, and this only says how it stands. One person alone answers it here: on the home
   * while it has not been answered (both answers look alike, and neither is chosen for them), and
   * at any time under "Details". null = the server has no such thing. */
  function shareBox(s, ui, now, home) {
    var v = str(s.share), mine = !!s.solo && asked(ui.shareAt, now), done = mine && s.share_at >= ui.shareAt - 2, can, where, o;
    if (v !== '0' && v !== '1' && v !== 'ask') return null;
    can = !!s.solo && s.kind !== 'stopped' && s.kind !== 'isolated' && s.kind !== 'not_enrolled';
    if (home && !(can && (v === 'ask' || (done && !s.share_bad)))) return null;
    o = { title: home && v === 'ask' ? L('Help improve detection?') : L('Help improve detection'), cls: '', msg: '', disabled: false, buttons: [],
          state: v === 'ask' ? '' : !s.solo ? (v === '1' ? L('Your organization is helping.') : L('Your organization is not helping.'))
            : v === '1' ? L('You are helping.') : L('You are not helping now.'), on: v === '1',
          lead: L('sheepdog support looks only at what was recorded as suspicious activity, and uses it to respond to new attack methods and to reduce mistaken notices.'),
          see: [L('Records of suspicious activity (including those that have arrived so far)'),
                L('In them: the name and place of the app, the text of the command or script, the names and places of the files and settings involved, the address it connected to, when it used the camera or the microphone or captured the screen, and the AI assessment')],
          not: [L('The contents of documents, photos and emails'), L('The screen, what you type, and the contents of pages you view'), L('Everyday activity that was not recorded as suspicious')],
          warn: L('Names are made anonymous as far as possible before sheepdog support looks.'),
          note: L('The same protection reaches you if you do not help.') };
    if (!s.solo) { o.note = joined(o.note, L('This is decided on the admin page.')); return o; }
    where = home ? L('You can change this at any time under "Details". It applies to all of your PCs.') : L('It applies to all of your PCs.');
    o.note = joined(o.note, where);
    if (home && v !== 'ask') { o.note = where; o.short = true; o.cls = 'ok'; o.msg = v === '1' ? L('Thank you.') : ''; return o; }
    if (v !== '1') o.buttons.push({ use: '1', t: L('Help') });
    if (v === 'ask') o.buttons.push({ use: '0', t: L('Do not help') });
    if (v === '1') o.buttons.push({ use: '0', t: L('Stop helping') });
    o.disabled = !can;
    if (ui.shareErr) { o.cls = 'ng'; o.msg = L('It cannot be done right now. Wait a moment and press again.'); }
    else if (mine && !done && now - ui.shareAt <= 45) { o.disabled = true; o.msg = L('Telling the management server…'); }
    else if (mine && (!done || s.share_bad)) { o.cls = 'ng'; o.msg = L('It could not be done. Check that the PC is connected to the internet and press again.'); }
    return o;
  }

  /* What this PC is mainly used for (src/purpose.c): three cards. What is pressed holds,
   * and the home asks once (after the question about helping, never both at a time). Once an
   * organization's administrator chose (purpose_held), a card pressed here is only asked for, and
   * it says so. null = the server has no such thing. */
  function purposeBox(s, ui, now, home) {
    var v = str(s.purpose), own = !!s.solo || !!s.local || !s.purpose_held, wish = own ? '' : str(s.purpose_wish), dev = str(s.dev_app), mine = asked(ui.useAt, now),
      done = mine && s.purpose_at >= ui.useAt - 2 && !s.purpose_bad, can, o;
    if (!/^[123]$/.test(v)) { if (!s.local) return null; v = '1'; }
    can = s.kind !== 'stopped' && s.kind !== 'isolated' && s.kind !== 'not_enrolled';
    if (home && !((own || done) && can && str(s.share) !== 'ask' && (s.purpose_ask || done))) return null;
    o = { title: home ? L('What do you mainly use this PC for?') : L('Main use of this PC'), cls: '', msg: '', disabled: !can, skip: '', short: false, tip: '',
          lead: L('Choose one, and there are fewer notices about ordinary work. Important notices arrive the same way whichever you choose.'),
          cards: [
            { use: '1', ic: 'doc', name: L('Everyday work'), text: L('Email, documents, the web and so on. If you are not sure, this one'), effect: L('Notices arrive as usual') },
            { use: '2', ic: 'code', name: L('Development'), text: L('Writing programs, AI development tools and so on'), effect: L('"Check" notices about what a development app started are only recorded') },
            { use: '3', ic: 'tool', name: L('IT administration'), text: L('Managing other PCs and servers'), effect: L('"Check" notices about administration commands are put together by kind, one a day at most') }],
          note: own ? joined(home ? L('You can change this at any time under "Details".') : '', s.solo || s.local ? '' : L('Your administrator can change this too.')) : L('This is decided on the admin page. If you choose another one, your administrator is asked for it.') };
    o.cards.forEach(function (c) {
      c.on = c.use === v && !(home && !done);
      c.tag = c.on ? L('In use now') : c.use === wish ? L('Asked for') : '';
    });
    if (home && done) { o.short = true; o.cls = 'ok'; o.msg = wish ? L('Your administrator can now see what you asked for.') : L('Set to "{use}".', { use: o.cards[+v - 1].name }); return o; }
    if (dev && v !== '2' && wish !== '2') o.tip = L('{app} is installed on this PC. If you develop on it, "Development" fits.', { app: dev });
    if (home) o.skip = L('Decide later');
    if (ui.useErr) { o.cls = 'ng'; o.msg = L('It cannot be done right now. Wait a moment and press again.'); }
    else if (mine && !(s.purpose_at >= ui.useAt - 2) && now - ui.useAt <= 45) { o.disabled = true; o.msg = L('Setting it…'); }
    else if (mine && !done) { o.cls = 'ng'; o.msg = L('It could not be done. Check that the PC is connected to the internet and press again.'); }
    else if (done) { o.cls = 'ok'; o.msg = wish ? L('Your administrator can now see what you asked for.') : L('Saved.'); }
    return o;
  }

  /* One person's own PC: that person does not go to the console, so what was found can be marked
   * as dealt with here, all of it at once (two presses: ui.dealAsk is the first). The server does
   * it only for an organization of one person. Nothing is deleted by it, and for a day the page
   * says that it was done from here: a program that pressed for the person would not go unseen. */
  var DEALT_SHOWN = 86400;
  function dealBox(s, ui, now) {
    var solo = LOCAL || (!!s.solo && /^https?:\/\//i.test(str(s.server)));
    var open = s.kind === 'attention' && !!s.held && (LOCAL || !!s.delivering);
    var mine = asked(ui.dealtAt, now), done = mine && s.dealt_at >= ui.dealtAt - 2;
    var trail = s.dealt_at > 0 && s.dealt_n > 0 && now - s.dealt_at < DEALT_SHOWN
      ? L('{when}: {n} {n|item was|items were} marked as handled together from this PC.', { when: day(s.dealt_at, now), n: comma(s.dealt_n) }) : '';
    var o = { title: L('Mark all suspicious activity as handled'), btn: L('Mark all as handled'), cancel: false, disabled: false, cls: '', msg: '' };
    if (!solo) return null;
    if (ui.dealtErr) { o.cls = 'ng'; o.msg = L('It cannot be done right now. Wait a moment and press again.'); return open ? o : null; }
    if (mine && !done) {
      if (now - ui.dealtAt > 45) { o.cls = 'ng'; o.msg = L('It could not be done. Check that the PC is connected to the internet and press again.'); return open ? o : null; }
      o.disabled = true; o.msg = L('Telling the management server…');
      return o;
    }
    if (done && s.dealt_n < 0) { o.cls = 'ng'; o.msg = L('It could not be done. Check that the PC is connected to the internet and press again.'); return open ? o : null; }
    if (open) {
      if (ui.dealAsk) {
        o.btn = L('Mark as handled'); o.cancel = true;
        o.msg = L('Everything waiting on the admin page will be marked as handled. First check the detection history for anything you do not recognize. No records are deleted.');
      } else o.msg = L('Check the detection history. If you recognize everything in it, you can mark it all as handled here.') + (trail ? ' (' + trail + ')' : '');
      return o;
    }
    /* done: no button, and for a day the line that says so */
    if (!trail) return null;
    return { title: L('Marked all as handled'), btn: '', cancel: false, disabled: true, cls: '',
             msg: joined(trail, L('The records are still in the detection history. If you do not remember pressing this, check the admin page (it can be undone for 24 hours).')) };
  }

  function liveBox(lv, now) {
    var a = lv.last_at > 0 ? Math.max(0, now - lv.last_at) : -1, m = lv.m || [], max = 1, since0 = day(lv.started_at, now);
    m.forEach(function (v) { if (v > max) max = v; });
    return {
      age: age(a), seen: comma(lv.seen), since: since0 ? L('Counting since {when}', { when: since0 }) : '',
      /* one bar a minute, oldest on the left: a minute with anything in it stays visible */
      bars: m.map(function (v, i) {
        var k = m.length - 1 - i;
        return { pct: v ? Math.max(6, Math.floor(v * 100 / max)) : 2, title: k ? L('{k} min ago: {n}', { k: k, n: comma(v) }) : L('This minute: {n}', { n: comma(v) }) };
      }),
      groups: (lv.g || []).map(function (v, i) { return { label: L(GROUPS[i] || GROUPS[6]), n: comma(v), show: v > 0 }; })
    };
  }

  /* what a detection is about, in a word: the program; for a device on the network, the device */
  function whoOf(r) { return str(r.cat) === 'network_device' ? str(r.target) : baseName(r.image); }

  /* the key of a file's picture (/api/icon/<key>): sixteen hex digits from the PC, or nothing */
  function picOf(k) { return /^[0-9a-f]{16}$/.test(str(k)) ? str(k) : ''; }

  /* Parts of Windows that only pass a start on (the list of running apps, "what started it") */
  var HANDS_OVER = { 'openwith.exe': 1, 'explorer.exe': 1, 'sihost.exe': 1, 'runtimebroker.exe': 1, 'dllhost.exe': 1,
                     'startmenuexperiencehost.exe': 1, 'searchhost.exe': 1, 'shellexperiencehost.exe': 1,
                     'applicationframehost.exe': 1, 'launchwinapp.exe': 1, 'pcalua.exe': 1, 'consent.exe': 1 };

  function detection(r, s, now, open) {
    var c = str(r.cat), rows = [];
    var target = c === 'file_event' || c === 'hidden_text' || c === 'mass_file_change' || c === 'ps_script' ? L('File') : c === 'registry_event' ? L('Setting location')
      : (c === 'process_access' || c === 'create_remote_thread') ? L('Target app')
      : c === 'image_load' ? L('File loaded') : c === 'network_device' ? L('Device found') : c === 'credential_read' ? L('File read') : L('Target');
    function row(k, v) { if (str(v)) rows.push([k, v]); }
    row(L('Time found'), day(r.t, now) + ' (' + clock(r.t) + ')');
    row(c === 'driver_load' ? L('Driver') : L('App'), r.image);
    row(L('Started by'), r.parent);
    row(target, r.target);
    rows.push([L('What was done'), str(r.id) === 'org_stop' ? L('Your administrator has set this app to "Prevent from starting", so it was stopped. If you need to use it, ask your administrator.')
      : str(r.id) === 'user_stop' ? L('You set this app to "Prevent from starting", so it was stopped. This record stays only on this PC. To release it, go to "Stopped items" under "Running apps".')
      : r.test ? L('The test detection was recorded. Monitoring is working. This record also reaches your administrator on the admin page.')
      : r.act === 1 ? L('This app was stopped. The record goes to your administrator on the admin page.')
      : r.act === 2 ? L('sheepdog tried to stop this app but could not. The record goes to your administrator on the admin page.')
      : r.act === 3 ? L('This script was stopped before it ran, and the app that was to run it was closed. If you need the script, ask your administrator, who can let it run on the admin page.')
      : r.act === 4 ? L('This script was stopped before it ran. The app that was to run it is still open. If you need the script, ask your administrator, who can let it run on the admin page.')
      : L('Recorded. It goes to your administrator on the admin page.')]);
    row(L('Rule matched'), str(r.title) ? r.title + ' (' + str(r.id) + ')' : str(r.id));
    /* a rule made from someone else's (Sigma): its licence asks that a match names the author */
    if (str(r.author)) row(L('Rule author'), L('{who} (based on the public Sigma rules)', { who: r.author }));
    return { key: r.t + '|' + str(r.id) + '|' + str(r.image), open: open, badge: badge(r), title: what(r), when: day(r.t, now), steps: stepsOf(r, s, now), rows: rows,
             pic: picOf(r.ic) };
  }

  /* one row: 'y' = fine (a check), 'n' = deserves a look (!), 'q' = not known (?) */
  function mark(v) { return v > 0 ? 'y' : v === 0 ? 'n' : 'q'; }

  function guard(s, now) {
    var p = s.posture, on, o = { none: '', win: [], risky: [], fine: false, at: '', count: 0 }, t, k;
    if (!p) {
      o.none = s.kind === 'stopped' ? L('Monitoring has stopped, so this cannot be checked.') : L('Not checked yet. It appears a little while after startup.');
      return o;
    }
    on = p.on || {};
    for (k in on) if (on[k]) o.count++;
    o.win.push({ ic: 'shield', state: mark(p.av), name: L('Antivirus'),
      text: p.av > 0 ? L('On.') : p.av === 0 ? L('It is off, or its definitions (the information it uses to recognize threats) are out of date. Please tell your administrator.') : L('Could not be checked.') });
    o.win.push({ ic: 'wall', state: mark(p.fw), name: L('Firewall'),
      text: p.fw > 0 ? L('On. It stops unwanted connections from outside.') : p.fw === 0 ? L('It is off. Connections from outside reach this PC as they are. Please tell your administrator.') : L('Could not be checked.') });
    if (p.wu_days < 0) t = L('The date of the last update could not be checked.');
    else if (p.wu_days === 0) t = L('An update was installed today.');
    else if (!on.wu) t = L('An update was installed {n} {n|day|days} ago.', { n: p.wu_days });
    else t = L('No update has been installed for {n} {n|day|days}. Check for updates under "Settings" > "Windows Update".', { n: p.wu_days });
    if (on.reboot) t += L(' An update is waiting for a restart. Restart the PC when you reach a good stopping point.');
    o.win.push({ ic: 'update', state: p.wu_days < 0 ? (on.reboot ? 'n' : 'q') : (on.wu || on.reboot) ? 'n' : 'y', name: L('Windows updates'), text: t });
    o.win.push({ ic: 'guard', state: p.enc === 1 ? 'y' : p.enc < 0 ? 'q' : 'n', name: L('Disk encryption'),
      text: p.enc === 1 ? L('On. Even if the PC is lost, the files on it cannot be read.')
        : p.enc === 0 ? L('Off. If the PC is lost or stolen, the files on it could be read. If you take this PC out, talk to your administrator.')
        : p.enc === 2 ? L('The disk is encrypted, but protection is paused right now (it is being prepared or is suspended). If this continues, please tell your administrator.')
        : L('Could not be checked (this edition of Windows may not have the feature).') });

    if (on.wdigest) o.risky.push({ state: 'n', name: L('Windows is set to keep the sign-in password in memory as it is'),
      text: L('This setting is normally off, and intruders sometimes turn it on to steal passwords. If you do not know why it is on, tell your administrator right away.') });
    if (on.uac) o.risky.push({ state: 'n', name: L('The "Do you want to allow this app to make changes?" prompt is turned off'),
      text: L('Apps can change the whole PC without asking. Ask your administrator to turn it back on.') });
    if (on.rdp) o.risky.push({ state: 'n', name: L('This PC can be operated from somewhere else (Remote Desktop)'),
      text: L('It can be a way in from outside. If you do not use it, turn it off under "Settings" > "System" > "Remote Desktop". If you do use it, you can leave it as it is.') });
    if (on.smb1) o.risky.push({ state: 'n', name: L('An old way of sharing files (SMB 1.0) is turned on'),
      text: L('It was used in attacks that caused great damage in the past. Unless an old printer or NAS needs it, ask your administrator to turn it off.') });
    if (on.autologon) o.risky.push({ state: 'n', name: L('This PC signs in automatically, without a password'),
      text: L('The password is stored on the PC, and anyone can use it just by turning it on. Talk to your administrator.') });
    if (!o.risky.length) {
      o.fine = true;
      o.risky.push({ state: 'y', name: L('None found'),
        text: L('No settings that make the PC easier to attack were found (ways in from outside, old sharing methods, skipped prompts and so on).') });
    }
    o.at = L('Last checked: {when}.', { when: day(p.at, now) });
    return o;
  }

  function about(s, now) {
    var stopped = s.kind === 'stopped', rows = [], t;
    rows.push([L('PC name'), [str(s.host)]]);
    rows.push([L('Version'), [str(s.v)]]);
    rows.push([L('Monitoring method'), [stopped ? L('Stopped') : s.sensor === 'kernel' ? L('Its own driver')
      : s.sensor === 'sysmon' ? L('Windows records (Sysmon)') : L('None')]]);
    if (str(s.rules_ver)) rows.push([L('Version of the detection definitions'), s.live && s.live.rules
      ? [s.rules_ver + ' ', { mut: L('It recognizes {n} {n|method|methods} of attack and other suspicious activity.', { n: comma(s.live.rules) }) }] : [s.rules_ver]]);
    if (!stopped && s.sensor === 'kernel') {
      if (str(s.drv_ver)) rows.push([L('Version of the driver'), [s.drv_ver]]);
      switch (checkState(s, now)) {
        case 1: t = L('No problems.'); break;
        case 2: t = L('The self-check at {when} found that part of the monitoring is not working. The record was sent to your administrator. Please tell your administrator.', { when: day(s.check_at, now) }); break;
        case 3: t = L('The self-check has stopped (last: {when}). If this continues, please tell your administrator.', { when: day(s.check_at, now) }); break;
        default: t = L('Not done yet. It starts a little while after startup.');
      }
      rows.push([L('Self-check'), [t + ' ', { mut: L('Every minute, sheepdog runs a harmless app itself and checks that the driver reports it.') }]]);
      if (s.drv_dropped >= 0)
        rows.push([L('Missed'), [s.drv_dropped === 0 ? L('None.')
          : L('{n} (since the PC started). This is how many actions could not be checked because too many happened at once.', { n: Math.floor(s.drv_dropped) })]]);
    }
    rows.push([L('Last contact'), [since(s.server_ok, now)]]);
    rows.push([L('How it checks'), [joined(L('sheepdog compares what each app does, one action at a time, with the detection definitions.'),
      L('It does not scan the contents of files from end to end (an antivirus scan).'),
      L('That is the job of Windows antivirus (such as Microsoft Defender), which is used together with sheepdog.'))]]);
    rows.push([L('What it collects'), [joined(L('App starts and their commands, connection destinations, and changes to important settings.'),
      LOCAL ? '' : L('It also sees which apps are using the camera or the microphone or capturing the screen, and when. It does not see the picture or hear the sound.'),
      L('It does not collect the contents of documents or emails, the screen, or what you type.'),
      LOCAL ? joined(L('When a PowerShell script does something suspicious, only the part around it is recorded (up to 2,000 bytes). Passwords and keys in it are hidden first, as far as they can be recognized.'),
        L('What is found, and a record of what was seen (kept for 7 days), stay on this PC and are not sent.'),
        L('Only a number given to this PC for updates and the versions of sheepdog and its detection definitions are sent, to check for updates.')) : joined(
      L('A record of what was seen is kept on this PC for 7 days. It is not normally sent to the management server; only the matching lines are sent when your administrator searches for them on the admin page.'),
      L('The list of things that start automatically (startup items and so on) is also sent only when your administrator asks for it on the admin page.'),
      L('The list under "Running apps" (including which app started each one), the icons of those apps (the picture only), the latest activity under "Activity log" (the newest 100 lines; only app names appear), the apps sheepdog stopped automatically, the list under "Network devices" and what was checked under "PC security" are sent to the management server only while your administrator has the page for this PC open on the admin page, as they are at that moment (they are not normally sent).'),
      L('When a PowerShell script does something suspicious, only the part around it is sent (up to 2,000 bytes). Passwords and keys in it are hidden on this PC first, as far as they can be recognized.'),
      L('Records of suspicious activity are sent with the location and signature (who made it) of the app that did it and of the app that started it.'),
      L('Anything you set to "Prevent from starting" or "Quarantine" yourself is used only on this PC and is not sent to the management server.')))]]);
    if (adminAt(s, '/')) rows.push([L('For administrators'), [{ a: adminAt(s, '/'), t: L('Open the admin page') }]]);
    return rows;
  }

  /* ---- the programs that are running (/api/apps, see src/apps.c) ---- */
  function folderOf(p) {
    var s = str(p), i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    return i > 0 ? s.slice(0, i) : '';
  }
  /* who made it, in words. s: 0 = the file could not be read, 1 = no signature, 2 = a signature
   * Windows accepts, 3 = one it does not accept; k: 1 = Microsoft, 2 = a part of Windows,
   * 3 = somebody else's that came as a package (there the package is what is signed) */
  function maker(a) {
    switch (a.s) {
      case 2:
        if (a.k === 2) return L('Microsoft (part of Windows)');
        return (str(a.o) || L('Publisher with no name')) + (a.k === 3 ? L(' (an app installed from the Microsoft Store or similar)') : '');
      case 1: return L('Unknown (no signature)');
      case 3: return L('Unknown (it has a signature, but Windows does not accept it)');
      default: return L('Could not be checked');
    }
  }
  /* ...and in the few words of a row: a name when there is one, otherwise that there is none */
  function pubOf(a) {
    switch (a.s) {
      case 2: return a.k === 2 ? L('Part of Windows') : (str(a.o) || L('Publisher with no name'));
      case 1: case 3: return L('Unknown publisher');
      default: return L('Publisher could not be checked');
    }
  }
  /* ---- what the person asked the monitoring process for, and what it said back (src/ask.c) ---- */
  function size(n) {
    n = num(n);
    return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? Math.round(n / 1024) + ' KB' : L('{n} {n|byte|bytes}', { n: Math.max(0, Math.floor(n)) });
  }
  /* what to ask before it is done: what will happen, in whole sentences */
  function doAsk(act, name, count) {
    var run = count > 0 ? L('The {n} running now will also be stopped (unsaved work will be lost).', { n: count }) : '';
    if (act === 'stop') return {
      title: L('Prevent "{name}" from starting?', { name: name }),
      text: joined(L('From now on, whenever you start this app, it is stopped right away.'), run, L('The file is not deleted. You can release it at any time.')),
      note: L('Only what you start yourself is stopped. Apps that run as a Windows service or are started as an administrator are not stopped (for those, ask your administrator).'),
      yes: L('Prevent from starting') };
    if (act === 'keep') return {
      title: L('Quarantine the file of "{name}"?', { name: name }),
      text: joined(L('The file is changed so that it cannot run and is moved to a safe place.'), count > 0 ? L('If it is running now, it is stopped (unsaved work will be lost).') : '', L('The file is not deleted, so you can put it back later.')),
      note: L('If another app uses this file, that app may stop working.'),
      yes: L('Quarantine') };
    if (act === 'block') return {
      title: L('Block "{name}"?', { name: name }),
      text: L('Communication between this PC and this device is stopped. The device cannot connect to this PC, and this PC cannot connect to the device. You can unblock it at any time.'),
      note: L('Only communication with this PC is stopped. Communication between this device and other PCs or the internet stays as it is. The block applies to everyone who uses this PC.'),
      yes: L('Block') };
    return null;
  }
  /* the monitoring process's answer, as a sentence */
  function said(ok, say) {
    var s = str(say), m;
    if (ok) {
      if ((m = /^netblock: on [0-9a-f]+ addrs=(\d+)( err=)?/.exec(s))) {
        if (m[2]) return L('It was added to the block list, but it is not being blocked yet. sheepdog will try again shortly. If this continues, ask your administrator.');
        return +m[1] > 0 ? L('Blocked. Communication between this PC and this device is stopped.')
          : L('It was added to the block list. The device is not connected right now, so it will be blocked from when it connects.');
      }
      if (/^netblock: off /.test(s)) return L('Unblocked.');
      if ((m = /^stops: on [0-9a-f]+ stopped=(\d+)/.exec(s))) return joined(L('It will be prevented from starting.'), +m[1] > 0 ? L('The {n} running just now {n|was|were} also stopped.', { n: +m[1] }) : '', L('To release it, go to "Stopped items".'));
      if (/^netpolicy: allowed/.test(s)) return L('Unblocked. This device will not be blocked automatically from now on.');
      if (/^netpolicy: no longer/.test(s)) return L('This device is no longer allowed. The setting for unknown devices applies to it again.');
      if (/^netpolicy: rule 0/.test(s)) return L('Saved. No device is blocked automatically.');
      if (/^netpolicy: rule /.test(s)) return L('Saved. Devices this setting covers are blocked automatically from now on.');
      if (/^stops: off /.test(s)) return L('"Prevent from starting" was released. From now on it starts normally.');
      if ((m = /^vault: put [0-9a-f]+ [0-9a-f]+ \d+ stopped=(\d+)/.exec(s))) return joined(L('Quarantined.'), +m[1] > 0 ? L('The {n} that {n|was|were} running {n|was|were} also stopped.', { n: +m[1] }) : '', L('You can put it back from "Stopped items".'));
      if (/^vault: back /.test(s)) return L('It was put back where it was.');
      return L('Done.');
    }
    if (/^netpolicy: only the contact/.test(s)) return L('Only your administrator can unblock this device. Ask your administrator.');
    if (/^netpolicy: the contact decides/.test(s)) return L('Your administrator chose this setting, so it cannot be changed here.');
    if (/^netpolicy: not a device/.test(s)) return L('This device is not on the current list, so it cannot be unblocked right now.');
    if (/^netpolicy: list is full/.test(s)) return L('The list of allowed devices is full. Remove the ones you no longer need and try again.');
    if (/^netblock: this PC itself/.test(s)) return L('This is this PC itself, so it cannot be blocked.');
    if (/^netblock: the way out/.test(s)) return L('This PC needs this device (a router, for example) to use the network, so it cannot be blocked.');
    if (/^netblock: not a device/.test(s)) return L('This device is not on the current list, so it cannot be blocked.');
    if (/^netblock: the network cannot be read/.test(s)) return L('The state of the network cannot be read right now, so it cannot be blocked. Wait a moment and try again.');
    if (/^netblock: already on/.test(s)) return L('This device is already blocked.');
    if (/^netblock: the contact's entry/.test(s)) return L('Your administrator blocked this device, so it cannot be unblocked here. Ask your administrator.');
    if (/^netblock: not yours/.test(s)) return L('Someone else on this PC blocked this device, so you cannot unblock it. Ask your administrator.');
    if (/^netblock: list is full/.test(s)) return L('The list of blocked devices is full. Unblock the ones you no longer need and try again.');
    if (/part of Windows/.test(s)) return L('This is part of Windows, so it cannot be done.');
    if (/part of sheepdog/.test(s)) return L('This is sheepdog itself, so it cannot be done.');
    if (/shows this page/.test(s)) return L('This is the browser showing this page, so it cannot be done (if it were stopped, you could not undo it from this page).');
    if (/not yours to move/.test(s)) return L('This file is in a place you do not have permission to change (or it is no longer there), so it cannot be quarantined. Ask your administrator ("Prevent from starting" still works).');
    if (/not yours to put back/.test(s)) return L('You do not have permission to put it back here. Ask your administrator.');
    if (/not a file that runs/.test(s)) return L('This is not a file that can run, so it is not quarantined.');
    if (/no such file|a link, not a file|a folder, not a file|not a place on this PC/.test(s)) return L('The file was not found (it is gone or has moved).');
    if (/in use/.test(s)) return L('It is in use right now and could not be moved. Wait a moment and try again.');
    if (/too large|no room|list is full/.test(s)) return L('It is too large, or the storage space is full. Ask your administrator.');
    if (/something is at its place/.test(s)) return L('A file with the same name is already in the original place, so it cannot be put back.');
    if (/its folder is/.test(s)) return L('The original folder is gone, so it cannot be put back. Ask your administrator.');
    if (/not on the list|not in the vault/.test(s)) return L('It is no longer on the list.');
    return L('It could not be done.') + (s ? ' (' + s + ')' : '');
  }
  function mineOf(d, now) {
    var m = d.mine && typeof d.mine === 'object' ? d.mine : null, o = { can: !!m, stops: [], kept: [], org: [], on: {}, orgOn: {} };
    /* the pictures of the programs that are not to start: {id: key}, from a tray that tells (a
     * file that was put away has none: it is no longer at its place) */
    var pics = d.mpics && typeof d.mpics === 'object' ? d.mpics : {};
    function looks(x) {
      var name = baseName(x.p), k = str(pics[str(x.i)]);
      return { mark: (Array.from(name.trim())[0] || '?').toUpperCase(), pic: /^[0-9a-f]{16}$/.test(k) ? k : '' };
    }
    if (!m) return o;
    /* what the organisation's contact stopped from the console: shown, with nothing to press */
    (Array.isArray(m.org) ? m.org : []).forEach(function (x) {
      var n = Math.max(0, Math.floor(num(x && x.n)));
      if (!x || !/^[0-9a-f]{16}$/.test(str(x.i)) || !str(x.p)) return;
      o.orgOn[str(x.p).toLowerCase()] = true;
      o.org.push({ id: str(x.i), name: baseName(x.p), mark: looks(x).mark, pic: looks(x).pic, where: folderOf(x.p), since: x.a > 0 ? day(num(x.a), now) : '',
                   times: n > 0 ? L('Stopped {n} {n|time|times} (last: {when})', { n: n, when: day(num(x.l), now) }) : L('Not started since then') });
    });
    (Array.isArray(m.stops) ? m.stops : []).forEach(function (x) {
      var n = Math.max(0, Math.floor(num(x && x.n)));
      if (!x || !/^[0-9a-f]{16}$/.test(str(x.i)) || !str(x.p)) return;
      o.on[str(x.p).toLowerCase()] = str(x.i);
      o.stops.push({ id: str(x.i), name: baseName(x.p), mark: looks(x).mark, pic: looks(x).pic, where: folderOf(x.p), since: x.a > 0 ? day(num(x.a), now) : '',
                     times: n > 0 ? L('Stopped {n} {n|time|times} (last: {when})', { n: n, when: day(num(x.l), now) }) : L('Not started since then') });
    });
    (Array.isArray(m.kept) ? m.kept : []).forEach(function (x) {
      if (!x || !/^[0-9a-f]{8,32}$/.test(str(x.i)) || !str(x.p)) return;
      o.kept.push({ id: str(x.i), name: baseName(x.p), mark: looks(x).mark, pic: '', where: folderOf(x.p), since: x.a > 0 ? day(num(x.a), now) : '', size: size(x.z) });
    });
    return o;
  }

  function apps(d) {
    var o = { none: '', sum: [], at: '', stale: false, days: 7, tabs: { check: 0, main: 0, fresh: 0, unk: 0, win: 0, mine: 0 },
              mine: { can: false, stops: [], kept: [], org: [], on: {}, orgOn: {} },
              lists: { check: [], main: [], fresh: [], unk: [], win: [] },
              empty: { check: L('Nothing to check. Only long-standing apps with known publishers are running.'),
                       main: L('No apps are running other than parts of Windows.'), fresh: '', unk: L('No apps with an unknown publisher were found.'),
                       win: L('No parts of Windows are running right now.') } };
    var now, days, list, rows, run = 0, win = 0, a, mine;
    d = d || {};
    now = num(d.now);
    days = d.new_days > 0 ? Math.floor(d.new_days) : 7;
    o.days = days;
    o.empty.fresh = L('No apps were seen for the first time in the last {n} days.', { n: days });
    list = Array.isArray(d.apps) ? d.apps : null;
    if (!list) {
      o.none = L('The list is not available right now. Monitoring has stopped or has only just started. If it does not appear after a short wait, please let your administrator know.');
      return o;
    }
    o.mine = mine = mineOf(d, now);
    list = list.filter(function (x) { return x && typeof x === 'object' && str(x.p); });
    /* Which program started which: a row names the ones that started it by the keys of their
     * pictures ("y"), which are the keys of their rows. One that is not on the list is not named. */
    var byKey = {};
    list.forEach(function (x) { var k = picOf(x.i); if (k && !byKey[k]) byKey[k] = x; });
    function label(x) { return str(x.n) || baseName(x.p); }
    /* A part of Windows whose whole job is to hand over to the program somebody chose ("アプリの選択",
     * the desktop, the Start menu ...) is not "what started it" to the person: it is passed over,
     * and what started IT stands in its place (nothing, when that is not known). Only the real one:
     * signed as a part of Windows. A file that merely has such a name is named like any other. */
    function handsOver(w) { return w.s === 2 && w.k === 2 && HANDS_OVER[baseName(w.p).toLowerCase()] === 1; }
    function starters(x) {
      var out = [], seen = [x];
      (function up(at, depth) {
        (Array.isArray(at.y) ? at.y : []).slice(0, 3).forEach(function (k) {
          var w = byKey[picOf(k)];
          if (!w || seen.indexOf(w) >= 0) return;
          seen.push(w);
          if (!handsOver(w)) out.push(w);
          else if (depth < 3) up(w, depth + 1);
        });
      })(x, 0);
      return out.slice(0, 3);
    }
    function startedBy(x) {
      return starters(x).map(function (w) { return { name: label(w), file: baseName(w.p), pic: picOf(w.i) }; });
    }
    /* the line of them, as far as it is known and three steps at most: "Claude → bash.exe → awk.exe" */
    function lineOf(x) {
      var names = [label(x)], at = x, seen = [x], w, i;
      for (i = 0; i < 3; i++) {
        w = starters(at)[0];
        if (!w || seen.indexOf(w) >= 0) break;
        seen.push(w);
        names.unshift(label(w));
        at = w;
      }
      return names.length > 2 ? names.join(' → ') : '';
    }
    /* where the line begins, three steps up at most: the program the person knows ("Claude"),
     * under whose name the tools it started are folded (appsGroup). null = nothing started it. */
    function rootOf(x) {
      var at = x, seen = [x], w, i;
      for (i = 0; i < 3; i++) {
        w = starters(at)[0];
        if (!w || seen.indexOf(w) >= 0) break;
        seen.push(w);
        at = w;
      }
      return at === x ? null : { name: label(at), pic: picOf(at.i) };
    }
    rows = list.map(function (x) {
      var file = baseName(x.p), name = str(x.n) || file, c = Math.max(0, Math.floor(num(x.c)));
      var stopId = mine.on[str(x.p).toLowerCase()] || '';
      var unk = x.s === 1 || x.s === 3, fresh = !x.b && x.f > 0 && now - x.f < days * DAY, badges = [];
      var mark = Array.from(name.trim())[0] || '?', by = startedBy(x);
      /* (that nobody can name the publisher is said in the row's second line, not as a badge too) */
      if (fresh) badges.push({ cls: 'tst', text: L('New') });
      if (mine.orgOn[str(x.p).toLowerCase()]) badges.push({ cls: 'lo', text: L('Stopped by your administrator') });
      else if (stopId) badges.push({ cls: 'lo', text: L('Prevent from starting') });
      return {
        run: c > 0, win: x.s === 2 && x.k === 2, unk: unk, fresh: fresh, f: num(x.f), sort: name.toLowerCase(),
        row: { key: str(x.p), name: name, file: name !== file ? file : '', badges: badges, maker: maker(x), where: folderOf(x.p),
               /* how sure the publisher is: a signature of somebody (ok), of Microsoft (ms), out of a
                * package (store), none that counts (unk), or the file could not be read (na) */
               trust: x.s === 2 ? (x.k === 1 || x.k === 2 ? 'ms' : x.k === 3 ? 'store' : 'ok') : unk ? 'unk' : 'na',
               mark: mark.toUpperCase(), pic: picOf(x.i), flag: unk || fresh, count: c,
               /* what started it: the one noticed last first */
               by: by, line: lineOf(x),
               /* the row's second line: who made it, and what started it */
               pub: pubOf(x), from: !by.length ? '' : by.length > 1 ? L('Started by {name} and {n} more', { name: by[0].name, n: by.length - 1 }) : L('Started by {name}', { name: by[0].name }),
               root: by.length ? rootOf(x) : null,
               /* what may be asked for it: nothing for a part of Windows, sheepdog itself or the page's own browser ("x"),
                * nothing while the monitoring process cannot be asked */
               act: mine.can && !x.x ? picOf(x.i) : '', stopId: stopId,
               state: c > 1 ? L('{n} are running', { n: c }) : c === 1 ? L('Running') : L('Not running now'),
               short: c > 1 ? L('{n} running', { n: c }) : c === 1 ? L('Active') : L('Closed'),
               since: c > 0 && x.t > 0 ? day(x.t, now) : '',
               first: !(x.f > 0) ? '' : x.b ? L('Before records began') : day(x.f, now) }
      };
    });
    function byName(p, q) { return p.sort < q.sort ? -1 : p.sort > q.sort ? 1 : 0; }
    function newest(p, q) { return q.f - p.f || byName(p, q); }
    function rowsOf(xs) { return xs.map(function (x) { return x.row; }); }
    rows.forEach(function (x) { if (x.run) { run++; if (x.win) win++; } });
    /* what deserves a look comes first: a publisher nobody can name, then what is new here */
    o.lists.main = rowsOf(rows.filter(function (x) { return x.run && !x.win; }).sort(function (p, q) {
      return (q.unk - p.unk) || (q.fresh - p.fresh) || byName(p, q);
    }));
    /* the list the page opens with: of what runs now, only what deserves a look */
    o.lists.check = o.lists.main.filter(function (r) { return r.flag; });
    o.lists.fresh = rowsOf(rows.filter(function (x) { return x.fresh; }).sort(newest));
    o.lists.unk = rowsOf(rows.filter(function (x) { return x.unk; }).sort(newest));
    o.lists.win = rowsOf(rows.filter(function (x) { return x.run && x.win; }).sort(byName));
    o.tabs = { check: o.lists.check.length, main: o.lists.main.length, fresh: o.lists.fresh.length, unk: o.lists.unk.length, win: o.lists.win.length,
               mine: mine.stops.length + mine.kept.length + mine.org.length };

    o.sum.push(win ? L('{n} {n|kind of app is|kinds of apps are} running now ({w} of them {w|is a part|are parts} of Windows).', { n: run, w: win }) : L('{n} {n|kind of app is|kinds of apps are} running now.', { n: run }));
    if (d.since > 0 && now - d.since < days * DAY)
      o.sum.push(L('These records began {when}. An app you have used for a long time is also shown as "New" the first time it runs after that.', { when: day(d.since, now) }));
    if (d.hidden > 0) o.sum.push(L('{n} {n|kind of app|kinds of apps} in the folders of other people {n|is|are} not shown here.', { n: Math.floor(d.hidden) }));
    if (d.cut > 0) o.sum.push(L('There are too many, so {n} {n|kind is|kinds are} not shown.', { n: Math.floor(d.cut) }));
    a = d.at > 0 ? Math.max(0, now - d.at) : -1;
    o.stale = a > 120;
    o.at = a < 0 ? '' : a > 120 ? L('The check of apps has stopped (last: {when}). If this continues, please tell your administrator.', { when: age(a) })
      : L('Last check: {when}', { when: age(a) });
    return o;
  }

  /* the rows that have every word of `q` somewhere in what is shown of them */
  function appsFind(rows, q) {
    var words = str(q).toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return rows;
    return (rows || []).filter(function (r) {
      var hay = [r.name, r.file, r.maker, r.where, r.from].join('\n').toLowerCase();
      return words.every(function (w) { return hay.indexOf(w) >= 0; });
    });
  }

  /* Rows that go back to the same program are shown under that program's name, folded: the forty
   * tools one program started are one line to open. Only two or more make a group. The rows
   * that stand alone come first, then the groups, the largest first. Nothing is left out, and
   * nothing is called fine by this: it is only how the list is laid out. */
  function appsGroup(rows) {
    var by = {}, order = [], out = [];
    function keyOf(r) { return r.root ? (r.root.pic || 'n:' + r.root.name) : ''; }
    (rows || []).forEach(function (r) {
      var k = keyOf(r);
      if (!k) return;
      if (!by[k]) { by[k] = { key: k, name: r.root.name, pic: r.root.pic, mark: (Array.from(r.root.name.trim())[0] || '?').toUpperCase(), rows: [], unk: 0 }; order.push(k); }
      by[k].rows.push(r);
      if (r.trust === 'unk') by[k].unk++;
    });
    (rows || []).forEach(function (r) {
      var k = keyOf(r);
      if (!k || by[k].rows.length < 2) out.push({ row: r });
    });
    order.map(function (k) { return by[k]; }).filter(function (g) { return g.rows.length >= 2; })
      .sort(function (p, q) { return q.rows.length - p.rows.length || (p.name < q.name ? -1 : p.name > q.name ? 1 : 0); })
      .forEach(function (g) {
        g.count = L('{n} {n|kind|kinds}', { n: g.rows.length });
        g.note = g.unk === g.rows.length ? L('None has a known publisher') : g.unk ? L('{n} of them {n|has|have} no known publisher', { n: g.unk }) : '';
        out.push({ group: g });
      });
    return out;
  }

  /* ---- everything ---- */
  function view(state, ui) {
    var s = state || {}, now, rc, real = 0, ended = 0, imp = 0, other = 0, newestTest = 0, lv, g, st, name, o;
    ui = ui || {};
    LOCAL = !!s.local;
    SOLO = !!s.solo || LOCAL;      /* what follows (the lists of apps and of devices, the answers) speaks the same way */
    now = num(s.now);
    rc = Array.isArray(s.recent) ? s.recent : [];
    lv = s.kind === 'stopped' ? null : (s.live || null);      /* nobody is counting: old numbers would say otherwise */
    s = Object.assign({}, s, { live: lv, posture: s.kind === 'stopped' ? null : (s.posture || null) });

    rc.forEach(function (r) {
      if (!r.test) real++;
      if (r.act) ended++;
      if (r.test && !newestTest) newestTest = r.t;
      if (now - r.t < DAY && !r.test) { if (important(r.level) && !settledOf(r)) imp++; else other++; }
    });
    g = guard(s, now);
    st = homeState(s, now, rc.length);
    name = str(s.contact_name);

    o = {
      version: str(s.v),
      limits: { feed: (s.limits && s.limits.feed) || 100, recent: (s.limits && s.limits.recent) || 100 },
      nav: { hist: real ? { n: real, hi: imp > 0 } : null, guard: g.count || 0 },
      home: {
        state: st,
        quiet: s.kind === 'ok' && quietDays(s, now) > 0
          ? L('This PC has not been connected to the management server for {n} {n|day|days}. If this continues even when you are connected to the internet, please let your administrator know.', { n: quietDays(s, now) }) : '',
        notice: str(s.notice) && s.notice_at > 0
          ? { title: name ? L('Message from {name}, your administrator', { name: name }) : L('Message from your administrator'), when: day(s.notice_at, now), text: s.notice } : null,
        invite: inviteBox(s, s.kind === 'attention'),
        deal: dealBox(s, ui, now),
        share: shareBox(s, ui, now, true),
        use: purposeBox(s, ui, now, true),
        tiles: tiles(s, now, { important: imp, other: other }),
        guardNote: g.count || 0,
        reg: regBox(s, ui, now),
        test: testBox(s, ui, now, newestTest),
        last: rc.slice(0, 3).map(function (r) { return { badge: badge(r), title: what(r), who: whoOf(r), pic: picOf(r.ic), when: day(r.t, now) }; }),
        live: lv ? liveBox(lv, now) : null,
        contact: (name || str(s.contact_phone)) ? { lead: st.lead, name: name ? L('{name}', { name: name }) : '', phone: str(s.contact_phone) } : null
      },
      log: {
        tabs: { sus: real ? { n: real, hi: imp > 0 } : null, kil: ended || 0 },
        feed: lv ? {
          rows: (lv.f || []).map(function (it) {
            return { t: clock(it.t), s: feedSentence(it), cls: 'k' + (it.g >= 0 && it.g < 7 ? it.g : 6) + (it.h ? ' hit' : ''),
                     pic: picOf(it.ic), res: it.h ? L('Recorded') : L('OK') };
          }),
          none: (lv.f || []).length ? '' : L('Nothing has been checked yet.')
        } : { rows: null, none: s.kind === 'stopped' ? L('Monitoring has stopped, so there are no records.') : L('The records cannot be shown right now.') },
        sus: rc.map(function (r) {
          return { when: day(r.t, now), what: what(r) + (r.act === 1 ? L(' (this app was stopped)') : script(r) ? L(' (this script was stopped)') : ''), prog: whoOf(r), pic: picOf(r.ic), badge: badge(r) };
        }),
        kil: rc.filter(function (r) { return r.act; }).map(function (r) {
          return { when: day(r.t, now), what: what(r), prog: whoOf(r), pic: picOf(r.ic), res: r.act === 1 ? L('App stopped') : r.act === 3 ? L('Script stopped before it ran') : r.act === 4 ? L('Only the script stopped') : L('Could not be stopped') };
        })
      },
      /* open without a click: the newest, and the important ones of the last 24 hours */
      hist: rc.map(function (r, i) { return detection(r, s, now, i === 0 || (important(r.level) && now - r.t < DAY)); }),
      guard: g,
      about: { rows: about(s, now), share: shareBox(s, ui, now, false), use: purposeBox(s, ui, now, false), diag: diagBox(s, ui, now) }
    };
    return o;
  }

  /* ---- the devices on the PC's network (/api/net) ----
   * d.devs: i = IP address, m = hardware address, v = maker ("" = not known), n = what it calls itself,
   * f / l = first and last seen, r = the way out (router), s = this PC, b = it was there while the
   * network was being learned, h = it answered at the last look, p = an address it made up itself.
   * d.blocked: the devices this PC is not to talk with (null = it cannot be asked now) - i = the
   * entry's id, m = hardware address, n = what it was called, t = since when, w = whose (0 = of
   * the one who looks, 1 = the contact's, 2 = somebody else's of this PC, 3 = blocked by the rule
   * about unknown devices), x = 1: left alone for now (the PC needs that device), a = the
   * addresses that are filtered now.
   * d.pol: that rule (src/netpolicy.c; null = it cannot be asked now) - m = the one that holds
   * (0..3), w = whose (1 = the contact's), r = 1: people here may allow a device, a = the devices
   * allowed (m, n, w = 1: by the contact). A device's c = which rules would block it (bit 0 =
   * rule 1 ...): the agent works that out, here it is only counted. */
  var NET_RULES = [
    [N('Only tell me'), N('Nothing is blocked. You are told when a device seen for the first time connects.')],
    [N('Block new devices that cannot be identified'), N('Devices that connect for the first time and show no name, type, model or maker are blocked.')],
    [N('Block every new device'), N('Every device that connects for the first time is blocked until you unblock it. Devices already here stay as they are.')],
    [N('Block all devices that cannot be identified'), N('Devices that show no name, type, model or maker are blocked, including the ones already here.')]
  ];
  /* What kind of device, in Windows' words ("Cameras", "Storage.Network": the part before the dot
   * counts) -> the word shown and the picture. A kind not in the list is shown as no kind. */
  var NET_KINDS = {
    Cameras: [N('Camera'), 'cam'], Storage: [N('Network disk (NAS)'), 'disk'], MediaDevices: [N('Media device (recorder, music, NAS and so on)'), 'disk'],
    NetworkInfrastructure: [N('Router or network device'), 'router'], Printers: [N('Printer'), 'printer'], MFP: [N('Multifunction printer'), 'printer'],
    Scanners: [N('Scanner'), 'printer'], FAX: ['FAX', 'printer'], Computers: [N('PC'), 'pc'], Displays: [N('TV or display'), 'pc'],
    Phones: [N('Phone or smartphone'), 'phone'], Gaming: [N('Game console'), 'dev'], HomeAutomation: [N('Home appliance or smart home device'), 'dev'],
    HomeSecurity: [N('Security device'), 'cam'], Input: [N('Input device'), 'dev']
  };
  /* The device's own page: shown as a link, so it is looked at once more here - nothing but a web
   * address on that device's own IP address ("" otherwise). */
  function netPage(u, ip) {
    u = str(u); ip = str(ip);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || u.length > 127) return '';
    var m = /^https?:\/\/([0-9.]+)(:\d{1,5})?(\/[!-~]*)?$/.exec(u);
    return m && m[1] === ip && !/["'<>\\`{}|^]/.test(u) ? u : '';
  }

  function net(d) {
    d = d || {};
    var now = num(d.now), days = num(d.new_days) || 7, DAY = 86400, devs = Array.isArray(d.devs) ? d.devs : null;
    var st = num(d.state), o = { none: '', days: days, head: '', at: '', stale: false, notes: [], canBlock: Array.isArray(d.blocked),
      pol: null, tabs: { here: 0, fresh: 0, gone: 0, blocked: 0 }, lists: { here: [], fresh: [], gone: [], blocked: [] },
      empty: { here: L('No devices are answering right now.'), fresh: L('No devices were seen for the first time in the last {n} days.', { n: days }),
        gone: L('No devices seen in the last {n} days are away now.', { n: days }), blocked: L('No devices are blocked.') } };
    /* by device: one device can be on the list for several reasons (yours, the contact's, somebody else's) */
    var blocks = {}, border = [];
    (o.canBlock ? d.blocked : []).forEach(function (x) {
      var mac = str(x && x.m).toLowerCase(), id = str(x && x.i), w = num(x && x.w), b;
      if (!/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(mac) || !/^[0-9a-f]{16}$/.test(id)) return;
      b = blocks[mac];
      if (!b) { b = blocks[mac] = { mac: mac, mine: '', org: false, other: false, auto: false, kept: false, addrs: [], name: '', since: 0 }; border.push(mac); }
      if (w === 0) b.mine = id; else if (w === 1) b.org = true; else if (w === 3) b.auto = true; else b.other = true;
      if (x.x) b.kept = true;
      (Array.isArray(x.a) ? x.a : []).forEach(function (a) { a = str(a); if (/^[0-9a-fA-F:.]{3,45}$/.test(a) && b.addrs.indexOf(a) < 0) b.addrs.push(a); });
      if (!b.name) b.name = str(x.n);
      if (num(x.t) > 0 && (!b.since || num(x.t) < b.since)) b.since = num(x.t);
    });
    /* the rule about unknown devices, and the ones somebody said are fine */
    var pol = d.pol && typeof d.pol === 'object' ? d.pol : null, rule = pol && NET_RULES[num(pol.m)] ? num(pol.m) : 0, may = !!pol && num(pol.r) === 1, okd = {};
    (pol && Array.isArray(pol.a) ? pol.a : []).forEach(function (x) {
      var mac = str(x && x.m).toLowerCase();
      if (!/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(mac)) return;
      if (!okd[mac]) okd[mac] = { mine: false, org: false, name: str(x.n) };
      if (num(x.w) === 1) okd[mac].org = true; else { okd[mac].mine = true; okd[mac].name = okd[mac].name || str(x.n); }
    });
    function passes(mac) { var a = okd[mac]; return !!a && (a.org || (a.mine && may)); }
    /* what the page says of a device that is on the list, and what can be done about it */
    function blockOf(b) {
      var who = [];
      if (!b) return null;
      if (b.mine) who.push(L('you'));
      if (b.org) who.push(SOLO ? L('the admin page') : L('your administrator'));
      if (b.other) who.push(L('someone else on this PC'));
      if (b.auto && !who.length) return {
        id: '', allow: may, kept: b.kept, on: !b.kept && b.addrs.length > 0,
        who: L('Blocked automatically{since}.', { since: b.since ? ' (' + day(b.since, now) + ')' : '' }),
        state: b.addrs.length ? L('Communication with this PC is stopped.') : L('It is not connected right now, so there is nothing to stop. It will be blocked from when it connects.'),
        cant: may ? '' : L('Only your administrator can unblock this device.')
      };
      return {
        id: b.mine, allow: false, kept: b.kept, on: !b.kept && b.addrs.length > 0,
        who: L('Blocked by {who}{since}.', { who: who.join(L(' and ')), since: b.since ? ' (' + day(b.since, now) + ')' : '' }),
        state: b.kept ? L('It is not being blocked right now. This PC needs this device (a router, for example) to use the network.')
          : b.addrs.length ? L('Communication with this PC is stopped.')
          : L('It is not connected right now, so there is nothing to stop. It will be blocked from when it connects.'),
        cant: b.mine ? '' : b.org ? L('A device blocked by your administrator cannot be unblocked here.') : L('The person who blocked it, or your administrator, can unblock it.')
      };
    }
    if (!devs) { o.none = L('The list is not available right now. Monitoring has stopped or has not started yet.'); return o; }
    if (st === 3) {
      o.none = joined(L('Windows treats the network you are connected to as a "Public network" (somewhere away from the office or home), so other devices are not looked for.'),
        L('If this is your office or home network, switch it to "Private network" under "Settings" > "Network and internet" in Windows, and devices will be looked for.'));
      return o;
    }
    if (st === 2) { o.none = L('This PC is not connected to a network that can be looked at right now.'); return o; }
    if (st !== 1) { o.none = L('Not looked at yet. The list appears about a minute after monitoring starts.'); return o; }
    var rows = devs.map(function (x) {
      var name = str(x.n), vendor = str(x.v), ip = str(x.i), mac = str(x.m), here = !!x.h;
      var kind = NET_KINDS[str(x.k).split('.')[0]], model = str(x.o), page = here ? netPage(x.u, ip) : '';
      var fresh = !x.b && !x.s && num(x.f) > 0 && now - num(x.f) < days * DAY, badges = [];
      if (x.s) badges.push({ cls: 'lo', text: L('This PC') });
      if (x.r) badges.push({ cls: 'lo', text: L('Router') });
      if (fresh) badges.push({ cls: 'tst', text: L('New') });
      var blk = blockOf(blocks[mac.toLowerCase()]), okay = rule > 0 && passes(mac.toLowerCase());
      if (okay && !blk) badges.push({ cls: 'fine', text: L('Allowed') });
      if (blk) badges.push({ cls: blk.kept ? 'lo' : 'hi', text: blk.kept ? L('Block (on hold)') : L('Blocked') });
      return {
        allowed: okay && !blk ? L('Allowed. This device is not blocked automatically.') : '', canUnallow: okay && !blk && !okd[mac.toLowerCase()].org && may, cover: x.s || x.r || passes(mac.toLowerCase()) ? 0 : num(x.c),
        block: blk, canBlock: o.canBlock && !x.s && !x.r && !blk && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(mac),      /* one that is blocked already needs no second entry */
        key: mac, name: name || vendor || L('A device with no known name'), sub: name && vendor ? vendor : '', ip: ip, mac: mac, devName: name,
        kind: kind ? L(kind[0]) : '', model: model, page: page, line: [ip, kind ? L(kind[0]).split(' (')[0] : '', model && name.indexOf(model) < 0 ? model : ''].filter(Boolean).join(L(' · ')),
        vendor: vendor || (x.p ? L('Unknown (the device uses a number it chose itself; this is common on smartphones)') : L('Unknown')),
        icon: x.r ? 'router' : x.s ? 'pc' : kind ? kind[1] : x.p ? 'phone' : 'dev',
        trust: fresh ? 'unk' : !here ? 'na' : (x.r || x.s) ? 'ms' : 'ok',
        badges: badges, here: here, fresh: fresh, self: !!x.s, router: !!x.r,
        short: here ? L('Connected') : L('Not here now'),
        first: x.b ? L('Already known device') : day(num(x.f), now), last: here ? '' : day(num(x.l), now),
        order: (x.r ? 0 : x.s ? 1 : 2), ipn: ip.split('.').reduce(function (a, b) { return a * 256 + (parseInt(b, 10) || 0); }, 0), f: num(x.f)
      };
    });
    function byIp(a, b) { return a.order - b.order || a.ipn - b.ipn; }
    o.lists.here = rows.filter(function (r) { return r.here; }).sort(function (a, b) { return (b.fresh - a.fresh) || byIp(a, b); });
    o.lists.fresh = rows.filter(function (r) { return r.fresh; }).sort(function (a, b) { return b.f - a.f || byIp(a, b); });
    o.lists.gone = rows.filter(function (r) { return !r.here; }).sort(byIp);
    /* what is blocked, in the order it was put on the list - also a device the list of devices no longer has */
    o.lists.blocked = border.map(function (mac) {
      var r = rows.filter(function (q) { return q.mac.toLowerCase() === mac; })[0], b = blocks[mac], blk;
      if (r) return r;
      blk = blockOf(b);
      return { key: mac, name: b.name || L('A device with no known name'), sub: '', ip: '', mac: mac, devName: b.name, kind: '', model: '', page: '', line: mac,
        vendor: '', icon: 'dev', trust: 'na', badges: [{ cls: blk.kept ? 'lo' : 'hi', text: blk.kept ? L('Block (on hold)') : L('Blocked') }],
        here: false, fresh: false, self: false, router: false, short: L('Not here now'), first: '', last: '', block: blk, canBlock: false, order: 2, ipn: 0, f: 0 };
    });
    /* the rule, as something to choose: each one with what it would block now */
    if (pol) {
      o.pol = { rule: rule, org: num(pol.w) === 1, name: L(NET_RULES[rule][0]), may: may,
        who: num(pol.w) === 1 ? (may ? L('Your administrator chose this setting. You can still unblock a device here.') : L('Your administrator chose this setting.')) : '',
        opts: NET_RULES.map(function (r, k) {
          var hit = k ? rows.filter(function (q) { return (q.cover >> (k - 1)) & 1; }).sort(function (a, b) { return (b.here - a.here) || byIp(a, b); }) : [];
          return { k: k, name: L(r[0]), text: L(r[1]), best: k === 1, n: hit.length,
            sum: !k ? '' : hit.length ? L('With this setting, {n} {n|device is|devices are} blocked now.', { n: hit.length }) : L('With this setting, no device is blocked now.'),
            devs: hit.slice(0, 6).map(function (q) { return q.name + ' (' + q.ip + ')'; }), more: hit.length > 6 ? L('and {n} more', { n: hit.length - 6 }) : '' };
        }),
        allowed: Object.keys(okd).map(function (mac) {
          var q = rows.filter(function (r) { return r.mac.toLowerCase() === mac; })[0], a = okd[mac];
          return { key: mac, name: (q && q.name) || a.name || L('A device with no known name'), mac: mac, ip: q ? q.ip : '', mine: a.mine && !a.org && may, by: a.org ? (SOLO ? L('Allowed on the admin page') : L('Allowed by your administrator')) : '' };
        }) };
    }
    o.tabs = { here: o.lists.here.length, fresh: o.lists.fresh.length, gone: o.lists.gone.length, blocked: o.lists.blocked.length };
    var a = num(d.at) > 0 ? Math.max(0, now - num(d.at)) : -1;
    o.stale = a < 0 || a > 1800;
    o.head = L('{n} {n|device is|devices are} connected to the same network as this PC right now.', { n: o.tabs.here });
    o.at = o.stale ? L('The network has not been looked at for a while. What is shown is from the last time.') : L('Last check: {when}', { when: age(a) });
    if (num(d.learn) > 0) o.notes.push(L('sheepdog is learning this network ({n} more {n|minute|minutes}). Devices found during this time are treated as already known.', { n: Math.max(1, Math.ceil(num(d.learn) / 60)) }));
    else o.notes.push(L('When a device seen for the first time connects, it is recorded in "Detection history" and your administrator is told.'));
    o.notes.push(joined(L('The network is looked at every few minutes. Devices that are turned off or set not to answer do not appear.'), str(d.gw) ? L('The router is {ip}.', { ip: d.gw }) : ''));
    return o;
  }

  var api = { lang: setLang, pickLang: pickLang, langs: function () { return Object.keys(LANGS); }, parts: P, view: forSolo(view), apps: forSolo(apps), appsFind: appsFind, appsGroup: appsGroup, doAsk: forSolo(doAsk), said: forSolo(said), net: forSolo(net), t: t, soloText: soloText, netPage: netPage, comma: comma, clock: clock, day: day, since: since, age: age, baseName: baseName, feedSentence: feedSentence };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SdView = api;
})(typeof window !== 'undefined' ? window : this);
