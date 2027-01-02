/* Puts what view.js says on the screen, and keeps it current.
 *
 * Everything that comes from the PC (names of programs, paths, the contact's message) is set as
 * text (textContent / createTextNode) - never as markup. There is no innerHTML in this file, and
 * the tray's policy allows no inline script, so a name with markup in it stays a name.
 *
 *   GET  /api/state  everything (src/localui.c), with a signature of all that changes rarely
 *   GET  /api/live   every two seconds: the counts, the log, the time, and that signature;
 *                    when the signature differs, /api/state is fetched again
 *   GET  /api/net    every ten seconds while "Network devices" is the part on the screen
 *   GET  /api/apps   every five seconds while "Running apps" is the part on the screen
 *   POST /t  /d      the two buttons; the answer shows up in the state */
(function () {
  'use strict';
  var V = window.SdView;
  var S = null;                 /* the state as last fetched */
  var first = '';               /* the version this page was loaded from: a newer tray = load the page again */
  var fails = 0, busy = false;
  var ui = { testAt: 0, diagAt: 0, regAt: 0, testErr: false, diagErr: false, regErr: false };
  var shown = {};               /* what each part was last made from */
  var opened = {};              /* detections and programs the person opened or closed by hand */
  var AP = null, apAt = 0, apBusy = false, apTab = 'check';     /* the programs that are running, and which of its lists is shown */

  function $(id) { return document.getElementById(id); }
  function keep(k, v) { try { sessionStorage.setItem(k, String(v)); } catch (e) { } }
  function kept(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }

  /* a link to another part of this page. Without an href: with one, Edge shows the address of the
   * page in the corner whenever the mouse is on it, and opens a second window on Ctrl+click */
  function inside(a, to) {
    a.removeAttribute('href');
    a.setAttribute('data-go', to);
    a.setAttribute('role', 'link');
    a.setAttribute('tabindex', '0');
  }

  /* an element with attributes and children; a string child becomes text */
  function h(tag, attrs, kids) {
    var e = document.createElement(tag), k;
    for (k in attrs || {}) {
      if (attrs[k] === false || attrs[k] == null) continue;
      if (k === 'class') e.className = attrs[k];
      else if (k === 'href' && attrs[k].charAt(0) === '#') inside(e, attrs[k]);
      else e.setAttribute(k, attrs[k] === true ? '' : attrs[k]);
    }
    (kids || []).forEach(function (c) {
      if (c == null || c === false) return;
      e.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
    });
    return e;
  }
  /* rich text: a string, {a, t} (a link; only to a part of this page or to a web address) or {mut} */
  function rich(parts) {
    return (parts || []).map(function (p) {
      if (typeof p === 'string') return document.createTextNode(p);
      /* an address outside this page opens in a browser window of its own, not in this small one */
      if (p.a && /^https?:\/\//i.test(p.a)) return h('a', { href: p.a, target: '_blank', rel: 'noopener noreferrer' }, [p.t, icon('ext', 'out')]);
      if (p.a && /^#[a-z]+$/.test(p.a)) return h('a', { href: p.a }, [p.t]);
      if (p.mut) return h('span', { class: 'mut' }, [p.mut]);
      return document.createTextNode(p.t || '');
    });
  }
  /* make a part again only when what it is made from has changed */
  function put(id, data, build) {
    var key = JSON.stringify(data), el;
    if (shown[id] === key) return;
    shown[id] = key;
    el = $(id);
    while (el.firstChild) el.removeChild(el.firstChild);
    (build(data) || []).forEach(function (n) { if (n) el.appendChild(n); });
  }
  function count(id, c) {
    var el = $(id);
    el.hidden = !c;
    el.className = 'cnt' + (c && c.hi ? ' hi' : '');
    el.textContent = c ? (typeof c === 'object' ? c.n : c) : '';
  }
  function lv(b) { return h('span', { class: 'lv ' + b.cls }, [b.text]); }
  /* what became of a detection, as steps (view.js, stepsOf) */
  function way(steps) {
    return h('div', { class: 'wayb' }, [h('ol', { class: 'way' }, steps.map(function (s) {
      return h('li', { class: s.st }, [h('span', { class: 'nd' }, [icon(s.ic)]), h('b', null, [s.head]),
        s.by ? h('span', { class: 'by' }, [icon(s.by.ic), s.by.text]) : null].concat(s.sub.map(function (t) { return h('small', null, [t]); })));
    }))]);
  }
  function none(text) { return h('p', { class: 'none' }, [text]); }

  /* one of the pictures drawn in index.html, by its name (a name out of this file or view.js, never out of the PC's data) */
  function icon(name, cls) {
    var NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), u = document.createElementNS(NS, 'use');
    s.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    s.setAttribute('aria-hidden', 'true');
    u.setAttribute('href', '#i-' + (/^[a-z]+$/.test(name) ? name : 'help'));
    s.appendChild(u);
    return s;
  }
  /* The picture Windows shows for a file (/api/icon/<key>, a key the PC gave with the file's
   * name). Until it has come - and when there is none - what stands in its place stays: the
   * box gets the class "pic" only once a picture is really there. */
  var picSeen = {};      /* key -> true (it came) / false (there is none): no flicker when a list is made again */
  function pic(key, box) {
    var img;
    if (!/^[0-9a-f]{16}$/.test(key || '') || picSeen[key] === false) return null;
    img = h('img', { class: 'fi', src: '/api/icon/' + key, alt: '', width: '32', height: '32', decoding: 'async' });
    if (picSeen[key] === true && box) box.classList.add('pic');
    img.addEventListener('load', function () { picSeen[key] = true; if (box) box.classList.add('pic'); });
    img.addEventListener('error', function () { picSeen[key] = false; if (box) box.classList.remove('pic'); if (img.parentNode) img.parentNode.removeChild(img); });
    return img;
  }
  /* a file's name with its picture in front of it (the name alone when there is no picture);
   * without a name, the picture alone - and nothing at all until it has come */
  function named(name, key) {
    var box = h('span', { class: name ? 'fn' : 'fn solo' }, []), img = pic(key, box);
    if (!name && !img) return null;
    if (img) box.appendChild(img);
    if (name) box.appendChild(document.createTextNode(name));
    return box;
  }
  function stateIcon(st) { return icon(st === 'y' ? 'ok' : st === 'n' ? 'warn' : 'help', 'st'); }

  /* same shield as the tray icon: a check when protected, "!" otherwise */
  function shield(warn) {
    var NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), a = document.createElementNS(NS, 'path'),
      b = document.createElementNS(NS, 'path');
    s.setAttribute('viewBox', '0 0 32 32'); s.setAttribute('aria-hidden', 'true');
    a.setAttribute('d', 'M16 2.5 27 6.5v8.2c0 7-4.6 11.6-11 14.8C9.6 26.3 5 21.7 5 14.7V6.5z');
    a.setAttribute('fill', warn ? '#d93a48' : '#009B9A');
    b.setAttribute('d', warn ? 'M16 9v8M16 21.5v.3' : 'm10.5 15.5 4 4 7-8');
    b.setAttribute('stroke', '#fff'); b.setAttribute('stroke-width', '2.4'); b.setAttribute('fill', 'none');
    b.setAttribute('stroke-linecap', 'round'); b.setAttribute('stroke-linejoin', 'round');
    s.appendChild(a); s.appendChild(b);
    return s;
  }

  function guardRows(rows, two) {
    return h('ul', { class: 'gd' + (two ? ' two' : '') }, rows.map(function (r) {
      return h('li', { class: r.state }, [r.ic ? icon(r.ic) : stateIcon(r.state),
        h('div', null, [h('b', null, [r.name]), h('span', null, [r.text])]), r.ic ? stateIcon(r.state) : null]);
    }));
  }
  function table(cls, id, head, rows) {
    return h('table', { class: cls, id: id }, [
      h('thead', null, [h('tr', null, head.map(function (x) { return h('th', null, [x]); }))]),
      h('tbody', null, rows)]);
  }
  function box(btn, msg, b) {
    msg.className = b.cls;
    msg.textContent = b.msg;
    btn.disabled = !!b.disabled;
  }

  /* ---- the language ----
   * The page is written in English and shown in the language the person picked under "Details"
   * (kept in this browser), else in the first language their browser asks for that the page has
   * (ui/lang.js), else in English. Picking another one loads the page again.
   * The icon by the clock says its menu and its notifications in that language too: the page
   * tells it (POST /api/lang/...), it keeps the choice for the person, and gives it back with
   * the state ("lang"). Its copy is the one that lasts - this browser's is per address of the
   * page - so when the two differ, the page takes the icon's and loads again. */
  var LANG_KEY = 'sheepdog.lang';
  function langKept() { try { return localStorage.getItem(LANG_KEY) || ''; } catch (e) { return ''; } }
  function langKeep(code) { try { if (code) localStorage.setItem(LANG_KEY, code); else localStorage.removeItem(LANG_KEY); } catch (e) { } }
  function langFrom(d) {        /* true = the page is being loaded again in the icon's language */
    if (typeof d.lang !== 'string' || d.lang === langKept()) return false;
    langKeep(d.lang);
    if (langKept() !== d.lang) return false;      /* (nothing can be kept in this browser: no loop) */
    location.reload();
    return true;
  }
  document.documentElement.lang = V.lang(V.pickLang(langKept(), navigator.languages || [navigator.language]));

  /* The sentences written in the page itself (index.html): its text, and the two attributes that
   * are read out or shown. They are found once, before anything is drawn into the page, and
   * worded in the page's language; they are worded again when the console's word changes, for
   * some of them name an administrator and one person's own PC has none. What is drawn later
   * comes out of view.js already worded. */
  var fixed = null, fixedSolo = null;
  function wordFixed(solo) {      /* 0 = an organization's PC, 1 = one person's own, 2 = ...used without registering */
    var w, n;
    if (!fixed) {
      fixed = [];
      w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while ((n = w.nextNode())) if (/\S/.test(n.nodeValue) && !n.parentNode.closest('noscript, script')) fixed.push([n, '', n.nodeValue]);
      Array.prototype.forEach.call(document.querySelectorAll('[aria-label], [placeholder]'), function (e) {
        ['aria-label', 'placeholder'].forEach(function (a) { if (e.hasAttribute(a)) fixed.push([e, a, e.getAttribute(a)]); });
      });
    }
    if (solo === fixedSolo) return;
    fixedSolo = solo;
    fixed.forEach(function (p) {
      var said = V.t(p[2]);
      if (p[1]) p[0].setAttribute(p[1], said); else if (p[0].nodeValue !== said) p[0].nodeValue = said;
    });
  }

  /* whether support may look at what was found here: how it stands, what that means, the buttons */
  var shareOpen = false;
  function shareNode(b) {
    function list(name, items) { return h('div', null, [h('b', null, [name]), h('ul', null, items.map(function (t) { return h('li', null, [t]); }))]); }
    var more;
    if (!b) return [];
    if (b.short) return [h('div', { class: 'shr' }, [h('b', { class: 'st' }, [b.msg ? b.msg + ' ' + b.state : b.state]), h('p', { class: 'mut' }, [b.note])])];
    more = h('details', null, [h('summary', null, [V.t('See what support looks at')]),
      h('div', { class: 'two' }, [list(V.t('What support looks at'), b.see), list(V.t('What support does not look at'), b.not)])]);
    more.open = shareOpen;
    more.addEventListener('toggle', function () { shareOpen = more.open; });
    return [h('div', { class: 'shr' }, [h('h3', null, [b.title]),
      b.state ? h('p', { class: 'now' + (b.on ? ' on' : '') }, [b.state]) : null,
      h('p', null, [b.lead]), h('p', null, [h('b', null, [b.warn])]),
      h('p', { class: 'mut' }, [b.note]), more,
      b.buttons.length ? h('div', { class: 'ans' }, b.buttons.map(function (x) {
        var e = h('button', { type: 'button', 'data-share': x.use }, [x.t]);
        e.disabled = b.disabled;
        return e;
      }).concat([h('span', { class: b.cls || 'mut', role: 'status' }, [b.msg])])) : null])];
  }
  function shareDo(use) {
    if (!/^[01]$/.test(use)) return;
    ui.shareErr = false; ui.shareAt = Math.floor(Date.now() / 1000);
    render();
    json('/api/do/share/' + use, { method: 'POST', cache: 'no-store' }).then(function (d) { if (d.ok !== true) throw new Error('no'); })
      .catch(function () { ui.shareAt = 0; ui.shareErr = true; })
      .then(function () { render(); setTimeout(tick, 1000); });
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest('button[data-share]');
    if (b && !b.disabled) shareDo(b.getAttribute('data-share'));
  });

  /* what this PC is mainly used for: three cards, each a button */
  function useNode(b) {
    if (!b) return [];
    if (b.short) return [h('div', { class: 'shr' }, [h('b', { class: 'st' }, [b.msg]), h('p', { class: 'mut' }, [b.note])])];
    return [h('div', { class: 'shr' }, [h('h3', null, [b.title]), h('p', null, [b.lead]),
      b.tip ? h('p', { class: 'tip' }, [icon('new'), b.tip]) : null,
      h('div', { class: 'use', role: 'group', 'aria-label': b.title }, b.cards.map(function (c) {
        var e = h('button', { type: 'button', class: c.on ? 'on' : c.tag ? 'wish' : '', 'data-use': c.use, 'aria-pressed': c.on ? 'true' : 'false' }, [
          icon(c.ic), h('span', { class: 'nm' }, [c.name, c.tag ? h('i', null, [c.tag]) : null]), h('small', null, [c.text]), h('small', { class: 'ef' }, [c.effect])]);
        e.disabled = b.disabled;
        return e;
      })),
      h('div', { class: 'ans' }, [b.skip ? h('button', { type: 'button', class: 'skip', 'data-use': '0', disabled: b.disabled ? 'disabled' : null }, [b.skip]) : null,
        h('span', { class: b.cls || 'mut', role: 'status' }, [b.msg])]),
      b.note ? h('p', { class: 'mut' }, [b.note]) : null])];
  }
  function useDo(use) {
    if (!/^[0-3]$/.test(use)) return;
    ui.useErr = false; ui.useAt = Math.floor(Date.now() / 1000);
    render();
    json('/api/do/purpose/' + use, { method: 'POST', cache: 'no-store' }).then(function (d) { if (d.ok !== true) throw new Error('no'); })
      .catch(function () { ui.useAt = 0; ui.useErr = true; })
      .then(function () { render(); setTimeout(tick, 1000); });
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest('button[data-use]');
    if (b && !b.disabled && !(b.className === 'on')) useDo(b.getAttribute('data-use'));
  });

  function render() {
    var v, x;
    if (!S) return;
    v = V.view(S, ui);
    wordFixed(S.local ? 2 : S.solo ? 1 : 0);

    count('nav-hist', v.nav.hist);
    count('nav-guard', v.nav.guard);
    Array.prototype.forEach.call(document.querySelectorAll('.lim-feed'), function (e) { e.textContent = v.limits.feed; });
    Array.prototype.forEach.call(document.querySelectorAll('.lim-recent'), function (e) { e.textContent = v.limits.recent; });

    /* ---- home ---- */
    put('r-state', v.home.state, function (s) {
      return [h('div', { class: 'state ' + s.cls }, [shield(s.warn), h('div', { class: 'big' }, [s.big]), h('p', null, rich(s.text))])];
    });
    $('ag').hidden = !v.home.deal;
    if (v.home.deal) {
      $('at').textContent = v.home.deal.title;
      $('ab').textContent = v.home.deal.btn;
      $('ab').hidden = !v.home.deal.btn;
      $('ac').hidden = !v.home.deal.cancel;
      box($('ab'), $('am'), v.home.deal);
    }
    put('r-quiet', v.home.quiet, function (t) { return t ? [h('p', { class: 'mut note' }, [t])] : []; });
    put('r-invite', v.home.invite, function (n) {
      return n ? [h('div', { class: 'ntc' }, [h('b', null, [n.title]), h('p', null, [n.text]), h('p', { class: 'go' }, rich([n.link]))])] : [];
    });
    put('r-notice', v.home.notice, function (n) {
      return n ? [h('div', { class: 'ntc' }, [h('b', null, [n.title]), h('span', { class: 'dt' }, [n.when]), h('p', null, [n.text])])] : [];
    });
    put('r-share', v.home.share, shareNode);
    put('r-share2', v.about.share, shareNode);
    put('r-use', v.home.use, useNode);
    put('r-use2', v.about.use, useNode);
    put('r-tiles', v.home.tiles, function (ts) {
      return ts.map(function (t) {
        /* a link to the part that shows what the tile sums up (a name out of view.js); for the log, which of its lists */
        var to = /^[a-z]+$/.test(t.to || '') ? t.to : '';
        /* ...or out of this page (the console): in a browser window of its own, like every link that leaves */
        var out = !to && /^https?:\/\//i.test(t.href || '');
        /* y = fine, n = something is wrong, m = a thing that is not in use (no mark of either) */
        var st = t.off ? 'm' : t.ok ? 'y' : 'n';
        return h(to || out ? 'a' : 'div', { class: 'tile ' + st, href: to ? '#' + to : out ? t.href : null,
          target: out ? '_blank' : null, rel: out ? 'noopener noreferrer' : null, title: to || out ? t.go : null,
          'data-f': to === 'log' ? t.tab : null }, [icon(t.ic), t.off ? (t.tag ? h('span', { class: 'tg' }, [t.tag]) : null) : stateIcon(st),
          h('div', { class: 'k' }, [t.name]), h('div', { class: 'v' }, [t.value]),
          h('div', { class: 'mut' }, [t.more]), to ? icon('chev', 'nx') : out ? icon('ext', 'nx') : null]);
      });
    });
    put('r-guardnote', v.home.guardNote, function (n) {
      return n ? [h('p', { class: 'mut note' }, [V.t('{n} {n|point|points} in PC security {n|needs|need} attention.', { n: n }), h('a', { href: '#guard' }, [V.t('View')])])] : [];
    });
    $('rg').hidden = !v.home.reg;
    if (v.home.reg) {
      $('rt').textContent = v.home.reg.title;
      $('rb').textContent = v.home.reg.btn;
      box($('rb'), $('rm'), v.home.reg);
    }
    box($('tb'), $('tm'), v.home.test);
    put('r-last', v.home.last, function (rows) {
      if (!rows.length) return [];
      return [h('div', { class: 'last' }, [
        h('h3', null, [V.t('Recent detections'), h('a', { href: '#hist' }, [V.t('View all')])]),
        h('ul', null, rows.map(function (r) {
          return h('li', null, [lv(r.badge), h('span', { class: 'tt' }, [r.title, r.who ? h('span', { class: 'who' }, [named(r.who, r.pic)]) : null]),
            h('span', { class: 'dt' }, [r.when])]);
        }))])];
    });
    put('r-live', v.home.live, function (l) {
      if (!l) return [];
      return [h('div', { class: 'live' }, [
        h('div', { class: 'lh' }, [h('span', { class: 'dot' }), V.t('Watching right now'), h('span', { class: 'mut' }, [V.t('Last checked {when}', { when: l.age })])]),
        /* the count floats over the graph, which takes the whole height behind it */
        h('div', { class: 'gr' }, [
          h('div', { class: 'bars', role: 'img', 'aria-label': V.t('Number of actions checked in the last 30 minutes') }, l.bars.map(function (b) {
            var i = h('i', { title: b.title });
            i.style.height = b.pct + '%';       /* set as a property: the policy allows no style written into the page */
            return i;
          })),
          h('div', { class: 'tot' }, V.parts('{n} actions checked', { n: h('b', null, [l.seen]) }).concat([h('div', { class: 'mut' }, [l.since])]))]),
        h('div', { class: 'ax mut' }, [h('span', null, [V.t('30 min ago')]), h('span', null, [V.t('Now')])]),
        h('table', { class: 'rows' }, [h('tbody', null, l.groups.filter(function (g) { return g.show; }).map(function (g) {
          return h('tr', null, [h('td', null, [g.label]), h('td', null, [g.n])]);
        }))])])];
    });
    put('r-contact', v.home.contact, function (c) {
      return c ? [h('div', { class: 'contact' }, [h('div', { class: 'mut' }, [c.lead]), c.name ? h('b', null, [c.name]) : null,
        c.phone ? h('div', { class: 'tel' }, [c.phone]) : null])] : [];
    });

    /* ---- the log ---- */
    count('tab-sus', v.log.tabs.sus);
    count('tab-kil', v.log.tabs.kil);
    put('pf', v.log.feed, function (f) {
      var out = [];
      if (f.rows) out.push(table('feed ' + (kept('lt') === 'fp' ? 'fp' : ''), 'ft', [V.t('Time'), V.t('Activity checked'), V.t('Result')], f.rows.map(function (r) {
        return h('tr', { class: r.cls }, [h('td', null, [r.t]), h('td', { class: 'fs' }, [named(r.s, r.pic)]), h('td', null, [r.res])]);
      })));
      if (f.none) out.push(none(f.none));
      return out;
    });
    put('ps', v.log.sus, function (rows) {
      if (!rows.length) return [none(V.t('No suspicious activity has been recorded.'))];
      return [table('feed sus', null, [V.t('Date and time'), V.t('Activity found'), V.t('App'), V.t('Level')], rows.map(function (r) {
        return h('tr', null, [h('td', null, [r.when]), h('td', null, [r.what]), h('td', null, [named(r.prog, r.pic)]), h('td', null, [lv(r.badge)])]);
      })), h('p', { class: 'mut' }, V.parts('For the details of each one, see {a}.', { a: h('a', { href: '#hist' }, [V.t('Detection history')]) }))];
    });
    put('pk', v.log.kil, function (rows) {
      if (!rows.length) return [none(V.t('sheepdog has not stopped any apps automatically.'))];
      return [table('feed sus end', null, [V.t('Date and time'), V.t('Why it was stopped'), V.t('App'), V.t('Result')], rows.map(function (r) {
        return h('tr', null, [h('td', null, [r.when]), h('td', null, [r.what]), h('td', null, [named(r.prog, r.pic)]), h('td', null, [r.res])]);
      })), h('p', { class: 'mut' }, V.parts('A stopped app can be used again by starting it once more. If you do not recognize one, tell your administrator. For the details, see {a}.',
        { a: h('a', { href: '#hist' }, [V.t('Detection history')]) }))];
    });

    /* ---- the detections ---- */
    put('r-hist', v.hist, function (items) {
      if (!items.length) return [none(V.t('No detections have been recorded.'))];
      return items.map(function (d) {
        var dl = [], open = (d.key in opened) ? opened[d.key] : d.open;
        d.rows.forEach(function (r) { dl.push(h('dt', null, [r[0]])); dl.push(h('dd', null, [r[1]])); });
        return h('details', { class: 'det', open: open, 'data-key': d.key }, [
          h('summary', null, [lv(d.badge), named('', d.pic), h('span', { class: 'tt' }, [d.title]), h('span', { class: 'dt' }, [d.when]), icon('chev', 'chev')]),
          d.steps.length ? way(d.steps) : null, h('dl', null, dl)]);
      });
    });

    /* ---- the PC's own protection ---- */
    put('r-guard', v.guard, function (g) {
      if (g.none) return [none(g.none)];
      return [h('h3', { class: 'gh' }, [V.t('Windows protection')]), guardRows(g.win, true), h('h3', { class: 'gh' }, [V.t('Settings to watch out for')]), guardRows(g.risky),
        h('p', { class: 'mut' }, [g.at])];
    });

    /* ---- about ---- */
    put('r-about', v.about.rows, function (rows) {
      x = [];
      rows.forEach(function (r) { x.push(h('dt', null, [r[0]])); x.push(h('dd', null, rich(r[1]))); });
      return x;
    });
    box($('db'), $('dm'), v.about.diag);
  }

  /* ---- the programs that are running: a list of its own, asked for only while it is looked at ---- */
  /* What the person is being asked about a program ("do not let it start?", "put it away?"), and
   * what came of the last thing they asked: {key, act} and {key, ok, text}. The key is the one
   * that came with the program's name; for an entry of the lists below it, the entry's id. */
  var apAsk = null, apSay = null, apDoing = false;
  function btn(text, what, key, cls) { return h('button', { type: 'button', class: 'bt' + (cls ? ' ' + cls : ''), 'data-do': what, 'data-key': key }, [text]); }
  function saidLine(key) {
    return apSay && apSay.key === key ? h('p', { class: 'said ' + (apSay.ok ? 'y' : 'n'), role: 'status' }, [icon(apSay.ok ? 'ok' : 'warn'), h('span', null, [apSay.text])]) : null;
  }
  /* the two buttons at a program, or the question one of them asks */
  function appActs(r) {
    var q;
    if (!r.act) return null;
    if (apAsk && apAsk.key === r.act && (q = V.doAsk(apAsk.act, r.name, r.count))) {
      return h('div', { class: 'acts sure' }, [h('b', null, [q.title]), h('p', null, [q.text]), h('p', { class: 'mut' }, [q.note]),
        h('div', { class: 'br' }, [btn(q.yes, 'yes', r.act, 'go'), btn(V.t('Cancel'), 'no', r.act)])]);
    }
    return h('div', { class: 'acts' }, [
      h('div', { class: 'br' }, [
        r.stopId ? btn(V.t('Release "Prevent from starting"'), 'unstop', r.stopId) : btn(V.t('Prevent from starting'), 'stop', r.act),
        btn(V.t('Quarantine'), 'keep', r.act)]),
      saidLine(r.act), r.stopId ? saidLine(r.stopId) : null]);
  }
  /* what this person has stopped or put away, each with the way back */
  function mineList(m) {
    var out = [];
    function card(x, what, label, lines) {
      return h('div', { class: 'mi' }, [
        avatar(x.mark, x.pic),
        h('span', { class: 'ab' }, [h('span', { class: 'an' }, [h('b', null, [x.name])]), h('span', { class: 'aw' }, [x.where])].concat(
          lines.map(function (t) { return t ? h('span', { class: 'am' }, [t]) : null; }), [saidLine(x.id)])),
        btn(label, what, x.id)]);
    }
    if (apSay && apSay.key === 'mine') out.push(saidLine('mine'));
    if (!m.stops.length && !m.kept.length && !m.org.length) { out.push(none(V.t('No apps are prevented from starting and no files are quarantined.'))); return out; }
    if (m.org.length) {
      /* the contact's list: nothing to press here, only who to ask */
      out.push(h('div', { class: 'agh' }, [V.t('Prevented from starting by your administrator')]));
      m.org.forEach(function (x) {
        out.push(h('div', { class: 'mi' }, [avatar(x.mark, x.pic), h('span', { class: 'ab' }, [h('span', { class: 'an' }, [h('b', null, [x.name])]), h('span', { class: 'aw' }, [x.where]),
          h('span', { class: 'am' }, [x.since ? V.t('since {when}', { when: x.since }) : '']), h('span', { class: 'am' }, [x.times])]),
          h('span', { class: 'mut ask-org' }, [V.t('Ask your administrator')])]));
      });
    }
    if (m.stops.length) {
      out.push(h('div', { class: 'agh' }, [V.t('Prevented from starting')]));
      m.stops.forEach(function (x) { out.push(card(x, 'unstop', V.t('Release'), [x.since ? V.t('since {when}', { when: x.since }) : '', x.times])); });
    }
    if (m.kept.length) {
      out.push(h('div', { class: 'agh' }, [V.t('Quarantined')]));
      m.kept.forEach(function (x) { out.push(card(x, 'back', V.t('Put back'), [(x.since ? V.t('Quarantined {when}', { when: x.since }) : '') + ' (' + x.size + ')'])); });
    }
    return [h('div', { class: 'apps' }, out)];
  }
  function avatar(mark, key) {
    var av = h('span', { class: 'av', 'aria-hidden': 'true' }, [mark]), img = pic(key, av);
    if (img) av.appendChild(img);
    return av;
  }
  /* One program, in two lines: its name, then who made it and what started it. Where it is,
   * since when, and what can be done about it come when the row is opened. */
  function appCard(r, dated) {
    var key = 'app:' + r.key, dl = [];
    var by = r.by || [];
    [[V.t('Publisher'), r.maker], [V.t('Location'), r.where, 'mono'], [V.t('File'), r.file || r.name, 'mono'], [V.t('State now'), r.state + (r.since ? V.t(' (since {when})', { when: r.since }) : '')],
      [V.t('First seen'), r.first]].forEach(function (x) {
      if (!x[1]) return;
      dl.push(h('dt', null, [x[0]]));
      dl.push(h('dd', { class: x[2] || null }, [x[1]]));
    });
    if (by.length) {
      dl.push(h('dt', null, [V.t('Launched by')]));
      dl.push(h('dd', { class: 'bys' }, by.map(function (w) { return named(w.name !== w.file ? w.name + ' (' + w.file + ')' : w.name, w.pic); })
        .concat(r.line ? [h('span', { class: 'bl' }, [V.t('Traced back: {line}', { line: r.line })])] : [])
        .concat([h('span', { class: 'bl' }, [V.t('This is the app that Windows recorded as having started this app.')])])));
    }
    return h('details', { class: 'prog t-' + r.trust, open: opened[key] === true, 'data-key': key }, [
      h('summary', null, [
        avatar(r.mark, r.pic),
        h('span', { class: 'ab' }, [
          h('span', { class: 'an' }, [h('b', null, [r.name])].concat(r.badges.map(lv))),
          h('span', { class: 'am' }, [r.trust === 'unk' ? icon('warn') : null, h('span', { class: 'pb' }, [r.pub]),
            r.from ? h('span', { class: 'fr' }, [r.from]) : null])]),
        h('span', { class: 'ar' }, [
          h('span', { class: 'rn' + (r.count ? '' : ' off') }, [h('i'), r.short]),
          dated && r.first ? h('span', null, [r.first]) : null]),
        icon('chev', 'chev')]),
      h('dl', null, dl), appActs(r)]);
  }
  /* the programs one program started, folded under its name */
  function appGroup(g, open) {
    var key = 'grp:' + g.key;
    return h('details', { class: 'grp', open: open || opened[key] === true, 'data-key': key }, [
      h('summary', null, [
        avatar(g.mark, g.pic),
        h('span', { class: 'ab' }, [
          h('span', { class: 'an' }, V.parts('Apps started by {name}', { name: h('b', null, [g.name]) }).map(function (x) { return typeof x === 'string' ? h('span', null, [x]) : x; })),
          g.note ? h('span', { class: 'am' }, [icon('warn'), h('span', { class: 'pb' }, [g.note])]) : null]),
        h('span', { class: 'ar' }, [h('span', { class: 'gc' }, [g.count])]),
        icon('chev', 'chev')]),
      h('div', { class: 'gb' }, g.rows.map(function (r) { return appCard(r); }))]);
  }
  function renderApps() {
    var v, q = $('aq').value;
    if (!AP) return;
    v = V.apps(AP);
    Array.prototype.forEach.call(document.querySelectorAll('.lim-new'), function (e) { e.textContent = v.days; });
    ['check', 'main', 'fresh', 'unk', 'win', 'mine'].forEach(function (k) { $('tab-' + k).textContent = v.none ? '-' : v.tabs[k]; });
    $('amine').hidden = !!v.none || !v.mine.can;
    if (apTab === 'mine' && (v.none || !v.mine.can)) pickApps('check', true);
    $('afind').classList.toggle('off', apTab === 'mine');
    $('tab-check').classList.toggle('mid', !v.none && v.tabs.check > 0);
    $('apick').hidden = $('afind').hidden = $('amore').hidden = !!v.none;
    put('r-applive', v.none ? null : { head: v.sum[0], at: v.at, stale: v.stale }, function (x) {
      if (!x) return [];
      return [h('div', { class: 'alive' + (x.stale ? ' off' : '') }, [h('i', { class: 'dot' }), h('b', null, [x.stale ? x.at : x.head]),
        x.stale ? null : h('span', null, [x.at])])];
    });
    put('r-appsum', v.none, function (t) { return t ? [none(t)] : []; });
    put('r-apps', apTab === 'mine' ? { none: v.none, tab: apTab, mine: v.mine, say: apSay }
      : { none: v.none, tab: apTab, q: q, rows: V.appsFind(v.lists[apTab], q), all: v.lists[apTab].length, empty: v.empty[apTab], ask: apAsk, say: apSay }, function (x) {
      var out = [], top = null, head = { win: V.t('Part of Windows'), fresh: V.t('First seen in the last {n} days (including ones not running now)', { n: v.days }), unk: V.t('Unknown publisher (including ones not running now)') }[x.tab];
      if (x.none) return [];
      if (x.tab === 'mine') return mineList(x.mine);
      /* what came of the last thing asked, when its program is no longer in this list to say it at
       * (stopped, it is not among what runs) */
      if (x.say && !x.rows.some(function (r) { return r.act === x.say.key || r.stopId === x.say.key; })) top = h('div', { class: 'apps' }, [saidLine(x.say.key)]);
      if (head) out.push(h('div', { class: 'agh' }, [head]));
      if (!x.all) return [top, out[0] ? h('div', { class: 'apps' }, out) : null, none(x.empty)];
      if (!x.rows.length) return [top, none(V.t('Nothing matches "{q}".', { q: x.q.trim() }))];
      if (top) out.push(top.firstChild);
      /* what deserves a look: the tools one program started are one line, opened by a click (or by
       * narrowing the list down) */
      if (x.tab === 'check') V.appsGroup(x.rows).forEach(function (it) { out.push(it.row ? appCard(it.row) : appGroup(it.group, !!x.q.trim())); });
      else x.rows.forEach(function (r) { out.push(appCard(r, x.tab === 'fresh' || x.tab === 'unk')); });
      return [h('div', { class: 'apps' }, out)];
    });
    /* said in the page's explanation (the "?" beside the heading), not under the list */
    put('r-appat', v.none ? [] : v.sum.slice(1), function (ts) {
      return ts.map(function (t) { return h('span', { class: 'pn' }, [t]); });
    });
  }
  function appsTick() {
    if (location.hash !== '#apps' || apBusy || Date.now() - apAt < 5000) return;
    apBusy = true;
    json('/api/apps').then(function (d) { AP = d; apAt = Date.now(); renderApps(); })
      .catch(function () { })                      /* the page's own notice (lost) says when nothing answers */
      .then(function () { apBusy = false; });
  }
  /* a button at a program, or at an entry of the person's lists */
  function appDo(what, key) {
    if (apDoing) return;
    if (what === 'stop' || what === 'keep') { apAsk = { key: key, act: what }; apSay = null; renderApps(); return; }
    if (what === 'no') { apAsk = null; renderApps(); return; }
    if (what === 'yes') { if (!apAsk || apAsk.key !== key) return; what = apAsk.act; }
    else if (what !== 'unstop' && what !== 'back') return;
    apAsk = null;
    apDoing = true;
    fetch('/api/do/' + what + '/' + encodeURIComponent(key), { method: 'POST', cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(function (d) { apSay = { key: key, ok: d.ok === true, text: V.said(d.ok === true, d.say) }; })
      .catch(function () { apSay = { key: key, ok: false, text: V.t('The request could not be made right now. Monitoring has stopped or is busy. Wait a moment and try again.') }; })
      .then(function () {
        apDoing = false;
        /* an entry that is gone from the lists has no line of its own to say it on */
        if (apTab === 'mine' && apSay.ok) apSay.key = 'mine';
        renderApps();
        apAt = 0; appsTick();
      });
  }
  $('r-apps').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-do]');
    if (b) appDo(b.getAttribute('data-do'), b.getAttribute('data-key'));
  });
  /* which list: what deserves a look (where the page opens), all that runs, what is stopped -
   * and, from the line under the list, the three that are looked at less often */
  function pickApps(f, quiet) {
    apTab = (f === 'main' || f === 'fresh' || f === 'unk' || f === 'win' || f === 'mine') ? f : 'check';
    apAsk = null;
    Array.prototype.forEach.call(document.querySelectorAll('#apick button, #amore button'), function (b) {
      b.setAttribute('aria-selected', b.getAttribute('data-f') === apTab ? 'true' : 'false');
    });
    keep('ap', apTab);
    if (!quiet) renderApps();
  }
  [$('apick'), $('amore')].forEach(function (box) {
    box.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (b) pickApps(b.getAttribute('data-f'));
    });
  });
  $('aq').addEventListener('input', renderApps);
  pickApps(kept('ap'));

  /* ---- the devices on the network: a list of its own, asked for only while it is looked at ---- */
  var NT = null, ntTab = 'here', ntAt = 0, ntBusy = false;
  var ntAsk = null, ntSay = null, ntDoing = false;      /* the device a question is open at; the last answer; a request is under way */
  function devSaid(key) {
    return ntSay && ntSay.key === key ? h('p', { class: 'said ' + (ntSay.ok ? 'y' : 'n'), role: 'status' }, [icon(ntSay.ok ? 'ok' : 'warn'), h('span', null, [ntSay.text])]) : null;
  }
  /* what is said of a device this PC is not to talk with, and the button at a device (or the question it asks) */
  function devActs(r) {
    var q, b = r.block, out = [];
    if (ntAsk === r.key && (q = V.doAsk('block', r.name, 0))) {
      return h('div', { class: 'acts sure' }, [h('b', null, [q.title]), h('p', null, [q.text]), h('p', { class: 'mut' }, [q.note]),
        h('div', { class: 'br' }, [btn(q.yes, 'yes', r.key, 'go'), btn(V.t('Cancel'), 'no', r.key)])]);
    }
    if (b) out.push(h('p', null, [h('b', null, [b.who]), ' ', b.state]));
    if (r.allowed) out.push(h('p', null, [r.allowed]));
    if (b && b.id) out.push(h('div', { class: 'br' }, [btn(V.t('Unblock'), 'unblock', b.id)]));
    else if (b && b.allow) out.push(h('div', { class: 'br' }, [btn(V.t('Unblock'), 'allow', r.key)]));
    else if (r.canUnallow) out.push(h('div', { class: 'br' }, [btn(V.t('Stop allowing'), 'unallow', r.key), r.canBlock ? btn(V.t('Block'), 'block', r.key) : null]));
    else if (r.canBlock) out.push(h('div', { class: 'br' }, [btn(V.t('Block'), 'block', r.key)]));
    if (b && b.cant) out.push(h('p', { class: 'mut' }, [b.cant]));
    out.push(devSaid(r.key));
    if (b && b.id) out.push(devSaid(b.id));
    return out.some(Boolean) ? h('div', { class: 'acts' }, out) : null;
  }
  function devCard(r) {
    var key = 'dev:' + r.key, dl = [];
    [[V.t('Type'), r.kind], [V.t('Model'), r.model], [V.t('Admin page'), r.page, 'link'], [V.t('IP address'), r.ip, 'mono'], [V.t('Device number (MAC address)'), r.mac, 'mono'],
      [V.t('Maker'), r.vendor], [V.t('Device name'), r.devName], [V.t('First seen'), r.first], [V.t('Last seen'), r.last]].forEach(function (x) {
      if (!x[1]) return;
      dl.push(h('dt', null, [x[0]]));
      /* r.page is only ever a web address on the device's own IP address (view.js: netPage) */
      if (x[2] === 'link') dl.push(h('dd', { class: 'mono' }, [h('a', { href: x[1], target: '_blank', rel: 'noopener noreferrer' }, [x[1]])]));
      else dl.push(h('dd', { class: x[2] || null }, [x[1]]));
    });
    return h('details', { class: 'prog t-' + r.trust, open: opened[key] === true, 'data-key': key }, [
      h('summary', null, [
        h('span', { class: 'av', 'aria-hidden': 'true' }, [icon(r.icon)]),
        h('span', { class: 'ab' }, [
          h('span', { class: 'an' }, [h('b', null, [r.name]), r.sub ? h('span', { class: 'af' }, [r.sub]) : null].concat(r.badges.map(lv))),
          h('span', { class: 'aw' }, [r.line])]),
        r.page ? h('a', { class: 'pg', href: r.page, target: '_blank', rel: 'noopener noreferrer', title: r.page }, [icon('ext'), V.t('Admin page')]) : null,
        h('span', { class: 'ar' }, [
          h('span', { class: 'rn' + (r.here ? '' : ' off') }, [h('i'), r.short]),
          h('span', null, [r.here ? r.first : r.last])]),
        icon('chev', 'chev')]),
      h('dl', null, dl), devActs(r)]);
  }
  /* what to do about devices nobody has vouched for: the setting that holds; opened, the four
   * there are to choose from, each with what it would block now */
  var npOpen = false, npPick = -1;
  function renderPol(p) {
    put('r-netpol', p ? { p: p, open: npOpen, pick: npPick, say: ntSay && ntSay.key === 'policy' ? ntSay : null } : null, function (x) {
      var on, out;
      if (!x) return [];
      on = x.pick >= 0 ? x.pick : x.p.rule;
      out = [h('div', { class: 'nphd' }, [icon('shield'), h('div', null, [h('span', null, [V.t('When an unknown device connects')]), h('b', null, [x.p.name])]),
        x.p.org || x.open ? null : btn(V.t('Change'), 'pol-open', 'policy')])];
      if (x.p.who) out.push(h('p', { class: 'mut' }, [x.p.who]));
      if (x.open && !x.p.org) {
        out.push(h('div', { class: 'npopts', role: 'radiogroup', 'aria-label': V.t('When an unknown device connects') }, x.p.opts.map(function (o) {
          return h('label', { class: 'npo' + (o.k === on ? ' on' : '') }, [
            h('input', { type: 'radio', name: 'np', value: String(o.k), checked: o.k === on }),
            h('span', null, [h('b', null, [o.name]), o.best ? h('span', { class: 'lv fine' }, [V.t('Recommended')]) : null, h('span', { class: 'npt' }, [o.text]),
              o.sum && o.k === on ? h('span', { class: 'npn' + (o.n ? ' has' : '') }, [o.sum, o.devs.length ? h('span', { class: 'npd' }, o.devs.map(function (d) { return h('i', null, [d]); }).concat(o.more ? [h('i', null, [o.more])] : [])) : null]) : null])]);
        })));
        out.push(h('div', { class: 'br' }, [btn(V.t('Use this setting'), 'pol-set', String(on), 'go'), btn(V.t('Cancel'), 'pol-no', 'policy')]));
      }
      if (x.open || x.p.org) {
        if (x.p.allowed.length) out.push(h('div', { class: 'npok' }, [h('b', null, [V.t('Allowed devices')])].concat(x.p.allowed.map(function (a) {
          return h('div', null, [h('span', null, [a.name, h('i', null, [a.ip || a.mac])]), a.mine ? btn(V.t('Stop allowing'), 'unallow', a.key) : h('span', { class: 'mut' }, [a.by])]);
        }))));
      }
      if (x.say) out.push(devSaid('policy'));
      return [h('div', { class: 'npol' }, out)];
    });
  }
  function renderNet() {
    var v;
    if (!NT) return;
    v = V.net(NT);
    Array.prototype.forEach.call(document.querySelectorAll('.lim-netnew'), function (e) { e.textContent = v.days; });
    ['here', 'fresh', 'gone', 'blocked'].forEach(function (k) { $('nt-' + k).textContent = v.none ? '-' : v.tabs[k]; });
    /* the fourth list is there only when something is on it */
    $('nblocked').hidden = !!v.none || !v.tabs.blocked;
    $('npick').classList.toggle('three', $('nblocked').hidden);
    if ($('nblocked').hidden && ntTab === 'blocked') { pickNet('here'); return; }
    $('npick').querySelector('.c-unk').classList.toggle('has', !v.none && v.tabs.fresh > 0);
    $('npick').hidden = !!v.none;
    put('r-netlive', v.none ? null : { head: v.head, at: v.at, stale: v.stale }, function (x) {
      if (!x) return [];
      return [h('div', { class: 'alive' + (x.stale ? ' off' : '') }, [h('i', { class: 'dot' }), h('b', null, [x.stale ? x.at : x.head]),
        x.stale ? null : h('span', null, [x.at])])];
    });
    renderPol(v.none ? null : v.pol);
    put('r-netsum', v.none, function (t) { return t ? [none(t)] : []; });
    put('r-net', { none: v.none, rows: v.lists[ntTab], empty: v.empty[ntTab], ask: ntAsk, say: ntSay }, function (x) {
      var top = null;
      if (x.none) return [];
      /* an answer whose device is not in this list any more (unblocked, it left "ブロック中") is said above the list */
      if (x.say && x.say.key !== 'policy' && !x.rows.some(function (r) { return r.key === x.say.key || (r.block && r.block.id === x.say.key); })) top = h('div', { class: 'apps' }, [devSaid(x.say.key)]);
      if (!x.rows.length) return [top, none(x.empty)];
      return [top, h('div', { class: 'apps' }, x.rows.map(devCard))];
    });
    put('r-netat', v.none ? [] : v.notes, function (ts) {
      return ts.length ? [h('div', { class: 'anote mut' }, ts.map(function (t) { return h('p', null, [t]); }))] : [];
    });
  }
  function netTick() {
    if (location.hash !== '#net' || ntBusy || Date.now() - ntAt < 10000) return;
    ntBusy = true;
    json('/api/net').then(function (d) { NT = d; ntAt = Date.now(); renderNet(); })
      .catch(function () { })
      .then(function () { ntBusy = false; });
  }
  /* a button at a device: "block" asks first, "unblock" does it */
  function devDo(what, key) {
    var path;
    if (ntDoing) return;
    if (what === 'block') { ntAsk = key; ntSay = null; renderNet(); return; }
    if (what === 'no') { ntAsk = null; renderNet(); return; }
    if (what === 'pol-open') { npOpen = true; npPick = -1; ntSay = null; renderNet(); return; }
    if (what === 'pol-no') { npOpen = false; npPick = -1; renderNet(); return; }
    if (what === 'yes') {
      if (ntAsk !== key || !/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(key)) return;
      path = 'block/' + key.replace(/:/g, '');
    } else if (what === 'unblock' && /^[0-9a-f]{16}$/.test(key)) path = 'unblock/' + key;
    else if ((what === 'allow' || what === 'unallow') && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(key)) path = what + '/' + key.replace(/:/g, '');
    else if (what === 'pol-set' && /^[0-3]$/.test(key)) { path = 'policy/' + key; key = 'policy'; npOpen = false; npPick = -1; }
    else return;
    ntAsk = null;
    ntDoing = true;
    fetch('/api/do/' + path, { method: 'POST', cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(function (d) { ntSay = { key: key, ok: d.ok === true, text: V.said(d.ok === true, d.say) }; })
      .catch(function () { ntSay = { key: key, ok: false, text: V.t('The request could not be made right now. Monitoring has stopped or is busy. Wait a moment and try again.') }; })
      .then(function () { ntDoing = false; renderNet(); ntAt = 0; netTick(); });
  }
  $('r-net').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-do]');
    if (b) devDo(b.getAttribute('data-do'), b.getAttribute('data-key'));
  });
  $('r-netpol').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-do]');
    if (b) devDo(b.getAttribute('data-do'), b.getAttribute('data-key'));
  });
  $('r-netpol').addEventListener('change', function (e) {
    if (e.target.name !== 'np') return;
    npPick = +e.target.value;
    renderNet();
    e = document.querySelector('#r-netpol input[value="' + npPick + '"]');       /* the list was drawn again: the arrow keys go on from here */
    if (e) e.focus();
  });
  function pickNet(f) {
    ntTab = (f === 'fresh' || f === 'gone' || f === 'blocked') ? f : 'here';
    ntAsk = null;
    Array.prototype.forEach.call($('npick').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-selected', (b.getAttribute('data-f') || 'here') === ntTab ? 'true' : 'false');
    });
    keep('nt', ntTab);
    renderNet();
  }
  $('npick').addEventListener('click', function (e) {
    var b = e.target.closest('button');
    if (b) pickNet(b.getAttribute('data-f'));
  });
  pickNet(kept('nt'));

  /* ---- keeping it current ---- */
  function json(url, opt) {
    return fetch(url, opt).then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); });
  }
  function lost(on) { $('lost').hidden = !on; }
  function whole() {
    return json('/api/state').then(function (d) {
      if (first && d.v !== first) { location.reload(); return; }     /* a newer version answers: its page may differ */
      if (!first && langFrom(d)) return;
      first = d.v;
      S = d;
    });
  }
  function tick() {
    if (busy) return;
    busy = true;
    (S ? json('/api/live').then(function (d) {
      if (d.sig !== S.sig) return whole();
      S.now = d.now; S.live = d.live;
      /* the times an age is measured from move on with the clock (see build_live_json) */
      if (typeof d.server_ok === 'number') S.server_ok = d.server_ok;
      if (typeof d.check_at === 'number') S.check_at = d.check_at;
    }) : whole()).then(function () { fails = 0; lost(false); render(); })
      .catch(function () { if (++fails >= 3) lost(true); })
      .then(function () { busy = false; });
    appsTick();
    netTick();
  }

  /* ---- the two buttons ---- */
  function ask(path, at, err) {
    ui[err] = false; ui[at] = Math.floor(Date.now() / 1000);       /* until the tray says when it was */
    render();
    json(path, { method: 'POST' }).then(function (d) { ui[at] = d.t; keep(at, d.t); })
      .catch(function () { ui[at] = 0; ui[err] = true; })
      .then(function () { render(); setTimeout(tick, 1000); });
  }
  $('tb').addEventListener('click', function () { ask('/t', 'testAt', 'testErr'); });
  $('db').addEventListener('click', function () { ask('/d', 'diagAt', 'diagErr'); });
  $('rb').addEventListener('click', function () { ask('/r', 'regAt', 'regErr'); });
  /* "all of it is dealt with" takes two presses: the first only asks whether that is meant */
  $('ab').addEventListener('click', function () {
    if (!ui.dealAsk) { ui.dealAsk = true; ui.dealtErr = false; render(); return; }
    ui.dealAsk = false;
    ask('/a', 'dealtAt', 'dealtErr');
  });
  $('ac').addEventListener('click', function () { ui.dealAsk = false; render(); });
  ui.testAt = +kept('testAt') || 0;
  ui.diagAt = +kept('diagAt') || 0;
  ui.dealtAt = +kept('dealtAt') || 0;

  /* ---- one part at a time, chosen from the list on the left (the address keeps which) ---- */
  var A = document.querySelectorAll('nav a'), T = document.querySelectorAll('section.tab');
  Array.prototype.forEach.call(A, function (a) { inside(a, a.getAttribute('href')); });
  function go() {
    var k = (location.hash || '#home').slice(1), ok = false;
    Array.prototype.forEach.call(T, function (x) { if (x.getAttribute('data-k') === k) ok = true; });
    if (!ok) k = 'home';
    Array.prototype.forEach.call(T, function (x) { x.classList.toggle('on', x.getAttribute('data-k') === k); });
    Array.prototype.forEach.call(A, function (a) { a.classList.toggle('on', a.getAttribute('data-go') === '#' + k); });
    document.querySelector('main').scrollTop = 0;
    window.scrollTo(0, 0);
    if (k === 'apps') { apAt = 0; appsTick(); }
    if (k === 'net') { ntAt = 0; netTick(); }       /* opened: the list as it is now, not as it was when last looked at */
  }
  window.addEventListener('hashchange', go);
  document.addEventListener('click', function (e) {
    var a = e.target.closest('[data-go]');
    if (a) location.hash = a.getAttribute('data-go');
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && e.target.hasAttribute && e.target.hasAttribute('data-go')) e.target.click();
  });
  go();

  /* ---- the log's tabs: two of them are the same table with fewer rows ---- */
  function pick(f) {
    var sus = f === 'sus', kil = f === 'kil', t = $('ft');
    $('pf').classList.toggle('on', !sus && !kil);
    $('ps').classList.toggle('on', sus);
    $('pk').classList.toggle('on', kil);
    if (t && !sus && !kil) t.className = 'feed ' + f;
    Array.prototype.forEach.call($('pick').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-selected', b.getAttribute('data-f') === f ? 'true' : 'false');
    });
    keep('lt', f);
  }
  $('pick').addEventListener('click', function (e) {
    var b = e.target.closest('button');
    if (b) pick(b.getAttribute('data-f'));
  });
  /* a tile of the home that leads to the log says which of the log's lists (the link itself changes the part) */
  $('r-tiles').addEventListener('click', function (e) {
    var a = e.target.closest('a.tile[data-f]'), f = a && a.getAttribute('data-f');
    if (a) pick(f === 'fp' || f === 'sus' || f === 'kil' ? f : '');
  });
  (function () { var f = kept('lt'); if (f === 'fp' || f === 'sus' || f === 'kil') pick(f); })();

  /* ---- the (i): one explanation open at a time; a click elsewhere or Esc closes it ---- */
  function closeAll(except) {
    Array.prototype.forEach.call(document.querySelectorAll('.pop.on'), function (p) {
      if (p === except) return;
      p.classList.remove('on');
      p.previousElementSibling.setAttribute('aria-expanded', 'false');
    });
  }
  document.addEventListener('click', function (e) {
    var i = e.target.closest('.info'), p = i && i.nextElementSibling;
    if (e.target.closest('.pop')) return;
    closeAll(p);
    if (p) i.setAttribute('aria-expanded', p.classList.toggle('on') ? 'true' : 'false');
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeAll(); });

  /* ---- an app's window, not a browser's: none of Edge's own menus and pages come up over it ----
   * The right-click menu is replaced by "Copy", and only where there is something to copy. Finding
   * in the page, zooming and reloading stay: they help, and show nothing that is not the page's. */
  var cm = h('button', { type: 'button', class: 'cm', hidden: true });
  document.body.appendChild(cm);
  function cmOff() { cm.hidden = true; }
  function chosen() {
    var f = document.activeElement;
    if (f && f.id === 'aq' && f.selectionStart !== f.selectionEnd) return f.value.slice(f.selectionStart, f.selectionEnd);
    return String(window.getSelection());
  }
  document.addEventListener('contextmenu', function (e) {
    e.preventDefault();
    cmOff();
    if (!chosen().trim()) return;
    cm.textContent = V.t('Copy');
    cm.hidden = false;
    cm.style.left = Math.max(0, Math.min(e.clientX, window.innerWidth - cm.offsetWidth - 4)) + 'px';
    cm.style.top = Math.max(0, Math.min(e.clientY, window.innerHeight - cm.offsetHeight - 4)) + 'px';
  });
  cm.addEventListener('mousedown', function (e) { e.preventDefault(); });      /* what is chosen stays chosen */
  cm.addEventListener('click', function () { document.execCommand('copy'); cmOff(); });
  document.addEventListener('mousedown', function (e) { if (e.target !== cm) cmOff(); });
  document.addEventListener('scroll', cmOff, true);
  window.addEventListener('blur', cmOff);
  document.addEventListener('keydown', function (e) {
    var k = String(e.key).toLowerCase(), ctrl = e.ctrlKey && !e.altKey;
    cmOff();
    /* developer tools, caret browsing; print, save, source, open a file */
    if (k === 'f12' || k === 'f7' || (ctrl && (e.shiftKey ? 'ijcps' : 'psuo').indexOf(k) >= 0 && k.length === 1)) e.preventDefault();
  });
  /* a file dropped on the window would be opened in the page's place */
  ['dragstart', 'dragover', 'drop'].forEach(function (n) {
    document.addEventListener(n, function (e) { e.preventDefault(); });
  });

  /* a detection the person opened (or closed) by hand stays that way when the list is made again */
  document.addEventListener('click', function (e) {
    var d = e.target.closest('details.det, details.prog, details.grp');
    if (d && e.target.closest('summary')) {
      opened[d.getAttribute('data-key')] = !d.open;
      d.classList.toggle('go', !d.open);        /* (its steps come up one after the other) */
    }
  });

  $('lang').value = langKept();
  $('lang').addEventListener('change', function () {
    var code = this.value;
    var again = function () { location.reload(); };
    langKeep(code);
    fetch('/api/lang/' + (code || 'auto'), { method: 'POST', cache: 'no-store' }).then(again, again);
  });

  wordFixed(0);     /* (the page's own sentences, while they are all it holds) */
  tick();
  setInterval(tick, 2000);
})();
