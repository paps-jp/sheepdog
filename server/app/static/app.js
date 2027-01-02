// Light / dark switch. Without a saved choice the page follows the system setting
// (CSS prefers-color-scheme). Loaded in <head> so the saved choice applies before
// the first paint.
//
// Two more things, both for the pages of the PCs:
//  - their list on the left ([data-pclist]): a box that narrows it as one types, "all / the ones that
//    need a look", and it stays scrolled where it was when another PC is chosen.
//  - what only the PC knows ([data-live]: what runs on it, the log of what it checks, its network,
//    what Windows does to protect it): while the page is open and looked at, it asks the server every
//    few seconds for the PC's newest answer and puts it in. That asking is also what makes the server
//    ask the PC (routes/apps.py, routes/pcview.py): close the page and nothing is asked.
//    Left alone for ten minutes it stops by itself.
//
// What this file says is written in English. base.html hands over the same sentences in the reader's
// language (<script id="words" type="application/json">, from app/i18n.py JS_WORDS).
document.documentElement.classList.add("js");
(function () {
  var words = null;
  function W(text, vars) {
    if (!words) {
      try { words = JSON.parse(document.getElementById("words").textContent) || {}; } catch (e) { words = {}; }
    }
    var said = typeof words[text] === "string" ? words[text] : text;
    return said.replace(/\{(\w+)\}/g, function (m, k) { return vars && k in vars ? String(vars[k]) : m; });
  }
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("sheepdog-theme"); } catch (e) { /* storage blocked */ }
  if (saved === "dark" || saved === "light") root.dataset.theme = saved;

  function isDark() {
    if (root.dataset.theme) return root.dataset.theme === "dark";
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  // A link from before the parts of a PC had pages of their own (/pcs/7#stored), or from when what can
  // be changed was a part of Details (/pcs/7/about#first): to where that is now.
  function moved() {
    var m = /^\/pcs\/(\d+)(\/about)?\/?$/.exec(location.pathname), h = location.hash.slice(1);
    var to = m && m[2] ? { name: "/settings#name", purpose: "/settings#purpose", first: "/settings#first", remove: "/settings#remove" }[h]
      : { stored: "/apps#stored", settings: "/settings", first: "/settings#first", remove: "/settings#remove", diag: "/about#diag" }[h];
    if (m && to) location.replace("/pcs/" + m[1] + to);
  }

  function pclist(el) {
    var rows = Array.prototype.slice.call(el.querySelectorAll("a.pc[data-q]"));
    var box = el.querySelector(".rows"), q = el.querySelector("[data-pcq]"), find = el.querySelector("[data-pcfind]");
    var chips = el.querySelector("[data-pcf]"), none = el.querySelector("[data-pcnone]"), count = el.querySelector("[data-pccount]");
    var only = "", total = rows.length;
    function keep(k, v) { try { sessionStorage.setItem("sheepdog-pcs-" + k, v); } catch (e) { /* not remembered */ } }
    function kept(k) { try { return sessionStorage.getItem("sheepdog-pcs-" + k) || ""; } catch (e) { return ""; } }
    function narrow() {
      var words = (q ? q.value : "").toLowerCase().split(/\s+/).filter(Boolean), n = 0;
      rows.forEach(function (a) {
        var hay = a.dataset.q || "";
        var on = (only !== "look" || a.dataset.ok !== "1") && words.every(function (w) { return hay.indexOf(w) >= 0; });
        a.hidden = !on;
        if (on) n++;
      });
      if (none) none.hidden = n > 0 || !total;
      if (count) count.textContent = n === total ? W("{n} PCs", { n: total }) : W("{n} of {total} PCs", { n: n, total: total });
    }
    if (find) find.hidden = false;
    if (chips) {
      chips.hidden = false;
      chips.addEventListener("click", function (ev) {
        var b = ev.target.closest ? ev.target.closest("button[data-f]") : null;
        if (!b) return;
        only = b.dataset.f;
        keep("f", only);
        Array.prototype.forEach.call(chips.querySelectorAll("button"), function (x) { x.setAttribute("aria-pressed", x === b ? "true" : "false"); });
        narrow();
      });
      only = kept("f") === "look" ? "look" : "";
      Array.prototype.forEach.call(chips.querySelectorAll("button"), function (x) { x.setAttribute("aria-pressed", x.dataset.f === only ? "true" : "false"); });
    }
    if (q) {
      q.value = kept("q");
      q.addEventListener("input", function () { keep("q", q.value); narrow(); });
    }
    narrow();
    if (box) {
      box.scrollTop = +kept("y") || 0;
      box.addEventListener("scroll", function () { keep("y", box.scrollTop); }, { passive: true });
      var on = box.querySelector("a.pc.on");
      // the PC that is open is in sight (after a link from elsewhere it may not be)
      if (on && !on.hidden && (on.offsetTop < box.scrollTop || on.offsetTop + on.offsetHeight > box.scrollTop + box.clientHeight)) on.scrollIntoView({ block: "nearest" });
    }
  }

  // The tab that is open is in sight: on a narrow screen the row of tabs scrolls sideways, and the
  // last ones (Details, Settings) would be past its right edge.
  function tabs(el) {
    var on = el.querySelector("a.on");
    if (!on) return;
    var a = on.getBoundingClientRect(), b = el.getBoundingClientRect();
    if (a.left < b.left || a.right > b.right) el.scrollLeft += a.left - b.left - (b.width - a.width) / 2;
  }

  var LIVE_FOR = 10 * 60 * 1000;     // left alone this long, a page stops asking
  var LIVE_POLL = 5000;              // how often the page asks the server (the server asks the PC less often)

  function live(el) {
    var url = el.dataset.live, box = el.querySelector("[data-live-box]"), msg = el.querySelector("[data-live-msg]");
    var status = el.querySelector("[data-live-status]"), note = el.querySelector("[data-live-note]");
    var dot = el.querySelector("[data-live-dot]"), more = el.querySelector("[data-live-more]"), form = el.querySelector("[data-live-form]");
    var have = +el.dataset.id || 0, at = +el.dataset.at || 0, skew = Date.now() / 1000 - (+el.dataset.now || Date.now() / 1000);
    var state = "", words = "", until = Date.now() + LIVE_FOR, busy = false, over = false, held = null, hover = false, stop = false;
    var q = el.querySelector("[data-appq]"), find = el.querySelector("[data-appfind]");
    if (!url || !box || !window.fetch) return;

    // The box over a list of programs narrows it as one types: a row stays when every word is in
    // its name, who made it, where it is or what started it. A group of rows stays while one of
    // its rows does, and is opened so that the row can be seen. Done again when a new list comes.
    function narrow() {
      if (!q) return;
      var rows = box.querySelectorAll("details.prog[data-q]"), none = box.querySelector("[data-appnone]");
      var want = q.value.toLowerCase().split(/\s+/).filter(Boolean), n = 0;
      Array.prototype.forEach.call(rows, function (r) {
        var hay = r.dataset.q || "", on = want.every(function (w) { return hay.indexOf(w) >= 0; });
        r.hidden = !on;
        if (on) n++;
      });
      Array.prototype.forEach.call(box.querySelectorAll("details.grp"), function (g) {
        g.hidden = !g.querySelector("details.prog:not([hidden])");
        if (want.length && !g.hidden) g.open = true;
      });
      if (none) none.hidden = !(rows.length && !n);
      if (find) find.hidden = !rows.length && !q.value;
    }

    function ago() {
      var s = Math.max(0, Math.round(Date.now() / 1000 - skew - at));
      if (s < 60) return W("as of {n} sec ago", { n: s });
      if (s < 3600) return W("as of {n} min ago", { n: Math.floor(s / 60) });
      return W("as of {n} hr ago", { n: Math.floor(s / 3600) });
    }
    function paint() {
      var on = state === "live" && !over, text;
      if (over) text = W("Live view is paused") + (at ? " (" + ago() + ")" : "");
      else if (state === "live") text = W("Live · ") + ago();
      else if (state === "asking") text = W("Asking the PC…");
      else if (state === "away") text = W("No answer from the PC") + (at ? " (" + ago() + ")" : "");
      else if (state === "failed") text = at ? ago() : W("Could not be fetched");
      else if (state === "view") text = at ? ago() : W("Not received yet");
      else return;
      if (status) status.textContent = text;
      if (note) note.textContent = "";
      if (dot) dot.className = "dot" + (on ? "" : (state === "away" || state === "failed") ? " warn" : " off");
      if (more) more.hidden = !over;
      if (form) form.hidden = state === "live" || state === "asking";
      if (msg) {
        msg.textContent = "";
        if (words && !over) { var d = document.createElement("div"); d.className = "warnbox small"; d.style.marginTop = "8px"; d.textContent = words; msg.appendChild(d); }
      }
    }
    function put(html) {
      var open = Array.prototype.map.call(box.querySelectorAll("details[open][data-k]"), function (d) { return d.dataset.k; });
      var wraps = Array.prototype.map.call(box.querySelectorAll(".jscroll"), function (j) { return j.scrollTop; });
      box.innerHTML = html;                       // the server's own page fragment (escaped there), same origin
      Array.prototype.forEach.call(box.querySelectorAll("details[data-k]"), function (d) { if (open.indexOf(d.dataset.k) >= 0) d.open = true; });
      Array.prototype.forEach.call(box.querySelectorAll(".jscroll"), function (j, i) { if (wraps[i]) j.scrollTop = wraps[i]; });
      narrow();
    }
    function got(d) {
      state = d.state || ""; words = d.note || "";
      if (state === "old") { stop = true; return; }      // this PC's sheepdog cannot say it: the page says so already
      if (d.at) at = d.at;
      if (d.now) skew = Date.now() / 1000 - d.now;
      if (typeof d.html === "string") {
        have = d.id;
        // not under the pointer of somebody about to press a button in it: when the pointer leaves
        if (hover && el.dataset.view === "full") held = d.html; else put(d.html);
      }
      paint();
    }
    function ask() {
      if (busy || over || stop || document.hidden || el.offsetParent === null) return;   // not while nobody can see it
      if (Date.now() > until) { over = true; paint(); return; }
      busy = true;
      var body = "csrf=" + encodeURIComponent(el.dataset.csrf || "") + "&view=" + encodeURIComponent(el.dataset.view || "full") + "&have=" + have
        + (el.dataset.tab ? "&tab=" + encodeURIComponent(el.dataset.tab) : "");
      fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body })
        .then(function (r) { if (r.status === 403 || r.status === 404) { over = true; state = "view"; paint(); } return r.ok ? r.json() : null; })
        .then(function (d) { if (d) got(d); })
        .catch(function () { /* the next try is in a few seconds */ })
        .then(function () { busy = false; });
    }
    function stay() { until = Date.now() + LIVE_FOR; }
    box.addEventListener("mouseenter", function () { hover = true; });
    box.addEventListener("mouseleave", function () { hover = false; if (held !== null) { put(held); held = null; } });
    ["click", "keydown", "scroll", "mousemove"].forEach(function (ev) { document.addEventListener(ev, stay, { passive: true, capture: true }); });
    if (more) more.addEventListener("click", function () { over = false; stay(); paint(); ask(); });
    if (q) { q.addEventListener("input", narrow); narrow(); }
    document.addEventListener("visibilitychange", function () { if (!document.hidden) ask(); });
    setInterval(ask, LIVE_POLL);
    setInterval(paint, 1000);
    ask();
  }

  // The "?" beside a heading: what the page is, said when asked for (and put away by a click
  // anywhere else, or by Esc). Without scripts the words stand under the heading.
  // Support: what is written on the other side appears without loading the page again.
  // data-chat = the address to ask (the id of the last message goes after it). What comes is
  // placed as text, never as HTML.
  var CHAT_POLL = 10000, CHAT_FOR = 30 * 60 * 1000;     // asks this often; left alone this long, it stops
  function chat(el) {
    var last = el.dataset.last || "0", used = Date.now(), busy = false;
    var states = document.querySelectorAll("[data-chatstate], .pc.al.on .st");      // beside the subject, and in the list
    function line(m) {
      var d = document.createElement("div"), s = document.createElement("small"), p = document.createElement("p");
      d.className = "cm" + (m.mine ? " mine" : "");
      s.textContent = m.who + " \u00b7 " + m.at;
      p.textContent = m.text;
      d.appendChild(s);
      d.appendChild(p);
      el.appendChild(d);
      last = String(m.id);
    }
    function ask() {
      if (busy || document.hidden || Date.now() - used > CHAT_FOR) return;
      busy = true;
      fetch(el.dataset.chat + last, { credentials: "same-origin", redirect: "error", headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          if (!j) return;
          var low = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
          j.said.forEach(line);
          if (j.said.length && low) el.scrollTop = el.scrollHeight;
          if (j.state) Array.prototype.forEach.call(states, function (x) { x.textContent = j.state.words; x.className = "st " + j.state.dot; });
        })
        .catch(function () { /* asked again next time */ })
        .then(function () { busy = false; });
    }
    ["pointerdown", "keydown", "focus"].forEach(function (n) { window.addEventListener(n, function () { used = Date.now(); }, { passive: true }); });
    document.addEventListener("visibilitychange", function () { if (!document.hidden) { used = Date.now(); ask(); } });
    el.scrollTop = el.scrollHeight;
    setInterval(ask, CHAT_POLL);
  }

  function shut(but) {
    Array.prototype.forEach.call(document.querySelectorAll(".pop.on"), function (p) {
      if (p === but) return;
      p.classList.remove("on");
      if (p.previousElementSibling) p.previousElementSibling.setAttribute("aria-expanded", "false");
    });
  }
  document.addEventListener("click", function (ev) {
    var t = ev.target && ev.target.closest ? ev.target : null;
    var b = t ? t.closest("button.info") : null, p = b ? b.nextElementSibling : null;
    if (t && t.closest(".pop")) return;
    shut(p);
    if (p && p.classList.contains("pop")) b.setAttribute("aria-expanded", p.classList.toggle("on") ? "true" : "false");
  });
  /* a detection opened by hand: its steps come up one after the other (app.css, .go) */
  document.addEventListener("click", function (ev) {
    var m = ev.target && ev.target.closest ? ev.target.closest("details.det > summary") : null;
    if (m) m.parentNode.classList.toggle("go", !m.parentNode.open);
  });
  /* Records received: every line of the page opened (or closed) at once */
  document.addEventListener("click", function (ev) {
    var b = ev.target && ev.target.closest ? ev.target.closest("button[data-openall]") : null;
    if (!b) return;
    var on = !b.classList.contains("on"), words = b.textContent;
    Array.prototype.forEach.call(document.querySelectorAll("#received > details"), function (d) { d.open = on; });
    b.classList.toggle("on", on);
    b.textContent = b.getAttribute("data-close");
    b.setAttribute("data-close", words);
  });
  document.addEventListener("keydown", function (ev) { if (ev.key === "Escape") shut(null); });

  document.addEventListener("DOMContentLoaded", function () {
    moved();
    Array.prototype.forEach.call(document.querySelectorAll("[data-pclist]"), pclist);
    Array.prototype.forEach.call(document.querySelectorAll("nav.tabs"), tabs);
    Array.prototype.forEach.call(document.querySelectorAll("[data-live]"), live);
    Array.prototype.forEach.call(document.querySelectorAll("[data-chat]"), chat);
    // a list on the left whose open line may be far down (Notices): bring it into view
    Array.prototype.forEach.call(document.querySelectorAll("[data-keep] .rows"), function (box) {
      var on = box.querySelector(".on");
      if (on && (on.offsetTop < box.scrollTop || on.offsetTop + on.offsetHeight > box.scrollTop + box.clientHeight)) on.scrollIntoView({ block: "center" });
    });
    // the language: choosing one from the list is enough, no button to press
    Array.prototype.forEach.call(document.querySelectorAll("select[data-lang]"), function (s) {
      s.addEventListener("change", function () { if (s.form) s.form.submit(); });
    });
    var btn = document.getElementById("theme");
    if (!btn) return;
    function label() { btn.textContent = isDark() ? W("Light mode") : W("Dark mode"); }
    btn.hidden = false;
    label();
    btn.addEventListener("click", function () {
      var next = isDark() ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem("sheepdog-theme", next); } catch (e) { /* not remembered */ }
      label();
    });
  });
})();
