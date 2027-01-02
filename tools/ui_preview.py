#!/usr/bin/env python3
"""Look at the page of the PC itself (ui/) in a browser, without building anything.

    python tools/ui_preview.py            ->  http://127.0.0.1:27614/
    python tools/ui_preview.py --port N

It hands out ui/index.html, app.css, lang.js, view.js and app.js as they are on disk (edit, reload,
done) with the same headers the tray sends (src/localui.c), so a script or a style the policy
would refuse is refused here too. The state comes from ui/samples/<name>.json, moved in time
so that the sample's "now" is the real now:

    http://127.0.0.1:27614/_            the samples, to choose one
    http://127.0.0.1:27614/_/attention  use that one, and go to the page

"実行中のアプリ" shows ui/sample-apps.json (nothing, in the samples "stopped" and "nocounts":
no monitoring process, or one too old to have the list).

The two buttons work on the sample: the test detection adds one two seconds later, the
diagnostic information is "sent" three seconds later (or not, in the sample "guard").

Nothing here touches sheepdog itself; it does not use port 27604 (the real page).
"""
import argparse
import copy
import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "ui"
FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
         "/view.js": ("view.js", "text/javascript"), "/app.js": ("app.js", "text/javascript"),
         "/lang.js": ("lang.js", "text/javascript"), "/favicon.ico": ("../src/sheepdog.ico", "image/x-icon")}
# the same as SD_UI_HEADERS in src/localui.c (tests/ui/headers.test.js keeps them the same)
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
}
STARTED = int(time.time())
TIMES = ("now", "server_ok", "notice_at", "rules_at", "check_at", "diag_at")

lock = threading.Lock()
current = {"name": "ok", "extra": [], "diag_at": 0, "diag_failed": 0, "asked": 0}


def samples():
    return sorted(p.stem for p in (UI / "samples").glob("*.json"))


def load(name):
    """The sample, with every time moved so that its "now" is the real now."""
    s = json.loads((UI / "samples" / (name + ".json")).read_text(encoding="utf-8"))
    by, fixed = int(time.time()) - s["now"], STARTED - s["now"]

    def mv(d, k, by=by):
        if d and d.get(k, 0) > 0:
            d[k] += by
    for k in TIMES:
        mv(s, k)
    mv(s.get("posture"), "at")
    # the detections stay where they were when the preview was started: the page knows a line by its
    # time, and one that moved on with every answer would close under the hand that opened it
    for r in s.get("recent") or []:
        for k in ("t", "got", "judged"):
            mv(r, k, fixed)
    lv = s.get("live")
    if lv:
        mv(lv, "started_at")
        mv(lv, "last_at")
        for f in lv.get("f") or []:
            mv(f, "t")
    s.pop("_about", None)
    return s


def state():
    with lock:
        s = load(current["name"])
        now = s["now"]
        s["recent"] = [r for r in copy.deepcopy(current["extra"]) if r["t"] <= now] + s["recent"]
        if current["diag_at"] and current["diag_at"] <= now:
            s["diag_at"], s["diag_failed"] = current["diag_at"], current["diag_failed"]
        s.setdefault("dealt_at", 0); s.setdefault("dealt_n", 0)
        if "lang" in current:        # (picked on this preview's page; not there before that, as from an older version)
            s["lang"] = current["lang"]
        if current.get("dealt_at") and current["dealt_at"] <= now:      # "all of it is dealt with" was pressed: the warning is down
            s["dealt_at"], s["dealt_n"], s["kind"] = current["dealt_at"], 3, "ok"
        if current.get("share_at") and current["share_at"] <= now:      # the choice arrived at the server
            s["share"], s["share_at"], s["share_bad"] = current["share"], current["share_at"], 0
        if current.get("use_at") and current["use_at"] <= now:          # what the PC is mainly used for (src/purpose.c)
            own, use = s.get("solo") or s.get("local") or not s.get("purpose_held"), current["use"]
            s["purpose_ask"], s["purpose_at"] = 0, current["use_at"]
            if use != "0":
                s["purpose" if own else "purpose_wish"] = use if own or use != s["purpose"] else ""
            s["purpose"] = s["purpose"] or "1"
        lv = s.get("live")
        if lv:                       # something keeps happening, so the page is seen to move
            n = int(time.time()) - current["since"]
            lv["seen"] += n * 3
            lv["g"][0] += n * 3
            lv["last_at"] = now - (now % 3)
            lv["f"].insert(0, {"t": now - (now % 3), "g": 0, "h": 0, "n": 1 + n % 5, "who": "notepad.exe", "what": "explorer.exe"})
        if lv:                       # the pictures of the log's lines: by name, among the running programs (src/localui.c)
            by_name = {}
            for a in json.loads((UI / "sample-apps.json").read_text(encoding="utf-8")).get("apps") or []:
                by_name.setdefault(a["p"].rsplit("\\", 1)[-1].lower(), set()).add(a["p"])
            for it in lv["f"]:
                places = by_name.get(str(it.get("who") or "").lower()) or ()
                if len(places) == 1 and current["name"] not in ("stopped", "nocounts"):
                    it["ic"] = icon_key(next(iter(places)))
                    icons[it["ic"]] = next(iter(places))
        for r in s["recent"]:        # the key of the program's picture, as the tray gives it
            if on_disk(r.get("image")):
                r["ic"] = icon_key(r["image"])
                icons[r["ic"]] = r["image"]
        # what the tray's signature would be: anything but the counts
        s["sig"] = "%s.%d.%d.%d.%d.%s.%d.%d" % (current["name"], len(s["recent"]), s["diag_at"], s["diag_failed"], s["dealt_at"], s.get("share", ""), s.get("share_at", 0), s.get("purpose_at", 0))
        return s


def net():
    """What /api/net answers: the sample list moved to now; no list where there is nobody to make one."""
    d = json.loads((UI / "sample-net.json").read_text(encoding="utf-8"))
    d.pop("_about", None)
    by = int(time.time()) - d["now"]
    for k in ("now", "at", "since"):
        if d.get(k, 0) > 0:
            d[k] += by
    for a in d["devs"]:
        for k in ("f", "l"):
            if a.get(k, 0) > 0:
                a[k] += by
    with lock:
        name = current["name"]
        # the devices this PC is not to talk with: what the buttons of the page put there, and one
        # of the contact's (the disk), to see an entry nobody at the PC can take off
        d["blocked"] = [dict(b, t=b["t"] + by) for b in NET_ORG] + [dict(b) for b in blocked]
        # the rule about unknown devices, as src/netpolicy.c would hold it
        d["pol"] = {"m": pol["m"], "w": pol["w"], "o": pol["m"], "r": 1, "a": [dict(a) for a in pol["a"]]}
        okay = {a["m"] for a in pol["a"]}
        for a in d["devs"]:
            if pol["m"] and a["c"] >> (pol["m"] - 1) & 1 and a["m"] not in okay:
                d["blocked"].append({"i": "%016x" % int(a["m"].replace(":", ""), 16), "m": a["m"], "n": "", "t": int(time.time()), "w": 3, "x": 0, "a": [a["i"]] if a["h"] else []})
    if name in ("stopped", "nocounts"):
        d.update({"state": 0, "at": 0, "since": 0, "gw": "", "devs": None, "blocked": None, "pol": None})
    return d


blocked = []    # what the page's "ブロックする" put on the list, as src/netblock.c would say it
pol = {"m": 0, "w": 0, "a": []}      # the rule about unknown devices, and the devices allowed
NET_ORG = [{"i": "c0ffee0000000019", "m": "00:a0:b0:33:33:33", "n": "NAS-BOX", "t": 1798290000, "w": 1, "x": 0, "a": ["192.168.200.19"]}]


def net_do(op, key):
    """What the monitoring process would say to "ブロックする" / "ブロックを解除する" (None = no such thing)."""
    devs = json.loads((UI / "sample-net.json").read_text(encoding="utf-8"))["devs"]
    if op == "policy":
        if key not in ("0", "1", "2", "3"):
            return None
        pol["m"] = int(key)
        return True, "netpolicy: rule " + key
    if op in ("allow", "unallow"):
        mac = ":".join(key[i:i + 2] for i in range(0, 12, 2))
        dev = next((a for a in devs if a["m"] == mac), None)
        if op == "allow":
            if not dev or dev.get("s") or dev.get("r"):
                return False, "netpolicy: not a device of this network"
            if not any(a["m"] == mac for a in pol["a"]):
                pol["a"].append({"m": mac, "n": dev.get("n") or dev.get("v") or "", "w": 0})
            return True, "netpolicy: allowed"
        if not any(a["m"] == mac for a in pol["a"]):
            return False, "netpolicy: not on the list"
        pol["a"][:] = [a for a in pol["a"] if a["m"] != mac]
        return True, "netpolicy: no longer allowed"
    if op == "block":
        mac = ":".join(key[i:i + 2] for i in range(0, 12, 2))
        dev = next((a for a in devs if a["m"] == mac), None)
        if len(key) != 12:
            return None
        if not dev:
            return False, "netblock: not a device of this network"
        if dev.get("s"):
            return False, "netblock: this PC itself"
        if dev.get("r"):
            return False, "netblock: the way out of the network"
        ident = "%016x" % (int(key, 16) * 2654435761 % 2 ** 64)
        if any(b["i"] == ident for b in blocked):
            return False, "netblock: already on the list"
        here = bool(dev.get("h"))
        blocked.append({"i": ident, "m": mac, "n": dev.get("n") or dev.get("v") or "", "t": int(time.time()), "w": 0, "x": 0, "a": [dev["i"]] if here else []})
        return True, "netblock: on %s addrs=%d" % (ident, 1 if here else 0)
    if len(key) != 16:
        return None
    if any(b["i"] == key for b in NET_ORG):
        return False, "netblock: the contact's entry"
    if not any(b["i"] == key for b in blocked):
        return False, "netblock: not on the list"
    blocked[:] = [b for b in blocked if b["i"] != key]
    return True, "netblock: off " + key


def icon_key(path):
    """The key src/localui.c gives a file (FNV-1a over its place, capitals folded)."""
    h = 1469598103934665603
    for c in path.encode("utf-8"):
        if 65 <= c <= 90:
            c += 32
        h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % (h or 1)


def on_disk(path):
    return bool(re.match(r"[A-Za-z]:\\", path or ""))


icons = {}      # key -> path, of the files the samples named
mine = {"stops": [], "kept": []}      # what the person asked for in this preview (src/ask.c answers "list" with it)


def fixed(path):
    """What src/localui.c marks "x": a part of Windows, sheepdog itself, the page's own browser."""
    p = path.lower()
    return p.startswith("c:\\windows\\") or p.startswith("c:\\program files\\sheepdog\\") or p.endswith("\\msedge.exe")


def do(op, key):
    """What the monitoring process would say to a button of the page (None = no such thing)."""
    now = int(time.time())
    if op in ("block", "unblock", "allow", "unallow", "policy"):
        return net_do(op, key)
    if op in ("stop", "keep"):
        path = icons.get(key)
        if not path:
            return None
        if fixed(path):
            return False, "stops: part of Windows" if op == "stop" else "vault: part of Windows"
        if op == "stop":
            if not any(s["i"] == key for s in mine["stops"]):
                mine["stops"].append({"i": key, "p": path, "a": now, "n": 0, "l": 0})
            return True, "stops: on %s stopped=1" % key
        if "\\program files" in path.lower():
            return False, "vault: no such file, or not yours to move"
        mine["kept"].append({"i": key, "p": path, "a": now, "z": 254464, "m": 1})
        return True, "vault: put %s %s 254464 stopped=1" % (key, "ab" * 32)
    for name, word in (("unstop", "stops: off "), ("back", "vault: back ")):
        if op == name:
            box = mine["stops" if op == "unstop" else "kept"]
            if not any(s["i"] == key for s in box):
                return False, "stops: not on the list" if op == "unstop" else "vault: not in the vault"
            box[:] = [s for s in box if s["i"] != key]
            return True, word + key
    return None


def sample_icon(key):
    """A stand-in for a file's picture: a plain 32x32 .ico in a colour of its own. None for a file
    in Downloads, to see a row without a picture."""
    import struct
    path = icons.get(key)
    if not path or "\\Downloads\\" in path:
        return None
    n = int(key, 16)
    r, g, b = 60 + (n & 127), 60 + (n >> 8 & 127), 60 + (n >> 16 & 127)
    px = bytearray()
    for y in range(32):
        for x in range(32):
            edge = x < 3 or y < 3 or x > 28 or y > 28
            inner = 9 <= x <= 22 and 9 <= y <= 22
            px += bytes((0, 0, 0, 0) if edge else (255, 255, 255, 255) if inner else (b, g, r, 255))
    dib = struct.pack("<IiiHHIIiiII", 40, 32, 64, 1, 32, 0, 0, 0, 0, 0, 0) + bytes(px) + bytes(4 * 32)
    return struct.pack("<HHHBBBBHHII", 0, 1, 1, 32, 32, 0, 0, 1, 32, len(dib), 22) + dib


# Which program started which (src/apps.c): shown on a few programs added to the sample here -
# the sample file itself has only what every row has.
CLAUDE = "C:\\Users\\tanaka\\AppData\\Local\\AnthropicClaude\\app-1.2.0\\claude.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
BASH = "C:\\Program Files\\Git\\usr\\bin\\bash.exe"
AWK = "C:\\Program Files\\Git\\usr\\bin\\awk.exe"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
PDF = "C:\\Users\\tanaka\\Downloads\\pdf-tool-setup.exe"
STARTED_BY = {CMD: [CLAUDE], BASH: [CLAUDE], AWK: [BASH, CMD, CLAUDE], PDF: [CHROME],
              "C:\\Users\\tanaka\\AppData\\Local\\Temp\\is-9KQ2A.tmp\\updater.tmp": [PDF]}


def started_rows(now):
    def row(p, n, o, s, k, c):
        return {"s": s, "k": k, "c": c, "t": now - 5400, "f": now - 30 * 86400, "b": 1, "p": p, "n": n, "o": o}
    return [row(CLAUDE, "Claude", "Anthropic, PBC", 2, 0, 6), row(CMD, "Windows コマンド プロセッサ", "Microsoft Windows", 2, 2, 2),
            row(BASH, "", "", 1, 0, 1), row(AWK, "", "", 1, 0, 1)]


def apps():
    """What /api/apps answers: the sample list moved to now; no list where there is nobody to make one."""
    d = json.loads((UI / "sample-apps.json").read_text(encoding="utf-8"))
    d.pop("_about", None)
    d["apps"] += started_rows(d["now"])
    by = int(time.time()) - d["now"]
    for k in ("now", "at", "since"):
        if d.get(k, 0) > 0:
            d[k] += by
    for a in d["apps"]:
        for k in ("t", "f"):
            if a.get(k, 0) > 0:
                a[k] += by
        if on_disk(a.get("p")):
            a["i"] = icon_key(a["p"])
            icons[a["i"]] = a["p"]
            if fixed(a["p"]):
                a["x"] = 1
    gone = {k["p"].lower() for k in mine["kept"]}
    d["apps"] = [a for a in d["apps"] if a.get("p", "").lower() not in gone]
    key = {a["p"]: a["i"] for a in d["apps"] if a.get("i")}
    for a in d["apps"]:
        y = [key[q] for q in STARTED_BY.get(a.get("p"), []) if q in key]
        if y:
            a["y"] = y
    for s in mine["stops"]:
        for a in d["apps"]:
            if a.get("p", "").lower() == s["p"].lower():
                a["c"] = 0
    # one entry of the organisation's contact (made from the console): shown, with nothing to press
    org = [{"i": "0f0e0d0c0b0a0908", "p": a["p"], "a": d["now"] - 2 * 86400, "n": 3, "l": d["now"] - 5400}
           for a in d["apps"][:40] if a.get("s") == 1 and not a.get("x")][:1]
    d["mine"] = {"last": 0, "last_name": "", "org": org, "stops": mine["stops"], "kept": mine["kept"]}
    # the pictures of what is not to start, as the tray tells them (src/localui.c, mine_pics)
    d["mpics"] = {s["i"]: icon_key(s["p"]) for s in org + mine["stops"]}
    for s in org + mine["stops"]:
        icons[d["mpics"][s["i"]]] = s["p"]
    with lock:
        name = current["name"]
    if name in ("stopped", "nocounts"):
        d.update(at=0, since=0, hidden=0, cut=0, apps=None, mine=None)
    return d


class H(BaseHTTPRequestHandler):
    server_version = "sheepdog-ui-preview"

    def log_message(self, *a):
        pass

    def out(self, code, ctype, body):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in FILES:
            name, ctype = FILES[p]
            return self.out(200, ctype, (UI / name).read_bytes())
        if p == "/api/state":
            return self.out(200, "application/json", json.dumps(state(), ensure_ascii=False))
        if p == "/api/live":
            s = state()
            return self.out(200, "application/json", json.dumps(
                {"sig": s["sig"], "now": s["now"], "server_ok": s["server_ok"], "live": s["live"]}, ensure_ascii=False))
        if p == "/api/net":
            return self.out(200, "application/json", json.dumps(net(), ensure_ascii=False))
        m = re.fullmatch(r"/api/icon/([0-9a-f]{16})", self.path)
        if m:
            ico = sample_icon(m.group(1))
            if not ico:
                return self.out(404, "text/plain", "not found")
            self.send_response(200)
            self.send_header("Content-Type", "image/x-icon")
            self.send_header("Content-Length", str(len(ico)))
            for k, v in HEADERS.items():
                self.send_header(k, "private, max-age=600" if k == "Cache-Control" else v)
            self.end_headers()
            self.wfile.write(ico)
            return
        if p == "/api/apps":
            return self.out(200, "application/json", json.dumps(apps(), ensure_ascii=False))
        if p == "/_":
            rows = []
            for n in samples():
                about = json.loads((UI / "samples" / (n + ".json")).read_text(encoding="utf-8")).get("_about", "")
                mark = " (いま)" if n == current["name"] else ""
                rows.append("<li><a href='/_/%s'>%s</a>%s - %s</li>" % (n, n, mark, html.escape(about)))
            return self.out(200, "text/html", "<!doctype html><meta charset=utf-8><title>samples</title><ul>%s</ul>" % "".join(rows))
        m = re.fullmatch(r"/_/([a-z_]+)", p)
        if m and m.group(1) in samples():
            with lock:
                current.update(name=m.group(1), extra=[], diag_at=0, diag_failed=0, dealt_at=0, share_at=0, use_at=0, since=int(time.time()))
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.out(404, "text/plain", "not found")

    def do_POST(self):
        now = int(time.time())
        m = re.fullmatch(r"/api/lang/(en|ja|ko|auto)", self.path)
        if m:           # the icon keeps the person's choice, and gives it back with the state
            with lock:
                current["lang"] = "" if m.group(1) == "auto" else m.group(1)
            return self.out(200, "application/json", '{"ok":true}')
        m = re.fullmatch(r"/api/do/([a-z]+)/([0-9a-f]{1,32})", self.path)
        if m:
            with lock:
                if m.group(1) == "share" and m.group(2) in ("0", "1") and load(current["name"]).get("solo"):     # src/share.c
                    current["share"], current["share_at"] = m.group(2), now + 2
                    r = (True, "share: asked")
                elif m.group(1) == "purpose" and m.group(2) in ("0", "1", "2", "3"):
                    current["use"], current["use_at"] = m.group(2), now + 1
                    r = (True, "purpose: asked")
                else:
                    r = do(m.group(1), m.group(2))
            if r is None:
                return self.out(404, "text/plain", "not found")
            return self.out(200, "application/json", json.dumps({"ok": r[0], "say": r[1]}))
        with lock:
            stopped = load(current["name"])["kind"] == "stopped"
            if self.path == "/t" and not stopped:
                current["extra"].insert(0, {
                    "t": now + 2, "act": 0, "test": 1, "level": "low", "id": "sheepdog_test_detection", "cat": "process_creation",
                    "ja": "テスト検知です (見守りの動作確認)", "title": "sheepdog test detection",
                    "image": "C:\\Windows\\System32\\cmd.exe", "parent": "C:\\Program Files\\sheepdog\\sheepdogw.exe", "target": ""})
            elif self.path == "/r" and load(current["name"])["kind"] == "not_enrolled":
                pass        # the tray opens the setup window here; the preview only answers
            elif self.path == "/a" and load(current["name"]).get("solo") and load(current["name"])["kind"] == "attention":
                current["dealt_at"] = now + 3       # the answer comes a moment later, as from the server
            elif self.path == "/d" and not stopped:
                current["diag_at"], current["diag_failed"] = now + 3, int(current["name"] == "guard")
            else:
                return self.out(409 if stopped else 404, "text/plain", "not now")
        self.out(200, "application/json", '{"t":%d}' % now)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=27614)
    ap.add_argument("--sample", default="ok", choices=samples())
    a = ap.parse_args()
    current.update(name=a.sample, since=int(time.time()))
    print("http://127.0.0.1:%d/   (samples: http://127.0.0.1:%d/_ )" % (a.port, a.port), flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()


if __name__ == "__main__":
    main()
