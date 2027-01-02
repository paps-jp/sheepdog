"""What a PC shows on its own page (the agent's src/localui.c: the log of what it checks, what
Windows itself does to protect the PC, the devices on its network), as the PC sends it when
somebody has that PC's page open at the console: cleaned for storing, and worded for the page.

Nothing of this is collected by itself. A PC sends it only as the answer to a "view state" or
"view net" command, and those are queued only by a page that is open (routes/pcview.py). The
words here say the same as the PC's own page (ui/view.js), for the person who looks after the
PCs instead of the person who sits at one: keep the two in step.
"""
import datetime as dt
import json
import re
from typing import Optional

from .i18n import N, Words, sentences, tr
from .plain import to_local, when

MIN_VERSION = (1, 0, 2, 12)      # the first agent that answers "view"
KINDS = ("state", "net")
EVERY = {"state": 15, "net": 60}             # seconds between two questions while a page is open
MAX_STORED = 600_000
GROUPS = (N("App starts"), N("Access to other apps"), N("Windows settings changes"),
          N("Files created or renamed"), N("Drivers and components loaded"), N("Network activity"), N("Other"))
POSTURE_KEYS = ("av", "fw", "wu", "reboot", "enc", "rdp", "smb1", "uac", "autologon", "wdigest")
_T = 99999999999
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_VER = re.compile(r"^[0-9.]{1,31}$")
_PAGE = re.compile(r"^https?://([0-9.]+)(:\d{1,5})?(/[!-~]*)?$")
_ENTRY = re.compile(r"^[0-9a-f]{16}$")
_ADDR = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]{2,39})$")


def version_of(text: str) -> tuple:
    try:
        return tuple(int(p) for p in (text or "").strip().split(".")[:4])
    except ValueError:
        return ()


def can(agent) -> bool:
    """Does this PC's sheepdog answer "view"? (An older one would say "unknown kind".)"""
    return version_of(agent.version) >= MIN_VERSION


def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch if ch.isprintable() else " " for ch in value).strip()[:limit]


def _int(value, top: int = _T, low: int = 0, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= top:
        return default
    return value


def _ints(value, n: int, top: int) -> list[int]:
    return [_int(v, top) for v in value[:n]] if isinstance(value, list) else []


# ---------------------------------------------------------------- cleaning

def clean_state(events) -> Optional[dict]:
    """The one object a "view state" answer carries, with nothing in it that was not asked for."""
    o = events[0] if isinstance(events, list) and events and isinstance(events[0], dict) else None
    if o is None:
        return None
    kind = o.get("kind") if o.get("kind") in ("ok", "attention", "isolated", "not_enrolled", "stopped") else "stopped"
    out = {
        "now": _int(o.get("now")), "v": _text(o.get("v"), 24), "kind": kind,
        "sensor": o.get("sensor") if o.get("sensor") in ("kernel", "sysmon", "none") else "",
        "rules_ver": o.get("rules_ver") if isinstance(o.get("rules_ver"), str) and _VER.match(o["rules_ver"]) else "",
        "drv_ver": _text(o.get("drv_ver"), 32), "drv_dropped": _int(o.get("drv_dropped"), 10 ** 15, -1, -1),
        "check_at": _int(o.get("check_at")), "check_bad": bool(o.get("check_bad")),
        "check_stale": _int((o.get("limits") or {}).get("check_stale") if isinstance(o.get("limits"), dict) else 0, 86400) or 300,
        "server_ok": _int(o.get("server_ok")), "posture": None, "live": None, "stopped": [],
    }
    # the programs sheepdog ended by itself (not what the person at the PC stopped for themselves: the PC does not send those)
    for it in o.get("stopped") if isinstance(o.get("stopped"), list) else []:
        if isinstance(it, dict) and it.get("id") == "user_stop":     # a person's own choice stays on the PC, whatever a PC sends
            continue
        if isinstance(it, dict) and len(out["stopped"]) < 100:
            out["stopped"].append({"t": _int(it.get("t")), "act": _int(it.get("act"), 4, 1, 2), "id": _text(it.get("id"), 120),
                                   "ja": _text(it.get("ja"), 200), "title": _text(it.get("title"), 200), "image": _text(it.get("image"), 300)})
    p = o.get("posture")
    if isinstance(p, dict):
        on = p.get("on") if isinstance(p.get("on"), dict) else {}
        out["posture"] = {"at": _int(p.get("at")), "av": _int(p.get("av"), 1, -1, -1), "fw": _int(p.get("fw"), 1, -1, -1),
                          "wu_days": _int(p.get("wu_days"), 99999, -1, -1), "enc": _int(p.get("enc"), 2, -1, -1),
                          "on": {k: bool(on.get(k)) for k in POSTURE_KEYS}}
    lv = o.get("live")
    if isinstance(lv, dict):
        feed = []
        for it in lv.get("f") if isinstance(lv.get("f"), list) else []:
            if not isinstance(it, dict) or len(feed) >= 100:
                continue
            feed.append({"t": _int(it.get("t")), "g": _int(it.get("g"), 6, 0, 6), "h": bool(it.get("h")),
                         "n": _int(it.get("n"), 4000000000) or 1, "who": _text(it.get("who"), 80), "what": _text(it.get("what"), 80)})
        out["live"] = {"seen": _int(lv.get("seen"), 10 ** 18), "rules": _int(lv.get("rules"), 100000),
                       "started_at": _int(lv.get("started_at")), "last_at": _int(lv.get("last_at")),
                       "g": _ints(lv.get("g"), 7, 10 ** 18), "m": _ints(lv.get("m"), 60, 4000000000), "f": feed}
    return out


def clean_net(events) -> Optional[dict]:
    o = events[0] if isinstance(events, list) and events and isinstance(events[0], dict) else None
    if o is None:
        return None
    gw = o.get("gw") if isinstance(o.get("gw"), str) and _IP.match(o["gw"]) else ""
    out = {"now": _int(o.get("now")), "new_days": _int(o.get("new_days"), 60, 1, 7), "state": _int(o.get("state"), 3),
           "at": _int(o.get("at")), "since": _int(o.get("since")), "learn": _int(o.get("learn"), 86400 * 30), "gw": gw, "devs": None}
    if isinstance(o.get("devs"), list):
        devs, seen = [], set()
        for d in o["devs"]:
            if not isinstance(d, dict) or len(devs) >= 256:
                continue
            ip, mac = d.get("i"), d.get("m")
            if not isinstance(ip, str) or not _IP.match(ip) or not isinstance(mac, str) or not _MAC.match(mac) or mac in seen:
                continue
            seen.add(mac)
            url = d.get("u") if isinstance(d.get("u"), str) and len(d["u"]) <= 127 else ""
            m = _PAGE.match(url)
            devs.append({"i": ip, "m": mac, "f": _int(d.get("f")), "l": _int(d.get("l")),
                         "r": bool(d.get("r")), "s": bool(d.get("s")), "b": bool(d.get("b")), "h": bool(d.get("h")), "p": bool(d.get("p")),
                         "c": _int(d.get("c"), 7),       # which rules about unknown devices would block it (netpolicy.py)
                         "n": _text(d.get("n"), 100), "v": _text(d.get("v"), 100), "k": _text(d.get("k"), 60), "o": _text(d.get("o"), 100),
                         # the device's own page: nothing but a web address on that device's own IP address
                         "u": url if m and m.group(1) == ip and not re.search(r"[\"'<>\\`{}|^]", url) else ""})
        out["devs"] = devs
    # the contact's devices the PC is not to talk with (src/netblock.c), as the PC says it has
    # them: absent = an older sheepdog, which blocks none. What a person of the PC blocked is
    # not sent, and is not kept if it comes
    out["blocked"] = out["auto"] = out["pol"] = None
    if isinstance(o.get("blocked"), list):
        blocked, auto, seen = [], [], set()
        for b in o["blocked"]:
            if not isinstance(b, dict) or len(blocked) + len(auto) >= 164:       # SD_NB_MAX
                continue
            ident, mac = b.get("i"), b.get("m")
            if not isinstance(ident, str) or not _ENTRY.match(ident) or not isinstance(mac, str) or not _MAC.match(mac) or ident in seen or b.get("w") not in (1, 3):
                continue
            seen.add(ident)
            addrs = [a for a in b.get("a", []) if isinstance(a, str) and _ADDR.match(a)][:6] if isinstance(b.get("a"), list) else []
            # 3 = the contact's rule about unknown devices blocked it, nobody did by hand
            (blocked if b["w"] == 1 else auto).append({"i": ident, "m": mac, "n": _text(b.get("n"), 100), "t": _int(b.get("t")), "x": bool(b.get("x")), "a": addrs})
        out["blocked"], out["auto"] = blocked, auto
    # the contact's rule as the PC holds it, and the allowed devices (absent = an older sheepdog).
    # What the people at the PC chose is not sent
    p = o.get("pol") if isinstance(o.get("pol"), dict) else None
    if p is not None:
        allowed, seen = [], set()
        for a in p.get("a") if isinstance(p.get("a"), list) else []:
            mac = a.get("m") if isinstance(a, dict) else None
            if not isinstance(mac, str) or not _MAC.match(mac) or mac in seen or len(allowed) >= 300:
                continue
            seen.add(mac)
            allowed.append({"m": mac, "n": _text(a.get("n"), 100), "w": _int(a.get("w"), 1)})
        out["pol"] = {"m": _int(p.get("m"), 3), "w": _int(p.get("w"), 1), "r": _int(p.get("r"), 1), "a": allowed}
    return out


def clean(kind: str, events) -> Optional[dict]:
    return clean_state(events) if kind == "state" else clean_net(events) if kind == "net" else None


def dumps(data: dict) -> str:
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    if len(text) > MAX_STORED:                  # never in practice: 100 lines of the log, 256 devices
        data = dict(data)
        if isinstance(data.get("live"), dict):
            data["live"] = dict(data["live"], f=[])
        if isinstance(data.get("devs"), list):
            data["devs"] = data["devs"][:60]
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return text


def loads(text: str) -> Optional[dict]:
    try:
        d = json.loads(text or "")
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


# ---------------------------------------------------------------- words

def _at(unix: int) -> Optional[dt.datetime]:
    if not 0 < unix <= 32503680000:
        return None
    return dt.datetime.fromtimestamp(unix, dt.timezone.utc).replace(tzinfo=None)


def _clock(unix: int) -> str:
    t = _at(unix)
    if t is None:
        return "-"
    lt = to_local(t)
    return f"{lt.hour}:{lt.minute:02d}:{lt.second:02d}"


def _age(a: int) -> str:
    if a < 0:
        return tr("Not yet")
    if a < 3:
        return tr("just now")
    if a < 120:
        return tr("{a} sec ago", a=a)
    return tr("{a} min ago", a=a // 60)


def _comma(n: int) -> str:
    return f"{max(0, n):,}"


def _sentence(it: dict) -> str:
    who, w = it["who"] or tr("An app with no known name"), it["what"]
    g = it["g"]
    if g == 0:
        s = tr("{who} started (from {w})", who=who, w=w) if w else tr("{who} started", who=who)
    elif g == 1:
        s = tr("{who} accessed {what}", who=who, what=w or tr("another app"))
    elif g == 2:
        s = tr("{who} changed a Windows setting", who=who)
    elif g == 3:
        s = tr("{who} created or renamed a file", who=who)
    elif g == 4:
        s = tr("{who} loaded {w}", who=who, w=w) if w else tr("Driver {who} was loaded", who=who)
    elif g == 5:
        s = tr("{who} used the network", who=who)
    else:
        s = tr("Other activity by {who}", who=who)
    return f"{s} ×{it['n']}" if it["n"] > 1 else s


def live(state: Optional[dict]) -> Optional[dict]:
    """The counts and the log, as the page shows them. None = the PC is not counting (or never said)."""
    lv = state.get("live") if state and state.get("kind") != "stopped" else None
    if not lv:
        return None
    now, m = state["now"], lv["m"]
    top = max(m + [1])
    k = len(m)
    started = _at(lv["started_at"])
    return {
        "age": _age(max(0, now - lv["last_at"]) if lv["last_at"] > 0 else -1), "seen": _comma(lv["seen"]),
        "rules": lv["rules"], "started": started,
        # one bar a minute, oldest on the left: a minute with anything in it stays visible
        "bars": [{"pct": max(6, v * 100 // top) if v else 2,
                  "title": (tr("{i} min ago: {n}", i=k - 1 - i, n=_comma(v)) if k - 1 - i else tr("Last minute: {n}", n=_comma(v)))} for i, v in enumerate(m)],
        "groups": [{"label": tr(GROUPS[i] if i < len(GROUPS) else GROUPS[-1]), "n": _comma(v)} for i, v in enumerate(lv["g"]) if v > 0],
        "feed": [{"t": _clock(it["t"]), "s": _sentence(it), "g": it["g"], "hit": it["h"]} for it in lv["f"]],
    }


def stopped(state: Optional[dict], now: dt.datetime) -> Optional[list[dict]]:
    """The programs sheepdog ended by itself on that PC, newest first. None = the PC never said."""
    if not state:
        return None
    out = []
    for it in state.get("stopped") or []:
        at = _at(it["t"])
        out.append({"when": when(at, now, False) if at else "", "what": it["ja"] or it["title"] or it["id"],
                    "prog": it["image"].replace("/", "\\").rsplit("\\", 1)[-1], "image": it["image"],
                    "res": {1: tr("App stopped"), 3: tr("Script stopped before it ran"), 4: tr("Only the script stopped")}.get(it["act"], tr("Could not be stopped")),
                    "ok": it["act"] != 2})
    return out


def _mark(v: int) -> str:
    """'y' = fine, 'n' = deserves a look, 'q' = not known"""
    return "y" if v > 0 else "n" if v == 0 else "q"


def guard(state: Optional[dict], now: dt.datetime) -> Optional[dict]:
    """What Windows itself does to protect the PC, and the settings that make it easy to attack."""
    p = state.get("posture") if state and state.get("kind") != "stopped" else None
    if not p:
        return None
    on = p["on"]
    win = [
        {"ic": "shield", "state": _mark(p["av"]), "name": tr("Antivirus"),
         "text": tr("On.") if p["av"] > 0 else tr("It is stopped, or its definitions (what it uses to tell things apart) are out of date.") if p["av"] == 0 else tr("Could not be checked.")},
        {"ic": "wall", "state": _mark(p["fw"]), "name": tr("Firewall"),
         "text": tr("On. It stops unwanted connections from outside.") if p["fw"] > 0
         else tr("Off. Connections from outside reach the PC as they are.") if p["fw"] == 0 else tr("Could not be checked.")},
    ]
    d = p["wu_days"]
    if d < 0:
        t = tr("The date of the last update could not be checked.")
    elif d == 0:
        t = tr("An update was installed today.")
    elif not on["wu"]:
        t = tr("An update was installed {d} days ago.", d=d)
    else:
        t = tr("No update has been installed for {d} days. Have the person check for updates under “Windows Update” in that PC's Settings.", d=d)
    if on["reboot"]:
        t += tr(" An update is waiting for a restart. Have the PC restarted at a convenient point in the work.")
    win.append({"ic": "update", "name": tr("Windows updates"), "text": t,
                "state": ("n" if on["reboot"] else "q") if d < 0 else "n" if (on["wu"] or on["reboot"]) else "y"})
    enc = p["enc"]
    win.append({"ic": "guard", "state": "y" if enc == 1 else "q" if enc < 0 else "n", "name": tr("Disk encryption"),
                "text": tr("On. Even if the PC is lost, the files on it cannot be read.") if enc == 1
                else tr("Off. If the PC is lost or stolen, the files on it may be read. Consider turning it on for a PC that is carried around.") if enc == 0
                else tr("It is encrypted, but protection is stopped right now (being prepared, or paused).") if enc == 2
                else tr("Could not be checked (this edition of Windows may not have the feature).")})
    risky = []
    if on["wdigest"]:
        risky.append({"name": tr("Windows is set to keep the sign-in password in memory as it is"),
                      "text": tr("This is normally off, and someone who has broken in may turn it on to steal passwords. If you do not recognize it, look into it at once.")})
    if on["uac"]:
        risky.append({"name": tr("The \"Do you want to allow this app to make changes?\" prompt is turned off"),
                      "text": tr("Apps can change the whole PC without asking. Turn it back on.")})
    if on["rdp"]:
        risky.append({"name": tr("This PC can be operated from somewhere else (Remote Desktop)"),
                      "text": tr("It is a way in from outside. If it is not used, turn it off under “Settings” → “System” → “Remote Desktop” on that PC.")})
    if on["smb1"]:
        risky.append({"name": tr("An old way of sharing files (SMB 1.0) is turned on"),
                      "text": tr("This way of sharing was used in attacks that did great damage in the past. Turn it off unless an old multifunction printer or NAS uses it.")})
    if on["autologon"]:
        risky.append({"name": tr("This PC signs in automatically, without a password"),
                      "text": tr("The password is stored on the PC, and anyone can use it just by turning it on.")})
    return {"win": win, "risky": risky, "count": sum(1 for k in POSTURE_KEYS if on[k]), "at": when(_at(p["at"]), now) if _at(p["at"]) else ""}


def health(state: Optional[dict], now: dt.datetime) -> list[tuple[str, str]]:
    """The rows of 「くわしい情報」 that only the PC can say: how its own watching is doing."""
    if not state or state.get("kind") == "stopped" or state.get("sensor") != "kernel":
        return []
    rows = []
    if state["drv_ver"]:
        rows.append((tr("Version of the driver"), state["drv_ver"]))
    at = _at(state["check_at"])
    if at is None:
        t = tr("Not done yet. It starts a little while after startup.")
    elif state["check_bad"]:
        t = tr("The check of {when} found that part of the monitoring is not working.", when=when(at, now))
    elif state["now"] - state["check_at"] > state["check_stale"]:
        t = tr("The check has stopped (last: {when}).", when=when(at, now))
    else:
        t = tr("No problems.")
    rows.append((tr("Self-check"), sentences(t, tr("(every minute, sheepdog runs a harmless app itself and checks that the driver reports it)"))))
    if state["drv_dropped"] >= 0:
        rows.append((tr("Missed"), tr("None.") if state["drv_dropped"] == 0
                     else tr("{state} (since the PC started). That many could not be checked because too much happened at once.", state=state['drv_dropped'])))
    return rows


# What kind of device, in Windows' words ("Cameras", "Storage.Network": the part before the dot
# counts) -> the word shown. A kind not in the list is shown as no kind.
NET_KINDS = Words({
    "Cameras": N("Camera"), "Storage": N("Network disk (NAS)"), "MediaDevices": N("Media device (recorder, music, NAS and so on)"),
    "NetworkInfrastructure": N("Router or network device"), "Printers": N("Printer"), "MFP": N("Multifunction printer"), "Scanners": N("Scanner"),
    "FAX": "FAX", "Computers": N("PC"), "Displays": N("TV or display"), "Phones": N("Phone or smartphone"), "Gaming": N("Game console"),
    "HomeAutomation": N("Home appliance or smart home device"), "HomeSecurity": N("Security device"), "Input": N("Input device"),
})


def net(data: Optional[dict], now: dt.datetime) -> dict:
    """The devices on the PC's network: what is there now, what is new, what has gone."""
    out = {"none": "", "head": "", "at": "", "stale": False, "notes": [], "days": 7, "here": [], "fresh": [], "gone": [], "gw": ""}
    if not data or data.get("devs") is None:
        out["none"] = tr("Not available right now. Monitoring of that PC has stopped or has not started yet.")
        return out
    st, pc_now, days = data["state"], data["now"], data["new_days"]
    out["days"] = days
    if st == 3:
        out["none"] = (tr("Windows treats the network this PC is on now as a “Public network” (somewhere away from the office, for instance), so other devices are not looked at. On an office or home network, switch to “Private network” under “Network & internet” in that PC's Settings and they will be."))
        return out
    if st == 2:
        out["none"] = tr("This PC is not on a network that can be looked at right now.")
        return out
    if st != 1:
        out["none"] = tr("Not looked at yet. The list appears about a minute after monitoring starts.")
        return out
    rows = []
    for x in data["devs"]:
        kind = NET_KINDS.get(x["k"].split(".")[0], "")
        fresh = not x["b"] and not x["s"] and x["f"] > 0 and pc_now - x["f"] < days * 86400
        name, vendor = x["n"], x["v"]
        first, last = _at(x["f"]), _at(x["l"])
        rows.append({
            "mac": x["m"], "ip": x["i"], "name": name or vendor or tr("A device with no known name"), "sub": vendor if name and vendor else "",
            "kind": kind, "model": x["o"], "page": x["u"] if x["h"] else "",
            "vendor": vendor or (tr("Unknown (the device uses a number it chose itself; this is common on smartphones)") if x["p"] else tr("Unknown")),
            "here": x["h"], "fresh": fresh, "self": x["s"], "router": x["r"],
            "first": tr("Already known device") if x["b"] else when(first, now, False) if first else "",
            "last": "" if x["h"] or not last else when(last, now, False),
            "order": 0 if x["r"] else 1 if x["s"] else 2, "ipn": tuple(int(p) for p in x["i"].split(".")), "f": x["f"],
        })
    by_ip = lambda r: (r["order"], r["ipn"])                                    # noqa: E731
    out["here"] = sorted((r for r in rows if r["here"]), key=lambda r: (not r["fresh"],) + by_ip(r))
    out["fresh"] = sorted((r for r in rows if r["fresh"]), key=lambda r: (-r["f"],) + by_ip(r))
    out["gone"] = sorted((r for r in rows if not r["here"]), key=by_ip)
    a = max(0, pc_now - data["at"]) if data["at"] > 0 else -1
    out["stale"] = a < 0 or a > 1800
    out["head"] = tr("{len} devices are on the same network as this PC now.", len=len(out['here']))
    out["at"] = tr("The network has not been looked at for a while. What is shown is from the last time.") if out["stale"] else tr("The PC last looked {age}.", age=_age(a))
    if data["learn"] > 0:
        out["notes"].append(tr("Learning this network ({max} more minutes). Devices found in this time are treated as already known.", max=max(1, -(-data['learn'] // 60))))
    else:
        out["notes"].append(tr("When a device seen for the first time connects, it is recorded in “Detection history” and shown as a notice."))
    out["notes"].append(tr("The network is looked at every few minutes. Devices that are turned off or set not to answer do not appear."))
    out["gw"] = data["gw"]
    return out
