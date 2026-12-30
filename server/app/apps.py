"""Which programs run on a PC (the agent's src/apps.c), and the ones the organisation's contact
does not let start there (src/stops.c): the list a PC sends when asked, cleaned for storing,
and worded for the page.

The list is not collected by itself: a PC sends it only as the answer to an "apps list" command,
and what a person at the PC stopped for themselves is not in it. The PC decides what can be
stopped (never a part of Windows, never sheepdog, never the browser its own page is shown in);
the page only shows the button where the PC said it can. The PC's phrases ("apps: ...",
"stops: ...") are written in src/upload.c and src/stops.c: keep the two in step.
"""
import datetime as dt
import hashlib
import json
import ntpath
import re
from dataclasses import dataclass, field
from typing import Optional

from .i18n import tr
from . import icons, vault

MAX_ROWS = 600
MAX_STOPS = 200
MAX_STORED = 900_000
NEW_DAYS = 7                 # "first seen" is worth a mark for this long (the agent's SD_APP_NEW_DAYS)
MAX_BY = 3                   # programs named as having started one (the agent's SD_APP_BY)
PATH_MAX = 240               # the command's text is "stop " + the place, in a column of 255
_ID = re.compile(r"^[0-9a-f]{16}$")
_PLACE = re.compile(r"^[A-Za-z]:\\.+")
_ON = re.compile(r"^stops: on ([0-9a-f]{16}) stopped=(\d{1,5})$")
_OFF = re.compile(r"^stops: off ([0-9a-f]{16})$")


def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in value)[:limit]


def _int(value, top: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= top else 0


def key_of(path: str) -> str:
    """What the page calls a program in its forms: made from its place, capitals folded."""
    return hashlib.sha256(path.lower().encode("utf-8", "replace")).hexdigest()[:16]


def _by(value) -> list[str]:
    """What started a program, as the PC names it: the picture keys of other rows of the list."""
    out = []
    for k in value if isinstance(value, list) else []:
        if isinstance(k, str) and _ID.match(k) and k not in out and len(out) < MAX_BY:
            out.append(k)
    return out


def _stops(items) -> list[dict]:
    out, seen = [], set()
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or len(out) >= MAX_STOPS:
            continue
        ident, place = it.get("i"), _text(it.get("p"), 520)
        if not isinstance(ident, str) or not _ID.match(ident) or ident in seen or not _PLACE.match(place):
            continue
        seen.add(ident)
        out.append({"i": ident, "p": place, "a": _int(it.get("a"), 99999999999), "n": _int(it.get("n"), 4000000000),
                    "l": _int(it.get("l"), 99999999999)})
    return out


def clean(events) -> tuple[list[dict], list[dict]]:
    """(the programs, the contact's list of what is not to start) out of what a PC sent: only
    what the page uses, each field of the kind and size it should be. The contact's list comes
    as one entry {"stops": [...]} among the rows."""
    rows, stops, seen = [], [], set()
    for it in events if isinstance(events, list) else []:
        if not isinstance(it, dict):
            continue
        if "stops" in it:
            stops = _stops(it["stops"])
            continue
        place = _text(it.get("p"), 520)
        if len(rows) >= MAX_ROWS or not _PLACE.match(place) or place.lower() in seen:
            continue
        seen.add(place.lower())
        rows.append({"p": place, "n": _text(it.get("n"), 200).strip(), "o": _text(it.get("o"), 200).strip(),
                     "s": _int(it.get("s"), 3), "k": _int(it.get("k"), 3), "c": _int(it.get("c"), 99999),
                     "t": _int(it.get("t"), 99999999999), "f": _int(it.get("f"), 99999999999),
                     "b": _int(it.get("b"), 1), "x": _int(it.get("x"), 1), "y": _by(it.get("y"))})
    return rows, stops


def dumps(rows: list[dict], stops: list[dict]) -> str:
    kept = list(rows)
    text = json.dumps({"rows": kept, "stops": stops}, ensure_ascii=False, separators=(",", ":"))
    while kept and len(text) > MAX_STORED:
        kept = kept[: len(kept) * 3 // 4]
        text = json.dumps({"rows": kept, "stops": stops}, ensure_ascii=False, separators=(",", ":"))
    return text


def loads(text: str) -> tuple[list[dict], list[dict]]:
    try:
        got = json.loads(text) if text else {}
    except ValueError:
        return [], []
    if not isinstance(got, dict):
        return [], []
    return clean(list(got.get("rows") or []) + [{"stops": got.get("stops")}])


def _day(unix: int) -> Optional[dt.datetime]:
    try:
        return dt.datetime.fromtimestamp(unix, dt.timezone.utc).replace(tzinfo=None) if unix > 0 else None
    except (OverflowError, OSError, ValueError):
        return None


# Parts of Windows that only pass a start on; the same list as HANDS_OVER of ui/view.js
HANDS_OVER = frozenset({"openwith.exe", "explorer.exe", "sihost.exe", "runtimebroker.exe", "dllhost.exe",
                        "startmenuexperiencehost.exe", "searchhost.exe", "shellexperiencehost.exe",
                        "applicationframehost.exe", "launchwinapp.exe", "pcalua.exe", "consent.exe"})


@dataclass
class Entry:
    key: str
    title: str          # what a person would call it
    file: str
    path: str
    folder: str
    maker: str          # who made it, in words
    mark: str           # "ok" | "warn" | "bad" | "" : how the maker line is shown
    count: int          # how many are running now
    since: Optional[dt.datetime]
    first: Optional[dt.datetime]
    before: bool        # it was there when the PC's record began
    fresh: bool         # first seen in the last days
    windows: bool
    look: bool          # worth a look: nobody can say who made it, or it is new on this PC
    fixed: bool         # the PC will not stop it
    stop_id: str        # on the contact's list: that entry's id
    can_stop: bool
    can_keep: bool
    ikey: str = ""     # what its picture is called (app/icons.py)
    icon: bool = False  # the picture is here, and can be shown
    signer: str = ""   # who signed it, when Windows vouches for the signature ("" = nobody it can name)
    by: list = field(default_factory=list)      # the programs that started it (rows of the same list), the one noticed last first
    line: str = ""     # the line of them, three steps at most: "Claude → bash.exe → awk.exe" ("" = one step or none)
    pick: list = field(default_factory=list)    # of the programs up that line: the ones the contact may name (app/launchers.py)
    pub: str = ""      # who made it, in the few words of a row: the name, or that there is none
    unk: bool = False   # nobody can say who made it
    root: Optional["Entry"] = None   # where its line begins, three steps up at most (None = nothing started it)


@dataclass
class Fold:
    """The rows one program started, shown under its name as one line to open (started_together)."""
    root: Entry
    rows: list = field(default_factory=list)
    unk: int = 0        # how many of them nobody can name the maker of
    pick: Optional[Entry] = None    # the root, when the contact may name it (set by routes/apps.py)

    @property
    def note(self) -> str:
        if self.unk == len(self.rows):
            return tr("None has a known publisher")
        return tr("{unk} of them have an unknown publisher", unk=self.unk) if self.unk else ""


@dataclass
class Stop:
    id: str
    file: str
    path: str
    since: Optional[dt.datetime]
    count: int
    last: Optional[dt.datetime]
    ikey: str = ""     # what its picture is called (app/icons.py)
    icon: bool = False  # the picture is here, and can be shown


def entries(rows: list[dict], stops: list[dict], at: dt.datetime) -> list[Entry]:
    on = {s["p"].lower(): s["i"] for s in stops}
    now = int(at.replace(tzinfo=dt.timezone.utc).timestamp())
    out = []
    for it in rows:
        path, sig, kind = it["p"], it["s"], it["k"]
        file = ntpath.basename(path)
        if sig == 2:
            maker, mark = ("Microsoft" if kind in (1, 2) else (it["o"] or tr("Signed"))), "ok"
            if kind == 3:
                maker = tr("{maker} (an app installed from the Store or similar)", maker=it["o"] or tr("Signed"))
        elif sig == 1:
            maker, mark = tr("Not signed by the company that made it"), "warn"
        elif sig == 3:
            maker, mark = tr("The signature is broken, or the publisher is not known to Windows"), "bad"
        else:
            maker, mark = tr("The file could not be read, so it was not checked"), ""
        unk = sig in (1, 3)
        fresh = not it["b"] and it["f"] > 0 and now - it["f"] < NEW_DAYS * 86400
        fixed = bool(it["x"])
        stop_id = on.get(path.lower(), "")
        out.append(Entry(
            key=key_of(path), title=it["n"] or file, file=file, path=path, folder=ntpath.dirname(path),
            maker=maker, mark=mark, count=it["c"], since=_day(it["t"]) if it["c"] else None, first=_day(it["f"]),
            before=bool(it["b"]), fresh=fresh, windows=sig == 2 and kind == 2, look=unk or fresh, fixed=fixed, stop_id=stop_id,
            can_stop=not fixed and not stop_id and len(path) <= PATH_MAX,
            can_keep=not fixed and vault.offer(path), ikey=icons.key_of(path),
            signer=it["o"] if sig == 2 and kind != 3 else "", unk=unk,
            pub=(tr("Part of Windows") if kind == 2 else (it["o"] or tr("Publisher with no name"))) if sig == 2
            else tr("Unknown publisher") if unk else tr("Publisher could not be checked"),
        ))
    # which started which: a row names the others by what their pictures are called
    row = {}
    for e in out:
        row.setdefault(e.ikey, e)
    named = {id(e): [row.get(k) for k in it.get("y") or []] for e, it in zip(out, rows)}

    def starters(e: Entry, seen: list, depth: int) -> list:
        # A part of Windows whose whole job is to hand over to the program somebody chose
        # (「アプリの選択」, the desktop ...) is not "what started it" to a person: it is passed over
        # and what started IT stands in its place. The PC's own page does the same (ui/view.js).
        found = []
        for w in named[id(e)]:
            if w is None or any(w is s for s in seen):
                continue
            seen.append(w)
            if not (w.windows and w.file.lower() in HANDS_OVER):
                found.append(w)
            elif depth < MAX_BY:
                found += starters(w, seen, depth + 1)
        return found

    for e in out:
        e.by = starters(e, [e], 0)[:MAX_BY]
    for e in out:
        names, at, seen = [e.title], e, [e]
        for _ in range(MAX_BY):
            w = at.by[0] if at.by else None
            if w is None or any(w is s for s in seen):
                break
            seen.append(w)
            names.insert(0, w.title)
            at = w
        e.line = " → ".join(names) if len(names) > 2 else ""
        e.root = at if at is not e else None
    out.sort(key=lambda e: (not e.look, e.mark == "ok", e.title.lower()))
    return out


def started_together(rows: list[Entry]) -> list:
    """The rows as a page lays them out: the ones that go back to the same program stand under
    that program's name, folded (a Fold) - two or more make one. The rows that stand alone come
    first, then the folds, the largest first. Nothing is left out, and nothing is called fine by
    this: it is only how the list is laid out (the same as on the PC's own page, ui/view.js)."""
    folds: dict[str, Fold] = {}
    for e in rows:
        if e.root is not None:
            f = folds.setdefault(e.root.key, Fold(e.root))
            f.rows.append(e)
            f.unk += e.unk
    alone = [e for e in rows if e.root is None or len(folds[e.root.key].rows) < 2]
    many = sorted((f for f in folds.values() if len(f.rows) >= 2), key=lambda f: (-len(f.rows), f.root.title.lower()))
    return alone + many


def stop_entries(stops: list[dict]) -> list[Stop]:
    return [Stop(id=s["i"], file=ntpath.basename(s["p"]), path=s["p"], since=_day(s["a"]), count=s["n"], last=_day(s["l"]),
                 ikey=icons.key_of(s["p"]))
            for s in sorted(stops, key=lambda s: -s["a"])]


def find(rows: list[dict], key: str) -> Optional[dict]:
    return next((r for r in rows if key_of(r["p"]) == key), None) if _ID.match(key or "") else None


def apply_result(row, args: str, result: str, when: dt.datetime) -> None:
    """A PC said it put a program on the contact's list, or took one off: the stored list says
    so too, until the next list comes."""
    if not row.items:
        return
    rows, stops = loads(row.items)
    word, _, rest = (args or "").partition(" ")
    on, off = _ON.match(result or ""), _OFF.match(result or "")
    if word == "stop" and on and _PLACE.match(rest):
        if not any(s["i"] == on.group(1) for s in stops):
            stops.append({"i": on.group(1), "p": rest[:520], "a": int(when.replace(tzinfo=dt.timezone.utc).timestamp()), "n": 0, "l": 0})
        for r in rows:
            if r["p"].lower() == rest.lower():
                r["c"], r["t"] = 0, 0        # the ones that were running were ended
    elif word == "unstop" and off:
        stops = [s for s in stops if s["i"] != off.group(1)]
    else:
        return
    row.items = dumps(rows, stops)


def note(result: str) -> str:
    """How a command about the programs ended, in words for the organization."""
    r = result or ""
    if r.startswith("apps: sent "):
        return tr("The list arrived ({r} kinds).", r=r[11:].strip())
    on = _ON.match(r)
    if on:
        n = int(on.group(2))
        return (tr("It is now prevented from starting (stopped the {n} that were running).", n=n) if n
                else tr("It is now prevented from starting."))
    if _OFF.match(r):
        return tr("“Prevent from starting” was released.")
    table = (
        ("unknown kind", tr("sheepdog on this PC is an old version and cannot do this. It works once the new version is installed.")),
        ("apps: no list yet", tr("The PC has no list yet. Try again a little while after the PC has started.")),
        ("apps: found", tr("The list was made but could not be sent to the admin server. Try again.")),
        ("stops: part of Windows", tr("It is part of Windows and cannot be stopped.")),
        ("stops: part of sheepdog", tr("It is sheepdog itself and cannot be stopped.")),
        ("stops: shows this page", tr("This browser is used to show sheepdog's page on the PC and cannot be stopped.")),
        ("stops: not a place on this PC", tr("That place could not be read as a place on a disk in the PC.")),
        ("stops: the list is full", tr("The number of things prevented from starting has reached the limit. Release ones no longer needed and try again.")),
        ("stops: not on the list", tr("That app was no longer “prevented from starting”. Fetch the list again.")),
    )
    for start, words in table:
        if r.startswith(start):
            return words
    return tr("Answer from the PC: {r}", r=r) if r else ""
