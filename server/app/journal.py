"""Lines out of a PC's record of the last days (the agent's src/journal.c), as they arrive for a
"journal" command and as the console shows them.

A line as the PC sends it:
    {"u": unix time, "t": "time of the event", "c": "kind", "m": rules matched,
     "h": "sha-256 of the program's file or empty", "f": {"field": "value", ...}}

Everything in it was written by a PC, about programs anyone can start there: it is cleaned on the
way in (clean) and treated as plain text on the way out (the templates escape it).
"""
import datetime as dt
import json
import ntpath
import re
from dataclasses import dataclass, field

from .i18n import N, Words, tr
from . import vault
from .plain import one_line

MAX_EVENTS = 500
MAX_STORED = 900_000          # characters of JSON kept for one answer
AROUND_BEFORE = 10 * 60       # "around this お知らせ": so many seconds before it...
AROUND_AFTER = 5 * 60         # ...and after
SEARCH_DAYS = (1, 3, 7)       # how far back a search may look (the PC keeps 7 days)
NEEDLE_MIN = 3
NEEDLE_MAX = 100

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

KIND_WORDS = Words({
    "process_creation": N("App starts"),
    "file_event": N("Files that can run being created or renamed"),
    "registry_event": N("Changes to Windows settings"),
    "process_access": N("Actions on other apps"),
    "create_remote_thread": N("Running code inside other apps"),
    "image_load": N("Components (DLLs) loaded"),
    "driver_load": N("Drivers loaded"),
    "file_hash": N("Fingerprints of large files"),
    "network_device": N("Network devices"),
    "credential_read": N("Reading passwords a browser remembers"),
    "program_seen": N("Apps on the PC"),
    "hidden_text": N("Files with characters that cannot be seen"),
    "ps_script": N("PowerShell scripts"),
    "mass_file_change": N("Many documents renamed or replaced"),
    "edr_selfprotect": N("Actions on sheepdog"),
})


def clean_needle(text: str) -> tuple[str, str]:
    """(words, "") or ("", why not) for the words of a search."""
    words = one_line(text, 400)
    if len(words) < NEEDLE_MIN:
        return "", tr("Enter at least {needlemin} characters to search for.", needlemin=NEEDLE_MIN)
    if len(words) > NEEDLE_MAX:
        return "", tr("Enter at most {needlemax} characters to search for.", needlemax=NEEDLE_MAX)
    return words, ""


def _text(value, limit: int) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    return "".join(ch for ch in str(value) if ch.isprintable())[:limit]


def clean(events) -> list[dict]:
    """The lines of an answer, each made to the shape above; what is not a line is left out."""
    out = []
    if not isinstance(events, list):
        return out
    for e in events[-MAX_EVENTS:]:
        if not isinstance(e, dict):
            continue
        u = e.get("u")
        if not isinstance(u, int) or isinstance(u, bool) or not 0 < u < 99999999999:
            continue
        h = _text(e.get("h"), 64).lower()
        m = e.get("m")
        fields = {}
        if isinstance(e.get("f"), dict):
            for k, v in list(e["f"].items())[:40]:
                k, v = _text(k, 64), _text(v, 2048)
                if k and v:
                    fields[k] = v
        out.append({"u": u, "t": _text(e.get("t"), 40), "c": _text(e.get("c"), 32),
                    "m": m if isinstance(m, int) and not isinstance(m, bool) and 0 <= m <= 1000 else 0,
                    "h": h if _HEX64.match(h) else "", "f": fields})
    out.sort(key=lambda x: x["u"])
    return out


def dumps(events: list[dict]) -> tuple[str, int]:
    """(JSON text that fits the column, how many of the oldest lines were left out to make it fit)."""
    dropped = 0
    while True:
        text = json.dumps(events[dropped:], ensure_ascii=False, separators=(",", ":"))
        if len(text) <= MAX_STORED or dropped >= len(events):
            return text, dropped
        dropped += max(1, (len(events) - dropped) // 10)


def loads(text: str | None) -> list[dict]:
    try:
        return clean(json.loads(text or "[]"))
    except ValueError:
        return []


def _name(path: str) -> str:
    return ntpath.basename(path.rstrip("\\/")) or path


@dataclass
class Line:
    """One line, in words for the page."""
    at: dt.datetime                 # naive UTC
    kind: str                       # the PC's word for it
    kind_word: str
    hit: bool                       # a rule matched this event
    who: str = ""                   # the program that did it (file name)
    who_path: str = ""
    what: str = ""                  # what it did it to, or what it was started as
    what_path: str = ""
    note: str = ""                  # command line, value name, ...
    sha256: str = ""
    fields: list = field(default_factory=list)   # (name, value), all of them
    place: str = ""                 # the file a page may offer to put away (app/vault.py), "" = none


def lines(events: list[dict]) -> list[Line]:
    out = []
    for e in events:
        f = e["f"]
        c = e["c"]
        ln = Line(at=dt.datetime.fromtimestamp(e["u"], dt.timezone.utc).replace(tzinfo=None), kind=c,
                  kind_word=KIND_WORDS.get(c, c or tr("Record")), hit=e["m"] > 0, sha256=e["h"],
                  fields=list(f.items()))
        if c == "process_creation":
            ln.who_path = f.get("ParentImage", "")
            ln.what_path = f.get("Image", "")
            ln.note = f.get("CommandLine", "")
        elif c in ("process_access", "create_remote_thread"):
            ln.who_path = f.get("SourceImage", "")
            ln.what_path = f.get("TargetImage", "")
        elif c == "registry_event":
            ln.who_path = f.get("Image", "")
            ln.what_path = f.get("TargetObject", "")
            ln.note = f.get("Details", "")
        elif c == "file_event":
            ln.who_path = f.get("Image", "")
            ln.what_path = f.get("TargetFilename", "")
        elif c in ("image_load", "driver_load"):
            ln.who_path = f.get("Image", "")
            ln.what_path = f.get("ImageLoaded", "")
        elif c == "file_hash":
            ln.what_path = f.get("Image", "")
        else:
            ln.who_path = f.get("Image", "")
            ln.note = " / ".join(f"{k}: {v}" for k, v in list(f.items())[:4])
        if c in ("process_creation", "file_event", "image_load", "file_hash") and vault.offer(ln.what_path):
            ln.place = ln.what_path
        ln.who = _name(ln.who_path) if ln.who_path else ""
        # a registry key is shown whole: its last part alone says little
        ln.what = ln.what_path if c == "registry_event" else (_name(ln.what_path) if ln.what_path else "")
        out.append(ln)
    return out
