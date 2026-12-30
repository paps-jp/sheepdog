"""What starts by itself on a PC (the agent's src/autoruns.c): the list a PC sends when asked,
cleaned for storing, and worded for the page.

The PC decides what can be switched (never Windows' own entries, never sheepdog's); the page
only shows the button where the PC said it can. The PC's phrases ("autoruns: ...") are written
in src/autoruns.c: keep the two in step.
"""
from .i18n import N, Words, tr
import json
import ntpath
import re
from dataclasses import dataclass

MAX_ITEMS = 400
MAX_STORED = 900_000
_ID = re.compile(r"^[0-9a-f]{16}$")
_SWITCHED = re.compile(r"^autoruns: (on|off) ([0-9a-f]{16})$")
KINDS = ("run", "once", "startup", "task", "service")
KIND_WORDS = Words({
    "run": N("Starts at sign-in"),
    "once": N("Starts once, next time only"),
    "startup": N("Startup folder"),
    "task": N("Starts at set times (task)"),
    "service": N("Keeps running in the background (service)"),
})
KIND_ORDER = {k: i for i, k in enumerate(("run", "startup", "task", "service", "once"))}
# Windows' own programs that start whatever their command names (the agent's is_launcher)
LAUNCHERS = ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
             "msiexec.exe", "forfiles.exe", "bash.exe", "wsl.exe", "schtasks.exe", "bitsadmin.exe", "certutil.exe", "msbuild.exe",
             "installutil.exe")
_LIMITS = {"w": 300, "n": 200, "l": 200, "c": 700, "p": 520, "u": 80, "o": 128}


def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in value)[:limit]


def clean(items) -> list[dict]:
    """The PC's list, with only what the page uses, each field of the kind and size it should be."""
    out, seen = [], set()
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or len(out) >= MAX_ITEMS:
            continue
        ident, kind = it.get("i"), it.get("k")
        if not isinstance(ident, str) or not _ID.match(ident) or kind not in KINDS or ident in seen:
            continue
        seen.add(ident)
        row = {"i": ident, "k": kind}
        for key, limit in _LIMITS.items():
            row[key] = _text(it.get(key), limit)
        for key, top in (("g", 3), ("m", 3), ("e", 1), ("x", 1)):
            v = it.get(key)
            row[key] = v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= top else 0
        out.append(row)
    return out


def dumps(items: list[dict]) -> str:
    kept = list(items)
    text = json.dumps(kept, ensure_ascii=False, separators=(",", ":"))
    while kept and len(text) > MAX_STORED:
        kept = kept[: len(kept) * 3 // 4]
        text = json.dumps(kept, ensure_ascii=False, separators=(",", ":"))
    return text


def loads(text: str) -> list[dict]:
    try:
        got = json.loads(text) if text else []
    except ValueError:
        return []
    return clean(got)


@dataclass
class Entry:
    id: str
    kind: str
    kind_word: str
    title: str          # what a person would call it
    name: str           # the entry's own name
    where: str
    command: str
    program: str
    user: str
    maker: str          # who made the program, in words
    mark: str           # "ok" | "warn" | "bad" | "" : how the maker line is shown
    enabled: bool
    can_switch: bool
    own: bool           # sheepdog's


def entries(items: list[dict]) -> list[Entry]:
    out = []
    for it in items:
        program = it["p"]
        file = ntpath.basename(program) if program else ""
        sig, org_kind = it["g"], it["m"]
        command = it["c"]
        if command == "(not a program)":
            command, program, file = tr("Calls a part of Windows, not an app"), "", ""
        if file.lower() in LAUNCHERS:
            # signed by Microsoft, and beside the point: it starts what the command names
            maker, mark = tr("Uses a Windows tool to start something else (press the app's name to check how it starts)"), "warn"
        elif "%" in program:
            maker, mark = tr("In a per-person place, so it was not checked"), ""
        elif sig == 2:
            maker, mark = (it["o"] or tr("Signed")), "ok"
            if org_kind in (1, 2):
                maker = "Microsoft"
        elif sig == 1:
            maker, mark = tr("Not signed by the company that made it"), "warn"
        elif sig == 3:
            maker, mark = tr("The signature is broken, or the publisher is not known to Windows"), "bad"
        elif program:
            maker, mark = tr("The file was not found or could not be read"), "warn"
        else:
            maker, mark = "", ""
        own = it["n"].lower() in ("sheepdog", "sheepdogsensor", "sheepdog-tray")
        out.append(Entry(
            id=it["i"], kind=it["k"], kind_word=KIND_WORDS[it["k"]],
            title=it["l"] or (it["n"][:-4] if it["k"] == "startup" and it["n"].lower().endswith(".lnk") else it["n"]),
            name=it["n"], where=it["w"], command=command, program=program if file else "", user=it["u"],
            maker=tr("sheepdog (this monitoring software itself)") if own else maker, mark="ok" if own else mark,
            enabled=bool(it["e"]), can_switch=bool(it["x"]) and not own, own=own,
        ))
    out.sort(key=lambda e: (KIND_ORDER[e.kind], e.mark == "ok", e.title.lower()))
    return out


def switched(result: str):
    """("on" | "off", id) from the PC's answer to a switch, or None."""
    m = _SWITCHED.match(result or "")
    return (m.group(1), m.group(2)) if m else None


def apply_switch(row, result: str) -> None:
    """A PC said it switched an entry: the stored list says so too, until the next list."""
    got = switched(result)
    if not got or not row.items:
        return
    items = loads(row.items)
    for it in items:
        if it["i"] == got[1]:
            it["e"] = 1 if got[0] == "on" else 0
    row.items = dumps(items)


def note(result: str) -> str:
    """How a command about the start ended, in words for the organization."""
    r = result or ""
    if r.startswith("autoruns: sent "):
        return tr("The list arrived ({r} items).", r=r[15:].strip())
    got = switched(r)
    if got:
        return tr("It no longer starts automatically (turned off).") if got[0] == "off" else tr("It starts automatically again.")
    table = (
        ("unknown kind", tr("sheepdog on this PC is an old version and cannot do this. It works once the new version is installed.")),
        ("autoruns: no such entry", tr("That item is no longer on the PC. Fetch the list again.")),
        ("autoruns: not to be switched", tr("This item cannot be turned off (it belongs to Windows or sheepdog itself, or starts only once).")),
        ("autoruns: could not be switched", tr("The PC could not switch it.")),
        ("autoruns: found", tr("The list was made but could not be sent to the admin server. Try again.")),
    )
    for start, words in table:
        if r.startswith(start):
            return words
    return tr("Answer from the PC: {r}", r=r) if r else ""
