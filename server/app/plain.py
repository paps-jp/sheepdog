"""Words for the tenant-facing screens: what an alert means, who a PC belongs to,
and when something happened — without security jargon.

The sentences for each rule come from rule_texts.json, which tools/rules_export.py
writes from rules/sheepdog.rules (the `ja` and `do` lines). That file is generated:
change the wording in the rules, not here. A rule that is not in it (one a tenant
added, or an older agent's) is described by the kind of event. Rule ids, rule
titles, command lines and the like stay in the "くわしい情報" fold of the page and
never appear in mail.

Definitions that are kept apart from this repository bring their sentences in extra.json, which
the same tool writes. Without that file a notice of theirs is described by the kind of event, and
is kept from the PC all the same: the PC says with it that it is private (Alert.private).
"""
import datetime as dt
import json
import logging
from pathlib import Path

from . import i18n
from .i18n import N, Words, sentences, tr
from .config import settings

log = logging.getLogger("sheepdog.plain")

IMPORTANT = ("high", "critical")   # needs a decision -> 「重要」, mailed at once
CHECK = ("medium",)                # worth a look     -> 「確認」

_ASK_USER = N("Check with the person using the PC whether they recognize the operation.")

# event category -> (what happened, why it matters, what to do); used when the
# rule has no entry in rule_texts.json, and for the "why" when its entry has none
_BY_CATEGORY = Words({
    "process_creation": (
        N("An app started in a way that needs attention"),
        N("This way of starting is often seen with viruses and unauthorized operation. It can also happen in ordinary work."),
        _ASK_USER,
    ),
    "network_connection": (
        N("An app communicated with the outside in a way that needs attention"),
        N("This is seen when a virus talks to the outside. Ordinary software can do it too."),
        _ASK_USER,
    ),
    "network_device": (
        N("A device seen for the first time connected to the same network as the PC"),
        N("It may be a newly bought device or a visitor's. If a device nobody recognizes is on the office network, it needs checking."),
        N("Find out which device it is (the IP address, MAC address, maker and name below are the clues). If nobody recognizes it, consider cutting its connection on the router's admin page."),
    ),
    "credential_read": (
        N("Another app read the file where a browser keeps passwords and sign-in information"),
        N("Viruses that take saved passwords and sign-in information read this file. Backup and antivirus apps sometimes read it too."),
        N("Check whether you recognize the app that read it. If not, disconnect the PC from the network and change the passwords of important services from another device."),
    ),
    "program_seen": (
        N("An app that needs attention is on this PC"),
        N("It may be there for ordinary work, or without the person using the PC knowing about it."),
        N("Find out who put it there and why, from another device or by phone."),
    ),
    "hidden_text": (
        N("A file with many characters that cannot be seen was created"),
        N("Commands can be hidden in characters that show nothing on the screen. Extensions of development apps and packages from the internet have been used to spread viruses this way."),
        N("Check which app or extension the file belongs to, and whether it came from a source you trust."),
    ),
    "mass_file_change": (
        N("Many documents were renamed or replaced in a short time"),
        N("Viruses that hold files for ransom (ransomware) do this. Apps that compress or encrypt files can do it too."),
        (_ASK_USER, N("If nobody recognizes it, disconnect the PC from the network.")),
    ),
    "ps_script": (
        N("A PowerShell script did something that needs attention"),
        N("PowerShell comes with Windows. It is used for ordinary administration, and attackers use it as well because nothing new has to be put on the PC."),
        _ASK_USER,
    ),
    "registry_event": (
        N("An important setting that decides how Windows behaves was changed"),
        N("Viruses often use this to stay on a PC, but it also happens when ordinary software is installed."),
        N("Check with the person using the PC whether they installed software or changed settings recently."),
    ),
    "file_event": (
        N("A file was created or changed in a way that needs attention"),
        N("This is seen with viruses that hold files for ransom (ransomware) and the like. Backup software and similar can do it too."),
        (_ASK_USER, N("If nobody recognizes it, disconnect the PC from the network.")),
    ),
    "process_access": (
        N("An app tried to read the contents of another running app"),
        N("This is a way of stealing passwords and other information. Security software sometimes does the same."),
        _ASK_USER,
    ),
    "driver_load": (
        N("A part that runs deep inside Windows (a driver) was loaded in a way that needs attention"),
        N("Bringing in such a part is one way of stopping security software. PC inspection and tuning software does it too."),
        _ASK_USER,
    ),
    "create_remote_thread": (
        N("An app ran code inside another running app"),
        N("This is a way of acting while posing as another app. Security software sometimes does the same."),
        _ASK_USER,
    ),
})

_DEFAULT = (
    N("Activity that needs attention was found on this PC"),
    N("It may be a virus or unauthorized operation. It can also happen in ordinary work."),
    _ASK_USER,
)

_URGENT_WHY = N("This kind of activity tends to do great damage. It needs handling quickly.")


def _load_extra() -> dict:
    """{"rules": as rule_texts.json, "said" / "do": their English and Korean, "notes": what the page
    of such a notice says besides}. Not there = {}; its rules are then not known here by name."""
    path = Path(__file__).with_name("extra.json")
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        log.warning("extra.json not loaded (%s)", e)
        return {}
    return raw if isinstance(raw, dict) else {}


EXTRA = _load_extra()
i18n.RULE_SAID.update(EXTRA.get("said") or {})
i18n.RULE_DO.update(EXTRA.get("do") or {})


def _load_rule_texts() -> dict:
    """rule id -> {"ja": what happened, "do": what to do}. A missing or broken
    file is not fatal: every alert is then described by its category."""
    path = Path(__file__).with_name("rule_texts.json")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        log.warning("rule_texts.json not loaded (%s); alerts are described by category only", e)
        raw = {}
    raw = {**(raw if isinstance(raw, dict) else {}), **(EXTRA.get("rules") or {})}
    out = {}
    for rule_id, v in raw.items():
        if isinstance(v, dict) and isinstance(v.get("ja"), str) and v["ja"].strip():
            out[str(rule_id)] = {"ja": v["ja"].strip(), "do": v["do"].strip() if isinstance(v.get("do"), str) else ""}
            if v.get("private") is True:
                out[str(rule_id)]["private"] = True
            if isinstance(v.get("author"), str) and v["author"].strip():
                # a rule made from someone else's: who wrote it, where it is from, its licence
                src = v.get("source") if isinstance(v.get("source"), str) else ""
                out[str(rule_id)].update(
                    author=one_line(v["author"], 200), title=one_line(str(v.get("title") or ""), 255),
                    source=src.strip() if src.strip().startswith("https://github.com/SigmaHQ/") else "",
                    license=one_line(str(v.get("license") or ""), 40))
    return out


def one_line(value: str, limit: int) -> str:
    """Plain single line: text that came from an endpoint or a form goes into
    notifications and mail, so control characters are dropped."""
    return "".join(ch for ch in (value or "") if ch.isprintable()).strip()[:limit]


RULE_TEXTS = _load_rule_texts()

# Rules whose findings are for the console only ("private = yes" in the rules file): nothing the PC
# is told, and nothing that is likely to be opened on it (mail), says that something was found.
PRIVATE = frozenset(rule_id for rule_id, text in RULE_TEXTS.items() if text.get("private"))


def is_private(rule_id: str, said: int | None = 0) -> bool:
    """`said`: what came with the alert (Alert.private). Either is enough: a server that has not
    heard of the rule must not speak of it, nor may one that has when an older agent did not say."""
    return bool(said) or (rule_id or "") in PRIVATE


def hidden(alert) -> bool:
    return is_private(alert.rule_id, alert.private)


def stopped(alert) -> bool:
    """The PC ended the program as it found this (an agent from 1.0.3.6 on says so), or kept a script from
    running and ended the program with it (3). Not where the program goes on (4): what it does next is not known."""
    return (alert.act or 0) in (1, 3)


def _private_note(rule_id: str) -> dict:
    """What the page of a private notice says besides: {"head", "first": [what to mind before
    anything is done], "ai": why the AI does not settle it, "cut": about disconnecting}."""
    def say(words: dict) -> str:
        return words.get(i18n.lang()) or words["en"]
    for note in EXTRA.get("notes") or ():
        if (rule_id or "").startswith(note["rules"]):
            return {"head": say(note["head"]), "first": [say(w) for w in note["first"]], "ai": say(note["ai"]), "cut": say(note["cut"])}
    return {
        "head": tr("This notice is on the admin page only. Before you do anything:"),
        "first": [tr("Nothing was shown on that PC. Look at this page and get in touch from another device or by phone."),
                  tr("Do not stop or remove anything, and do not disconnect the PC yet. Talk with the person using it first and decide together. If they may be in danger, ask a support organization or the police first."),
                  tr("If your organization put it there and the person knows about it, record it below as “It was an ordinary operation”.")],
        "ai": tr("Not marked as handled on this assessment. An administrator decides about notices of this kind."),
        "cut": tr("The PC shows a message when it is disconnected."),
    }


# The licence of the rules that were made from Sigma rules (SigmaHQ). It asks two things: that
# what a match produces names the rule's author (explain() below gives it to the pages and the
# mail), and that a rule which is passed on keeps its author, a link and the licence (they are in
# the rules file the PCs get; /credits lists them for the people who use the console).
SIGMA_LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"


def _credits() -> list[dict]:
    """One line for each rule that came from somewhere else (several of ours may be made from one)."""
    seen = {}
    for text in RULE_TEXTS.values():
        if text.get("author"):
            seen.setdefault(text["source"] or text["title"],
                            {"title": text["title"], "author": text["author"], "source": text["source"]})
    return sorted(seen.values(), key=lambda c: c["title"].lower())


CREDITS = _credits()


def _split_do(do: str) -> tuple[str, str]:
    """The `do` text is background first, then the request ("…ください"). The
    screens show them under separate headings: (why, what to do)."""
    parts = [p + "。" for p in do.split("。") if p.strip()]
    for i, p in enumerate(parts):
        if p.endswith("ください。"):
            return "".join(parts[:i]), "".join(parts[i:])
    return "", do


def explain(rule_id: str, category: str, level: str = "", private: int | None = 0) -> dict:
    """title (one sentence, no full stop) / what / why / todo for an alert."""
    c_title, c_why, c_todo = _BY_CATEGORY.get(category) or tuple(tr(s) for s in _DEFAULT)
    if isinstance(c_todo, tuple):
        c_todo = sentences(*c_todo)
    text = RULE_TEXTS.get(rule_id)
    if text:
        # the rules file says these in Japanese; English and Korean are in app/lang/rule_*.json
        title = i18n.rule_said(text["ja"]).rstrip("。.")
        why, todo = (i18n.rule_do(part) for part in _split_do(text["do"]))
    else:
        title, why, todo = c_title, "", c_todo
    if not why:
        why = tr(_URGENT_WHY) if (level or "").lower() == "critical" else c_why
    out = {"title": title, "what": title + tr("."), "why": why, "todo": todo or c_todo}
    out["private"] = is_private(rule_id, private)
    if out["private"]:
        out["note"] = _private_note(rule_id)
    if text and text.get("author"):
        out["credit"] = {"author": text["author"], "source": text["source"], "title": text["title"]}
    return out


def level_label(level: str) -> tuple[str, str]:
    """(css class, word) for a rule level."""
    lv = (level or "").lower()
    if lv in IMPORTANT:
        return "high", tr("Important")
    if lv in CHECK:
        return "mid", tr("Check")
    return "info", tr("Info")


# a name that is a place or a thing, not a person (no 「さん」), in the three languages
_NO_SAN = ("共用", "共有", "パソコン", "PC", "pc", "受付", "会議室",
           "Shared", "shared", "Reception", "reception", "Meeting", "meeting", "Office", "office",
           "공용", "공유", "컴퓨터", "접수", "회의실")
_POLITE = ("さん", "様", "氏", "님", "씨")
_IS_PC = ("パソコン", "PC", "pc", "컴퓨터")


def pc_label(agent) -> str:
    """「鈴木さんのパソコン」 "Suzuki's PC". Falls back to the computer name when nobody is set."""
    name = one_line(agent.display_name, 80)
    if not name:
        return tr("PC “{host}”", host=one_line(agent.hostname, 80) or tr("no name ##of a PC"))
    polite = name.endswith(_POLITE)
    if polite or any(w in name for w in _NO_SAN):
        if name.endswith(_IS_PC):
            return name
        return tr("{name}'s PC ##already polite", name=name) if polite else tr("{name} PC", name=name)
    return tr("{name}'s PC", name=name)


def pc_person(agent) -> str:
    return one_line(agent.display_name, 80) or tr("(not set)")


SENSOR_WORDS = Words({
    "kernel": N("Standard"),
    "sysmon": N("Basic"),
    "none": N("Stopped"),
    "": N("Checking"),
})
SENSOR_DETAIL = Words({
    "kernel": N("Standard (monitored with sheepdog's own driver)"),
    "sysmon": N("Basic (monitored with Sysmon, Windows' own recording tool)"),
    "none": N("Stopped"),
    "": N("Checking (known at the PC's next contact)"),
})

ROLE_WORDS = Words({"owner": N("Administrator (main)"), "admin": N("Administrator"), "viewer": N("View only")})


# ---- time: stored as naive UTC, shown in the tenant's local time ----

def to_local(t: dt.datetime) -> dt.datetime:
    return t + dt.timedelta(minutes=settings.tz_offset_min)


def month_start_utc(now: dt.datetime) -> dt.datetime:
    first = to_local(now).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return first - dt.timedelta(minutes=settings.tz_offset_min)


def pc_time(ts: str) -> dt.datetime | None:
    """A time as a PC writes it (UTC); None = it is not one."""
    try:
        t = dt.datetime.fromisoformat((ts or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(dt.timezone.utc).replace(tzinfo=None) if t.tzinfo else t


def when(t: dt.datetime | None, now: dt.datetime, relative: bool = True) -> str:
    """「たった今」「5 分前」「今日 16:31」「昨日 18:40」「12 月 18 日 11:02」、前の年は「2026 年 12 月 18 日 11:02」"""
    if t is None:
        return tr("Not yet")
    lt, ln = to_local(t), to_local(now)
    sec = (now - t).total_seconds()
    if relative and sec < 60:
        return tr("just now")
    if relative and sec < 3600:
        return tr("{n} min ago", n=int(sec // 60))
    hm = f"{lt.hour}:{lt.minute:02d}"
    days = (ln.date() - lt.date()).days
    if days == 0:
        return tr("today {hm}", hm=hm)
    if days == 1:
        return tr("yesterday {hm}", hm=hm)
    if lt.year == ln.year:
        return f"{i18n.month_day(lt.month, lt.day)} {hm}"
    return f"{i18n.year_month_day(lt.year, lt.month, lt.day)} {hm}"


def full_time(t: dt.datetime | None) -> str:
    if t is None:
        return ""
    lt = to_local(t)
    return f"{i18n.year_month_day(lt.year, lt.month, lt.day)} {lt.hour}:{lt.minute:02d}"


def exact_time(t: dt.datetime | None) -> str:
    """「12 月 18 日 11:02:07」: for lines of a PC's record, where the order within a minute matters."""
    if t is None:
        return ""
    lt = to_local(t)
    return f"{i18n.month_day(lt.month, lt.day)} {lt.hour}:{lt.minute:02d}:{lt.second:02d}"
