"""Which PCs have something suspicious that nobody has dealt with yet.

One place decides it. The list of the console (routes/console.py: 「不審な動きあり」) and what a
PC is told with the answer to its heartbeat (routes/api.py: its own page keeps 「不審な動きを
見つけました」 up for as long) both ask here, so the two can not say different things: it is an
important notice of that PC that is still open. Not how long ago it was found, and not what
anything read into it: it ends when somebody at the organisation marks it as dealt with.
"""
import datetime as dt

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import known, purpose
from .i18n import tr
from .models import Alert, Analysis, User
from .plain import CHECK, IMPORTANT, PRIVATE, pc_time

# what may be spoken of at the PC itself (plain.hidden, as a condition)
SPOKEN = (Alert.rule_id.notin_(PRIVATE), Alert.private == 0)

# All of a PC's open notices marked as dealt with in one go. Two ways in: an administrator at the
# console (routes/pcview.py), and - for an organization of one person, who does not go to the
# console - the person at the PC, on its own page (routes/api.py, /dealt). What the note says
# is how the list tells one from the other, and what "undo" goes by.
BULK_NOTE = "まとめて対応済みにしました"
DEALT_NOTE = "パソコンの画面から、まとめて対応済みにしました"
BULK_NOTES = (BULK_NOTE, DEALT_NOTE)
BULK_UNDO = dt.timedelta(hours=24)       # how long the list offers to put them back


def agents(db: Session, tenant_id: int) -> set[int]:
    """The ids of the organisation's PCs with an important notice that is still open."""
    return {r[0] for r in db.query(Alert.agent_id)
            .filter(Alert.tenant_id == tenant_id, Alert.status == "open", func.lower(Alert.level).in_(IMPORTANT))
            .distinct()}


def of_agent(db: Session, agent) -> bool:
    """The same for one PC, as that PC is told it: without what is not to be spoken of there
    (SPOKEN). The console's own list has it."""
    return db.query(Alert.id).filter(*SPOKEN,
        Alert.tenant_id == agent.tenant_id, Alert.agent_id == agent.id, Alert.status == "open",
        func.lower(Alert.level).in_(IMPORTANT)).first() is not None



# What became of a notice, and by whose word: found -> sent -> judged -> the result. One letter says
# it (way()); the console's pages draw it as four steps (steps()), and the PC is told it with the
# answer to its heartbeat (settled()), so that its own list shows the same instead of 「確認」 for ever.
#   by itself, and whose word that goes back to:
#   q  a standing "no problem from now on" of an administrator (app/quiet.py)
#   p  the same shape as one a person judged fine before        (app/known.py, as all below)
#   k  the same shape as one the AI judged fine before
#   a  one of these two: written before the notes told them apart
#   m  a kind the AI called fine several times in a row
#   o  a kind the operator of sheepdog approved
#   s  what the PC is mainly used for (app/purpose.py)
#   on this very one:
#   i  no problem, by the AI's reading alone
#   e  dealt with, by the AI's reading alone: nothing clearly bad, but not plainly ordinary either
#   d  dealt with, by the AI's reading alone: dangerous, and the PC had stopped it already
#   b  no problem, said a person at the console
#   h  a problem that a person at the console dealt with
#   u  dealt with from the PC's own page (one person's own PC)
#   nobody has settled it:
#   r  the AI is reading it
#   c  the AI read it and left it to a person (dangerous and not stopped, or a person put it back)
#   w  it waits for a person
#   n  only recorded: there is nothing to judge
AUTO = "qpkamos"
WAITS = "rcw"
_BY_AI = {"ai": "i", "ai_unsure": "e", "ai_danger": "d"}        # app/ai.py, ENDED
_BEFORE_3 = {"e": "i", "d": "h"}         # the nearest thing to say to a PC that does not know the two
_BY_NOTE = {known.NOTE_OWN_PERSON: "p", known.NOTE_OWN_AI: "k", known.NOTE_AI: "m", known.NOTE_ALL: "o", known.NOTE_ALL_BEFORE: "o",
            purpose.NOTE_DEV: "s", purpose.NOTE_ADMIN: "s"}


def way(status: str, resolution: str, note: str, level: str, reading=None) -> str:
    """`reading` = (state, done at) of the AI's reading of this very alert, or None."""
    if status != "resolved":
        if (level or "").lower() not in IMPORTANT + CHECK:
            return "n"
        if reading and reading[0] == "pending":
            return "r"
        return "c" if reading and reading[0] == "done" and resolution != "kept" else "w"
    if note == DEALT_NOTE:
        return "u"
    if resolution == "quiet":
        return "q"
    if resolution == known.RESOLUTION:
        return _BY_NOTE.get(note, "a")
    if resolution in _BY_AI:
        return _BY_AI[resolution]
    return "h" if resolution == "handled" else "b"


def _readings(db: Session, tenant_id: int, alert_ids: list) -> dict:
    """{alert id: (state, done at)}: the newest reading that was asked for that very alert."""
    out: dict = {}
    if alert_ids:
        for r in (db.query(Analysis.alert_id, Analysis.state, Analysis.done_at)
                  .filter(Analysis.tenant_id == tenant_id, Analysis.alert_id.in_(alert_ids)).order_by(Analysis.id)):
            out[r[0]] = (r[1], r[2])
    return out


# --- told to the PC. Its list holds its newest 100; so many are looked at. One is named by a number
# made of its time and its rule (the PC makes the same number of its own line: src/recent.c,
# sd_settled_key), so nothing of what was found travels back, and nobody's name: the letter, and
# two times (when it arrived here, when it was judged; seconds, in hex).
#   a PC that asks with 1 (1.0.2.28):       "<letter><number>" of what is settled, a/i/b/h/u
#   a PC that asks with 2 (from 1.0.2.29):  "<letter><number>.<arrived>.<judged, 0 = not yet>" of all
#   a PC that asks with 3 (from 1.0.3.6):   the same, and it knows e and d
SETTLED_LOOK = 100


def settled_key(ts: str, rule_id: str) -> str:
    h = 1469598103934665603      # FNV-1a, 64 bits
    for part in (ts.encode("utf-8"), b"|", rule_id.encode("utf-8")):
        for c in part:
            h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % h


def _secs(t: dt.datetime | None) -> int:
    return max(0, int(t.replace(tzinfo=dt.timezone.utc).timestamp())) if t else 0


def settled(db: Session, agent, asked: int = 1) -> str:
    rows = [r for r in db.query(Alert.id, Alert.ts, Alert.rule_id, Alert.status, Alert.resolution, Alert.resolve_note,
                                Alert.level, Alert.received_at, Alert.resolved_at)
            .filter(Alert.tenant_id == agent.tenant_id, Alert.agent_id == agent.id, *SPOKEN)
            .order_by(Alert.id.desc()).limit(SETTLED_LOOK) if r.ts]
    read = _readings(db, agent.tenant_id, [r.id for r in rows if r.status != "resolved"]) if asked >= 2 else {}
    out = []
    for r in rows:
        c, key = way(r.status, r.resolution or "", r.resolve_note or "", r.level, read.get(r.id)), settled_key(r.ts, r.rule_id or "")
        if asked < 3:
            c = _BEFORE_3.get(c, c)
        if asked >= 2:
            done = r.resolved_at if r.status == "resolved" else read[r.id][1] if c == "c" else None
            out.append("%s%s.%x.%x" % (c, key, _secs(r.received_at), _secs(done)))
        elif r.status == "resolved":
            out.append(("a" if c in AUTO else c) + key)
    return " ".join(out)


# --- drawn on the console's pages (templates/_way.html)

def _found_at(ts: str) -> dt.datetime | None:
    """The event's own time as the PC wrote it (UTC)."""
    return pc_time(ts)


def _took(a: dt.datetime | None, b: dt.datetime | None) -> str:
    """How long the judging took, while that is worth a word."""
    if a is None or b is None:
        return ""
    n = int((b - a).total_seconds())
    if n < 0 or n >= 3600:
        return ""
    return tr("right on arrival") if n < 2 else tr("{n} sec after arrival", n=n) if n < 60 else tr("{n} min after arrival", n=n // 60)


def _judged(c: str, who: str) -> tuple:
    """(picture, what was done, (picture, whose word it goes back to) or None)"""
    if c in AUTO:
        return "auto", tr("Matched automatically"), {
            "q": ("me", tr("Going by an administrator's “no problem from now on”")), "p": ("me", tr("Going by an administrator's earlier judgement")),
            "k": ("ai", tr("Going by the AI's earlier judgement")), "m": ("ai", tr("Going by the AI, which judged it so several times in a row")),
            "o": ("shield", tr("Going by the sheepdog DB")), "s": ("pc", tr("Going by the main use of this PC")), "a": ("hist", tr("Going by an earlier judgement"))}[c]
    if c in "iedc":
        return "ai", tr("Checked by the AI"), None
    if c == "r":
        return "ai", tr("The AI is checking"), None
    if c == "u":
        return "me", tr("Checked on the PC"), None
    if c in "bh":
        return "me", (tr("Checked by {name}", name=who) if who else tr("Checked by an administrator")), None
    return ("log", tr("Nothing to judge"), None) if c == "n" else ("me", tr("Waiting for a check"), None)


def _result(c: str, blocked: bool) -> tuple:
    """(picture, words, words below). What the PC had stopped ends as "dealt with", also where the AI or the
    comparing found nothing bad in it: "no problem" would read as if nothing had been stopped (ui/view.js, dealtWith)."""
    if c in WAITS:
        return "help", tr("No result yet"), "" if c == "r" else tr("An administrator decides")
    if c == "n":
        return "log", tr("Kept on record"), ""
    if c == "d":
        return "ok", tr("Dealt with"), tr("Dangerous, and already stopped")
    if c == "e":
        return "ok", tr("Dealt with"), tr("No clear danger was found")
    if blocked and (c == "i" or c in AUTO):
        return "ok", tr("Dealt with"), tr("No danger was found")
    return "ok", (tr("Dealt with") if c in "hu" else tr("No problem")), ""


def steps(db: Session, tenant_id: int, alerts: list) -> dict:
    """{alert id: {"letter", "steps": four of {"st", "ic", "head", "sub", "at", "by"}}}. Five where the PC
    stopped the program, or tried to: that is a step of its own, after "found".
    st: "on" = done, "now" = being waited for, "off" = not come to yet, "rec" = nothing to do there, "blk" = red."""
    read = _readings(db, tenant_id, [a.id for a in alerts if a.status != "resolved"])
    ids = {a.resolved_by for a in alerts if a.resolved_by}
    people = {u.id: (u.name or u.email) for u in db.query(User).filter(User.id.in_(ids), User.tenant_id == tenant_id)} if ids else {}
    out = {}
    for a in alerts:
        c = way(a.status or "open", a.resolution or "", a.resolve_note or "", a.level, read.get(a.id))
        ended = a.resolved_at if a.status == "resolved" else None
        judged = read[a.id][1] if c == "c" else ended
        took = _took(a.received_at, judged)
        ic, head, by = _judged(c, people.get(a.resolved_by, ""))
        act = (a.act or 0) if a.rule_id != "org_stop" else 0        # (an administrator's "Prevent from starting" is not sheepdog's own stop)
        ric, rhead, rsub = _result(c, act in (1, 3, 4))
        did = "blk" if act else "on"
        stop = [{"st": "blk", "ic": "warn" if act == 2 else "shield",
                 "head": tr("Blocked the app") if act == 1 else tr("Could not stop") if act == 2 else tr("Blocked the script"),
                 "sub": tr("before it ran") if act == 3 else tr("the script only") if act == 4 else tr("on the PC"), "at": None, "by": None}] if act else []
        out[a.id] = {"letter": c, "steps": [
            {"st": did, "ic": "eye", "head": tr("Found"), "sub": tr("on the PC"), "at": _found_at(a.ts), "by": None}, *stop,
            {"st": did, "ic": "server", "head": tr("Sent"), "sub": tr("to this server"), "at": a.received_at, "by": None},
            {"st": "now" if c in "rw" else "rec" if c == "n" else "blk" if c == "d" else "on", "ic": ic, "head": head,
             "sub": took, "at": None if took else judged, "by": by},
            {"st": "now" if c == "c" else "off" if c in WAITS else "rec" if c == "n" else "blk" if c == "d" or (c in "hu" and act) else "on", "ic": ric, "head": rhead,
             "sub": rsub, "at": ended, "by": None}]}
    return out


def _waiting(db: Session, tenant_id: int, agent_id: int):
    """A PC's open notices that wait for somebody: the important ones and the ones to check. Not the
    private ones (SPOKEN): those are settled one by one at the console, never along with the rest -
    the PC, which can ask for that too, is not to know of them."""
    return db.query(Alert).filter(Alert.tenant_id == tenant_id, Alert.agent_id == agent_id, Alert.status == "open",
                                  *SPOKEN, func.lower(Alert.level).in_(IMPORTANT + CHECK))


def waiting(db: Session, tenant_id: int, agent_id: int) -> dict:
    """How many of them, as the lists count (a rule counts once, however often it fired)."""
    rows = _waiting(db, tenant_id, agent_id).with_entities(Alert.rule_id, func.lower(Alert.level)).distinct().all()
    n_imp = len({r[0] for r in rows if r[1] in IMPORTANT})
    return {"important": n_imp, "check": len({r[0] for r in rows}) - n_imp, "n": len({r[0] for r in rows})}


def deal_with_all(db: Session, tenant_id: int, agent_id: int, resolution: str, by: int | None, note: str,
                  now: dt.datetime) -> int:
    """Marks them all (the caller commits). Returns how many notices that was. They get one time,
    to the second: that time and the note are what undo() finds them by."""
    n = waiting(db, tenant_id, agent_id)["n"]
    if n:
        _waiting(db, tenant_id, agent_id).update({
            Alert.status: "resolved", Alert.resolution: resolution, Alert.resolved_by: by,
            Alert.resolved_at: now.replace(microsecond=0), Alert.resolve_note: note,
        }, synchronize_session=False)
    return n


def last_bulk(db: Session, tenant_id: int, agent_id: int, now: dt.datetime) -> dict | None:
    """The last time that was done for this PC, while it can still be undone: when, how many, from where."""
    at = (db.query(func.max(Alert.resolved_at))
          .filter(Alert.tenant_id == tenant_id, Alert.agent_id == agent_id, Alert.status == "resolved",
                  Alert.resolve_note.in_(BULK_NOTES), Alert.resolved_at >= now - BULK_UNDO).scalar())
    if at is None:
        return None
    rows = (db.query(Alert.rule_id, Alert.resolve_note)
            .filter(Alert.tenant_id == tenant_id, Alert.agent_id == agent_id, Alert.status == "resolved",
                    Alert.resolve_note.in_(BULK_NOTES), Alert.resolved_at == at).distinct().all())
    return {"at": at, "stamp": int(at.replace(tzinfo=dt.timezone.utc).timestamp()), "n": len({r[0] for r in rows}),
            "at_pc": any(r[1] == DEALT_NOTE for r in rows)}


def undo(db: Session, tenant_id: int, agent_id: int, stamp: int) -> int:
    """Puts back what one such marking closed (the caller commits). Returns how many notices."""
    try:
        at = dt.datetime.fromtimestamp(int(stamp), dt.timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError, OSError):
        return 0
    q = db.query(Alert).filter(Alert.tenant_id == tenant_id, Alert.agent_id == agent_id, Alert.status == "resolved",
                               Alert.resolve_note.in_(BULK_NOTES), Alert.resolved_at == at)
    n = len({r[0] for r in q.with_entities(Alert.rule_id).distinct().all()})
    if n:
        q.update({Alert.status: "open", Alert.resolution: "", Alert.resolved_by: None, Alert.resolved_at: None,
                  Alert.resolve_note: ""}, synchronize_session=False)
    return n
