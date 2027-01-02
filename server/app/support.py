"""Support: an organization writes to the people who run this server, and they write back.

A thread has a subject and messages from two sides: "org" (somebody who manages the
organization's page) and "support" (whoever runs this server). The page of an organization is
routes/support.py. How the other side reads and answers is not a page here: whoever runs the
server does it with reply() and done() below.

What is in a thread is what a person typed and sent, and nothing else: a thread begun from a
notice starts with a draft (routes/support.py) that the person reads, and can change, first.

The content of the notice itself is seen by support only when an administrator of the
organization says so, for that one notice (show()), and only while it is said: it can be taken
back at any time, and it ends when the thread is closed. What is then seen is content(): the
same record that the AI would be sent (ai.payload(): only the fields a reader needs, with the
names of people, PCs and the organization replaced), and what the AI answered. The page that
asks for it shows the administrator exactly this first.

An organization can also let support read all of what its PCs reported, to find out which rules
are wrong too often (Settings, Tenant.share_at): off unless an administrator turns it on, and
over at once when it is turned off. open_alerts() is the one way to those, and what is seen of
each is content() again.

On only where the server says that somebody reads it (SHEEPDOG_SUPPORT_CHAT=1): a form that
nobody answers is worse than none.
"""
import datetime as dt
import json

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import ai
from .config import settings
from .i18n import N, Words, tr
from .models import Agent, Alert, Analysis, SupportMessage, SupportThread, Tenant, utcnow
from .plain import explain, level_label, one_line

MAX_TEXT = 2000         # characters of one message (a form in multipart: about 6 KB)
MAX_SUBJECT = 80
SHOWN = 300             # the newest messages of a thread that a page shows
AGAIN_S = 60            # the same words again within this: a form sent twice, not a second message


def clean(text: str) -> str:
    """What was typed, with its line breaks and without other control characters."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    return "".join(c for c in text if c == "\n" or c.isprintable()).strip()


def _say(db: Session, t: SupportThread, side: str, text: str, user_id: int | None, now: dt.datetime) -> SupportMessage:
    last = db.query(SupportMessage).filter(SupportMessage.thread_id == t.id).order_by(SupportMessage.id.desc()).first()
    if last is not None and last.side == side and last.text == text and (now - last.at).total_seconds() < AGAIN_S:
        t.turned = False
        return last
    t.turned = side == "org" and (t.last_org == 0 or t.last_side != "org" or t.done_at is not None)
    m = SupportMessage(thread_id=t.id, tenant_id=t.tenant_id, side=side, user_id=user_id, text=text, at=now)
    db.add(m)
    db.flush()
    t.last_at, t.last_side = now, side
    if side == "org":
        t.last_org, t.org_seen, t.done_at = m.id, m.id, None      # writing again opens it again
    else:
        t.last_support, t.support_seen = m.id, m.id
    return m


def start(db: Session, tenant_id: int, user_id: int, subject: str, text: str, alert_id: int | None = None, show_it: bool = False) -> SupportThread:
    """The thread. After this and write(), t.turned says whether support has to hear of it: once
    when it starts to wait for an answer, not for each message on top of that."""
    now = utcnow()
    subject, text = one_line(subject, MAX_SUBJECT), clean(text)
    t = (db.query(SupportThread).filter(SupportThread.tenant_id == tenant_id, SupportThread.user_id == user_id)
         .order_by(SupportThread.id.desc()).first())
    # (two notices can have the same title: what is allowed for one is never taken for the other)
    if t is None or t.subject != subject or t.alert_id != alert_id or (now - t.created_at).total_seconds() >= AGAIN_S:
        t = SupportThread(tenant_id=tenant_id, user_id=user_id, subject=subject, alert_id=alert_id, created_at=now, last_at=now)
        db.add(t)
        db.flush()
    _say(db, t, "org", text, user_id, now)
    if show_it and alert_id and t.shown_at is None:
        t.shown_at = now
    db.commit()
    return t


def write(db: Session, t: SupportThread, user_id: int, text: str) -> SupportMessage:
    m = _say(db, t, "org", clean(text), user_id, utcnow())
    db.commit()
    return m


def reply(db: Session, t: SupportThread, text: str) -> SupportMessage:
    """From the people who run this server."""
    m = _say(db, t, "support", clean(text), None, utcnow())
    db.commit()
    return m


def done(db: Session, t: SupportThread) -> None:
    t.done_at, t.shown_at = utcnow(), None      # what was shown for this question is not seen after it
    db.commit()


# ---------------------------------------------------------------- the notice a thread was begun from

# What the fields of the record are called on the pages; the others keep the names Windows gives them.
FIELD_WORDS = Words({
    "Image": N("App that did it"), "SourceImage": N("App that did it"), "CommandLine": N("Command"),
    "Signer": N("Signature"), "SourceSigner": N("Signature"),
    "ParentImage": N("App that launched it"), "ParentCommandLine": N("Command of the app that launched it"),
    "ParentSigner": N("Signature of the app that launched it"),
    "TargetImage": N("App it acted on"), "TargetFilename": N("File"), "TargetObject": N("Setting location"), "ImageLoaded": N("File loaded"), "ScriptBlockText": N("Script"),
    "ScriptPath": N("File of the script"), "ScriptCut": N("Only the beginning could be read"), "ScriptStopped": N("Stopped by the antivirus"),
    "HiddenRun": N("Longest row of characters that cannot be seen"), "HiddenChars": N("Characters that cannot be seen, in all"),
    "Files": N("Number of files"),
    "DestinationIp": N("Address it connected to"), "DestinationHostname": N("Name it connected to"),
    "ProcessId": N("Number of the app"), "ParentProcessId": N("Number of the app that launched it"),
})


def show(db: Session, t: SupportThread, on: bool) -> bool:
    """An administrator lets support see the notice, or takes that back. True = this changed it."""
    if on == (t.shown_at is not None) or (on and (not t.alert_id or t.done_at is not None)):
        return False
    t.shown_at = utcnow() if on else None
    db.commit()
    return True


def shown(db: Session, t: SupportThread) -> Alert | None:
    """The notice, if support may see it now. Whoever answers asks here, each time, and nowhere else."""
    if not t.alert_id or t.shown_at is None or t.done_at is not None:
        return None
    return db.query(Alert).filter(Alert.id == t.alert_id, Alert.tenant_id == t.tenant_id).first()


def share(db: Session, tenant: Tenant, on: bool) -> bool:
    """The organization lets support read what its PCs reported, or takes that back. True = this changed it."""
    if tenant.share_said_at is None:
        tenant.share_said_at = utcnow()
        db.commit()
    if on == (tenant.share_at is not None):
        return False
    tenant.share_at = utcnow() if on else None
    db.commit()
    return True


def share_word(tenant: Tenant | None) -> str:
    """The same, as a PC hears it with every heartbeat: "1" yes, "0" no, "ask" = one person's own
    PCs, and that person has not been asked yet; "" = there is no such thing here."""
    if tenant is None or not settings.support_chat:
        return ""
    return "1" if tenant.share_at else ("ask" if tenant.solo and tenant.share_said_at is None else "0")


def open_alerts(db: Session):
    """What support may read without being asked about it: the alerts of the organizations that allow
    it now. Whoever reads them starts from here, each time, and nowhere else."""
    return db.query(Alert).join(Tenant, Tenant.id == Alert.tenant_id).filter(Tenant.share_at.isnot(None))


def content(db: Session, a: Alert) -> dict:
    """What support sees of a notice it may see - and what the organization is shown before."""
    tenant = db.get(Tenant, a.tenant_id)
    body, key = ai.payload(db, tenant, a, db.get(Agent, a.agent_id))
    said = explain(a.rule_id, a.category, a.level)
    css, level = level_label(a.level)
    reading = None
    row = (db.query(Analysis).filter(Analysis.tenant_id == a.tenant_id, Analysis.key == key, Analysis.state == "done")
           .order_by(Analysis.id.desc()).first())
    if row is not None:
        try:
            data = ai.clean(json.loads(row.result_json or "{}"))
            reading = {**data, "css": ai.VERDICT_WORDS[data["verdict"]][0], "words": ai.VERDICT_WORDS[data["verdict"]][1]}
        except (ValueError, ai.Failed):
            pass
    cut = body.get("event_cut", [])
    _words = lambda text: text.replace(ai.PACKED, tr("[packed part: see “Unpacked” below]"))       # noqa: E731
    return {"title": said["title"], "rule": one_line(a.rule_id, 120), "css": css, "level": level, "at": a.received_at, "open": a.status == "open",
            "fields": [{"name": FIELD_WORDS.get(k) or k, "text": _words(v), "cut": k in cut} for k, v in body["event"].items()],
            "parts": [{"how": tr(p["what_was_undone"]), "text": _words(p["text"]), "cut": p["cut"]} for p in body["decoded"]],
            "unreadable": body["unreadable"], "reading": reading}


def state(t: SupportThread) -> str:
    """"done" | "answered" (the last word is support's) | "waiting" (it is the organization's)"""
    return "done" if t.done_at else ("answered" if t.last_side == "support" else "waiting")


def of_tenant(db: Session, tenant_id: int, limit: int = 100) -> list[SupportThread]:
    return (db.query(SupportThread).filter(SupportThread.tenant_id == tenant_id)
            .order_by(SupportThread.last_at.desc(), SupportThread.id.desc()).limit(limit).all())


def messages(db: Session, t: SupportThread, after: int = 0) -> list[SupportMessage]:
    """Oldest first; only those after a message's id when it is given."""
    rows = (db.query(SupportMessage).filter(SupportMessage.thread_id == t.id, SupportMessage.id > after)
            .order_by(SupportMessage.id.desc()).limit(SHOWN).all())
    return rows[::-1]


def seen(db: Session, t: SupportThread, side: str, upto: int) -> None:
    """This side has the messages up to this one on its screen."""
    col = "org_seen" if side == "org" else "support_seen"
    if upto > (getattr(t, col) or 0):
        setattr(t, col, upto)
        db.commit()


def unread(t: SupportThread, side: str) -> bool:
    return t.last_support > t.org_seen if side == "org" else t.last_org > t.support_seen


def unread_of_tenant(db: Session, tenant_id: int) -> int:
    """Threads with an answer the organization has not opened yet."""
    return (db.query(func.count(SupportThread.id))
            .filter(SupportThread.tenant_id == tenant_id, SupportThread.last_support > SupportThread.org_seen).scalar() or 0)


def to_answer(db: Session) -> int:
    """Threads of every organization in which the last word is the organization's."""
    return (db.query(func.count(SupportThread.id))
            .filter(SupportThread.done_at.is_(None), SupportThread.last_side == "org").scalar() or 0)
