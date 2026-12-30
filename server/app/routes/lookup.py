"""Tenant console: Search records - a look into what the PCs wrote down in the last days.

Each PC keeps its own record (the agent's src/journal.c) and sends none of it by itself. A person
at the console asks: "what happened around this お知らせ", or "is there a line with these words".
The question travels as a "journal" command; the lines that answer it come back as that command's
data (routes/api.py, command_data) and are shown here. Asking is for owner and admin; looking at
what came back is open to all three roles, like the notices themselves.
"""
import datetime as dt
import re
import secrets
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ..i18n import tr
from .. import journal
from ..config import settings
from ..db import get_db
from ..deps import current_user
from ..models import Agent, Alert, Command, Lookup, User, utcnow
from ..plain import CREDITS, SIGMA_LICENSE_URL, explain, one_line, pc_label
from ..ratelimit import allow
from ..templating import flash
from .console import _guard, _page

router = APIRouter()

PER_HOUR = 40             # questions an organization may ask in an hour (each PC of a search counts once)
WAITING_PER_PC = 5        # questions one PC may have waiting
REFRESH_FOR = 15 * 60     # the page of a question reloads by itself this long while answers are missing

_TS = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)")


def _alert_time(alert: Alert) -> dt.datetime:
    """When the event of a notice happened, by the PC's clock (the record is kept by that clock)."""
    m = _TS.match(alert.ts or "")
    if m:
        try:
            return dt.datetime(*(int(x) for x in m.groups()))
        except ValueError:
            pass
    return alert.received_at


def _unix(t: dt.datetime) -> int:
    return int(t.replace(tzinfo=dt.timezone.utc).timestamp())


def result_note(cmd: Command | None) -> str:
    """Why a PC could not answer, in words for the organization. The PC's own phrases are
    written in src/upload.c (journal_answer, and "unknown kind" of poll_commands)."""
    r = (cmd.result if cmd else "") or ""
    if r == "unknown kind":
        return tr("sheepdog on this PC is an old version and keeps no records. It works once the new version is installed.")
    if r.startswith("journal: no record"):
        return tr("The part that keeps records is not running on this PC.")
    if r.startswith("journal: found"):
        return tr("Lines were found but could not be sent to the admin server. Search again.")
    return tr("Answer from the PC: {r}", r=r) if r else ""


def _ask(db: Session, user: User, agents: list[Agent], t_from: dt.datetime, t_to: dt.datetime,
         needle: str, alert_id: int | None = None) -> tuple[str, int]:
    """Queue the question for each PC. Returns (batch, how many PCs were asked)."""
    batch = secrets.token_hex(8)
    asked = 0
    for agent in agents:
        waiting = (db.query(Command).filter(Command.agent_id == agent.id, Command.kind == "journal",
                                            Command.state == "pending").count())
        if waiting >= WAITING_PER_PC or not allow(f"lookup:{user.tenant_id}", PER_HOUR, 3600):
            continue
        cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="journal",
                      args=f"{_unix(t_from)} {_unix(t_to)} {needle}".rstrip(), created_by=user.id)
        db.add(cmd)
        db.flush()
        db.add(Lookup(tenant_id=user.tenant_id, agent_id=agent.id, command_id=cmd.id, batch=batch,
                      alert_id=alert_id, needle=needle, t_from=t_from, t_to=t_to, created_by=user.id))
        asked += 1
    db.commit()
    return batch, asked


@dataclass
class Asked:
    """One question, as a line of the list of questions."""
    batch: str
    at: dt.datetime
    title: str
    pcs: int
    answered: int
    found: int


def _title(look: Lookup, db: Session) -> str:
    if look.alert_id:
        alert = db.query(Alert).filter(Alert.id == look.alert_id, Alert.tenant_id == look.tenant_id).first()
        what = explain(alert.rule_id, alert.category, alert.level)["title"] if alert else tr("Notices")
        return tr("Around the notice “{what}”", what=what)
    return tr("Search for “{needle}”", needle=look.needle)


def _recent(db: Session, tid: int, limit: int = 20) -> list[Asked]:
    rows = db.query(Lookup).filter(Lookup.tenant_id == tid).order_by(desc(Lookup.id)).limit(400).all()
    out: dict[str, Asked] = {}
    for r in rows:
        a = out.get(r.batch)
        if not a:
            if len(out) >= limit:
                continue
            a = out[r.batch] = Asked(r.batch, r.created_at, _title(r, db), 0, 0, 0)
        a.pcs += 1
        if r.answered_at:
            a.answered += 1
            a.found += r.matched
    return list(out.values())


def _forget_old(db: Session, tid: int) -> None:
    """What PCs sent is kept for a limited time. The daily purge (tools/purge_old.py) does the
    same for all organizations; this keeps the promise on the page where it is made, also on a
    server where that job is not running."""
    days = settings.retain_lookup_days
    if days > 0:
        gone = (db.query(Lookup).filter(Lookup.tenant_id == tid,
                                        Lookup.created_at < utcnow() - dt.timedelta(days=days))
                .delete(synchronize_session=False))
        if gone:
            db.commit()


@router.get("/credits")
def credits_page(request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Where the rules that were not written here come from: author, link and licence of each."""
    return _page(request, db, user, "credits.html", credits=CREDITS, license_url=SIGMA_LICENSE_URL)


@router.get("/search")
def search_page(request: Request, q: str = "", db: Session = Depends(get_db), user: User = Depends(current_user)):
    _forget_old(db, user.tenant_id)
    pcs = (db.query(Agent).filter(Agent.tenant_id == user.tenant_id, Agent.removed_at.is_(None))
           .order_by(Agent.id).all())
    return _page(request, db, user, "search.html", pcs=pcs, asked=_recent(db, user.tenant_id),
                 q=one_line(q, journal.NEEDLE_MAX), days=journal.SEARCH_DAYS, keep_days=settings.retain_lookup_days)


@router.post("/search")
def search_ask(request: Request, q: str = Form(""), days: str = Form("7"), pc: str = Form(""), csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    if (r := _guard(request, user, csrf, "/search")):
        return r
    needle, why = journal.clean_needle(q)
    if why:
        flash(request, why, "error")
        return RedirectResponse("/search", 303)
    span = int(days) if days.isdigit() and int(days) in journal.SEARCH_DAYS else journal.SEARCH_DAYS[-1]
    pcs = db.query(Agent).filter(Agent.tenant_id == user.tenant_id, Agent.removed_at.is_(None))
    if pc.isdigit():
        pcs = pcs.filter(Agent.id == int(pc))
    agents = pcs.order_by(Agent.id).all()
    if not agents:
        flash(request, tr("There is no PC to search."), "error")
        return RedirectResponse("/search", 303)
    now = utcnow()
    # a little into the future: a PC's clock may be ahead of the server's
    batch, asked = _ask(db, user, agents, now - dt.timedelta(days=span), now + dt.timedelta(minutes=10), needle)
    if not asked:
        flash(request, tr("No more searches are possible right now (many were made in a short while). Wait a little and try again."), "error")
        return RedirectResponse("/search", 303)
    flash(request, tr("Asked {asked} PCs to search their records. It takes about a minute to arrive.", asked=asked), "info")
    return RedirectResponse(f"/search/{batch}", 303)


@router.post("/alerts/{alert_id}/around")
def alert_around(alert_id: int, request: Request, csrf: str = Form(""),
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    agent = (db.query(Agent).filter(Agent.id == alert.agent_id, Agent.tenant_id == user.tenant_id,
                                    Agent.removed_at.is_(None)).first()) if alert else None
    if not alert or not agent:
        flash(request, tr("The PC of that notice is no longer in the list."), "error")
        return RedirectResponse("/alerts", 303)
    at = _alert_time(alert)
    batch, asked = _ask(db, user, [agent], at - dt.timedelta(seconds=journal.AROUND_BEFORE),
                        at + dt.timedelta(seconds=journal.AROUND_AFTER), "", alert_id=alert.id)
    if not asked:
        flash(request, tr("No more can be fetched right now. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    flash(request, tr("Asked {pclabel} to send the records around it. It takes about a minute to arrive.", pclabel=pc_label(agent)), "info")
    return RedirectResponse(f"/search/{batch}", 303)


@dataclass
class Answer:
    """One PC's answer to a question."""
    look: Lookup
    agent: Agent | None
    state: str                  # waiting | looking | done | failed
    note: str
    lines: list
    more: int                   # lines that matched on the PC but did not come (the newest came)


@router.get("/search/{batch}")
def search_result(batch: str, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    looks = (db.query(Lookup).filter(Lookup.tenant_id == user.tenant_id, Lookup.batch == batch[:32])
             .order_by(Lookup.id).all())
    if not looks:
        flash(request, tr("That result was not found (what arrived is deleted after some days)."), "error")
        return RedirectResponse("/search", 303)
    first = looks[0]
    now = utcnow()
    answers = []
    waiting = 0
    for look in looks:
        cmd = db.get(Command, look.command_id)
        agent = db.query(Agent).filter(Agent.id == look.agent_id, Agent.tenant_id == user.tenant_id).first()
        if look.answered_at is not None:
            lines = journal.lines(journal.loads(look.events))
            answers.append(Answer(look, agent, "done", "", lines, max(0, look.matched - len(lines))))
        elif cmd is None or cmd.state in ("failed", "canceled", "done"):
            # "done" without data: the PC said it was done, but nothing arrived
            answers.append(Answer(look, agent, "failed", result_note(cmd) or tr("No answer came from the PC."), [], 0))
        else:
            waiting += 1
            answers.append(Answer(look, agent, "looking" if cmd.state == "running" else "waiting", "", [], 0))
    # the PCs that found something first, then the ones still to answer
    answers.sort(key=lambda a: (0 if a.lines else 1 if a.state in ("waiting", "looking") else 2, a.look.id))
    alert = (db.query(Alert).filter(Alert.id == first.alert_id, Alert.tenant_id == user.tenant_id).first()
             if first.alert_id else None)
    refresh = waiting > 0 and (now - first.created_at).total_seconds() < REFRESH_FOR
    return _page(request, db, user, "search_result.html", answers=answers, first=first, heading=_title(first, db),
                 alert=alert, waiting=waiting, refresh=refresh, found=sum(len(a.lines) for a in answers),
                 one_pc=len(answers) == 1)
