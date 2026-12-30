"""Tenant console: Startup items - what starts by itself on one PC, and switching one off.

The list is not collected by itself: a person at the console asks ("autoruns list"), the PC
answers with the list as that command's data (routes/api.py, command_data), and the newest
list of each PC is kept here. Switching an entry off or on again is a command too; the PC does
it the way Windows does (nothing is deleted) and says how it went.
"""
import datetime as dt

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ..i18n import tr
from .. import autoruns
from ..db import get_db
from ..deps import current_user
from ..models import Command, StartList, User, utcnow
from ..plain import pc_label
from ..ratelimit import allow
from ..templating import flash
from .console import _can_manage, _guard, _no_pc, _own_agent, _pc_page

router = APIRouter()

PER_HOUR = 60            # lists and switches an organization may ask for in an hour
REFRESH_FOR = 10 * 60    # the page reloads by itself this long while the PC has not answered


def _latest(db: Session, user: User, agent_id: int):
    return (db.query(StartList).filter(StartList.tenant_id == user.tenant_id, StartList.agent_id == agent_id)
            .order_by(StartList.id.desc()).first())


@router.get("/pcs/{agent_id}/autoruns")
def autoruns_page(agent_id: int, request: Request,
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    rows = (db.query(StartList).filter(StartList.tenant_id == user.tenant_id, StartList.agent_id == agent.id)
            .order_by(StartList.id.desc()).limit(2).all())
    asked = rows[0] if rows and rows[0].answered_at is None else None       # a list is on its way
    have = next((r for r in rows if r.answered_at is not None), None)       # the newest list that came
    cmd = db.get(Command, asked.command_id) if asked else None
    failed = bool(cmd and cmd.state in ("failed", "canceled"))
    waiting = bool(asked and not failed and now - asked.created_at < dt.timedelta(seconds=REFRESH_FOR))
    items = autoruns.entries(autoruns.loads(have.items)) if have else []
    # switches that the PC has not carried out yet, by the entry's id
    pending = {}
    for c in (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                       Command.kind == "autoruns", Command.state.in_(("pending", "running")))):
        word, _, ident = c.args.partition(" ")
        if word in ("off", "on"):
            pending[ident] = word
    # how the last switches ended, for the ones that did not work
    trouble = {}
    since = have.answered_at if have else now
    for c in (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                       Command.kind == "autoruns", Command.state == "failed", Command.created_at >= since)
              .order_by(Command.id)):
        word, _, ident = c.args.partition(" ")
        if word in ("off", "on"):
            trouble[ident] = autoruns.note(c.result)
    return _pc_page(request, db, user, "autoruns.html", agent, "guard", now=now, have=have, items=items, waiting=waiting,
                 failed_note=autoruns.note(cmd.result) if failed else "", stale=bool(asked and not failed and not waiting),
                 pending=pending, trouble=trouble,
                 offline=not agent.last_seen or now - agent.last_seen > dt.timedelta(minutes=2),
                 n_other=sum(1 for e in items if e.mark != "ok"))


@router.post("/pcs/{agent_id}/autoruns")
def autoruns_ask(agent_id: int, request: Request, csrf: str = Form(""),
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/autoruns"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    last = _latest(db, user, agent.id)
    if last and last.answered_at is None and utcnow() - last.created_at < dt.timedelta(seconds=REFRESH_FOR):
        cmd = db.get(Command, last.command_id)
        if cmd and cmd.state in ("pending", "running"):
            flash(request, tr("The list has already been asked for. Waiting for the PC's answer."), "info")
            return RedirectResponse(back, 303)
    if not allow(f"autoruns:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr("Many requests were sent in a short while. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="autoruns", args="list", created_by=user.id)
    db.add(cmd)
    db.flush()
    db.add(StartList(tenant_id=user.tenant_id, agent_id=agent.id, command_id=cmd.id, created_by=user.id))
    # one list per PC is kept: the ones before the newest answered one go
    old = [r for r in db.query(StartList).filter(StartList.tenant_id == user.tenant_id, StartList.agent_id == agent.id)
           .order_by(StartList.id.desc()) if r.command_id != cmd.id]
    kept = False
    for r in old:
        if r.answered_at is not None and not kept:
            kept = True
            continue
        db.delete(r)
    db.commit()
    flash(request, tr("Asked {pclabel} for the list of startup items. It takes about a minute to arrive.", pclabel=pc_label(agent)), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/autoruns/{item_id}/{word}")
def autoruns_switch(agent_id: int, item_id: str, word: str, request: Request, csrf: str = Form(""),
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/autoruns"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    have = (db.query(StartList).filter(StartList.tenant_id == user.tenant_id, StartList.agent_id == agent.id,
                                       StartList.answered_at.isnot(None)).order_by(StartList.id.desc()).first())
    entry = next((e for e in autoruns.entries(autoruns.loads(have.items)) if e.id == item_id), None) if have else None
    if word not in ("off", "on") or not entry or not entry.can_switch:
        flash(request, tr("That item cannot be acted on right now. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    if (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id, Command.kind == "autoruns",
                                 Command.state.in_(("pending", "running")), Command.args.in_((f"off {item_id}", f"on {item_id}"))).first()):
        flash(request, tr("A request has already been sent for this item. Waiting for it to reach the PC."), "info")
        return RedirectResponse(back, 303)
    if not allow(f"autoruns:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr("Many requests were sent in a short while. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    db.add(Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="autoruns", args=f"{word} {item_id}", created_by=user.id))
    db.commit()
    flash(request, tr("Asked for “{title}” to no longer start automatically (turned off).", title=entry.title) if word == "off"
          else tr("Asked for “{title}” to start automatically again.", title=entry.title), "info")
    return RedirectResponse(back, 303)
