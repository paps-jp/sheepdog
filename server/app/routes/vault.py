"""Tenant console: Quarantined files - a program file put away on a PC, put back, or deleted.

The file stays on the PC (the agent's src/vault.c keeps it where only SYSTEM and administrators
get in, in a form that cannot run); nothing of it comes to the server. Every step is a "vault"
command, asked for by an owner or admin, and the PC's answer brings the row up to date
(routes/api.py, command_result).
"""
import datetime as dt

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ..i18n import tr
from .. import vault
from ..db import get_db
from ..deps import current_user
from ..models import Alert, Command, Stored, User, utcnow
from ..plain import pc_label
from ..ratelimit import allow
from ..templating import flash
from .console import _can_manage, _guard, _no_pc, _own_agent, _page

router = APIRouter()

PER_HOUR = 60     # files an organization may have put away, put back or deleted in an hour


def _back_to(alert_id: str, agent_id: int) -> str:
    return f"/alerts/{int(alert_id)}" if alert_id.isdigit() else f"/pcs/{agent_id}/apps#stored"


@router.post("/pcs/{agent_id}/vault/ask")
def vault_ask(agent_id: int, request: Request, path: str = Form(""), alert: str = Form(""), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between the button and the command: says which file, and what follows."""
    back = _back_to(alert, agent_id)
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    place, why = vault.clean_path(path)
    if why:
        flash(request, why, "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "vault_confirm.html", agent=agent, path=place, file=vault.name(place),
                 alert_id=int(alert) if alert.isdigit() else 0, back=back)


@router.post("/pcs/{agent_id}/vault")
def vault_put(agent_id: int, request: Request, path: str = Form(""), alert: str = Form(""), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = _back_to(alert, agent_id)
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    place, why = vault.clean_path(path)
    if why:
        flash(request, why, "error")
        return RedirectResponse(back, 303)
    alert_id = None
    if alert.isdigit():
        own = db.query(Alert).filter(Alert.id == int(alert), Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id).first()
        alert_id = own.id if own else None
    # a step that got no answer for a day (the PC was reinstalled, the command expired) no longer stands in the way
    fresh = utcnow() - dt.timedelta(days=1)
    under_way = [x for x in db.query(Stored).filter(Stored.tenant_id == user.tenant_id, Stored.agent_id == agent.id,
                                                    Stored.path == place, Stored.state.in_(("putting", "stored", "backing", "dropping")))
                 if x.state == "stored" or x.changed_at > fresh]
    if under_way:
        flash(request, tr("This file is already quarantined, or a request to quarantine it has been sent."), "info")
        return RedirectResponse(f"/pcs/{agent.id}/apps#stored", 303)
    if not allow(f"vault:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr("Many requests were sent in a short while. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="vault", args=f"put {place}", created_by=user.id)
    db.add(cmd)
    db.flush()
    db.add(Stored(tenant_id=user.tenant_id, agent_id=agent.id, path=place, command_id=cmd.id, alert_id=alert_id,
                  created_by=user.id))
    db.commit()
    flash(request, tr("Asked {pclabel} to quarantine “{name}”. It takes about a minute to arrive.", pclabel=pc_label(agent), name=vault.name(place)), "info")
    return RedirectResponse(f"/pcs/{agent.id}/apps#stored", 303)


def _step(agent_id: int, stored_id: int, request: Request, csrf: str, db: Session, user: User, word: str, sure: str = "1"):
    """Put back ("back") or delete for good ("drop") a file that is put away."""
    back = f"/pcs/{agent_id}/apps#stored"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    row = (db.query(Stored).filter(Stored.id == stored_id, Stored.tenant_id == user.tenant_id, Stored.agent_id == agent.id).first())
    if not row or row.state != "stored" or not row.vault_id:
        flash(request, tr("That file cannot be acted on right now (it can be put back or deleted only while it is quarantined)."), "error")
        return RedirectResponse(back, 303)
    if not sure:
        flash(request, tr("Tick the box confirming it may be deleted, then press again."), "error")
        return RedirectResponse(back, 303)
    if not allow(f"vault:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr("Many requests were sent in a short while. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="vault", args=f"{word} {row.vault_id}", created_by=user.id)
    db.add(cmd)
    db.flush()
    row.command_id = cmd.id
    row.state = "backing" if word == "back" else "dropping"
    row.note = ""
    row.changed_at = utcnow()
    db.commit()
    flash(request, tr("Asked for “{name}” to be put back where it was.", name=vault.name(row.path)) if word == "back"
          else tr("Asked for “{name}” to be deleted.", name=vault.name(row.path)), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/vault/{stored_id}/back")
def vault_back(agent_id: int, stored_id: int, request: Request, csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _step(agent_id, stored_id, request, csrf, db, user, "back")


@router.post("/pcs/{agent_id}/vault/{stored_id}/drop")
def vault_drop(agent_id: int, stored_id: int, request: Request, csrf: str = Form(""), sure: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _step(agent_id, stored_id, request, csrf, db, user, "drop", sure)


def rows_for(db: Session, user: User, agent_id: int) -> list[dict]:
    """The files of one PC, newest first, as the PC's page shows them."""
    out = []
    for row in (db.query(Stored).filter(Stored.tenant_id == user.tenant_id, Stored.agent_id == agent_id)
                .order_by(Stored.id.desc()).limit(30)):
        who = db.get(User, row.created_by)
        cmd = db.get(Command, row.command_id)
        waiting = row.state in ("putting", "backing", "dropping")
        out.append({
            "row": row, "file": vault.name(row.path), "state": vault.STATE_WORDS.get(row.state, row.state),
            "st": {"stored": "bad", "failed": "off", "gone": "off"}.get(row.state, "wait" if waiting else "ok"),
            "note": vault.note(row.note), "by": (who.name or who.email) if who and who.tenant_id == user.tenant_id else "",
            # asked for, and the PC has not picked the command up yet
            "pending": waiting and cmd is not None and cmd.state == "pending",
            "can_act": _can_manage(user) and row.state == "stored" and bool(row.vault_id),
        })
    return out
