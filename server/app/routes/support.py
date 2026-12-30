"""Support: the organization's side of what it writes with the people who run this server
(app/support.py). The threads are listed on the left; the one that is open is on the right as
a conversation, with the box to write in under it. Everybody of the organization can read;
owner and admin write (_guard).
"""
from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from .. import quiet, support, support_hook
from ..config import settings
from ..db import get_db
from ..deps import RedirectException, current_user
from ..i18n import N, tr
from ..models import Alert, SupportThread, User, utcnow
from ..plain import explain, full_time, one_line, when
from ..ratelimit import allow
from ..templating import flash
from .console import _can_manage, _guard, _page

router = APIRouter()

STATES = {"waiting": ("wait", N("Waiting for an answer")), "answered": ("ok", N("Answered")), "done": ("off", N("Handled"))}
PER_10_MIN = 20         # messages one organization may send in ten minutes


def _on() -> None:
    if not settings.support_chat:
        raise RedirectException("/")


def _state(t: SupportThread) -> dict:
    dot, words = STATES[support.state(t)]
    return {"dot": dot, "words": tr(words)}


def _names(db: Session, tenant_id: int) -> dict[int, str]:
    return {u.id: u.name or u.email for u in db.query(User).filter(User.tenant_id == tenant_id).all()}


def _said(rows, names: dict[int, str], now) -> list[dict]:
    """The messages as a page shows them (the same for the page and for what it asks for later)."""
    return [{"id": m.id, "mine": m.side == "org", "at": when(m.at, now, False), "text": m.text,
             "who": names.get(m.user_id, "") if m.side == "org" else tr("sheepdog support")} for m in rows]


def _view(request: Request, db: Session, user: User, thread: SupportThread | None = None, draft: dict | None = None, asked: bool = False):
    now = utcnow()
    said, notice, draft = [], None, draft or {}
    if thread is not None:
        rows = support.messages(db, thread)
        said = _said(rows, _names(db, user.tenant_id), now)
        if rows and _can_manage(user):          # who only looks does not clear the mark for the others
            support.seen(db, thread, "org", rows[-1].id)
        if thread.alert_id:
            notice = db.query(Alert.id).filter(Alert.id == thread.alert_id, Alert.tenant_id == user.tenant_id).scalar()
    if draft.get("alert"):
        a = _notice(db, user, draft["alert"])
        draft = {**draft, "alert": a.id if a else 0, "content": support.content(db, a) if a else None}
    threads = [{"t": t, "state": _state(t), "new": support.unread(t, "org")} for t in support.of_tenant(db, user.tenant_id)]
    return _page(request, db, user, "support.html", threads=threads, thread=thread, said=said, notice=notice, now=now,
                 state=_state(thread) if thread is not None else None, draft=draft, asked=asked or not threads,
                 days=settings.support_days, max_text=support.MAX_TEXT, max_subject=support.MAX_SUBJECT)


def _refused(subject: str | None, text: str) -> str:
    """Why a message cannot be sent as it is; "" = it can."""
    if subject is not None and not one_line(subject, support.MAX_SUBJECT):
        return tr("Enter a subject.")
    if not text:
        return tr("Enter a message.")
    if len(text) > support.MAX_TEXT:
        return tr("A message can have up to {n} characters.", n=support.MAX_TEXT)
    return ""


def _notice(db: Session, user: User, alert_id: int) -> Alert | None:
    return db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()


def _draft(db: Session, user: User, alert_id: int) -> dict:
    """What a question about a notice starts with. Shown in the form for the person to read and
    change; only what they send leaves the organization. No name of a PC or a person, no command."""
    a = _notice(db, user, alert_id)
    if a is None:
        return {}
    title, w = explain(a.rule_id, a.category, a.level)["title"], quiet.who(quiet.fields_of(a))
    lines = [tr("What was found: {what}", what=title), tr("When: {at}", at=full_time(a.received_at))]
    if w.actor_name:
        lines.append(tr("App: {name} ({signer})", name=w.actor_name, signer=w.actor_signer or tr("not signed")))
    return {"alert": a.id, "subject": one_line(title, support.MAX_SUBJECT),
            "text": "\n".join(lines) + "\n\n" + tr("What I want to ask:") + "\n"}


@router.get("/support")
def support_page(request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    return _view(request, db, user)


@router.get("/support/new")
def support_new(request: Request, alert: int = 0, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    return _view(request, db, user, draft=_draft(db, user, alert) if alert else None, asked=True)


@router.post("/support")
def support_start(request: Request, background: BackgroundTasks, subject: str = Form(""), text: str = Form(""), alert: int = Form(0), show: str = Form(""),
                  csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    if (r := _guard(request, user, csrf, "/support/new")):
        return r
    text = support.clean(text)
    why = _refused(subject, text) or _too_many(user)
    if why:
        flash(request, why, "error")
        return _view(request, db, user, draft={"alert": alert, "subject": subject[:support.MAX_SUBJECT], "text": text, "show": show == "1"}, asked=True)
    known = db.query(Alert.id).filter(Alert.id == alert, Alert.tenant_id == user.tenant_id).scalar() if alert else None
    t = support.start(db, user.tenant_id, user.id, subject, text, known, show == "1")
    if t.turned:
        background.add_task(support_hook.tell, t.id)
    flash(request, tr("Sent. The answer appears on this page."), "info")
    return RedirectResponse(f"/support/{t.id}", 303)


@router.get("/support/{thread_id}/notice")
def support_notice(thread_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What support sees of the notice, or would see: here it is allowed, and taken back."""
    _on()
    t = _thread(db, user, thread_id)
    a = _notice(db, user, t.alert_id) if t is not None and t.alert_id else None
    if a is None:
        flash(request, tr("That notice was not found."), "error")
        return RedirectResponse(f"/support/{t.id}" if t is not None else "/support", 303)
    return _page(request, db, user, "support_notice.html", thread=t, c=support.content(db, a), shown=support.shown(db, t) is not None, now=utcnow())


@router.post("/support/{thread_id}/notice")
def support_show(thread_id: int, request: Request, background: BackgroundTasks, show: str = Form(""), csrf: str = Form(""),
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    back = f"/support/{thread_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    t = _thread(db, user, thread_id)
    if t is None or (show == "1" and _notice(db, user, t.alert_id or 0) is None):
        flash(request, tr("That notice was not found."), "error")
        return RedirectResponse(back if t is not None else "/support", 303)
    if support.show(db, t, show == "1"):
        if show == "1":
            # said in the conversation as well: whoever answers may have asked for it, and waits
            support.write(db, t, user.id, tr("I let support see the contents of the notice."))
            if t.turned:
                background.add_task(support_hook.tell, t.id)
            flash(request, tr("Support can now see the contents of the notice."), "info")
        else:
            flash(request, tr("Support can no longer see the contents of the notice."), "info")
    return RedirectResponse(back, 303)


def _too_many(user: User) -> str:
    return "" if allow(f"support:{user.tenant_id}", PER_10_MIN, 600) else tr("Many messages were sent in a short time. Wait a few minutes and try again.")


def _thread(db: Session, user: User, thread_id: int) -> SupportThread | None:
    return db.query(SupportThread).filter(SupportThread.id == thread_id, SupportThread.tenant_id == user.tenant_id).first()


@router.get("/support/{thread_id}")
def support_thread(thread_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    t = _thread(db, user, thread_id)
    if t is None:
        flash(request, tr("That conversation was not found."), "error")
        return RedirectResponse("/support", 303)
    return _view(request, db, user, t)


@router.get("/support/{thread_id}/after/{message_id}")
def support_after(thread_id: int, message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What was written since: the open page asks for it (static/app.js, chat)."""
    _on()
    t = _thread(db, user, thread_id)
    if t is None:
        return JSONResponse({"said": []}, status_code=404)
    rows = support.messages(db, t, message_id)
    if rows and _can_manage(user):
        support.seen(db, t, "org", rows[-1].id)
    return JSONResponse({"said": _said(rows, _names(db, user.tenant_id), utcnow()), "state": _state(t)}, headers={"Cache-Control": "no-store"})


@router.post("/support/{thread_id}")
def support_write(thread_id: int, request: Request, background: BackgroundTasks, text: str = Form(""), csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    _on()
    back = f"/support/{thread_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    t = _thread(db, user, thread_id)
    if t is None:
        flash(request, tr("That conversation was not found."), "error")
        return RedirectResponse("/support", 303)
    text = support.clean(text)
    why = _refused(None, text) or _too_many(user)
    if why:
        flash(request, why, "error")
        return _view(request, db, user, t, draft={"text": text})
    support.write(db, t, user.id, text)
    if t.turned:
        background.add_task(support_hook.tell, t.id)
    return RedirectResponse(back, 303)
