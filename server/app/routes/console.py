"""Tenant console: Home / Notices / PCs (HTML).

Every query is scoped by the logged-in user's tenant_id. Looking is open to all
three roles; anything that changes state goes through _guard(), which lets only
owner and admin through (_can_manage).
"""
import datetime as dt
import json
import re
from dataclasses import dataclass

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .. import i18n
from ..i18n import N, Words, sentences, tr
from .. import ai, attention, billing, decode, devices, gateallow, installer, known, mailer, purpose, quiet, setup_link, support
from ..config import settings
from ..db import get_db
from ..deps import current_user, visitor
from ..models import Agent, Alert, Command, EnrollmentToken, GateAllow, Lookup, Notification, Quiet, Tenant, User, utcnow
from ..plain import CHECK, IMPORTANT, explain, level_label, month_start_utc, one_line, pc_label, when
from ..ratelimit import allow
from ..security import csrf_ok, format_enroll_code, new_enroll_code, new_setup_token, sha256_hex
from ..templating import flash, render, templates

router = APIRouter()

ACTIONABLE = IMPORTANT + CHECK
SILENT_DAYS = 3          # no contact for this long -> "N 日間連絡なし"
ISOLATION_NOTE = (N("While disconnected, this PC still talks to the admin server and nothing else. To undo it, send the release from this page. If the release does not arrive (the PC cannot reach the admin server), it has to be done on the PC. Restarting the PC does not release it."))


def _can_manage(user: User) -> bool:
    return user.role in ("owner", "admin")


def _clean(value: str, limit: int) -> str:
    """One line of plain text: no control characters (they would end up in a
    notification on every endpoint)."""
    return one_line(value, limit)


def _guard(request: Request, user: User, csrf: str, back: str, manage: bool = True):
    """CSRF + role check shared by every POST. Returns a redirect to send, or None."""
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Do it again."), "error")
        return RedirectResponse(back, 303)
    if manage and not _can_manage(user):
        flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse(back, 303)
    return None


def _open_count(db: Session, tid: int, levels=IMPORTANT) -> int:
    """Number of open notices (a PC + a rule counts once, however often it fired)."""
    return len(db.query(Alert.agent_id, Alert.rule_id)
               .filter(Alert.tenant_id == tid, Alert.status == "open", func.lower(Alert.level).in_(levels))
               .group_by(Alert.agent_id, Alert.rule_id).all())


def _page(request: Request, db: Session, user: User, name: str, **ctx):
    ctx.setdefault("tenant", db.get(Tenant, user.tenant_id))
    ctx.setdefault("now", utcnow())
    return render(request, name, user=user, can_manage=_can_manage(user),
                  nav_open=_open_count(db, user.tenant_id), support_email=settings.support_email,
                  support_chat=settings.support_chat,
                  nav_support=support.unread_of_tenant(db, user.tenant_id) if settings.support_chat else 0, **ctx)


# the parts of one PC's pages, as the PC's own page names them (templates/_pc_head.html)
PC_TABS = ("home", "log", "hist", "apps", "net", "guard", "about", "settings")


def _pc_page(request: Request, db: Session, user: User, name: str, agent: Agent, ptab: str, **ctx):
    """A page of one PC: the list of the PCs on the left (templates/_pc_list.html), and on the
    right how this one stands (the band) with its parts as tabs."""
    now = ctx.setdefault("now", utcnow())
    rows = _pc_rows(db, user.tenant_id, now)
    row = next(r for r in rows if r.agent.id == agent.id)
    return _page(request, db, user, name, side=rows, sel=agent.id, row=row, agent=agent, ptab=ptab, **ctx)


# ---------------------------------------------------------------- notices

@dataclass
class Item:
    """One notice: the alerts of one PC + one rule that share a triage state."""
    alert: Alert              # the newest one; its id is the item's address
    agent: Agent | None
    count: int
    first_at: dt.datetime
    lv: str                   # css class
    lv_word: str
    text: dict                # title / what / why / todo

    @property
    def open(self) -> bool:
        return self.alert.status == "open"

    @property
    def actionable(self) -> bool:
        return (self.alert.level or "").lower() in ACTIONABLE


def _make_item(alert: Alert, agent: Agent | None, count: int, first_at) -> Item:
    lv, word = level_label(alert.level)
    return Item(alert, agent, count, first_at or alert.received_at, lv, word,
                explain(alert.rule_id, alert.category, alert.level, alert.private))


def _items(db: Session, tid: int, status: str, levels, exclude: bool = False, limit: int = 100) -> list[Item]:
    cond = func.lower(Alert.level).in_(levels)
    # (what arrived under a standing 「今後も問題なしにする」 has a list of its own: _quiet_rows)
    q = (db.query(func.max(Alert.id), func.count(Alert.id), func.min(Alert.received_at))
         .filter(Alert.tenant_id == tid, ~cond if exclude else cond, Alert.resolution != "quiet"))
    if status == "open":
        q = q.filter(Alert.status == "open").group_by(Alert.agent_id, Alert.rule_id)
    elif status == "resolved":
        q = q.filter(Alert.status == "resolved").group_by(Alert.agent_id, Alert.rule_id, Alert.resolved_at)
    else:
        q = q.group_by(Alert.agent_id, Alert.rule_id)
    rows = q.order_by(desc(func.max(Alert.id))).limit(limit).all()
    if not rows:
        return []
    alerts = {a.id: a for a in db.query(Alert).filter(Alert.tenant_id == tid,
                                                      Alert.id.in_([r[0] for r in rows]))}
    agents = {a.id: a for a in db.query(Agent).filter(Agent.tenant_id == tid)}
    out = []
    for aid, count, first_at in rows:
        a = alerts.get(aid)
        if a:
            out.append(_make_item(a, agents.get(a.agent_id), count, first_at))
    return out


KNOWN_MOST = 2000      # alerts of one notice whose shapes are remembered when it is judged (app/known.py)


def _siblings(db: Session, alert: Alert):
    """The alerts that make up the same notice as `alert`."""
    q = db.query(Alert).filter(Alert.tenant_id == alert.tenant_id, Alert.agent_id == alert.agent_id,
                               Alert.rule_id == alert.rule_id, Alert.status == alert.status)
    if alert.status != "open":
        q = q.filter(Alert.resolved_at == alert.resolved_at)
    return q


def _places(fields: dict) -> list[tuple[str, str]]:
    from .. import vault
    return [(p, vault.name(p)) for p in vault.places({k: v for k, v in fields.items() if isinstance(v, str)})]


def _detail(db: Session, user: User, alert: Alert) -> dict:
    sib = _siblings(db, alert)
    count, first_at, newest = sib.with_entities(func.count(Alert.id), func.min(Alert.received_at),
                                                func.max(Alert.id)).one()
    if (alert.level or "").lower() in ACTIONABLE:       # (a rule that only records, and is important where its script was stopped: src/gatekeep.c)
        newest = sib.filter(func.lower(Alert.level).in_(ACTIONABLE)).with_entities(func.max(Alert.id)).scalar()
    if newest and newest != alert.id:
        alert = db.get(Alert, newest)
    agent = db.query(Agent).filter(Agent.id == alert.agent_id, Agent.tenant_id == user.tenant_id).first()
    try:
        fields = json.loads(alert.fields_json or "{}")
        if not isinstance(fields, dict):
            fields = {}
    except ValueError:
        fields = {}
    pid = str(fields.get("ProcessId", "")).strip()
    note = (db.query(Notification)
            .filter(Notification.tenant_id == user.tenant_id, Notification.agent_id == alert.agent_id,
                    Notification.rule_id == alert.rule_id)
            .order_by(desc(Notification.id)).first())
    resolver = db.get(User, alert.resolved_by) if alert.resolved_by else None
    if resolver and resolver.tenant_id != user.tenant_id:
        resolver = None
    w = quiet.who(fields)
    under = (db.query(Quiet).filter(Quiet.id == alert.quiet_id, Quiet.tenant_id == user.tenant_id).first()
             if alert.quiet_id else None)
    reading = ai.view(db, db.get(Tenant, user.tenant_id), alert, agent, utcnow())
    sent = ""
    if reading and reading.get("row") is not None:
        try:        # what was sent for the reading that is shown, as the organization may read it
            sent = json.dumps(json.loads(reading["row"].request_json or "{}"), ensure_ascii=False, indent=1)
        except ValueError:
            pass
    return {
        "item": _make_item(alert, agent, count, first_at),
        # what was packed up in the command, unpacked by rule (app/decode.py): no AI in this
        "decoded": decode.of_fields(fields),
        # ...and what an AI made of it, where the organization uses that (app/ai.py)
        "ai": reading, "ai_sent": sent,
        # ...or, where the organization does not pay for the plan, that the plan would read it
        "ai_invite": reading is None and ai.invite(db, user.tenant_id),
        # 「今後も問題なしにする」: offered for the "Check" kind; why_not says why this one cannot be used
        "who": w, "quiet_ok": quiet.can_except(alert.level, alert.rule_id, alert.private) and agent is not None,
        "why_not": quiet.why_not(alert, w),
        # ...and which programs did it, when the alerts of this notice are not all by the same ones
        "by_who": quiet.breakdown(sib.order_by(desc(Alert.id)).limit(500)) if quiet.can_except(alert.level, alert.rule_id, alert.private) and agent is not None else ([], 0),
        # 「このスクリプトは止めない」: the scripts that were stopped (a notice can hold several), and what lets them run since
        "scripts": gateallow.of_notice(db, user.tenant_id, alert.agent_id, sib),
        "under": _quiet_row(db, under, {}, {agent.id: agent} if agent else {}, {}) if under else None,
        # (the beginning of a long one, and how much more there is: a packed command is shown whole, unpacked, below)
        "fields": [(str(k)[:80], str(v)[:2000] + (f" … [+{len(str(v)) - 2000:,}]" if len(str(v)) > 2000 else "")) for k, v in fields.items()],
        "pid": pid if pid.isdigit() and int(pid) >= 8 else "",
        "mail_state": note.state if note else "",
        # a new device that the rule about unknown devices blocked at once (app/netpolicy.py)
        "blocked": alert.rule_id == "net_new_device" and str(fields.get("Blocked", "")) == "yes",
        # found -> sent -> judged -> the result, and by whose word (app/attention.py)
        "way": attention.steps(db, user.tenant_id, [alert])[alert.id],
        "resolver": (resolver.name or resolver.email) if resolver else "",
        "iso": _iso_state(_isolation(db, user.tenant_id).get(agent.id), agent) if agent else "",
        # files this event names that can be offered to be put away (routes/vault.py)
        "places": _places(fields) if agent and agent.removed_at is None else [],
        # the newest look into the PC's record that was asked for from this notice (routes/lookup.py)
        "around": (db.query(Lookup).filter(Lookup.tenant_id == user.tenant_id, Lookup.agent_id == alert.agent_id,
                                           Lookup.alert_id.in_([a.id for a in sib.with_entities(Alert.id).limit(500)]))
                   .order_by(desc(Lookup.id)).first()),
    }


def _quiet_row(db: Session, q: Quiet, counts: dict, agents: dict, users: dict) -> dict:
    n, newest, at = counts.get(q.id, (0, None, None))
    agent = agents.get(q.agent_id) if q.agent_id is not None else None
    by = users.get(q.created_by) or db.get(User, q.created_by)
    return {"q": q, "title": explain(q.rule_id, q.category, q.level)["title"],
            "pc": tr("All PCs") if q.agent_id is None else (pc_label(agent) if agent else tr("A PC removed from the list")),
            "n": n, "newest": newest, "at": at,
            "by": (by.name or by.email) if by and by.tenant_id == q.tenant_id else ""}


def _quiet_rows(db: Session, tid: int) -> list[dict]:
    """The standing 「今後も問題なしにする」 of an organisation, the newest first, with what each has taken."""
    rows = db.query(Quiet).filter(Quiet.tenant_id == tid).order_by(desc(Quiet.id)).all()
    if not rows:
        return []
    counts = quiet.counts(db, tid)
    agents = {a.id: a for a in db.query(Agent).filter(Agent.tenant_id == tid, Agent.removed_at.is_(None))}
    users = {u.id: u for u in db.query(User).filter(User.tenant_id == tid)}
    return [_quiet_row(db, q, counts, agents, users) for q in rows]


def _allow_rows(db: Session, tid: int) -> list[dict]:
    """The scripts that are let run (app/gateallow.py), the newest first."""
    rows = db.query(GateAllow).filter(GateAllow.tenant_id == tid).order_by(desc(GateAllow.id)).all()
    agents = {a.id: a for a in db.query(Agent).filter(Agent.tenant_id == tid, Agent.removed_at.is_(None))} if rows else {}
    users = {u.id: u for u in db.query(User).filter(User.tenant_id == tid)} if rows else {}
    return [{"q": q, "title": explain(q.rule_id, "ps_script", "high")["title"],
             "pc": tr("All PCs") if q.agent_id is None else (pc_label(agents[q.agent_id]) if q.agent_id in agents else tr("A PC removed from the list")),
             "by": (users[q.created_by].name or users[q.created_by].email) if q.created_by in users else ""} for q in rows]


def _alerts_view(request, db, user, show: str, picked: Alert | None):
    """The list on the left (a line each) and one notice on the right, as the pages of the PCs. With
    none picked the first of the list is the one shown (`auto`: a narrow screen then shows the list
    alone, and the one that is opened takes its place). 「問題なしにしたもの」 lists its settings, and
    shows them as a table until a notice recorded under one of them is opened."""
    tid = user.tenant_id
    items, quiets = [], []
    if show == "quiet":
        quiets = _quiet_rows(db, tid)
    elif show == "done":
        items = _items(db, tid, "resolved", ACTIONABLE, limit=50)
    elif show == "ref":
        items = _items(db, tid, "any", ACTIONABLE, exclude=True, limit=50)
    else:
        show = "open"
        items = _items(db, tid, "open", ACTIONABLE)
        items.sort(key=lambda i: (i.lv != "high", -i.alert.id))
    auto = picked is None and bool(items)
    if auto:
        picked = items[0].alert
    detail = _detail(db, user, picked) if picked is not None else None
    return _page(request, db, user, "alerts.html", items=items, show=show, detail=detail, auto=auto, quiets=quiets,
                 allows=_allow_rows(db, tid) if show == "quiet" and detail is None else [],
                 n_quiet=db.query(func.count(Quiet.id)).filter(Quiet.tenant_id == tid).scalar() or 0,
                 isolation_note=tr(ISOLATION_NOTE),
                 n_open=_open_count(db, tid, ACTIONABLE))


@router.get("/alerts")
def alerts(request: Request, show: str = "open",
           db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _alerts_view(request, db, user, show, None)


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: int, request: Request,
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not alert:
        flash(request, tr("That notice was not found."), "error")
        return RedirectResponse("/alerts", 303)
    if alert.resolution == "quiet":
        show = "quiet"
    elif (alert.level or "").lower() not in ACTIONABLE:
        show = "ref"
    else:
        show = "open" if alert.status == "open" else "done"
    return _alerts_view(request, db, user, show, alert)


# ---- a notice read by an AI (app/ai.py)

@router.post("/alerts/{alert_id}/ai")
def ask_ai(alert_id: int, request: Request, background: BackgroundTasks, csrf: str = Form(""),
           db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not alert:
        flash(request, tr("That notice was not found."), "error")
        return RedirectResponse("/alerts", 303)
    agent = db.query(Agent).filter(Agent.id == alert.agent_id, Agent.tenant_id == user.tenant_id).first()
    row, why = ai.request(db, db.get(Tenant, user.tenant_id), alert, agent, user.id,
                          count=_siblings(db, alert).count())
    if why == "new":
        background.add_task(ai.run, row.id)     # after this response: the answer takes a while
        flash(request, tr("The AI is reading it. Open this page again in about a minute."), "info")
    elif why == "have":
        flash(request, tr("There is already a result for the same content."), "info")
    elif why == "limit":
        flash(request, tr("This month's AI readings are used up."), "error")
    else:
        flash(request, tr("This organization does not use AI analysis. You can turn it on in “Settings”."), "error")
    return RedirectResponse(back + "#ai", 303)


# ---- 「今後も問題なしにする」 (app/quiet.py)

def _quiet_from(db: Session, user: User, alert_id: int):
    """(the alert, its PC, who did it, why not) for the notice an exception is to be made from."""
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not alert:
        return None, None, None, tr("That notice was not found.")
    agent = _own_agent(db, user, alert.agent_id)
    w = quiet.who(quiet.fields_of(alert))
    why = quiet.why_not(alert, w)
    if not why and alert.resolution == "quiet":
        why = tr("This notice is already recorded by a “treat as no problem from now on” setting.")
    if not why and not agent:
        why = tr("It cannot be set from a notice of a PC removed from the list.")
    return alert, agent, w, why


@router.get("/alerts/{alert_id}/quiet")
def quiet_confirm(alert_id: int, request: Request,
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step before the exception: says exactly what will not be shown any more, and on which PCs."""
    alert, agent, w, why = _quiet_from(db, user, alert_id)
    if not alert:
        flash(request, why, "error")
        return RedirectResponse("/alerts", 303)
    back = f"/alerts/{alert.id}"
    if not _can_manage(user):
        flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse(back, 303)
    if why:
        flash(request, why, "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "quiet_confirm.html", alert=alert, agent=agent, who=w, back=back,
                 text=explain(alert.rule_id, alert.category, alert.level), wide=quiet.wide(w),
                 n_pcs=db.query(func.count(Agent.id)).filter(Agent.tenant_id == user.tenant_id, Agent.removed_at.is_(None)).scalar() or 0)


@router.post("/alerts/{alert_id}/quiet")
def quiet_make(alert_id: int, request: Request, scope: str = Form("pc"), note: str = Form(""), csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert, agent, w, why = _quiet_from(db, user, alert_id)
    if not alert:
        flash(request, why, "error")
        return RedirectResponse("/alerts", 303)
    if why:
        flash(request, why, "error")
        return RedirectResponse(back, 303)
    agent_id = None if scope == "all" else agent.id
    if quiet.same(db, user.tenant_id, agent_id, alert.rule_id, w):
        flash(request, tr("The same setting already exists."), "info")
        return RedirectResponse("/alerts?show=quiet", 303)
    if (db.query(func.count(Quiet.id)).filter(Quiet.tenant_id == user.tenant_id).scalar() or 0) >= quiet.MAX_PER_TENANT:
        flash(request, tr("Up to {maxpertenant} things can be “marked as no problem”. Revoke ones not in use and try again.", maxpertenant=quiet.MAX_PER_TENANT), "error")
        return RedirectResponse("/alerts?show=quiet", 303)
    q = Quiet(tenant_id=user.tenant_id, agent_id=agent_id, rule_id=alert.rule_id, title=alert.title[:255],
              category=alert.category, level=alert.level,
              actor_name=w.actor_name, actor_signer=w.actor_signer, starter_name=w.starter_name, starter_signer=w.starter_signer,
              note=_clean(note, 200), alert_id=alert.id, created_by=user.id, created_at=utcnow().replace(microsecond=0))
    db.add(q)
    db.flush()
    n = quiet.settle_open(db, q)
    db.commit()
    flash(request, sentences(tr("It will be treated as no problem from now on."), tr("The {n} that were waiting were also recorded as no problem.", n=n) if n else ""), "info")
    return RedirectResponse("/alerts?show=quiet", 303)


@router.post("/quiet/{quiet_id}/revoke")
def quiet_revoke(quiet_id: int, request: Request, csrf: str = Form(""),
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = "/alerts?show=quiet"
    if (r := _guard(request, user, csrf, back)):
        return r
    q = db.query(Quiet).filter(Quiet.id == quiet_id, Quiet.tenant_id == user.tenant_id).first()
    if q:
        quiet.revoke(db, q, user.id, utcnow())
        db.commit()
        flash(request, tr("The setting was revoked. The same notices will appear under “To handle” again."), "info")
    return RedirectResponse(back, 303)


# ---- 「このスクリプトは止めない」 (app/gateallow.py)

def _allow_from(db: Session, user: User, alert_id: int):
    """(the alert, its PC, its fields, the script's fingerprint, why not)"""
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not alert:
        return None, None, {}, "", tr("That notice was not found.")
    agent, fields = _own_agent(db, user, alert.agent_id), quiet.fields_of(alert)
    script = gateallow.hash_of(alert, fields)
    why = ""
    if not script:
        why = tr("This notice is not about a script that can be let run.")
    elif not agent:
        why = tr("It cannot be set from a notice of a PC removed from the list.")
    elif gateallow.find(db, user.tenant_id, agent.id, script):
        why = tr("This script is already let run.")
    return alert, agent, fields, script, why


@router.get("/alerts/{alert_id}/allow")
def allow_confirm(alert_id: int, request: Request,
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step before it: what the script was stopped for is read first. Never a button on the notice itself."""
    alert, agent, fields, script, why = _allow_from(db, user, alert_id)
    back = f"/alerts/{alert.id}" if alert else "/alerts"
    if alert and not _can_manage(user):
        why = tr("Only administrators can do this.")
    if why:
        flash(request, why, "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "allow_confirm.html", alert=alert, agent=agent, back=back,
                 fields={k: v for k, v in fields.items() if isinstance(v, str)}, text=explain(alert.rule_id, alert.category, alert.level),
                 n_pcs=db.query(func.count(Agent.id)).filter(Agent.tenant_id == user.tenant_id, Agent.removed_at.is_(None)).scalar() or 0)


@router.post("/alerts/{alert_id}/allow")
def allow_make(alert_id: int, request: Request, scope: str = Form("pc"), note: str = Form(""), csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert, agent, fields, script, why = _allow_from(db, user, alert_id)
    if not why and (db.query(func.count(GateAllow.id)).filter(GateAllow.tenant_id == user.tenant_id).scalar() or 0) >= gateallow.MAX_PER_TENANT:
        why = tr("Up to {n} scripts can be let run. Revoke ones not in use and try again.", n=gateallow.MAX_PER_TENANT)
    if why:
        flash(request, why, "error")
        return RedirectResponse(back if alert else "/alerts", 303)
    path = fields.get("ScriptPath")
    db.add(GateAllow(tenant_id=user.tenant_id, agent_id=None if scope == "all" else agent.id, sha256=script, rule_id=alert.rule_id,
                     path=_clean(path, 520) if isinstance(path, str) else "", note=_clean(note, 200), alert_id=alert.id,
                     created_by=user.id, created_at=utcnow().replace(microsecond=0)))
    db.commit()
    flash(request, tr("The script is let run from now on. It reaches the PC in about a minute; then run the script again."), "info")
    return RedirectResponse(back, 303)


@router.post("/allow/{allow_id}/revoke")
def allow_revoke(allow_id: int, request: Request, csrf: str = Form(""),
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = "/alerts?show=quiet"
    if (r := _guard(request, user, csrf, back)):
        return r
    q = db.query(GateAllow).filter(GateAllow.id == allow_id, GateAllow.tenant_id == user.tenant_id).first()
    if q:
        db.delete(q)
        db.commit()
        flash(request, tr("It was revoked. The script is stopped again from about a minute from now."), "info")
    return RedirectResponse(back, 303)


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(
    alert_id: int, request: Request, resolution: str = Form(...), note: str = Form(""),
    csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user),
):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not alert:
        flash(request, tr("That notice was not found."), "error")
        return RedirectResponse("/alerts", 303)
    if resolution not in ("benign", "handled"):
        flash(request, tr("The kind of handling is not valid."), "error")
        return RedirectResponse(back, 303)
    if alert.status == "open":
        now = utcnow()
        # what a person judged is remembered by its shape: fine -> the next one of it is settled as it
        # arrives; dealt with -> that shape is never settled by itself again (app/known.py)
        known.remember(db, user.tenant_id, _siblings(db, alert).order_by(desc(Alert.id)).limit(KNOWN_MOST).all(),
                     "person" if resolution == "benign" else "bad", now)
        # the whole notice: every open alert of this PC + this rule
        _siblings(db, alert).update({
            Alert.status: "resolved", Alert.resolution: resolution, Alert.resolved_by: user.id,
            Alert.resolved_at: now, Alert.resolve_note: _clean(note, 200),
        }, synchronize_session=False)
        db.commit()
        flash(request, tr("Recorded as “It was an ordinary operation”.") if resolution == "benign"
              else tr("Marked as handled."), "info")
    return RedirectResponse(back, 303)


@router.post("/alerts/{alert_id}/reopen")
def reopen_alert(
    alert_id: int, request: Request, csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    back = f"/alerts/{alert_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if alert and alert.status == "resolved" and alert.resolution != "quiet":
        if alert.resolution in ("benign", ai.FOLLOWED, known.RESOLUTION):
            # put back = it was not fine after all: its shape is not settled by itself any more
            known.remember(db, user.tenant_id, _siblings(db, alert).order_by(desc(Alert.id)).limit(KNOWN_MOST).all(), "bad")
        # one that a reading closed (app/ai.py, follow) and a person puts back stays for a person: marked,
        # so that the next reading of the same thing does not close it again
        _siblings(db, alert).update({
            Alert.status: "open", Alert.resolution: ai.KEPT if alert.resolution in ai.ENDED else "", Alert.resolved_by: None,
            Alert.resolved_at: None, Alert.resolve_note: "",
        }, synchronize_session=False)
        db.commit()
        flash(request, tr("Moved back to “To handle”."), "info")
    return RedirectResponse(back, 303)


# ---------------------------------------------------------------- PCs

def _isolation(db: Session, tid: int) -> dict[int, Command]:
    """agent id -> its latest isolate command (withdrawn ones aside)."""
    latest = (select(func.max(Command.id))
              .where(Command.tenant_id == tid, Command.kind == "isolate", Command.state != "canceled")
              .group_by(Command.agent_id))
    return {c.agent_id: c for c in db.query(Command).filter(Command.id.in_(latest))}


def _iso_state(cmd: Command | None, agent: Agent) -> str:
    """"" | "pending" (not picked up yet) | "on" (cut off) | "releasing" (cut off,
    the release is on its way) | "failed".

    A cut-off PC keeps talking to this server and says so in its heartbeat
    (agent.isolated). That is what counts, also for an isolation started on the
    PC itself. Only when the PC does not say (it cannot reach us while cut off,
    or an agent from before it reported) the state is inferred as before: it
    picked the command up and has been silent since.
    """
    if cmd and cmd.args == "on" and cmd.state == "pending":
        return "pending"
    if agent.isolated:
        return "releasing" if cmd and cmd.args == "off" and cmd.state in ("pending", "running") else "on"
    if not cmd or cmd.args != "on":
        return ""
    ref = cmd.sent_at or cmd.executed_at or cmd.created_at
    if cmd.state == "failed":
        return "failed" if utcnow() - ref < dt.timedelta(hours=24) else ""
    if agent.last_seen and agent.last_seen > ref + dt.timedelta(seconds=45):
        return ""
    return "on"


@dataclass
class PcRow:
    agent: Agent
    st: str        # dot class: ok | wait | bad | off
    text: str
    ok: bool       # counts as "守られています"
    iso: str
    open_important: bool
    shared: bool = False   # another machine reports with this PC's registration (devices.is_shared)


def _pc_rows(db: Session, tid: int, now: dt.datetime) -> list[PcRow]:
    agents = db.query(Agent).filter(Agent.tenant_id == tid, Agent.removed_at.is_(None)).all()
    iso = _isolation(db, tid)
    hot = attention.agents(db, tid)     # the same question the PCs themselves are answered with (app/attention.py)
    rows = []
    for a in agents:
        s = _iso_state(iso.get(a.id), a)
        silent = (now - a.last_seen).days if a.last_seen else None
        if s == "on":
            row = ("bad", tr("Disconnected from the network"), False)
        elif s == "pending":
            row = ("wait", tr("Sending the request to disconnect"), False)
        elif s == "releasing":
            row = ("wait", tr("Sending the release"), False)
        elif a.id in hot:
            row = ("bad", tr("Suspicious activity found"), False)
        elif s == "failed":
            row = ("bad", tr("Could not be disconnected"), False)
        elif a.sensor == "none":
            row = ("bad", tr("Monitoring has stopped"), False)
        elif silent is None:
            row = ("off", tr("No contact yet"), False)
        elif silent >= SILENT_DAYS:
            row = ("off", tr("No contact for {silent} days", silent=silent), False)
        else:
            row = ("ok", tr("Protected"), True)
        rows.append(PcRow(a, row[0], row[1], row[2], s, a.id in hot, devices.is_shared(a, now)))
    order = {"bad": 0, "wait": 1, "off": 2, "ok": 3}
    rows.sort(key=lambda r: (order[r.st], -(r.agent.last_seen.timestamp() if r.agent.last_seen else 0)))
    return rows


@router.get("/agents")
def agents_moved():
    return RedirectResponse("/pcs", 308)


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LINK_SHOWN_DAYS = 14     # a used or dead setup link stays in the list this long


def _base_url(request: Request) -> str:
    return settings.public_url or str(request.base_url).rstrip("/")


def _setup_links(db: Session, tid: int, now: dt.datetime) -> list[dict]:
    """The tenant's personal setup links: the open ones, and the recently used or ended."""
    since = now - dt.timedelta(days=LINK_SHOWN_DAYS)
    out = []
    for t in (db.query(EnrollmentToken)
              .filter(EnrollmentToken.tenant_id == tid, EnrollmentToken.max_uses == 1,
                      EnrollmentToken.invitee_name != "", EnrollmentToken.created_at >= since - dt.timedelta(days=31))
              .order_by(desc(EnrollmentToken.id)).limit(200)):
        st = setup_link.state(t, now)
        if st != "open" and t.created_at < since:
            continue
        out.append({"tok": t, "state": st,
                    "agent": db.get(Agent, t.agent_id) if t.agent_id else None})
    return out


@router.get("/pcs")
def pcs(user: User = Depends(current_user)):
    """The list of the PCs is the left side of the first page (and of every page of a PC)."""
    return RedirectResponse("/", 303)


ADD = "/pcs/add"                 # 「パソコンを追加する」: a page of its own, in two short parts
ADD_CODE = "/pcs/add?how=code"


@router.get("/pcs/add")
def pcs_add(request: Request, how: str = "", db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Adding a PC. Two ways, one at a time so that neither needs scrolling: a personal link
    for the person who uses the PC ("link"), or a registration code typed in by hand ("code").
    What was just made (a link, a code) is shown once, and picks the part that shows it."""
    now = utcnow()
    inst = installer.current()
    can_link = bool(inst) and _can_manage(user)
    made, has_code = None, False
    for f in request.session.get("_flash", []):
        if f.get("level") == "token":
            has_code = True
        if f.get("level") == "setup":
            # a link just made: its token is known only now (the session carried it over the redirect)
            try:
                tid_, raw = f["msg"].split(":", 1)
                tok = db.query(EnrollmentToken).filter(EnrollmentToken.id == int(tid_),
                                                       EnrollmentToken.tenant_id == user.tenant_id).first()
            except ValueError:
                tok = None
            if tok and setup_link.find(db, raw) is not None:
                link = f"{_base_url(request)}/setup/{raw}"
                tenant = db.get(Tenant, user.tenant_id)
                subject, body = setup_link.compose(tenant, user, tok, link, inst)
                made = {"tok": tok, "link": link, "subject": subject, "body": body,
                        "mailto": setup_link.mailto(tenant, user, tok, link) if tok.invitee_email else ""}
    if made and can_link:
        how = "link"
    elif has_code or not can_link or how == "code":
        how = "code"
    else:
        how = "link"
    return _page(request, db, user, "pcs_add.html", how=how, can_link=can_link,
                 enroll_days=max(1, settings.enroll_ttl_hours // 24),
                 enroll_hours=settings.enroll_ttl_hours, installer=inst,
                 setup_made=made, setup_links=_setup_links(db, user.tenant_id, now) if can_link else [],
                 setup_days=max(1, settings.setup_link_ttl_hours // 24), mail_ready=mailer.configured())


@router.post("/pcs/setup-link")
def make_setup_link(request: Request, name: str = Form(""), email: str = Form(""), mail: str = Form(""),
                    csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    """A personal setup link for one member of staff; optionally mailed to them by this server."""
    back = ADD
    if (r := _guard(request, user, csrf, back)):
        return r
    name, email = _clean(name, 40), email.strip()
    if not name:
        flash(request, tr("Enter the name of the person to send instructions to."), "error")
        return RedirectResponse(back, 303)
    if setup_link.names_a_link(name):
        flash(request, tr("A name cannot contain characters that make an address or link ( / : @ or a form like abc.com )."), "error")
        return RedirectResponse(back, 303)
    if email and (not EMAIL_RE.match(email) or len(email) > 255 or not email.isprintable()
                  or any(c in email for c in "<>\"',;")):
        flash(request, tr("The email address is not in a valid form."), "error")
        return RedirectResponse(back, 303)
    if not allow(f"setuplink:{user.tenant_id}", 100, 3600):
        flash(request, tr("Too many instructions were made. Wait a while."), "error")
        return RedirectResponse(back, 303)
    raw = new_setup_token()
    tok = EnrollmentToken(tenant_id=user.tenant_id, token_hash=sha256_hex(raw), created_by=user.id,
                          expires_at=utcnow() + dt.timedelta(hours=settings.setup_link_ttl_hours),
                          max_uses=1, invitee_name=name, invitee_email=email)
    db.add(tok)
    db.commit()
    if mail and email and mailer.configured():
        # Counted in the database, not in this process: a restart or a second worker must not
        # hand out a fresh allowance. Per organization and hour, and per address and day - this
        # server writes to people who never asked it to.
        hour, day = utcnow() - dt.timedelta(hours=1), utcnow() - dt.timedelta(days=1)
        mailed = db.query(func.count(EnrollmentToken.id)).filter(EnrollmentToken.tenant_id == user.tenant_id)
        if (mailed.filter(EnrollmentToken.mailed_at >= hour).scalar() >= settings.setup_mail_per_hour
                or not allow(f"setupmail:{user.tenant_id}", settings.setup_mail_per_hour, 3600)):
            flash(request, tr("Many emails were sent in the last hour, so this one was not sent. Send the text below with your own email."), "error")
        elif (db.query(func.count(EnrollmentToken.id))
              .filter(EnrollmentToken.invitee_email == email, EnrollmentToken.mailed_at >= day).scalar()
              >= settings.setup_mail_per_address_day):
            flash(request, tr("Instructions were sent to this email address several times in the last day. This one was not sent. Send the text below with your own email."), "error")
        else:
            tenant = db.get(Tenant, user.tenant_id)
            subject, body = setup_link.compose(tenant, user, tok, f"{_base_url(request)}/setup/{raw}",
                                               installer.current())
            try:
                mailer.send([email], subject, body)
            except Exception:   # the link exists either way: say so and let the admin send it
                flash(request, tr("The email to {name} could not be sent. Send the text below with your own email.", name=name), "error")
            else:
                tok.mailed_at = utcnow()
                db.commit()
                flash(request, tr("The instructions were emailed to {name} ({email}).", name=name, email=email), "info")
    flash(request, f"{tok.id}:{raw}", "setup")
    return RedirectResponse(back, 303)


@router.post("/pcs/setup-links/{link_id}/revoke")
def revoke_setup_link(link_id: int, request: Request, csrf: str = Form(""),
                      db: Session = Depends(get_db), user: User = Depends(current_user)):
    if (r := _guard(request, user, csrf, ADD)):
        return r
    tok = db.query(EnrollmentToken).filter(EnrollmentToken.id == link_id, EnrollmentToken.tenant_id == user.tenant_id,
                                           EnrollmentToken.max_uses == 1).first()
    if tok and setup_link.state(tok) == "open":
        tok.revoked = 1
        db.commit()
        flash(request, tr("The instructions for {inviteename} were revoked. This link can no longer be used to register.", inviteename=tok.invitee_name), "info")
    return RedirectResponse(ADD, 303)


@router.get("/download/installer")
def download_installer(request: Request, user: User = Depends(current_user)):
    """The installer for this console's PCs. Any signed-in member may take it (it does nothing
    without a registration code); nobody else can, so the file is not a public download."""
    inst = installer.current()
    if not inst:
        flash(request, tr("The installer is not ready yet. Ask sheepdog support."), "error")
        return RedirectResponse(ADD_CODE, 303)
    return FileResponse(inst.path, media_type=inst.media_type, filename=inst.name,
                        headers={"Cache-Control": "private, no-store"})


def _own_agent(db: Session, user: User, agent_id: int) -> Agent | None:
    """A PC of the signed-in person's organization that is on the list (not one taken off it)."""
    return db.query(Agent).filter(Agent.id == agent_id, Agent.tenant_id == user.tenant_id,
                                  Agent.removed_at.is_(None)).first()


def _no_pc(request: Request):
    flash(request, tr("That PC was not found."), "error")
    return RedirectResponse("/pcs", 303)


_CMD_WORDS = Words({
    ("isolate", "on"): N("Disconnect from the network"),
    ("isolate", "off"): N("Release the disconnection"),
})
# what was looked for is on the page of the search; which file, in 「隔離したファイル」
_KIND_WORDS = Words({"journal": N("Search the PC's records"), "vault": N("Quarantine, put back or delete a file"),
               "autoruns": N("Startup items: list, turn off, turn back on"), "apps": N("Running apps: list, prevent from starting, release")})
_STATE_WORDS = Words({"pending": N("Not received yet"), "running": N("Reached the PC"),
                "done": N("Done"), "failed": N("Could not be done"), "canceled": N("Canceled")})


def _result_note(c: Command) -> str:
    """What the PC answered, in words for the organization: why it could not be done.

    The PC's own phrases are written in src/upload.c (kill_result_text, and the
    isolate branch of poll_commands): keep the two in step. Nothing is added to
    a command that was carried out. The PC's own text stays in the page as a
    tooltip, for whoever supports the organization.
    """
    r = c.result or ""
    if c.state != "failed" or not r:
        return ""
    if c.kind == "kill":
        if r.startswith("no kernel sensor"):
            return tr("The part that stops apps is not running on this PC (it works only when the monitoring method is “Standard”)")
        if r.startswith("no such process"):
            return tr("The app with that number was no longer running")
        # "IOCTL failed err=5" is what agents before this wording sent for the same refusal
        if r.startswith("refused: protected") or r == "IOCTL failed err=5":
            return tr("It is an app Windows protects or cannot do without, so it cannot be stopped")
        if r.startswith("refused (pid<8"):
            return tr("sheepdog itself and the apps at the core of Windows cannot be stopped")
    if c.kind == "vault":
        from .. import vault
        return vault.note(r)
    if c.kind == "autoruns":
        from .. import autoruns
        return autoruns.note(r)
    if c.kind == "apps":
        from .. import apps
        return apps.note(r)
    if c.kind == "journal" or r == "unknown kind":
        from .lookup import result_note
        return result_note(c)
    if c.kind == "isolate":
        code = re.search(r"0x[0-9a-fA-F]{8}", r)
        tail = tr(" (Windows error {group})", group=code.group(0)) if code else ""
        if r.startswith("isolate failed"):
            return (tr("The PC keeps trying") if "keeps trying" in r else tr("Could not be disconnected ##short")) + tail
        if r.startswith("restore failed"):
            return tr("Could not be released") + tail
    return tr("Answer from the PC: {r}", r=r)


@router.get("/pcs/{agent_id}")
def pc_home(agent_id: int, request: Request,
            db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Home of one PC: how it stands, in the four tiles of the PC's own page, what it found
    lately, and cutting it off the network. (Its other parts: routes/pcview.py, routes/apps.py.)"""
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    rows = _pc_rows(db, user.tenant_id, now)
    items = [i for i in _items(db, user.tenant_id, "any", ACTIONABLE, limit=200) if i.alert.agent_id == agent.id][:3]
    # Another line with this PC's name: most often what is left of this same PC from before
    # sheepdog was installed on it again by a version that could not tell (no hw_id). Said on
    # the line that has been silent longer, where "take it off the list" is the answer.
    twin = None
    for r in rows:
        o = r.agent
        if (o.id != agent.id and o.hostname.lower() == agent.hostname.lower()
                and (o.last_seen or dt.datetime.min) > (agent.last_seen or dt.datetime.min)
                and not (agent.hw_id and o.hw_id and agent.hw_id != o.hw_id)):
            twin = o
            break
    from .pcview import day_counts, shown
    silent = (now - agent.last_seen).days if agent.last_seen else None
    return _pc_page(request, db, user, "pc_home.html", agent, "home", now=now, items=items,
                    counts=day_counts(db, user, agent, now), silent=silent, silent_days=SILENT_DAYS,
                    isolation_note=tr(ISOLATION_NOTE), update_note=update_note_text(agent.update_note or ""), twin=twin,
                    **shown(db, user, agent, "home", now))


def _cut_off(db: Session, user: User, agent: Agent) -> bool:
    """An isolation is under way or asked for: once the PC is off the list nobody can send it the release."""
    return _iso_state(_isolation(db, user.tenant_id).get(agent.id), agent) not in ("", "failed")


CUT_OFF_STAYS = N("A PC with a request to disconnect it from the network cannot be removed from the list. Release the disconnection first.")


@router.get("/pcs/{agent_id}/remove")
def remove_confirm(agent_id: int, request: Request,
                   db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between 「削除」 in the list and taking the PC off it: says which PC, and what follows."""
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if not _can_manage(user):
        flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse("/pcs", 303)
    if _cut_off(db, user, agent):
        flash(request, tr(CUT_OFF_STAYS), "error")
        return RedirectResponse(f"/pcs/{agent_id}", 303)
    return _page(request, db, user, "remove_confirm.html", agent=agent,
                 n_open=db.query(func.count(Alert.id)).filter(Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id,
                                                              Alert.status == "open").scalar())


@router.post("/pcs/{agent_id}/remove")
def remove_pc(
    agent_id: int, request: Request, sure: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Take a PC off the list: one that is no longer used, or what is left of a PC that was
    registered twice. Its key stops working and its open notices are closed; nothing is deleted,
    and the PC comes back with its history when sheepdog is installed on it again."""
    back = f"/pcs/{agent_id}/settings#remove"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if sure != "1":
        flash(request, tr("To remove it from the list, tick “may be removed” and press again."), "error")
        return RedirectResponse(back, 303)
    now = utcnow()
    if _cut_off(db, user, agent):
        flash(request, tr(CUT_OFF_STAYS), "error")
        return RedirectResponse(back, 303)
    label = pc_label(agent)
    agent.removed_at = now
    agent.key_hash = ""          # no key hashes to this: whatever still holds the old one is refused
    agent.update_first = 0
    db.query(Alert).filter(Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id, Alert.status == "open").update({
        Alert.status: "resolved", Alert.resolution: "handled", Alert.resolved_by: user.id,
        Alert.resolved_at: now, Alert.resolve_note: "パソコンを一覧から外しました",
    }, synchronize_session=False)
    db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                             Command.state == "pending").update({Command.state: "canceled"}, synchronize_session=False)
    db.commit()
    flash(request, tr("{label} was removed from the list. If sheepdog is installed on this PC again, it appears in the list again.", label=label), "info")
    return RedirectResponse("/pcs", 303)


# why a PC's last update did not work, for the organization (the agent's word: rollout.NOTES)
_UPDATE_NOTES = Words({
    "download": N("The new version could not be received. It is tried again automatically after a while."),
    "install": N("Switching to the new version did not finish. If restarting the PC does not help, tell sheepdog support."),
    "unsigned": N("sheepdog on this PC does not update automatically. Tell sheepdog support."),
})
_UPDATE_NOTE_REFUSED = (N("The file received could not be verified as the publisher's, so it was not installed. Monitoring continues with the current version. Tell sheepdog support."))


def update_note_text(note: str) -> str:
    if not note:
        return ""
    return _UPDATE_NOTES.get(note) or tr(_UPDATE_NOTE_REFUSED)


@router.post("/pcs/{agent_id}/update-first")
def set_update_first(
    agent_id: int, request: Request, first: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Mark a PC to take a new version before the others (rollout.py, "first")."""
    back = f"/pcs/{agent_id}/settings"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    agent.update_first = 1 if first == "1" else 0
    db.commit()
    flash(request, tr("This PC now receives new versions before other PCs.") if agent.update_first
          else tr("This PC now receives new versions at the same time as other PCs."), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/purpose")
def set_purpose(
    agent_id: int, request: Request, use: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """What a PC is mainly used for (app/purpose.py). Also the answer to what its person wished for."""
    back = f"/pcs/{agent_id}/settings"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if use not in purpose.ALL:
        flash(request, tr("Choose one of the three."), "error")
        return RedirectResponse(back, 303)
    purpose.choose(db, agent, use, user.id)
    db.commit()
    flash(request, tr("The main use of this PC was saved: {use}", use=purpose.NAMES[use]), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/name")
def rename_agent(
    agent_id: int, request: Request, display_name: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    back = f"/pcs/{agent_id}/settings"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    agent.display_name = _clean(display_name, 80)
    db.commit()
    flash(request, tr("The name of the person using it was saved."), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/kill")
def queue_kill(
    agent_id: int, request: Request, pid: str = Form(...), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    dest = f"/pcs/{agent_id}/settings"
    if (r := _guard(request, user, csrf, dest)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    try:
        pid_int = int(pid)
    except ValueError:
        pid_int = 0
    if pid_int < 8:
        flash(request, tr("Enter the app's number (PID) as a number of 8 or more."), "error")
        return RedirectResponse(dest, 303)
    db.add(Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="kill",
                   args=str(pid_int), created_by=user.id))
    db.commit()
    flash(request, tr("Asked {pclabel} to stop the app (number {pidint}).", pclabel=pc_label(agent), pidint=pid_int), "info")
    return RedirectResponse(dest, 303)


@router.get("/pcs/{agent_id}/isolate")
def isolate_confirm(agent_id: int, request: Request,
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between the button and the command: says what cannot be undone from here."""
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if not _can_manage(user):
        flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse(f"/pcs/{agent_id}", 303)
    return _page(request, db, user, "isolate_confirm.html", agent=agent, isolation_note=tr(ISOLATION_NOTE),
                 offline=not agent.last_seen or utcnow() - agent.last_seen > dt.timedelta(minutes=2))


@router.post("/pcs/{agent_id}/isolate")
def queue_isolate(
    agent_id: int, request: Request, state: str = Form(...), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    back = f"/pcs/{agent_id}"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if state not in ("on", "off"):
        flash(request, tr("The request is not valid."), "error")
        return RedirectResponse(back, 303)
    waiting = (db.query(Command)
               .filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                       Command.kind == "isolate", Command.state == "pending").all())
    if state == "off" and any(c.args == "on" for c in waiting):
        # not delivered yet: withdraw it, so the PC is never cut off at all
        for c in waiting:
            c.state = "canceled"
        db.commit()
        flash(request, tr("The request to disconnect was canceled. It did not reach the PC."), "info")
        return RedirectResponse(back, 303)
    if any(c.args == state for c in waiting):
        flash(request, tr("The same request has already been sent. Waiting for it to reach the PC."), "info")
        return RedirectResponse(back, 303)
    db.add(Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="isolate",
                   args=state, created_by=user.id))
    db.commit()
    if state == "on":
        late = not agent.last_seen or utcnow() - agent.last_seen > dt.timedelta(minutes=2)
        flash(request, sentences(
            tr("Asked for {pclabel} to be disconnected from the network.", pclabel=pc_label(agent)),
            tr("This PC does not seem to be connected right now. It will be disconnected the next time it connects.") if late
            else tr("It will be disconnected in about 10 seconds."),
            tr("To undo it, send the release from this PC's page.")), "info")
    else:
        flash(request, tr("Asked {pclabel} to release the disconnection. It is back in about a minute. If not, it has to be done on the PC.", pclabel=pc_label(agent)), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/enroll-code")
def make_token(request: Request, csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    if (r := _guard(request, user, csrf, ADD_CODE)):
        return r
    raw = new_enroll_code()
    db.add(EnrollmentToken(
        tenant_id=user.tenant_id,
        token_hash=sha256_hex(raw),
        created_by=user.id,
        expires_at=utcnow() + dt.timedelta(hours=settings.enroll_ttl_hours),
    ))
    db.commit()
    flash(request, format_enroll_code(raw), "token")
    return RedirectResponse(ADD_CODE, 303)


# ---------------------------------------------------------------- home

def _front(request: Request):
    """The home page of this address, for everybody (front.html). Not through render(): that puts a
    token into the session, and somebody who only reads needs no cookie."""
    sells = billing.ready()
    return templates.TemplateResponse(request, "front.html", {
        "here": "/", "sells": sells,
        "price": billing.yen(billing.price(settings.stripe_price_pc)) if sells else ""})


@router.get("/")
def home(request: Request, db: Session = Depends(get_db), user: User | None = Depends(visitor)):
    if user is None:
        return _front(request)
    tid = user.tenant_id
    now = utcnow()
    tenant = db.get(Tenant, tid)
    rows = _pc_rows(db, tid, now)
    open_items = _items(db, tid, "open", ACTIONABLE)
    important = [i for i in open_items if i.lv == "high"]
    check = [i for i in open_items if i.lv != "high"]

    # To do: what needs a person, most urgent first
    todo = []
    for i in important:
        todo.append({"lv": "high", "word": tr("Important"), "title": f"{pc_label(i.agent) if i.agent else tr('A PC')}: {i.text['title']}",
                     "sub": tr("{when} · needs a decision", when=when(i.alert.received_at, now)), "href": f"/alerts/{i.alert.id}",
                     "btn": tr("Handle it"), "primary": True})
    for r in rows:
        if r.iso == "on":
            todo.append({"lv": "mid", "word": tr("Check"), "title": tr("{pclabel} is disconnected from the network", pclabel=pc_label(r.agent)),
                         "sub": tr("Once you have confirmed it is safe, release the disconnection from this PC's page."), "href": f"/pcs/{r.agent.id}",
                         "btn": tr("See the PC"), "primary": False})
    for i in check:
        todo.append({"lv": "mid", "word": tr("Check"), "title": f"{pc_label(i.agent) if i.agent else tr('A PC')}: {i.text['title']}",
                     "sub": tr("{when} · check whether anyone recognizes it", when=when(i.alert.received_at, now)), "href": f"/alerts/{i.alert.id}",
                     "btn": tr("Check ##verb"), "primary": False})
    for r in rows:
        if r.agent.sensor == "none" and r.iso not in ("on", "releasing"):
            todo.append({"lv": "mid", "word": tr("Check"), "title": tr("Monitoring of {pclabel} has stopped", pclabel=pc_label(r.agent)),
                         "sub": tr("Suspicious activity cannot be found on this PC. Ask sheepdog support."),
                         "href": f"/pcs/{r.agent.id}", "btn": tr("See the PC"), "primary": False})
        elif r.st == "off" and r.agent.last_seen:
            todo.append({"lv": "mid", "word": tr("Check"), "title": tr("No contact from {pclabel} for {days} days", pclabel=pc_label(r.agent), days=(now - r.agent.last_seen).days),
                         "sub": tr("If it is only turned off, there is no problem."), "href": f"/pcs/{r.agent.id}",
                         "btn": tr("See the PC"), "primary": False})
    if not rows:
        todo.append({"lv": "info", "word": tr("Setup"), "title": tr("Add a PC to monitor"),
                     "sub": tr("Issue a registration code and enter it on the PC."), "href": ADD,
                     "btn": tr("See how to add one"), "primary": True})
    if _can_manage(user) and not tenant.solo and not (tenant.contact_name and tenant.contact_phone):
        todo.append({"lv": "info", "word": tr("Setup"), "title": tr("Register the administrator's contact"),
                     "sub": tr("Shown on staff PCs' pages as “who to contact for help”."), "href": "/settings#contact",
                     "btn": tr("Open Settings"), "primary": False})

    # Recent events
    agents = {r.agent.id: r.agent for r in rows}
    events = []
    for i in _items(db, tid, "any", ACTIONABLE, limit=8):
        who = pc_label(i.agent) if i.agent else tr("A PC")
        events.append((i.alert.received_at, f"{who}: {i.text['title']}",
                       ("wait", tr("To handle")) if i.open else ("ok", tr("Handled")), f"/alerts/{i.alert.id}"))
    for a in sorted(agents.values(), key=lambda a: a.enrolled_at, reverse=True)[:4]:
        events.append((a.enrolled_at, tr("{pclabel} was added", pclabel=pc_label(a)), None, f"/pcs/{a.id}"))
    for c in (db.query(Command).filter(Command.tenant_id == tid, Command.kind == "isolate", Command.args == "on",
                                       Command.state != "canceled").order_by(desc(Command.id)).limit(4)):
        if c.agent_id in agents:
            events.append((c.created_at, tr("A request was sent to disconnect {pclabel} from the network", pclabel=pc_label(agents[c.agent_id])),
                           None, f"/pcs/{c.agent_id}"))
    events.sort(key=lambda e: e[0], reverse=True)

    # This month in short (counts alerts, grouped the same way as the list)
    since = month_start_utc(now)
    month = (db.query(Alert.agent_id, Alert.rule_id, func.lower(Alert.level), Alert.status)
             .filter(Alert.tenant_id == tid, Alert.received_at >= since, func.lower(Alert.level).in_(ACTIONABLE),
                     Alert.resolution != "quiet")
             .group_by(Alert.agent_id, Alert.rule_id, func.lower(Alert.level), Alert.status, Alert.resolved_at).all())
    m_imp = sum(1 for r in month if r[2] in IMPORTANT)
    m_open = sum(1 for r in month if r[3] == "open")
    last_seen = max((r.agent.last_seen for r in rows if r.agent.last_seen), default=None)
    n_ok = sum(1 for r in rows if r.ok)
    return _page(request, db, user, "home.html", tenant=tenant, rows=rows, side=rows, sel=None, now=now, todo=todo, events=events[:8],
                 important=important, n_pcs=len(rows), n_ok=n_ok, last_seen=last_seen,
                 ai_invite=ai.invite(db, tid), n_wait=len(open_items),
                 month={"total": len(month), "important": m_imp, "check": len(month) - m_imp,
                        "open": m_open, "done": len(month) - m_open,
                        "label": i18n.month_name((now + dt.timedelta(minutes=settings.tz_offset_min)).month)})
