"""Tenant console: Records received - everything the PCs sent as suspicious activity, one line each, as it arrived.

The pages of the notices put together what is the same (a PC + a rule) and show the content of the
newest one. This one leaves nothing out: each event has its own line with what it says (the
command, the file), and opens into every field as the PC sent it. An organization sees its own
only, and nothing is changed here: like the notices, all three roles may look.
"""
import json
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import desc, func, or_
from sqlalchemy.orm import Session

from .. import attention, decode, support
from ..db import get_db
from ..deps import current_user
from ..i18n import tr
from ..models import Agent, Alert, User
from ..plain import CHECK, IMPORTANT, explain, level_label, one_line, pc_label
from ..templating import flash
from .console import _page

router = APIRouter()

PER_PAGE = 50
Q_MAX = 100
FIELD_SHOWN = 2000        # characters of one field in the list; the page of the one line has all of it
LINE_SHOWN = 400          # ...and of what stands under its title

# what an event is about, in the order in which it says most
SAYS = ("CommandLine", "ScriptBlockText", "TargetFilename", "TargetObject", "ImageLoaded", "TargetImage",
        "QueryName", "DestinationHostname", "DestinationIp", "IpAddress", "Image", "SourceImage")
KINDS = ("important", "check", "note")


@dataclass
class Line:
    alert: Alert
    pc: str
    lv: str
    lv_word: str
    title: str
    app: str
    says: str
    fields: list        # (name in words or "", the name as sent, text, characters left out)
    decoded: list
    way: dict


def _fields(a: Alert) -> dict:
    try:
        f = json.loads(a.fields_json or "{}")
    except ValueError:
        return {}
    return {str(k): str(v) for k, v in f.items() if v not in (None, "")} if isinstance(f, dict) else {}


def _base(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def _lines(db: Session, tid: int, alerts: list, most: int | None) -> list[Line]:
    pcs = {a.id: a for a in db.query(Agent).filter(Agent.tenant_id == tid, Agent.id.in_({x.agent_id for x in alerts}))} if alerts else {}
    ways = attention.steps(db, tid, alerts)
    out = []
    for a in alerts:
        f = _fields(a)
        css, word = level_label(a.level)
        app = f.get("Image") or f.get("SourceImage") or ""
        says = next((f[k] for k in SAYS if f.get(k)), "")
        out.append(Line(
            alert=a, pc=pc_label(pcs[a.agent_id]) if a.agent_id in pcs else (a.host or tr("A PC")), lv=css, lv_word=word,
            title=explain(a.rule_id, a.category, a.level)["title"], app=_base(app)[:80],
            says=says[:LINE_SHOWN] + ("…" if len(says) > LINE_SHOWN else ""),
            fields=[(support.FIELD_WORDS.get(k) or "", k[:80], v if most is None else v[:most],
                     0 if most is None else max(0, len(v) - most)) for k, v in f.items()],
            decoded=decode.of_fields(f), way=ways[a.id]))
    return out


def _rules(db: Session, tid: int) -> list[dict]:
    """The rules that something arrived by, by their titles; two of one title are told apart by their names."""
    rows = (db.query(Alert.rule_id, func.max(Alert.category), func.max(Alert.level), func.count(Alert.id))
            .filter(Alert.tenant_id == tid).group_by(Alert.rule_id).all())
    out = [{"id": r, "title": explain(r, c, lv)["title"], "n": n} for r, c, lv, n in rows if r]
    titles = [x["title"] for x in out]
    for x in out:
        x["same"] = titles.count(x["title"]) > 1
    return sorted(out, key=lambda x: (x["title"], x["id"]))


@router.get("/received")
def received(request: Request, q: str = "", pc: str = "", rule: str = "", kind: str = "", before: str = "",
             db: Session = Depends(get_db), user: User = Depends(current_user)):
    tid = user.tenant_id
    q = one_line(q, Q_MAX).strip()
    kind = kind if kind in KINDS else ""
    rules = _rules(db, tid)
    rule = rule if any(r["id"] == rule for r in rules) else ""
    agents = db.query(Agent).filter(Agent.tenant_id == tid).order_by(Agent.id).all()
    agent = next((a for a in agents if str(a.id) == pc), None)

    cond = [Alert.tenant_id == tid]
    if agent:
        cond.append(Alert.agent_id == agent.id)
    if rule:
        cond.append(Alert.rule_id == rule)
    level = func.lower(Alert.level)
    if kind:
        cond.append(level.in_(IMPORTANT) if kind == "important" else level.in_(CHECK) if kind == "check"
                    else level.notin_(IMPORTANT + CHECK))
    if q:
        # the fields are kept as JSON: a "\" of a place is written as two there
        kept = json.dumps(q, ensure_ascii=False)[1:-1]
        cond.append(or_(Alert.fields_json.contains(kept, autoescape=True), Alert.title.contains(q, autoescape=True),
                        Alert.rule_id.in_([r["id"] for r in rules if q.lower() in r["title"].lower()])))
    total = db.query(func.count(Alert.id)).filter(*cond).scalar() or 0
    page = list(cond)
    older = before.isascii() and before.isdigit() and len(before) < 19
    if older:
        page.append(Alert.id < int(before))
    rows = db.query(Alert).filter(*page).order_by(desc(Alert.id)).limit(PER_PAGE + 1).all()
    more = len(rows) > PER_PAGE
    rows = rows[:PER_PAGE]
    asked = {k: v for k, v in (("q", q), ("pc", str(agent.id) if agent else ""), ("rule", rule), ("kind", kind)) if v}
    return _page(request, db, user, "received.html", lines=_lines(db, tid, rows, FIELD_SHOWN), one=False, total=total,
                 per_page=PER_PAGE, asked=asked, older=older, next_id=rows[-1].id if more else 0, rules=rules, agents=agents,
                 kinds=[("important", level_label("high")[1]), ("check", level_label("medium")[1]), ("note", level_label("low")[1])])


@router.get("/received/{alert_id}")
def received_one(alert_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    a = db.query(Alert).filter(Alert.id == alert_id, Alert.tenant_id == user.tenant_id).first()
    if not a:
        flash(request, tr("That record was not found."), "error")
        return RedirectResponse("/received", 303)
    return _page(request, db, user, "received.html", lines=_lines(db, user.tenant_id, [a], None), one=True)
