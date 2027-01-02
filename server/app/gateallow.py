"""「このスクリプトは止めない」: a script that a rule stops before it runs, and that is to run all the same.

A PC of a version that can do it (src/gatekeep.c) keeps three kinds of PowerShell script from running, and
says so in a notice. Where that was the organization's own script, its administrator - of an organization
of one, that person - lets it run from that notice, after a page that shows what the rule is about.

What is let run is that script and no other: it goes by the fingerprint (SHA-256) of its text, so one that
was changed by a letter is stopped again. One that was too long to be handed over whole has none, and cannot
be let run. The PC hears the list with every answer to its heartbeat, all of it each time, and "" when there
is none. Nobody at the PC can put one on it: its notice has no button for that, on purpose - a person who is
talked into running such a script would be talked into pressing it.

What a PC sends can be made up by who has taken it over: so a script is let run on that PC unless the
administrator says "on all of them".
"""
import re

from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from .models import Alert, GateAllow
from .quiet import fields_of

MAX_PER_TENANT = 100            # (the PC takes 200)
RULES = "ps_script_"
ACTS = (3, 4)                   # Alert.act: kept from running, the program ended with it / the script alone
_HASH = re.compile(r"^[0-9a-f]{64}$")


def hash_of(alert: Alert | None, fields: dict) -> str:
    """The fingerprint of the script this alert says was stopped; "" = it is none, or cannot be let run."""
    value = fields.get("ScriptHash")
    if alert is None or (alert.act or 0) not in ACTS or not (alert.rule_id or "").startswith(RULES):
        return ""
    return value if isinstance(value, str) and _HASH.match(value) else ""


def find(db: Session, tenant_id: int, agent_id: int | None, sha256: str) -> GateAllow | None:
    """What lets this script run on this PC, if something does (agent_id None: on all of them)."""
    q = db.query(GateAllow).filter(GateAllow.tenant_id == tenant_id, GateAllow.sha256 == sha256)
    q = q.filter(GateAllow.agent_id.is_(None) if agent_id is None else or_(GateAllow.agent_id.is_(None), GateAllow.agent_id == agent_id))
    return q.order_by(GateAllow.agent_id.isnot(None), GateAllow.id).first()


def of_notice(db: Session, tenant_id: int, agent_id: int, siblings) -> tuple[list[dict], bool]:
    """The scripts that were stopped in one notice (it holds everything a rule found on a PC), each once, the
    newest first: {"id": an alert of it, "path", "at", "ok": what lets it run or None}. And whether one of them
    was too long to have a fingerprint. Looked for in the newest 200."""
    out, seen, long = [], set(), False
    for a in siblings.filter(Alert.act.in_(ACTS)).order_by(desc(Alert.id)).limit(200):
        f = fields_of(a)
        sha = hash_of(a, f)
        long = long or not sha
        if sha and sha not in seen and len(out) < 10:
            seen.add(sha)
            path = f.get("ScriptPath")
            out.append({"id": a.id, "path": path[:520] if isinstance(path, str) else "", "at": a.received_at,
                        "ok": find(db, tenant_id, agent_id, sha)})
    return out, long


def for_agent(db: Session, agent) -> str:
    """The whole list for one PC, as its answer carries it."""
    rows = (db.query(GateAllow.sha256)
            .filter(GateAllow.tenant_id == agent.tenant_id, or_(GateAllow.agent_id.is_(None), GateAllow.agent_id == agent.id))
            .order_by(desc(GateAllow.id)).limit(2 * MAX_PER_TENANT))
    return " ".join(dict.fromkeys(r[0] for r in rows))
