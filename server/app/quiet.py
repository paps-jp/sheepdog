"""「今後も問題なしにする」: the same thing, done by the same program, is not put before a person again.

A notice of the "Check" kind is often something the organisation does every day (a tool that
runs PowerShell with its command packed up, say). Marking it 「問題ない操作だった」 settles what
has arrived; this settles what will arrive: from then on an alert of the same rule, done by the
same program that was started by the same program, is stored as settled the moment it comes in
(Alert.resolution "quiet") and listed under 「問題なしにしたもの」, not under 「対応待ち」.

What "the same program" means: its file name and who signed it, as the PC found them when it
made the detection (the agent's src/who.c: Signer / ParentSigner / SourceSigner). Not its folder:
a program that updates itself is in a new folder every time, and the exception would stop
working the next day. So:

  * a program nobody signed, or whose signature Windows does not accept, cannot be excepted -
    a name alone is something anybody can give a file;
  * an alert of the "Important" kind cannot be excepted - those are mailed, and are looked at one by one;
  * what a PC sent before it knew who signed (an agent older than 1.0.2.13) has no such fields:
    the page says so, and the next one of its kind can be used.

The PC says who signed, and the PC is where the thing happened: somebody who already controls
that PC can make it say anything. This is a way to quieten what is known, not a defence.
"""
import json
import ntpath
from dataclasses import dataclass
from typing import Iterable, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from .i18n import tr
from .models import Alert, Quiet
from .plain import CHECK, is_private, one_line

MAX_PER_TENANT = 200        # exceptions an organisation can have at a time
SETTLE_AT_ONCE = 5000       # open alerts looked through when one is made


@dataclass
class Who:
    """The programs an alert names, as far as an exception needs them."""
    actor_name: str = ""
    actor_signer: str = ""
    actor_place: str = ""
    starter_name: str = ""
    starter_signer: str = ""
    starter_place: str = ""
    has_starter: bool = False       # the event is of a kind that names what started the program

    @property
    def known(self) -> bool:
        """Both programs are named and signed (the starter only where the event has one)."""
        if not (self.actor_name and self.actor_signer):
            return False
        return not self.has_starter or bool(self.starter_name and self.starter_signer)

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.actor_name, self.actor_signer, self.starter_name, self.starter_signer)


def _name(place: str) -> str:
    return ntpath.basename(place.replace("/", "\\")).strip().lower()[:120]


def _word(fields: dict, name: str, limit: int) -> str:
    value = fields.get(name)
    return one_line(value, limit) if isinstance(value, str) else ""


def who(fields) -> Who:
    """Which program did it and which started that one, out of an alert's fields."""
    if not isinstance(fields, dict):
        return Who()
    out = Who()
    place = _word(fields, "Image", 520)
    if place:
        out.actor_place, out.actor_signer = place, _word(fields, "Signer", 200)
        out.has_starter = bool(_word(fields, "ParentImage", 520) or _word(fields, "ParentProcessId", 20))
        out.starter_place, out.starter_signer = _word(fields, "ParentImage", 520), _word(fields, "ParentSigner", 200)
    else:
        # one program reaching into another: the one that reached
        out.actor_place, out.actor_signer = _word(fields, "SourceImage", 520), _word(fields, "SourceSigner", 200)
    out.actor_name, out.starter_name = _name(out.actor_place), _name(out.starter_place)
    return out


def fields_of(alert: Alert) -> dict:
    try:
        f = json.loads(alert.fields_json or "{}")
    except ValueError:
        return {}
    return f if isinstance(f, dict) else {}


HIDDEN_RULES = "invisible_code"     # what is found in a file is about the file, not about the (signed) program that wrote it
SCRIPT_RULES = "ps_script_"         # what a script did: the program is PowerShell itself, and an exception would hide every script


def can_except(level: str, rule_id: str = "", private: int | None = 0) -> bool:
    return (level or "").lower() in CHECK and not is_private(rule_id, private) and not (rule_id or "").startswith((HIDDEN_RULES, SCRIPT_RULES))


def why_not(alert: Alert, w: Who) -> str:
    """"" = an exception can be made from this alert; otherwise the reason, for the page."""
    if (alert.rule_id or "").startswith(HIDDEN_RULES):
        return tr("Notices about characters that cannot be seen are to be checked one by one, so they cannot be marked as no problem together.")
    if (alert.rule_id or "").startswith(SCRIPT_RULES):
        return tr("Notices about what a script did are to be checked one by one, so they cannot be marked as no problem together.")
    if not can_except(alert.level, alert.rule_id, alert.private):
        return tr("“Important” notices are to be checked one by one, so they cannot be marked as no problem together.")
    if not w.actor_name:
        return tr("This notice does not carry the name of the app that did it, so it cannot be told whether it is the same one.")
    if not w.actor_signer and not w.starter_signer:
        return (tr("This notice does not carry the app's signature (who made it). It can be chosen for notices that arrive after sheepdog on the PC is the new version (1.0.2.13 or later). An unsigned app cannot be told apart by name alone, so it cannot be marked as no problem."))
    if not w.actor_signer:
        return tr("“{actorname}” has no signature Windows can verify. The name alone cannot tell whether it is the same app, so it cannot be marked as no problem.", actorname=w.actor_name)
    if w.has_starter and not w.starter_name:
        return tr("What launched this app could not be determined (the app ended at once). It can be chosen when the same notice arrives next time.")
    if w.has_starter and not w.starter_signer:
        return tr("“{startername}”, which launched it, has no signature Windows can verify. The name alone cannot tell it apart, so it cannot be marked as no problem.", startername=w.starter_name)
    return ""


def short_why(alert: Alert, w: Who) -> str:
    """The same, in a few words, for a line of a list."""
    if (alert.rule_id or "").startswith(HIDDEN_RULES):
        return tr("Notices about characters that cannot be seen are excluded")
    if (alert.rule_id or "").startswith(SCRIPT_RULES):
        return tr("Notices about what a script did are excluded")
    if not can_except(alert.level, alert.rule_id, alert.private):
        return tr("“Important” notices are excluded")
    if not w.actor_name:
        return tr("The app's name is missing")
    if not w.actor_signer and not w.starter_signer:
        return tr("No signature information (it arrived before sheepdog 1.0.2.13, or the app is unsigned)")
    if not w.actor_signer:
        return tr("“{actorname}” is unsigned, so it cannot be chosen", actorname=w.actor_name)
    if w.has_starter and not w.starter_name:
        return tr("The app that launched it is not known, so it cannot be chosen")
    if w.has_starter and not w.starter_signer:
        return tr("“{startername}”, which launched it, is unsigned, so it cannot be chosen", startername=w.starter_name)
    return ""


def breakdown(alerts: Iterable[Alert], shown: int = 6) -> tuple[list[dict], int]:
    """A notice is every alert of one rule on one PC; which programs did it differs. The alerts
    by who did it: (the groups with the most first - who, how many, the newest one's id, why it
    cannot be excepted - and how many alerts are in groups not shown)."""
    groups: dict[tuple, dict] = {}
    for a in alerts:
        w = who(fields_of(a))
        g = groups.get(w.key + (w.has_starter,))
        if g is None:
            g = groups[w.key + (w.has_starter,)] = {"who": w, "n": 0, "id": a.id, "why_not": short_why(a, w)}
        g["n"] += 1
        g["id"] = max(g["id"], a.id)
    out = sorted(groups.values(), key=lambda g: (bool(g["why_not"]), -g["n"], -g["id"]))
    return out[:shown], sum(g["n"] for g in out[shown:])


def wide(w: Who) -> bool:
    """Both programs are Microsoft's own: the same pair is on every PC, and is used in attacks too."""
    if not w.has_starter:
        return w.actor_signer.lower().startswith("microsoft")
    return w.actor_signer.lower().startswith("microsoft") and w.starter_signer.lower().startswith("microsoft")


def matches(q: Quiet, agent_id: int, rule_id: str, level: str, w: Who) -> bool:
    return (q.rule_id == rule_id and (q.agent_id is None or q.agent_id == agent_id) and can_except(level, rule_id)
            and w.known and q.actor_name == w.actor_name and q.actor_signer == w.actor_signer
            and q.starter_name == w.starter_name and q.starter_signer == w.starter_signer)


def find(rows: Iterable[Quiet], agent_id: int, rule_id: str, level: str, fields) -> Optional[Quiet]:
    """The exception an arriving alert falls under, if any (one PC's own before the whole organisation's)."""
    hit = None
    w = None
    for q in rows:
        if q.rule_id != rule_id:
            continue
        if w is None:
            w = who(fields)
            if not w.known:
                return None
        if matches(q, agent_id, rule_id, level, w) and (hit is None or (hit.agent_id is None and q.agent_id is not None)):
            hit = q
    return hit


def of_tenant(db: Session, tid: int) -> list[Quiet]:
    return db.query(Quiet).filter(Quiet.tenant_id == tid).order_by(Quiet.id).all()


def settle(alert: Alert, q: Quiet) -> None:
    """File an alert under an exception. Every alert of one exception has the same time of
    settling, so that the list groups them into one line per PC."""
    alert.status, alert.resolution = "resolved", "quiet"
    alert.resolved_by, alert.resolved_at = q.created_by, q.created_at
    alert.resolve_note, alert.quiet_id = "", q.id


def settle_open(db: Session, q: Quiet) -> int:
    """The open alerts an exception that was just made covers. Returns how many."""
    cond = [Alert.tenant_id == q.tenant_id, Alert.rule_id == q.rule_id, Alert.status == "open"]
    if q.agent_id is not None:
        cond.append(Alert.agent_id == q.agent_id)
    n = 0
    for a in db.query(Alert).filter(*cond).order_by(Alert.id.desc()).limit(SETTLE_AT_ONCE):
        if matches(q, a.agent_id, a.rule_id, a.level, who(fields_of(a))):
            settle(a, q)
            n += 1
    return n


def revoke(db: Session, q: Quiet, user_id: int, now) -> int:
    """Take an exception back: nothing is filed under it any more. What was, stays settled - as
    「問題ない操作だった」, said by whoever made the exception - and is listed as handled."""
    n = (db.query(Alert).filter(Alert.tenant_id == q.tenant_id, Alert.quiet_id == q.id)
         .update({Alert.resolution: "benign", Alert.quiet_id: None,
                  Alert.resolve_note: "「今後も問題なしにする」の設定で記録 (設定は取り消し済み)"},
                 synchronize_session=False))
    db.delete(q)
    return n


def counts(db: Session, tid: int) -> dict[int, tuple[int, Optional[int], object]]:
    """Per exception: how many alerts were filed under it, the newest one's id and time."""
    return {qid: (n, newest, at) for qid, n, newest, at in
            db.query(Alert.quiet_id, func.count(Alert.id), func.max(Alert.id), func.max(Alert.received_at))
            .filter(Alert.tenant_id == tid, Alert.quiet_id.isnot(None)).group_by(Alert.quiet_id)}


def same(db: Session, tid: int, agent_id: Optional[int], rule_id: str, w: Who) -> Optional[Quiet]:
    """An exception that says exactly this already."""
    q = db.query(Quiet).filter(Quiet.tenant_id == tid, Quiet.rule_id == rule_id,
                               Quiet.actor_name == w.actor_name, Quiet.actor_signer == w.actor_signer,
                               Quiet.starter_name == w.starter_name, Quiet.starter_signer == w.starter_signer)
    q = q.filter(Quiet.agent_id.is_(None)) if agent_id is None else q.filter(Quiet.agent_id == agent_id)
    return q.first()
