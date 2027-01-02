"""What a PC is mainly used for: everyday work, development, or IT administration.

A PC where programs are written gives notices that a PC for documents and mail never does (a
development tool starts a hundred commands an hour, some of them packed up). Whoever answers for
the PC says once which of the three it is. That changes how notices of the "Check" kind are put
before people, and nothing else:

  work    as it always was. So is a PC of which nothing has been said.
  dev     what a development app started (DEV_APPS, by name AND signer) is stored as settled.
  admin   a command of the administrator's tools (ADMIN_TOOLS) is put before people once a day for
          each rule: while somebody (or a reading) called one of the last 24 hours fine, the next
          ones of that rule on that PC are stored as settled.

What it never changes: an important notice; a rule of the heavy kind (known.HEAVY); a private one;
a command that is seen to do something that matters (risky()), or that cannot be read; a shape
somebody called bad. All of it is still found, sent, stored and listed: it is the asking that is
left out. Whoever takes over a PC like that gains the quiet about "Check" notices, and no more.

Who says it: the person at the PC is asked once, on its own page (POST /api/v1/purpose), and that
holds at once. An organization's administrators can choose too, on the PC's page of the console, and
theirs goes first (Agent.purpose_held): from then on the person can only wish for another one, which
is shown to the administrators. Every change, and every wish, is a row of PurposeLog.
"""
import datetime as dt
import logging

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import decode, known, quiet
from .i18n import N, Words
from .models import Agent, Alert, PurposeLog, Tenant, utcnow
from .plain import CHECK

log = logging.getLogger("sheepdog.purpose")

WORK, DEV, ADMIN = "1", "2", "3"        # as the PC says and hears them (src/purpose.c)
ALL = (WORK, DEV, ADMIN)
NAMES = Words({WORK: N("Everyday work"), DEV: N("Development"), ADMIN: N("IT administration")})
SKIP = "0"                              # "not now": the PC does not ask again

NOTE_DEV = "開発・制作に使うパソコンで、開発アプリから始まった動きです"      # Alert.resolve_note (i18n.STORED_NOTES)
NOTE_ADMIN = "システム管理に使うパソコンで、同じ種類の動きを 1 日以内に確かめています"
NOTES = (NOTE_DEV, NOTE_ADMIN)
# what the AI is told of it (ai.payload). Background, never a reason by itself
READER = {DEV: "software development or content production (said by whoever looks after this PC). Background only: it can explain why "
               "developer tools run commands here. It is not evidence that this record is harmless, and never by itself a reason for \"safe\".",
          ADMIN: "administration of other PCs and servers (said by whoever looks after this PC). Background only: it can explain why "
                 "management tools are used here. It is not evidence that this record is harmless, and never by itself a reason for \"safe\"."}
DAY = dt.timedelta(hours=24)
SHOWN = 5                               # changes the PC's page lists

# A development app, by its file name and how its signer's name begins. A name alone is something
# anybody can give a file; the signer is what Windows found (src/who.c).
DEV_APPS = {
    "code.exe": "microsoft corporation", "code - insiders.exe": "microsoft corporation", "devenv.exe": "microsoft corporation",
    "claude.exe": "anthropic", "cursor.exe": "anysphere", "windsurf.exe": "exafunction",
    "idea64.exe": "jetbrains", "pycharm64.exe": "jetbrains", "webstorm64.exe": "jetbrains", "phpstorm64.exe": "jetbrains",
    "rider64.exe": "jetbrains", "clion64.exe": "jetbrains", "goland64.exe": "jetbrains", "rubymine64.exe": "jetbrains",
    "studio64.exe": "google", "githubdesktop.exe": "github",
}
ADMIN_TOOLS = ("powershell.exe", "pwsh.exe", "cmd.exe", "net.exe", "net1.exe", "sc.exe", "schtasks.exe", "wmic.exe", "reg.exe",
               "netsh.exe", "mmc.exe", "nltest.exe", "whoami.exe", "systeminfo.exe", "tasklist.exe", "quser.exe",
               "psexec.exe", "psexec64.exe")
_MATTERS = {"stay", "secrets", "blind", "destroy", "reach"}     # decode.DOES


def risky(fields: dict) -> bool:
    """The commands of a detection are seen to do something that is put before a person whatever
    the PC is used for: staying on the PC, getting at passwords, switching protection off, wiping,
    reaching into other PCs, or fetching something and running it. So is what cannot be read."""
    if decode.hides(fields):
        return True
    for _, d in decode.of_fields(fields):
        if d.unreadable or any(l.how == decode.HOW_EXE for l in d.layers):
            return True
    seen = set(decode.does(fields))
    return bool(seen & _MATTERS) or {"fetch", "run"} <= seen


def by_dev_app(fields: dict) -> bool:
    """A development app did it, or started what did (shells stepped over, as known._root does)."""
    w = quiet.who(fields)
    for name, signer in ((w.actor_name, w.actor_signer), known.root(fields) or ("", "")):
        begins = DEV_APPS.get(name)
        if begins and signer.lower().startswith(begins):
            return True
    return False


def by_admin_tool(fields: dict) -> bool:
    w = quiet.who(fields)
    return w.actor_name in ADMIN_TOOLS and bool(w.actor_signer)


def _looked_at_today(db: Session, agent: Agent, rule_id: str, now: dt.datetime) -> bool:
    """Somebody, or a reading, called one of this rule on this PC fine within the day - and nobody
    called one of them a problem. What was settled by itself does not count: nobody looked at it."""
    rows = {r for (r,) in db.query(Alert.resolution).filter(
        Alert.tenant_id == agent.tenant_id, Alert.agent_id == agent.id, Alert.rule_id == rule_id,
        Alert.status == "resolved", Alert.received_at > now - DAY).distinct()}
    return not rows & {"handled", "ai_danger"} and bool(rows & {"benign", "ai"})


def settle(db: Session, agent: Agent, rows: list, now: dt.datetime | None = None) -> int:
    """Alerts that are being stored (not yet flushed): the ones the PC's use speaks for are stored
    as settled. Returns how many. The caller commits."""
    if agent.purpose not in (DEV, ADMIN):
        return 0
    now, n, today = now or utcnow(), 0, {}
    for a in rows:
        if (a.status or "open") != "open" or a.resolution or (a.level or "").lower() not in CHECK or a.private \
                or known.heavy(a.rule_id, a.level):
            continue
        fields = quiet.fields_of(a)
        if not (by_dev_app(fields) if agent.purpose == DEV else by_admin_tool(fields)):
            continue
        if risky(fields) or known.refused(db, agent.tenant_id, a):
            continue
        if agent.purpose == ADMIN:
            if a.rule_id not in today:
                today[a.rule_id] = _looked_at_today(db, agent, a.rule_id, now)
            if not today[a.rule_id]:
                continue
        a.status, a.resolution, a.resolved_by, a.resolved_at = "resolved", known.RESOLUTION, None, now
        a.resolve_note = NOTE_DEV if agent.purpose == DEV else NOTE_ADMIN
        n += 1
    return n


def settle_safely(db: Session, agent: Agent, rows: list) -> int:
    """settle() for the path that stores alerts: whatever goes wrong here, they are stored as they came."""
    try:
        with db.begin_nested(), db.no_autoflush:
            return settle(db, agent, rows)
    except Exception:
        log.exception("purpose: could not look at the arriving alerts")
        return 0


# ---------------------------------------------------------------- saying which it is

def _note(db: Session, agent: Agent, kind: str, use: str, by: int | None) -> None:
    db.add(PurposeLog(tenant_id=agent.tenant_id, agent_id=agent.id, kind=kind, was=agent.purpose or "", use=use, by_user=by, at=utcnow()))


def choose(db: Session, agent: Agent, use: str, by: int | None = None) -> bool:
    """It holds from now on. by = the administrator, whose choice then goes first; None = the person at the PC.
    True = this changed something. The caller commits."""
    changed = use != (agent.purpose or WORK) or bool(agent.purpose_wish)
    if changed:
        _note(db, agent, "set", use, by)
    agent.purpose, agent.purpose_wish = use, ""
    if by is not None:
        agent.purpose_held = "1"
    agent.purpose_said_at = agent.purpose_said_at or utcnow()
    return changed


def held(agent: Agent, tenant: Tenant | None) -> bool:
    """An organization's administrator chose: the person at the PC does not undo that, and may wish."""
    return bool(tenant and not tenant.solo and agent.purpose_held)


def from_pc(db: Session, agent: Agent, tenant: Tenant, use: str) -> None:
    """What the person at the PC chose on its page. The caller commits."""
    agent.purpose_said_at = agent.purpose_said_at or utcnow()
    if use == SKIP:
        return
    if not held(agent, tenant):
        choose(db, agent, use)
        return
    wish = "" if use == (agent.purpose or WORK) else use        # wishing for what holds takes a wish back
    if wish != (agent.purpose_wish or ""):
        if wish:
            _note(db, agent, "wish", wish, None)
        agent.purpose_wish = wish


def for_agent(agent: Agent, tenant: Tenant | None) -> dict:
    """The same, as the PC hears it with every heartbeat. purpose_ask: nobody has said it yet, so the
    person at the PC is asked. purpose_held: an administrator chose, so the person can only wish."""
    fixed = held(agent, tenant)
    return {"purpose": agent.purpose or WORK, "purpose_wish": agent.purpose_wish or "" if fixed else "",
            "purpose_ask": "1" if tenant and agent.purpose_said_at is None else "0", "purpose_held": "1" if fixed else "0"}


def history(db: Session, agent: Agent) -> list:
    return (db.query(PurposeLog).filter(PurposeLog.tenant_id == agent.tenant_id, PurposeLog.agent_id == agent.id)
            .order_by(PurposeLog.id.desc()).limit(SHOWN).all())


def quieted(db: Session, agent: Agent) -> int:
    """Notices of the last 30 days that were only recorded because of this."""
    return (db.query(func.count(Alert.id)).filter(Alert.tenant_id == agent.tenant_id, Alert.agent_id == agent.id,
            Alert.resolve_note.in_(NOTES), Alert.received_at > utcnow() - dt.timedelta(days=30)).scalar() or 0)
