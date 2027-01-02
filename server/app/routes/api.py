"""Agent-facing JSON API: enroll, alert ingest, heartbeat. Bearer API key auth."""
import datetime as dt
import json
import logging
import re
from types import SimpleNamespace

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import ai, apps, attention, autoruns, decode, devices, gateallow, icons, journal, known, netblock, netpolicy, notify, pcview, purpose, quiet, rollout, support, vault
from ..config import settings
from ..db import get_db
from ..deps import current_agent, local_key, update_taker
from ..models import Agent, Alert, AppList, Command, EnrollmentToken, LocalPc, Lookup, PcView, StartList, Stored, Tenant, utcnow
from ..plain import is_private
from ..ratelimit import allow
from ..schemas import AlertsIn, CommandDataIn, CommandOut, CommandResultIn, DiagIn, EnrollIn, EnrollOut, HeartbeatIn, PurposeIn, ShareIn, StartIn, UpdatesIn
from ..security import new_secret, normalize_enroll_code, sha256_hex
from . import start as start_pc

router = APIRouter(prefix="/api/v1")
log = logging.getLogger("sheepdog")

FIELDS_MAX = 65000      # bytes of JSON kept with one alert (the column takes 65,535)


def _fields_json(fields: dict) -> str:
    """An alert's fields as JSON that fits the column and is still JSON. Cutting the text at
    the limit left half a document, which reads back as no fields at all; instead the longest
    values are shortened (and the alert says so) until the whole fits. A PC sends up to 32 KB
    of one command (app/decode.py CUT_FIELD): that fits, unless most of it has to be written
    as two letters in JSON - then its end goes, and the alert says that the command is cut."""
    def size(t: str) -> int:
        return len(t.encode("utf-8", "surrogatepass"))

    text = json.dumps(fields, ensure_ascii=False)
    if size(text) <= FIELDS_MAX:
        return text
    small = {str(k)[:120]: (v if isinstance(v, (int, float, bool)) or v is None else str(v)) for k, v in list(fields.items())[:60]}
    for limit in (24000, 16000, 8000, 2000, 500, 120):
        if isinstance(small.get("CommandLine"), str) and len(small["CommandLine"]) > limit:
            small[decode.CUT_FIELD] = "true"
        small = {k: (v[:limit] if isinstance(v, str) else v) for k, v in small.items()}
        small["Truncated"] = "true"
        text = json.dumps(small, ensure_ascii=False)
        if size(text) <= FIELDS_MAX:
            return text
    return json.dumps({"Truncated": "true"})


@router.post("/enroll", response_model=EnrollOut)
def enroll(request: Request, body: EnrollIn, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "?"
    if not allow(f"enroll:{ip}", 20, 300):
        raise HTTPException(429, "too many enrollment attempts")
    # a typed code is matched in canonical form; anything else is an older long token
    presented = normalize_enroll_code(body.token) or body.token
    tok = db.query(EnrollmentToken).filter(
        EnrollmentToken.token_hash == sha256_hex(presented)
    ).first()
    if not tok or tok.revoked or tok.expires_at < utcnow():
        raise HTTPException(401, "invalid or expired enrollment token")
    if tok.max_uses:
        # a personal setup link registers one PC. Counted in the database, in one statement,
        # so two PCs presenting the same link at the same moment cannot both get in.
        took = db.query(EnrollmentToken).filter(
            EnrollmentToken.id == tok.id, EnrollmentToken.uses < EnrollmentToken.max_uses,
        ).update({EnrollmentToken.uses: EnrollmentToken.uses + 1}, synchronize_session=False)
        if took != 1:
            db.rollback()
            raise HTTPException(401, "invalid or expired enrollment token")
    key = new_secret()
    now = utcnow()
    hw, os_id = devices.clean(body.hw), devices.clean(body.os_id)
    hostname = "".join(ch for ch in (body.hostname or "") if ch.isprintable()).strip()[:255] or "unknown"
    person = "".join(ch for ch in body.user if ch.isprintable()).strip()[:80]
    if db.query(Tenant.solo).filter(Tenant.id == tok.tenant_id).scalar():
        person = ""         # one person's own PCs: nobody to tell whose it is (the setup window does not send it either)
    # The same machine registering again (sheepdog removed and installed again, Windows installed
    # again) keeps its row and its history, with a new key: one PC is one line on the list.
    agent = devices.same_pc(db, tok.tenant_id, hw, os_id)
    if agent:
        agent.hostname = hostname
        # the admin named the person when making the link; otherwise the name it already has
        agent.display_name = (tok.invitee_name or agent.display_name or person)[:80]
        agent.key_hash = sha256_hex(key)
        agent.os, agent.version = body.os, body.version
        agent.last_seen = now
        agent.removed_at = None
        agent.dup_hw, agent.dup_at = "", None
        agent.update_note, agent.update_note_at = "", None
    else:
        agent = Agent(
            tenant_id=tok.tenant_id,
            hostname=hostname,
            # the admin named the person when making the link; otherwise the Windows user name
            display_name=(tok.invitee_name or person)[:80],
            key_hash=sha256_hex(key),
            os=body.os,
            version=body.version,
            last_seen=now,
        )
        db.add(agent)
    agent.hw_id, agent.os_id = hw, os_id
    agent.hw_seen_at = now if hw else None
    if re.fullmatch(r"\d{4}-\d\d-\d\d", body.terms):
        agent.terms_ver, agent.terms_at = body.terms, now
    if tok.max_uses:
        db.flush()
        db.query(EnrollmentToken).filter(EnrollmentToken.id == tok.id).update(
            {EnrollmentToken.agent_id: agent.id}, synchronize_session=False)
    db.commit()
    tenant = db.get(Tenant, tok.tenant_id)
    if tenant and tenant.solo and settings.support_chat and (
            body.share == "1" or (body.share == "0" and tenant.share_said_at is None)):
        # Asked in the setup window. A tick left out on a second PC does not take back the earlier yes.
        support.share(db, tenant, body.share == "1")
    return EnrollOut(agent_id=agent.id, agent_key=key)


@router.post("/start")
def start_ready(request: Request, body: StartIn, db: Session = Depends(get_db)):
    """The setup window asks whether its PC was taken on the page it opened (start.py). No key:
    what it names is a hash, and the answer is yes or no. It asks every 3 seconds."""
    ip = request.client.host if request.client else "?"
    if not allow(f"start-ready:{ip}", 600, 300):
        raise HTTPException(429, "too many questions")
    return {"ready": "1" if start_pc.ready(db, body.id) else "0"}


@router.post("/alerts")
def ingest(
    body: AlertsIn,
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    if len(body.alerts) > settings.max_alerts_per_post:
        raise HTTPException(413, "too many alerts in one request")
    # The agent drops an alert from its queue only after a 2xx, so a response lost on
    # the way makes it send the same alert again. Its timestamps have millisecond
    # resolution: the same time, rule and event from the same PC is that resend, and
    # storing it twice would double the count on the screen and in the mail.
    seen = set()
    times = {a.time[:40] for a in body.alerts if a.time}
    if times:
        seen.update(tuple(r) for r in
                    db.query(Alert.ts, Alert.rule_id, Alert.event_id, Alert.fields_json)
                    .filter(Alert.agent_id == agent.id, Alert.ts.in_(times)))
    rows = []
    quiets = quiet.of_tenant(db, agent.tenant_id) if body.alerts else []   # 「今後も問題なしにする」 (app/quiet.py)
    for a in body.alerts:
        ts = a.time[:40]
        fields_json = _fields_json(a.fields)
        key = (ts, a.rule_id, a.event_id, fields_json)
        if ts:   # without a time there is nothing to tell a resend from a second event
            if key in seen:
                continue
            seen.add(key)
        rows.append(Alert(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            ts=ts,
            rule_id=a.rule_id,
            title=a.title,
            level=a.level,
            category=a.category,
            event_id=a.event_id,
            host=(a.host or agent.hostname)[:255],
            fields_json=fields_json,
            private=int(is_private(a.rule_id, a.private)),
            act=a.act if a.act in (1, 2, 3, 4) else 0,
        ))
        under = quiet.find(quiets, agent.id, a.rule_id, a.level, a.fields) if quiets and not rows[-1].private else None
        if under:
            quiet.settle(rows[-1], under)       # stored, as settled: not put before a person again
    # what was judged fine before, in the same shape, is stored as settled too (app/known.py)
    known.settle_safely(db, agent.tenant_id, rows)
    # ...and what goes without asking on a PC that is used for development or administration
    purpose.settle_safely(db, agent, rows)
    db.add_all(rows)
    db.flush()   # ids are needed for the link in the mail
    to_mail = notify.collect(db, agent, rows)
    agent.last_seen = utcnow()
    db.commit()
    if to_mail:
        # after the response: a slow mail server must not hold up the agent
        background.add_task(notify.deliver, to_mail, str(request.base_url))
    try:
        # a notice that is new is read by the AI, where the organization uses that (app/ai.py)
        for analysis_id in ai.on_arrival(db, agent, rows):
            background.add_task(ai.run, analysis_id)
    except Exception:       # the alerts are stored: a reading that cannot be asked for loses none
        log.exception("ai: could not ask for a reading")
        db.rollback()
    return {"stored": len(rows)}   # resends are accepted (2xx) but not stored again


@router.post("/heartbeat")
def heartbeat(
    body: HeartbeatIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    agent.last_seen = utcnow()
    devices.seen(agent, devices.clean(body.hw), devices.clean(body.os_id), agent.last_seen)
    if body.version:
        agent.version = body.version[:40]
    if body.sensor in ("kernel", "sysmon", "none"):
        agent.sensor = body.sensor
    if body.isolated is not None:
        agent.isolated = 1 if body.isolated else 0
    agent.rules_version = body.rules if rollout.version_key(body.rules) else ""
    note = body.update if body.update in rollout.NOTES else ""
    if note != (agent.update_note or ""):
        agent.update_note = note
        agent.update_note_at = utcnow() if note else None
    db.commit()
    # the agent caches the contact so the endpoint can show who to call even offline
    tenant = db.get(Tenant, agent.tenant_id)
    out = {
        "ok": True,
        # the devices this PC is not to talk with, as the contact has decided (app/netblock.py):
        # always the whole list, "" = none. First in the answer: the agent reads a few
        # thousand bytes of it, and a list that was cut short would be taken for a shorter one
        "netblock": netblock.for_agent(db, agent),
        # whether an important notice of this PC is still open (app/attention.py, the same thing the
        # console's list shows): the PC's own page keeps 「不審な動きを見つけました」 up until it is not
        "open_important": "1" if attention.of_agent(db, agent) else "0",
        "contact_name": tenant.contact_name if tenant and not tenant.solo else "",
        "contact_phone": tenant.contact_phone if tenant and not tenant.solo else "",
        # one person's own PCs (Tenant.solo): the PC's page has no "contact" to send them to. And
        # whether that person could have the AI read what is found but does not (app/ai.py): the
        # PC's page tells them, since they are the one who would decide. Nothing about what was found
        "solo": "1" if tenant and tenant.solo else "0",
        "ai_invite": "1" if tenant and tenant.solo and ai.invite(db, tenant.id) else "0",
    }
    # whether support may look at what was found (app/support.py): the PC's page says so, and asks
    # the one person of an organization of one
    if word := support.share_word(tenant):
        out["share"] = word
    # what this PC is mainly used for (app/purpose.py)
    out.update(purpose.for_agent(agent, tenant))
    # what this PC is to do about devices nobody has vouched for (app/netpolicy.py), for one that knows
    if body.netpolicy and tenant:
        out.update(netpolicy.for_agent(db, agent, tenant))
    # what became of this PC's notices, for the PC's own list (a PC that shows it asks for it)
    if body.settled:
        out["settled"] = attention.settled(db, agent, body.settled)
    # a message from the contact, while there is one (the agent drops its copy when this is absent)
    if tenant and tenant.notice and not tenant.solo:
        out["notice"] = tenant.notice
        out["notice_at"] = str(int(tenant.notice_at.replace(tzinfo=dt.timezone.utc).timestamp())) if tenant.notice_at else ""
    # a newer installer or newer rules, when one is being rolled out to this PC
    out.update(rollout.offer(agent, tenant))
    out.update(rollout.rules_current(agent, tenant))
    # whether scripts that are not to run are stopped here or counted, and the ones that are let run (app/gateallow.py)
    out.update(rollout.gate(agent, bool(body.gate)))
    if body.gate:
        out["gate_allow"] = gateallow.for_agent(db, agent)
    return out


# a PC used without registering takes updates as one of an organization that left them on
_TAKES_UPDATES = SimpleNamespace(auto_update=1, registered=False)
LOCAL_FORGOTTEN = dt.timedelta(days=180)


@router.post("/updates")
def updates(body: UpdatesIn, request: Request, db: Session = Depends(get_db)):
    """A PC used without registering asks whether there is a newer version (src/upload.c
    local_heartbeat, once an hour). The number it made for itself comes as its key; the first time
    it is heard it is simply taken down. No name, no address and nothing of what it found is asked
    for, and none is kept."""
    key = local_key(request)
    if not key:
        raise HTTPException(401, "not such a number")
    now = utcnow()
    pc = db.query(LocalPc).filter(LocalPc.key_hash == sha256_hex(key)).first()
    if not pc:
        ip = request.client.host if request.client else "?"
        if not allow(f"local-pc:{ip}", 30, 3600):
            raise HTTPException(429, "too many new PCs")
        db.query(LocalPc).filter(LocalPc.last_seen < now - LOCAL_FORGOTTEN).delete(synchronize_session=False)
        pc = LocalPc(key_hash=sha256_hex(key), first_seen=now)
        db.add(pc)
    elif not allow(f"local-ask:{pc.id}", 60, 3600):
        raise HTTPException(429, "too many questions")
    pc.last_seen = now
    pc.version = body.version if rollout.version_key(body.version) else ""
    pc.rules_version = body.rules if rollout.version_key(body.rules) else ""
    try:
        db.commit()
    except IntegrityError:          # the same number twice at the same moment: the other one took it down
        db.rollback()
        raise HTTPException(429, "again, please")
    # empty lists: what a contact may have set while this PC was registered before does not hold any more
    out = {"updates": "1", "netblock": "", "netpol": "", "netpass": ""}
    out.update(rollout.offer(pc, _TAKES_UPDATES))
    out.update(rollout.rules_current(pc, _TAKES_UPDATES))
    out.update(rollout.gate())
    return out


@router.post("/diag")
def diag(
    body: DiagIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """Diagnostic information the person at the PC asked to send. The newest replaces the last."""
    if not allow(f"diag:{agent.id}", 12, 3600):
        raise HTTPException(429, "too many")
    # printable text only: it is shown to the organisation's administrators as it is
    report = "".join(ch for ch in body.report if ch == "\n" or ch == "\t" or ch.isprintable())
    agent.diag = report[:24000]
    agent.diag_at = utcnow()
    agent.last_seen = utcnow()
    db.commit()
    return {"ok": True}


@router.post("/dealt")
def dealt(
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """"All of it is dealt with", pressed on the PC's own page. Only for an organization of one
    person (Tenant.solo): that person is the one who would do it at the console, and does not go
    there. Anybody else's PC is refused - its people do not decide this, the contact does.
    Nothing is deleted: the notices are marked, with a note saying where from, and the console
    can put them back for a day (app/attention.py)."""
    if not allow(f"dealt:{agent.id}", 20, 3600):
        raise HTTPException(429, "too many")
    tenant = db.get(Tenant, agent.tenant_id)
    if not tenant or not tenant.solo:
        raise HTTPException(403, "not for this PC")
    now = utcnow()
    n = attention.deal_with_all(db, agent.tenant_id, agent.id, "handled", None, attention.DEALT_NOTE, now)
    agent.last_seen = now
    db.commit()
    if n:
        log.info("dealt: agent %s marked %s as dealt with from its own page", agent.id, n)
    return {"ok": True, "n": str(n)}      # a string: the agent reads strings (sd_json_str)


@router.post("/share")
def share(
    body: ShareIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """Whether support may look at what was found, chosen on the PC's own page. Only for an
    organization of one person, as with /dealt: in any other one its administrators choose, at the
    console. One answer for all of the person's PCs; the console shows it and can change it."""
    if not allow(f"share:{agent.id}", 20, 3600):
        raise HTTPException(429, "too many")
    tenant = db.get(Tenant, agent.tenant_id)
    if not tenant or not tenant.solo or not settings.support_chat:
        raise HTTPException(403, "not for this PC")
    if body.use not in ("0", "1"):
        raise HTTPException(422, "use: 0 or 1")
    if support.share(db, tenant, body.use == "1"):
        log.info("share: agent %s chose %s on its own page", agent.id, body.use)
    return {"ok": True, "share": support.share_word(tenant)}


@router.post("/purpose")
def set_purpose(
    body: PurposeIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """What this PC is mainly used for, chosen on its own page (app/purpose.py). It holds at once,
    unless an administrator has chosen: then it is a wish the administrators see."""
    if not allow(f"purpose:{agent.id}", 20, 3600):
        raise HTTPException(429, "too many")
    tenant = db.get(Tenant, agent.tenant_id)
    if not tenant:
        raise HTTPException(403, "not for this PC")
    if body.use not in (purpose.SKIP,) + purpose.ALL:
        raise HTTPException(422, "use: 0 to 3")
    purpose.from_pc(db, agent, tenant, body.use)
    db.commit()
    log.info("purpose: agent %s said %s on its own page", agent.id, body.use)
    return {"ok": True, **purpose.for_agent(agent, tenant)}


@router.get("/update/{kind}")
def update_file(
    kind: str, version: str = "",
    db: Session = Depends(get_db),
    agent: Agent | LocalPc = Depends(update_taker),
):
    """The file a heartbeat answer offered. Only to a PC it is being rolled out to, and only
    that version: this is not a way to fetch any release by its number."""
    local = isinstance(agent, LocalPc)
    if not allow(f"update:{'local-' if local else ''}{agent.id}", 20, 3600):
        raise HTTPException(429, "too many downloads")
    f = rollout.file_to_send(kind, version, agent, _TAKES_UPDATES if local else db.get(Tenant, agent.tenant_id))
    if not f:
        raise HTTPException(404, "no such update for this PC")
    return FileResponse(f.path, media_type="application/octet-stream",
                        headers={"Cache-Control": "private, no-store"})


LIST_KEPT_FOR = dt.timedelta(minutes=10)


@router.get("/commands/pending", response_model=list[CommandOut])
def commands_pending(
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """Agent pulls its pending commands. Returns [] when nothing to do.
    We mark them 'running' immediately to avoid double-dispatch on retry."""
    rows = (
        db.query(Command)
        .filter(Command.agent_id == agent.id, Command.state == "pending")
        .order_by(Command.id).limit(10).all()      # the agent reads the answer into 32 KB (src/upload.c)
    )
    now = utcnow()
    out = []
    for r in rows:
        # The list of running programs, and what the PC's own page shows, are asked for while somebody
        # has the PC's page open (routes/apps.py, routes/pcview.py).
        # A question that waited this long - the PC was off - has nobody waiting for it any more:
        # the PC is not asked, and sends nothing.
        if ((r.kind == "apps" and (r.args == "list" or r.args.startswith("icons "))) or r.kind == "view") and now - r.created_at > LIST_KEPT_FOR:
            r.state = "canceled"
            r.executed_at = now
            continue
        r.state = "running"
        r.sent_at = now
        out.append(r)
    agent.last_seen = now
    db.commit()
    return [CommandOut(id=r.id, kind=r.kind, args=r.args) for r in out]


@router.post("/commands/{cmd_id}/data")
def command_data(
    cmd_id: int,
    body: CommandDataIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    """What a PC found in its own record of the last days, for a "journal" command it was
    handed. Taken once, while the command is running: before the PC reports how it ended."""
    if not allow(f"cmddata:{agent.id}", 120, 3600):
        raise HTTPException(429, "too many")
    row = db.query(Command).filter(Command.id == cmd_id, Command.agent_id == agent.id).first()
    if row and row.kind == "autoruns":
        # what starts by itself on that PC, for an "autoruns list" command (app/autoruns.py)
        got = db.query(StartList).filter(StartList.command_id == cmd_id, StartList.agent_id == agent.id).first()
        if not got:
            raise HTTPException(404, "command not found")
        if row.state != "running" or got.answered_at is not None:
            raise HTTPException(409, "not waiting for data")
        items = autoruns.clean(body.events)
        got.items = autoruns.dumps(items)
        got.answered_at = utcnow()
        agent.last_seen = got.answered_at
        db.commit()
        return {"ok": True, "stored": len(items)}
    if row and row.kind == "apps" and row.args.startswith("icons "):
        # the pictures of some of that PC's programs, for an "apps icons" command (app/icons.py)
        if row.state != "running":
            raise HTTPException(409, "not waiting for data")
        stored = icons.store(db, row, body.events)
        agent.last_seen = utcnow()
        db.commit()
        return {"ok": True, "stored": stored}
    if row and row.kind == "apps":
        # which programs run on that PC, for an "apps list" command (app/apps.py)
        got = db.query(AppList).filter(AppList.command_id == cmd_id, AppList.agent_id == agent.id).first()
        if not got:
            raise HTTPException(404, "command not found")
        if row.state != "running" or got.answered_at is not None:
            raise HTTPException(409, "not waiting for data")
        listed, stops = apps.clean(body.events)
        got.items = apps.dumps(listed, stops)
        got.answered_at = utcnow()
        agent.last_seen = got.answered_at
        db.commit()
        return {"ok": True, "stored": len(listed)}
    if row and row.kind == "view":
        # what the PC's own page shows, for a "view state" / "view net" command (app/pcview.py)
        got = db.query(PcView).filter(PcView.command_id == cmd_id, PcView.agent_id == agent.id).first()
        if not got or got.kind != row.args:
            raise HTTPException(404, "command not found")
        if row.state != "running" or got.answered_at is not None:
            raise HTTPException(409, "not waiting for data")
        data = pcview.clean(got.kind, body.events)
        if data is None:
            raise HTTPException(422, "not what was asked for")
        got.data = pcview.dumps(data)
        got.answered_at = utcnow()
        agent.last_seen = got.answered_at
        db.commit()
        return {"ok": True, "stored": 1}
    look = db.query(Lookup).filter(Lookup.command_id == cmd_id, Lookup.agent_id == agent.id).first() if row else None
    if not row or not look or row.kind != "journal":
        raise HTTPException(404, "command not found")
    if row.state != "running" or look.answered_at is not None:
        raise HTTPException(409, "not waiting for data")
    events = journal.clean(body.events)
    look.events, dropped = journal.dumps(events)
    look.scanned = body.scanned
    look.matched = max(body.matched, len(events))
    look.oldest = dt.datetime.fromtimestamp(body.oldest, dt.timezone.utc).replace(tzinfo=None) if body.oldest else None
    look.answered_at = utcnow()
    agent.last_seen = look.answered_at
    db.commit()
    return {"ok": True, "stored": len(events) - dropped}


@router.patch("/commands/{cmd_id}")
def command_result(
    cmd_id: int,
    body: CommandResultIn,
    db: Session = Depends(get_db),
    agent: Agent = Depends(current_agent),
):
    row = db.query(Command).filter(Command.id == cmd_id, Command.agent_id == agent.id).first()
    if not row:
        raise HTTPException(404, "command not found")
    if row.kind == "apps" and row.args.startswith("icons "):
        # asked by the page, not by a person: nothing of it is kept once it is answered
        db.delete(row)
        db.commit()
        return {"ok": True}
    row.state = body.state if body.state in ("done", "failed") else "failed"   # the agent's two words
    row.result = body.result[:255]
    row.executed_at = utcnow()
    if row.kind == "autoruns" and row.state == "done" and autoruns.switched(row.result):
        have = (db.query(StartList).filter(StartList.agent_id == agent.id, StartList.answered_at.isnot(None))
                .order_by(StartList.id.desc()).first())
        if have:
            autoruns.apply_switch(have, row.result)
    if row.kind == "apps" and row.state == "done" and not row.args.startswith("list"):
        have = (db.query(AppList).filter(AppList.agent_id == agent.id, AppList.answered_at.isnot(None))
                .order_by(AppList.id.desc()).first())
        if have:
            apps.apply_result(have, row.args, row.result, row.executed_at)
    if row.kind == "vault":
        kept = db.query(Stored).filter(Stored.command_id == row.id, Stored.agent_id == agent.id).first()
        if kept:
            vault.apply_result(kept, row.args, row.state, row.result, row.executed_at)
    # an agent that reports its isolation: do not wait for its next heartbeat to show it
    if row.kind == "isolate" and row.state == "done" and agent.isolated is not None:
        agent.isolated = 1 if row.args == "on" else 0
    db.commit()
    return {"ok": True}
