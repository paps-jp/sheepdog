"""Tenant console: the pages of one PC that show what the PC's own page shows - Activity log,
Detection history, Network devices, PC security, Details (Home is in console.py, Running apps in apps.py).

What only the PC knows (the log of what it checks, what Windows does to protect it, the devices
on its network) is not collected by itself. While an administrator has one of these pages open,
the page asks this server every few seconds (static/app.js, POST .../view/live), and that is
what queues a "view state" / "view net" command for the PC - at most one every pcview.EVERY
seconds, one at a time. Close the page and nothing is asked. The newest answer of each kind is
kept (PcView); a question nobody waited for is not handed to the PC (routes/api.py).
"""
import datetime as dt
import json

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from ..i18n import N, sentences, tr
from .. import attention, netblock, netpolicy, pcview, purpose
from ..db import get_db
from ..deps import current_user
from ..keep import looking_may
from ..models import Alert, Command, NetAllow, NetBlock, PcView, Tenant, User, utcnow
from ..plain import IMPORTANT, one_line, pc_label
from ..ratelimit import allow
from ..security import csrf_ok
from ..templating import flash, get_csrf, templates
from .console import (_CMD_WORDS, _KIND_WORDS, _STATE_WORDS, _can_manage, _guard, _make_item, _no_pc,
                      _own_agent, _page, _pc_page, _result_note)

router = APIRouter()

LIVE_WAIT = 90           # a PC that has not answered a question in this long is taken to be away
LIVE_RETRY = 5 * 60      # after an answer that could not be made, the page asks again this much later
LIVE_PER_HOUR = 300      # questions of one kind one PC may be asked in an hour by the pages that are open
SHOWN = 100              # detections on a page (the PC's own page shows as many)

# what a page shows -> (what the PC is asked for, the part of the page that is fetched again)
VIEWS = {
    "home": ("state", "_pc_live.html"), "log": ("state", "_pc_feed.html"), "log-fp": ("state", "_pc_feed.html"),
    "log-kil": ("state", "_pc_feed.html"), "guard": ("state", "_pc_guard.html"), "about": ("state", "_pc_health.html"),
    "net": ("net", "_pc_net.html"),
}


def _epoch(t: dt.datetime) -> int:
    return int(t.replace(tzinfo=dt.timezone.utc).timestamp())


def _newest(db: Session, user: User, agent_id: int, kind: str) -> list[PcView]:
    return (db.query(PcView).filter(PcView.tenant_id == user.tenant_id, PcView.agent_id == agent_id, PcView.kind == kind)
            .order_by(PcView.id.desc()).limit(2).all())


def _ask(db: Session, user: User, agent, kind: str) -> None:
    """Queue "view <kind>" for this PC. One answer of each kind is kept, and the questions that
    are over go: with a page open there is a new one every few seconds."""
    cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="view", args=kind, created_by=user.id)
    db.add(cmd)
    db.flush()
    db.add(PcView(tenant_id=user.tenant_id, agent_id=agent.id, kind=kind, command_id=cmd.id, created_by=user.id))
    kept, keep_cmds = False, {cmd.id}
    for r in (db.query(PcView).filter(PcView.tenant_id == user.tenant_id, PcView.agent_id == agent.id, PcView.kind == kind)
              .order_by(PcView.id.desc())):
        if r.command_id == cmd.id:
            continue
        if r.answered_at is not None and not kept:
            kept = True
            keep_cmds.add(r.command_id)
            continue
        db.delete(r)
    for c in db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                      Command.kind == "view", Command.args == kind,
                                      Command.state.in_(("done", "failed", "canceled"))):
        if c.id not in keep_cmds:
            db.delete(c)


def shown(db: Session, user: User, agent, view: str, now: dt.datetime) -> dict:
    """What a page shows of the PC's newest answer: the words, and how the question that is
    under way stands. `view` is a key of VIEWS."""
    kind = VIEWS[view][0]
    rows = _newest(db, user, agent.id, kind)
    asked = rows[0] if rows and rows[0].answered_at is None else None
    have = next((r for r in rows if r.answered_at is not None), None)
    cmd = db.get(Command, asked.command_id) if asked else None
    data = pcview.loads(have.data) if have else None
    out = dict(view=view, v_have=have, v_asked=asked, v_cmd=cmd, v_can=pcview.can(agent),
               v_failed=bool(cmd and cmd.state == "failed"),
               v_at=_epoch(have.answered_at) if have else 0, v_now=_epoch(now), v_every=pcview.EVERY[kind],
               min_version=".".join(str(n) for n in pcview.MIN_VERSION))
    if kind == "net":
        out["net"] = pcview.net(data, now)
        netblock.decorate(out["net"], data, netblock.rows_for(db, user.tenant_id, agent.id), agent)
        netpolicy.decorate(out["net"], data, netpolicy.rows_for(db, user.tenant_id, agent.id), agent, db.get(Tenant, user.tenant_id))
        return out
    lv = pcview.live(data)
    out.update(lv=lv, guard=pcview.guard(data, now), health=pcview.health(data, now),
               pc_stopped=bool(data and data.get("kind") == "stopped"), feed_f=view.partition("-")[2])
    if lv and view == "log-fp":
        out["feed"] = [r for r in lv["feed"] if r["g"] == 0]
    elif lv:
        out["feed"] = lv["feed"]
    else:
        out["feed"] = None
    out["kil"] = pcview.stopped(data, now)
    return out


@router.post("/pcs/{agent_id}/view/live")
@looking_may
def view_live(agent_id: int, request: Request, csrf: str = Form(""), view: str = Form("home"), have: int = Form(0),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What a page of this PC that is open asks every few seconds: the PC's newest answer, and -
    from an administrator's page - a new question when the newest answer is old enough. This is
    the only thing that keeps the answers coming: with no page open, the PC is asked for nothing."""
    if not csrf_ok(request.session.get("csrf"), csrf):
        return JSONResponse({"state": "expired"}, status_code=403)
    agent = _own_agent(db, user, agent_id)
    if not agent or view not in VIEWS:
        return JSONResponse({"state": "gone"}, status_code=404)
    kind = VIEWS[view][0]
    now = utcnow()
    manage = _can_manage(user)
    can = pcview.can(agent)
    if manage and can:
        rows = _newest(db, user, agent.id, kind)
        last = rows[0] if rows else None
        cmd = db.get(Command, last.command_id) if last else None
        age = (now - last.created_at).total_seconds() if last else 0
        if last is None or cmd is None or cmd.state == "canceled":
            due = True
        elif last.answered_at is not None:
            due = age >= pcview.EVERY[kind] - 1
        elif cmd.state == "failed":
            due = age >= LIVE_RETRY
        else:
            due = False                      # the PC has it, or will fetch it: one question at a time
        if due and allow(f"view-live:{user.tenant_id}:{agent.id}:{kind}", LIVE_PER_HOUR, 3600):
            _ask(db, user, agent, kind)
            db.commit()
    v = shown(db, user, agent, view, now)
    got, asked, cmd = v["v_have"], v["v_asked"], v["v_cmd"]
    if not can:
        state, note = "old", ""
    elif v["v_failed"]:
        state, note = "failed", tr("The PC could not prepare this. It will be asked again after a while.")
    elif asked and cmd and cmd.state in ("pending", "running") and (now - asked.created_at).total_seconds() >= LIVE_WAIT:
        state, note = "away", tr("No answer comes from this PC. It seems to be turned off or not connected to the network.")
    elif not manage:
        state, note = "view", ""
    elif not got:
        state, note = "asking", ""
    else:
        state, note = "live", ""
    out = {"state": state, "note": note, "id": got.id if got else 0, "at": v["v_at"], "now": _epoch(now), "every": v["v_every"]}
    if got and got.id != have:
        out["html"] = templates.env.get_template(VIEWS[view][1]).render(
            csrf=get_csrf(request), can_manage=manage, now=now, agent=agent, **v)
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------- the pages

def _fields(alert: Alert) -> dict:
    try:
        f = json.loads(alert.fields_json or "{}")
    except ValueError:
        return {}
    return {str(k): str(v)[:400] for k, v in f.items()} if isinstance(f, dict) else {}


def detections(db: Session, user: User, agent, limit: int = SHOWN) -> list[dict]:
    """This PC's detections, newest first, one line each (the list of notices groups them; this does not)."""
    out = []
    alerts = (db.query(Alert).filter(Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id, Alert.resolution != "quiet")
              .order_by(desc(Alert.id)).limit(limit).all())
    ways = attention.steps(db, user.tenant_id, alerts)
    for a in alerts:
        f = _fields(a)
        image = f.get("Image") or f.get("ImageLoaded") or ""
        out.append({"item": _make_item(a, agent, 1, a.received_at), "image": image, "way": ways[a.id],
                    "prog": image.replace("/", "\\").rsplit("\\", 1)[-1],
                    "parent": f.get("ParentImage", ""),
                    "target": f.get("TargetFilename") or f.get("ScriptPath") or f.get("TargetObject") or f.get("TargetImage") or ""})
    return out


def day_counts(db: Session, user: User, agent, now: dt.datetime) -> dict:
    """How many detections this PC sent in the last 24 hours: the important ones, and the rest."""
    since = now - dt.timedelta(hours=24)
    rows = (db.query(func.lower(Alert.level), func.count(Alert.id))
            .filter(Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id, Alert.received_at >= since,
                    Alert.resolution != "quiet")
            .group_by(func.lower(Alert.level)).all())
    imp = sum(n for lv, n in rows if lv in IMPORTANT)
    return {"important": imp, "other": sum(n for _, n in rows) - imp}


def _tab(request, db, user, agent_id: int, name: str, ptab: str, view: str, **ctx):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    extra = {k: (v(agent, now) if callable(v) else v) for k, v in ctx.items()}
    return _pc_page(request, db, user, name, agent, ptab, now=now, **shown(db, user, agent, view, now), **extra)


@router.get("/pcs/{agent_id}/log")
def pc_log(agent_id: int, request: Request, f: str = "",
           db: Session = Depends(get_db), user: User = Depends(current_user)):
    f = f if f in ("fp", "sus", "kil") else ""
    view = "log-" + f if f in ("fp", "kil") else "log"
    return _tab(request, db, user, agent_id, "pc_log.html", "log", view, f=f,
                sus=lambda agent, now: detections(db, user, agent) if f == "sus" else [])


@router.get("/pcs/{agent_id}/hist")
def pc_hist(agent_id: int, request: Request,
            db: Session = Depends(get_db), user: User = Depends(current_user)):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    n_quiet = (db.query(func.count(Alert.id)).filter(Alert.tenant_id == user.tenant_id, Alert.agent_id == agent.id,
                                                     Alert.resolution == "quiet").scalar() or 0)
    return _pc_page(request, db, user, "pc_hist.html", agent, "hist", now=now, shown_max=SHOWN, n_quiet=n_quiet,
                    rows=detections(db, user, agent), day=dt.timedelta(hours=24),
                    wait=attention.waiting(db, user.tenant_id, agent.id),
                    bulk=attention.last_bulk(db, user.tenant_id, agent.id, now))


@router.get("/pcs/{agent_id}/hist/all")
def pc_hist_all_ask(agent_id: int, request: Request,
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Before all of this PC's open notices are marked as dealt with: how many, and which kind of "dealt with"."""
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    back = f"/pcs/{agent.id}/hist"
    wait = attention.waiting(db, user.tenant_id, agent.id)
    if not _can_manage(user) or not wait["n"]:
        if not _can_manage(user):
            flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "hist_all_confirm.html", agent=agent, wait=wait, csrf=get_csrf(request), nav="pcs")


@router.post("/pcs/{agent_id}/hist/all")
def pc_hist_all(agent_id: int, request: Request, resolution: str = Form(""), csrf: str = Form(""),
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    back = f"/pcs/{agent.id}/hist"
    if (r := _guard(request, user, csrf, back)):
        return r
    if resolution not in ("benign", "handled"):
        flash(request, tr("Choose either “It was an ordinary operation” or “Dealt with”."), "error")
        return RedirectResponse(back + "/all", 303)
    n = attention.deal_with_all(db, user.tenant_id, agent.id, resolution, user.id, attention.BULK_NOTE, utcnow())
    db.commit()
    if n:
        flash(request, sentences(
            tr("The {n} waiting notices were recorded together as “It was an ordinary operation”.", n=n) if resolution == "benign"
            else tr("The {n} waiting notices were marked as handled together.", n=n),
            tr("If it was a mistake, you can move them back with “Undo” on this page (for 24 hours).")), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/hist/all/undo")
def pc_hist_all_undo(agent_id: int, request: Request, at: int = Form(0), csrf: str = Form(""),
                     db: Session = Depends(get_db), user: User = Depends(current_user)):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    back = f"/pcs/{agent.id}/hist"
    if (r := _guard(request, user, csrf, back)):
        return r
    last = attention.last_bulk(db, user.tenant_id, agent.id, utcnow())
    n = attention.undo(db, user.tenant_id, agent.id, at) if last and last["stamp"] == at else 0
    db.commit()
    flash(request, tr("{n} were moved back to “To handle”.", n=n) if n else tr("There is nothing to move back."), "info" if n else "error")
    return RedirectResponse(back, 303)


@router.get("/pcs/{agent_id}/net")
def pc_net(agent_id: int, request: Request,
           db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _tab(request, db, user, agent_id, "pc_net.html", "net", "net")


@router.get("/pcs/{agent_id}/guard")
def pc_guard(agent_id: int, request: Request,
             db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _tab(request, db, user, agent_id, "pc_guard.html", "guard", "guard")


@router.get("/pcs/{agent_id}/about")
def pc_about(agent_id: int, request: Request,
             db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What is only read about one PC. What can be changed for it is in Settings (pc_settings)."""
    return _tab(request, db, user, agent_id, "pc_about.html", "about", "about")


@router.get("/pcs/{agent_id}/settings")
def pc_settings(agent_id: int, request: Request,
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What an administrator can change or do for one PC: its name, its main use, taking new versions first, the
    requests for specialists, taking it off the list. Somebody who may only look sees how it is set."""
    def commands(agent, now):
        out = []
        # (not the questions a page that is open asks by itself: there is one every few seconds)
        for c in (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                           ~((Command.kind == "apps") & ((Command.args == "list") | Command.args.like("icons %"))), Command.kind != "view")
                  .order_by(desc(Command.id)).limit(10)):
            what = (_CMD_WORDS.get((c.kind, c.args)) or _KIND_WORDS.get(c.kind)
                    or (tr("Stop an app (number {args})", args=c.args) if c.kind == "kill" else c.kind))
            out.append((c, what, _STATE_WORDS.get(c.state, c.state), _result_note(c)))
        return out

    def purpose_log(agent):
        rows = purpose.history(db, agent)
        ids = {r.by_user for r in rows if r.by_user}
        names = {u.id: (u.name or u.email) for u in db.query(User).filter(User.id.in_(ids), User.tenant_id == user.tenant_id)} if ids else {}
        return [(r, names.get(r.by_user, "")) for r in rows]
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    return _pc_page(request, db, user, "pc_settings.html", agent, "settings", now=now, commands=commands(agent, now),
                    purpose_log=purpose_log(agent), purpose_n=purpose.quieted(db, agent))


# ---------------------------------------------------------------- Block (app/netblock.py)

BLOCKS_PER_HOUR = 60
_TOO_MANY = N("Many requests were sent in a short while. Wait a little and try again.")
_NOT_NOW = N("That device cannot be acted on right now. Try again once the list has been renewed.")


def _device(db: Session, user: User, agent, mac: str):
    """The device of this PC's newest list a form names, as the page shows it (None = not there)."""
    net = shown(db, user, agent, "net", utcnow())["net"]
    for part in ("here", "fresh", "gone"):
        for d in net.get(part, []):
            if d["mac"] == mac:
                return d
    return None


@router.post("/pcs/{agent_id}/net/block/ask")
def net_block_ask(agent_id: int, request: Request, mac: str = Form(""), csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between the button and the entry: says which device, what stops, and asks for which PCs."""
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    dev = _device(db, user, agent, netblock.clean_mac(mac))
    if not dev or dev["self"] or dev["router"] or (dev.get("blk") and dev["blk"]["rows"]):
        flash(request, tr(_NOT_NOW), "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "net_block_confirm.html", agent=agent, d=dev, back=back, can_block=netblock.can(agent),
                 min_version=".".join(str(n) for n in netblock.MIN_VERSION))


@router.post("/pcs/{agent_id}/net/block")
def net_block(agent_id: int, request: Request, mac: str = Form(""), scope: str = Form("pc"), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    mac = netblock.clean_mac(mac)
    dev = _device(db, user, agent, mac)
    # only a device this PC has seen, and never the PC itself or the way out of its network
    # (the PC would not filter those anyway: src/netblock.c)
    if not dev or dev["self"] or dev["router"]:
        flash(request, tr(_NOT_NOW), "error")
        return RedirectResponse(back, 303)
    everywhere = scope == "all"
    have = db.query(NetBlock).filter(NetBlock.tenant_id == user.tenant_id, NetBlock.mac == mac).all()
    if any(r.agent_id is None or (not everywhere and r.agent_id == agent.id) for r in have):
        flash(request, tr("This device is already in the block list."), "info")
        return RedirectResponse(back, 303)
    if (db.query(func.count(NetBlock.id)).filter(NetBlock.tenant_id == user.tenant_id).scalar() or 0) >= netblock.PER_ORG \
            or len(netblock.rows_for(db, user.tenant_id, agent.id)) >= netblock.PER_PC:
        flash(request, tr("No more devices can be blocked. Unblock ones no longer needed and try again."), "error")
        return RedirectResponse(back, 303)
    if not allow(f"netblock:{user.tenant_id}", BLOCKS_PER_HOUR, 3600):
        flash(request, tr(_TOO_MANY), "error")
        return RedirectResponse(back, 303)
    if everywhere:      # the organisation's entry stands for the ones of single PCs
        for r in have:
            db.delete(r)
    db.add(NetBlock(tenant_id=user.tenant_id, agent_id=None if everywhere else agent.id, mac=mac,
                    name=one_line(dev["name"], 100), created_by=user.id))
    netpolicy.disallow(db, user.tenant_id, None if everywhere else agent.id, mac)
    db.commit()
    where = tr("All PCs of the organization") if everywhere else pc_label(agent)
    flash(request, tr("“{dev}” is now blocked on {where}. It takes a minute or two to reach the PC.", dev=dev['name'], where=where), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/net/unblock")
def net_unblock(agent_id: int, request: Request, row: int = Form(0), csrf: str = Form(""),
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Take a device off the contact's list (the row is deleted here; the PCs follow with their
    next heartbeat)."""
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    one = db.query(NetBlock).filter(NetBlock.id == row, NetBlock.tenant_id == user.tenant_id,
                                    (NetBlock.agent_id == agent.id) | (NetBlock.agent_id.is_(None))).first() if row else None
    if not one:
        flash(request, tr("That item is no longer in the list."), "info")
        return RedirectResponse(back, 303)
    everywhere = one.agent_id is None
    # with a rule that blocks by itself, taking a device off this list alone would not let it
    # through: 「解除する」 means it may connect, so it goes onto the list of allowed ones
    tenant = db.get(Tenant, user.tenant_id)
    rule = netpolicy.clean(tenant.net_policy) if everywhere else netpolicy.rule_for(tenant, agent)
    if rule not in ("", "0"):
        netpolicy.allow_device(db, user, one.agent_id, one.mac, one.name)
    db.delete(one)
    db.commit()
    flash(request, tr("The block on all the organization's PCs was released. It takes 1 to 2 minutes to reach the PCs.") if everywhere
          else tr("The block was released. It takes 1 to 2 minutes to reach the PC."), "info")
    return RedirectResponse(back, 303)


# ---------------------------------------------------------------- When an unknown device connects (app/netpolicy.py)

@router.get("/pcs/{agent_id}/net/policy")
def net_policy_page(agent_id: int, request: Request,
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What this PC does about devices nobody has vouched for, with what each choice would block now."""
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    back = f"/pcs/{agent_id}/net"
    if not _can_manage(user):
        flash(request, tr("Only administrators can do this."), "error")
        return RedirectResponse(back, 303)
    tenant = db.get(Tenant, user.tenant_id)
    return _page(request, db, user, "net_policy.html", agent=agent, back=back, effect=netpolicy.effect(db, tenant, [agent]),
                 org_name=netpolicy.name_of(tenant.net_policy or ""), can_policy=netpolicy.can(agent),
                 min_version=".".join(str(n) for n in netpolicy.MIN_VERSION))


@router.post("/pcs/{agent_id}/net/policy")
def net_policy_set(agent_id: int, request: Request, rule: str = Form(""), csrf: str = Form(""),
                   db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    if rule not in ("", "own") and rule not in netpolicy.RULES:
        flash(request, tr("Choose one of the settings."), "error")
        return RedirectResponse(back + "/policy", 303)
    agent.net_policy = rule
    db.commit()
    flash(request, tr("Saved. It takes a minute or two to reach the PC."), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/net/allow")
def net_allow(agent_id: int, request: Request, mac: str = Form(""), scope: str = Form("pc"), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    """「解除する」 at a device the rule blocks (or 「許可する」 before it does): the rule passes it over from now on."""
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    mac = netblock.clean_mac(mac)
    dev = _device(db, user, agent, mac)
    if dev:
        name = dev["name"]
    else:       # one the rule blocks that is not on the list of devices any more
        dev = next((x for x in shown(db, user, agent, "net", utcnow())["net"]["pol"]["auto"] if x["mac"] == mac), None)
        name = dev["title"] if dev else ""
    if not dev or dev.get("self") or dev.get("router"):
        flash(request, tr(_NOT_NOW), "error")
        return RedirectResponse(back, 303)
    if not allow(f"netblock:{user.tenant_id}", BLOCKS_PER_HOUR, 3600):
        flash(request, tr(_TOO_MANY), "error")
        return RedirectResponse(back, 303)
    done = netpolicy.allow_device(db, user, None if scope == "all" else agent.id, mac, one_line(name, 100))
    db.commit()
    if done == "full":
        flash(request, tr("No more devices can be allowed. Remove ones no longer needed and try again."), "error")
    elif done == "have":
        flash(request, tr("This device is already allowed."), "info")
    else:
        flash(request, tr("“{dev}” is now allowed on {where}. It takes a minute or two to reach the PC.", dev=name,
                          where=tr("All PCs of the organization") if scope == "all" else pc_label(agent)), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/net/unallow")
def net_unallow(agent_id: int, request: Request, row: int = Form(0), csrf: str = Form(""),
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/net"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    one = db.query(NetAllow).filter(NetAllow.id == row, NetAllow.tenant_id == user.tenant_id,
                                    (NetAllow.agent_id == agent.id) | (NetAllow.agent_id.is_(None))).first() if row else None
    if one:
        db.delete(one)
        db.commit()
    flash(request, tr("The device is no longer allowed. The setting for unknown devices applies to it again.") if one
          else tr("That item is no longer in the list."), "info")
    return RedirectResponse(back, 303)


def ask_lists(db: Session, user: User) -> int:
    """Ask every PC of the organisation that is on for its list of devices, once each: what the
    choices of the settings would block is counted from those. Returns how many were asked."""
    n, now = 0, utcnow()
    for agent in netpolicy.pcs(db, user.tenant_id):
        if not netpolicy.can(agent) or not agent.last_seen or now - agent.last_seen > dt.timedelta(minutes=10):
            continue
        last = next(iter(_newest(db, user, agent.id, "net")), None)
        if last is None or last.answered_at is not None or (now - last.created_at).total_seconds() >= LIVE_RETRY:
            _ask(db, user, agent, "net")
        n += 1
    return n
