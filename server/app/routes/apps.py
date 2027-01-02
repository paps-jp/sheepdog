"""Tenant console: Running apps - which programs run on one PC, and not letting one start.

The list is not collected by itself: it is asked for ("apps list") while a person has this PC's
page open at the console - every LIVE_EVERY seconds, by the page (static/app.js, POST .../apps/live) -
and never otherwise. The PC answers with the list as that command's data (routes/api.py,
command_data), and the newest list of each PC is kept here. A list nobody fetched in ten minutes
is not handed to the PC any more (routes/api.py, commands_pending). 「起動させない」 is a command too ("apps stop <place>"): the PC puts the
program on the contact's list (the agent's src/stops.c), ends the ones that run, and ends it
again whoever starts it. Nobody at the PC can take such an entry off; the console can
("apps unstop <id>"). What a person at the PC stopped for themselves never comes here.

The programs' pictures come the same way: while an administrator's page of the PC is open, the
PC is asked ("apps icons <keys>") for the pictures of the listed programs that are not here yet
(app/icons.py). With no page open, none is asked for.
"""
import datetime as dt

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from ..i18n import N, tr
from .. import apps, icons, launchers
from ..db import get_db
from ..deps import current_user
from ..keep import looking_may
from ..models import AppIcon, AppList, Command, Launcher, User, utcnow
from ..plain import pc_label
from ..ratelimit import allow
from ..security import csrf_ok
from ..templating import flash, get_csrf, templates
from .console import _can_manage, _guard, _no_pc, _own_agent, _page, _pc_page

router = APIRouter()

PER_HOUR = 60            # lists and changes an organization may ask for in an hour
REFRESH_FOR = 10 * 60    # the page reloads by itself this long while the PC has not answered
TOO_MANY = N("Many requests were sent in a short while. Wait a little and try again.")
LIVE_EVERY = 15          # while a page of the PC is open, a new list is asked for this often (seconds)
LIVE_WAIT = 90           # a PC that has not answered a question in this long is taken to be away
LIVE_RETRY = 5 * 60      # after a list that could not be made, the page asks again this much later
LIVE_PER_HOUR = 300      # lists one PC may be asked for in an hour by the pages that are open
ICONS_PER_HOUR = 120     # rounds of asking one PC for pictures in an hour
# The lists of the page, by what the address says (?f=): the three on top, and the ones under
# "ほかの一覧". Without one (or with nonsense): what deserves a look.
TABS = ("check", "main", "stops", "win", "fresh", "unk", "named")


def _have(db: Session, user: User, agent_id: int):
    """The newest list that came from this PC."""
    return (db.query(AppList).filter(AppList.tenant_id == user.tenant_id, AppList.agent_id == agent_id,
                                     AppList.answered_at.isnot(None)).order_by(AppList.id.desc()).first())


def _under_way(db: Session, user: User, agent_id: int) -> list[Command]:
    return (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent_id, Command.kind == "apps",
                                     Command.state.in_(("pending", "running"))).order_by(Command.id).all())


def _epoch(t: dt.datetime) -> int:
    return int(t.replace(tzinfo=dt.timezone.utc).timestamp())


def _ask_list(db: Session, user: User, agent) -> Command:
    """Queue "apps list" for this PC. One list per PC is kept, and the questions that are over go:
    with a page open there is a new one every LIVE_EVERY seconds."""
    cmd = Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="apps", args="list", created_by=user.id)
    db.add(cmd)
    db.flush()
    db.add(AppList(tenant_id=user.tenant_id, agent_id=agent.id, command_id=cmd.id, created_by=user.id))
    kept, keep_cmds = False, {cmd.id}
    for r in (db.query(AppList).filter(AppList.tenant_id == user.tenant_id, AppList.agent_id == agent.id)
              .order_by(AppList.id.desc())):
        if r.command_id == cmd.id:
            continue
        if r.answered_at is not None and not kept:
            kept = True
            keep_cmds.add(r.command_id)
            continue
        db.delete(r)
    for c in db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                      Command.kind == "apps", Command.args == "list",
                                      Command.state.in_(("done", "failed", "canceled"))):
        if c.id not in keep_cmds:
            db.delete(c)
    return cmd


def _tab(f: str) -> str:
    return f if f in TABS else "check"


def _view(db: Session, user: User, agent, now: dt.datetime, tab: str = "check") -> dict:
    """What the pages show of this PC's programs: the newest list that came, and how the question
    that is under way stands. The page shows one list of it at a time (tab)."""
    rows = (db.query(AppList).filter(AppList.tenant_id == user.tenant_id, AppList.agent_id == agent.id)
            .order_by(AppList.id.desc()).limit(2).all())
    asked = rows[0] if rows and rows[0].answered_at is None else None       # a list is on its way
    have = next((r for r in rows if r.answered_at is not None), None)       # the newest list that came
    cmd = db.get(Command, asked.command_id) if asked else None
    failed = bool(cmd and cmd.state == "failed")
    gone = bool(asked and (cmd is None or cmd.state == "canceled"))         # nobody waited for it: as if never asked
    waiting = bool(asked and not failed and not gone and now - asked.created_at < dt.timedelta(seconds=REFRESH_FOR))
    listed, stops = apps.loads(have.items) if have else ([], [])
    items = apps.entries(listed, stops, have.answered_at) if have else []
    shown = icons.have(db, agent.id, [e.ikey for e in items])
    for e in items:
        e.icon = e.ikey in shown
    # what the PC has not carried out yet: by the program's place, or by the entry's id
    stopping, unstopping = set(), set()
    for c in _under_way(db, user, agent.id):
        word, _, rest = c.args.partition(" ")
        if word == "stop":
            stopping.add(rest.lower())
        elif word == "unstop":
            unstopping.add(rest)
    # how the last changes ended, for the ones that did not work
    trouble = {}
    since = have.answered_at if have else now
    for c in (db.query(Command).filter(Command.tenant_id == user.tenant_id, Command.agent_id == agent.id,
                                       Command.kind == "apps", Command.state == "failed", Command.created_at >= since)
              .order_by(Command.id)):
        word, _, rest = c.args.partition(" ")
        if word == "stop":
            trouble[apps.key_of(rest)] = apps.note(c.result)
        elif word == "unstop":
            trouble[rest] = apps.note(c.result)
    # what a program the contact named has started stands under that name, not among what is to be looked at
    named = launchers.all_of(db, user.tenant_id)
    groups, moved = launchers.fold(items, named)
    launchers.offers(items, named)
    # the lists: what runs now and deserves a look (where the page opens), all that runs, and the
    # ones looked at less often. What a named program started is not among what deserves a look.
    check = [e for e in items if e.count and e.look and not e.windows and e.key not in moved]
    lists = dict(check=check, main=[e for e in items if e.count and not e.windows],
                 win=[e for e in items if e.windows], fresh=[e for e in items if e.fresh], unk=[e for e in items if e.unk])
    folded = apps.started_together(check)
    have_named = {(l.name, l.signer) for l in named}
    for f in folded:
        if isinstance(f, apps.Fold) and launchers.can_name(f.root) and launchers.key_of(f.root) not in have_named:
            f.pick = f.root
    stop_rows = apps.stop_entries(stops)
    # their pictures: the ones that came while the program was still on the PC's list
    stop_pics = icons.have(db, agent.id, [s.ikey for s in stop_rows])
    for s in stop_rows:
        s.icon = s.ikey in stop_pics
    return dict(
        agent=agent, have=have, asked=asked, asked_cmd=cmd, waiting=waiting, pics=bool(shown),
        no_pic=[e.ikey for e in sorted(items, key=lambda e: e.windows) if not e.icon],
        tab=tab, lists=lists, folded=folded, groups=groups, named=named,
        n=dict({k: len(v) for k, v in lists.items()}, stops=len(stop_rows), named=len(named)),
        n_running=sum(1 for e in items if e.count), n_windows=sum(1 for e in items if e.count and e.windows),
        stops=stop_rows, stopping={apps.key_of(p) for p in stopping}, unstopping=unstopping, trouble=trouble,
        failed_note=apps.note(cmd.result) if failed else "", stale=bool(asked and not failed and not gone and not waiting),
        offline=not agent.last_seen or now - agent.last_seen > dt.timedelta(minutes=2), new_days=apps.NEW_DAYS,
        have_at=_epoch(have.answered_at) if have else 0, now_at=_epoch(now))


@router.get("/pcs/{agent_id}/apps")
def apps_page(agent_id: int, request: Request, f: str = "",
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    now = utcnow()
    from .vault import rows_for
    v = _view(db, user, agent, now, _tab(f))
    v.pop("agent")
    v.pop("no_pic")
    return _pc_page(request, db, user, "apps.html", agent, "apps", now=now, live_every=LIVE_EVERY,
                    stored=rows_for(db, user, agent.id), **v)


@router.post("/pcs/{agent_id}/apps/live")
@looking_may
def apps_live(agent_id: int, request: Request, csrf: str = Form(""), view: str = Form("full"), have: int = Form(0),
              tab: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What a page of this PC that is open asks every few seconds: the newest list, and - from an
    administrator's page - a new one when the newest is LIVE_EVERY seconds old. This is the only
    thing that keeps lists coming: with no page open, the PC is asked for nothing."""
    if not csrf_ok(request.session.get("csrf"), csrf):
        return JSONResponse({"state": "expired"}, status_code=403)
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return JSONResponse({"state": "gone"}, status_code=404)
    now = utcnow()
    manage = _can_manage(user)
    if manage:
        last = (db.query(AppList).filter(AppList.tenant_id == user.tenant_id, AppList.agent_id == agent.id)
                .order_by(AppList.id.desc()).first())
        cmd = db.get(Command, last.command_id) if last else None
        age = (now - last.created_at).total_seconds() if last else 0
        if last is None or cmd is None or cmd.state == "canceled":
            due = True
        elif last.answered_at is not None:
            due = age >= LIVE_EVERY - 1
        elif cmd.state == "failed":
            due = age >= LIVE_RETRY
        else:
            due = False                      # the PC has it, or will fetch it: one question at a time
        if due and allow(f"apps-live:{user.tenant_id}:{agent.id}", LIVE_PER_HOUR, 3600):
            _ask_list(db, user, agent)
            db.commit()
    v = _view(db, user, agent, now, _tab(tab))
    no_pic = v.pop("no_pic")
    if manage and no_pic and not v["offline"] and icons.knows(agent.version) and not icons.asking(db, agent.id, now):
        # the pictures that are not here yet: asked of the PC by name, a few at a time
        want = icons.wanted(db, user.tenant_id, agent.id, no_pic, now)
        if want and allow(f"apps-icons:{user.tenant_id}:{agent.id}", ICONS_PER_HOUR, 3600):
            icons.ask(db, user.tenant_id, agent.id, user.id, want, now)
            icons.tidy(db, agent.id)
            db.commit()
    got, asked, cmd = v["have"], v["asked"], v["asked_cmd"]
    if v["failed_note"]:
        state, note = "failed", v["failed_note"]
    elif asked and cmd and cmd.state in ("pending", "running") and (now - asked.created_at).total_seconds() >= LIVE_WAIT:
        state, note = "away", tr("No answer comes from this PC. It seems to be turned off or not connected to the network.")
    elif not manage:
        state, note = "view", ""
    elif not got:
        state, note = "asking", ""
    else:
        state, note = "live", ""
    out = {"state": state, "note": note, "id": got.id if got else 0, "at": v["have_at"], "now": _epoch(now), "every": LIVE_EVERY}
    if got and got.id != have:
        out["html"] = templates.env.get_template("_apps_list.html").render(
            csrf=get_csrf(request), can_manage=manage, now=now, **v)
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@router.get("/pcs/{agent_id}/apps/icon/{key}")
def app_icon(agent_id: int, key: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The picture of one program of this PC, as a PNG this server made (app/icons.py)."""
    agent = _own_agent(db, user, agent_id)
    row = (db.query(AppIcon.png).filter(AppIcon.tenant_id == user.tenant_id, AppIcon.agent_id == agent.id, AppIcon.key == key).first()
           if agent and icons.KEY.match(key) else None)
    if not row or not row[0]:
        return Response(status_code=404)
    return Response(row[0], media_type="image/png",
                    headers={"Cache-Control": "private, max-age=86400", "X-Content-Type-Options": "nosniff"})


@router.post("/pcs/{agent_id}/apps")
def apps_ask(agent_id: int, request: Request, csrf: str = Form(""),
             db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/apps"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    last = (db.query(AppList).filter(AppList.tenant_id == user.tenant_id, AppList.agent_id == agent.id)
            .order_by(AppList.id.desc()).first())
    if last and last.answered_at is None and utcnow() - last.created_at < dt.timedelta(seconds=REFRESH_FOR):
        cmd = db.get(Command, last.command_id)
        if cmd and cmd.state in ("pending", "running"):
            flash(request, tr("The list has already been asked for. Waiting for the PC's answer."), "info")
            return RedirectResponse(back, 303)
    if not allow(f"apps:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr(TOO_MANY), "error")
        return RedirectResponse(back, 303)
    _ask_list(db, user, agent)
    db.commit()
    flash(request, tr("Asked {pclabel} for the list of running apps. It takes about a minute to arrive.", pclabel=pc_label(agent)), "info")
    return RedirectResponse(back, 303)


def _program(db: Session, user: User, agent_id: int, key: str):
    """The program of the newest list a form names, when it can be stopped."""
    have = _have(db, user, agent_id)
    if not have:
        return None
    listed, stops = apps.loads(have.items)
    return next((e for e in apps.entries(listed, stops, have.answered_at) if e.key == key and e.can_stop), None)


@router.post("/pcs/{agent_id}/apps/stop/ask")
def apps_stop_ask(agent_id: int, request: Request, key: str = Form(""), csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between the button and the command: says which program, and what follows."""
    back = f"/pcs/{agent_id}/apps"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    entry = _program(db, user, agent.id, key)
    if not entry:
        flash(request, tr("That app cannot be acted on right now. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "apps_confirm.html", agent=agent, e=entry, back=back)


@router.post("/pcs/{agent_id}/apps/stop")
def apps_stop(agent_id: int, request: Request, key: str = Form(""), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/apps"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    entry = _program(db, user, agent.id, key)
    if not entry:
        flash(request, tr("That app cannot be acted on right now. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    if any(c.args.lower() == f"stop {entry.path}".lower() for c in _under_way(db, user, agent.id)):
        flash(request, tr("A request has already been sent for this app. Waiting for it to reach the PC."), "info")
        return RedirectResponse(back, 303)
    if not allow(f"apps:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr(TOO_MANY), "error")
        return RedirectResponse(back, 303)
    db.add(Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="apps", args=f"stop {entry.path}", created_by=user.id))
    db.commit()
    flash(request, tr("Asked {pclabel} to prevent “{title}” from starting. It takes about a minute to arrive.", pclabel=pc_label(agent), title=entry.title), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/apps/unstop/{stop_id}")
def apps_unstop(agent_id: int, stop_id: str, request: Request, csrf: str = Form(""),
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/apps?f=stops"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    have = _have(db, user, agent.id)
    entry = next((s for s in apps.stop_entries(apps.loads(have.items)[1]) if s.id == stop_id), None) if have else None
    if not entry:
        flash(request, tr("That item cannot be acted on right now. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    if any(c.args == f"unstop {stop_id}" for c in _under_way(db, user, agent.id)):
        flash(request, tr("A request has already been sent for this item. Waiting for it to reach the PC."), "info")
        return RedirectResponse(back, 303)
    if not allow(f"apps:{user.tenant_id}", PER_HOUR, 3600):
        flash(request, tr(TOO_MANY), "error")
        return RedirectResponse(back, 303)
    db.add(Command(tenant_id=user.tenant_id, agent_id=agent.id, kind="apps", args=f"unstop {stop_id}", created_by=user.id))
    db.commit()
    flash(request, tr("The request to release “Prevent from starting” for “{file}” was sent.", file=entry.file), "info")
    return RedirectResponse(back, 303)


# ---- 「この起動元のものは、確かめたいものに出さない」 (app/launchers.py)

def _named_program(db: Session, user: User, agent_id: int, key: str):
    """The program of the newest list a form names, when it can be named as a starter."""
    have = _have(db, user, agent_id)
    if not have:
        return None, []
    listed, stops = apps.loads(have.items)
    items = apps.entries(listed, stops, have.answered_at)
    return next((e for e in items if e.key == key and launchers.can_name(e)), None), items


def _would_move(items: list, e) -> int:
    """How many rows of this list would stand under the program, were it named now."""
    one = Launcher(id=0, name=launchers.key_of(e)[0], signer=launchers.key_of(e)[1])
    return len(launchers.fold(items, [one])[1])


@router.post("/pcs/{agent_id}/apps/from/ask")
def apps_from_ask(agent_id: int, request: Request, key: str = Form(""), csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The step between the button and the setting: says which program, what moves and what stays."""
    back = f"/pcs/{agent_id}/apps"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    entry, items = _named_program(db, user, agent.id, key)
    if not entry:
        flash(request, tr("That app cannot be chosen as a launcher. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    return _page(request, db, user, "apps_from_confirm.html", agent=agent, e=entry, back=back, n=_would_move(items, entry))


@router.post("/pcs/{agent_id}/apps/from")
def apps_from(agent_id: int, request: Request, key: str = Form(""), csrf: str = Form(""),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/apps"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    entry, _ = _named_program(db, user, agent.id, key)
    if not entry:
        flash(request, tr("That app cannot be chosen as a launcher. Fetch the list again and try again."), "error")
        return RedirectResponse(back, 303)
    name, signer = launchers.key_of(entry)
    if launchers.find(db, user.tenant_id, name, signer):
        flash(request, tr("The same setting already exists."), "info")
        return RedirectResponse(back, 303)
    if len(launchers.all_of(db, user.tenant_id)) >= launchers.MAX_PER_TENANT:
        flash(request, tr("Up to {maxpertenant} launchers can be kept out of “To check”. Release ones not in use and try again.", maxpertenant=launchers.MAX_PER_TENANT), "error")
        return RedirectResponse(back, 303)
    db.add(Launcher(tenant_id=user.tenant_id, name=name, signer=signer, title=entry.title[:200], created_by=user.id,
                    created_at=utcnow().replace(microsecond=0)))
    db.commit()
    flash(request, tr("What “{title}” launches is now kept out of “To check”.", title=entry.title), "info")
    return RedirectResponse(back, 303)


@router.post("/pcs/{agent_id}/apps/from/{launcher_id}/off")
def apps_from_off(agent_id: int, launcher_id: int, request: Request, csrf: str = Form(""),
                  db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = f"/pcs/{agent_id}/apps?f=named"
    if (r := _guard(request, user, csrf, back)):
        return r
    agent = _own_agent(db, user, agent_id)
    if not agent:
        return _no_pc(request)
    one = db.query(Launcher).filter(Launcher.id == launcher_id, Launcher.tenant_id == user.tenant_id).first()
    if one:
        title = one.title or one.name
        db.delete(one)
        db.commit()
        flash(request, tr("What “{title}” launches appears under “To check” again.", title=title), "info")
    return RedirectResponse(back, 303)
