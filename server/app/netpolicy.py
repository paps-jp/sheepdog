"""What a PC does by itself when a device nobody has vouched for is on its network (the agent's
src/netpolicy.c), as the organisation's contact decides it.

One rule holds for the organisation (Tenant.net_policy), and a PC can have one of its own
(Agent.net_policy). "" for the organisation, "own" for a PC = the contact decides nothing, and
the people at the PC choose on the PC's own page; what they chose stays there. Besides the rule
there is a list of devices that are allowed (NetAllow): for one PC, or for every PC.

A PC learns both with every heartbeat's answer, whole ("netpol" + "netpass"), so it catches up
by itself like the list of blocked devices (netblock.py) - but only a PC that says it knows them
("netpolicy": 1): the answer to an older one keeps its shape.

What comes first, on the PC: what it needs to use the network is never blocked; then the
contact's own list of blocked devices, then a person's, then the allowed ones, then the rule.
"""
from sqlalchemy.orm import Session

from .i18n import N, tr
from .models import Agent, NetAllow, NetBlock, PcView, Tenant
from .netblock import clean_mac
from .pcview import loads, version_of

MIN_VERSION = (1, 0, 2, 30)     # the first agent that knows the rules
RULES = ("0", "1", "2", "3")
PER_PC = 200                    # as many allowed devices as the agent keeps (src/sheepdog.h: SD_NP_ORG)
PER_ORG = 1000                  # rows an organisation may have in all
SHOWN = 12                      # devices named beside a choice

# (key, what it is called, what it does, recommended): the same four, in the same words, as the PC's page (ui/view.js)
CHOICES = (
    ("0", N("Only tell me"), N("Nothing is blocked. You are told when a device seen for the first time connects."), False),
    ("1", N("Block new devices that cannot be identified"), N("Devices that connect for the first time and show no name, type, model or maker are blocked."), True),
    ("2", N("Block every new device"), N("Every device that connects for the first time is blocked until you unblock it. Devices already here stay as they are."), False),
    ("3", N("Block all devices that cannot be identified"), N("Devices that show no name, type, model or maker are blocked, including the ones already here."), False),
)


def can(agent) -> bool:
    return version_of(agent.version) >= MIN_VERSION


def name_of(rule: str) -> str:
    return next((tr(name) for key, name, _text, _best in CHOICES if key == rule), "")


def clean(rule) -> str:
    return rule if rule in RULES else ""


def rule_for(tenant, agent) -> str:
    """The contact's rule for this PC: "0".."3", or "" = the people at the PC choose."""
    own = agent.net_policy or ""
    if own == "own":
        return ""
    return clean(own) or clean(tenant.net_policy if tenant else "")


def rows_for(db: Session, tenant_id: int, agent_id: int) -> list[NetAllow]:
    """The allowed devices that hold for this PC: its own first, then the organisation's."""
    rows = (db.query(NetAllow).filter(NetAllow.tenant_id == tenant_id,
                                      (NetAllow.agent_id == agent_id) | (NetAllow.agent_id.is_(None)))
            .order_by(NetAllow.id).all())
    return [r for r in rows if r.agent_id is not None] + [r for r in rows if r.agent_id is None]


def for_agent(db: Session, agent, tenant) -> dict:
    """What the heartbeat's answer carries: always both, the PC takes neither alone."""
    rule = rule_for(tenant, agent)
    seen, out = set(), []
    for r in rows_for(db, agent.tenant_id, agent.id):
        mac = clean_mac(r.mac)
        if mac and mac not in seen and len(out) < PER_PC:
            seen.add(mac)
            out.append(mac.replace(":", ""))
    return {"netpol": rule + ("r" if tenant.net_release else "-") if rule else "", "netpass": " ".join(out)}


# ---------------------------------------------------------------- allowing a device

def room(db: Session, tenant_id: int, agent_id) -> bool:
    """Is there room for one more, on that PC (or, None, on every PC)?"""
    rows = db.query(NetAllow.agent_id).filter(NetAllow.tenant_id == tenant_id).all()
    if len(rows) >= PER_ORG:
        return False
    everywhere, by_pc = 0, {}
    for (a,) in rows:
        if a is None:
            everywhere += 1
        else:
            by_pc[a] = by_pc.get(a, 0) + 1
    most = by_pc.get(agent_id, 0) if agent_id is not None else max(by_pc.values(), default=0)
    return everywhere + most < PER_PC


def allow_device(db: Session, user, agent_id, mac: str, name: str) -> str:
    """Put a device on the list, for one PC or (None) for all: "ok", "have" or "full"."""
    have = db.query(NetAllow).filter(NetAllow.tenant_id == user.tenant_id, NetAllow.mac == mac).all()
    if any(r.agent_id is None or (agent_id is not None and r.agent_id == agent_id) for r in have):
        return "have"
    if not room(db, user.tenant_id, agent_id):
        return "full"
    if agent_id is None:        # the organisation's entry stands for the ones of single PCs
        for r in have:
            db.delete(r)
    db.add(NetAllow(tenant_id=user.tenant_id, agent_id=agent_id, mac=mac, name=name, created_by=user.id))
    return "ok"


def disallow(db: Session, tenant_id: int, agent_id, mac: str) -> None:
    """A device the contact blocks is no longer an allowed one there."""
    q = db.query(NetAllow).filter(NetAllow.tenant_id == tenant_id, NetAllow.mac == mac)
    if agent_id is not None:
        q = q.filter(NetAllow.agent_id == agent_id)
    q.delete(synchronize_session=False)


# ---------------------------------------------------------------- what a choice would do

def _newest(db: Session, agents: list) -> dict:
    """The newest list of devices each PC has sent, of the PCs that say what a rule would block."""
    out = {}
    if not agents:
        return out
    for r in (db.query(PcView).filter(PcView.agent_id.in_([a.id for a in agents]), PcView.kind == "net", PcView.answered_at.isnot(None))
              .order_by(PcView.id.desc())):
        if r.agent_id not in out:
            data = loads(r.data)
            if data and data.get("devs") is not None and data.get("pol") is not None:
                out[r.agent_id] = (data, r.answered_at)
    return out


def effect(db: Session, tenant, agents: list) -> dict:
    """What each rule would block now on these PCs, out of the lists they last sent: {"known": how
    many of them have sent one, "of": how many PCs, "at": the oldest of those lists, "opts": [one a choice]}."""
    lists = _newest(db, agents)
    allowed, blocked = {}, {}
    for table, into in ((NetAllow, allowed), (NetBlock, blocked)):
        for r in db.query(table).filter(table.tenant_id == tenant.id):
            into.setdefault(r.agent_id, set()).add(r.mac)
    opts = []
    for key, name, text, best in CHOICES:
        found = {}
        for agent_id, (data, _at) in lists.items():
            skip = allowed.get(None, set()) | allowed.get(agent_id, set()) | blocked.get(None, set()) | blocked.get(agent_id, set())
            for d in data["devs"]:
                if key != "0" and d.get("c", 0) >> (int(key) - 1) & 1 and d["m"] not in skip:
                    found.setdefault(d["m"], (d["n"] or d["v"] or tr("A device with no known name"), d["i"]))
        devs = [f"{n} ({ip})" for n, ip in found.values()]
        opts.append({"key": key, "name": tr(name), "text": tr(text), "best": best, "n": len(devs), "devs": devs[:SHOWN], "more": max(0, len(devs) - SHOWN)})
    return {"known": len(lists), "of": len(agents), "at": min((at for _d, at in lists.values()), default=None), "opts": opts}


def pcs(db: Session, tenant_id: int, follow_only: bool = False) -> list:
    """The organisation's PCs; `follow_only`: the ones without a rule of their own."""
    q = db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.removed_at.is_(None))
    return [a for a in q.order_by(Agent.id) if not follow_only or not a.net_policy]


# ---------------------------------------------------------------- the page of one PC

def decorate(net: dict, data, rows: list, agent, tenant) -> None:
    """Put into the page's list of devices (pcview.net, after netblock.decorate) what the rule does:
    "auto" at a device it blocks, "okay" at an allowed one, and net["pol"] = the rule that holds."""
    rule = rule_for(tenant, agent)
    said = (data or {}).get("pol")
    pol = {"rule": rule, "name": name_of(rule), "can": can(agent), "own": bool(agent.net_policy), "min": ".".join(str(n) for n in MIN_VERSION), "release": bool(tenant.net_release),
           # the PC has not taken it over yet (it does with its next heartbeat)
           "wait": can(agent) and said is not None and (said["m"], said["w"]) != ((int(rule), 1) if rule else (0, 0)),
           "auto": [], "okay": []}
    net["pol"] = pol
    by_mac = {d["mac"]: d for part in ("here", "fresh", "gone") for d in net.get(part, [])}
    ours = {}
    for r in rows:
        mac = clean_mac(r.mac)
        if mac:
            o = ours.setdefault(mac, {"mac": mac, "name": r.name, "rows": [], "person": False})
            o["rows"].append({"id": r.id, "all": r.agent_id is None})
    if rule and said:           # what the person at the PC unblocked, while the contact's rule holds there
        for a in said["a"]:
            if a["w"] == 0 and a["m"] not in ours:
                ours[a["m"]] = {"mac": a["m"], "name": a["n"], "rows": [], "person": True}
    for o in ours.values():
        d = by_mac.get(o["mac"])
        o.update(title=d["name"] if d else (o["name"] or tr("A device with no known name")), ip=d["ip"] if d else "")
        if d:
            d["okay"] = o
        pol["okay"].append(o)
    if rule and rule != "0":
        for x in (data or {}).get("auto") or []:
            if x["m"] in ours and ours[x["m"]]["rows"]:
                continue        # allowed since: the PC hears of it with its next heartbeat
            if x["x"]:
                continue        # one the PC needs after all: it is not blocked
            d = by_mac.get(x["m"])
            row = {"mac": x["m"], "title": d["name"] if d else (x["n"] or tr("A device with no known name")), "ip": d["ip"] if d else "",
                   "on": bool(x["a"])}
            if d:
                d["auto"] = row
            pol["auto"].append(row)
