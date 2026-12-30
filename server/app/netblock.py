"""「ブロックする」: devices on a PC's network that the organisation's contact does not want a PC
to talk with (the agent's src/netblock.c does it: Windows' own filters on that PC, both ways).

A device is named by its hardware address. An entry holds for one PC, or (agent_id NULL) for
every PC of the organisation. The list is not sent as a command: every heartbeat's answer
carries the whole list for that PC ("netblock": "<12 digits> <12 digits> ..."), and the PC makes
its own copy match - so an entry taken off here comes off there with the next heartbeat, and a
PC that was away catches up by itself. A PC whose sheepdog is older ignores it.

What cuts nothing off: the PC itself, the way out of its network, its name servers. The agent
never filters those, whatever the list says; this side does not offer them either (as far as the
PC's own list of devices tells which they are).

A person at a PC can block a device for that PC too (the PC's own page). Those entries are the
PC's and stay there: the PC does not tell this server of them, and what a PC says is read here
as the contact's entries only.
"""
import re

from sqlalchemy.orm import Session

from .i18n import tr
from .models import NetBlock
from .pcview import version_of

MIN_VERSION = (1, 0, 2, 19)     # the first agent that blocks devices
PER_PC = 40                     # as many of the contact's as the agent keeps (src/sheepdog.h: SD_NB_ORG)
PER_ORG = 200                   # entries an organisation may have in all
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def can(agent) -> bool:
    return version_of(agent.version) >= MIN_VERSION


def clean_mac(text) -> str:
    """A hardware address one device can have, lower case with colons; "" otherwise."""
    m = text.strip().lower() if isinstance(text, str) else ""
    if not _MAC.match(m) or int(m[:2], 16) & 1 or m == "00:00:00:00:00:00":
        return ""
    return m


def rows_for(db: Session, tenant_id: int, agent_id: int) -> list[NetBlock]:
    """The contact's entries that hold for this PC: its own first, then the organisation's."""
    rows = (db.query(NetBlock).filter(NetBlock.tenant_id == tenant_id,
                                      (NetBlock.agent_id == agent_id) | (NetBlock.agent_id.is_(None)))
            .order_by(NetBlock.id).all())
    return [r for r in rows if r.agent_id is not None] + [r for r in rows if r.agent_id is None]


def for_agent(db: Session, agent) -> str:
    """What the heartbeat's answer carries: the devices, each once, as many as the PC keeps."""
    seen, out = set(), []
    for r in rows_for(db, agent.tenant_id, agent.id):
        mac = clean_mac(r.mac)
        if mac and mac not in seen and len(out) < PER_PC:
            seen.add(mac)
            out.append(mac.replace(":", ""))
    return " ".join(out)


def _state(kept: bool, addrs: list) -> tuple[str, str]:
    if kept:
        return "kept", tr("Not blocked. This device is one the PC needs in order to use the network (a router, for instance).")
    if addrs:
        return "on", tr("Communication with this PC is stopped.")
    return "idle", tr("It is not connected now, so it will be blocked from when it connects.")


def decorate(net: dict, data, rows: list, agent) -> None:
    """Put into the page's list of devices (pcview.net) which of them the PC is not to talk with:
    net["blocked"] = one line a device, and "blk" at each device's own row. `data` is the PC's
    cleaned answer (its "blocked" = which of the contact's entries it has, and what it does about
    them), `rows` the contact's entries for this PC as this server has them."""
    net["can_block"] = can(agent)
    said = (data or {}).get("blocked")
    net["block_known"] = said is not None            # False: the PC has not told (older, or no answer yet)
    by_mac: dict[str, dict] = {}

    def one(mac: str) -> dict:
        return by_mac.setdefault(mac, {"mac": mac, "name": "", "rows": [], "applied": False, "kept": False, "addrs": []})

    for r in rows:
        mac = clean_mac(r.mac)
        if mac:
            b = one(mac)
            b["rows"].append({"id": r.id, "all": r.agent_id is None})
            b["name"] = b["name"] or r.name
    for x in said or []:
        b = one(x["m"])
        b["name"] = b["name"] or x["n"]
        b["kept"] = b["kept"] or x["x"]
        b["addrs"] += [a for a in x["a"] if a not in b["addrs"]]
        b["applied"] = True
    out = []
    for b in by_mac.values():
        state, text = _state(b["kept"], b["addrs"])
        if b["rows"] and not b["applied"]:
            # ours, and the PC has not said yet that it has it
            state = "wait"
            text = (tr("The request to block was sent. It is blocked once it reaches the PC (a minute or two).") if net["can_block"]
                    else tr("Added to the block list. It will be blocked once sheepdog on this PC is the new version."))
        elif b["applied"] and not b["rows"]:
            state, text = "wait", tr("The request to unblock was sent. It connects again once it reaches the PC (a minute or two).")
        b.update(state=state, text=text, who=tr("Blocked by an administrator."),
                 badge=tr("Blocked") if state == "on" else tr("Block (on hold)") if state == "kept" else tr("Block ##noun"),
                 dot="bad" if state == "on" else "wait" if state == "wait" else "off")
        out.append(b)
    devs = {}
    for part in ("here", "fresh", "gone"):
        for d in net.get(part, []):
            devs[d["mac"]] = d
            d["blk"] = by_mac.get(d["mac"])
    for b in out:
        d = devs.get(b["mac"])
        b["title"] = d["name"] if d else (b["name"] or tr("A device with no known name"))
        b["ip"] = d["ip"] if d else ""
    net["blocked"] = out
