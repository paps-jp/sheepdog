"""Which machine a registration belongs to: one PC is one row, also after sheepdog (or Windows)
is installed on it again, and a copy of a virtual machine is a PC of its own.

The agent sends two values with its registration and with every heartbeat (src/device.c). Both
are hashes it makes itself, so this server never holds the numbers they come from:

  hw     of the main board's own number (SMBIOS UUID). It stays when Windows is installed again
         and when sheepdog is removed and installed again; a hypervisor gives every copy of a
         virtual machine a new one. "" when the board has none worth the name (all 0, all F).
  os_id  of the number Windows gave itself when it was installed (MachineGuid). A copy of a
         virtual machine keeps it, so it only stands in where there is no hw.

Registering (same_pc): a row of the same organization with the same hw is the same PC. It is
taken over - new key, same row, same history - instead of a second row. Never across
organizations: the code presented decides the organization, and only its rows are looked at.

Heartbeat (seen): a PC registered by an older agent has no hw yet and learns it here. A
heartbeat with this PC's key but another hw is a copy made *after* registering (both machines
hold the same key). Which one is the copy cannot be told, only that there are two, while both
keep reporting: is_shared(). When the registered hw has not been heard from for ADOPT_AFTER
and the other one has, the board was replaced, and the other one becomes this PC's.
"""
import datetime as dt
import re

from sqlalchemy.orm import Session

from .models import Agent

_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")
ADOPT_AFTER = dt.timedelta(days=7)
SHARED_WINDOW = dt.timedelta(hours=24)


def clean(value: str) -> str:
    """A device id as the agent writes it (lower-case hex), or "" for anything else."""
    value = (value or "").strip().lower()
    return value if _ID_RE.match(value) else ""


def same_pc(db: Session, tenant_id: int, hw: str, os_id: str) -> Agent | None:
    """The row of this organization that is the machine now registering, if there is one.
    One taken off the list counts: the PC is back, and so is its history."""
    q = db.query(Agent).filter(Agent.tenant_id == tenant_id)
    if hw:
        q = q.filter(Agent.hw_id == hw)
    elif os_id:
        q = q.filter(Agent.hw_id == "", Agent.os_id == os_id)
    else:
        return None
    return q.order_by(Agent.removed_at.isnot(None), Agent.id.desc()).first()


def seen(agent: Agent, hw: str, os_id: str, now: dt.datetime) -> None:
    """Note which machine a heartbeat with this PC's key came from."""
    if not hw:
        if os_id and not agent.hw_id:
            agent.os_id = os_id
        return
    if not agent.hw_id or agent.hw_id == hw:
        agent.hw_id = hw
        agent.hw_seen_at = now
        if os_id:
            agent.os_id = os_id
        return
    if agent.hw_seen_at is None or now - agent.hw_seen_at > ADOPT_AFTER:
        # the one it was registered on is gone and this one keeps reporting: the same PC, new board
        agent.hw_id, agent.hw_seen_at = hw, now
        agent.dup_hw, agent.dup_at = "", None
        if os_id:
            agent.os_id = os_id
        return
    agent.dup_hw, agent.dup_at = hw, now


def is_shared(agent: Agent, now: dt.datetime) -> bool:
    """Two machines are reporting with this PC's key (both heard from within SHARED_WINDOW)."""
    return bool(agent.dup_at and agent.hw_seen_at
                and now - agent.dup_at < SHARED_WINDOW and now - agent.hw_seen_at < SHARED_WINDOW)
