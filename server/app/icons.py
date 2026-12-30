"""The pictures of the programs on a PC, for the contact's list of them (routes/apps.py).

A PC sends a picture only when this server asks for it by name ("apps icons <keys>", the agent's
src/icons.c and src/upload.c), which it does while somebody has that PC's list open and for
pictures it does not have yet. What arrives is an .ico the agent wrote itself (src/fileicon.c):
one picture, square, 16 to 64 dots a side, 32 bits a dot, nothing packed. It is read as exactly
that or thrown away, and what is stored and shown is a PNG made here from the dots - bytes that
came from a PC are never handed to a browser as they came.

A picture says nothing about who made a program: any file can carry any picture. The list shows
who signed the program beside it.
"""
import base64
import binascii
import datetime as dt
import re
import struct
import zlib
from typing import Optional

from sqlalchemy.orm import Session

from .models import AppIcon, Command, utcnow

KEY = re.compile(r"^[0-9a-f]{16}$")
PER_COMMAND = 14            # keys in one command: its text is a column of 255
COMMANDS_AT_ONCE = 4        # commands of one round of asking
TRIES = 4                   # a picture asked for this often without an answer...
REST = dt.timedelta(hours=1)        # ...is left alone for this long (nobody is signed in at that PC)
# a program the PC said has no picture is asked about again after this. Not long: Windows has a
# picture for every kind of file, so "none" is nearly always a PC that could not look just then
# (sheepdog 1.0.2.13 said it for every program in its first minute after starting)
NONE_AGAIN = dt.timedelta(hours=1)
KEPT_PER_PC = 1500
MIN_VERSION = (1, 0, 2, 13)         # agents that know "apps icons"
B64_MAX = 24000
ANSWER_WAIT = dt.timedelta(minutes=3)


def key_of(path: str) -> str:
    """What a program's picture is called: FNV-1a (64 bits) of its place exactly as the PC listed
    it, as the agent's sd_icon_key makes it."""
    h = 0xcbf29ce484222325
    for b in path.encode("utf-8", "surrogatepass"):
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def knows(version: str) -> bool:
    """The agent of this version answers "apps icons"."""
    m = re.match(r"^(\d{1,5})\.(\d{1,5})\.(\d{1,5})\.(\d{1,5})$", version or "")
    return bool(m) and tuple(int(x) for x in m.groups()) >= MIN_VERSION


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def png_of(ico: bytes) -> Optional[bytes]:
    """The picture of an .ico as the agent writes it, as a PNG; None = it is not one of those."""
    if not isinstance(ico, (bytes, bytearray)) or len(ico) < 62:
        return None
    reserved, kind, count = struct.unpack_from("<HHH", ico, 0)
    if (reserved, kind, count) != (0, 1, 1):
        return None
    size, offset = struct.unpack_from("<II", ico, 14)
    hsize, w, h2, planes, bpp, comp = struct.unpack_from("<IiiHHI", ico, 22)
    if offset != 22 or hsize != 40 or planes != 1 or bpp != 32 or comp != 0:
        return None
    if not 16 <= w <= 64 or h2 != w * 2:
        return None
    mask_row = ((w + 31) // 32) * 4
    if len(ico) != 62 + w * w * 4 + mask_row * w or size != len(ico) - 22:
        return None
    rows = []
    for y in range(w - 1, -1, -1):                      # an .ico's rows run from the bottom up
        row = ico[62 + y * w * 4: 62 + (y + 1) * w * 4]
        out = bytearray(w * 4)
        out[0::4], out[1::4], out[2::4], out[3::4] = row[2::4], row[1::4], row[0::4], row[3::4]   # BGRA -> RGBA
        rows.append(b"\x00" + bytes(out))
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, w, 8, 6, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + _chunk(b"IEND", b""))


def decode(text) -> Optional[bytes]:
    """base64 as the agent sends it, to bytes; None = not that."""
    if not isinstance(text, str) or not 64 <= len(text) <= B64_MAX or len(text) % 4:
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def wanted(db: Session, tid: int, agent_id: int, keys: list[str], now: dt.datetime) -> list[str]:
    """Which of these pictures to ask the PC for now: the ones not here, not asked for too often
    lately. Rows for new ones are added (the caller commits)."""
    keys = [k for k in dict.fromkeys(keys) if KEY.match(k)]
    if not keys:
        return []
    have = {r.key: r for r in db.query(AppIcon).filter(AppIcon.agent_id == agent_id, AppIcon.key.in_(keys))}
    out = []
    for k in keys:
        r = have.get(k)
        if r is None:
            out.append(k)
        elif r.got_at is not None:
            if r.png is None and now - r.got_at >= NONE_AGAIN:
                out.append(k)
        elif r.tries < TRIES or now - r.asked_at >= REST:
            out.append(k)
        if len(out) >= PER_COMMAND * COMMANDS_AT_ONCE:
            break
    return out


def ask(db: Session, tid: int, agent_id: int, user_id: int, keys: list[str], now: dt.datetime) -> int:
    """Queue the commands that ask a PC for these pictures, and note that they were asked for.
    Returns how many commands. The caller commits."""
    if not keys:
        return 0
    # the questions before this one: answered ones are gone already (routes/api.py); what the PC never
    # fetched, or fetched and never answered, goes now
    for c in db.query(Command).filter(Command.agent_id == agent_id, Command.kind == "apps", Command.args.like("icons %")):
        if c.state != "running" or now - c.created_at >= ANSWER_WAIT:
            db.delete(c)
    have = {r.key: r for r in db.query(AppIcon).filter(AppIcon.agent_id == agent_id, AppIcon.key.in_(keys))}
    for k in keys:
        r = have.get(k)
        if r is None:
            db.add(AppIcon(tenant_id=tid, agent_id=agent_id, key=k, asked_at=now, tries=1))
        else:
            if r.got_at is not None or now - r.asked_at >= REST:
                r.tries, r.got_at = 0, None
            r.tries += 1
            r.asked_at = now
    n = 0
    for i in range(0, len(keys), PER_COMMAND):
        db.add(Command(tenant_id=tid, agent_id=agent_id, kind="apps", args="icons " + " ".join(keys[i:i + PER_COMMAND]),
                       created_by=user_id))
        n += 1
    return n


def asking(db: Session, agent_id: int, now: dt.datetime) -> bool:
    """A question about pictures is still on its way to this PC, or being answered. One that is
    older than ANSWER_WAIT is not waited for: the PC was off, or its answer was lost."""
    return db.query(Command.id).filter(Command.agent_id == agent_id, Command.kind == "apps",
                                       Command.args.like("icons %"),
                                       Command.state.in_(("pending", "running")),
                                       Command.created_at > now - ANSWER_WAIT).first() is not None


def store(db: Session, cmd: Command, events) -> int:
    """What a PC sent for an "apps icons" command: only pictures of the keys that command named.
    Returns how many were stored (a program without a picture counts)."""
    named = set(cmd.args.split()[1:])
    rows = {r.key: r for r in db.query(AppIcon).filter(AppIcon.agent_id == cmd.agent_id, AppIcon.key.in_(named))} if named else {}
    now, n = utcnow(), 0
    for it in events if isinstance(events, list) else []:
        if not isinstance(it, dict):
            continue
        key, text = it.get("k"), it.get("i")
        if not isinstance(key, str) or key not in named or key not in rows:
            continue
        named.discard(key)                              # once each
        row = rows[key]
        if text == "":
            row.png, row.got_at = None, now
            n += 1
            continue
        raw = decode(text)
        png = png_of(raw) if raw is not None else None
        if png is None:
            continue                                    # not a picture of the agent's making: as if not sent
        row.png, row.got_at = png, now
        n += 1
    return n


def have(db: Session, agent_id: int, keys: list[str]) -> set[str]:
    """Which of these pictures can be shown."""
    if not keys:
        return set()
    return {k for (k,) in db.query(AppIcon.key).filter(AppIcon.agent_id == agent_id, AppIcon.key.in_(keys),
                                                        AppIcon.png.isnot(None))}


def tidy(db: Session, agent_id: int) -> None:
    """A PC whose programs change their place with every update gathers pictures nobody looks at:
    past KEPT_PER_PC, the ones asked for longest ago go."""
    n = db.query(AppIcon.id).filter(AppIcon.agent_id == agent_id).count()
    if n <= KEPT_PER_PC:
        return
    old = [i for (i,) in db.query(AppIcon.id).filter(AppIcon.agent_id == agent_id)
           .order_by(AppIcon.asked_at, AppIcon.id).limit(n - KEPT_PER_PC + 200)]
    db.query(AppIcon).filter(AppIcon.id.in_(old)).delete(synchronize_session=False)
