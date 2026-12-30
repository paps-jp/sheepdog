"""「この起動元のものは、確かめたいものに出さない」: the organisation's contact names a program
(Claude, an editor, a build tool), and what that program started is listed under its name (and
among all that runs) instead of under 「確かめたいもの」 - on every PC of the organisation.
(Not to be mixed up with how the page lays out the first list - apps.started_together - which
folds rows under the program that started them and decides nothing.)

Nothing is hidden and nothing is let through. That a program is trusted says nothing about what
it starts: it starts whatever it is asked to. So the line is drawn by where the started program
is, not by who started it:

  * only a program in a place where an administrator alone can put a file (Program Files,
    Windows) is moved under the name. One in a person's own folders - Downloads, Temp, AppData -
    stays in 「確かめたいもの」 whoever started it;
  * the steps between the two (Claude -> bash -> awk) must be in such a place as well;
  * the program that is named must be signed, and is told by its file name and its signer, as
    in app/quiet.py - not by its folder, which changes with every update. A part of Windows
    (cmd.exe, powershell.exe) cannot be named: nearly everything is started through one.
"""
import re
from dataclasses import dataclass, field
from typing import Optional

from sqlalchemy.orm import Session

from .models import Launcher

MAX_PER_TENANT = 50
STEPS = 3                    # how far up the line a named program is looked for
_ADMIN_ONLY = re.compile(r"^C:\\(Program Files|Program Files \(x86\)|Windows)\\", re.I)


def admin_only(path: str) -> bool:
    """Is the file where only an administrator can put one? (By its place: the server cannot ask
    the PC who may write there, so only the three folders Windows itself keeps that way.)"""
    return bool(_ADMIN_ONLY.match(path or ""))


def can_name(e) -> bool:
    """May this program be named as one whose doings are listed under it?"""
    return bool(e.signer) and not e.windows and len(e.file) <= 120 and len(e.signer) <= 200


def key_of(e) -> tuple[str, str]:
    return e.file.lower(), e.signer


def find(db: Session, tenant_id: int, name: str, signer: str) -> Optional[Launcher]:
    return (db.query(Launcher).filter(Launcher.tenant_id == tenant_id, Launcher.name == name, Launcher.signer == signer).first())


def all_of(db: Session, tenant_id: int) -> list[Launcher]:
    return db.query(Launcher).filter(Launcher.tenant_id == tenant_id).order_by(Launcher.id).all()


def _up(e, named: dict, steps: int, seen: list):
    """The named program this one was started by, directly or through programs that are
    themselves where only an administrator can put a file. None = there is none."""
    for w in e.by:
        if any(w is s for s in seen):
            continue
        if can_name(w) and key_of(w) in named:
            return named[key_of(w)]
    if steps <= 1:
        return None
    for w in e.by:
        if any(w is s for s in seen) or not admin_only(w.path):
            continue
        got = _up(w, named, steps - 1, seen + [w])
        if got is not None:
            return got
    return None


@dataclass
class Group:
    launcher: Launcher
    rows: list = field(default_factory=list)
    icon: Optional[object] = None      # a row of this PC's list that is the program, for its picture


def fold(items: list, launchers: list[Launcher]) -> tuple[list[Group], set]:
    """(the groups, the keys of the rows that are in one): of the rows that would be in
    「確かめたいもの」, the ones started by a named program."""
    named = {(l.name, l.signer): l for l in launchers}
    groups = {l.id: Group(l) for l in launchers}
    moved = set()
    if not named:
        return [], moved
    for e in items:
        if can_name(e) and key_of(e) in named and groups[named[key_of(e)].id].icon is None:
            groups[named[key_of(e)].id].icon = e
        if not e.look or e.windows or not admin_only(e.path):
            continue
        l = _up(e, named, STEPS, [e])
        if l is not None:
            groups[l.id].rows.append(e)
            moved.add(e.key)
    return [g for g in groups.values() if g.rows], moved


def offers(items: list, launchers: list[Launcher]) -> None:
    """For each row, the programs up its line that the contact may name (and has not yet)."""
    named = {(l.name, l.signer) for l in launchers}
    for e in items:
        out, level, seen = [], [e], [e]
        for _ in range(STEPS):
            nxt = []
            for at in level:
                for w in at.by:
                    if any(w is s for s in seen):
                        continue
                    seen.append(w)
                    nxt.append(w)
                    if can_name(w) and key_of(w) not in named and w not in out:
                        out.append(w)
            level = nxt
        e.pick = out[:2]
