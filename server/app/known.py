"""「前に問題なしとした形」: what was judged to be fine once is settled by looking it up, with no reading.

A person (「問題ない操作だった」) or the AI ("safe") judges one alert. What they judged is kept as a
SHAPE - which rule, which signed program, started by which, doing what to which kind of place - and
an alert of the same shape that arrives later is stored as settled (Alert.resolution "known"). No
AI is asked, so it costs no reading and no time, and it works for an organization without the AI.

The shape
  rule + the program (file name, signer) + what started it (name, signer) + the thing it touched:
    a file / a module / another program   its folder and name, with what differs from PC to PC
                                          and from day to day replaced by "*" (the drive, the
                                          user's name, GUIDs, cache folders, counters like [1])
    a place in the registry               the key (the user's SID replaced), and its value hashed
    a command                             the command itself, hashed (it is never kept as text)
  An unsigned program has no shape (a name is something anybody can give a file); neither has an
  alert of a rule too heavy to settle by itself (heavy()).

Two ways an arriving alert is settled
  1. The same organization judged this very shape fine before (ShapeTenant), not more than KEEP
     ago, and never judged it bad.
  2. The operator approved the shape for everybody (KnownShape.state "ok"): this shape, or, with
     wide_ok, every file name of that kind in that folder. Only the operator can do that - counts
     from several organizations never do it by themselves, because anybody can register an
     organization and say "fine" to open a hole for everybody else.

Who started it, for a rule that cannot see who (wide_ok on a command)
  A rule taken in from Sigma judges by names and by the words of a command; it never sees who
  signed anything. So some of them match what a signed program does all day (the way every Node.js
  program starts a shell is the way one attack tool does). The command differs every time, so its
  shape never comes twice. For such a rule alone (SOURCED), the operator can approve wider: this
  rule + this program (name, signer) + started by that program (name, signer), whatever the command.
    - only a rule taken in from somewhere else - all of them only record. A rule of our own that
      reads what the command says (a packed-up command, a download) is never widened this way:
      that a program is trusted says nothing about what it is asked to start;
    - the program that started it must be signed and must not be a part of Windows (cmd.exe,
      explorer.exe: nearly everything is started through one of those);
    - not when the PC says the starter is not the one that really made the process (ParentSpoofed).
  It is taken back like any other approval when one of its kind is judged bad.

  "That program" is looked for up the line of starters, where the PC says the line (an agent from
  1.0.2.26 on: ParentImage2/3 and ParentSigner2/3, src/who.c). Programs mostly start things through
  a shell (Claude -> cmd.exe -> pwsh.exe -> ...), and "cmd.exe started it" says nothing. So a shell
  (BETWEEN) that is signed and is where only an administrator can put a file is stepped over, and
  the first program above that is not a shell is the one the command is put down to (_root). A
  shell anywhere else, an unsigned step, a line that ends in shells, a part of Windows at the top:
  there is no such program, and nothing can be widened. The line is as long as the PC says it
  (three steps); an older agent says one, and a shell as the only step gives nothing, as before.
  A command put down to a program further up carries that in its shape as well ("via ..."): the
  same command through another program is another shape.
  A shape that is judged bad afterwards (「対応が終わった」, or a person putting a settled one back)
  stops being settled: for that organization, and an approval of the operator is taken back until
  the operator looks again.

A rule of our own that reads the command, with nobody pressing anything
  「中身を隠した命令が実行されました」 and its like report every command of one kind, and a tool
  that works that way (an editor, an AI assistant) does it a hundred times a day, each time with
  another command - so no shape of it ever comes twice, and until now a person had to say
  「今後も問題なしにする」 (app/quiet.py). Two things settle it without that, for a rule of the
  "確認" kind and a command that is calm (decode.calm(): nothing left unreadable, no program packed
  inside, and none of the kinds of thing that matter - fetching and running, staying, taking
  secrets, blinding the defences, destroying, reaching other PCs). A command that is not calm is
  never settled this way, whoever started it: it is put before a person, or read by the AI.
    - The operator approves the KIND for everybody: this rule + this program + put down to that
      program (_root), whatever the calm command. The kind has a row of its own (name "cmd:*"),
      made when the first alert of it arrives anywhere and counting how many arrived (seen), so
      the operator sees what is reported all day without anybody having judged anything.
    - An organization with the AI: when RUN readings in a row called alerts of one kind "safe"
      (each of them a whole record, ai.acts()), the kind is settled for that organization for
      SAMPLE; after that the next one is read again, and "safe" carries it on. A reading that is
      not "safe" starts the count again; a person's "this was bad" ends it for good.
  What a PC keeps of a long command is its beginning (see decode.calm): of such a command only
  that much is judged, here and by the AI. This quietens what is known; it is not a defence.

What the ledger holds (KnownShape) is shapes and counts. It names no organization and no person;
a command is a hash; a file name under a user's own folders (Documents, Desktop, ...) is shown to
the operator only when two organizations have the same one (listing()).

Somebody who already controls a PC can make it report any shape. This quietens what is known; it
is not a defence. The alert is still stored, says how it was settled, and can be put back.

The operator's side, on the server (this file is also the command):
    python -m app.known list [--all]
    python -m app.known ok ID [--wide] [--days 90]
    python -m app.known no ID
    python -m app.known undo ID
listing() and decide() are what a page for the operator would call as well.
"""
import datetime as dt
import hashlib
import logging
import ntpath
import re
from dataclasses import dataclass
from typing import Iterable, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from . import decode, quiet
from .models import Alert, KnownShape, ShapeTenant, utcnow
from .plain import CHECK, IMPORTANT, hidden, is_private

log = logging.getLogger("sheepdog.known")

RESOLUTION = "known"                    # Alert.resolution of one that was settled by its shape
NOTE_OWN = "前に「問題ない操作」とした動きと同じ形です"       # (written until 2026-12-29: it does not say whose word it was)
NOTE_OWN_PERSON = "前に担当者が「問題ない操作」とした動きと同じ形です"      # ...and who that was, where it is known
NOTE_OWN_AI = "前に AI が「問題なし」と見た動きと同じ形です"
NOTE_ALL = "sheepdog DB にある、問題のない動きの形です"
NOTE_ALL_BEFORE = "運営が確かめた、問題のない動きの形です"    # the same, as records made before 2026-12-30 hold it
NOTE_AI = "これまで AI が続けて「問題なし」と見た動きと同じ種類です"
RUN = 3                                 # readings in a row that called a kind "safe" before it is settled by itself
SAMPLE = dt.timedelta(days=7)           # ...for so long; then the next one of the kind is read again
ANY = "cmd:*"                           # KnownShape.name of the row that stands for a kind: any command
KEEP = dt.timedelta(days=90)            # how long one judgement of an organization settles its shape
LEVELS = IMPORTANT + CHECK + ("low",)   # low: only recorded, but listed at the console all the same
SOURCED = ("sigma_",)                   # rules taken in from somewhere else: they judge by names and words alone
# Rules that are looked at one by one, always: getting at passwords, wiping backups and logs,
# encrypting files, touching the watching itself. (Every "critical" one is among them as well.)
HEAVY = ("lsass", "ransom", "shadow_delete", "self_", "tamper", "defender_disable", "backup_delete",
         "recovery_disable", "eventlog_clear", "reg_save_hives", "admin_add", "known_abused", "store_theft", "invisible_code",
         "ps_script_")

_DRIVE = re.compile(r"^(?:\\\?\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+)(?=\\)", re.I)
_USER = re.compile(r"(\\users\\)[^\\]+", re.I)
_SID = re.compile(r"s-1-5-21(?:-\d+){3,4}(?:_classes)?", re.I)
_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I)
_HEX = re.compile(r"[0-9a-f]{16,}", re.I)
_CACHE = re.compile(r"(?=.*\d)(?=.*[A-Z])[A-Z0-9]{8}")      # a folder of the web cache: WT2H5AWS
_COUNT = re.compile(r"\[\d+\]")
_OWN = re.compile(r"^\\users\\\*\\(?!appdata\\)", re.I)       # where people name their own files
_WINDOWS = re.compile(r"^\\windows\\", re.I)
_ADMIN = re.compile(r"^\\(windows|program files|program files \(x86\))\\", re.I)      # where an administrator alone puts a file
BETWEEN = ("cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "wsl.exe", "conhost.exe")     # shells: what is started through them is somebody else's doing
LINE = ("", "2", "3")       # ParentImage, ParentImage2, ParentImage3: as far up as an agent says


def heavy(rule_id: str, level: str) -> bool:
    rule = (rule_id or "").lower()
    return (level or "").lower() == "critical" or is_private(rule_id) or any(part in rule for part in HEAVY)


def _folder(part: str) -> str:
    if _GUID.fullmatch(part) or _CACHE.fullmatch(part) or _HEX.fullmatch(part):
        return "*"
    return re.sub(r"\d{5,}", "*", part).lower()


def _file(place: str) -> tuple[str, str, str]:
    """(folder, name, extension) of a path, with what changes from PC to PC taken out."""
    p = _USER.sub(r"\1*", _DRIVE.sub("", place.strip().strip('"').replace("/", "\\")))
    folder, name = ntpath.split(p)
    folder = "\\".join(_folder(part) for part in folder.split("\\"))
    name = _HEX.sub("*", _GUID.sub("*", _COUNT.sub("[*]", name.lower())))
    return folder[:520], name[:255], ntpath.splitext(name)[1][:20]


def _hash(text: str, n: int) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:n]


def _thing(fields: dict) -> Optional[tuple[str, str, str, bool]]:
    """(folder, name, extension, it is a file) of what the alert is about; None = nothing a shape can be made of."""
    def word(name: str) -> str:
        v = fields.get(name)
        return v.strip() if isinstance(v, str) else ""
    for name in ("TargetFilename", "ImageLoaded", "TargetImage"):
        if word(name):
            return _file(word(name)) + (True,)
    if word("TargetObject"):
        key = _SID.sub("*", _GUID.sub("*", word("TargetObject").lower()))[:520]
        return key, ("=" + _hash(word("Details"), 16)) if word("Details") else "", "", False
    if word("CommandLine"):
        # the command as it is, but for the user's name and the spacing: a letter of another case
        # is another command (a packed-up command is told apart by exactly that)
        return "", "cmd:" + _hash(_USER.sub(r"\1*", " ".join(word("CommandLine").split())), 32), "", False
    return None


@dataclass(frozen=True)
class Shape:
    rule_id: str
    actor_name: str
    actor_signer: str
    starter_name: str
    starter_signer: str
    place: str
    name: str
    ext: str
    is_file: bool = False
    any_command: bool = False       # a command of a SOURCED rule that can be put down to a signed program (root)
    root_name: str = ""             # the program the command is put down to: what started it, shells stepped over
    root_signer: str = ""

    @property
    def key(self) -> str:
        return _hash("\x1f".join((self.rule_id, self.actor_name, self.actor_signer, self.starter_name,
                                  self.starter_signer, self.place, self.name)), 64)

    @property
    def kind(self) -> str:
        """The key of the row that stands for every command of this kind ("" = there is no such kind)."""
        return _hash("kind\x1f" + self.wide, 64) if self.any_command else ""

    @property
    def wide(self) -> str:
        """The same for every file name of this kind in this folder - or, for a command, whatever the
        command, by this program when that program started it ("" = there is no such thing)."""
        if self.any_command:
            return _hash("\x1f".join(("anycmd", self.rule_id, self.actor_name, self.actor_signer, self.root_name,
                                      self.root_signer)), 64)
        if not self.is_file or not self.ext:
            return ""
        return _hash("\x1f".join(("wide", self.rule_id, self.actor_name, self.actor_signer, self.starter_name,
                                  self.starter_signer, self.place, self.ext)), 64)


def of(rule_id: str, level: str, fields) -> Optional[Shape]:
    """The shape of an alert; None = it has none, and is never settled by itself."""
    if not isinstance(fields, dict) or (level or "").lower() not in LEVELS or heavy(rule_id, level):
        return None
    w = quiet.who(fields)
    thing = _thing(fields) if w.known else None
    if thing is None:
        return None
    rule = (rule_id or "")[:120]
    top = root(fields) if thing[1].startswith("cmd:") and w.has_starter else None
    if top is not None and top != (w.starter_name, w.starter_signer):
        thing = (f"via {top[0]} ({top[1]})"[:520],) + thing[1:]
    # every command of this rule by this program, when that program started it: a rule taken in
    # from elsewhere (it only records); or a rule of our own of the "Check" kind, for a calm command
    widen = top is not None and (rule.lower().startswith(SOURCED) or (quiet.can_except(level) and decode.calm(fields)))
    return Shape(rule, w.actor_name, w.actor_signer, w.starter_name, w.starter_signer, *thing,
                 any_command=widen, root_name=top[0] if top else "", root_signer=top[1] if top else "")


def root(fields: dict) -> Optional[tuple[str, str]]:
    """(name, signer) of the program a command is put down to: up the line of starters, over the
    shells, to the first program that is not one. None = there is none that can be named (see the top)."""
    if str(fields.get("ParentSpoofed", "")).strip().lower() == "true":
        return None
    for n in LINE:
        place = fields.get("ParentImage" + n)
        signer = fields.get("ParentSigner" + n)
        if not isinstance(place, str) or not place.strip() or not isinstance(signer, str) or not signer.strip():
            return None                 # the line ends here, or this step is signed by nobody
        local = _DRIVE.sub("", place.strip().strip('"').replace("/", "\\"))
        name = quiet._name(place)
        if name in BETWEEN:
            if not _ADMIN.match(local):
                return None             # a shell somebody put elsewhere
            continue
        if not name or _WINDOWS.match(local):
            return None                 # a part of Windows: nearly everything is started through one
        return name, quiet.one_line(signer, 200)
    return None


def _of_alert(a: Alert) -> Optional[Shape]:
    return None if hidden(a) else of(a.rule_id, a.level, quiet.fields_of(a))


def refused(db: Session, tenant_id: int, a: Alert) -> bool:
    """Somebody said no to the shape of this alert: the organization ("this was a problem"), or the
    operator, to the shape or to its kind. It is not settled by anything else either (app/purpose.py)."""
    s = _of_alert(a)
    if s is None:
        return False
    rows = db.query(KnownShape).filter(KnownShape.key.in_([k for k in (s.key, s.kind) if k])).all()
    if any(r.state == "no" for r in rows):
        return True
    return bool(rows) and db.query(ShapeTenant.id).filter(
        ShapeTenant.tenant_id == tenant_id, ShapeTenant.shape_id.in_([r.id for r in rows]), ShapeTenant.bad > 0).first() is not None


def _live(row: Optional[KnownShape], now: dt.datetime) -> bool:
    return row is not None and row.state == "ok" and (row.until is None or now < row.until)


def _row(db: Session, s: Shape, a: Alert, now: dt.datetime) -> KnownShape:
    row = db.query(KnownShape).filter(KnownShape.key == s.key).first()
    if row is None:
        row = KnownShape(key=s.key, wide=s.wide, rule_id=s.rule_id, level=(a.level or "")[:20], category=(a.category or "")[:40],
                         actor_name=s.actor_name, actor_signer=s.actor_signer, starter_name=s.starter_name,
                         starter_signer=s.starter_signer, place=s.place, name=s.name, ext=s.ext,
                         fine_person=0, fine_ai=0, bad=0, tenants=0, auto=0, first_at=now, last_at=now, state="", wide_ok=0)
        db.add(row)
        db.flush()
    return row


def _kind_row(db: Session, s: Shape, a: Alert, now: dt.datetime) -> KnownShape:
    """The row that stands for every command of s's kind (made when the first one arrives)."""
    row = db.query(KnownShape).filter(KnownShape.key == s.kind).first()
    if row is None:
        row = KnownShape(key=s.kind, wide=s.wide, rule_id=s.rule_id, level=(a.level or "")[:20], category=(a.category or "")[:40],
                         actor_name=s.actor_name, actor_signer=s.actor_signer, starter_name=s.root_name,
                         starter_signer=s.root_signer, place="", name=ANY, ext="",
                         fine_person=0, fine_ai=0, bad=0, tenants=0, auto=0, seen=0, first_at=now, last_at=now, state="", wide_ok=0)
        db.add(row)
        db.flush()
    return row


def _mine(db: Session, row: KnownShape, tenant_id: int, now: dt.datetime) -> ShapeTenant:
    st = db.query(ShapeTenant).filter(ShapeTenant.shape_id == row.id, ShapeTenant.tenant_id == tenant_id).first()
    if st is None:
        st = ShapeTenant(shape_id=row.id, tenant_id=tenant_id, fine_person=0, fine_ai=0, bad=0, auto=0, last_at=now)
        db.add(st)
        db.flush()
    return st


def _kind_mine(db: Session, kind: KnownShape, tenant_id: int, now: dt.datetime) -> ShapeTenant:
    st = db.query(ShapeTenant).filter(ShapeTenant.shape_id == kind.id, ShapeTenant.tenant_id == tenant_id).first()
    if st is None:
        st = _mine(db, kind, tenant_id, now)
        kind.tenants = (kind.tenants or 0) + 1      # of a kind: the organizations it arrived at
    return st


def settle_arrivals(db: Session, tenant_id: int, rows: list, now: Optional[dt.datetime] = None) -> int:
    """Alerts that are being stored (not yet flushed): the ones of a known shape are stored as
    settled. Returns how many. The caller commits."""
    now = now or utcnow()
    shapes: dict[Shape, list] = {}
    kinds: dict[str, list] = {}             # every arriving command of a kind, also one filed under an exception
    for a in rows:
        s = _of_alert(a)
        if s is None:
            continue
        if s.kind:
            kinds.setdefault(s.kind, [s, a, 0])[2] += 1
        if (a.status or "open") != "open" or a.resolution:
            continue                        # filed under an exception of the organization already
        shapes.setdefault(s, []).append(a)
    # the kinds are counted as they arrive: that is what the operator's list is made of
    kind_rows, kind_mine = {}, {}
    for key, (s, a, n) in kinds.items():
        row = kind_rows[key] = _kind_row(db, s, a, now)
        kind_mine[key] = _kind_mine(db, row, tenant_id, now)
        row.seen, row.last_at = (row.seen or 0) + n, now
    if not shapes:
        db.flush()
        return 0
    by_key = {r.key: r for r in db.query(KnownShape).filter(KnownShape.key.in_([s.key for s in shapes]))}
    wides = {s.wide for s in shapes if s.wide}
    by_wide: dict[str, list] = {}
    if wides:
        for r in db.query(KnownShape).filter(KnownShape.wide.in_(wides), KnownShape.state == "ok", KnownShape.wide_ok == 1):
            by_wide.setdefault(r.wide, []).append(r)
    mine = {}
    if by_key:
        mine = {st.shape_id: st for st in db.query(ShapeTenant).filter(
            ShapeTenant.tenant_id == tenant_id, ShapeTenant.shape_id.in_([r.id for r in by_key.values()]))}
    todo = []
    for s, alerts in shapes.items():
        row = by_key.get(s.key)
        st = mine.get(row.id) if row is not None else None
        kind, kst = kind_rows.get(s.kind), kind_mine.get(s.kind)
        if (row is not None and row.state == "no") or (st is not None and st.bad):
            continue                        # somebody said no to this very shape
        if kind is not None and kind.state == "no":
            continue                        # ...or the operator to its kind
        if _live(row, now) or any(_live(w, now) for w in by_wide.get(s.wide, ())):
            note = NOTE_ALL
        elif st is not None and st.fine_person + st.fine_ai > 0 and st.until is not None and now < st.until:
            note = NOTE_OWN_PERSON if st.fine_person else NOTE_OWN_AI      # a person's word goes before a reading
        elif kst is not None and not kst.bad and (kst.fine_ai or 0) >= RUN and kst.until is not None and now < kst.until:
            note = NOTE_AI                  # the readings of this organization, RUN in a row, not longer ago than SAMPLE
        else:
            continue
        row = row or _row(db, s, alerts[0], now)
        st = st or _mine(db, row, tenant_id, now)
        row.auto, st.auto = (row.auto or 0) + len(alerts), (st.auto or 0) + len(alerts)
        if kind is not None:
            kind.auto, kst.auto = (kind.auto or 0) + len(alerts), (kst.auto or 0) + len(alerts)
        todo.append((alerts, note))
    db.flush()
    # only now, with the ledger written: a failure above leaves every alert as it came
    for alerts, note in todo:
        for a in alerts:
            a.status, a.resolution, a.resolved_by, a.resolved_at, a.resolve_note = "resolved", RESOLUTION, None, now, note
    return sum(len(alerts) for alerts, _ in todo)


def settle_safely(db: Session, tenant_id: int, rows: list) -> int:
    """settle_arrivals() for the path that stores alerts: whatever goes wrong here, the alerts
    are stored as they came (the ledger is a convenience; storing an alert is not)."""
    try:
        with db.begin_nested():
            return settle_arrivals(db, tenant_id, rows)
    except Exception:
        log.exception("known: could not look the arriving alerts up")
        return 0


def remember(db: Session, tenant_id: int, alerts: Iterable[Alert], verdict: str, now: Optional[dt.datetime] = None) -> int:
    """record() for the paths that settle an alert: a ledger that cannot be written never keeps
    a person, or a reading, from settling what they judged."""
    try:
        with db.begin_nested():
            return record(db, tenant_id, alerts, verdict, now)
    except Exception:
        log.exception("known: could not remember a judgement")
        return 0


def record(db: Session, tenant_id: int, alerts: Iterable[Alert], verdict: str, now: Optional[dt.datetime] = None) -> int:
    """A judgement of these alerts: "person" (fine, said a person), "ai" (fine, said a reading),
    "bad", or "doubt" (a reading that did not say "safe": nothing is judged, but the count of
    readings in a row of its kind starts again). Each shape among them is counted once. Returns
    how many shapes. The caller commits."""
    now = now or utcnow()
    shapes: dict[str, tuple[Shape, Alert]] = {}
    for a in alerts:
        s = _of_alert(a)
        if s is not None:
            shapes.setdefault(s.key, (s, a))
    kinds = set()
    for s, a in shapes.values():
        if s.kind and s.kind not in kinds and verdict in ("ai", "bad", "doubt"):
            # the kind, for this organization: readings that called it fine, in a row
            kinds.add(s.kind)
            kind = _kind_row(db, s, a, now)
            kst = _kind_mine(db, kind, tenant_id, now)
            if verdict == "ai":
                kst.fine_ai = (kst.fine_ai or 0) + 1
                kst.until = now + SAMPLE if kst.fine_ai >= RUN else None
            else:
                kst.fine_ai, kst.until = 0, None
                if verdict == "bad":
                    kind.bad, kst.bad = (kind.bad or 0) + 1, (kst.bad or 0) + 1
            kst.last_at = now
        if verdict == "doubt":
            continue
        row = _row(db, s, a, now)
        st = _mine(db, row, tenant_id, now)
        if verdict == "bad":
            row.bad, st.bad = (row.bad or 0) + 1, (st.bad or 0) + 1
            # an approval for everybody does not outlive a "this was bad": the operator looks again
            approved = [row] if row.state == "ok" else []
            if s.wide:
                approved += db.query(KnownShape).filter(KnownShape.wide == s.wide, KnownShape.state == "ok",
                                                        KnownShape.wide_ok == 1, KnownShape.id != row.id).all()
            for r in approved:
                r.state, r.wide_ok, r.decided_at, r.decided_by = "", 0, now, "taken back: judged bad"
                log.warning("known: the approval of shape %d was taken back (one of its kind was judged bad)", r.id)
        else:
            if (st.fine_person or 0) + (st.fine_ai or 0) == 0:
                row.tenants = (row.tenants or 0) + 1
            if verdict == "ai":
                row.fine_ai, st.fine_ai = (row.fine_ai or 0) + 1, (st.fine_ai or 0) + 1
            else:
                row.fine_person, st.fine_person = (row.fine_person or 0) + 1, (st.fine_person or 0) + 1
            st.until = now + KEEP
        row.last_at = st.last_at = now
    return len(shapes)


def _judged(st: ShapeTenant) -> bool:
    return (st.fine_person or 0) + (st.fine_ai or 0) + (st.bad or 0) > 0


def judged(db: Session, tenant_id: int) -> int:
    """Shapes and kinds one organization has judged (a kind that only arrived is not one)."""
    return sum(1 for st in db.query(ShapeTenant).filter(ShapeTenant.tenant_id == tenant_id) if _judged(st))


def forget(db: Session, tenant_id: int) -> int:
    """Take what one organization judged out of the ledger, as if it had judged nothing (app/reset.py:
    an organization that is trying things out starts again). Its part of the counts of each shape
    goes with it. What the operator decided about a shape stays as it is. Returns how many it had
    judged. The caller commits."""
    n = 0
    for st in db.query(ShapeTenant).filter(ShapeTenant.tenant_id == tenant_id).all():
        n += _judged(st)
        row = db.get(KnownShape, st.shape_id)
        if row is not None:
            if row.name == ANY:             # a kind: the organizations it arrived at, and their "bad"
                row.tenants = max(0, (row.tenants or 0) - 1)
            else:
                if (st.fine_person or 0) + (st.fine_ai or 0) > 0:
                    row.tenants = max(0, (row.tenants or 0) - 1)
                row.fine_person = max(0, (row.fine_person or 0) - (st.fine_person or 0))
                row.fine_ai = max(0, (row.fine_ai or 0) - (st.fine_ai or 0))
            row.bad = max(0, (row.bad or 0) - (st.bad or 0))
        db.delete(st)
    return n


# ------------------------------------------------------------------ the operator's side

def _shown(row: KnownShape) -> str:
    if row.name == ANY:
        return ("(この起動元からの命令すべて。あいだのシェルは問いません" +
                ("" if row.rule_id.lower().startswith(SOURCED) else "。危ない動きが見える命令は含みません") + ")")
    if row.name.startswith("cmd:"):
        via = f" 元の起動元 {row.place[4:]}" if row.place.startswith("via ") else ""
        return ("(この起動元からの命令すべて。あいだのシェルは問いません)" if row.wide_ok else "(命令。中身は保存していません)") + via
    if row.name.startswith("="):
        return row.place + " (値あり)"
    if _OWN.match(row.place + "\\") and (row.tenants or 0) < 2:
        return row.place + "\\(名前は 2 団体から同じものが来るまで出しません)" + row.ext
    return (row.place + "\\" + row.name) if row.name else row.place


def listing(db: Session, every: bool = False, limit: int = 200) -> list[dict]:
    """The kinds (every command of a rule by one program put down to another), the most arrived
    first, then the shapes, the most judged first: for the operator to see what is reported for
    nothing, and to approve. No organization is named."""
    q = db.query(KnownShape)
    if not every:
        q = q.filter(KnownShape.state == "")
    rows = (q.filter(KnownShape.name == ANY).order_by(desc(KnownShape.seen), desc(KnownShape.id)).limit(limit).all()
            + q.filter(KnownShape.name != ANY).order_by(desc(KnownShape.fine_person + KnownShape.fine_ai), desc(KnownShape.id)).limit(limit).all())
    return [{"id": r.id, "rule": r.rule_id, "level": r.level, "actor": r.actor_name, "signer": r.actor_signer,
             "starter": r.starter_name, "starter_signer": r.starter_signer, "thing": _shown(r), "person": r.fine_person or 0, "ai": r.fine_ai or 0,
             "bad": r.bad or 0, "tenants": r.tenants or 0, "auto": r.auto or 0, "state": r.state, "kind": r.name == ANY, "seen": r.seen or 0,
             "wide": bool(r.wide_ok), "can_wide": bool(r.wide) and r.name != ANY, "until": r.until, "last_at": r.last_at} for r in rows]


def decide(db: Session, shape_id: int, state: str, by: str, wide: bool = False, days: int = 0,
           now: Optional[dt.datetime] = None) -> Optional[KnownShape]:
    """The operator's word on one shape: "ok" (settled for everybody; wide = every file name of
    its kind in its folder, or - a command of a SOURCED rule - every command by that program when
    that program started it; the row of a kind (ANY) is always that; days = for so long, 0 = until
    taken back), "no" (never settled by
    itself, in no organization) or "" (undecided again). Commits. None = there is no such shape,
    or what was asked cannot be (wide for a thing that is not a file, ok for one judged bad)."""
    now = now or utcnow()
    row = db.get(KnownShape, shape_id)
    # (a kind can be approved again after one of it was judged bad somewhere: its approval was
    # taken back for the operator to look, and the list says how often it was judged bad. One
    # shape judged bad cannot.)
    if row is None or state not in ("ok", "no", "") or (state == "ok" and ((wide and not row.wide) or ((row.bad or 0) > 0 and row.name != ANY))):
        return None
    wide = wide or row.name == ANY          # a kind is nothing but wide
    row.state, row.wide_ok = state, 1 if state == "ok" and wide else 0
    row.until = (now + dt.timedelta(days=days)) if state == "ok" and days > 0 else None
    row.decided_at, row.decided_by = now, (by or "")[:80]
    db.commit()
    log.info("known: shape %d is now %r (wide=%s) by %s", row.id, state or "undecided", bool(row.wide_ok), row.decided_by)
    return row


def main(argv: Optional[list] = None) -> int:
    import argparse
    import getpass

    from .db import SessionLocal

    ap = argparse.ArgumentParser(prog="python -m app.known", description="問題なしとされた動きの形を一覧する・全団体で対応済みにする")
    sub = ap.add_subparsers(dest="what", required=True)
    ls = sub.add_parser("list", help="まだ決めていない形 (--all で全部)")
    ls.add_argument("--all", action="store_true")
    ok = sub.add_parser("ok", help="この形を、全団体で対応済みにする")
    ok.add_argument("id", type=int)
    ok.add_argument("--wide", action="store_true", help="同じフォルダの、同じ種類のファイルすべて。命令の形 (一覧に「広げられる」と出るもの) では、"
                    "その起動元から起動されたときの、その決まりの命令すべて")
    ok.add_argument("--days", type=int, default=90, help="何日のあいだ (0 = 取り消すまで)")
    for name, text in (("no", "この形を、どの団体でも自動では対応済みにしない"), ("undo", "決める前に戻す")):
        sub.add_parser(name, help=text).add_argument("id", type=int)
    args = ap.parse_args(argv)
    with SessionLocal() as db:
        if args.what == "list":
            for r in listing(db, every=args.all):
                counts = (f"届いた数 {r['seen']} / 問題あり {r['bad']}" if r["kind"]
                          else f"人 {r['person']} / AI {r['ai']} / 問題あり {r['bad']}")
                print(f"{r['id']:>5}  {r['state'] or '-':<3}{' wide' if r['wide'] else '':<5} {counts}"
                      f" / {r['tenants']} 団体 / 自動 {r['auto']}  {r['rule']}  {r['actor']} ({r['signer']})"
                      f"{' ← ' + r['starter'] + ' (' + r['starter_signer'] + ')' if r['starter'] else ''}  {r['thing']}"
                      f"{'  [広げられる]' if r['can_wide'] and not r['wide'] else ''}")
            return 0
        state = {"ok": "ok", "no": "no", "undo": ""}[args.what]
        row = decide(db, args.id, state, getpass.getuser(), wide=getattr(args, "wide", False), days=getattr(args, "days", 0))
        if row is None:
            print("できません: その番号の形が無いか、問題ありとされた形か、広げられない形 (一覧に「広げられる」と出ないもの) に --wide を付けています")
            return 1
        print(f"{row.id}: {row.state or '未決'}{(' (この起動元からの命令すべて)' if row.name.startswith('cmd:') else ' (同じフォルダの同じ種類すべて)') if row.wide_ok else ''}"
              f"{' 期限 ' + row.until.strftime('%Y-%m-%d') if row.until else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
