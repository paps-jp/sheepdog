"""Multi-tenant data model. Every tenant-scoped row carries tenant_id and all
console queries filter by the logged-in user's tenant_id (isolation)."""
import datetime as dt
from typing import Optional

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> dt.datetime:
    # naive UTC: portable across SQLite (no tz) and MariaDB DATETIME
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


class Tenant(Base):
    __tablename__ = "tenant"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    # who staff should call when an endpoint shows a warning; pushed to agents via heartbeat
    contact_name: Mapped[str] = mapped_column(String(80), default="", server_default="")
    contact_phone: Mapped[str] = mapped_column(String(40), default="", server_default="")
    # where mail about high/critical alerts goes (comma-separated); empty = the owners
    notify_email: Mapped[str] = mapped_column(String(500), default="", server_default="")
    # 1 = this organization's PCs take new versions and new rules by themselves (rollout.py)
    auto_update: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    # a short message from the contact to everyone at a PC, shown on the PC's own page (heartbeat)
    notice: Mapped[str] = mapped_column(String(400), default="", server_default="")
    notice_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # 1 = the organization lets an AI outside this server read its notices (app/ai.py); its own
    # choice, on top of the operator's (SHEEPDOG_AI_TENANTS)
    ai_on: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # readings bought on top of what a month's plan holds; they do not run out with the month
    ai_points: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # 1 = one person uses this for their own PCs: there is no "contact" to call, the person at the
    # PC is the one who looks at the console. The PCs hear it with the heartbeat (their page then
    # says 「管理画面」 where it would say 「担当者」)
    solo: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # what every PC does about a device nobody has vouched for (app/netpolicy.py): "0".."3", or
    # "" = not decided here, the people at each PC choose on the PC's own page
    net_policy: Mapped[str] = mapped_column(String(8), default="", server_default="")
    # 1 = the person at the PC can unblock what that rule blocked
    net_release: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    # since when the organization lets sheepdog support read what its PCs reported, names replaced
    # (app/support.py, open_alerts()); NULL = it does not
    share_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # when somebody first answered that question, yes or no: until then one person's own PC asks it (support.share_word)
    share_said_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class User(Base):
    __tablename__ = "user"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="owner")  # owner|admin|viewer
    name: Mapped[str] = mapped_column(String(80), default="", server_default="")
    # a removed member is switched off, not deleted (tokens and commands point at the row)
    disabled: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # the language the person reads the pages in: en | ja | ko ("" = not chosen yet; see app/i18n.py)
    lang: Mapped[str] = mapped_column(String(8), default="", server_default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_login: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class Agent(Base):
    __tablename__ = "agent"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    hostname: Mapped[str] = mapped_column(String(255))
    # person who uses this PC (Windows user name at enrollment; admins can rename)
    display_name: Mapped[str] = mapped_column(String(80), default="", server_default="")
    # what the agent is watching with, from its heartbeat: kernel | sysmon | none | "" (older agent)
    sensor: Mapped[str] = mapped_column(String(16), default="", server_default="")
    # whether the PC is cut off from the network right now, from its heartbeat: 1 | 0 |
    # None (an agent that does not say). A cut-off PC still talks to this server.
    isolated: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    key_hash: Mapped[str] = mapped_column(String(64), index=True)  # sha256 hex of API key
    os: Mapped[str] = mapped_column(String(120), default="")
    version: Mapped[str] = mapped_column(String(40), default="")
    # which issue of the rules it watches with, from its heartbeat ("" = does not say)
    rules_version: Mapped[str] = mapped_column(String(32), default="", server_default="")
    # 1 = an administrator marked this PC to take a new version before the others
    update_first: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # why its last attempt to update did not work, in the agent's word (rollout.NOTES); "" = fine
    update_note: Mapped[str] = mapped_column(String(24), default="", server_default="")
    update_note_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # what this PC does about unknown devices, apart from the others (app/netpolicy.py):
    # "" = as the organization's setting says | own = the people at the PC choose | "0".."3"
    net_policy: Mapped[str] = mapped_column(String(8), default="", server_default="")
    # what it is mainly used for (app/purpose.py): "" = nobody has said | "1" work | "2" dev | "3" admin;
    # what the person at the PC would like instead, once an administrator chose (held = "1"), and when it was first said
    purpose: Mapped[str] = mapped_column(String(2), default="", server_default="")
    purpose_wish: Mapped[str] = mapped_column(String(2), default="", server_default="")
    purpose_held: Mapped[str] = mapped_column(String(1), default="", server_default="")
    purpose_said_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # what the person at the PC sent with "send diagnostic information": the agent's own state and
    # the end of its own log, as text. Only the newest is kept.
    diag: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    diag_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # --- which machine this is (devices.py). Both are hashes the agent makes; "" = it does not say ---
    # of the main board's own number (SMBIOS UUID): the same after Windows is installed again,
    # different in a copy of a virtual machine
    hw_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    # of the number Windows gave itself when it was installed (MachineGuid): the same in a copy
    os_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    hw_seen_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # last heard from hw_id
    # another machine that presented this PC's key (a copy made after it was registered), and when last
    dup_hw: Mapped[str] = mapped_column(String(64), default="", server_default="")
    dup_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # an administrator took this PC off the list: its key no longer works, its alerts stay
    removed_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    enrolled_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    # the licence agreed to in the setup window at its last registration, and when; "" = it did not say
    terms_ver: Mapped[str] = mapped_column(String(20), default="", server_default="")
    terms_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class Signin(Base):
    """A browser that opens the console by itself, to look at (app/keep.py): the one person of an account
    that is one person's own said so there. The number itself is only in that browser's cookie."""
    __tablename__ = "signin"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("user.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(40), default="", server_default="")    # "Edge / Windows"
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_used: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime)


class LocalPc(Base):
    """A PC used without registering (setup window: "Use it without registering"). It belongs to
    nobody here: no name, no address, no organization, and nothing of what it finds. It is known by
    the hash of a number it made for itself, so that it can be told of newer versions
    (routes/api.py updates()). One that has not asked for half a year is forgotten."""
    __tablename__ = "local_pc"
    id: Mapped[int] = mapped_column(primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    version: Mapped[str] = mapped_column(String(40), default="", server_default="")
    rules_version: Mapped[str] = mapped_column(String(32), default="", server_default="")
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    # what rollout.py asks of a PC: nobody can mark this one to go first
    update_first = 0


class EnrollmentToken(Base):
    __tablename__ = "enrollment_token"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime)
    revoked: Mapped[int] = mapped_column(Integer, default=0)  # reusable until expiry unless revoked
    # --- a personal setup link (setup_link.py): one PC, for a named person ---
    # 0 = a typed registration code, good for any number of PCs until it expires; 1 = one PC
    max_uses: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    uses: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    invitee_name: Mapped[str] = mapped_column(String(80), default="", server_default="")
    invitee_email: Mapped[str] = mapped_column(String(255), default="", server_default="")
    mailed_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    agent_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)   # the PC that used it


class Alert(Base):
    __tablename__ = "alert"
    # BIGINT on MariaDB (scale); INTEGER on SQLite (rowid alias -> autoincrements)
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    ts: Mapped[str] = mapped_column(String(40), default="")  # event time (agent ISO8601)
    received_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    rule_id: Mapped[str] = mapped_column(String(120), default="")
    title: Mapped[str] = mapped_column(String(255), default="")
    level: Mapped[str] = mapped_column(String(20), default="", index=True)
    category: Mapped[str] = mapped_column(String(40), default="")
    event_id: Mapped[int] = mapped_column(Integer, default=0)
    host: Mapped[str] = mapped_column(String(255), default="")
    fields_json: Mapped[str] = mapped_column(Text, default="")
    # triage by the tenant's staff: open -> resolved (benign = "it was a normal operation")
    status: Mapped[str] = mapped_column(String(16), default="open", server_default="open")
    resolution: Mapped[str] = mapped_column(String(16), default="", server_default="")  # benign|handled|quiet|known (app/known.py: settled by its shape)|ai, ai_unsure, ai_danger (app/ai.py: closed on a reading); "kept" on an open one a person put back
    resolved_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)           # user.id
    resolved_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    resolve_note: Mapped[str] = mapped_column(String(200), default="", server_default="")
    # the standing "this is fine from now on" it was filed under as it arrived (Quiet; resolution "quiet")
    quiet_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    # 1 = the PC said that this is for the console only ("private = yes" of its rules): app/plain.py hidden()
    private: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # what the PC did about the program as it found this: 1 = ended it, 2 = tried and could not, 0 = nothing (or an agent before 1.0.3.6, which does not say)
    act: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


Index("ix_alert_tenant_received", Alert.tenant_id, Alert.received_at)
Index("ix_alert_tenant_level", Alert.tenant_id, Alert.level)
# the duplicate check of POST /api/v1/alerts looks up one PC's alerts by their times, on every post
Index("ix_alert_agent_ts", Alert.agent_id, Alert.ts)


class Command(Base):
    """Queued command an agent will pull and execute. Console -> agent RPC."""
    __tablename__ = "command"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))        # "kill" | "isolate" | "journal" | "vault" | "autoruns" | "apps" | "view"
    args: Mapped[str] = mapped_column(String(255), default="")
    # pending -> running (handed to the agent) -> done|failed; canceled = withdrawn before delivery
    state: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    # when the agent picked it up. An isolated PC cannot report back, so this is the
    # only trace the console has of an isolation that took effect.
    sent_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    executed_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    result: Mapped[str] = mapped_column(String(255), default="")


Index("ix_command_agent_state", Command.agent_id, Command.state)


class PurposeLog(Base):
    """Each time it was said what a PC is mainly used for (app/purpose.py). kind: "set" = it holds
    since then; "wish" = the person at an organization's PC asked its administrators for it.
    by_user None = the person at the PC."""
    __tablename__ = "purpose_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(8))
    was: Mapped[str] = mapped_column(String(2), default="")
    use: Mapped[str] = mapped_column(String(2))
    by_user: Mapped[Optional[int]] = mapped_column(ForeignKey("user.id"), nullable=True)


class Lookup(Base):
    """A look into the record a PC keeps of the last days (the agent's journal.c): what was
    asked, and what the PC answered. The record itself never leaves the PC; only the lines a
    person asked for at the console arrive here, as the data of the "journal" command that
    carried the question. One row per PC; the PCs of one search share `batch`."""
    __tablename__ = "lookup"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    command_id: Mapped[int] = mapped_column(Integer, index=True)
    batch: Mapped[str] = mapped_column(String(32), index=True)
    # set when the question was "what happened around this お知らせ"
    alert_id: Mapped[Optional[int]] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), nullable=True, index=True)
    needle: Mapped[str] = mapped_column(String(120), default="")      # words looked for; "" = everything of that time
    t_from: Mapped[dt.datetime] = mapped_column(DateTime)
    t_to: Mapped[dt.datetime] = mapped_column(DateTime)
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    answered_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    scanned: Mapped[int] = mapped_column(Integer, default=0)          # lines of that time the PC looked at
    matched: Mapped[int] = mapped_column(Integer, default=0)          # ...that had the words (more than arrived, when cut)
    oldest: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # where the PC's record begins
    # the lines, as a JSON list (journal.py cleans them on the way in). TEXT holds 64 KB on MariaDB.
    events: Mapped[Optional[str]] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), nullable=True)


class Invite(Base):
    """One-time link that lets a person join a tenant with a given role."""
    __tablename__ = "invite"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    email: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="viewer")   # admin|viewer (never owner)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime)
    accepted_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[int] = mapped_column(Integer, default=0)


class Notification(Base):
    """One mail (sent, or only logged) about a PC + rule. Later alerts of the same
    PC + rule inside the window are counted here instead of producing another mail."""
    __tablename__ = "notification"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"))
    rule_id: Mapped[str] = mapped_column(String(120), default="")
    alert_id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"))  # link target
    count: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    # pending -> sent | logged (mail not configured) | failed | held (hourly cap)
    state: Mapped[str] = mapped_column(String(16), default="pending")
    detail: Mapped[str] = mapped_column(String(255), default="")


Index("ix_notification_lookup", Notification.tenant_id, Notification.agent_id, Notification.created_at)


class Stored(Base):
    """A program file a PC was told to put away (the agent's vault.c): taken from its place and
    kept on that PC in a form that cannot run, until somebody has it put back or deleted.
    The file itself never comes here; this row is what the console knows about it."""
    __tablename__ = "stored"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    path: Mapped[str] = mapped_column(String(255))                    # where it was, as the console named it
    vault_id: Mapped[str] = mapped_column(String(32), default="")     # the PC's name for it, once it is put away
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), default=0)
    stopped: Mapped[int] = mapped_column(Integer, default=0)          # programs running from it that were stopped
    # putting -> stored -> (backing -> back | dropping -> dropped); failed = never put away; gone = the PC no longer has it
    state: Mapped[str] = mapped_column(String(16), default="putting", index=True)
    note: Mapped[str] = mapped_column(String(255), default="")        # the PC's own words when something did not work
    command_id: Mapped[int] = mapped_column(Integer, index=True)      # the command that is under way, or was last
    alert_id: Mapped[Optional[int]] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    changed_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class AppList(Base):
    """Which programs run on a PC (the agent's apps.c) and which the contact does not let start
    there, as that PC listed them when somebody at the console asked. One row per PC: a new list
    takes the place of the old one."""
    __tablename__ = "applist"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    command_id: Mapped[int] = mapped_column(Integer, index=True)      # the "apps list" command
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    answered_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # JSON: {"rows": the programs, "stops": the contact's list}, cleaned (app/apps.py); "" until the PC answers
    items: Mapped[str] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), default="")


class StartList(Base):
    """What starts by itself on a PC (the agent's autoruns.c), as that PC listed it when somebody
    at the console asked. One row per PC: a new list takes the place of the old one."""
    __tablename__ = "startlist"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    command_id: Mapped[int] = mapped_column(Integer, index=True)      # the "autoruns list" command
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    answered_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # JSON: the entries, cleaned (app/autoruns.py); "" until the PC answers
    items: Mapped[str] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), default="")


class PcView(Base):
    """What a PC shows on its own page, as that PC said it while somebody had the PC's page open
    at the console (routes/pcview.py): kind "state" = what it is watching right now, the newest
    lines of its log and what Windows itself does to protect it; "net" = the devices on its
    network. Asked for only while a page is open, and only the newest answer of each kind is kept."""
    __tablename__ = "pcview"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    kind: Mapped[str] = mapped_column(String(8))                      # state | net
    command_id: Mapped[int] = mapped_column(Integer, index=True)      # the "view <kind>" command
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    answered_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # JSON, cleaned (app/pcview.py); "" until the PC answers
    data: Mapped[str] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), default="")


class Quiet(Base):
    """「今後も問題なしにする」: a standing decision of the organisation's contact that one thing a
    rule reports is fine when it is done by one program started by one other (app/quiet.py).
    What matches is still stored, as settled (Alert.resolution "quiet", Alert.quiet_id), and not
    put before a person again. Programs are told apart by file name and by who signed them - the
    folder changes with every update of a program. agent_id NULL = on every PC of the tenant."""
    __tablename__ = "quiet"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    rule_id: Mapped[str] = mapped_column(String(120))
    title: Mapped[str] = mapped_column(String(255), default="")           # the rule's own title, for the list
    category: Mapped[str] = mapped_column(String(40), default="")
    level: Mapped[str] = mapped_column(String(20), default="")
    actor_name: Mapped[str] = mapped_column(String(120))                  # file name, lower case
    actor_signer: Mapped[str] = mapped_column(String(200))
    starter_name: Mapped[str] = mapped_column(String(120), default="")    # "" = the event names no starter
    starter_signer: Mapped[str] = mapped_column(String(200), default="")
    note: Mapped[str] = mapped_column(String(200), default="")
    alert_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)   # the notice it was made from
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class GateAllow(Base):
    """「このスクリプトは止めない」: a PowerShell script that a rule stops before it runs, and that an administrator
    lets run (app/gateallow.py). It goes by the SHA-256 of its text. agent_id NULL = on every PC of the tenant."""
    __tablename__ = "gate_allow"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(120))
    path: Mapped[str] = mapped_column(String(520), default="")            # the file it was in, for the list
    note: Mapped[str] = mapped_column(String(200), default="")
    alert_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)   # the notice it was made from
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class Launcher(Base):
    """「この起動元のものは、確かめたいものに出さない」: a program the organisation's contact named, by file name and by
    who signed it, as one whose doings need no look of their own (app/launchers.py). What it
    started - where only an administrator can put a file - leaves 「確かめたいもの」 and is listed
    under its name instead, on every PC of the tenant. Nothing is hidden, nothing is let through:
    it is only where a row of the list stands."""
    __tablename__ = "launcher"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))            # file name, lower case
    signer: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(200), default="")   # what the program calls itself, for the list
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class NetBlock(Base):
    """「ブロックする」: a device (by its hardware address) the organisation's contact does not want
    a PC to talk with (app/netblock.py). agent_id NULL = every PC of the tenant. The PCs learn
    the list with each heartbeat; a row deleted here is unblocked there by the next one."""
    __tablename__ = "netblock"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    mac: Mapped[str] = mapped_column(String(17))              # aa:bb:cc:dd:ee:ff, lower case
    name: Mapped[str] = mapped_column(String(100), default="")   # what the device was called when it was put on the list
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class NetAllow(Base):
    """A device (by its hardware address) the contact has vouched for: the rule about unknown
    devices does not block it (app/netpolicy.py). agent_id NULL = on every PC of the tenant. The
    PCs learn the list with each heartbeat."""
    __tablename__ = "netallow"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    mac: Mapped[str] = mapped_column(String(17))              # aa:bb:cc:dd:ee:ff, lower case
    name: Mapped[str] = mapped_column(String(100), default="")   # what the device was called when it was allowed
    created_by: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class AppIcon(Base):
    """The picture of a program on a PC, for the contact's list of that PC's programs
    (routes/apps.py). Asked of the PC by name while that page is open, for pictures that are not
    here yet; stored as a PNG this server made itself from what the PC sent (app/icons.py).
    png NULL with got_at set = the PC said the program has none."""
    __tablename__ = "appicon"
    __table_args__ = (UniqueConstraint("agent_id", "key", name="uq_appicon_agent_key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"), index=True)
    key: Mapped[str] = mapped_column(String(16))                          # icons.key_of(the program's place)
    png: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    asked_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    tries: Mapped[int] = mapped_column(Integer, default=0)
    got_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class Analysis(Base):
    """What an AI said about the content of one notice (app/ai.py). A row is the asking and the
    answer: it is made when somebody (or an arriving alert) asks, and filled in when the answer
    is there. `key` is a hash of exactly what was sent, so the same content is asked about once."""
    __tablename__ = "analysis"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"))
    alert_id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"))  # the one it was asked for
    rule_id: Mapped[str] = mapped_column(String(120), default="")
    key: Mapped[str] = mapped_column(String(64), default="")
    # pending -> done | failed | refused (the AI would not take it)
    state: Mapped[str] = mapped_column(String(16), default="pending")
    error: Mapped[str] = mapped_column(String(40), default="")
    # what it counts against: "plan" (the month's share), "points" (bought), "" (nothing: it failed)
    charged: Mapped[str] = mapped_column(String(8), default="")
    verdict: Mapped[str] = mapped_column(String(16), default="")       # safe | check | danger
    result_json: Mapped[str] = mapped_column(Text, default="")
    # exactly what was sent (names already replaced): shown to the organization on request
    request_json: Mapped[str] = mapped_column(Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), default="")
    model: Mapped[str] = mapped_column(String(60), default="")
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    asked_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)   # user.id; NULL = as the alert arrived
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    done_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class Billing(Base):
    """What an organization pays for (app/billing.py): one row for an organization, made when it
    first goes to pay. The ids are Stripe's own; Stripe is given none of ours."""
    __tablename__ = "billing"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), unique=True, index=True)
    customer: Mapped[str] = mapped_column(String(255), default="", index=True)   # cus_...
    sub: Mapped[str] = mapped_column(String(255), default="", index=True)        # sub_...
    # Stripe's word for the subscription: active, trialing, past_due, canceled, unpaid, ...; "" = none yet
    state: Mapped[str] = mapped_column(String(24), default="")
    seats: Mapped[int] = mapped_column(Integer, default=0)                       # PCs paid for
    period_end: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # what is paid reaches to here
    ending: Mapped[int] = mapped_column(Integer, default=0)                      # 1 = it stops at period_end
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class Checkout(Base):
    """One going to Stripe's page to pay. `token` is a random word made here: it is the only
    thing Stripe is told (client_reference_id), and what comes back is matched by it."""
    __tablename__ = "checkout"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    token: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(8))                                 # plan | points
    quantity: Mapped[int] = mapped_column(Integer, default=1)                    # PCs | packs
    gives: Mapped[int] = mapped_column(Integer, default=0)                       # readings it gives when paid (points)
    session_id: Mapped[str] = mapped_column(String(255), default="")             # cs_...
    # pending -> done (paid, and what was bought is given) | expired | failed (Stripe did not take it)
    state: Mapped[str] = mapped_column(String(12), default="pending")
    asked_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    done_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # What Stripe said was paid when it was done (its amount_total, in the smallest unit of
    # `currency`): kept only to show it in the list of what was bought. None: not known.
    amount: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    currency: Mapped[str] = mapped_column(String(3), default="")


class Voucher(Base):
    """A voucher: a code the operator hands to an organization, which then uses the plan for some
    months without a card (app/voucher.py). The code itself is not kept, only its SHA-256: a
    copy of this table gives nobody a code to use. One code is used once, by one organization."""
    __tablename__ = "voucher"
    id: Mapped[int] = mapped_column(primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    tail: Mapped[str] = mapped_column(String(4), default="")                     # its last symbols: how the operator tells them apart
    seats: Mapped[int] = mapped_column(Integer, default=1)                       # PCs the plan is for
    months: Mapped[int] = mapped_column(Integer, default=1)                      # how long
    points: Mapped[int] = mapped_column(Integer, default=0)                      # readings on top (tenant.ai_points)
    note: Mapped[str] = mapped_column(String(120), default="")                   # the operator's own; never shown to an organization
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # cannot be used after this
    revoked_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # the operator took it back unused
    tenant_id: Mapped[Optional[int]] = mapped_column(ForeignKey("tenant.id"), nullable=True, index=True)   # who used it
    used_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    used_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    starts_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)    # the months it gave
    ends_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


class KnownShape(Base):
    """The ledger of what was judged fine (app/known.py): one row is one SHAPE of an alert - the
    rule, the signed program and what started it, the kind of place it touched - with counts of
    how it was judged. It names no organization. state "ok" = the operator approved it: an alert
    of this shape is stored as settled in every organization (wide_ok: every file name of its
    kind in its folder); "no" = never settled by itself anywhere."""
    __tablename__ = "known_shape"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    wide: Mapped[str] = mapped_column(String(64), default="", index=True)   # the same without the file's name; "" = not a file
    rule_id: Mapped[str] = mapped_column(String(120))
    level: Mapped[str] = mapped_column(String(20), default="")
    category: Mapped[str] = mapped_column(String(40), default="")
    actor_name: Mapped[str] = mapped_column(String(120))
    actor_signer: Mapped[str] = mapped_column(String(200))
    starter_name: Mapped[str] = mapped_column(String(120), default="")
    starter_signer: Mapped[str] = mapped_column(String(200), default="")
    place: Mapped[str] = mapped_column(String(520), default="")
    name: Mapped[str] = mapped_column(String(255), default="")           # "cmd:<hash>" for a command, "=<hash>" for a registry value
    ext: Mapped[str] = mapped_column(String(20), default="")
    fine_person: Mapped[int] = mapped_column(Integer, default=0)          # times a person said it was fine
    fine_ai: Mapped[int] = mapped_column(Integer, default=0)              # times a reading said so
    bad: Mapped[int] = mapped_column(Integer, default=0)
    tenants: Mapped[int] = mapped_column(Integer, default=0)              # organizations that judged it fine
    auto: Mapped[int] = mapped_column(Integer, default=0)                 # alerts settled by it
    # of a row that stands for a kind (name "cmd:*", app/known.py): alerts of that kind that arrived, anywhere
    seen: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    first_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    state: Mapped[str] = mapped_column(String(8), default="")             # "" | ok | no
    wide_ok: Mapped[int] = mapped_column(Integer, default=0)
    decided_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str] = mapped_column(String(80), default="")
    until: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)   # of an approval; NULL = until taken back


class ShapeTenant(Base):
    """What one organization judged about one shape: while it judged it fine (not longer ago
    than known.KEEP) and never bad, an alert of that shape is stored as settled for it."""
    __tablename__ = "known_shape_tenant"
    __table_args__ = (UniqueConstraint("shape_id", "tenant_id", name="uq_known_shape_tenant"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    shape_id: Mapped[int] = mapped_column(ForeignKey("known_shape.id"), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    fine_person: Mapped[int] = mapped_column(Integer, default=0)
    fine_ai: Mapped[int] = mapped_column(Integer, default=0)
    bad: Mapped[int] = mapped_column(Integer, default=0)
    auto: Mapped[int] = mapped_column(Integer, default=0)
    last_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    until: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)


Index("ix_checkout_open", Checkout.tenant_id, Checkout.state)
Index("ix_analysis_key", Analysis.tenant_id, Analysis.key)
Index("ix_analysis_group", Analysis.tenant_id, Analysis.agent_id, Analysis.rule_id)
Index("ix_analysis_month", Analysis.tenant_id, Analysis.created_at)


class SupportThread(Base):
    """Support: one question of an organization to the people who run this server (app/support.py)."""
    __tablename__ = "support_thread"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    user_id: Mapped[int] = mapped_column(Integer)                                    # who began it
    subject: Mapped[str] = mapped_column(String(120), default="")
    alert_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)          # begun from this notice (it may be gone since)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    last_side: Mapped[str] = mapped_column(String(8), default="org")                 # org | support
    # the newest message of each side, and how far each side has read (message ids)
    last_org: Mapped[int] = mapped_column(Integer, default=0)
    last_support: Mapped[int] = mapped_column(Integer, default=0)
    org_seen: Mapped[int] = mapped_column(Integer, default=0)
    support_seen: Mapped[int] = mapped_column(Integer, default=0)
    done_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)  # support closed it
    # an administrator lets support see the content of that notice, since then; NULL = no (app/support.py, shown())
    shown_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # not kept: the message just written is what made it wait for support (app/support.py)
    turned = False


class SupportMessage(Base):
    __tablename__ = "support_message"
    id: Mapped[int] = mapped_column(primary_key=True)
    thread_id: Mapped[int] = mapped_column(ForeignKey("support_thread.id"), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenant.id"), index=True)
    side: Mapped[str] = mapped_column(String(8))                                     # org | support
    user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)           # the organization's user; NULL for support
    text: Mapped[str] = mapped_column(Text)
    at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
