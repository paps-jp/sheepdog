"""Mail to the tenant's contact when a high/critical alert arrives.

- One mail per upload from a PC, listing the rules that fired.
- The same PC + the same rule inside the window (default 60 min) does not mail
  again; it is counted on the earlier Notification row.
- The mail carries the gist and a link only. Command lines, paths and other
  raw fields stay in the console, behind the login.
- A notice that is for the console only (plain.hidden) is mailed about without
  saying what was found: the mail may well be read on that very PC.
"""
import datetime as dt
import logging
import re

from sqlalchemy import desc, func

from . import i18n
from .i18n import tr
from . import mailer
from .config import settings
from .db import SessionLocal
from .models import Agent, Alert, Notification, Tenant, User, utcnow
from .plain import IMPORTANT, explain, full_time, is_private, one_line, pc_label

log = logging.getLogger("sheepdog.notify")

EMAIL_RE = re.compile(r"^[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+$")
MAX_RECIPIENTS = 5


def parse_emails(text: str) -> tuple[list[str], list[str]]:
    """Split a typed list (commas, spaces, 、 or new lines) into (valid, invalid)."""
    good, bad = [], []
    for part in re.split(r"[\s,;、，]+", text or ""):
        part = part.strip().lower()
        if not part:
            continue
        if EMAIL_RE.match(part) and len(part) <= 255 and part.isprintable():
            if part not in good:
                good.append(part)
        else:
            bad.append(part)
    return good, bad


def recipients(db, tenant: Tenant) -> list[str]:
    """The addresses set by the tenant, or its owners when none is set."""
    good, _ = parse_emails(tenant.notify_email)
    if good:
        return good[:MAX_RECIPIENTS]
    owners = (db.query(User).filter(User.tenant_id == tenant.id, User.role == "owner", User.disabled == 0)
              .order_by(User.id).all())
    return [u.email for u in owners][:MAX_RECIPIENTS]


def collect(db, agent: Agent, rows: list[Alert]) -> list[int]:
    """Called by alert ingest, inside its transaction, after the rows have ids.
    Returns the ids of the Notification rows that should be mailed."""
    by_rule: dict[str, list[Alert]] = {}
    for r in rows:
        # one that was stored as settled (a known shape, app/known.py) is not mailed about
        if (r.level or "").lower() in IMPORTANT and (r.status or "open") == "open":
            by_rule.setdefault(r.rule_id, []).append(r)
    if not by_rule:
        return []
    now = utcnow()
    since = now - dt.timedelta(minutes=settings.notify_window_min)
    new_ids = []
    for rule_id, group in by_rule.items():
        prev = (db.query(Notification)
                .filter(Notification.tenant_id == agent.tenant_id, Notification.agent_id == agent.id,
                        Notification.rule_id == rule_id, Notification.created_at >= since)
                .order_by(desc(Notification.id)).first())
        if prev:
            prev.count += len(group)
            prev.last_at = now
            continue
        n = Notification(tenant_id=agent.tenant_id, agent_id=agent.id, rule_id=rule_id,
                         alert_id=group[0].id, count=len(group), created_at=now, last_at=now)
        db.add(n)
        db.flush()
        new_ids.append(n.id)
    return new_ids


def compose(tenant: Tenant, agent: Agent, items: list[tuple[Notification, Alert | None]],
            base_url: str, last_before_pause: bool = False) -> tuple[str, str]:
    """(subject, body). Only fixed wording, the PC's label, counts and times."""
    texts = [{"title": tr("There is something to check on the admin page"),
              "todo": tr("Open the admin page on a device other than this PC, such as a smartphone.")} if is_private(n.rule_id, a.private if a else 0)
             else explain(n.rule_id, a.category if a else "", a.level if a else "high") for n, a in items]
    if len(items) == 1:
        subject = tr("[sheepdog] Important notice: {texts}", texts=texts[0]['title'])
    else:
        subject = tr("[sheepdog] {len} important notices", len=len(items))
    who = pc_label(agent)
    lines = [tr("Dear {oneline},", oneline=one_line(tenant.name, 120)), "",
             tr("Activity that needs attention was found on {who}.", who=who), ""]
    for (n, a), text in zip(items, texts):
        times = tr(" ({count} times)", count=n.count) if n.count > 1 else ""
        lines.append(tr("- {text}{times}", text=text['title'], times=times))
        if a is not None:
            lines.append(f"  {full_time(a.received_at)}")
        lines.append(tr("  What to do: {text}", text=text['todo']))
        if text.get("credit"):      # a rule made from a Sigma rule: its licence asks that a match names the author
            lines.append(tr("  Rule author: {text} (based on the published rules Sigma)", text=text['credit']['author']))
    lines.append("")
    if base_url:
        lines += [tr("Please review and handle it on the admin page."),
                  f"{base_url}/alerts/{items[0][0].alert_id}", ""]
    else:
        lines += [tr("To review and handle it, log in to the sheepdog admin page and open “Notices”."), ""]
    lines += [tr("This email does not carry the detailed record (app names or command contents)."),
              tr("If the same activity continues on the same PC, it is put into one email for {notifywindowmin} minutes.", notifywindowmin=settings.notify_window_min)]
    if last_before_pause:
        lines.append(tr("Notices keep coming, so no more email is sent for the next hour. Check the admin page."))
    lines += ["", "-- ", tr("sheepdog (PAPS, a certified NPO in Japan)")]
    return subject, "\n".join(lines) + "\n"


def deliver(ids: list[int], request_base_url: str = "") -> None:
    """Runs after the agent got its response (background task), with its own session."""
    if not ids:
        return
    with SessionLocal() as db:
        notes = db.query(Notification).filter(Notification.id.in_(ids)).order_by(Notification.id).all()
        if not notes:
            return
        tenant = db.get(Tenant, notes[0].tenant_id)
        agent = db.get(Agent, notes[0].agent_id)
        state, detail = "failed", ""
        try:
            hour_ago = utcnow() - dt.timedelta(hours=1)
            recent = (db.query(func.count(Notification.id))
                      .filter(Notification.tenant_id == tenant.id, Notification.created_at >= hour_ago,
                              Notification.state.in_(("sent", "logged"))).scalar() or 0)
            if recent >= settings.notify_max_per_hour:
                state, detail = "held", "hourly limit"
                log.warning("notification held: tenant %s reached %s mails in an hour",
                            tenant.id, settings.notify_max_per_hour)
            else:
                items = [(n, db.get(Alert, n.alert_id)) for n in notes]
                # prod: only the configured address is trusted for links (see config.public_url)
                base = settings.public_url or ("" if settings.is_prod else request_base_url.rstrip("/"))
                with i18n.use_lang(i18n.of_tenant(db, tenant.id)):
                    subject, body = compose(tenant, agent, items, base,
                                            last_before_pause=recent + len(notes) >= settings.notify_max_per_hour)
                state = mailer.send(recipients(db, tenant), subject, body)
        except Exception as e:   # a mail problem must never break alert ingest
            log.exception("notification mail failed")
            state, detail = "failed", f"{type(e).__name__}: {e}"[:255]
        for n in notes:
            n.state, n.detail = state, detail
        db.commit()
