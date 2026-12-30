"""Outgoing mail over SMTP (standard library only).

Not configured (no SHEEPDOG_SMTP_HOST / SHEEPDOG_SMTP_FROM) = nothing leaves the
server: the message is written to the log instead, so a dev box never mails anyone.
"""
import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .config import settings

log = logging.getLogger("sheepdog.mail")

_LOCAL = ("localhost", "127.0.0.1", "::1")


def configured() -> bool:
    return bool(settings.smtp_host and settings.smtp_from)


def _smtp_send(msg: EmailMessage) -> None:
    sec = settings.smtp_security
    host = settings.smtp_host
    if sec not in ("ssl", "starttls") and settings.smtp_user and host not in _LOCAL:
        # never put the mailbox password on the wire in the clear
        raise RuntimeError("SHEEPDOG_SMTP_SECURITY=none with a login is only allowed for a local relay")
    if sec == "ssl":
        conn = smtplib.SMTP_SSL(host, settings.smtp_port or 465, timeout=15,
                                context=ssl.create_default_context())
    else:
        conn = smtplib.SMTP(host, settings.smtp_port or (587 if sec == "starttls" else 25), timeout=15)
    with conn:
        if sec == "starttls":
            conn.starttls(context=ssl.create_default_context())
        if settings.smtp_user:
            conn.login(settings.smtp_user, settings.smtp_password)
        conn.send_message(msg)


# replaced by the smoke test to capture messages
transport = _smtp_send


def send(to: list[str], subject: str, body: str) -> str:
    """Returns "sent" or "logged" (mail not configured). Raises if SMTP fails."""
    if not to:
        log.warning("mail not sent: no recipient (subject=%s)", subject)
        return "logged"
    if not configured():
        log.warning("mail is not configured (SHEEPDOG_SMTP_HOST / SHEEPDOG_SMTP_FROM); "
                    "not sent.\n  to: %s\n  subject: %s\n%s", ", ".join(to), subject, body)
        return "logged"
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=settings.smtp_from.rsplit("@", 1)[-1].strip("> ") or None)
    msg["Auto-Submitted"] = "auto-generated"   # keeps vacation responders quiet
    msg.set_content(body)
    transport(msg)
    return "sent"
