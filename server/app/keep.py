"""The console opens by itself on a browser its person has said so for - to look at, nothing more.

For one person's own account (Tenant.solo) only. They log in with the password once and turn it on
(Settings, "You"); for DAYS days that browser is let in without one. A browser let in this way is
"looking": it may read. Everything else is refused in one place (deps.current_user) and asks for the
password first, except the few handlers marked with @looking_may - so that a way in added later is
refused without anybody having to think of it, and a cookie that was stolen cannot mark a detection
as no problem, remove a PC or change the plan.

The cookie holds a random number; the table keeps its hash, and is asked at every request: taken off
the list, logged out, or the account made an organization's, it stops at once.
"""
import datetime as dt
import re

from fastapi import Request
from sqlalchemy.orm import Session

from .config import settings
from .i18n import tr
from .models import Signin, Tenant, User, utcnow
from .security import new_secret, sha256_hex

DAYS = 30                   # from the day it was turned on; using it does not make it longer
MOST = 10                   # browsers of one person: the oldest goes
COOKIE = "__Host-sheepdog-keep" if settings.secure_cookies else "sheepdog_keep"
_USED_EVERY = dt.timedelta(hours=1)     # how exactly "last opened" is kept: not a write at every request


def looking_may(handler):
    """Marks a handler that is not a GET and may be used while looking."""
    handler.looking_may = True
    return handler


def refused(request: Request) -> bool:
    """Is this request more than looking?"""
    return (request.method not in ("GET", "HEAD")
            and not getattr(request.scope.get("endpoint"), "looking_may", False))


def offered(db: Session, user: User) -> bool:
    """Only the one person of an account that is one person's own."""
    tenant = db.get(Tenant, user.tenant_id)
    return bool(tenant and tenant.solo) and user.role == "owner" and not user.disabled


def row_of(request: Request, db: Session) -> Signin | None:
    """What this browser's cookie stands for, if it is still good for anything."""
    raw = request.cookies.get(COOKIE, "")
    if not raw or len(raw) > 100:
        return None
    row = db.query(Signin).filter(Signin.token_hash == sha256_hex(raw)).first()
    return row if row is not None and row.expires_at > utcnow() else None


def person(request: Request, db: Session) -> User | None:
    """Whose browser this is, when it is let in without a password."""
    row = row_of(request, db)
    user = db.get(User, row.user_id) if row else None
    if user is None or not offered(db, user):
        return None
    now = utcnow()
    if now - row.last_used >= _USED_EVERY:
        db.query(Signin).filter(Signin.id == row.id).update({Signin.last_used: now}, synchronize_session=False)
        db.commit()
    return user


_BROWSERS = (("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"), ("Safari", "Safari"))
_SYSTEMS = (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"),
            ("Mac OS X", "Mac"), ("Linux", "Linux"))


def label(agent: str | None) -> str:
    """"Edge / Windows": how the list names a browser. "" = it does not say what it is."""
    said = agent or ""
    return " / ".join(next((name for word, name in names if re.search(rf"\b{word}", said)), "")
                      for names in (_BROWSERS, _SYSTEMS)).strip(" /")


def rows(db: Session, user: User) -> list[Signin]:
    return (db.query(Signin).filter(Signin.user_id == user.id, Signin.expires_at > utcnow())
            .order_by(Signin.id.desc()).all())


def turn_on(request: Request, db: Session, user: User, resp):
    """This browser from now on. The answer carries the cookie."""
    now = utcnow()
    raw = new_secret()
    db.query(Signin).filter(Signin.user_id == user.id, Signin.expires_at <= now).delete(synchronize_session=False)
    old = row_of(request, db)
    if old is not None:
        db.query(Signin).filter(Signin.id == old.id).delete(synchronize_session=False)
    db.add(Signin(user_id=user.id, token_hash=sha256_hex(raw), label=label(request.headers.get("user-agent")),
                  created_at=now, last_used=now, expires_at=now + dt.timedelta(days=DAYS)))
    db.flush()
    for row in rows(db, user)[MOST:]:
        db.query(Signin).filter(Signin.id == row.id).delete(synchronize_session=False)
    db.commit()
    resp.set_cookie(COOKIE, raw, max_age=DAYS * 24 * 3600, httponly=True, samesite="lax",
                    secure=settings.secure_cookies, path="/")
    return resp


def turn_off(db: Session, user: User, row_id: int) -> bool:
    n = db.query(Signin).filter(Signin.id == row_id, Signin.user_id == user.id).delete(synchronize_session=False)
    db.commit()
    return n > 0


def forget(request: Request, db: Session, resp, unless: User | None = None):
    """This browser no more (logging out) - or only when it is kept for somebody else than `unless`,
    who has just logged in on it."""
    if COOKIE not in request.cookies:
        return resp
    row = row_of(request, db)
    if row is not None and unless is not None and row.user_id == unless.id:
        return resp
    if row is not None:
        db.query(Signin).filter(Signin.id == row.id).delete(synchronize_session=False)
        db.commit()
    resp.delete_cookie(COOKIE, path="/", httponly=True, samesite="lax", secure=settings.secure_cookies)
    return resp


def forget_all(db: Session, tenant_id: int) -> None:
    """Every browser of an account (it is an organization's from now on). The caller commits."""
    ids = [uid for (uid,) in db.query(User.id).filter(User.tenant_id == tenant_id)]
    db.query(Signin).filter(Signin.user_id.in_(ids)).delete(synchronize_session=False)


def name(row: Signin) -> str:
    return row.label or tr("A browser with no known name")
