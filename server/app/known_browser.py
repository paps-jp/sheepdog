"""A browser somebody has logged in with before, so that wrong passwords tried elsewhere do not lock
them out (routes/auth.py counts those for the account).

The cookie says "this person has logged in here" and nothing more: it lets nobody in, and the
password is asked as always. It is a random number and a signature over it, the person and their
password's hash, made with the server's key. A new password makes the old ones worthless.
"""
import hashlib
import hmac
import secrets

from fastapi import Request

from .config import settings
from .models import User

COOKIE = "__Host-sheepdog-known" if settings.secure_cookies else "sheepdog_known"
DAYS = 180


def _sign(user: User, number: str) -> str:
    said = f"known-browser:{user.id}:{number}:{user.password_hash}"
    return hmac.new(settings.secret_key.encode(), said.encode(), hashlib.sha256).hexdigest()


def of(request: Request, user: User | None) -> str:
    """The number of this browser, if `user` has logged in with it before. "" = not known."""
    raw = request.cookies.get(COOKIE, "")
    if user is None or not raw or len(raw) > 200:
        return ""
    number, _, signed = raw.partition(".")
    return number if hmac.compare_digest(signed.encode(), _sign(user, number).encode()) else ""


def remember(request: Request, user: User, resp):
    """`user` has just given the right password here."""
    number = of(request, user) or secrets.token_urlsafe(16)
    resp.set_cookie(COOKIE, f"{number}.{_sign(user, number)}", max_age=DAYS * 24 * 3600, httponly=True,
                    samesite="lax", secure=settings.secure_cookies, path="/")
    return resp
