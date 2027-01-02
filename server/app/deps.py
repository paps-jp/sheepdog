"""Request dependencies: DB session, current console user, current agent."""
import re

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from . import keep
from .db import get_db
from .models import Agent, LocalPc, User
from .security import sha256_hex


class RedirectException(Exception):
    """Raised to bounce an unauthenticated browser to /login."""
    def __init__(self, location: str):
        self.location = location


def address(request: Request) -> str:
    """The address asked for, as a place on this site to come back to (one too long for a cookie: the page alone)."""
    path, query = request.url.path, request.url.query
    return f"{path}?{query}" if query and len(query) <= 300 else path


def signed_in(request: Request, db: Session) -> User | None:
    """Who this is: by the password (the session), else a browser that opens by itself (app/keep.py),
    which may only look: request.state.looking. Whoever reads the session themselves asks here."""
    request.state.looking = False
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user and not user.disabled:
        return user
    if uid:
        request.session.clear()
    user = keep.person(request, db)
    request.state.looking = user is not None
    return user


def ask_password(request: Request, back: str = "") -> RedirectException:
    """To the page that asks a browser that is looking for the password. It comes back to the page
    the person was on (templating.render keeps it), or to `back`."""
    if back:
        request.session["at"] = back
    return RedirectException("/password")


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = signed_in(request, db)
    if user is None:
        request.session.clear()
        # a link from a notification mail should land on its page after login
        if request.method == "GET":
            request.session["next"] = address(request)
        raise RedirectException("/login")
    if request.state.looking and keep.refused(request):
        raise ask_password(request)
    return user


def visitor(request: Request, db: Session = Depends(get_db)) -> User | None:
    """Who is signed in, or None: for the one page that has something to say to both (the home page)."""
    return signed_in(request, db)


def current_agent(request: Request, db: Session = Depends(get_db)) -> Agent:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
    key = auth[7:].strip()
    if not key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "empty token")
    agent = db.query(Agent).filter(Agent.key_hash == sha256_hex(key)).first()
    if not agent or agent.removed_at is not None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid agent key")
    return agent


# the number a PC gives itself when it is used without registering (src/enroll.c agent_local)
LOCAL_KEY = re.compile(r"local-[0-9a-f]{64}")


def local_key(request: Request) -> str:
    """That number, or "" when what came is not one."""
    key = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    return key if LOCAL_KEY.fullmatch(key) else ""


def update_taker(request: Request, db: Session = Depends(get_db)) -> Agent | LocalPc:
    """Who may fetch an update: a registered PC, or one used without registering that has asked before."""
    key = local_key(request)
    if not key:
        return current_agent(request, db)
    pc = db.query(LocalPc).filter(LocalPc.key_hash == sha256_hex(key)).first()
    if not pc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown number")
    return pc
