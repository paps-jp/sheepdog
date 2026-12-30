"""Request dependencies: DB session, current console user, current agent."""
import re

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .db import get_db
from .models import Agent, LocalPc, User
from .security import sha256_hex


class RedirectException(Exception):
    """Raised to bounce an unauthenticated browser to /login."""
    def __init__(self, location: str):
        self.location = location


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if not user or user.disabled:
        request.session.clear()
        # a link from a notification mail should land on its page after login
        if request.method == "GET":
            request.session["next"] = request.url.path
        raise RedirectException("/login")
    return user


def visitor(request: Request, db: Session = Depends(get_db)) -> User | None:
    """Who is signed in, or None: for the one page that has something to say to both (the home page)."""
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user and not user.disabled:
        return user
    if uid:
        request.session.clear()
    return None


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
