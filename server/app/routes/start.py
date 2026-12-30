"""「個人で使う」「組織・職場アカウントで使う: 初めて」 from the setup window: registering a PC with no code to type.

    PC:      makes a secret, keeps it, and opens  https://<console>/start/<SHA-256 of the secret>
             (.../org for the first PC of an organization that is not registered yet)
    person:  registers (or logs in) there, and says that this PC is theirs
    PC:      asks every few seconds whether that happened, then registers with the secret,
             the way it would with the code of a personal setup link

The address holds only the hash, which is also all that is stored: whoever sees it (the
browser's history, a proxy) cannot register a PC with it. What is left is somebody sending
another person the address of their own PC, to get it onto that person's list: the page shows
the number the setup window shows, and says not to go on without such a window.
"""
import datetime as dt
import re

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import setup_link
from ..db import get_db
from ..i18n import tr
from ..models import EnrollmentToken, Tenant, User, utcnow
from ..ratelimit import allow
from ..security import csrf_ok
from ..templating import flash, render

router = APIRouter()
TTL = dt.timedelta(minutes=60)      # the window waits for 30 (src/setup.c); an error there can be tried again
_HASH = re.compile(r"[0-9a-f]{64}")
_HEADERS = {"Cache-Control": "private, no-store", "Referrer-Policy": "same-origin",
            "X-Robots-Tag": "noindex, nofollow"}


def is_id(value: str) -> bool:
    return bool(_HASH.fullmatch(value or ""))


def number(pc: str) -> str:
    """The four digits the window shows as well (src/enroll.c start_new)."""
    return f"{int(pc[:8], 16) % 10000:04d}"


def approve(db: Session, user: User, pc: str) -> bool:
    """This person's organization takes the PC that holds the secret of `pc`. False = it is
    somebody else's already, or was not taken in time."""
    row = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == pc).first()
    if row is None:
        db.add(EnrollmentToken(tenant_id=user.tenant_id, token_hash=pc, created_by=user.id,
                               expires_at=utcnow() + TTL, max_uses=1))
        try:
            db.commit()
            return True
        except IntegrityError:              # pressed twice at the same moment
            db.rollback()
            row = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == pc).first()
    return row is not None and row.tenant_id == user.tenant_id and setup_link.state(row) in ("open", "used")


def ready(db: Session, pc: str) -> bool:
    row = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == pc).first() if is_id(pc) else None
    return row is not None and row.max_uses == 1 and setup_link.state(row) == "open"


def _user(request: Request, db: Session) -> User | None:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    return user if user is not None and not user.disabled else None


def _show(request: Request, name: str, status: int = 200, **ctx):
    resp = render(request, name, **ctx)
    resp.status_code = status
    resp.headers.update(_HEADERS)
    return resp


def _page(pc: str, request: Request, db: Session, use: str):
    ip = request.client.host if request.client else "?"
    if not is_id(pc) or not allow(f"start-open:{ip}", 60, 300):
        return _show(request, "start.html", 404, state="unknown")
    user = _user(request, db)
    row = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == pc).first()
    if user is None:
        if row is not None:                 # said already; what became of it is for its owner to see
            return _show(request, "start.html", state="login")
        request.session["next"] = f"/start/{pc}"        # "already registered? log in" comes back here
        return _show(request, "signup.html", start=pc, number=number(pc), use=use)
    if row is None:
        state = "ask" if user.role in ("owner", "admin") else "viewer"
    else:
        state = setup_link.state(row) if row.tenant_id == user.tenant_id else "unknown"
    return _show(request, "start.html", state=state, start=pc, number=number(pc), me=user,
                 tenant=db.get(Tenant, user.tenant_id))


@router.get("/start/{pc}")
def start_solo(pc: str, request: Request, db: Session = Depends(get_db)):
    return _page(pc, request, db, "solo")


@router.get("/start/{pc}/org")
def start_org(pc: str, request: Request, db: Session = Depends(get_db)):
    return _page(pc, request, db, "org")


@router.post("/start/{pc}")
def start_yes(pc: str, request: Request, csrf: str = Form(""), db: Session = Depends(get_db)):
    user = _user(request, db)
    if not is_id(pc):
        return RedirectResponse("/", 303)
    back = RedirectResponse(f"/start/{pc}", 303)
    if user is None:
        return back
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Enter it again."), "error")
        return back
    if user.role in ("owner", "admin") and allow(f"start:{user.tenant_id}", 100, 3600):
        approve(db, user, pc)
    return back                             # the page says how it stands
