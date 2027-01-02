"""Console human auth: self-service signup, login, logout, joining by invite."""
import re

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .. import billing, i18n, keep, known_browser, notify
from ..i18n import tr
from ..config import settings
from ..db import get_db
from ..deps import signed_in
from ..models import Invite, Tenant, User, utcnow
from ..plain import one_line
from ..ratelimit import allow, clear
from ..security import csrf_ok, hash_password, sha256_hex, verify_login, verify_password
from ..templating import flash, render
from . import start as start_pc

router = APIRouter()
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PW = 10


def _sign_in(request: Request, user: User) -> None:
    """Start a fresh session for `user` (nothing from before the login carries over)."""
    flashes = request.session.get("_flash", [])
    request.session.clear()
    request.session["uid"] = user.id
    if flashes:
        request.session["_flash"] = flashes


def _local(path) -> str:
    """A path on this site to go back to, or "/" (never another site)."""
    ok = isinstance(path, str) and path.startswith("/") and not path.startswith("//") and "\\" not in path
    return path if ok else "/"


def _let_in(request: Request, db: Session, user: User, resp):
    """The answer to who has just given a password: a browser that was kept for somebody else is that
    person's no more, and one person's own account is asked once whether to keep this one."""
    keep.forget(request, db, resp, unless=user)
    if keep.offered(db, user) and keep.row_of(request, db) is None:
        request.session["keep_ask"] = 1
    return resp


def _with_lang(resp, code: str):
    """The answer, with the language kept in the browser for a year."""
    resp.set_cookie(i18n.COOKIE, code, max_age=365 * 24 * 3600, httponly=True, samesite="lax",
                    secure=settings.secure_cookies, path="/")
    return resp


def _keep_lang(request: Request, db: Session, user: User, resp):
    """After signing in: the browser's own choice wins and is remembered for the person; with no
    choice in the browser yet, the person's last one comes back (a new PC, a cleared browser)."""
    chosen = request.cookies.get(i18n.COOKIE)
    if i18n.known(chosen):
        if user.lang != chosen:
            user.lang = chosen
            db.commit()
        return resp
    if i18n.known(user.lang):
        return _with_lang(resp, user.lang)
    user.lang = i18n.lang()             # what the browser asked for: mail to them follows it
    db.commit()
    return resp


@router.get("/lang")
def choose_language(request: Request, to: str = "", next: str = "/", db: Session = Depends(get_db)):
    """The list of languages on every page sends its choice here (a form, so it works without scripts)."""
    return set_language(to, request, next, db)


@router.get("/lang/{code}")
def set_language(code: str, request: Request, next: str = "/", db: Session = Depends(get_db)):
    """Show the pages in English, Japanese or Korean from now on (and remember it for the person)."""
    back = RedirectResponse(_local(next), 303)
    if not i18n.known(code):
        return back
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user and user.lang != code:
        user.lang = code
        db.commit()
    return _with_lang(back, code)


@router.get("/signup")
def signup_form(request: Request):
    return render(request, "signup.html")


@router.post("/signup")
def signup(
    request: Request,
    org: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    use: str = Form("org"),
    start: str = Form(""),
    csrf: str = Form(""),
    db: Session = Depends(get_db),
):
    # from the setup window, with no code: the PC that waits there is this person's (start.py)
    pc = start if start_pc.is_id(start) else ""
    back = "/signup" if not pc else f"/start/{pc}" if use == "solo" else f"/start/{pc}/org"
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Enter it again."), "error")
        return RedirectResponse(back, 303)
    ip = request.client.host if request.client else "?"
    # an office or a class registers from one address, so this is wide: it is against somebody
    # trying address after address to learn which are registered
    if not allow(f"signup:{ip}", 30, 3600):
        flash(request, tr("Too many attempts. Wait a while."), "error")
        return RedirectResponse(back, 303)
    email = email.strip().lower()
    org = org.strip()
    if (not org or not EMAIL_RE.match(email) or not notify.EMAIL_RE.match(email) or not email.isprintable()
            or len(email) > 255 or len(password) < MIN_PW):
        flash(request, tr("Enter a name, a valid email address and a password of {minpw} characters or more.", minpw=MIN_PW), "error")
        return RedirectResponse(back, 303)
    if db.query(User).filter(User.email == email).first():
        flash(request, tr("This email address is already registered."), "error")
        return RedirectResponse(back, 303)
    tenant = Tenant(name=one_line(org, 120), solo=1 if use == "solo" else 0)
    db.add(tenant)
    db.flush()
    user = User(tenant_id=tenant.id, email=email, password_hash=hash_password(password), role="owner",
                lang=i18n.lang())
    db.add(user)
    db.commit()
    _sign_in(request, user)
    if pc:
        start_pc.approve(db, user, pc)
        # says to go back to the window, which goes on by itself
        resp = known_browser.remember(request, user, RedirectResponse(f"/start/{pc}", 303))
        return keep.forget(request, db, resp, unless=user)
    flash(request, tr("Registered. First, add a PC to monitor."), "info")
    return keep.forget(request, db, known_browser.remember(request, user, RedirectResponse("/pcs", 303)), unless=user)


@router.get("/legal")
def legal(request: Request, db: Session = Depends(get_db)):
    """The notation under the Act on Specified Commercial Transactions: who sells the plan, for how much, and how to stop. Open to
    everybody (it has to be readable before paying). The amounts are the Prices' at Stripe, so
    the page cannot say another amount than what is charged."""
    sells = billing.ready()
    ctx = {"pc": billing.yen(billing.price(settings.stripe_price_pc)) if sells else "",
           "pack": billing.yen(billing.price(settings.stripe_price_points)) if sells and billing.sells_points() else "",
           "per_pack": settings.points_per_pack}
    return _open_page(request, db, "legal.html", **ctx)


@router.get("/terms")
def terms(request: Request, db: Session = Depends(get_db)):
    """Terms of use: open to everybody, like /legal (it is agreed to by registering)."""
    return _open_page(request, db, "terms.html")


def _open_page(request: Request, db: Session, name: str, **ctx):
    """A page anybody may read: inside the console for who is signed in, alone otherwise."""
    user = signed_in(request, db)
    if user is not None:
        from .console import _page
        return _page(request, db, user, name, **ctx)
    return render(request, name, support_email=settings.support_email, **ctx)


@router.get("/login")
def login_form(request: Request):
    return render(request, "login.html")


@router.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(""),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else "?"
    if not allow(f"login:{ip}", 10, 300):
        flash(request, tr("Too many attempts. Wait a while."), "error")
        return RedirectResponse("/login", 303)
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Enter it again."), "error")
        return RedirectResponse("/login", 303)
    email = email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    # wrong passwords for one account, wherever they come from. A browser this person has logged in
    # with before is counted by itself: whoever keeps trying elsewhere does not lock them out.
    # It is the same for an address nobody has registered, so being stopped says nothing either.
    tries = f"account:{known_browser.of(request, user) or sha256_hex(email)}"
    if not allow(tries, 20, 900):
        flash(request, tr("Too many attempts. Wait a while."), "error")
        return RedirectResponse("/login", 303)
    # a switched-off member gets the same answer as a wrong password
    if not verify_login(user.password_hash if user else None, password) or user.disabled:
        flash(request, tr("The email address or password is wrong."), "error")
        return RedirectResponse("/login", 303)
    clear(tries)
    user.last_login = utcnow()
    db.commit()
    # where a link (e.g. from a notification mail) was heading; local paths only
    nxt = request.session.get("next", "")
    _sign_in(request, user)
    resp = known_browser.remember(request, user, RedirectResponse(_local(nxt), 303))
    return _let_in(request, db, user, _keep_lang(request, db, user, resp))


@router.get("/password")
def password_form(request: Request, db: Session = Depends(get_db)):
    """A browser that opened by itself (app/keep.py) may look; to change something, the password."""
    user = signed_in(request, db)
    if user is None:
        return RedirectResponse("/login", 303)
    if not request.state.looking:
        return RedirectResponse(_local(request.session.pop("at", "/")), 303)
    return render(request, "password.html", email=user.email)


@router.post("/password")
def password(request: Request, password: str = Form(...), csrf: str = Form(""), db: Session = Depends(get_db)):
    user = signed_in(request, db)
    if user is None:
        return RedirectResponse("/login", 303)
    back = RedirectResponse("/password", 303)
    ip = request.client.host if request.client else "?"
    # counted with the logins of this address, and for the account wherever it is tried from
    if not allow(f"login:{ip}", 10, 300) or not allow(f"password:{user.id}", 10, 300):
        flash(request, tr("Too many attempts. Wait a while."), "error")
        return back
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Enter it again."), "error")
        return back
    if not verify_password(user.password_hash, password):
        flash(request, tr("The password is wrong."), "error")
        return back
    user.last_login = utcnow()
    db.commit()
    at = _local(request.session.get("at", "/"))
    _sign_in(request, user)
    flash(request, tr("You can make changes now. If you had pressed something, press it again."), "info")
    return known_browser.remember(request, user, RedirectResponse(at, 303))


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), db: Session = Depends(get_db)):
    if not csrf_ok(request.session.get("csrf"), csrf):
        return RedirectResponse("/", 303)   # another site cannot sign a person out
    request.session.clear()
    return keep.forget(request, db, RedirectResponse("/login", 303))      # nor does it open by itself any more


# ---- joining a tenant by an invite link (made by the owner in Settings) ----

def _live_invite(db: Session, token: str) -> Invite | None:
    inv = db.query(Invite).filter(Invite.token_hash == sha256_hex(token)).first()
    if not inv or inv.revoked or inv.accepted_at or inv.expires_at < utcnow():
        return None
    return inv


@router.get("/invite/{token}")
def invite_form(token: str, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "?"
    inv = _live_invite(db, token) if allow(f"invite-open:{ip}", 30, 300) else None
    tenant = db.get(Tenant, inv.tenant_id) if inv else None
    return render(request, "invite.html", invite=inv, tenant=tenant, token=token, min_pw=MIN_PW)


@router.post("/invite/{token}")
def invite_accept(
    token: str, request: Request, name: str = Form(""), password: str = Form(...),
    csrf: str = Form(""), db: Session = Depends(get_db),
):
    back = f"/invite/{token}"
    ip = request.client.host if request.client else "?"
    if not allow(f"invite-accept:{ip}", 10, 300):
        flash(request, tr("Too many attempts. Wait a while."), "error")
        return RedirectResponse(back, 303)
    if not csrf_ok(request.session.get("csrf"), csrf):
        flash(request, tr("The page has expired. Enter it again."), "error")
        return RedirectResponse(back, 303)
    inv = _live_invite(db, token)
    if not inv:
        return RedirectResponse(back, 303)   # the form page explains that the link is dead
    if len(password) < MIN_PW:
        flash(request, tr("Use a password of {minpw} characters or more.", minpw=MIN_PW), "error")
        return RedirectResponse(back, 303)
    if db.query(User).filter(User.email == inv.email).first():
        flash(request, tr("This email address is already registered. Log in."), "error")
        return RedirectResponse("/login", 303)
    # tenant and role come from the invite row, never from the form
    user = User(tenant_id=inv.tenant_id, email=inv.email, password_hash=hash_password(password),
                role=inv.role if inv.role in ("admin", "viewer") else "viewer", name=one_line(name, 80),
                lang=i18n.lang())
    db.add(user)
    inv.accepted_at = utcnow()
    db.commit()
    _sign_in(request, user)
    flash(request, tr("Registered."), "info")
    return keep.forget(request, db, known_browser.remember(request, user, RedirectResponse("/", 303)), unless=user)
