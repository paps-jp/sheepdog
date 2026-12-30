"""Settings -> Plan: going to Stripe to pay, Stripe telling us what was paid (app/billing.py),
and typing the code of a voucher instead of paying by card (app/voucher.py).

Money is the owner's to decide: every button here is for the main administrator (owner) only, like the list of the
people. The forms answer with a redirect to Stripe's own page; no amount, card or mail address
is asked for on a page of ours.
"""
import json
import logging
import time

from fastapi import APIRouter, Depends, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from ..i18n import N, Words, tr
from .. import billing, voucher
from ..config import settings
from ..db import SessionLocal, get_db
from ..deps import current_user
from ..models import Tenant, User, utcnow
from ..ratelimit import allow
from ..templating import flash
from .console import _guard

log = logging.getLogger("sheepdog.billing")
router = APIRouter()

BACK = "/settings?s=plan"
BACK_POINTS, BACK_TICKET = BACK + "&t=points", BACK + "&t=ticket"
MAX_EVENT = 1_000_000        # bytes of one message from Stripe that are read


def _owner(request: Request, user: User, csrf: str, card: bool = True, back: str = BACK):
    """`card` False: what is asked needs nothing of Stripe (a voucher). `back`: the tab it came from."""
    if (r := _guard(request, user, csrf, back)):
        return r
    if user.role != "owner":
        flash(request, tr("Only the main administrator can sign up for and change the plan."), "error")
        return RedirectResponse(back, 303)
    if card and not billing.ready():
        flash(request, tr("Plans are not offered on this server yet."), "error")
        return RedirectResponse("/settings", 303)
    if not allow(f"pay:{user.tenant_id}", 10, 60):
        flash(request, tr("Too many operations in a row. Wait about a minute and try again."), "error")
        return RedirectResponse(back, 303)
    return None


def _base(request: Request) -> str:
    """Where Stripe sends the person back to: the address of this console as people reach it."""
    return settings.public_url or str(request.base_url).rstrip("/")


def _to_stripe(request: Request, make, back: str = BACK):
    try:
        return RedirectResponse(make(), 303)
    except billing.Failed as exc:
        flash(request, billing.WHY.get(exc.code, billing.WHY["busy"]), "error")
        return RedirectResponse(back, 303)


@router.post("/settings/plan/start")
def start_plan(request: Request, csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    """To Stripe's page, to pay for the plan for as many PCs as are registered."""
    if (r := _owner(request, user, csrf)):
        return r
    if billing.on(db, user.tenant_id):
        flash(request, tr("You are already on the Standard plan."), "info")
        return RedirectResponse(BACK, 303)
    tenant = db.get(Tenant, user.tenant_id)
    return _to_stripe(request, lambda: billing.start_plan(db, tenant, user, _base(request)))


@router.post("/settings/plan/points")
def buy_points(request: Request, packs: int = Form(1), csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    """To Stripe's page, to pay once for readings on top of the month's."""
    if (r := _owner(request, user, csrf, back=BACK_POINTS)):
        return r
    if not billing.sells_points() or not billing.on(db, user.tenant_id):
        flash(request, tr("Extra readings can be bought by organizations on the Standard plan."), "error")
        return RedirectResponse(BACK, 303)
    tenant = db.get(Tenant, user.tenant_id)
    return _to_stripe(request, lambda: billing.start_points(db, tenant, user, packs, _base(request)), back=BACK_POINTS)


@router.post("/settings/plan/portal")
def to_portal(request: Request, csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    """To Stripe's own page for the card, the receipts and ending the plan."""
    if (r := _owner(request, user, csrf)):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    return _to_stripe(request, lambda: billing.portal(db, tenant, _base(request)))


@router.post("/settings/plan/seats")
def match_seats(request: Request, n: int = Form(0), csrf: str = Form(""),
                db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Pay for as many PCs as are registered now. `n` is the number the page showed: if the
    PCs have changed since, nothing is done and the page is shown again (no surprise on the bill)."""
    if (r := _owner(request, user, csrf)):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    want = max(1, billing.pcs(db, tenant.id))
    if n != want:
        flash(request, tr("The number of PCs has changed. Check it and try again."), "error")
        return RedirectResponse(BACK, 303)
    try:
        now_is = billing.set_seats(db, tenant, want)
        flash(request, tr("The plan is now for {nowis} PCs. Stripe works out the difference for the days left this month and puts it on the next bill.", nowis=now_is), "info")
    except billing.Failed as exc:
        db.rollback()
        flash(request, billing.WHY.get(exc.code, billing.WHY["busy"]), "error")
    return RedirectResponse(BACK, 303)


# ------------------------------------------------------------------ a voucher instead of a card

TICKET_TRIES, TICKET_TRIES_S = 5, 600       # codes one organization (and one address) may type, in how long

TICKET_WHY = Words({
    "shape": N("The code is not in the right form. Check the 16-character code and enter it again."),
    "no": N("This code cannot be used. Check what you entered. Codes that have been used or have expired cannot be used."),
    "card": N("You are paying by card now. To use a voucher, first cancel from “Payment method, receipts and cancellation”. The voucher starts on the day the current period ends."),
})


@router.post("/settings/plan/ticket")
def use_ticket(request: Request, code: str = Form(""), csrf: str = Form(""),
               db: Session = Depends(get_db), user: User = Depends(current_user)):
    """The code of a voucher is typed: the organization is on the plan for the months it says.
    A code is as good as money, so guessing is slowed down: a few tries for one organization
    and for one address, whatever was typed. A code that was refused is not logged."""
    if (r := _owner(request, user, csrf, card=False, back=BACK_TICKET)):
        return r
    ip = request.client.host if request.client else "?"
    if not (allow(f"ticket:{user.tenant_id}", TICKET_TRIES, TICKET_TRIES_S) and allow(f"ticket-ip:{ip}", TICKET_TRIES * 2, TICKET_TRIES_S)):
        flash(request, tr("Too many entries in a row. Wait about 10 minutes and try again."), "error")
        return RedirectResponse(BACK_TICKET, 303)
    tenant = db.get(Tenant, user.tenant_id)
    now = utcnow()
    try:
        v = billing.use_ticket(db, tenant, user, code[:80], now)
    except voucher.Refused as exc:
        db.rollback()
        if exc.why == "no":
            log.warning("voucher: a code that cannot be used was typed (organization %s)", tenant.id)
        flash(request, TICKET_WHY[exc.why], "error")
        return RedirectResponse(BACK_TICKET, 303)
    said = tr("The voucher was used. The Standard plan ({seats} PCs) can be used until {day}.", seats=v.seats, day=billing._day(v.ends_at))
    if v.starts_at > now:
        said += tr("It starts on {day}, when the current period ends.", day=billing._day(v.starts_at))
    if v.points:
        said += tr("{points} AI readings were added too.", points=v.points)
    flash(request, said, "info")
    return RedirectResponse(BACK, 303)


# ------------------------------------------------------------------ Stripe tells us

def _handle(body: bytes, signature: str) -> tuple[int, dict]:
    if not billing.signed(body, signature, settings.stripe_webhook_secret, time.time()):
        return 400, {"ok": False}
    try:
        event = json.loads(body)
    except ValueError:
        return 400, {"ok": False}
    if not isinstance(event, dict):
        return 400, {"ok": False}
    with SessionLocal() as db:
        for again in (True, False):
            try:
                what = billing.on_event(db, event)
                break
            except billing.Failed:
                db.rollback()
                return 503, {"ok": False}       # Stripe sends it again later
            except OperationalError:
                # Two messages about one subscription arrive in the same moment (ending a plan
                # sends two): both write the same row, and the database refuses the second
                # ("Record has changed since last read"). What a message does can be done any
                # number of times, so it is done once more, on what the other one wrote.
                db.rollback()
                if again:
                    continue
                log.exception("billing: a message from Stripe could not be handled (%s)", str(event.get("type"))[:60])
                return 500, {"ok": False}
            except Exception:
                db.rollback()
                log.exception("billing: a message from Stripe could not be handled (%s)", str(event.get("type"))[:60])
                return 500, {"ok": False}
    log.info("billing: %s -> %s", str(event.get("type"))[:60], what)
    return 200, {"ok": True}


@router.post("/stripe/webhook", include_in_schema=False)
async def webhook(request: Request):
    """No login and no CSRF word: the signature is what says the message is Stripe's. It is made
    over the bytes as they came, so the body is read as bytes and checked before it is parsed."""
    if not billing.ready():
        return JSONResponse({"ok": False}, status_code=404)
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_EVENT:
            return JSONResponse({"ok": False}, status_code=413)
    status, answer = await run_in_threadpool(_handle, body, request.headers.get("stripe-signature", ""))
    return JSONResponse(answer, status_code=status, headers={"Cache-Control": "no-store"})
