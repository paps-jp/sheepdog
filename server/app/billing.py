"""Paying for the plan: Stripe takes the money, this server keeps what was bought.

What is paid for
  - The plan: an amount a month for each PC. It is one Stripe Price (SHEEPDOG_STRIPE_PRICE_PC)
    and the number of PCs is the quantity of the subscription. An organization that pays may
    use 「AI による分析」 (app/ai.py), with settings.ai_per_pc readings a month for each PC paid for.
  - Readings on top of that: one payment for a pack (SHEEPDOG_STRIPE_PRICE_POINTS). They go to
    tenant.ai_points and do not run out with the month. Only an organization on the plan can buy.
  The amounts are Stripe's (the Price objects). This program holds no amount: a page shows what
  Stripe says, so the two cannot differ.

What Stripe is told, and what it is not
  - Nothing that names the organization or a person: not its number here, not its name, not a
    mail address. A payment is tied to the organization by a random word made here
    (Checkout.token, sent as client_reference_id). After that the customer and the subscription
    are known by Stripe's own ids, which are kept here (Billing).
  - The card and the mail address are typed by the person on Stripe's own page. Neither passes
    through this server, and neither is kept here.

How a payment becomes something bought
  Stripe tells this server (POST /stripe/webhook, signed). The message may come late, twice, or
  out of order, so: what was bought is given by fulfil(), which does its work once for one
  Checkout however often it is called; and the state of a subscription is never taken from a
  message, it is asked for (a message only says "look again"). The same asking is done when the
  person comes back from Stripe's page, in case the message is late.

Without a card
  An organization that was handed a voucher (app/voucher.py) types its code and is on the plan
  for the months the code says, with nothing asked of Stripe. on() and seats() count both
  ways of being on the plan; a code is not taken while a card is being charged every month
  (use_ticket()).

Nothing of Stripe runs unless the operator has set the key, the signing secret and the Price of the
plan (ready()). The official SDK is not used: it is not among this server's requirements, and
the few calls made here are plain form posts.

The plan's charges of every month
  Not kept here, and not sent by Stripe (no message about an invoice is asked for: the account
  has other customers than ours, and theirs would come too). 「購入履歴」 asks Stripe for the paid
  invoices of this organization's own customer when the page is opened (charges()).
"""
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .i18n import N, Words, lang, tr, year_month_day
from . import voucher
from .config import settings
from .models import Agent, Billing, Checkout, Tenant, User, Voucher, utcnow
from .plain import to_local

log = logging.getLogger("sheepdog.billing")

API = "https://api.stripe.com/v1/"
HOSTS = ("checkout.stripe.com", "billing.stripe.com")   # where a person is sent; also in the CSP (main.py)
TIMEOUT_S = 20
TOLERANCE_S = 300            # how old a signed message may be (Stripe's own libraries use the same)
MAX_SEATS = 2000
MAX_PACKS = 10
PENDING_H = 25               # Stripe's page is good for 24 hours at most
ON = ("active", "trialing", "past_due")     # the plan counts as paid (past_due: Stripe is still trying the card)
_ID = re.compile(r"^[A-Za-z0-9_]{1,255}$")

STATE_WORDS = Words({
    "active": N("Active ##plan"),
    "trialing": N("In the trial period"),
    "past_due": N("Payment could not be confirmed"),
    "unpaid": N("Suspended (payment not completed)"),
    "canceled": N("Ended"),
    "incomplete": N("Payment was not completed"),
    "incomplete_expired": N("The sign-up was canceled"),
    "paused": N("Paused"),
})


class Failed(Exception):
    """Stripe did not do what was asked. `code`: auth | busy | refused | answer"""
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


WHY = Words({
    "auth": N("There is a problem with the settings for connecting to the payment service (Stripe). Tell sheepdog support."),
    "busy": N("The payment service (Stripe) is busy or could not be reached. Wait a little and try again."),
    "refused": N("The payment service (Stripe) did not accept this. Tell sheepdog support."),
    "answer": N("The payment service (Stripe) gave an unexpected answer. Tell sheepdog support."),
})


def ready() -> bool:
    """The operator has set what it takes to sell the plan."""
    return bool(settings.stripe_key and settings.stripe_webhook_secret and settings.stripe_price_pc
                and (settings.public_url or not settings.is_prod))


def sells_points() -> bool:
    return ready() and bool(settings.stripe_price_points) and settings.points_per_pack > 0


# ------------------------------------------------------------------ the one place that talks to Stripe

def call(method: str, path: str, fields: dict | None = None, idem: str = "", timeout: int = TIMEOUT_S) -> dict:
    """One request to Stripe's API. `path` is made here, never out of what a person typed."""
    query = urllib.parse.urlencode(fields or {})
    req = urllib.request.Request(API + path + ("?" + query if method == "GET" and query else ""),
                                 data=query.encode() if method == "POST" else None, method=method)
    req.add_header("Authorization", "Bearer " + settings.stripe_key)
    if settings.stripe_version:
        req.add_header("Stripe-Version", settings.stripe_version)
    if idem and method == "POST":
        req.add_header("Idempotency-Key", idem)
    what = path.split("/")[0]
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(2_000_000))
    except urllib.error.HTTPError as exc:
        try:
            err = json.loads(exc.read(65536)).get("error") or {}
        except Exception:
            err = {}
        # the kind of error, not its text: the text can carry what was sent
        log.warning("stripe: %s %s -> %s %s %s", method, what, exc.code, err.get("type"), err.get("code"))
        raise Failed("auth" if exc.code in (401, 403) else "busy" if exc.code in (409, 429) or exc.code >= 500 else "refused")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log.warning("stripe: %s %s -> %s", method, what, type(exc).__name__)
        raise Failed("busy")
    if not isinstance(data, dict):
        raise Failed("answer")
    return data


def _id(value) -> str:
    """An id as Stripe gives it: the word itself, or the object it was expanded to."""
    if isinstance(value, dict):
        value = value.get("id")
    return value if isinstance(value, str) and _ID.match(value) else ""


def _page_url(url) -> str:
    """Only Stripe's own pages: a person is never sent anywhere else on the word of an answer."""
    parts = urllib.parse.urlsplit(url if isinstance(url, str) else "")
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise Failed("answer")
    return url


# ------------------------------------------------------------------ what Stripe charges (shown, never decided here)

_prices: dict = {}     # price id -> (when asked, what it is | None)


def price(price_id: str) -> dict | None:
    """{"amount", "currency", "monthly", "tax"} of a Price, asked of Stripe once an hour."""
    if not price_id or not _ID.match(price_id):
        return None
    at, known = _prices.get(price_id, (0.0, None))
    if time.monotonic() - at < (3600 if known else 60) and at:
        return known
    try:
        p = call("GET", "prices/" + price_id, timeout=6)
        amount, rec = p.get("unit_amount"), p.get("recurring") or {}
        known = None if not isinstance(amount, int) or p.get("active") is False else {
            "amount": amount, "currency": str(p.get("currency") or "").lower(),
            "monthly": rec.get("interval") == "month" and (rec.get("interval_count") or 1) == 1,
            "tax": {"inclusive": tr("tax included"), "exclusive": tr("before tax")}.get(p.get("tax_behavior"), "")}
    except Failed:
        known = None
    _prices[price_id] = (time.monotonic(), known)
    return known


def yen(p: dict | None, times: int = 1) -> str:
    """「300 円」; "" when it cannot be said in yen (the amount is then shown on Stripe's page only)."""
    return tr("{p:,} yen", p=p['amount'] * times) + (f" ({p['tax']})" if p["tax"] else "") if p and p["currency"] == "jpy" else ""


# ------------------------------------------------------------------ what an organization has

def row(db: Session, tenant_id: int, make: bool = False) -> Billing | None:
    b = db.query(Billing).filter(Billing.tenant_id == tenant_id).first()
    if b is None and make:
        try:
            with db.begin_nested():
                b = Billing(tenant_id=tenant_id)
                db.add(b)
        except IntegrityError:      # made by another request at the same moment
            b = db.query(Billing).filter(Billing.tenant_id == tenant_id).first()
    return b


def _card(b: Billing | None) -> bool:
    """The plan is paid by card."""
    return b is not None and b.state in ON and b.seats > 0


def on(db: Session, tenant_id: int) -> bool:
    """The organization is on the plan: it pays by card, or a voucher of its is in force
    (whatever the operator has set since: what was paid for or given holds)."""
    return _card(row(db, tenant_id)) or voucher.in_force(db, tenant_id, utcnow()) is not None


def seats(db: Session, tenant_id: int) -> int:
    b = row(db, tenant_id)
    if _card(b):
        return b.seats
    v = voucher.in_force(db, tenant_id, utcnow())
    return v.seats if v is not None else 0


def use_ticket(db: Session, tenant: Tenant, user: User, typed: str, now: dt.datetime) -> voucher.Voucher:
    """The organization types the code of a voucher. While a card is charged every month the code
    is not taken (it would be paid for twice); once the plan by card has been ended, the months
    of the code begin on the day the card's last month runs to. Raises voucher.Refused."""
    b = row(db, tenant.id)
    card = _card(b)
    if card and not b.ending:
        raise voucher.Refused("card")
    return voucher.use(db, tenant, user, typed, now, not_before=b.period_end if card else None)


def pcs(db: Session, tenant_id: int) -> int:
    return (db.query(func.count(Agent.id))
            .filter(Agent.tenant_id == tenant_id, Agent.removed_at.is_(None)).scalar() or 0)


def _line(sub: dict) -> dict | None:
    """The line of a subscription that is the plan: the one with our own Price."""
    items = (sub.get("items") or {}).get("data") or []
    return next((i for i in items if isinstance(i, dict) and _id(i.get("price")) == settings.stripe_price_pc), None)


def _apply(b: Billing, sub: dict) -> None:
    """Take over what Stripe says about a subscription. Only the line of our own Price counts."""
    item = _line(sub)
    try:
        n = int(item.get("quantity") or 0) if item else 0
    except (TypeError, ValueError):
        n = 0
    # the end of the paid month: on the line in newer versions of the API, on the subscription in older ones
    end = (item or {}).get("current_period_end") or sub.get("current_period_end")
    b.sub = _id(sub.get("id")) or b.sub
    b.state = str(sub.get("status") or "")[:24]
    # Collecting the payments was paused (Stripe's page for the card can offer this): Stripe goes
    # on calling the subscription active while nothing is paid, so it is not counted as paid here.
    if b.state in ON and sub.get("pause_collection"):
        b.state = "paused"
    b.seats = max(0, min(n, MAX_SEATS))
    b.period_end = (dt.datetime.fromtimestamp(end, dt.timezone.utc).replace(tzinfo=None)
                    if isinstance(end, (int, float)) and 0 < end < 4_000_000_000 else None)
    b.ending = 1 if sub.get("cancel_at_period_end") or sub.get("cancel_at") else 0
    b.updated_at = utcnow()


def look_again(db: Session, sub_id: str, customer: str = "") -> bool:
    """Ask Stripe what a subscription is now, and keep that. False: it is not one of ours
    (the Stripe account may sell other things too), and Stripe was not asked."""
    sub_id, customer = _id(sub_id), _id(customer)
    b = db.query(Billing).filter(Billing.sub == sub_id).first() if sub_id else None
    if b is None and customer:
        b = db.query(Billing).filter(Billing.customer == customer).first()
    if b is None or not sub_id:
        return False
    sub = call("GET", "subscriptions/" + sub_id)
    if _id(sub.get("customer")) != b.customer:
        return False
    # Another subscription of the same customer does not replace the one kept here: not one for
    # something else the account sells, and not an older one of the plan that has ended.
    if b.sub and b.sub != sub_id and (_line(sub) is None or (b.state in ON and sub.get("status") not in ON)):
        return True
    _apply(b, sub)
    db.commit()
    return True


# ------------------------------------------------------------------ going to pay

def _start(db: Session, tenant: Tenant, user: User, kind: str, quantity: int, base: str, fields: dict) -> str:
    b = row(db, tenant.id, make=True)
    co = Checkout(tenant_id=tenant.id, token=secrets.token_hex(16), kind=kind, quantity=quantity,
                  gives=settings.points_per_pack * quantity if kind == "points" else 0, asked_by=user.id)
    db.add(co)
    db.commit()
    fields = {**fields, "line_items[0][quantity]": quantity, "client_reference_id": co.token, "locale": lang(),
              "success_url": base + "/settings?s=plan&back=1",
              "cancel_url": base + "/settings?s=plan" + ("&t=points" if kind == "points" else "")}
    if b.customer:
        fields["customer"] = b.customer
    try:
        s = call("POST", "checkout/sessions", fields, idem="co-" + co.token)
        url, sid = _page_url(s.get("url")), _id(s.get("id"))
        if not sid:
            raise Failed("answer")
    except Failed:
        co.state = "failed"
        db.commit()
        raise
    co.session_id = sid
    db.commit()
    return url


def start_plan(db: Session, tenant: Tenant, user: User, base: str) -> str:
    """The address of Stripe's page where the plan is paid for, for as many PCs as are registered."""
    return _start(db, tenant, user, "plan", max(1, min(pcs(db, tenant.id), MAX_SEATS)), base,
                  {"mode": "subscription", "line_items[0][price]": settings.stripe_price_pc})


def start_points(db: Session, tenant: Tenant, user: User, packs: int, base: str) -> str:
    return _start(db, tenant, user, "points", max(1, min(packs, MAX_PACKS)), base,
                  {"mode": "payment", "line_items[0][price]": settings.stripe_price_points})


def portal(db: Session, tenant: Tenant, base: str) -> str:
    """Stripe's own page for the card, the receipts and ending the plan."""
    b = row(db, tenant.id)
    if b is None or not b.customer:
        raise Failed("refused")
    s = call("POST", "billing_portal/sessions", {"customer": b.customer, "locale": lang(), "return_url": base + "/settings?s=plan&back=1"})
    return _page_url(s.get("url"))


def set_seats(db: Session, tenant: Tenant, n: int) -> int:
    """Pay for `n` PCs from now on. Stripe settles the difference for the rest of the month."""
    b = row(db, tenant.id)
    if b is None or b.state not in ON or not b.sub:
        raise Failed("refused")
    n = max(1, min(n, MAX_SEATS))
    sub = call("GET", "subscriptions/" + b.sub)
    item = _line(sub)
    if item is None or not _id(item.get("id")) or _id(sub.get("customer")) != b.customer:
        raise Failed("answer")
    call("POST", "subscription_items/" + _id(item.get("id")), {"quantity": n, "proration_behavior": "create_prorations"})
    _apply(b, call("GET", "subscriptions/" + b.sub))
    db.commit()
    return b.seats


# ------------------------------------------------------------------ what was paid becomes what was bought

def fulfil(db: Session, session: dict) -> str:
    """Give what a finished Checkout bought. Safe to call any number of times, also at once:
    the Checkout goes from pending to done in one statement, and only the caller that made
    that change gives anything. Says what it found: done | open | unpaid | unknown | (the state)."""
    token = session.get("client_reference_id")
    co = db.query(Checkout).filter(Checkout.token == token).first() if isinstance(token, str) and token else None
    # Not ours: a payment for something else on the same Stripe account. Also one that carries
    # our word but is not the page made here for it (a payment link takes the word from whoever
    # opens it): only the page made here is known to be for our price and our number.
    if co is None or not co.session_id or _id(session.get("id")) != co.session_id:
        return "unknown"
    if co.state != "pending":
        return co.state
    if session.get("status") == "expired":
        co.state = "expired"
        db.commit()
        return "expired"
    paid = session.get("payment_status")
    # points: the money must be there. the plan: also "nothing to pay now" (a trial) will do
    if session.get("status") != "complete" or paid not in (("paid",) if co.kind == "points" else ("paid", "no_payment_required")):
        return "unpaid" if session.get("status") == "complete" else "open"
    if session.get("mode") != ("payment" if co.kind == "points" else "subscription"):
        return "unknown"
    customer, sub_id, sub = _id(session.get("customer")), _id(session.get("subscription")), None
    if co.kind == "plan":
        if not customer or not sub_id:
            raise Failed("answer")
        sub = call("GET", "subscriptions/" + sub_id)    # before anything is written: if it fails, Stripe tells us again
    total, cur = session.get("amount_total"), session.get("currency")
    hit = db.execute(update(Checkout).where(Checkout.id == co.id, Checkout.state == "pending")
                     .values(state="done", done_at=utcnow(),
                             amount=total if isinstance(total, int) and not isinstance(total, bool) and 0 <= total < 2**31 else None,
                             currency=cur.lower()[:3] if isinstance(cur, str) else "")).rowcount
    if not hit:
        db.rollback()
        return "done"
    b = row(db, co.tenant_id, make=True)
    if customer and not b.customer:
        b.customer = customer
    if co.kind == "points":
        db.execute(update(Tenant).where(Tenant.id == co.tenant_id).values(ai_points=Tenant.ai_points + co.gives))
    elif _id(sub.get("customer")) == customer == b.customer:
        _apply(b, sub)
    else:
        log.warning("billing: checkout %s is paid by another customer than the one kept here; the plan was not changed", co.id)
    db.commit()
    log.info("billing: %s bought (checkout %s)", co.kind, co.id)
    return "done"


def refresh(db: Session, tenant: Tenant) -> None:
    """The person is back from Stripe's page: ask Stripe now, the message may still be on its way."""
    since = utcnow() - dt.timedelta(hours=PENDING_H)
    waiting = (db.query(Checkout).filter(Checkout.tenant_id == tenant.id, Checkout.state == "pending",
                                         Checkout.session_id != "", Checkout.created_at > since)
               .order_by(Checkout.id.desc()).limit(3).all())
    try:
        for sid in [co.session_id for co in waiting]:
            fulfil(db, call("GET", "checkout/sessions/" + sid))
        b = row(db, tenant.id)
        if b is not None and b.sub:
            look_again(db, b.sub)
    except Failed:
        db.rollback()


# ------------------------------------------------------------------ what Stripe tells us

def signed(payload: bytes, header: str, secret: str, now: float) -> bool:
    """Stripe-Signature: "t=<seconds>,v1=<hex>[,v1=<hex>...]"; v1 = HMAC-SHA256 of "<t>.<body>"
    with the endpoint's secret. Other schemes (v0) are not looked at."""
    t, given = "", []
    for part in (header or "").split(","):
        k, _, v = part.strip().partition("=")
        if k == "t":
            t = v
        elif k == "v1":
            given.append(v)
    if not secret or not given or not t.isascii() or not t.isdigit() or abs(now - int(t)) > TOLERANCE_S:
        return False
    want = hmac.new(secret.encode(), t.encode() + b"." + payload, hashlib.sha256).hexdigest().encode()
    return any(hmac.compare_digest(want, g.encode("utf-8", "replace")) for g in given)


def on_event(db: Session, event: dict) -> str:
    """One signed message. Raises Failed when Stripe could not be asked: the answer to Stripe is
    then an error, and it sends the message again later."""
    kind, obj = event.get("type"), (event.get("data") or {}).get("object")
    if not isinstance(kind, str) or not isinstance(obj, dict):
        return "ignored"
    if kind in ("checkout.session.completed", "checkout.session.async_payment_succeeded", "checkout.session.expired"):
        return fulfil(db, obj)
    if kind.startswith("customer.subscription."):
        return "seen" if look_again(db, obj.get("id"), obj.get("customer")) else "unknown"
    return "ignored"


# ------------------------------------------------------------------ for the page

def _day(t: dt.datetime | None) -> str:
    t = to_local(t) if t else None
    return year_month_day(t.year, t.month, t.day) if t else ""


HISTORY = 100        # rows of 「購入履歴」
INVOICES = 36        # the plan's charges asked of Stripe for it: three years of months
ASK_S = 8            # a page waits this long for them
RECEIPTS = "invoice.stripe.com"      # Stripe's own page of one invoice, with its receipt
NEAR = dt.timedelta(days=2)          # a signing up and its first charge are the same payment


def _when(ts) -> dt.datetime | None:
    """A time as Stripe gives it (seconds), as the times kept here (UTC, no zone)."""
    if isinstance(ts, bool) or not isinstance(ts, int) or not 0 < ts < 4_102_444_800:
        return None
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).replace(tzinfo=None)


def _paid(amount, currency) -> str:
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        return ""
    currency = currency if isinstance(currency, str) and re.fullmatch(r"[A-Za-z]{3}", currency) else ""
    return tr("{p:,} yen", p=amount) if currency.lower() == "jpy" else f"{amount:,} {currency.upper()}".strip()


def _plan_line(inv: dict) -> dict:
    """The line of an invoice that is the plan itself, not the settling of a change made mid-month."""
    lines = (inv.get("lines") or {}).get("data") if isinstance(inv.get("lines"), dict) else None
    for line in reversed(lines if isinstance(lines, list) else []):
        if not isinstance(line, dict):
            continue
        details = (line.get("parent") or {}).get("subscription_item_details") if isinstance(line.get("parent"), dict) else None
        if line.get("proration") is True or (isinstance(details, dict) and details.get("proration") is True):
            continue
        return line
    return {}


def charges(b: Billing | None, links: bool = False) -> list[dict] | None:
    """What Stripe charged this organization for the plan and was paid, newest first, as rows of
    history(). [] when it never paid by card; None when Stripe could not be asked. Asked with
    the organization's own customer id, and an invoice of any other customer is left out.
    Nothing of the answer is kept or logged (an invoice carries the payer's name and address).
    `links`: with the address of Stripe's page of the invoice (for the owner: it shows the payer)."""
    if b is None or not b.customer or not ready():
        return []
    try:
        got = call("GET", "invoices", {"customer": b.customer, "status": "paid", "limit": INVOICES}, timeout=ASK_S)
    except Failed:
        return None
    rows = []
    for inv in got.get("data") if isinstance(got.get("data"), list) else []:
        if not isinstance(inv, dict) or _id(inv.get("customer")) != b.customer:
            continue
        reason = inv.get("billing_reason")
        if not isinstance(reason, str) or not reason.startswith("subscription"):
            continue
        moved = inv.get("status_transitions")
        at = _when(moved.get("paid_at") if isinstance(moved, dict) else None) or _when(inv.get("created"))
        paid = _paid(inv.get("amount_paid"), inv.get("currency"))
        if at is None or not paid:
            continue
        line = _plan_line(inv)
        n = line.get("quantity")
        n = n if isinstance(n, int) and not isinstance(n, bool) and 0 < n <= MAX_SEATS else 0
        if reason == "subscription_create":
            what = tr("Standard plan, signed up ({seats} PCs)", seats=n) if n else tr("Standard plan, signed up")
        elif reason == "subscription_cycle":
            what = tr("Standard plan, monthly charge ({seats} PCs)", seats=n) if n else tr("Standard plan, monthly charge")
        else:
            what = tr("Standard plan, charge for a change made mid-month")
        period = line.get("period") if isinstance(line.get("period"), dict) else {}
        since, until = _when(period.get("start")), _when(period.get("end"))
        url = urllib.parse.urlsplit(inv["hosted_invoice_url"]) if links and isinstance(inv.get("hosted_invoice_url"), str) else None
        rows.append({"at": at, "paid": paid, "by": tr("Card"), "monthly": False, "what": what, "first": reason == "subscription_create",
                     "more": tr("{since} to {until}", since=_day(since), until=_day(until)) if since and until and until > since else "",
                     "link": inv["hosted_invoice_url"] if url is not None and url.scheme == "https" and url.hostname == RECEIPTS else ""})
    return rows


def history(db: Session, tenant: Tenant, links: bool = False) -> dict:
    """What this organization bought, newest first (`rows`): each going to Stripe's page that was
    paid (the plan signed up for, a pack of readings), each voucher used, and what Stripe charged
    for the plan month by month (charges(): asked now, not kept here).
    `late`: Stripe could not be asked, so the monthly charges are missing from `rows`.
    A row's `paid`: what Stripe said was paid; "" when that was not kept (bought before it was).
    `monthly`: the plan by card was signed up for, so there are charges besides this row."""
    rows = []
    for co in (db.query(Checkout).filter(Checkout.tenant_id == tenant.id, Checkout.state == "done")
               .order_by(Checkout.id.desc()).limit(HISTORY)):
        rows.append({"at": co.done_at or co.created_at, "by": tr("Card"), "monthly": co.kind == "plan", "more": "", "link": "",
                     "paid": "" if co.amount is None else _paid(co.amount, co.currency),
                     "what": tr("{n} extra AI readings", n=co.gives) if co.kind == "points"
                     else tr("Standard plan, signed up ({seats} PCs)", seats=co.quantity)})
    for v in (db.query(Voucher).filter(Voucher.tenant_id == tenant.id, Voucher.used_at.is_not(None))
              .order_by(Voucher.used_at.desc()).limit(HISTORY)):
        more = " · ".join(p for p in (
            tr("{since} to {until}", since=_day(v.starts_at), until=_day(v.ends_at)) if v.starts_at and v.ends_at else "",
            tr("{points} AI readings added", points=v.points) if v.points else "") if p)
        rows.append({"at": v.used_at, "paid": tr("No charge"), "by": tr("Voucher"), "monthly": False, "link": "",
                     "what": tr("Standard plan ({seats} PCs, {months} months)", seats=v.seats, months=v.months), "more": more})
    billed = charges(row(db, tenant.id), links)
    for c in billed or []:
        if c["first"]:
            # the signing up kept here and Stripe's first invoice are one payment: Stripe's row stays
            same = [r for r in rows if r["monthly"] and abs(r["at"] - c["at"]) < NEAR]
            if same:
                rows.remove(min(same, key=lambda r: abs(r["at"] - c["at"])))
        rows.append(c)
    rows.sort(key=lambda r: r["at"], reverse=True)
    return {"rows": [{**r, "day": _day(r["at"])} for r in rows[:HISTORY]],
            "late": billed is None}


def view(db: Session, tenant: Tenant, now: dt.datetime, amounts: bool = True) -> dict | None:
    """What Settings -> Plan shows. None: the operator neither sells the plan here nor hands out
    vouchers. `amounts` False: the amounts are left out (the other parts of the settings need only
    the state, and Stripe is not asked for a page that shows no amount).

    `card`: the plan is paid by card. `ticket`: it runs on a voucher now. `on`: either.
    `sells`: the plan can be paid for by card here. `tickets`: the vouchers whose months are not
    over, in order."""
    sells = ready()
    ahead = voucher.ahead(db, tenant.id, now)
    if not sells and not ahead and not voucher.offered(db):
        return None
    b = row(db, tenant.id)
    state = b.state if b is not None else ""
    card = _card(b)
    held = None if card else voucher.in_force(db, tenant.id, now)
    is_on = card or held is not None
    n_pcs = pcs(db, tenant.id)
    want = max(1, min(n_pcs, MAX_SEATS))          # what the plan would be paid for today
    n = b.seats if card else held.seats if held is not None else want
    pc = price(settings.stripe_price_pc) if amounts and sells else None
    monthly = bool(pc and pc["monthly"])
    if card:                    # the day the card is charged next, or the day the plan by card stops
        until = _day(b.period_end)
    else:                       # the last day the vouchers in hand reach to
        until = _day(max(v.ends_at for v in ahead)) if held is not None else ""
    return {"on": is_on, "card": card, "ticket": held is not None, "sells": sells,
            "state": state, "words": STATE_WORDS.get(state, "") if card or held is None else tr("Active with a voucher"),
            "late": card and state == "past_due",
            "seats": n, "pcs": n_pcs, "want": want,
            "until": until, "ending": bool(card and b.ending),
            "tickets": [{"seats": v.seats, "from": _day(v.starts_at), "until": _day(v.ends_at), "now": v.starts_at <= now}
                        for v in ahead],
            "was": bool(b is not None and b.customer and not is_on),
            "price": yen(pc) if monthly else "", "total": yen(pc, n) if monthly else "",
            "readings": max(settings.ai_min, settings.ai_per_pc * n), "per_pc": settings.ai_per_pc, "min": settings.ai_min,
            "points": sells_points() and is_on, "pack": settings.points_per_pack, "max_packs": MAX_PACKS,
            "pack_price": yen(price(settings.stripe_price_points)) if amounts and sells_points() else "",
            "waiting": bool(b) and db.query(Checkout).filter(
                Checkout.tenant_id == tenant.id, Checkout.state == "pending", Checkout.session_id != "",
                Checkout.created_at > now - dt.timedelta(hours=PENDING_H)).count() > 0}
