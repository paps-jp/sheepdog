"""Settings: the contact, who gets the notifications, who can use this console (members).

Roles live inside one tenant. Every lookup of a user or an invite carries the
logged-in user's tenant_id, so a member of one tenant can never read, invite
into, or change another tenant (tools/smoke_test.py pins this).

- owner / admin (_can_manage): contact, notification addresses.
- owner only: inviting people, changing roles, switching members off and on.
  The owner role itself is not handed out or taken away here.
"""
import datetime as dt

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ..i18n import tr
from .. import ai, billing, keep, mailer, netpolicy, reset, support
from ..config import settings
from ..db import get_db
from ..deps import current_user
from ..models import Alert, Invite, NetAllow, Tenant, User, utcnow
from ..notify import EMAIL_RE, MAX_RECIPIENTS, parse_emails, recipients
from ..ratelimit import allow
from ..security import new_secret, sha256_hex
from ..templating import flash
from .console import _clean, _guard, _page
from .pcview import ask_lists

NOTICE_MAX = 120     # characters: the agent keeps it in 400 bytes (UTF-8)

router = APIRouter()

GRANTABLE = ("admin", "viewer")   # what an invite or a role change may give


def _owner_guard(request: Request, user: User, csrf: str):
    if (r := _guard(request, user, csrf, "/settings?s=people")):
        return r
    if user.role != "owner":
        flash(request, tr("Only the main administrator can change who can use this page."), "error")
        return RedirectResponse("/settings?s=people", 303)
    return None


def _member(db: Session, user: User, uid: int) -> User | None:
    return db.query(User).filter(User.id == uid, User.tenant_id == user.tenant_id).first()


# The parts of the page, in the order of its list on the left: one is shown at a time.
SECTIONS = ("notify", "staff", "update", "net", "people", "me", "about")


def _newest(db: Session, tid: int) -> dict | None:
    """The newest record that arrived, as support would see it (what somebody is asked to allow is shown first)."""
    a = db.query(Alert).filter(Alert.tenant_id == tid).order_by(Alert.id.desc()).first()
    return support.content(db, a) if a else None


@router.get("/settings")
def settings_page(request: Request, s: str = "", t: str = "", back: str = "", db: Session = Depends(get_db),
                  user: User = Depends(current_user)):
    tenant = db.get(Tenant, user.tenant_id)
    # 「料金プラン」 is a part only where the operator sells the plan or hands out vouchers (plan is None otherwise)
    if billing.ready() and s == "plan" and back == "1" and allow(f"pay-back:{tenant.id}", 6, 60):
        billing.refresh(db, tenant)           # back from Stripe's page: its message may still be on the way
        db.refresh(tenant)
    members = db.query(User).filter(User.tenant_id == user.tenant_id).order_by(User.id).all()
    invites = (db.query(Invite)
               .filter(Invite.tenant_id == user.tenant_id, Invite.accepted_at.is_(None),
                       Invite.revoked == 0, Invite.expires_at > utcnow())
               .order_by(Invite.id).all())
    offered = ai.offered(db, user.tenant_id)  # 「AI による分析」 is a part only for who may use it
    plan = billing.view(db, tenant, utcnow(), amounts=s == "plan")
    # 「料金プラン」 has its own tabs (?t=): the plan, buying readings, a voucher, what was bought
    tab = t if plan and (t in ("ticket", "hist") or (t == "points" and plan["points"])) else ""
    net = None
    if s == "net":              # 「ネットワークの機器」 (app/netpolicy.py)
        pcs = netpolicy.pcs(db, tenant.id)
        names = {a.id: a for a in pcs}
        net = {"effect": netpolicy.effect(db, tenant, [a for a in pcs if not a.net_policy]),
               "own": [(a, netpolicy.name_of(a.net_policy) or tr("The person at the PC decides")) for a in pcs if a.net_policy],
               "old": sum(1 for a in pcs if not netpolicy.can(a)), "min": ".".join(str(n) for n in netpolicy.MIN_VERSION),
               "allowed": [(r, names.get(r.agent_id)) for r in db.query(NetAllow).filter(NetAllow.tenant_id == tenant.id).order_by(NetAllow.id)
                           if r.agent_id is None or r.agent_id in names]}
    return _page(request, db, user, "settings.html", net=net, net_name=netpolicy.name_of(tenant.net_policy or ""),
                 sec=s if s in SECTIONS or (s == "ai" and offered) or (s == "plan" and plan) or (s == "share" and settings.support_chat) or (s == "reset" and reset.offered(tenant.id)) else SECTIONS[0],
                 newest=_newest(db, tenant.id) if s == "share" and settings.support_chat else None,
                 reset_offered=reset.offered(tenant.id), reset_n=reset.counts(db, tenant.id) if s == "reset" and reset.offered(tenant.id) else None,
                 plan=plan, plan_back=back == "1", plan_tab=tab,
                 plan_hist=billing.history(db, tenant, links=user.role == "owner" and not request.state.looking) if s == "plan" and tab == "hist" else None, ai_offered=offered, ai_left=ai.left(db, tenant, utcnow()) if offered else None,
                 ai_per_pc=settings.ai_per_pc, ai_min=settings.ai_min,
                 tenant=tenant, members=members, invites=invites,
                 mail_to=recipients(db, tenant), mail_custom=bool(parse_emails(tenant.notify_email)[0]),
                 keep_days=keep.DAYS if keep.offered(db, user) else 0, keep_rows=[(r, keep.name(r)) for r in keep.rows(db, user)] if s == "me" else [],
                 keep_here=keep.row_of(request, db) if s == "me" else None,
                 mail_ready=mailer.configured(), window_min=settings.notify_window_min,
                 invite_days=max(1, settings.invite_ttl_hours // 24), max_recipients=MAX_RECIPIENTS)


@router.post("/settings/contact")
def set_contact(
    request: Request, name: str = Form(""), phone: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Who staff should call. Shown on every endpoint of this tenant."""
    if (r := _guard(request, user, csrf, "/settings?s=staff")):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    tenant.contact_name = _clean(name, 80)
    tenant.contact_phone = _clean(phone, 40)
    db.commit()
    flash(request, tr("The administrator's contact was saved. It reaches each PC within a few minutes."), "info")
    return RedirectResponse("/settings?s=staff", 303)


@router.post("/settings/use")
def set_use(
    request: Request, use: str = Form("org"), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Used by an organisation, or by one person for their own PCs (Tenant.solo)."""
    if (r := _guard(request, user, csrf, "/settings?s=staff")):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    tenant.solo = 1 if use == "solo" else 0
    if not tenant.solo:
        keep.forget_all(db, tenant.id)      # a browser opens by itself only for one person's own account
    db.commit()
    flash(request, tr("Saved. The wording on each PC's page changes within a few minutes."), "info")
    return RedirectResponse("/settings?s=staff", 303)


@router.post("/settings/keep")
def keep_this(request: Request, csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    """From now on this browser opens the console by itself, to look at (app/keep.py)."""
    back = "/settings?s=me"
    if (r := _guard(request, user, csrf, back, manage=False)):
        return r
    if not keep.offered(db, user):
        flash(request, tr("This is only for an account that one person uses alone."), "error")
        return RedirectResponse(back, 303)
    flash(request, tr("From now on, the admin page opens automatically on this browser."), "info")
    return keep.turn_on(request, db, user, RedirectResponse(back, 303))


@router.post("/settings/keep/{row_id}/off")
def keep_no_more(row_id: int, request: Request, csrf: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    back = "/settings?s=me"
    if (r := _guard(request, user, csrf, back, manage=False)):
        return r
    if keep.turn_off(db, user, row_id):
        flash(request, tr("The admin page no longer opens automatically on that browser."), "info")
    return RedirectResponse(back, 303)


@router.post("/settings/notice")
def set_notice(
    request: Request, text: str = Form(""), clear: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """A short message to everyone at a PC of this organisation. Empty (or "clear") takes it down."""
    if (r := _guard(request, user, csrf, "/settings?s=staff")):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    new = "" if clear == "1" else _clean(" ".join(text.split()), NOTICE_MAX)   # one line: line breaks become spaces
    if new != (tenant.notice or ""):
        tenant.notice = new
        tenant.notice_at = utcnow() if new else None
        db.commit()
    flash(request, tr("The notice was saved. It appears on each PC's page within a few minutes.") if new
          else tr("The notice was removed. It disappears from each PC's page within a few minutes."), "info")
    return RedirectResponse("/settings?s=staff", 303)


@router.post("/settings/ai")
def set_ai(
    request: Request, use: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Whether the organization lets an AI outside this server read its notices (app/ai.py)."""
    if (r := _guard(request, user, csrf, "/settings?s=ai")):
        return r
    if not ai.offered(db, user.tenant_id):
        flash(request, tr("AI analysis is not available to this organization yet."), "error")
        return RedirectResponse("/settings", 303)
    tenant = db.get(Tenant, user.tenant_id)
    tenant.ai_on = 1 if use == "1" else 0
    db.commit()
    flash(request, tr("AI analysis is now on. The AI reads the notices that arrive from now on.") if tenant.ai_on
          else tr("AI analysis is now off. From now on, the contents of notices are not sent to the AI."), "info")
    return RedirectResponse("/settings?s=ai", 303)


@router.post("/settings/share")
def set_share(
    request: Request, use: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Whether sheepdog support may read what the PCs reported (app/support.py, open_alerts())."""
    if (r := _guard(request, user, csrf, "/settings?s=share")):
        return r
    if not settings.support_chat or use not in ("0", "1"):
        return RedirectResponse("/settings", 303)
    support.share(db, db.get(Tenant, user.tenant_id), use == "1")
    flash(request, tr("Thank you. sheepdog support can now look at the records of suspicious activity.") if use == "1"
          else tr("You stopped helping. sheepdog support can no longer look at the records."), "info")
    return RedirectResponse("/settings?s=share", 303)


@router.post("/settings/net")
def set_net(
    request: Request, rule: str = Form(""), release: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """What every PC does about a device nobody has vouched for (app/netpolicy.py)."""
    back = "/settings?s=net"
    if (r := _guard(request, user, csrf, back)):
        return r
    if rule != "" and rule not in netpolicy.RULES:
        flash(request, tr("Choose one of the settings."), "error")
        return RedirectResponse(back, 303)
    tenant = db.get(Tenant, user.tenant_id)
    tenant.net_policy = rule
    tenant.net_release = 1 if release == "1" else 0
    db.commit()
    flash(request, tr("Saved. It reaches each PC within a few minutes."), "info")
    return RedirectResponse(back, 303)


@router.post("/settings/net/unallow")
def unallow_net(
    request: Request, row: int = Form(0), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    back = "/settings?s=net"
    if (r := _guard(request, user, csrf, back)):
        return r
    one = db.query(NetAllow).filter(NetAllow.id == row, NetAllow.tenant_id == user.tenant_id).first() if row else None
    if one:
        db.delete(one)
        db.commit()
    flash(request, tr("The device is no longer allowed. The setting for unknown devices applies to it again.") if one
          else tr("That item is no longer in the list."), "info")
    return RedirectResponse(back, 303)


@router.post("/settings/net/ask")
def ask_net(
    request: Request, csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Get the lists the numbers beside the choices are counted from."""
    back = "/settings?s=net"
    if (r := _guard(request, user, csrf, back)):
        return r
    if not allow(f"net-ask:{user.tenant_id}", 20, 3600):
        flash(request, tr("Many requests were sent in a short while. Wait a little and try again."), "error")
        return RedirectResponse(back, 303)
    n = ask_lists(db, user)
    db.commit()
    flash(request, tr("Asked {n} PCs for their lists. Open this page again in a minute or two.", n=n) if n
          else tr("No PC can be asked right now. PCs that are on and have the new version of sheepdog are asked."), "info" if n else "error")
    return RedirectResponse(back, 303)


@router.post("/settings/reset")
def reset_records(
    request: Request, what: list[str] = Form([]), sure: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """「テスト用のリセット」: delete the chosen records of the organization (app/reset.py)."""
    back = "/settings?s=reset"
    if (r := _guard(request, user, csrf, back)):
        return r
    if not reset.offered(user.tenant_id):
        flash(request, tr("This is not available to this organization."), "error")
        return RedirectResponse("/settings", 303)
    parts = [p for p in reset.PARTS if p in what]
    if not parts:
        flash(request, tr("Choose what to delete."), "error")
        return RedirectResponse(back, 303)
    if sure != "1":
        flash(request, tr("Tick “Deleting cannot be undone” to go on."), "error")
        return RedirectResponse(back, 303)
    done = reset.run(db, user.tenant_id, parts, user.id)
    db.commit()
    said = {"alerts": tr("{n} notices", n=done.get("alerts", 0)),
            "quiet": tr("{n} “treat as no problem from now on” settings", n=done.get("quiet", 0)),
            "known": tr("{n} earlier judgements", n=done.get("known", 0))}
    flash(request, tr("Deleted: {what}.", what=tr(", ").join(said[p] for p in parts)), "info")
    return RedirectResponse(back, 303)


@router.post("/settings/update")
def set_auto_update(
    request: Request, auto: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Whether this organization's PCs take new versions and new rules by themselves."""
    if (r := _guard(request, user, csrf, "/settings?s=update")):
        return r
    tenant = db.get(Tenant, user.tenant_id)
    tenant.auto_update = 1 if auto == "1" else 0
    db.commit()
    flash(request, tr("Each PC now updates automatically.") if tenant.auto_update
          else tr("Automatic updates are now off. Get new versions from the “PCs” page and install them one PC at a time."), "info")
    return RedirectResponse("/settings?s=update", 303)


@router.post("/settings/notify")
def set_notify(
    request: Request, emails: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Where mail about important alerts goes. Empty = the owner."""
    if (r := _guard(request, user, csrf, "/settings?s=notify")):
        return r
    good, bad = parse_emails(emails[:2000])
    if bad:
        flash(request, tr("Some entries are not in the form of an email address: {list}", list=tr(", ").join(_clean(b, 60) for b in bad[:3])), "error")
        return RedirectResponse("/settings?s=notify", 303)
    if len(good) > MAX_RECIPIENTS:
        flash(request, tr("Up to {maxrecipients} can be registered.", maxrecipients=MAX_RECIPIENTS), "error")
        return RedirectResponse("/settings?s=notify", 303)
    value = ", ".join(good)
    if len(value) > 500:
        flash(request, tr("The email addresses are too long."), "error")
        return RedirectResponse("/settings?s=notify", 303)
    tenant = db.get(Tenant, user.tenant_id)
    tenant.notify_email = value
    db.commit()
    flash(request, tr("The recipients were saved.") if good
          else tr("The recipients were cleared. Email goes to the main administrator."), "info")
    return RedirectResponse("/settings?s=notify", 303)


@router.post("/settings/me")
def set_my_name(
    request: Request, name: str = Form(""), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    if (r := _guard(request, user, csrf, "/settings?s=me", manage=False)):
        return r
    user.name = _clean(name, 80)
    db.commit()
    flash(request, tr("The name was saved."), "info")
    return RedirectResponse("/settings?s=me", 303)


@router.post("/settings/members/invite")
def invite_member(
    request: Request, email: str = Form(""), role: str = Form("viewer"), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    if (r := _owner_guard(request, user, csrf)):
        return r
    email = email.strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 255 or role not in GRANTABLE:
        flash(request, tr("Enter a valid email address and a role."), "error")
        return RedirectResponse("/settings?s=people", 303)
    if not allow(f"invite:{user.tenant_id}", 20, 3600):
        flash(request, tr("Too many invitations. Wait a while."), "error")
        return RedirectResponse("/settings?s=people", 303)
    # one account per address across the whole service: say the same thing whether
    # the address belongs to this tenant or to another one
    if db.query(User).filter(User.email == email).first():
        flash(request, tr("This email address is already registered with sheepdog."), "error")
        return RedirectResponse("/settings?s=people", 303)
    for old in db.query(Invite).filter(Invite.tenant_id == user.tenant_id, Invite.email == email,
                                       Invite.accepted_at.is_(None), Invite.revoked == 0):
        old.revoked = 1   # a new link replaces the earlier one
    raw = new_secret()
    db.add(Invite(tenant_id=user.tenant_id, email=email, role=role, token_hash=sha256_hex(raw),
                  created_by=user.id, expires_at=utcnow() + dt.timedelta(hours=settings.invite_ttl_hours)))
    db.commit()
    base = settings.public_url or str(request.base_url).rstrip("/")
    # shown once to the owner, who passes it on; the server does not mail strangers
    flash(request, f"{base}/invite/{raw}", "link")
    return RedirectResponse("/settings?s=people", 303)


@router.post("/settings/invites/{invite_id}/revoke")
def revoke_invite(
    invite_id: int, request: Request, csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    if (r := _owner_guard(request, user, csrf)):
        return r
    inv = db.query(Invite).filter(Invite.id == invite_id, Invite.tenant_id == user.tenant_id).first()
    if inv and not inv.accepted_at:
        inv.revoked = 1
        db.commit()
        flash(request, tr("The invitation was revoked."), "info")
    return RedirectResponse("/settings?s=people", 303)


@router.post("/settings/members/{uid}/role")
def set_role(
    uid: int, request: Request, role: str = Form(...), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    if (r := _owner_guard(request, user, csrf)):
        return r
    target = _member(db, user, uid)
    if not target:
        flash(request, tr("That person was not found."), "error")
    elif target.role == "owner" or role not in GRANTABLE:
        flash(request, tr("The main administrator's role cannot be changed on this page.") if target.role == "owner"
              else tr("The role is not valid."), "error")
    else:
        target.role = role
        db.commit()
        flash(request, tr("The role was changed."), "info")
    return RedirectResponse("/settings?s=people", 303)


@router.post("/settings/members/{uid}/access")
def set_access(
    uid: int, request: Request, state: str = Form(...), csrf: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    """Switch a member off (cannot log in; signed out at once) or back on."""
    if (r := _owner_guard(request, user, csrf)):
        return r
    target = _member(db, user, uid)
    if not target:
        flash(request, tr("That person was not found."), "error")
    elif target.role == "owner" or state not in ("off", "on"):
        flash(request, tr("The main administrator cannot be stopped from using this page.") if target.role == "owner"
              else tr("The request is not valid."), "error")
    else:
        target.disabled = 1 if state == "off" else 0
        db.commit()
        flash(request, tr("They can no longer use this page.") if state == "off"
              else tr("They can use this page again."), "info")
    return RedirectResponse("/settings?s=people", 303)
