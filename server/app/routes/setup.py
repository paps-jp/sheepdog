"""The page a personal setup link opens, and the installer it hands out. No sign-in:
the token in the address is the credential (one PC, a few days; see setup_link.py)."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from .. import installer, setup_link
from ..db import get_db
from ..models import Tenant, User
from ..ratelimit import allow
from ..templating import render

router = APIRouter()
_HEADERS = {"Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
            "X-Robots-Tag": "noindex, nofollow"}


def _look(request: Request, db: Session, raw: str):
    """(row or None, state). Too many tries from one address are answered like a bad link."""
    ip = request.client.host if request.client else "?"
    if not allow(f"setup:{ip}", 60, 300):
        return None, "busy"
    tok = setup_link.find(db, raw)
    return (tok, setup_link.state(tok)) if tok else (None, "unknown")


@router.get("/setup/{raw}")
def setup_page(raw: str, request: Request, db: Session = Depends(get_db)):
    tok, st = _look(request, db, raw)
    inst = installer.current()
    ctx = {"state": st, "token": raw, "installer": inst}
    if tok:
        sender = db.get(User, tok.created_by)
        ctx.update(tenant=db.get(Tenant, tok.tenant_id), invitee=tok.invitee_name,
                   sender=setup_link.sender_name(sender) if sender else "")
    resp = render(request, "setup_link.html", **ctx)
    resp.status_code = 200 if st in ("open", "used") else 429 if st == "busy" else 404
    resp.headers.update(_HEADERS)
    return resp


@router.get("/setup/{raw}/installer")
def setup_installer(raw: str, request: Request, db: Session = Depends(get_db)):
    tok, st = _look(request, db, raw)
    inst = installer.current()
    if st != "open" or not inst:
        # the page says why, in words. Only what a token can be made of goes into the address.
        if not raw.isascii() or not raw.isalnum() or len(raw) > 128:
            return Response(status_code=404, headers=_HEADERS)
        return Response(status_code=303, headers={"Location": f"/setup/{raw}", **_HEADERS})
    if inst.one_file:
        # the signed exe as it is; the person's code travels in the file's name only
        return FileResponse(inst.path, media_type=inst.media_type, filename=inst.personal_name(raw),
                            headers=_HEADERS)
    data = setup_link.build_zip(inst, raw)
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{inst.name}"', **_HEADERS})
