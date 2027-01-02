"""What search engines ask for: which pages there are for everybody. Everything else needs a login
or a secret address, and says noindex itself (templates/_site_meta.html, X-Robots-Tag)."""
import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response

from .. import billing, i18n, mailer, sitefiles
from ..config import settings
from ..templating import templates

router = APIRouter()


@router.get("/robots.txt")
def robots():
    lines = ["User-agent: *", "Disallow: /api/"]
    if settings.public_url:
        lines += ["", f"Sitemap: {settings.public_url}/sitemap.xml"]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.get("/{name}.txt", include_in_schema=False)
def indexnow_key(name: str):
    """The IndexNow key, served at the site root so search engines can verify it (indexnow.org).
    robots.txt is matched before this by the route above it; every other name is 404 unless it is the key."""
    if settings.indexnow_key and name == settings.indexnow_key:
        return PlainTextResponse(settings.indexnow_key + "\n")
    raise HTTPException(404)


@router.get("/sitemap.xml")
def sitemap():
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    if settings.public_url:
        for page in i18n.open_pages():
            at = {c: settings.public_url + i18n.address(page, c) for c in i18n.NAMES}
            others = "".join(f'<xhtml:link rel="alternate" hreflang="{c}" href="{u}"/>'
                             for c, u in (*at.items(), ("x-default", at[i18n.DEFAULT])))
            changed = (sitefiles.page(page) or {}).get("updated")
            when = f"<lastmod>{changed}</lastmod>" if changed else ""
            out += [f"<url><loc>{u}</loc>{when}{others}</url>" for u in at.values()]
        out.append(f"<url><loc>{settings.public_url}/legal</loc></url>")
    return Response("\n".join(out + ["</urlset>", ""]), media_type="application/xml")


pages = APIRouter()     # included last (main.py): any other address is looked for among the pages of the website


@pages.get("/{path:path}", include_in_schema=False)
def page(path: str, request: Request):
    """A page that the website adds by itself (site/pages.json). Like the home page it sets no cookie."""
    p = sitefiles.page("/" + path)
    if not p:
        plain = path.strip("/")
        if path.endswith("/") and re.fullmatch(r"[\w./-]+", plain):
            return RedirectResponse("/" + plain, 307)       # an address typed with a stroke at its end
        raise HTTPException(404)
    sells = billing.ready()
    return templates.TemplateResponse(request, p["template"], {
        "here": p["path"], "page": p, "title": i18n.tr(p["title"]), "about": i18n.tr(p["about"]), "sells": sells,
        "mail": mailer.configured(), "support": settings.support_chat,
        "price": billing.yen(billing.price(settings.stripe_price_pc)) if sells else "",
        "pack_price": billing.yen(billing.price(settings.stripe_price_points)) if sells and billing.sells_points() else "",
        "pack": settings.points_per_pack, "per_pc": settings.ai_per_pc, "at_least": settings.ai_min})
