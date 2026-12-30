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


@router.get("/sitemap.xml")
def sitemap():
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    if settings.public_url:
        for page in i18n.open_pages():
            at = settings.public_url + page
            others = "".join(f'<xhtml:link rel="alternate" hreflang="{c}" href="{at}?lang={c}"/>' for c in i18n.NAMES)
            others += f'<xhtml:link rel="alternate" hreflang="x-default" href="{at}"/>'
            out += [f"<url><loc>{u}</loc>{others}</url>" for u in (at, *(f"{at}?lang={c}" for c in i18n.NAMES))]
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
