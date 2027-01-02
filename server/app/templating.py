"""Jinja2 templates + render helper injecting csrf token and flash messages."""
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from . import i18n, plain, purpose, sitefiles
from .config import settings
from .deps import address
from .security import new_csrf

TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=[str(TEMPLATES_DIR), str(sitefiles.PAGES)])       # the website's own are apart
templates.env.filters["when"] = plain.when          # {{ t|when(now) }}
templates.env.filters["pc_time"] = plain.pc_time    # {{ "2026-12-31T01:02:03Z"|pc_time|when(now) }}
templates.env.filters["full_time"] = plain.full_time
templates.env.filters["exact_time"] = plain.exact_time
templates.env.filters["stored"] = i18n.stored       # a note the server wrote by itself, as stored
_STATIC = Path(__file__).parent / "static"


def _static_version() -> str:
    """Changes whenever a static file does, so browsers never keep a stale stylesheet."""
    try:
        return str(int(max(f.stat().st_mtime for f in _STATIC.iterdir() if f.is_file())))
    except (OSError, ValueError):
        return "0"


def site() -> dict[str, str]:
    """The addresses that the pages for everybody name (config.py); "" = not to be spoken of."""
    return {"public": settings.public_url, "source": settings.source_url, "download": settings.download_url}


templates.env.globals.update(
    site=site,
    static_v=_static_version(), site_v=sitefiles.version, site_pages=sitefiles.pages,
    pc_label=plain.pc_label, pc_person=plain.pc_person,
    SENSOR_WORDS=plain.SENSOR_WORDS, SENSOR_DETAIL=plain.SENSOR_DETAIL, ROLE_WORDS=plain.ROLE_WORDS,
    PURPOSES=purpose.NAMES,
    # what a page says is written in English; these say it in the reader's language (app/i18n.py)
    _=i18n.tr, _h=i18n.tr_h, sp=i18n.gap, lang=i18n.lang, LANG_NAMES=i18n.NAMES, FIRST_LANG=i18n.FIRST,
    js_words=i18n.js_words,
)


def get_csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = new_csrf()
        request.session["csrf"] = tok
    return tok


def flash(request: Request, msg: str, level: str = "info") -> None:
    fl = request.session.get("_flash", [])
    fl.append({"msg": msg, "level": level})
    request.session["_flash"] = fl  # reassign so SessionMiddleware persists it


def render(request: Request, name: str, **ctx):
    flashes = request.session.pop("_flash", [])
    ctx.setdefault("user", None)
    ctx.setdefault("here", request.url.path)        # where the language menu comes back to
    if ctx["user"] is not None:
        # a browser that opened by itself and may only look (app/keep.py): said on every page, and the
        # page it is on is where the password brings it back to
        ctx["looking"] = getattr(request.state, "looking", False)
        if ctx["looking"] and request.method == "GET":
            request.session["at"] = address(request)
        ctx["keep_ask"] = bool(request.session.pop("keep_ask", None))       # once, after logging in
    return templates.TemplateResponse(
        request, name,
        {"csrf": get_csrf(request), "flashes": flashes, **ctx},
    )
