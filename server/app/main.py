"""sheepdog console - FastAPI app (multi-tenant EDR alert console)."""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import models  # noqa: F401  (register tables for create_all)
from .config import settings
from .db import engine, init_schema
from .deps import RedirectException
from . import billing, i18n, sitefiles
from .routes import api, apps, auth, autoruns, console, lookup, members, pay, pcview, received, setup, site, start, support, vault


log = logging.getLogger("sheepdog")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # every gunicorn worker runs this; init_schema lets one of them at a time touch the schema
    added = init_schema(engine)
    if added:
        log.warning("schema: added columns %s", ", ".join(added))
    yield


app = FastAPI(
    title="sheepdog console",
    lifespan=lifespan,
    docs_url=None, redoc_url=None, openapi_url=None,  # no public API schema
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie=settings.session_cookie,
    https_only=settings.secure_cookies,  # Secure; HttpOnly is always set by SessionMiddleware
    same_site="lax",
    max_age=60 * 60 * settings.session_hours,
)
app.add_middleware(i18n.LangMiddleware)
if settings.allowed_hosts != "*":
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[h.strip() for h in settings.allowed_hosts.split(",") if h.strip()],
    )


class ZipOpenMiddleware:
    """Sends the open pages and our style sheets and scripts compressed: they are what a visitor on a slow
    line waits for. Never a page of who is signed in, nor a form: how long a compressed answer is can give
    away a secret in it (BREACH). Pictures and films are compressed already."""

    def __init__(self, app):
        self.app, self.zipped = app, GZipMiddleware(app, minimum_size=1000)

    async def __call__(self, scope, receive, send):
        return await (self.zipped if self.may(scope) else self.app)(scope, receive, send)

    @staticmethod
    def may(scope) -> bool:
        if scope["type"] != "http" or scope["method"] != "GET":
            return False
        path = scope["path"]
        if path.startswith(("/static/", "/site/")):
            return path.endswith((".css", ".js", ".svg"))
        if any(k == b"cookie" and settings.session_cookie.encode() in v for k, v in scope["headers"]):
            return False
        return path == "/sitemap.xml" or (path != "/signup" and path in i18n.open_pages())


app.add_middleware(ZipOpenMiddleware)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/invite/"):
        resp.headers["Cache-Control"] = "no-store"   # the address itself is the secret
    # A page (an organization's notices, its PCs, a setup link) is not kept by the browser or
    # anything between: the next person at a shared PC must not find it under "back".
    if resp.headers.get("content-type", "").startswith("text/html") and "cache-control" not in resp.headers:
        resp.headers["Cache-Control"] = "no-store"
    # No script anywhere but our own files, no frame, no plugin; a form posts only to this
    # server and no <base> can move the relative addresses elsewhere.
    pay_hosts = "".join(" https://" + h for h in billing.HOSTS) if billing.ready() else ""
    # Where the plan is sold, a form of ours answers with a redirect to Stripe's page (a browser
    # holds the redirect of a form to form-action too), so those two hosts are named.
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; "
                                               "base-uri 'none'; form-action 'self'" + pay_hosts + "; frame-ancestors 'none'")
    if settings.is_prod:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.exception_handler(RedirectException)
async def _redirect_handler(request: Request, exc: RedirectException):
    return RedirectResponse(exc.location, status_code=303)


@app.get("/healthz", include_in_schema=False)
def healthz():
    """For the container health check and outside monitoring: the app answers and reaches its
    database. Says nothing else on purpose (it is reachable without logging in)."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        log.error("healthz: database check failed: %s", type(exc).__name__)
        return JSONResponse({"ok": False}, status_code=503, headers={"Cache-Control": "no-store"})
    return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})


app.include_router(auth.router)
app.include_router(console.router)
app.include_router(lookup.router)
app.include_router(received.router)
app.include_router(vault.router)
app.include_router(autoruns.router)
app.include_router(apps.router)
app.include_router(pcview.router)
app.include_router(members.router)
app.include_router(pay.router)
app.include_router(support.router)
app.include_router(setup.router)
app.include_router(start.router)
app.include_router(site.router)
app.include_router(api.router)

_static = Path(__file__).parent / "static"
_static.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(_static)), name="static")
app.mount("/site", StaticFiles(directory=str(sitefiles.STATIC), check_dir=False), name="site")
app.include_router(site.pages)      # last: it takes every address that is left
