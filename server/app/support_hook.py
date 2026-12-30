"""Tells whoever answers the messages to support (app/support.py) that one has come: a card in a channel of
Microsoft Teams, through the address a workflow there gives ("Send webhook alerts to a channel").

The card names the organization and the subject, and links to where it is answered. What was
written is not on it. The address (SHEEPDOG_SUPPORT_HOOK) is a secret: whoever has it can post to
the channel. It is never logged or shown, and only the hosts Microsoft gives them out on are used.

    python -m app.support_hook        sends a card that says it is a test

The words are Japanese only, like the other tools of whoever runs the server.
"""
import json
import logging
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import settings
from .db import SessionLocal
from .models import SupportThread, Tenant
from .plain import one_line

log = logging.getLogger("sheepdog.support")

HOSTS = (".api.powerplatform.com", ".logic.azure.com")
TRIES = 3


def _host_ok(url: str) -> bool:
    try:
        p = urllib.parse.urlsplit(url)
        return p.scheme == "https" and (p.hostname or "").endswith(HOSTS) and p.port in (None, 443) and not p.username
    except ValueError:
        return False


def ready() -> bool:
    return _host_ok(settings.support_hook)


def card(title: str, lines: list[str]) -> dict:
    """The lines are plain text (TextRun): a TextBlock would read links and marks out of what
    somebody typed as a subject."""
    content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2",
               "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
               + [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": x}]} for x in lines]}
    if settings.support_desk_url.startswith("https://"):
        content["actions"] = [{"type": "Action.OpenUrl", "title": "開いて返事をする", "url": settings.support_desk_url}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": content}]}


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):        # an answer that leads elsewhere is not followed
        return None


_open = urllib.request.build_opener(_Stay).open


def post(body: dict) -> str:
    """"" when Teams took it, else a short word for what went wrong (no address in it)."""
    if not ready():
        return "no usable address in SHEEPDOG_SUPPORT_HOOK"
    req = urllib.request.Request(settings.support_hook, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "User-Agent": "sheepdog"}, method="POST")
    why = ""
    for n in range(TRIES):
        if n:
            time.sleep(2 * n)
        try:
            with _open(req, timeout=15) as resp:
                return "" if 200 <= resp.status < 300 else f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            why = f"HTTP {exc.code}"
            if exc.code != 429 and exc.code < 500:
                break                           # the address is wrong or switched off: again would be the same
        except TimeoutError:
            return "timed out"                  # it may have arrived: not sent a second time
        except (urllib.error.URLError, OSError, ValueError) as exc:
            why = type(exc).__name__
    return why


def tell(thread_id: int) -> None:
    """Runs after the page was answered (a background task). A card that cannot be sent is only
    logged: the message itself is kept, and shows where it is answered."""
    if not ready():
        return
    try:
        with SessionLocal() as db:
            t = db.get(SupportThread, thread_id)
            org = db.get(Tenant, t.tenant_id) if t is not None else None
            if org is None:
                return
            body = card("sheepdog に問い合わせが届きました" if t.last_support == 0 else "sheepdog の問い合わせに続きが届きました",
                        [f"団体: {one_line(org.name, 120)}", f"件名: {t.subject}"])
        why = post(body)
    except Exception as exc:                    # never the text of it: it could hold the address
        why = type(exc).__name__
    if why:
        log.error("support: the card for thread %s was not sent (%s)", thread_id, why)


if __name__ == "__main__":
    said = post(card("sheepdog からのテストです", ["問い合わせが届くと、このチャンネルに知らせます。"]))
    print("送りました。Teams のチャンネルを見てください。" if not said else f"送れませんでした: {said}")
    sys.exit(1 if said else 0)
