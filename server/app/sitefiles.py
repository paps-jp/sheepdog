"""The website: the pages for who is not signed in, kept apart from the program (server/site/).

    site/pages/     its templates: the home page, the terms, the manual, the head and foot of them all
    site/pages.json the pages that need nothing but their template: address, title, what they are about
    site/lang/      its sentences in Japanese and Korean (those the program has too are only in app/lang/)
    site/static/    its style sheet, pictures and films, handed out under /site/

What is there is read again when it changes, so the website can be changed at any time without a
new version of anything and without stopping the server (docs/server-ops.ja.md section 4.11).
"""
import json
import logging
import os
import threading
import time
from pathlib import Path

DIR = Path(os.environ.get("SHEEPDOG_SITE_DIR", "") or Path(__file__).resolve().parent.parent / "site")
PAGES, STATIC = DIR / "pages", DIR / "static"
LOOK_EVERY = 2.0        # seconds between two looks at the disk

log = logging.getLogger("sheepdog")
_lock = threading.Lock()
_held: dict[str, tuple] = {}        # name -> (when looked at, mtime, what it holds)


def _json(name: str, empty):
    """A file of the website, read again when it has changed. One that cannot be read leaves what was there."""
    now = time.monotonic()
    at, stamp, value = _held.get(name, (-LOOK_EVERY, None, empty))
    if now - at < LOOK_EVERY:
        return value
    with _lock:
        try:
            new = (DIR / name).stat().st_mtime_ns
            if new != stamp:
                value, stamp = json.loads((DIR / name).read_text(encoding="utf-8")), new
        except (OSError, ValueError) as exc:
            log.error("site: %s: %s", name, exc)
        _held[name] = (now, stamp, value)
    return value


def words(code: str) -> dict[str, str]:
    return _json(f"lang/{code}.json", {}) if code != "en" else {}


def pages() -> list[dict]:
    """{"path", "template", "title", "about"} each; "manual": true for the chapters of the manual, in their order;
    "updated": the day its text was last changed, shown on it and told to search engines."""
    return _json("pages.json", [])


def page(path: str) -> dict | None:
    return next((p for p in pages() if p["path"] == path), None)


def version() -> str:
    """Changes whenever a file handed out under /site/ does, so browsers never keep a stale one."""
    now = time.monotonic()
    at, _, value = _held.get("", (-LOOK_EVERY, None, "0"))
    if now - at >= LOOK_EVERY:
        try:
            value = str(int(max(f.stat().st_mtime for f in STATIC.rglob("*") if f.is_file())))
        except (OSError, ValueError):
            pass
        _held[""] = (now, None, value)
    return value
