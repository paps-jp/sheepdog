"""The console in English, Japanese and Korean.

What the console says is written in English, in the code and in the templates. Japanese and
Korean are tables keyed by the English sentence (app/lang/ja.json, app/lang/ko.json); a
sentence that a table does not have is shown in English.

    Python      tr("Asked {pc} to stop it.", pc=label)      a sentence, said now
                N("Stopped")                                 a word in a table made at import
                                                             (said later: Words, or tr() where used)
    templates   {{ _("Notices") }}                           escaped like any other value
                {{ _h("<b>Not yet.</b> {n} left", n=n) }}    the sentence carries markup; what is
                                                             put into it is escaped

The language of a request: the cookie the language menu sets, else what the browser asks
for, else English (LangMiddleware). Work that is not a page somebody is looking at (mail, an
AI reading) says its language itself: `with use_lang(of_tenant(db, tenant_id)): ...`.

Words the database already holds in Japanese (the note of a notice the server closed by
itself) stay as they are stored and are said in the reader's language by stored().

The rules' sentences are data written in Japanese (rule_texts.json); their English and
Korean are in app/lang/rule_said.json (made from ui/lang.js, the same sentences the PC's
page shows) and app/lang/rule_do.json. (Those of extra.json bring theirs: plain.py.)
"""
import contextlib
import contextvars
import json
import re
from pathlib import Path

from markupsafe import Markup

from . import sitefiles

LANGS = ("en", "ja", "ko")
NAMES = {"en": "English", "ja": "日本語", "ko": "한국어"}
COOKIE = "sheepdog_lang"
DEFAULT = "en"
# a tenant that has never chosen: the organizations registered before there was a choice
STORED_DEFAULT = "ja"

_DIR = Path(__file__).parent / "lang"


def _load(name: str) -> dict:
    with open(_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)


WORDS: dict[str, dict[str, str]] = {"ja": _load("ja.json"), "ko": _load("ko.json")}
RULE_SAID: dict[str, dict[str, str]] = _load("rule_said.json")
RULE_DO: dict[str, dict[str, str]] = _load("rule_do.json")

_cur: contextvars.ContextVar[str] = contextvars.ContextVar("sheepdog_lang", default=DEFAULT)

# "Open ##the verb" and "Open ##the state": two sentences that are the same in English and
# not in another language. What follows " ##" is never shown.
_CTX = " ##"


def lang() -> str:
    return _cur.get()


def set_lang(code: str):
    return _cur.set(code if code in LANGS else DEFAULT)


@contextlib.contextmanager
def use_lang(code: str):
    token = set_lang(code)
    try:
        yield
    finally:
        _cur.reset(token)


def known(code: str | None) -> str:
    """`code` if it is one of ours, else ""."""
    code = (code or "").strip().lower()
    return code if code in LANGS else ""


def from_accept(header: str | None) -> str:
    """The first language of an Accept-Language header that we speak, else ""."""
    best, best_q = "", 0.0
    for part in (header or "").split(",")[:20]:
        tag, _, params = part.strip().partition(";")
        code = known(tag.split("-")[0])
        if not code:
            continue
        q = 1.0
        m = re.match(r"\s*q=([0-9.]+)", params)
        if m:
            try:
                q = float(m.group(1))
            except ValueError:
                q = 0.0
        if q > best_q:
            best, best_q = code, q
    return best


def of_request(cookie: str | None, accept: str | None, open_page: bool = False) -> str:
    """A search engine names no language at all: a page for everybody (open_pages) is then in FIRST."""
    return known(cookie) or from_accept(accept) or (FIRST if open_page and not accept else DEFAULT)


def of_tenant(db, tenant_id: int) -> str:
    """The language of what is sent to an organization with nobody looking at a page: the
    one its main administrator uses."""
    from .models import User
    row = (db.query(User.lang).filter(User.tenant_id == tenant_id, User.role == "owner", User.disabled == 0)
           .order_by(User.id).first())
    return known(row[0] if row else "") or STORED_DEFAULT


def _in(code: str, text: str) -> str:
    said = WORDS[code].get(text) if code != "en" else None
    if said is None and code != "en":
        said = sitefiles.words(code).get(text)      # a sentence of the website only
    if said is None:
        cut = text.find(_CTX)
        said = text[:cut] if cut >= 0 else text
    return said


def tr(text: str, /, **kw) -> str:
    """`text` (English) in the language of this request."""
    said = _in(_cur.get(), text)
    return said.format(**kw) if kw else said


def tr_h(text: str, /, **kw) -> Markup:
    """A sentence that carries markup of ours. What is put into it is escaped."""
    said = Markup(_in(_cur.get(), text))
    return said.format(**kw) if kw else said


def N(text: str) -> str:
    """Marks a sentence in a table made at import, before anybody's language is known."""
    return text


def _deep(v):
    if isinstance(v, str):
        return tr(v)
    if isinstance(v, tuple):
        return tuple(_deep(x) for x in v)
    if isinstance(v, list):
        return [_deep(x) for x in v]
    if isinstance(v, dict):
        return {k: _deep(x) for k, x in v.items()}
    return v


class Words(dict):
    """A table of words written in English at import, read in the reader's language."""
    __slots__ = ()

    def __getitem__(self, key):
        return _deep(dict.__getitem__(self, key))

    def get(self, key, default=None):
        return _deep(dict.__getitem__(self, key)) if key in self else default

    def values(self):
        return [_deep(v) for v in dict.values(self)]

    def items(self):
        return [(k, _deep(v)) for k, v in dict.items(self)]


def gap() -> str:
    """What stands between two sentences: nothing in Japanese, a space elsewhere."""
    return "" if _cur.get() == "ja" else " "


def sentences(*parts: str) -> str:
    """Sentences one after another, with gap() between them."""
    return gap().join(p for p in parts if p)


# ---- words the database holds in Japanese ----

# Notes the server writes into a record by itself. They are stored in Japanese (the records made
# before the pages had languages hold them so) and said in the reader's language when shown.
STORED_NOTES = {
    "まとめて対応済みにしました": N("Marked all as handled"),
    "パソコンの画面から、まとめて対応済みにしました": N("Marked all as handled from the PC's own page"),
    "前に「問題ない操作」とした動きと同じ形です": N("Same shape as activity marked “an ordinary operation” before"),
    "前に担当者が「問題ない操作」とした動きと同じ形です": N("Same shape as activity an administrator marked “an ordinary operation” before"),
    "前に AI が「問題なし」と見た動きと同じ形です": N("Same shape as activity the AI assessed as no problem before"),
    "sheepdog DB にある、問題のない動きの形です": N("A shape of harmless activity in the sheepdog DB"),
    "これまで AI が続けて「問題なし」と見た動きと同じ種類です": N("Same kind of activity the AI has repeatedly assessed as no problem"),
    "開発・制作に使うパソコンで、開発アプリから始まった動きです": N("Started by a development app, on a PC used for development"),
    "システム管理に使うパソコンで、同じ種類の動きを 1 日以内に確かめています":
        N("The same kind of activity was checked within the last day, on a PC used for IT administration"),
    "「今後も問題なしにする」の設定で記録 (設定は取り消し済み)":
        N("Recorded by a “treat as no problem from now on” setting (the setting has been revoked)"),
    "パソコンを一覧から外しました": N("The PC was removed from the list"),
}
# a note reworded since: the records made before hold the old words, and are shown with the new ones
NOTES_BEFORE = {"運営が確かめた、問題のない動きの形です": "sheepdog DB にある、問題のない動きの形です"}
AI_NOTE = "AI の見立て: "    # stored: what ai.py writes in front of what the AI said (in its own words)


def stored(text: str | None) -> str:
    """A note the server wrote by itself (in Japanese, as stored) in the reader's language.
    What a person typed is not in the table and comes back as it is."""
    text = NOTES_BEFORE.get(text or "", text or "")
    if _cur.get() == "ja" or not text:
        return text
    if text.startswith(AI_NOTE):
        return tr("AI's assessment: ") + text[len(AI_NOTE):]
    return tr(STORED_NOTES[text]) if text in STORED_NOTES else text


# ---- the rules' sentences ----

def rule_said(ja: str) -> str:
    code = _cur.get()
    return ja if code == "ja" else (RULE_SAID.get(ja) or {}).get(code) or ja


def rule_do(ja: str) -> str:
    code = _cur.get()
    return ja if code == "ja" else (RULE_DO.get(ja) or {}).get(code) or ja


# ---- dates ----

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def month_name(month: int) -> str:
    """「12 月」 "December" is too long for the places this goes."""
    code = _cur.get()
    return f"{month} 月" if code == "ja" else f"{month}월" if code == "ko" else _MONTHS[month - 1]


def month_day(month: int, day: int) -> str:
    code = _cur.get()
    return f"{month} 月 {day} 日" if code == "ja" else f"{month}월 {day}일" if code == "ko" else f"{_MONTHS[month - 1]} {day}"


def year_month_day(year: int, month: int, day: int) -> str:
    code = _cur.get()
    return (f"{year} 年 {month} 月 {day} 日" if code == "ja" else f"{year}년 {month}월 {day}일" if code == "ko"
            else f"{_MONTHS[month - 1]} {day}, {year}")


# ---- the request ----

# The pages for everybody that a search engine may show (routes/site.py). With ?lang=en they are in
# that language whatever the browser asks for, so that each language has an address of its own; that of
# FIRST is the one without ?lang=, which is what others link to (site/pages/_site_meta.html says the same).
OPEN_PAGES = ("/", "/signup", "/terms")
FIRST = "ja"


def open_pages() -> list[str]:
    """Those, and the pages that the website adds by itself (site/pages.json)."""
    return [*OPEN_PAGES, *(p["path"] for p in sitefiles.pages())]


def address(page: str, code: str) -> str:
    """Where one of those pages is in the language `code`."""
    return page if code == FIRST else f"{page}?lang={code}"


class LangMiddleware:
    """Says which language this request is read in, before anything of ours runs."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        cookie = accept = None
        asked = ""
        if b"lang=" in (scope.get("query_string") or b"") and scope["path"] in open_pages():
            m = re.search(rb"(?:^|&)lang=([a-z]{2})(?:&|$)", scope.get("query_string") or b"")
            asked = known(m.group(1).decode()) if m else ""
        for name, value in scope.get("headers") or ():
            if name == b"cookie":
                m = re.search(rb"(?:^|;\s*)" + COOKIE.encode() + rb"=([a-z]{2})(?:;|$)", value)
                cookie = m.group(1).decode() if m else None
            elif name == b"accept-language":
                accept = value.decode("latin-1")
        token = _cur.set(asked or of_request(cookie, accept, not accept and scope["path"] in open_pages()))
        try:
            await self.app(scope, receive, send)
        finally:
            _cur.reset(token)


def js_words() -> dict[str, str]:
    """What static/app.js says, in this request's language (base.html hands it over)."""
    return {text: tr(text) for text in JS_WORDS}


JS_WORDS = (
    "{n} PCs", "{n} of {total} PCs",
    "as of {n} sec ago", "as of {n} min ago", "as of {n} hr ago",
    "Live view is paused", "Live · ", "Asking the PC…", "No answer from the PC",
    "Could not be fetched", "Not received yet", "Light mode", "Dark mode",
)
