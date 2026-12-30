"""Checks the words of the admin pages in their three languages (app/i18n.py, app/lang/*.json).

What a page says is written in English in the code; Japanese and Korean are looked up in
app/lang/ja.json and ko.json with the English sentence as the key. This looks at the code and
at the two files and says where they disagree:

  - a sentence in the code that one of the files does not have (it would show in English)
  - a sentence in a file that no code uses any more
  - a hole ({name}) that a translation spells differently, drops or adds
  - a word that the pages of an organization do not use (the JARGON of tools/smoke_test.py)
  - a rule's sentence (app/rule_texts.json, app/extra.json) without its English and Korean

Run:  python tools/lang_check.py          (from the server folder; exit code 1 when something is wrong)
tools/smoke_test.py runs the same checks.
"""
import ast
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
LANG = APP / "lang"
SITE = ROOT / "site"        # the website: its own sentences are in site/lang/ (app/sitefiles.py)
CTX = " ##"

# operator's tools (a terminal, Japanese only) and the page of Japanese law
NOT_PAGES_PY = {"known.py", "support_hook.py", "voucher.py"}
NOT_PAGES_HTML = {"legal.html"}

_T_CALL = re.compile(r"""(?<![\w.])_h?\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')""")
_HOLE = re.compile(r"\{(\w*)[^{}]*\}")
_KANA = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
_HANGUL = re.compile(r"[\uac00-\ud7a3]")


def _unescape(s: str) -> str:
    return s.replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n").replace("\\\\", "\\")


def template_keys(folder: Path = APP / "templates") -> dict[str, str]:
    """{sentence: where} for every _("...") and _h("...") of the templates."""
    out = {}
    for f in sorted(folder.glob("*.html")):
        if f.name in NOT_PAGES_HTML:
            continue
        src = f.read_text(encoding="utf-8")
        for m in _T_CALL.finditer(src):
            text = _unescape(m.group(1) if m.group(1) is not None else m.group(2))
            out.setdefault(text, f"{f.name}:{src.count(chr(10), 0, m.start()) + 1}")
    return out


def python_keys() -> dict[str, str]:
    """{sentence: where} for every tr("..."), tr_h("...") and N("...") of the code."""
    out = {}
    for f in sorted(list(APP.glob("*.py")) + list((APP / "routes").glob("*.py"))):
        if f.name in NOT_PAGES_PY:
            continue
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            first = node.args[0]
            if name in ("tr", "tr_h", "N") and isinstance(first, ast.Constant) and isinstance(first.value, str):
                out.setdefault(first.value, f"{f.name}:{node.lineno}")
    return out


def site_keys() -> dict[str, str]:
    """{sentence: where} for the templates of the website, and the titles in its pages.json."""
    out = template_keys(SITE / "pages")
    for p in json.loads((SITE / "pages.json").read_text(encoding="utf-8")):
        for k in ("title", "about", "short"):
            if p.get(k):
                out.setdefault(p[k], "site/pages.json")
    return out


def load(name: str, folder: Path = LANG) -> dict:
    return json.loads((folder / name).read_text(encoding="utf-8"))


def holes(text: str) -> list[str]:
    return sorted(_HOLE.findall(text.replace("{{", "").replace("}}", "")))


def _plain(text: str) -> str:
    """Without addresses, tags and command-line switches (those are spelled as the product spells them)."""
    text = re.sub(r"<[^>]*>", " ", text)
    text = re.sub(r"\{[^{}]*\}", " ", text)          # the name of a hole is not shown
    text = re.sub(r"https?://\S+|/[a-z_]+(?:/[\w{}<>-]+)*", " ", text)
    return re.sub(r"--[a-z-]+", " ", text)


JARGON_EN = ("agent", "alert", "tenant", "token", "kill", "isolate", "isolation", "dashboard", "endpoint", "service operator")
JARGON_KO = ("에이전트", "테넌트", "토큰", "대시보드", "엔드포인트", "운영자")
JARGON_JA = ("アラート", "エージェント", "ネットワークから隔離", "パソコンを隔離", "Isolate", "Kill", "Dashboard", "テナント", "トークン", "運営")


def check() -> list[str]:
    bad: list[str] = []
    sys.path.insert(0, str(ROOT))
    from app import i18n

    used = dict(template_keys())
    for k, where in python_keys().items():
        used.setdefault(k, where)
    for k in i18n.JS_WORDS:
        used.setdefault(k, "i18n.JS_WORDS")
    ja, ko = load("ja.json"), load("ko.json")
    # the website: a sentence the program has too is said as there; the others are in its own files
    of_site = {k: w for k, w in site_keys().items() if k not in used}
    for code, words in (("ja", ja), ("ko", ko)):
        own = load(f"{code}.json", SITE / "lang")
        for k in sorted(set(own) & set(words)):
            bad.append(f"{code}: {k!r} is in app/lang and in site/lang")
        for k in sorted(set(own) - set(of_site)):
            bad.append(f"{code}: {k!r} is in site/lang but no page of the website uses it")
        words.update({k: w for k, w in own.items() if k in of_site})
    used.update(of_site)

    for k, where in sorted(used.items()):
        for code, words in (("ja", ja), ("ko", ko)):
            if k not in words:
                bad.append(f"{code}: no translation for {k!r} ({where})")
            elif holes(words[k]) != holes(k):
                bad.append(f"{code}: the holes differ in {k!r}: {holes(k)} / {holes(words[k])} ({where})")
    for code, words in (("ja", ja), ("ko", ko)):
        for k in sorted(set(words) - set(used)):
            bad.append(f"{code}: {k!r} is in the file but no code uses it")
    if set(ja) != set(ko):
        bad.append("ja.json and ko.json do not hold the same sentences")

    # the English itself, and what it turns into
    for k in sorted(used):
        en = k.split(CTX)[0]
        if _KANA.search(en) or _HANGUL.search(en):
            bad.append(f"en: not English: {k!r}")
        low = _plain(en).lower().replace("endpoint detection and response", "")      # what the letters EDR stand for
        for w in JARGON_EN:
            if re.search(rf"\b{w}s?\b", low):
                bad.append(f"en: the word {w!r} in {k!r}")
        if k in ko:
            if _KANA.search(ko[k]):
                bad.append(f"ko: Japanese left in {k!r}")
            for w in JARGON_KO:
                if w in _plain(ko[k]):
                    bad.append(f"ko: the word {w!r} in {k!r}")
        if k in ja:
            if _HANGUL.search(ja[k]):
                bad.append(f"ja: Korean in {k!r}")
            for w in JARGON_JA:
                if w in _plain(ja[k]):
                    bad.append(f"ja: the word {w!r} in {k!r}")

    # a note kept in the database in Japanese must be the Japanese of its English
    for note, en in i18n.STORED_NOTES.items():
        if ja.get(en) != note:
            bad.append(f"ja: the stored note {note!r} is not the Japanese of {en!r}")

    # the rules: every sentence a notice can show
    from app import plain
    extra = plain.EXTRA         # (the definitions that are kept apart, where they are there)
    said, do = {**load("rule_said.json"), **extra.get("said", {})}, {**load("rule_do.json"), **extra.get("do", {})}
    notes = {f"{n['rules']}/{i}": w for n in extra.get("notes", ())
             for i, w in enumerate([n["head"], *n["first"], n["ai"], n["cut"]])}
    for k, w in notes.items():
        if not w.get("ja") or _HANGUL.search(w["ja"]) or [x for x in JARGON_JA if x in _plain(w["ja"])]:
            bad.append(f"extra.json: the Japanese of {k}")
    for rule_id, text in sorted(plain.RULE_TEXTS.items()):
        if text["ja"] not in said:
            bad.append(f"rules: {rule_id}: no English/Korean for its sentence (run node tools/lang_rules.js)")
        for part in plain._split_do(text["do"]):
            if part and part not in do:
                bad.append(f"rules: {rule_id}: no English/Korean for {part[:40]!r} (app/lang/rule_do.json)")
    for name, table in (("rule_said.json", said), ("rule_do.json", do), ("extra.json", notes)):
        for k, v in table.items():
            for code, jargon in (("en", JARGON_EN), ("ko", JARGON_KO)):
                t = v.get(code) or ""
                if not t:
                    bad.append(f"rules: {name}: no {code} for {k[:40]!r}")
                elif _KANA.search(t):
                    bad.append(f"rules: {name}: Japanese left in the {code} of {k[:40]!r}")
                low = _plain(t).lower()
                for w in jargon:
                    if (re.search(rf"\b{w}s?\b", low) if code == "en" else w in low):
                        bad.append(f"rules: {name}: the word {w!r} in the {code} of {k[:40]!r}")
    return bad


def main() -> int:
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    bad = check()
    for line in bad:
        print(line)
    print(f"{len(bad)} problems" if bad else "the three languages agree")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
