"""The server's side of vm-update-walk.ps1, for the test server inside the virtual machine.

    update.py serve <port>       runs the test server with the folder of releases next to it
    update.py start <base url>   registers an organization and prints a registration code
    update.py code  <base url>   prints one more registration code
    update.py first <base url>   marks the newest PC "receives new versions first"
    update.py later <base url>   takes that mark away
    update.py look  <base url>   prints what the server knows of the PCs and what they told it, as JSON

The account is made up here, and its password is random (it goes away with the folder).
"""
import http.cookiejar
import json
import os
import pathlib
import re
import runpy
import secrets
import sqlite3
import sys
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
COOKIES = HERE / "update.cookies"


def ask(base, path, data=None):
    jar = http.cookiejar.LWPCookieJar(COOKIES)
    if COOKIES.exists():
        jar.load(ignore_discard=True)
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    r = urllib.request.Request(base + path, data=body, headers={"Accept-Language": "ja", "Origin": base})
    with urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)).open(r, timeout=20) as a:
        out = a.geturl()[len(base):], a.read().decode("utf-8")
    jar.save(ignore_discard=True)
    return out


def send(base, page, path, data):
    token = re.search(r'name="csrf" value="([^"]+)"', ask(base, page)[1])[1]
    return ask(base, path, {**data, "csrf": token})


def rows(sql):
    db = sqlite3.connect("file:" + (HERE / "wizard.db").as_posix() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return [dict(r) for r in db.execute(sql)]


def code(base):
    found = re.search(r'class="code big">([^<]+)<', send(base, "/pcs", "/pcs/enroll-code", {})[1])
    if not found:
        sys.exit("no registration code on the page")
    print(found[1].strip())


def start(base):
    where, _ = send(base, "/signup", "/signup",
                    {"org": "Update test", "email": "update@example.test", "password": secrets.token_urlsafe(18)})
    if where.startswith("/signup"):
        sys.exit("the test organization could not be registered")
    code(base)


def first(base, on="1"):
    pc = rows("select max(id) as id from agent where removed_at is null")[0]["id"]
    send(base, f"/pcs/{pc}/about", f"/pcs/{pc}/update-first", {"first": on})
    print(rows(f"select update_first from agent where id = {int(pc)}")[0]["update_first"])


def look(base):
    print(json.dumps({
        "pcs": rows("select id, version, rules_version as rules, sensor, update_first as first, update_note as note, "
                    "last_seen as seen from agent where removed_at is null order by id"),
        "alerts": rows("select rule_id as rule, level from alert order by id"),
    }))


if __name__ == "__main__":
    what, arg = sys.argv[1:3]
    if what == "serve":
        os.environ["SHEEPDOG_INSTALLER_DIR"] = str(HERE.parent / "releases")
        sys.argv = [str(HERE / "run.py"), arg]
        runpy.run_path(sys.argv[0], run_name="__main__")
    else:
        {"start": start, "code": code, "first": first, "later": lambda b: first(b, "0"), "look": look}[what](arg.rstrip("/"))
