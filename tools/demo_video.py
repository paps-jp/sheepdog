#!/usr/bin/env python3
"""Make the film of the home page: what sheepdog does, from the real pages with made-up data.

    python tools/demo_video.py                 all three languages -> server/site/static/demo-<lang>.mp4, .webp
    python tools/demo_video.py --lang ja --keep DIR --film-only     again from the photographs in DIR

It starts the page of the PC (tools/ui_preview.py) and a management server with an empty database in
a temporary folder, makes one organization with a few PCs, lets one of them report a detection over the
real API, photographs each step in a headless Chrome, and puts the pictures together. Everything runs on
this PC only (127.0.0.1); nothing is installed, and no real sheepdog is touched.

Needs Chrome (or Edge), ffmpeg, and the Python packages websockets, httpx and pillow on top of the server's."""
import argparse
import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "server" / "site" / "static"
VIEW = (1360, 680)          # the page, in CSS pixels: the shape it has in the film
SCALE = 2                   # how much finer it is photographed: room to go closer
SIZE = (1600, 900)          # the film
FPS = 30
PORTS = {"ja": 27620, "en": 27622, "ko": 27624}      # the page of the PC, and the one after it for the server

WORDS = {
    "ja": dict(user="田中", others=("佐藤", "鈴木", "高橋"), org="見本の団体", admin="佐藤",
               pc="田中さんのパソコン", web="管理画面 (担当者のパソコンやスマートフォン)",
               start=("IT の担当者がいない。", "それでも、パソコンを守りたい。", "sheepdog が、毎日見守ります"),
               lines=("ふだんは、何もしなくて大丈夫", "いつもの操作は、sheepdog DB が自動で対応済みに", "残りは AI が読み、問題なければ自動で対応済みに (有料)",
                      "見慣れないアプリも、ひと目で分かります", "気になるアプリは、その場で止められます", "まちがえても、いつでも元に戻せます",
                      "知らない機器は、通信を遮断できます", "危ない動きは、すぐに知らせます", "何が起きたか、どうすればよいかが分かります",
                      "離れた所からでも、ネットワークから切り離せます", "広がるのを防いで、落ち着いて調べられます", "確かめたら元どおり。いつもの仕事に戻れます"),
               end=("見守りは無料で始められます", "オープンソースの軽量 EDR。個人なら、登録せずに使えます"), sample="見本のデータです"),
    "en": dict(user="Tanaka", others=("Sato", "Suzuki", "Takahashi"), org="Sample organization", admin="Sato",
               pc="Tanaka's PC", web="The admin page (on the administrator's PC or phone)",
               start=("No IT staff.", "You still want your PCs protected.", "sheepdog watches over them, every day"),
               lines=("Day to day, you have nothing to do", "The sheepdog DB handles everyday operations for you", "The AI reads the rest and clears what is fine (paid)",
                      "See unfamiliar apps at a glance", "Stop an app you are not sure about, right there", "Changed your mind? You can always undo it",
                      "Block a device you do not know", "When something is risky, you know at once", "It says what happened and what to do",
                      "Disconnect a PC, even from far away", "Keep it from spreading, and look into it calmly", "All checked? Undo it, and back to work"),
               end=("Monitoring is free to start", "A lightweight, open source EDR. No registration for your own PC"), sample="Sample data"),
    "ko": dict(user="다나카", others=("사토", "스즈키", "다카하시"), org="샘플 단체", admin="사토",
               pc="다나카 님의 PC", web="관리 화면 (담당자의 PC나 스마트폰)",
               start=("IT 담당자가 없어도,", "PC는 지키고 싶으니까.", "sheepdog이 매일 지켜봅니다"),
               lines=("평소에는 아무것도 하지 않아도 됩니다", "평소의 작업은 sheepdog DB가 자동으로 처리합니다", "나머지는 AI가 읽고, 문제없으면 자동으로 처리 (유료)",
                      "낯선 앱도 한눈에 알 수 있습니다", "신경 쓰이는 앱은 그 자리에서 멈출 수 있습니다", "잘못 눌러도 언제든지 되돌릴 수 있습니다",
                      "모르는 기기는 통신을 차단할 수 있습니다", "위험한 동작은 바로 알려 드립니다", "무슨 일인지, 어떻게 하면 되는지 알 수 있습니다",
                      "떨어진 곳에서도 네트워크에서 분리할 수 있습니다", "확산을 막고, 차분하게 조사할 수 있습니다", "확인했으면 원래대로. 평소의 업무로 돌아갑니다"),
               end=("모니터링은 무료로 시작할 수 있습니다", "오픈 소스 경량 EDR. 개인은 등록하지 않고 사용"), sample="샘플 데이터입니다"),
}
# What an AI said of the two notices it is shown with: written here, no AI is asked.
READING = {
    "found": {
        "ja": dict(verdict="check", summary="Word が PowerShell を起動し、共有フォルダに置かれたスクリプト update.ps1 を実行しています。文書を開いただけで、このような動きになることは、ふつうありません。",
                   reasons=["起動元が Word で、使う人が自分で PowerShell を開いたのではない", "スクリプトの置き場所が、だれでも書き込めるフォルダになっている"],
                   steps=["使っている人に、直前に開いた文書とその入手先を聞く", "心当たりがなければ、パソコンをネットワークから切り離す"]),
        "en": dict(verdict="check", summary="Word started PowerShell, which ran update.ps1, a script in a shared folder. Opening a document does not normally do this.",
                   reasons=["It was started by Word, not by the person opening PowerShell", "The script is in a folder that anybody can write to"],
                   steps=["Ask the person which document they had just opened and where it came from", "If it is not known to them, disconnect the PC from the network"]),
        "ko": dict(verdict="check", summary="Word가 PowerShell을 시작했고, 공유 폴더에 있는 스크립트 update.ps1을 실행했습니다. 문서를 여는 것만으로 이런 움직임이 생기는 일은 보통 없습니다.",
                   reasons=["사용자가 직접 PowerShell을 연 것이 아니라 Word가 시작했습니다", "스크립트가 누구나 쓸 수 있는 폴더에 있습니다"],
                   steps=["사용하는 분에게 직전에 연 문서와 받은 곳을 물어봅니다", "짐작 가는 것이 없으면 PC를 네트워크에서 분리합니다"]),
    },
    "fine": {
        "ja": dict(verdict="safe", summary="バックアップソフトが、毎日 12 時に自分のスクリプトを動かす予定を登録しました。ふだんの設定の動きです。",
                   reasons=["発行元の分かるバックアップソフトが行っている", "動かすのは、そのソフトのフォルダの中のスクリプト"], steps=[]),
        "en": dict(verdict="safe", summary="The backup software scheduled its own script to run every day at 12:00. This is part of its everyday settings.",
                   reasons=["It was done by backup software with a known publisher", "What it runs is a script in the folder of that software"], steps=[]),
        "ko": dict(verdict="safe", summary="백업 소프트웨어가 매일 12시에 자신의 스크립트를 실행하도록 예약했습니다. 평소의 설정 동작입니다.",
                   reasons=["게시자를 알 수 있는 백업 소프트웨어가 한 일입니다", "실행하는 것은 그 소프트웨어 폴더 안의 스크립트입니다"], steps=[]),
    },
}
WORD_EXE = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
PS_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
RULE = "office_child_shell"


def rule_words(RULE=RULE):
    """The detection's own title and sentence, as the rules file has them."""
    block = next(b for b in (ROOT / "rules" / "sheepdog.rules").read_text(encoding="utf-8").split("[rule]") if re.search(rf"^id\s*=\s*{RULE}\s*$", b, re.M))
    get = lambda k: re.search(rf"^{k}\s*=\s*(.+?)\s*$", block, re.M).group(1)      # noqa: E731
    return dict(title=get("title"), level=get("level"), ja=get("ja"))


# ------------------------------------------------------------------ the two servers

def quiet_samples(up):
    """The samples hold names made of markup, to test the page with, an app that somebody else has stopped, and what an assistant started: not to be shown here."""
    def cleaned(real, key):
        def f():
            d = real()
            if d.get(key) is not None:
                d[key] = [x for x in d[key] if not re.search(r"<|AnthropicClaude|bash|awk|cmd", json.dumps(x))]
            if d.get("mine"):
                d["mine"]["org"] = []
            return d
        return f
    up.apps, up.net = cleaned(up.apps, "apps"), cleaned(up.net, "devs")


def start_pc_page(port):
    """tools/ui_preview.py with a state of ours: "ok", "found" or "cut"."""
    sys.path.insert(0, str(ROOT / "tools"))
    import ui_preview as up
    quiet_samples(up)
    real, now = up.load, {"state": "ok"}

    def load(name):
        s = real("isolated" if now["state"] == "cut" else "ok")
        s["contact_name"], s["contact_phone"], s["host"], s["notice"] = now["contact"], "03-0000-0000", "PC-TANAKA", ""
        rule = rule_words()
        s["recent"] = [] if now["state"] == "ok" else [
            {"t": s["now"] - 40, "act": 0, "test": 0, "id": RULE, "cat": "process_creation", "image": PS_EXE, "parent": WORD_EXE, "target": "", **rule}]
        if now["state"] == "found":
            s["kind"], s["held"] = "attention", 1
        return s
    up.load = load
    handler = next(v for v in vars(up).values() if isinstance(v, type) and issubclass(v, up.BaseHTTPRequestHandler) and v is not up.BaseHTTPRequestHandler)
    up.current.setdefault("since", int(time.time()))
    srv = up.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return up, now


def start_server(port, tmp):
    for k in [k for k in os.environ if k.startswith("SHEEPDOG_")]:
        del os.environ[k]
    os.environ.update(SHEEPDOG_DB_URL="sqlite:///" + (tmp / "demo.db").as_posix(), SHEEPDOG_ENV="dev")
    sys.path.insert(0, str(ROOT / "server"))
    import uvicorn
    srv = uvicorn.Server(uvicorn.Config("app.main:app", host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(.1)


class Org:
    """One organization on that server: its administrator and its PCs, all over HTTP."""

    def __init__(self, lang):
        import httpx
        w = WORDS[lang]
        self.base = f"http://127.0.0.1:{PORTS[lang] + 1}"
        self.c = httpx.Client(base_url=self.base, follow_redirects=True, headers={"Accept-Language": lang})
        self.login = (f"admin-{lang}@example.test", "sample-" + os.urandom(8).hex())
        self.post("/signup", "/signup", use="org", org=w["org"], email=self.login[0], password=self.login[1])
        self.pcs = []
        for host, user in zip(("PC-TANAKA", "PC-SATO", "PC-SUZUKI", "PC-TAKAHASHI"), (w["user"], *w["others"])):
            code = re.search(r'class="code big">([^<]+)<', self.post("/pcs", "/pcs/enroll-code").text).group(1)
            r = httpx.post(self.base + "/api/v1/enroll", json={"token": code, "hostname": host, "os": "Windows 11", "version": "1.0.3", "user": user})
            self.pcs.append({"Authorization": "Bearer " + r.raise_for_status().json()["agent_key"]})
        self.beat()
        self.pc_id = re.search(r'href="/pcs/(\d+)"(?:(?!href=).)*?PC-TANAKA', self.c.get("/pcs").text, re.S).group(1)
        self.post("/settings?s=staff", "/settings/contact", name=w["admin"], phone="03-0000-0000")

    def post(self, page, to, **data):
        token = re.search(r'name="csrf" value="([^"]+)"', self.c.get(page).text).group(1)
        r = self.c.post(to, data={"csrf": token, **data})
        r.raise_for_status()
        return r

    def beat(self, cut=False):
        import httpx
        for i, key in enumerate(self.pcs):
            httpx.post(self.base + "/api/v1/heartbeat", headers=key, json={"version": "1.0.3", "sensor": "kernel", "isolated": bool(cut and not i),
                                                                          "rules": "2026.12.30.5"}).raise_for_status()

    def detect(self):
        import httpx
        rule = rule_words()
        at = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 40))
        httpx.post(self.base + "/api/v1/alerts", headers=self.pcs[0], json={"alerts": [{
            "time": at, "host": "PC-TANAKA", "rule_id": RULE, "title": rule["title"], "level": rule["level"], "category": "process_creation", "event_id": 1,
            "fields": {"Image": PS_EXE, "ParentImage": WORD_EXE, "ProcessId": "7312", "CommandLine": "powershell.exe -NoProfile -File C:\\Users\\Public\\update.ps1"}}]}).raise_for_status()

    def handled_alone(self, lang):
        """Two ordinary operations on two other PCs, settled by nobody: one that the sheepdog DB knows, one that
        the AI read. The program's own ways are used; only the approval and the reading are given here."""
        import httpx
        from app import ai, known
        from app.config import settings
        from app.db import SessionLocal
        from app.models import Agent, Alert, Analysis, KnownShape, Tenant, utcnow
        ai.run = lambda *a, **k: None

        def report(pc, host, rule, **fields):
            r = rule_words(rule)
            httpx.post(self.base + "/api/v1/alerts", headers=self.pcs[pc], json={"alerts": [{
                "time": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 5)), "host": host, "rule_id": rule, "title": r["title"], "level": r["level"],
                "category": "process_creation", "event_id": 1, "fields": {"ProcessId": "5120", "Signer": "Microsoft Windows", **fields}}]}).raise_for_status()
            with SessionLocal() as db:
                return db.query(Alert).order_by(Alert.id.desc()).first().id
        hidden = base64.b64encode("Get-ChildItem C:\\Kaikei\\data".encode("utf-16-le")).decode()
        books = dict(Image=PS_EXE, ParentImage=r"C:\Program Files\Sample Accounting\accounting.exe", ParentSigner="Sample Accounting Inc.",
                     CommandLine="powershell.exe -NoProfile -EncodedCommand " + hidden)
        first = report(1, "PC-SATO", "ps_encoded", **books)
        with SessionLocal() as db:
            for row in db.query(KnownShape).filter(KnownShape.name == known.ANY):
                known.decide(db, row.id, "ok", "film")
            db.query(Alert).filter(Alert.id == first).delete()
            db.commit()
        by_db = report(1, "PC-SATO", "ps_encoded", **books)
        settings.ai_tenants = "all"
        with SessionLocal() as db:
            for tenant in db.query(Tenant):
                tenant.ai_on = 1
            db.commit()
        by_ai = report(2, "PC-SUZUKI", "schtasks_script", Image=r"C:\Windows\System32\schtasks.exe", ParentImage=r"C:\Program Files\Sample Backup\backup.exe",
                       ParentSigner="Sample Backup Inc.", CommandLine='schtasks /create /sc daily /st 12:00 /tn "Sample Backup" /tr "powershell -File \'C:\\Program Files\\Sample Backup\\run.ps1\'"')
        self.read(by_ai, READING["fine"][lang])
        with SessionLocal() as db:
            ways = [(a.status, a.resolution) for a in (db.get(Alert, by_db), db.get(Alert, by_ai))]
        assert ways == [("resolved", known.RESOLUTION), ("resolved", "ai")], ways
        return by_db, by_ai

    def read(self, alert_id, said):
        """The AI's answer arrives, and what follows from it is done."""
        import datetime as dt
        from app import ai
        from app.db import SessionLocal
        from app.models import Alert, Analysis, Tenant, utcnow
        with SessionLocal() as db:
            a = db.get(Alert, alert_id)
            row = db.query(Analysis).filter(Analysis.alert_id == alert_id).order_by(Analysis.id.desc()).first()
            row.state, row.verdict, row.done_at, row.model = "done", said["verdict"], utcnow() + dt.timedelta(seconds=4), "claude-opus-5-6"
            row.result_json = json.dumps({**said, "partial": False}, ensure_ascii=False)
            db.commit()
            ai.follow(db, db.get(Tenant, a.tenant_id), a, row, now=row.done_at)

    def carry_out(self, cut):
        """What the PC would do with the order that waits for it."""
        import httpx
        for cmd in httpx.get(self.base + "/api/v1/commands/pending", headers=self.pcs[0]).json():
            httpx.patch(f"{self.base}/api/v1/commands/{cmd['id']}", headers=self.pcs[0], json={"state": "done", "result": "ok"}).raise_for_status()
        self.beat(cut)


# ------------------------------------------------------------------ the camera

class Chrome:
    async def __aenter__(self):
        import websockets
        exe = next((p for p in (shutil.which("chrome"), r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", shutil.which("google-chrome"), shutil.which("chromium")) if p and Path(p).exists()), None)
        if not exe:
            sys.exit("Chrome was not found")
        self.dir = tempfile.mkdtemp(prefix="sd-film-")
        self.p = subprocess.Popen([exe, "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + self.dir, "--no-first-run",
                                   "--hide-scrollbars", "--force-color-profile=srgb", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port_file = Path(self.dir) / "DevToolsActivePort"
        while not port_file.exists() or not port_file.read_text().strip():
            await asyncio.sleep(.1)
        import httpx
        port = port_file.read_text().split()[0]
        page = next(t for t in httpx.get(f"http://127.0.0.1:{port}/json").json() if t["type"] == "page")
        self.ws, self.n = await websockets.connect(page["webSocketDebuggerUrl"], max_size=None), 0
        await self("Emulation.setDeviceMetricsOverride", width=VIEW[0], height=VIEW[1], deviceScaleFactor=SCALE, mobile=False)
        await self("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}, {"name": "prefers-reduced-motion", "value": "reduce"}])
        return self

    async def __aexit__(self, *a):
        await self.ws.close()
        self.p.terminate()
        self.p.wait(10)
        shutil.rmtree(self.dir, ignore_errors=True)

    async def __call__(self, method, **params):
        self.n += 1
        await self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(await self.ws.recv())
            if m.get("id") == self.n:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m["result"]

    async def js(self, text):
        r = await self("Runtime.evaluate", expression=text, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"]["exception"].get("description") or text)
        return r["result"].get("value")

    async def open(self, url, wait=1.2):
        await self("Page.navigate", url=url)
        await asyncio.sleep(wait)
        await self.js("document.fonts.ready.then(() => 1)")

    async def shot(self, path, **marks):
        """The picture, and where the named things are on it (CSS pixels)."""
        png = base64.b64decode((await self("Page.captureScreenshot", format="png"))["data"])
        Path(path).write_bytes(png)
        out = {}
        for name, find in marks.items():
            r = await self.js(f"(() => {{ const e = {find}; if (!e) return null; const r = e.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; }})()")
            if not r:
                raise RuntimeError(f"{path}: {name} is not on the page")
            out[name] = r
        return out


# Two things that are so only because this is a photograph: the server here has no mail server, and no PC
# is there to answer when the page asks what it is doing right now.
NO_MAIL = "(e => { e.textContent = e.textContent.trim().split(/(?<=[。.])/)[0]; })(document.querySelectorAll('main dt')[2].nextElementSibling); 1"
HIDE_LIVE = "document.querySelectorAll('main [data-live]').forEach(e => { e.style.display = 'none'; }); 1"


# the first thing of a kind that is to be seen, with some words in it
SEEN = "[...document.querySelectorAll('%s')].find(e => e.offsetParent && e.textContent.includes('%s'))"


async def photograph(lang, up, pc, tmp):
    w, marks = WORDS[lang], {}
    pc["contact"] = w["admin"]
    up.current["lang"] = lang
    org = Org(lang)
    d = tmp / lang
    d.mkdir(exist_ok=True)
    async with Chrome() as c:
        await c("Network.setExtraHTTPHeaders", headers={"Accept-Language": lang})
        for state in ("ok", "found", "cut"):
            pc["state"] = state
            await c.open(f"http://127.0.0.1:{PORTS[lang]}/", 2.5)
            marks["pc_" + state] = await c.shot(d / f"pc_{state}.png")
        pc["state"] = "ok"
        for part, name in (("apps", "viewer.exe"), ("net", "192.168.200.61")):
            await c.open(f"http://127.0.0.1:{PORTS[lang]}/#{part}", 2.5)
            await c.js(f"location.hash = '#{part}'; 1")
            await asyncio.sleep(1.5)
            marks[part] = await c.shot(d / f"{part}.png")
            await c.js(SEEN % ("details.prog > summary", name) + ".click(); 1")
            first = SEEN % ('details[open] [data-do="stop"]' if part == "apps" else 'details[open] [data-do="block"]', "")
            await asyncio.sleep(.4)
            await c.js(first + ".scrollIntoView({block: 'center'}); 1")
            marks[part + "_1"] = await c.shot(d / f"{part}_1.png", do=first)
            await c.js(first + ".click(); 1")
            await asyncio.sleep(.4)
            marks[part + "_2"] = await c.shot(d / f"{part}_2.png", do=SEEN % ('details[open] [data-do="yes"]', ""))
            await c.js(SEEN % ('details[open] [data-do="yes"]', "") + ".click(); 1")
            await asyncio.sleep(1.5)
            await c.js(SEEN % (".said", "") + ".scrollIntoView({block: 'center'}); 1")
            marks[part + "_3"] = await c.shot(d / f"{part}_3.png", said=SEEN % (".said", ""))
        await c.open(org.base + "/login")
        await c.js("document.querySelector('#email').value = %s; document.querySelector('#password').value = %s; document.querySelector('main form[action=\"/login\"]').submit(); 1"
                   % (json.dumps(org.login[0]), json.dumps(org.login[1])))
        await asyncio.sleep(1.5)
        step, box = "document.querySelectorAll('main .way > *')[2]", "document.querySelector('main .way')"
        for name, alert in zip(("by_db", "by_ai"), org.handled_alone(lang)):
            await c.open(f"{org.base}/alerts/{alert}")
            marks[name] = await c.shot(d / f"{name}.png", step=step, way=box)
        org.detect()
        org.read(int(re.search(r'action="/alerts/(\d+)/resolve"', org.c.get("/alerts").text).group(1)), READING["found"][lang])
        await c.open(org.base + "/alerts")
        off = "document.querySelector('main a[href$=\"/isolate\"]')"
        await c.js(NO_MAIL)
        marks["alert"] = await c.shot(d / "alert.png")
        await c.js(off + ".scrollIntoView({block: 'center'}); 1")
        marks["act"] = await c.shot(d / "act.png", off=off)
        await c.open(f"{org.base}/pcs/{org.pc_id}/isolate")
        marks["confirm"] = await c.shot(d / "confirm.png", off="document.querySelector('main form[action$=\"/isolate\"] button')")
        org.post(f"/pcs/{org.pc_id}/isolate", f"/pcs/{org.pc_id}/isolate", state="on")
        org.carry_out(True)
        await c.open(f"{org.base}/pcs/{org.pc_id}")
        await c.js(HIDE_LIVE)
        await c.js("[...document.querySelectorAll('main form[action$=\"/isolate\"] button')].pop().scrollIntoView({block: 'center'}); 1")
        marks["back"] = await c.shot(d / "back.png", on="[...document.querySelectorAll('main form[action$=\"/isolate\"] button')].pop()")
        org.post(f"/pcs/{org.pc_id}", f"/pcs/{org.pc_id}/isolate", state="off")
        org.carry_out(False)
        alert_id = re.search(r'action="/alerts/(\d+)/resolve"', org.c.get("/alerts").text).group(1)
        org.post("/alerts", f"/alerts/{alert_id}/resolve", resolution="handled")
        org.beat()
        await c.open(org.base + "/")
        marks["home"] = await c.shot(d / "home.png")
    (d / "marks.json").write_text(json.dumps(marks), encoding="utf-8")
    return marks


# ------------------------------------------------------------------ the film

FONTS = {"ja": ("YuGothB.ttc", 1), "en": ("segoeuib.ttf", 0), "ko": ("malgunbd.ttf", 0)}
WIN = (0, 100, 1600, 800)           # where the page is in the film: all of it, under a white band with the line of words
INK, SOFT, BRAND, DEEP = (20, 32, 31), (90, 107, 106), (0, 155, 154), (0, 102, 101)
FULL = (0, 0, 1)                    # the camera: left, top (CSS pixels), how close


def scenes(m):
    """(picture, whose screen, line of WORDS, seconds, camera from, camera to, cursor from, cursor to, click, what a frame is put around)"""
    def mid(r):
        return r[0] + r[2] / 2, r[1] + r[3] / 2

    def near(r, z):
        x, y = mid(r)
        return x - VIEW[0] / z / 2, y - VIEW[1] / z / 2, z
    off, sure, on = m["act"]["off"], m["confirm"]["off"], m["back"]["on"]
    stop, stop2, block, block2 = m["apps_1"]["do"], m["apps_2"]["do"], m["net_1"]["do"], m["net_2"]["do"]

    def said(r):            # the answer of the page: from its left edge on, a frame around the words
        return (max(0, r[0] - 40), near(r, 1.3)[1], 1.3), [r[0], r[1], min(r[2], 700), r[3]]

    def step(r):            # one step of the way of a record, without the start of the next one
        return [r[0], r[1], r[2] - 36, r[3]]

    def beside(r):
        x, y = mid(r)
        return x + 210, y - 110
    return [
        ("pc_ok", "pc", 0, 3.2, FULL, FULL, None, None, False, None),
        ("by_db", "web", 1, 4.8, FULL, near(m["by_db"]["step"], 1.55), None, None, False, step(m["by_db"]["step"])),
        ("by_ai", "web", 2, 5.4, FULL, near(m["by_ai"]["step"], 1.45), None, None, False, step(m["by_ai"]["step"])),
        ("apps", "pc", 3, 3.6, FULL, (250, 60, 1.22), None, None, False, None),
        ("apps_1", "pc", 4, 3.2, near(stop, 1.3), near(stop, 1.3), beside(stop), mid(stop), True, None),
        ("apps_2", "pc", 4, 2.6, near(stop2, 1.3), near(stop2, 1.3), mid(stop), mid(stop2), True, None),
        ("apps_3", "pc", 5, 3.2, said(m["apps_3"]["said"])[0], said(m["apps_3"]["said"])[0], None, None, False, said(m["apps_3"]["said"])[1]),
        ("net_1", "pc", 6, 3.4, near(block, 1.3), near(block, 1.3), beside(block), mid(block), True, None),
        ("net_2", "pc", 6, 2.6, near(block2, 1.3), near(block2, 1.3), mid(block), mid(block2), True, None),
        ("net_3", "pc", 6, 2.6, said(m["net_3"]["said"])[0], said(m["net_3"]["said"])[0], None, None, False, said(m["net_3"]["said"])[1]),
        ("pc_found", "pc", 7, 4.0, FULL, (250, 0, 1.22), None, None, False, None),
        ("alert", "web", 8, 5.0, (430, 56, 1.42), (430, 56, 1.42), None, None, False, None),
        ("act", "web", 9, 3.0, near(off, 1.42), near(off, 1.42), beside(off), mid(off), True, None),
        ("confirm", "web", 9, 2.6, (0, 56, 1.4), (0, 56, 1.4), (sure[0] + 260, sure[1] - 90), mid(sure), True, None),
        ("pc_cut", "pc", 10, 3.6, FULL, (250, 0, 1.22), None, None, False, None),
        ("back", "web", 11, 2.8, FULL, near(on, 1.3), (900, 260), mid(on), True, None),
        ("home", "web", 11, 2.8, FULL, FULL, None, None, False, None),
    ]


def ease(t):
    t = min(1, max(0, t))
    return t * t * (3 - 2 * t)


def cover(im):
    """What is seen before the film is started: a PC that is protected, with the sign for "play" on it."""
    from PIL import Image, ImageDraw
    im, sign = im.copy(), Image.new("RGBA", (720, 720))
    ds = ImageDraw.Draw(sign)
    ds.ellipse((12, 12, 708, 708), fill=(*DEEP, 235), outline=(255, 255, 255, 255), width=18)
    ds.polygon([(285, 215), (285, 505), (530, 360)], fill="white")
    sign = sign.resize((180, 180), Image.LANCZOS)
    im.paste(sign, (SIZE[0] // 2 - 90, SIZE[1] // 2 - 90), sign)
    return im


def film(lang, tmp, out):
    from PIL import Image, ImageDraw, ImageFont
    w, d = WORDS[lang], tmp / lang
    marks = json.loads((d / "marks.json").read_text(encoding="utf-8"))
    face, index = FONTS[lang]

    def font(px):
        return ImageFont.truetype(face, px, index=index)

    ground = Image.new("RGB", SIZE, "white")

    def shield(draw, x, y, size, fill, tick, width):
        def curve(a, b, c, e):
            return [tuple((1 - t) ** 3 * a[i] + 3 * (1 - t) ** 2 * t * b[i] + 3 * (1 - t) * t * t * c[i] + t ** 3 * e[i] for i in (0, 1)) for t in [n / 24 for n in range(25)]]
        body = [(16, 2.5), (27, 6.5), (27, 14.7), *curve((27, 14.7), (27, 21.7), (22.4, 26.3), (16, 29.5)), *curve((16, 29.5), (9.6, 26.3), (5, 21.7), (5, 14.7)), (5, 6.5)]
        put = lambda p: (x + p[0] * size / 32, y + p[1] * size / 32)      # noqa: E731
        if fill:
            draw.polygon([put(p) for p in body], fill=fill)
        else:
            draw.line([put(p) for p in (*body, body[0])], fill=tick, width=width, joint="curve")
        draw.line([put(p) for p in ((10.5, 15.5), (14.5, 19.5), (21.5, 11.5))], fill=tick, width=width, joint="curve")

    def mark(size, fill, tick, width):
        im = Image.new("RGBA", (size * 3, size * 3))
        shield(ImageDraw.Draw(im), 0, 0, size * 3, fill, tick, width * 3)
        return im.resize((size, size), Image.LANCZOS)

    # the band over the page: the line of words, and whose screen it is
    x0, y0, ww, wh = WIN
    frames = {}
    for who in ("pc", "web"):
        im = ground.copy()
        dr = ImageDraw.Draw(im)
        dr.text((SIZE[0] - 40, 36), w[who], font=font(20), fill=DEEP, anchor="rm")
        dr.text((SIZE[0] - 40, 66), w["sample"], font=font(17), fill=SOFT, anchor="rm")
        frames[who] = im
    side = max(font(20).getlength(w[who]) for who in ("pc", "web"))

    def caption(n):
        im = Image.new("RGBA", SIZE)
        size = 46
        while font(size).getlength(w["lines"][n]) > SIZE[0] - 120 - side:
            size -= 1
        ImageDraw.Draw(im).text((40, 50), w["lines"][n], font=font(size), fill=INK, anchor="lm")
        return im
    captions = [caption(n) for n in range(len(w["lines"]))]
    pages = {n: Image.open(d / f"{n}.png").convert("RGB") for n in marks}

    arrow = Image.new("RGBA", (120, 168))
    ImageDraw.Draw(arrow).polygon([(8, 6), (8, 126), (38, 100), (58, 146), (80, 137), (60, 92), (100, 90)], fill="white", outline=(10, 30, 30), width=8)
    arrow = arrow.resize((30, 42), Image.LANCZOS)

    def page(name, cam):
        x, y, z = cam
        cw, ch = VIEW[0] / z, VIEW[1] / z
        x, y = min(max(x, 0), VIEW[0] - cw), min(max(y, 0), VIEW[1] - ch)
        return pages[name].resize((ww, wh), Image.BICUBIC, box=(x * SCALE, y * SCALE, (x + cw) * SCALE, (y + ch) * SCALE)), (x, y, z)

    shots = scenes(marks)
    fade, start, end = .4, 4.0, 4.0
    total = start + sum(s[3] for s in shots) + end
    proc = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", "%dx%d" % SIZE, "-r", str(FPS), "-i", "-",
                             "-c:v", "libx264", "-preset", "slow", "-crf", "28", "-pix_fmt", "yuv420p", "-tune", "animation", "-movflags", "+faststart", "-threads", "4",
                             "-map_metadata", "-1", str(out / f"demo-{lang}.mp4")], stdin=subprocess.PIPE)
    done, last, still = 0.0, None, {}

    def draw(im, t):
        dr = ImageDraw.Draw(im)
        dr.rectangle((0, y0 - 4, SIZE[0], y0 - 1), fill=(221, 230, 229))
        dr.rectangle((0, y0 - 4, int(SIZE[0] * t / total), y0 - 1), fill=BRAND)
        proc.stdin.write(im.tobytes())

    def card(rows, logo_at):
        im = ground.copy()
        dr = ImageDraw.Draw(im)
        if logo_at:
            im.paste(logo, (SIZE[0] // 2 - 75, logo_at), logo)
        for text, y, size, fill in rows:
            plain = text in ("sheepdog", "sheepdog.paps.jp")
            dr.text((SIZE[0] // 2, y), text, font=ImageFont.truetype("segoeuib.ttf", size) if plain else font(size), fill=fill, anchor="mm")
        return im
    logo = mark(150, (0, 155, 154, 255), (255, 255, 255, 255), 12)
    # what troubles who watches this, then what sheepdog does about it
    asks = [(w["start"][0], 380, 68, INK), (w["start"][1], 490, 68, INK)]
    opening = [card(asks[:1], 0), card(asks, 0), card([(w["start"][2], 500, 60, DEEP)], 270)]
    for f in range(round(start * FPS)):
        t = f / FPS
        k = 0 if t < .9 else 1 if t < 2.4 else 2
        since = t - (0, .9, 2.4)[k]
        draw((Image.blend(opening[k - 1], opening[k], ease(since / .5)) if k and since < .5 else opening[k]).copy(), t)
    last, done = opening[2], start

    for n, (name, who, line, secs, cam0, cam1, cur0, cur1, click, around) in enumerate(shots):
        same = n and shots[n - 1][0] == name
        for f in range(round(secs * FPS)):
            t = f / FPS
            cam = tuple(a + (b - a) * ease((t - .5) / 1.3) for a, b in zip(cam0, cam1))
            if still.get("key") == (name, cam):
                view, got = still["view"]
            else:
                view, got = page(name, cam)
                still = {"key": (name, cam), "view": (view, got)}
            im = frames[who].copy()
            im.paste(view, (x0, y0))
            im.paste(captions[line], (0, 0), captions[line])
            if around and t > 1.5:
                big = got[2] * ww / VIEW[0]
                a, b = x0 + (around[0] - got[0]) * big - 14, y0 + (around[1] - got[1]) * big - 12
                pen = Image.new("RGBA", SIZE)
                ImageDraw.Draw(pen).rectangle((a, b, a + around[2] * big + 28, b + around[3] * big + 24), outline=(*BRAND, int(255 * ease((t - 1.5) / .4))), width=6)
                im.paste(pen, (0, 0), pen)
            if cur1:
                k = ease((t - .7) / 1.1)
                cx, cy = (a + (b - a) * k for a, b in zip(cur0, cur1))
                big = got[2] * ww / VIEW[0]
                sx, sy = x0 + (cx - got[0]) * big, y0 + (cy - got[1]) * big
                hit = t - (secs - .75)
                if click and 0 <= hit < .45:
                    ring, rad = Image.new("RGBA", SIZE), 10 + 60 * hit
                    ImageDraw.Draw(ring).ellipse((sx - rad, sy - rad, sx + rad, sy + rad), outline=(*BRAND, int(255 * (1 - hit / .45))), width=6)
                    im.paste(ring, (0, 0), ring)
                im.paste(arrow, (int(sx) - 2, int(sy) - 2), arrow)
            if last is not None and t < fade and not same:
                im = Image.blend(last, im, ease(t / fade))
            draw(im.copy(), done + t)
        last, done = im, done + secs
        if name == "pc_ok":
            cover(last).save(out / f"demo-{lang}.webp", quality=82, method=6)

    closing = card([("sheepdog", 440, 92, INK), (w["end"][0], 552, 48, INK), (w["end"][1], 626, 32, SOFT), ("sheepdog.paps.jp", 720, 36, DEEP)], 210)
    for f in range(round(end * FPS)):
        t = f / FPS
        draw((Image.blend(last, closing, ease(t / .6)) if t < .6 else closing).copy(), done + t)
    proc.stdin.close()
    if proc.wait():
        sys.exit("ffmpeg failed")
    print(f"{lang}: {total:.1f} s, {(out / f'demo-{lang}.mp4').stat().st_size // 1024} KB")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lang", choices=tuple(WORDS))
    ap.add_argument("--keep", help="a folder for the photographs (default: a temporary one)")
    ap.add_argument("--film-only", action="store_true", help="from the photographs already in --keep")
    ap.add_argument("--photos-only", action="store_true", help="no film: only the photographs, in --keep")
    ap.add_argument("--out", default=str(OUT))
    a = ap.parse_args()
    if not a.lang:              # each language by itself, all at once
        rest = sys.argv[1:]
        ps = [subprocess.Popen([sys.executable, __file__, "--lang", x, *rest]) for x in WORDS]
        sys.exit(max(p.wait() for p in ps))
    tmp = Path(a.keep or tempfile.mkdtemp(prefix="sd-film-"))
    (tmp / a.lang).mkdir(parents=True, exist_ok=True)
    if not a.film_only:
        up, pc = start_pc_page(PORTS[a.lang])
        work = Path(tempfile.mkdtemp(prefix="sd-film-db-"))
        start_server(PORTS[a.lang] + 1, work)
        asyncio.run(photograph(a.lang, up, pc, tmp))
    if not a.photos_only:
        film(a.lang, tmp, Path(a.out))


if __name__ == "__main__":
    main()
