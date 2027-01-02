#!/usr/bin/env python3
"""Photograph the pages for the manual of the website (server/site/pages/manual), in the three languages.

    python tools/manual_shots.py                       all -> server/site/static/manual/<lang>/<name>.webp
    python tools/manual_shots.py --lang ja --out DIR
    python tools/manual_shots.py --setup DIR           the setup window too: DIR is what scripts/setup-preview.ps1 wrote

The pages are the real ones with made-up data, from the same two servers as the film of the home page
(tools/demo_video.py: 127.0.0.1 only, nothing is installed). The plan is shown with the price given by
--price; nothing is asked of Stripe or of an AI: the reading in the picture is written here."""
import argparse
import asyncio
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import demo_video as film

OUT = film.ROOT / "server" / "site" / "static" / "manual"
PAGES = film.ROOT / "server" / "site" / "pages"
VIEW, SCALE = (1200, 750), 1.4
SETUP = {"1-use": "setup_use", "1-account": "setup_account", "3-consent-local": "setup_consent", "4-code": "setup_code", "6-done-local": "setup_done"}


def sell(price, pack, installers):
    """The plan as it is shown where it is sold; an installer to hand out."""
    from app import ai, billing
    from app.config import settings
    settings.installer_dir = str(installers)
    settings.stripe_key = settings.stripe_webhook_secret = "not-a-key"
    settings.stripe_price_pc, settings.stripe_price_points = "price_pc", "price_points"
    billing.price = lambda which: {"amount": price if which == "price_pc" else pack, "currency": "jpy", "tax": "", "monthly": which == "price_pc"}
    ai.run = lambda *a, **k: None


async def photograph(lang, up, pc, out, price, pack):
    from PIL import Image
    w = film.WORDS[lang]
    pc["contact"] = w["admin"]
    up.current["lang"] = lang
    out.mkdir(parents=True, exist_ok=True)
    org = film.Org(lang)
    from app import ai, voucher
    from app.db import SessionLocal
    from app.models import Agent, Alert, Tenant, User, utcnow

    async with film.Chrome() as c:
        async def shot(name, height=VIEW[1]):
            await c("Emulation.setDeviceMetricsOverride", width=VIEW[0], height=height, deviceScaleFactor=SCALE, mobile=False)
            await asyncio.sleep(.35)
            await c.shot(out / "shot.png")
            Image.open(io.BytesIO((out / "shot.png").read_bytes())).convert("RGB").save(out / f"{name}.webp", quality=80, method=6)
            (out / "shot.png").unlink()

        await c("Emulation.setDeviceMetricsOverride", width=VIEW[0], height=VIEW[1], deviceScaleFactor=SCALE, mobile=False)
        await c("Network.enable")       # without it the next line is not carried out: a page before the login was in the language of this PC
        await c("Network.setExtraHTTPHeaders", headers={"Accept-Language": lang})
        base = f"http://127.0.0.1:{film.PORTS[lang]}/"
        for state, parts in (("ok", ("home", "log", "apps", "net", "guard", "about")), ("found", ("found", "hist")), ("cut", ("cut",))):
            pc["state"] = state
            await c.open(base, 2.2)
            for part in parts:
                await c.js(f"location.hash = '#{part if part not in ('found', 'cut') else 'home'}'; 1")
                await asyncio.sleep(1.6)
                await shot("pc_" + part)

        await c.open(org.base + "/signup")
        await shot("signup", 900)
        await c.open(org.base + "/login")
        await c.js("document.querySelector('#email').value = %s; document.querySelector('#password').value = %s; document.querySelector('main form[action=\"/login\"]').submit(); 1"
                   % (json.dumps(org.login[0]), json.dumps(org.login[1])))
        await asyncio.sleep(1.5)
        await c.open(org.base + "/")
        await shot("home")
        await c.open(org.base + "/pcs/add")
        await shot("add_link")
        await c.open(org.base + "/pcs/add?how=code")
        await c.js("document.querySelector('form[action=\"/pcs/enroll-code\"]').submit(); 1")
        await asyncio.sleep(1)
        await shot("add_code")
        await c.open(org.base + "/settings?s=plan")
        await shot("plan_free")
        org.detect()
        await c.open(org.base + "/alerts")
        await c.js(film.NO_MAIL)
        await shot("alert", 1000)
        await c.open(f"{org.base}/pcs/{org.pc_id}/isolate")
        await shot("isolate")

        # the plan by a voucher, and a reading of that notice, written above
        with SessionLocal() as db:
            tenant = db.query(Tenant).order_by(Tenant.id.desc()).first()
            made = voucher.issue(db, 5, 12)
            code = next(x for x in made if isinstance(x, str))
            db.commit()
        org.post("/settings?s=plan&t=ticket", "/settings/plan/ticket", code=code)
        with SessionLocal() as db:
            tenant = db.get(Tenant, tenant.id)
            tenant.ai_on = 1
            db.commit()
            alert = db.query(Alert).filter(Alert.tenant_id == tenant.id).order_by(Alert.id.desc()).first()
            row, why = ai.request(db, tenant, alert, db.get(Agent, alert.agent_id), db.query(User).filter(User.tenant_id == tenant.id).first().id)
            assert row is not None, why
            row.state, row.verdict, row.done_at, row.model = "done", film.READING["found"][lang]["verdict"], utcnow(), "claude-opus-5-6"
            row.result_json = json.dumps({**film.READING["found"][lang], "partial": False}, ensure_ascii=False)
            db.commit()
        await c.open(org.base + "/settings?s=ai")
        await shot("plan_ai", 900)
        await c.open(org.base + "/alerts")
        await c.js(film.NO_MAIL)
        await shot("plan_reading", 1100)

        await c.open(f"{org.base}/pcs/{org.pc_id}")
        await c.js(film.HIDE_LIVE)
        await shot("pc_page", 900)
        await c.open(org.base + "/search")
        await shot("search")
        await c.open(org.base + "/settings?s=staff")
        await shot("settings")
        org.post(f"/pcs/{org.pc_id}/isolate", f"/pcs/{org.pc_id}/isolate", state="on")
        org.carry_out(True)
        await c.open(f"{org.base}/pcs/{org.pc_id}")
        await c.js(film.HIDE_LIVE)
        await c.js("[...document.querySelectorAll('main form[action$=\"/isolate\"] button')].pop().scrollIntoView({block: 'center'}); 1")
        await shot("undo")


def setup_window(lang, src, out):
    from PIL import Image
    out.mkdir(parents=True, exist_ok=True)
    for name, to in SETUP.items():
        im = Image.open(src / f"{lang}-{name}.png").convert("RGB")
        im.crop((8, 31, im.width - 8, im.height - 8)).save(out / f"{to}.webp", quality=88, method=6)      # without the old frame it is drawn with


def sizes(out):
    """The size of each picture, for the pages (a page that knows it does not jump while it loads)."""
    from PIL import Image
    all_ = {x.name: {f.stem: Image.open(f).size for f in sorted(x.glob("*.webp"))} for x in sorted(out.iterdir()) if x.is_dir()}
    first = next(iter(all_.values()))
    assert all(v == first for v in all_.values()), "the pictures differ between the languages"
    (PAGES / "_shots.html").write_text("{# made by tools/manual_shots.py: the size of each picture of the manual #}\n{% set SHOTS = {\n"
                                       + "".join(f' "{k}": [{w}, {h}],\n' for k, (w, h) in first.items()) + "} %}\n", encoding="utf-8", newline="\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lang", choices=tuple(film.WORDS))
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--setup")
    ap.add_argument("--price", type=int, default=300)
    ap.add_argument("--pack", type=int, default=1000)
    a = ap.parse_args()
    if not a.lang:
        ps = [subprocess.Popen([sys.executable, __file__, "--lang", x, *sys.argv[1:]]) for x in film.WORDS]
        bad = max(p.wait() for p in ps)
        if not bad and Path(a.out) == OUT:
            sizes(Path(a.out))
        sys.exit(bad)
    out = Path(a.out) / a.lang
    if a.setup:
        setup_window(a.lang, Path(a.setup), out)
    up, pc = film.start_pc_page(film.PORTS[a.lang])
    here = Path(tempfile.mkdtemp(prefix="sd-shots-"))
    (here / "sheepdog-setup-1.0.3.exe").write_bytes(b"MZ not a program: only so that the pages offer one")
    film.start_server(film.PORTS[a.lang] + 1, here)
    sell(a.price, a.pack, here)
    asyncio.run(photograph(a.lang, up, pc, out, a.price, a.pack))
    files = list(out.glob("*.webp"))
    print(f"{a.lang}: {len(files)} pictures, {sum(f.stat().st_size for f in files) // 1024} KB")


if __name__ == "__main__":
    main()
