#!/usr/bin/env python3
"""The picture shown when somebody passes on an address of the website (og:image), in the three languages.

    python tools/og_images.py                 -> server/site/static/og-<lang>.png (1200 x 630)

Its words are those of the home page (server/site/lang), the screen in it is home-<lang>.webp. Run it again when
either changes. Needs Chrome (or Edge) and the Python packages of tools/demo_video.py."""
import asyncio
import html
import io
import json
import tempfile
from pathlib import Path

import demo_video as film

SITE = film.ROOT / "server" / "site"
SIZE = (1200, 630)
SAYS = ("Finds suspicious activity on your PC, and tells you.", "A lightweight, open source EDR for Windows")
FREE = {"ja": "見守りは無料", "en": "Monitoring is free", "ko": "모니터링은 무료"}
PAGE = """<!doctype html><html lang="{lang}"><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0}} body{{width:1200px;height:630px;overflow:hidden;background:#fff;color:#1b2b2b;font-family:"Segoe UI","Yu Gothic UI","Malgun Gothic",sans-serif;border-top:14px solid #009B9A;padding:44px 64px 0}}
.b{{display:flex;align-items:center;gap:16px;font-size:40px;font-weight:700}} .b img{{width:58px;height:58px}}
h1{{margin:22px 0 10px;font-size:43px;line-height:1.35;text-wrap:balance}} p{{font-size:26px;color:#40595a}} p b{{color:#006665}}
.s{{display:block;width:1072px;margin-top:30px;border:1px solid #c9d6d6}}
</style><div class="b"><img src="{icon}">sheepdog</div><h1>{h1}</h1><p>{what} <b>&nbsp;{free}</b></p><img class="s" src="{shot}"></html>"""


async def main():
    from PIL import Image
    async with film.Chrome() as c:
        await c("Emulation.setDeviceMetricsOverride", width=SIZE[0], height=SIZE[1], deviceScaleFactor=1, mobile=False)
        for lang in ("ja", "en", "ko"):
            words = json.loads((SITE / "lang" / f"{lang}.json").read_text(encoding="utf-8")) if lang != "en" else {}
            h1, what = (html.escape(words.get(k, k)) for k in SAYS)
            with tempfile.TemporaryDirectory() as d:
                page = Path(d) / "og.html"
                page.write_text(PAGE.format(lang=lang, h1=h1, what=what, free=FREE[lang], icon=(SITE / "static" / "icon.svg").as_uri(),
                                            shot=(SITE / "static" / f"home-{lang}.webp").as_uri()), encoding="utf-8")
                await c.open(page.as_uri())
                await c.shot(Path(d) / "og.png")
                out = SITE / "static" / f"og-{lang}.png"
                Image.open(io.BytesIO((Path(d) / "og.png").read_bytes())).convert("RGB").quantize(128, dither=0).save(out, optimize=True)
                print(out, out.stat().st_size)


if __name__ == "__main__":
    asyncio.run(main())
