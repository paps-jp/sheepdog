"""Tell the search engines that take part in IndexNow (Bing, Yandex, Naver, Seznam and the rest) that the
open pages of the website have changed, so they look again without waiting for their own crawl (indexnow.org).

    python tools/indexnow.py                 read SHEEPDOG_PUBLIC_URL and SHEEPDOG_INDEXNOW_KEY, then tell them
    python tools/indexnow.py --dry-run       only print the URLs that would be sent
    python tools/indexnow.py --url https://sheepdog.paps.jp --key <key>

The URLs are the same set the sitemap holds (app/routes/site.py): every open page in the three languages, and
/legal. The key must already be served at https://<host>/<key>.txt (the server does this when
SHEEPDOG_INDEXNOW_KEY is set); otherwise the engines ignore the request. Run it after a deploy that changed a
page. One request may carry at most 10000 URLs; the website has far fewer.
"""
import argparse
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import i18n  # noqa: E402

ENDPOINT = "https://api.indexnow.org/indexnow"      # one endpoint tells every engine that takes part


def urls(base: str) -> list[str]:
    """Every address the sitemap lists: each open page in the three languages, and /legal."""
    out = []
    for page in i18n.open_pages():
        out += [base + i18n.address(page, c) for c in i18n.NAMES]
    out.append(base + "/legal")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default=os.environ.get("SHEEPDOG_PUBLIC_URL", "").strip().rstrip("/"))
    ap.add_argument("--key", default=os.environ.get("SHEEPDOG_INDEXNOW_KEY", "").strip())
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if not a.url.startswith("https://"):
        sys.exit("SHEEPDOG_PUBLIC_URL (or --url) must be an https address, e.g. https://sheepdog.paps.jp")
    if not a.key.isalnum():
        sys.exit("SHEEPDOG_INDEXNOW_KEY (or --key) must be letters and digits")

    want = urls(a.url)
    for u in want:
        print(u)
    if a.dry_run:
        print(f"\n--dry-run: {len(want)} URLs, nothing sent")
        return 0

    host = urlsplit(a.url).netloc
    body = json.dumps({"host": host, "key": a.key,
                       "keyLocation": f"{a.url}/{a.key}.txt", "urlList": want}).encode()
    req = urllib.request.Request(ENDPOINT, data=body, method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            # 200 = taken; 202 = taken, the key is being checked. Both are success
            print(f"\n{ENDPOINT}: {r.status} {r.reason} ({len(want)} URLs for {host})")
    except urllib.error.HTTPError as e:
        # 403 = the key does not match what is served; 422 = a URL is not on this host; 429 = too many
        sys.exit(f"\n{ENDPOINT}: {e.code} {e.reason}\n{e.read().decode(errors='replace')[:500]}")
    except urllib.error.URLError as e:
        sys.exit(f"\ncould not reach {ENDPOINT}: {e.reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
