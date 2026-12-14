import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Comment

KEYWORDS = re.compile(
    r"(flag|ctf|secret|token|api[_-]?key|password|passwd|todo|fixme|debug|internal|admin)",
    re.I,
)
ROUTES = re.compile(r"""["'`](/[a-zA-Z0-9_./:-]{2,80})["'`]""")
JS_COMMENT = re.compile(r"(//[^\n]*|/\*[\s\S]*?\*/)")


def scan_text(label, text, hits):
    for m in KEYWORDS.finditer(text):
        start = max(0, m.start() - 30)
        end = min(len(text), m.end() + 40)
        snippet = " ".join(text[start:end].split())
        hits.append((label, snippet))


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <url> [save_dir]")
        sys.exit(1)

    url = sys.argv[1]
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    save_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    if save_dir:
        save_dir.mkdir(parents=True, exist_ok=True)

    session = requests.Session()
    r = session.get(url, timeout=10)
    r.raise_for_status()
    soup = BeautifulSoup(r.text, "html.parser")

    if save_dir:
        (save_dir / "index.html").write_text(r.text, encoding="utf-8", errors="replace")

    print(f"Scanned: {r.url} ({r.status_code}, {len(r.text)} chars)")

    comments = [c.strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment)) if c.strip()]
    if comments:
        print(f"\nHTML comments ({len(comments)}):")
        for c in comments:
            print(f"  <!-- {c[:200]} -->")

    hidden = soup.find_all("input", {"type": "hidden"})
    if hidden:
        print(f"\nHidden inputs ({len(hidden)}):")
        for inp in hidden:
            print(f"  name={inp.get('name')} value={inp.get('value')}")

    assets = []
    for tag in soup.find_all("script", src=True):
        assets.append(("js", urljoin(r.url, tag["src"])))
    for tag in soup.find_all("link", rel="stylesheet", href=True):
        assets.append(("css", urljoin(r.url, tag["href"])))

    hits = []
    routes = set()
    scan_text("index.html", r.text, hits)
    routes.update(ROUTES.findall(r.text))

    seen = set()
    for kind, asset_url in assets:
        if asset_url in seen:
            continue
        seen.add(asset_url)
        try:
            ar = session.get(asset_url, timeout=10)
            if ar.status_code != 200:
                continue
        except Exception:
            continue

        name = Path(urlparse(asset_url).path).name or f"asset.{kind}"
        if save_dir:
            (save_dir / name).write_text(ar.text, encoding="utf-8", errors="replace")

        if kind == "js":
            try:
                mr = session.head(asset_url + ".map", timeout=5)
                if mr.status_code == 200:
                    print(f"\nSource map found: {asset_url}.map")
            except Exception:
                pass

        for cm in JS_COMMENT.findall(ar.text):
            c = cm.strip()
            if c and len(c) < 200 and not c.startswith("//#"):
                if KEYWORDS.search(c):
                    print(f"\n[{name}] comment: {c}")

        scan_text(name, ar.text, hits)
        routes.update(ROUTES.findall(ar.text))

    if routes:
        filtered = sorted(
            rt for rt in routes
            if not rt.startswith("//") and any(rt.startswith(p) for p in ("/api", "/admin", "/v1", "/v2", "/auth", "/user", "/internal", "/debug", "/upload", "/download", "/export"))
        )
        if filtered:
            print(f"\nInteresting routes ({len(filtered)}):")
            for rt in filtered[:50]:
                print(f"  {rt}")

    if hits:
        print(f"\nKeyword hits ({len(hits)}):")
        shown = set()
        for label, snippet in hits:
            key = (label, snippet)
            if key in shown:
                continue
            shown.add(key)
            print(f"  [{label}] {snippet}")
            if len(shown) >= 40:
                break


if __name__ == "__main__":
    main()
