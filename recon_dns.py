#!/usr/bin/env python3
"""Recon pass: robots/sitemap/security.txt, DNS records, and hidden paths.

  python recon_dns.py https://target.tld
  python recon_dns.py target.tld --wordlist wordlists/paths.txt --threads 16
"""
import argparse
import re
import secrets
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_PATHS = """robots.txt
sitemap.xml
security.txt
.well-known/security.txt
humans.txt
.git/HEAD
.git/config
.env
.env.bak
config.php.bak
backup.zip
backup.tar.gz
db.sql
admin
administrator
login
dashboard
api
api/v1
api/docs
swagger.json
openapi.json
graphql
debug
server-status
phpinfo.php
console
actuator
actuator/env
metrics
health
uploads
files
static
assets
test
dev
staging
internal
private
secret
flag
flag.txt
robots.txt.bak
.DS_Store
web.config
crossdomain.xml
""".strip().splitlines()

INTERESTING = {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}
HEADERS = {"User-Agent": "Mozilla/5.0 (recon)"}


def get(session, url, timeout=8):
    try:
        return session.get(url, timeout=timeout, allow_redirects=False, headers=HEADERS)
    except requests.RequestException:
        return None


def show_file(session, base, path, limit=40):
    url = urljoin(base, path)
    r = get(session, url)
    if r is None or r.status_code != 200 or not r.text.strip():
        return
    print(f"\n=== {path} ({r.status_code}, {len(r.content)} bytes) ===")
    for line in r.text.splitlines()[:limit]:
        if line.strip():
            print("  " + line.strip()[:200])
    if path.endswith("sitemap.xml"):
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)
        for loc in locs[:limit]:
            print(f"  loc: {loc}")


def dns_via_dnspython(host):
    try:
        import dns.resolver
    except ImportError:
        return None

    records = {}
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(host, rtype, lifetime=5)
        except Exception:
            continue
        values = []
        for answer in answers:
            text = str(answer).strip().strip('"')
            if text:
                values.append(text)
        if values:
            records[rtype] = values
    return records


def dns_via_nslookup(host):
    records = {}
    for rtype in ("A", "CNAME", "MX", "NS", "TXT"):
        try:
            proc = subprocess.run(
                ["nslookup", f"-type={rtype}", host],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        out = proc.stdout or ""
        if rtype == "A":
            if "Name:" in out:
                out = out.split("Name:", 1)[1]
                values = re.findall(r"Address(?:es)?:\s*([0-9a-fA-F:.]+)", out)
            else:
                # first Address: line is the resolver itself, not an answer
                values = re.findall(r"Address(?:es)?:\s*([0-9a-fA-F:.]+)", out)[1:]
        elif rtype == "TXT":
            values = re.findall(r'"([^"]{1,300})"', out)
        elif rtype == "CNAME":
            values = re.findall(r"canonical name\s*=\s*(\S+?)\.?$", out, re.M)
        else:
            values = re.findall(r"(?:mail exchanger|nameserver)\s*=\s*(\S+?)\.?$", out, re.M)
        values = sorted({v.rstrip(".") for v in values if v})
        if values:
            records[rtype] = values
    return records


def main():
    ap = argparse.ArgumentParser(description="Web + DNS recon for CTF targets")
    ap.add_argument("target", help="URL or hostname")
    ap.add_argument("--wordlist", help="path wordlist (one per line)")
    ap.add_argument("--threads", type=int, default=12)
    ap.add_argument("--timeout", type=float, default=8)
    args = ap.parse_args()

    raw = args.target
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = parsed.hostname
    base = f"{parsed.scheme}://{parsed.netloc}"

    print(f"target: {base}  host: {host}")

    try:
        print(f"resolved: {socket.gethostbyname(host)}")
    except OSError as exc:
        print(f"resolve failed: {exc}")

    records = dns_via_dnspython(host)
    if records is None:
        print("(dnspython not installed, using nslookup)")
        records = dns_via_nslookup(host)
    if records:
        print("\nDNS:")
        for rtype, values in records.items():
            print(f"  {rtype}: {', '.join(values[:8])}")

    session = requests.Session()
    for path in ("robots.txt", "sitemap.xml", ".well-known/security.txt", "security.txt", "humans.txt"):
        show_file(session, base, path)

    paths = DEFAULT_PATHS
    if args.wordlist:
        paths = [p.strip() for p in open(args.wordlist, encoding="utf-8", errors="replace") if p.strip()]

    random_path = f"nope-{secrets.token_hex(6)}"
    soft = get(session, urljoin(base, random_path), args.timeout)
    soft_len = len(soft.content) if soft is not None else 0
    print(f"\nsoft-404 baseline: {random_path} -> {getattr(soft, 'status_code', 'n/a')} ({soft_len} bytes)")

    def probe(path):
        url = urljoin(base, path.lstrip("/"))
        r = get(session, url, args.timeout)
        if r is None:
            return None
        return path, r

    hits = []
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        for result in pool.map(probe, paths):
            if result is None:
                continue
            path, r = result
            length = len(r.content)
            if r.status_code not in INTERESTING:
                continue
            if r.status_code == 200 and abs(length - soft_len) <= 20:
                continue
            hits.append((path, r.status_code, length, r.headers.get("location", "")))

    if hits:
        print(f"\nInteresting paths ({len(hits)}):")
        for path, status, length, location in sorted(hits, key=lambda h: h[1]):
            extra = f" -> {location}" if location else ""
            print(f"  {status}  {length:>7}  /{path.lstrip('/')}{extra}")
    else:
        print("\nno interesting paths from the wordlist")

    print("\nNext: run web_scraper.py on anything that returned 200, then check Burp's sitemap.")


if __name__ == "__main__":
    main()
