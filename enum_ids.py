#!/usr/bin/env python3
"""Hunt IDOR / access-control gaps by walking IDs and diffing responses.

  python enum_ids.py "http://t.tld/api/user/{id}" --range 1-100 --cookie "session=abc"
  python enum_ids.py "http://t.tld/invoice/FUZZ" --wordlist ids.txt -H "Authorization: Bearer x"

Any response that differs from the baseline in status or body size is flagged.
"""
import argparse
import hashlib
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def parse_cookie(raw):
    jar = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            jar[key.strip()] = value.strip()
    return jar


def parse_headers(items):
    headers = {}
    for item in items or []:
        if ":" in item:
            key, value = item.split(":", 1)
            headers[key.strip()] = value.strip()
    return headers


def build(template, value):
    return template.replace("{id}", str(value)).replace("FUZZ", str(value))


def fingerprint(response):
    body = response.content
    return (
        response.status_code,
        len(body),
        hashlib.sha1(body).hexdigest()[:12],
    )


def main():
    ap = argparse.ArgumentParser(description="IDOR / endpoint value enumerator")
    ap.add_argument("template", help="URL containing {id} or FUZZ")
    ap.add_argument("--range", dest="id_range", help="numeric range, e.g. 1-200")
    ap.add_argument("--wordlist", help="values to try, one per line")
    ap.add_argument("--baseline", default="1", help="value used as the known-good baseline")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", help="request body for POST/PUT")
    ap.add_argument("--cookie", help='"a=b; c=d"')
    ap.add_argument("-H", "--header", action="append", metavar="K: V")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--delay", type=float, default=0.0, help="seconds between requests per worker")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--show", action="store_true", help="print a body snippet for flagged rows")
    ap.add_argument("--allow-redirects", action="store_true")
    args = ap.parse_args()

    if not args.id_range and not args.wordlist:
        sys.exit("give --range 1-100 or --wordlist ids.txt")

    values = []
    if args.id_range:
        start, _, end = args.id_range.partition("-")
        values.extend(range(int(start), int(end or start) + 1))
    if args.wordlist:
        with open(args.wordlist, encoding="utf-8", errors="replace") as fh:
            values.extend(line.strip() for line in fh if line.strip())

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (enum)"})
    session.headers.update(parse_headers(args.header))
    if args.cookie:
        session.cookies.update(parse_cookie(args.cookie))

    def fetch(value):
        url = build(args.template, value)
        try:
            if args.delay:
                time.sleep(args.delay)
            return value, session.request(
                args.method, url, data=args.data,
                timeout=args.timeout, allow_redirects=args.allow_redirects,
            )
        except requests.RequestException as exc:
            return value, exc

    base_value, base_response = fetch(args.baseline)
    if isinstance(base_response, Exception):
        sys.exit(f"baseline request failed: {base_response}")

    base = fingerprint(base_response)
    print(f"baseline {base_value}: {base[0]} {base[1]} bytes sha={base[2]}")
    print(f"template: {args.template}\n")

    random_value = f"nope-{secrets.token_hex(5)}"
    _, noise_response = fetch(random_value)
    noise = fingerprint(noise_response) if not isinstance(noise_response, Exception) else (0, 0, "")

    rows = []
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        for value, response in pool.map(fetch, values):
            if isinstance(response, Exception):
                rows.append((value, "ERR", 0, str(response)[:60], ""))
                continue
            status, length, digest = fingerprint(response)
            if (status, length, digest) == base:
                continue
            if (status, length, digest) == noise and status == noise[0]:
                continue
            rows.append((value, status, length, digest, response.text[:300]))

    if not rows:
        print("everything looks identical to the baseline. Widen --range or check your session cookie.")
        return

    print(f"{'value':<28} {'status':<7} {'bytes':<9} sha")
    for value, status, length, digest, _ in rows:
        marker = ""
        if isinstance(status, int) and 200 <= status < 300:
            marker = "  <-- 2xx"
        elif status in (301, 302, 307):
            marker = "  <-- redirect"
        print(f"{str(value):<28} {str(status):<7} {length:<9} {digest}{marker}")

    if args.show:
        print()
        for value, status, length, digest, snippet in rows[:10]:
            print(f"--- {value} ({status}, {length} bytes) ---")
            print("  " + " ".join(snippet.split())[:300] + "\n")


if __name__ == "__main__":
    main()
