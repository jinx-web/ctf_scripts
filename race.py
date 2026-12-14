#!/usr/bin/env python3
"""Fire N identical requests at the same instant - for coupons, OTPs, votes,
withdrawals, or anything where the server checks-then-writes.

  python race.py "http://t.tld/api/redeem" -n 20 --cookie "session=abc"
  python race.py "http://t.tld/api/transfer" --method POST --data 'amount=100' -n 30
"""
import argparse
import hashlib
import sys
import threading
from collections import Counter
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


def main():
    ap = argparse.ArgumentParser(description="Concurrent replay / race condition probe")
    ap.add_argument("url")
    ap.add_argument("-n", "--count", type=int, default=20)
    ap.add_argument("--method", default="POST")
    ap.add_argument("--data", help="raw body (form or JSON string)")
    ap.add_argument("--json", action="store_true", help="send --data as JSON")
    ap.add_argument("--cookie")
    ap.add_argument("-H", "--header", action="append", metavar="K: V")
    ap.add_argument("--timeout", type=float, default=15)
    args = ap.parse_args()

    headers = {"User-Agent": "Mozilla/5.0 (race)"}
    headers.update(parse_headers(args.header))
    cookies = parse_cookie(args.cookie)

    barrier = threading.Barrier(args.count)

    def fire(index):
        local = requests.Session()
        local.headers.update(headers)
        local.cookies.update(cookies)
        payload = args.data
        if args.json and payload:
            try:
                import json
                payload = json.dumps(json.loads(payload))
            except Exception:
                pass
        barrier.wait(timeout=30)
        try:
            if args.json:
                response = local.request(args.method, args.url, data=payload,
                                         headers={**headers, "Content-Type": "application/json"},
                                         timeout=args.timeout)
            else:
                response = local.request(args.method, args.url, data=payload,
                                         headers=headers, timeout=args.timeout)
            return index, response.status_code, len(response.content), response.text
        except requests.RequestException as exc:
            return index, "ERR", 0, str(exc)

    print(f"{args.method} {args.url}  x{args.count} simultaneously\n")

    with ThreadPoolExecutor(max_workers=args.count) as pool:
        results = list(pool.map(fire, range(args.count)))

    statuses = Counter(status for _, status, _, _ in results)
    lengths = Counter(length for _, _, length, _ in results)
    bodies = Counter(hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:10]
                     for _, _, _, body in results)

    print("status distribution:", dict(statuses))
    print("length distribution:", dict(lengths))
    print(f"distinct bodies: {len(bodies)}")
    for digest, count in bodies.most_common():
        print(f"  {digest}  x{count}")

    interesting = [r for r in results if r[1] not in (200, 201) or len(bodies) > 1]
    if len(bodies) > 1 or len(statuses) > 1:
        print("\n!! responses are not uniform - likely race window or rate limiting")
        for index, status, length, body in results[:6]:
            print(f"--- request {index}: {status} {length} bytes ---")
            print("  " + " ".join(body.split())[:250])
    else:
        print("\nall responses identical. Try a bigger -n, or check whether the action is idempotent.")

    print("\nIn Burp: send the request to Repeater, duplicate the tab ~20x, then use"
          "\n'Send group in parallel' (single-packet attack) - that is the strongest version of this test.")


if __name__ == "__main__":
    main()
