#!/usr/bin/env python3
"""Discover hidden parameters in the query string, body, JSON, headers or cookies.

  python param_fuzz.py "http://t.tld/page" --cookie "session=abc"
  python param_fuzz.py "http://t.tld/login" --data "user=admin&pass=x"
  python param_fuzz.py "http://t.tld/api/me" --data '{"id":1}' --json -H "Authorization: Bearer x"
  python param_fuzz.py "http://t.tld/" --where headers,cookies
  python param_fuzz.py "http://t.tld/" --values 1,true,admin --wordlist params.txt

Each candidate is added with a value and the response is diffed against the
baseline. Reflected input is normalised away, so an echo of your own parameter
does not count as a hit - a real change in status/size/body does.
"""
import argparse
import hashlib
import json as jsonlib
import secrets
import sys
import time
from urllib.parse import quote

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

PARAMS = """
debug test admin is_admin isadmin role user username id page file path url redirect
next callback jsonp format output view template lang include src source cmd exec ping
host ip port data q query search token key api_key access_token auth password pass
email name action method mode env config setting flag backdoor secret dev development
staging preview beta raw download upload filename dir folder doc pdf export print
cache nocache bypass disable enable verbose trace log sql filter sort order limit
offset size callback_url webhook proxy target dest to from internal
""".split()

HEADERS = [
    "X-Forwarded-For", "X-Real-IP", "X-Originating-IP", "X-Client-IP", "X-Remote-Addr",
    "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-User", "X-Remote-User",
    "X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override", "X-Method-Override",
    "X-Debug", "X-Admin", "X-Is-Admin", "X-Backdoor", "X-Dev", "X-Internal",
    "X-Token", "X-Api-Key", "X-Auth", "X-User", "X-Role", "X-Env",
    "Debug", "Admin", "Internal", "Dev", "Role", "User", "Token", "Api-Key",
]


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


def with_query(url, name, value):
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}{quote(str(name))}={quote(str(value))}"


def fingerprint(response, tokens):
    body = response.text
    for token in tokens:
        if token:
            body = body.replace(token, "")
    return response.status_code, len(body), hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:12]


def main():
    ap = argparse.ArgumentParser(description="Hidden parameter / header / cookie discovery")
    ap.add_argument("url")
    ap.add_argument("--data", help="base body (form or JSON)")
    ap.add_argument("--json", action="store_true", help="treat --data as JSON and fuzz its keys")
    ap.add_argument("--method", help="default GET, or POST when --data is given")
    ap.add_argument("--cookie", help='"a=b; c=d"')
    ap.add_argument("-H", "--header", action="append", metavar="K: V")
    ap.add_argument("--where", help="comma list: query,body,json,headers,cookies "
                                    "(default query, plus body/json when --data is given)")
    ap.add_argument("--values", default="1", help='comma list, e.g. "1,true,admin" (default 1)')
    ap.add_argument("--wordlist", help="parameter names, one per line")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--show", action="store_true", help="print a body snippet for flagged rows")
    ap.add_argument("--allow-redirects", action="store_true")
    args = ap.parse_args()

    if args.where:
        locations = [item.strip() for item in args.where.split(",") if item.strip()]
    else:
        locations = ["query"]
        if args.data:
            locations.append("json" if args.json else "body")
    for location in locations:
        if location not in {"query", "body", "json", "headers", "cookies"}:
            sys.exit(f"unknown --where value: {location}")

    names = list(PARAMS)
    if args.wordlist:
        with open(args.wordlist, encoding="utf-8", errors="replace") as fh:
            names = [line.strip() for line in fh if line.strip()]
    values = [item.strip() for item in args.values.split(",") if item.strip()]

    base_headers = parse_headers(args.header)
    base_cookies = parse_cookie(args.cookie)
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (param-fuzz)"})
    method = args.method or ("POST" if args.data else "GET")

    def fetch(location, name=None, value=None):
        url, data = args.url, args.data
        headers = dict(base_headers)
        cookies = dict(base_cookies)
        tokens = set()

        if name is not None:
            pair = f"{name}={value}"
            if location == "query":
                url = with_query(url, name, value)
                tokens.update({str(name), pair, quote(pair)})
            elif location == "body":
                data = (data + "&" if data else "") + pair
                tokens.update({str(name), pair, quote(pair)})
            elif location == "json":
                try:
                    obj = jsonlib.loads(data or "{}")
                except jsonlib.JSONDecodeError:
                    sys.exit("--json needs valid JSON in --data")
                try:
                    typed = jsonlib.loads(str(value))
                except jsonlib.JSONDecodeError:
                    typed = str(value)
                obj[name] = typed
                data = jsonlib.dumps(obj)
                tokens.update({str(name), jsonlib.dumps(typed), f'"{name}"'})
            elif location == "headers":
                headers[name] = str(value)
                tokens.update({str(name), str(value)})
            elif location == "cookies":
                cookies[name] = str(value)
                tokens.update({str(name), str(value)})

        if args.delay:
            time.sleep(args.delay)
        response = session.request(
            method, url, data=data, headers=headers, cookies=cookies,
            timeout=args.timeout, allow_redirects=args.allow_redirects,
        )
        return response, tokens

    base_response, _ = fetch(None)
    base = fingerprint(base_response, set())
    print(f"baseline: {base[0]} {base[1]} bytes sha={base[2]}  ({method} {args.url})")
    print(f"locations: {', '.join(locations)}   values: {values}\n")

    for location in locations:
        noise_name = f"zz{secrets.token_hex(4)}"
        noise_response, _ = fetch(location, noise_name, values[0])
        candidate_names = HEADERS if location == "headers" else names

        print(f"--- {location} ({len(candidate_names)} names) ---")
        print(f"{'param':<28} {'value':<8} {'status':<7} {'bytes':<8} note")
        hits = 0
        for name in candidate_names:
            for value in values:
                try:
                    response, tokens = fetch(location, name, value)
                except requests.RequestException as exc:
                    print(f"{name:<28} {value:<8} ERR     -        {str(exc)[:50]}")
                    continue
                status, length, digest = fingerprint(response, tokens)
                base_norm = fingerprint(base_response, tokens)
                noise_norm = fingerprint(noise_response, tokens)
                if (status, length, digest) in {base_norm, noise_norm}:
                    continue
                hits += 1
                note = "DIFF"
                if 200 <= status < 300:
                    note = "DIFF 2xx"
                elif status in (301, 302, 303, 307, 308):
                    note = "DIFF redirect"
                print(f"{name:<28} {value:<8} {status:<7} {length:<8} {note}")
                if args.show:
                    snippet = " ".join(response.text.split())[:200]
                    print(f"    {snippet}")
        if not hits:
            print("  (no differences)")
        print()

    print("A DIFF row is a lead: open it in Burp, compare against the baseline, and")
    print("check if it unlocks something (debug output, admin view, different user).")


if __name__ == "__main__":
    main()
