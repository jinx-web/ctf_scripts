#!/usr/bin/env python3
"""See exactly what a regex does with the nasty inputs: newlines, spaces,
unicode lookalikes, URL encoding, prefix/suffix stuffing.

  python regex_lab.py "^[a-z]+$"
  python regex_lab.py --preset flag --payload "flag{abc}"
  python regex_lab.py --preset email

Key lesson it prints: re.match() is anchored at the start only, re.search()
matches anywhere, and '$' also matches just before a trailing newline.
"""
import argparse
import re
import sys
from urllib.parse import quote

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

PRESETS = {
    "flag": r"[A-Za-z0-9_]+\{[^}]{3,}\}",
    "email": r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}",
    "numeric": r"\d+",
    "username": r"[A-Za-z0-9_]{3,16}",
    "path": r"/[A-Za-z0-9_./-]*",
    "url": r"https?://[^\s]+",
    "jwt": r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
}

SUFFIXES = ["", "\n", "\r\n", " ", "\t", "\x00", "\u200b", "\ufeff", "\n\n"]
PREFIXES = ["", " ", "\n", "x", "0"]


def build_cases(payload):
    cases = []
    for prefix in PREFIXES:
        for suffix in SUFFIXES:
            cases.append((f"prefix={prefix!r} suffix={suffix!r}", prefix + payload + suffix))

    cases.extend([
        ("upper", payload.upper()),
        ("lower", payload.lower()),
        ("reversed", payload[::-1]),
        ("url-encoded", quote(payload, safe="")),
        ("double-encoded", quote(quote(payload, safe=""), safe="")),
        ("dotless i", payload.replace("i", "\u0131")),
        ("fullwidth", "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in payload)),
        ("homoglyph a", payload.replace("a", "\u0430")),
        ("zero-width split", "\u200b".join(payload)),
        ("nul injected", payload[:1] + "\x00" + payload[1:]),
        ("newline injected", payload[:1] + "\n" + payload[1:]),
        ("repeated", payload * 3),
        ("sql-ish", payload + "' OR '1'='1"),
        ("template", "{{" + payload + "}}"),
    ])
    return cases


def main():
    ap = argparse.ArgumentParser(description="Regex edge-case laboratory")
    ap.add_argument("pattern", nargs="?", help="regex, e.g. '^[a-z]+$'")
    ap.add_argument("--preset", choices=sorted(PRESETS))
    ap.add_argument("--payload", default="abc123", help="base value to mutate (default abc123)")
    ap.add_argument("--quiet", action="store_true", help="only show cases where the result changes")
    args = ap.parse_args()

    if args.preset:
        pattern = PRESETS[args.preset]
        print(f"preset {args.preset}: {pattern}")
    elif args.pattern:
        pattern = args.pattern
    else:
        sys.exit("give a pattern or --preset")

    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        sys.exit(f"bad regex: {exc}")

    print(f"payload: {args.payload!r}\n")
    print("case".ljust(34), "search".ljust(7), "fullmatch".ljust(10), "match")

    for label, value in build_cases(args.payload):
        found = compiled.search(value)
        full = compiled.fullmatch(value)
        if args.quiet and not (found or full):
            continue
        preview = found.group(0).replace("\n", "\\n") if found else "-"
        print(f"{label:<34} {str(bool(found)):<7} {str(bool(full)):<10} {preview!r}")

    print("\nNotes:")
    print("  re.match() anchors only at the start; re.search() matches anywhere.")
    print("  '$' matches before a trailing \\n - use \\Z for the true end of string.")
    print("  If the server validates with '^...$' but stores the raw value, a trailing \\n often slips through.")
    print("  If validation is client-side, delete it in Burp and send the raw value.")


if __name__ == "__main__":
    main()
