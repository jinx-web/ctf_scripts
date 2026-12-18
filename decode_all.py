#!/usr/bin/env python3
"""Throw a mystery string at every common encoding and show what comes out.

  python decode_all.py "ZmxhZ3tiYXNlNjR9"
  python decode_all.py --file blob.txt --depth 3

Chains are applied recursively, so Base64->Gzip->Hex is found automatically.
"""
import argparse
import base64
import bz2
import codecs
import gzip
import re
import string
import sys
import zlib
from pathlib import Path
from urllib.parse import unquote

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HEX = re.compile(r"^(?:[0-9a-fA-F]{2}[\s:,-]?){4,}$")
PRINTABLE = set(string.printable) - set("\x0b\x0c")

# Lower is better when ranking output.
PRIORITY = {
    "base64": 0, "base32": 0, "hex": 0, "binary": 0, "url": 0, "url-double": 0,
    "gzip": 0, "zlib": 0, "bz2": 0, "base64+gzip": 0, "base64+zlib": 0,
    "hex+gzip": 0, "hex+zlib": 0, "charcodes": 1, "rot13": 1, "reverse": 2,
}
NOISY = ("xor-", "caesar-", "reverse")
KEYWORDS = re.compile(r"(flag|ctf|secret|pass|key|admin|token)", re.I)


def printable_ratio(text):
    if not text:
        return 0.0
    good = 0
    for ch in text:
        code = ord(ch)
        if ch in "\n\r\t" or 0x20 <= code <= 0x7E or code >= 0xA0:
            good += 1
    return good / len(text)


def looks_text(text):
    if len(text) < 4 or printable_ratio(text) < 0.92:
        return False
    ascii_ratio = sum(1 for ch in text if 0x20 <= ord(ch) <= 0x7E or ch in "\n\r\t") / len(text)
    if ascii_ratio < 0.6:
        return False
    return sum(1 for ch in text if ch.isalnum()) >= 3


def safe(fn, value):
    try:
        out = fn(value)
        return out if isinstance(out, str) and out != value else None
    except Exception:
        return None


def as_text(raw):
    for encoding in ("utf-8", "latin-1"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if looks_text(text):
            return text
    return None


def decompress(raw):
    for name, fn in (("gzip", gzip.decompress), ("zlib", zlib.decompress), ("bz2", bz2.decompress)):
        try:
            text = as_text(fn(raw))
            if text:
                return name, text
        except Exception:
            continue
    return None


def b64_candidates(text):
    """Every base64/base32 reading of text, so base32 is not shadowed by base64."""
    if len(text) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", text):
        return []
    compact = re.sub(r"\s", "", text)
    b64_padded = compact + "=" * (-len(compact) % 4)
    b32_padded = compact.upper() + "=" * (-len(compact) % 8)
    candidates = []
    seen = set()
    for label, decoder, value in (
        ("base64", base64.b64decode, b64_padded),
        ("base64", base64.urlsafe_b64decode, b64_padded),
        ("base32", base64.b32decode, b32_padded),
    ):
        try:
            raw = decoder(value)
        except Exception:
            continue
        if len(raw) >= 3 and raw not in seen:
            seen.add(raw)
            candidates.append((label, raw))
    return candidates


def hex_raw(text):
    if not HEX.match(text.strip()):
        return None
    compact = re.sub(r"[\s:,-]", "", text.strip())
    if len(compact) % 2:
        return None
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return None


def try_binary(text):
    bits = re.sub(r"\s", "", text)
    if len(bits) < 8 or len(bits) % 8 or not re.fullmatch(r"[01]+", bits):
        return None
    return "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))


def try_caesar(text):
    results = []
    for shift in range(1, 26):
        out = "".join(
            chr((ord(c) - 65 - shift) % 26 + 65) if c.isupper()
            else chr((ord(c) - 97 - shift) % 26 + 97) if c.islower()
            else c
            for c in text
        )
        results.append((f"caesar-{shift}", out))
    return results


def try_xor(text):
    results = []
    raw = text.encode("utf-8", errors="replace")
    for key in range(1, 256):
        out = bytes(b ^ key for b in raw).decode("latin-1")
        if not out.isascii() or not looks_text(out):
            continue
        if KEYWORDS.search(out):
            results.append((f"xor-0x{key:02x}", out))
            continue
        if re.fullmatch(r"[A-Za-z0-9 ,.'!?;:_-]+", out):
            letters = sum(c.isalpha() for c in out)
            if letters / max(1, len(out)) > 0.8 and re.search(r"[aeiouAEIOU]", out):
                results.append((f"xor-0x{key:02x}", out))
    return results[:6]


def transforms(text):
    out = []
    for label, fn in (("url", unquote), ("url-double", lambda t: unquote(unquote(t)))):
        value = safe(fn, text)
        if value:
            out.append((label, value))

    for label, raw in b64_candidates(text):
        text_value = as_text(raw)
        if text_value:
            out.append((label, text_value))
        packed = decompress(raw)
        if packed:
            out.append((f"{label}+{packed[0]}", packed[1]))

    raw = hex_raw(text)
    if raw:
        text_value = as_text(raw)
        if text_value:
            out.append(("hex", text_value))
        packed = decompress(raw)
        if packed:
            out.append((f"hex+{packed[0]}", packed[1]))

    value = try_binary(text)
    if value:
        out.append(("binary", value))

    if re.fullmatch(r"[\x20-\x7e]+", text):
        out.append(("rot13", codecs.encode(text, "rot13")))
        letters = sum(c.isalpha() for c in text)
        if letters / len(text) >= 0.6:
            out.extend(try_caesar(text))

    out.append(("reverse", text[::-1]))
    out.extend(try_xor(text))

    if "," in text and re.fullmatch(r"[\d,\s]+", text):
        try:
            out.append(("charcodes", "".join(chr(int(p)) for p in text.split(","))))
        except ValueError:
            pass

    return [(label, value) for label, value in out if value and value != text]


def rank(item):
    trail, value, label, depth = item
    score = PRIORITY.get(label, 1 if "base64" in label or "hex" in label else 3)
    score += 4 * sum(trail.count(marker) for marker in NOISY)
    if KEYWORDS.search(value):
        score -= 6
    return score, depth, -len(value)


def main():
    ap = argparse.ArgumentParser(description="Recursive brute-force decoder")
    ap.add_argument("text", nargs="?", help="string to decode")
    ap.add_argument("--file", help="read input from a file instead")
    ap.add_argument("--depth", type=int, default=3)
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()

    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace").strip()
    elif args.text:
        text = args.text
    else:
        text = sys.stdin.read().strip()
    if not text:
        sys.exit("nothing to decode")

    print(f"input ({len(text)} chars): {text[:200]}\n")

    seen = {text}
    frontier = [(text, "input")]
    found = []
    for depth in range(1, max(1, args.depth) + 1):
        nxt = []
        for value, chain in frontier:
            for label, decoded in transforms(value):
                if decoded in seen or len(seen) > 5000:
                    continue
                seen.add(decoded)
                trail = f"{chain} -> {label}"
                nxt.append((decoded, trail))
                if looks_text(decoded):
                    found.append((trail, decoded, label, depth))
            if len(nxt) > 400:
                break
        frontier = nxt
        if not frontier:
            break

    if not found:
        print("no clean text output. Try CyberChef 'Magic' or a single-byte XOR brute force.")
        return

    found.sort(key=rank)
    shown = set()
    for trail, value, label, depth in found:
        key = value.strip()
        if key in shown:
            continue
        shown.add(key)
        preview = value.replace("\n", "\\n")
        print(f"[{trail}]")
        print(f"  {preview[:400]}\n")
        if len(shown) >= args.limit:
            break


if __name__ == "__main__":
    main()
