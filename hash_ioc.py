#!/usr/bin/env python3
"""Hash a file or string, identify the real type, and defang/refang IOCs.

  python hash_ioc.py suspicious.exe
  python hash_ioc.py "http://evil.example.com/payload?id=1"
  python hash_ioc.py --refang "hxxp://evil[.]example[.]com"
"""
import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / docx / jar"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE / Windows executable"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"<html", "HTML"),
    (b"<!DOCTYPE", "HTML"),
    (b"-----BEGIN", "PEM / key / cert"),
]

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def defang(text):
    text = re.sub(r"https?", lambda m: m.group(0).replace("t", "x").replace("T", "X"), text)
    text = text.replace("://", "[://]")
    text = text.replace(".", "[.]")
    return text


def refang(text):
    text = text.replace("[://]", "://").replace("[.]", ".").replace("(.)", ".")
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    text = text.replace("[dot]", ".")
    return text


def identify(data):
    for signature, name in MAGIC:
        if data.startswith(signature):
            return name
    return "unknown / text"


def decode_b64(value):
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(value + "=" * (-len(value) % 4))
            text = raw.decode("utf-8")
            if text.isprintable():
                return text
        except Exception:
            continue
    return None


def main():
    ap = argparse.ArgumentParser(description="Hash + IOC defang helper")
    ap.add_argument("item", help="file path or a string / URL / IP")
    ap.add_argument("--refang", action="store_true", help="treat the input as a defanged IOC")
    args = ap.parse_args()

    path = Path(args.item)
    if path.is_file():
        data = path.read_bytes()
        print(f"file: {path} ({len(data)} bytes)")
        print(f"type: {identify(data)}")
        print(f"md5    {hashlib.md5(data).hexdigest()}")
        print(f"sha1   {hashlib.sha1(data).hexdigest()}")
        print(f"sha256 {hashlib.sha256(data).hexdigest()}")
        print(f"imphash/sha512: {hashlib.sha512(data).hexdigest()[:32]}... (sha512)")
        return

    text = args.item
    if args.refang:
        text = refang(text)

    print(f"value: {text}")
    print(f"sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    print(f"md5    {hashlib.md5(text.encode()).hexdigest()}")

    if URL_RE.search(text) or IP_RE.search(text):
        print(f"defanged: {defang(text)}")

    for ip in IP_RE.findall(text):
        print(f"ip: {ip}")
    for url in URL_RE.findall(text):
        print(f"url: {url}")

    decoded = decode_b64(text.strip())
    if decoded:
        print(f"base64-decoded: {decoded}")


if __name__ == "__main__":
    main()
