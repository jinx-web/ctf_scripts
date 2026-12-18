#!/usr/bin/env python3
"""Everything you want to know about a mystery file, in one shot.

  python file_inspect.py challenge.png
  python file_inspect.py download.bin --grep "flag"

Reports: real type vs extension, hashes, data appended after EOF, embedded
file signatures (binwalk-lite), zero-width/bidi characters, EXIF/PDF metadata,
and flag-looking strings.
"""
import argparse
import hashlib
import re
import sys
import zlib
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / docx / jar"),
    (b"PK\x05\x06", "empty ZIP"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE / Windows executable"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"),
    (b"OggS", "Ogg media"),
    (b"RIFF", "RIFF (wav/avi/webp)"),
    (b"ID3", "MP3 with ID3"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"%!PS", "PostScript"),
    (b"{\\rtf", "RTF"),
    (b"-----BEGIN", "PEM / key / cert"),
    (b"<!DOCTYPE", "HTML"),
    (b"<html", "HTML"),
]

EXT_EXPECT = {
    ".png": "PNG image", ".jpg": "JPEG image", ".jpeg": "JPEG image",
    ".gif": "GIF image", ".pdf": "PDF document", ".zip": "ZIP / docx / jar",
    ".gz": "gzip", ".bz2": "bzip2", ".7z": "7z archive", ".rar": "RAR archive",
    ".exe": "PE / Windows executable", ".dll": "PE / Windows executable",
    ".db": "SQLite database", ".sqlite": "SQLite database",
}

EOF_MARKERS = {
    ".png": b"IEND\xaeB`\x82",
    ".jpg": b"\xff\xd9",
    ".jpeg": b"\xff\xd9",
    ".pdf": b"%%EOF",
    ".zip": b"PK\x05\x06",
    ".gz": None,
    ".gif": b"\x3b",
}

ZERO_WIDTH = {
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ", "\u2060": "WJ",
    "\ufeff": "BOM", "\u00ad": "soft hyphen", "\u202a": "LRE", "\u202b": "RLE",
    "\u202c": "PDF", "\u202d": "LRO", "\u202e": "RLO",
}

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[ -~]{3,120}\}")
KEYWORDS = re.compile(r"(flag|ctf|secret|passw|token|api[_-]?key)", re.I)
ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")


def detect(data):
    for signature, name in MAGIC:
        if data.startswith(signature):
            return name
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar archive"
    return "unknown"


def hashes(data):
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def trailing_data(path, data):
    marker = EOF_MARKERS.get(path.suffix.lower())
    if not marker:
        return None
    index = data.rfind(marker)
    if index == -1:
        return None
    end = index + len(marker)
    if end >= len(data):
        return None
    return data[end:]


def embedded(data):
    found = []
    for signature, name in MAGIC:
        start = 0
        while True:
            index = data.find(signature, start)
            if index == -1:
                break
            if index != 0:
                found.append((index, name))
            start = index + 1
            if len(found) > 40:
                return sorted(found)
    return sorted(found)


def zero_width_hits(text):
    hits = []
    for index, char in enumerate(text):
        name = ZERO_WIDTH.get(char)
        if name:
            context = text[max(0, index - 20):index + 20].replace("\n", "\\n")
            hits.append((index, name, context))
    return hits


def metadata(path):
    suffix = path.suffix.lower()
    if suffix in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".tif", ".tiff", ".bmp"):
        try:
            from PIL import Image
            with Image.open(path) as image:
                print(f"\nImage: {image.format} {image.size} {image.mode}")
                exif = image.getexif()
                if exif:
                    for tag, value in exif.items():
                        print(f"  exif {tag}: {str(value)[:200]}")
                for key, value in image.info.items():
                    if key in ("exif", "icc_profile"):
                        continue
                    print(f"  info {key}: {str(value)[:200]}")
        except ImportError:
            print("\n(Pillow not installed - skipping image metadata)")
        except Exception as exc:
            print(f"\nimage metadata failed: {exc}")
    elif suffix == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(str(path))
            print(f"\nPDF pages: {len(reader.pages)}")
            if reader.metadata:
                for key, value in reader.metadata.items():
                    print(f"  {key}: {str(value)[:300]}")
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
            print(f"  extracted text: {len(text)} chars")
            for match in FLAG_RE.findall(text)[:5]:
                print(f"  PDF FLAG: {match}")
        except ImportError:
            print("\n(pypdf not installed - skipping PDF metadata)")
        except Exception as exc:
            print(f"\nPDF read failed: {exc}")


def main():
    ap = argparse.ArgumentParser(description="File / stego / metadata inspector")
    ap.add_argument("path")
    ap.add_argument("--grep", default="flag", help="keyword to look for in strings (default flag)")
    ap.add_argument("--max-strings", type=int, default=40)
    args = ap.parse_args()

    path = Path(args.path)
    data = path.read_bytes()
    kind = detect(data)

    print(f"file: {path}  ({len(data)} bytes)")
    print(f"detected type: {kind}")

    expected = EXT_EXPECT.get(path.suffix.lower())
    if expected and expected != kind:
        print(f"!! extension says {expected} but content is {kind} - renamed or polyglot")
    elif not path.suffix:
        print("   (no extension - use the detected type)")

    for name, digest in hashes(data).items():
        print(f"{name:<7} {digest}")

    trail = trailing_data(path, data)
    if trail:
        preview = trail[:120]
        print(f"\n!! {len(trail)} bytes appended after the EOF marker")
        print(f"   {preview!r}")
        if trail.startswith(b"PK"):
            print("   appended data looks like a ZIP - carve it out with dd / foremost")
        if trail[:2] == b"\x1f\x8b":
            print("   appended data looks like gzip - try `gzip -dc` on the tail")
        try:
            print(f"   as text: {trail[:200].decode('utf-8', 'replace')}")
        except Exception:
            pass

    embeds = embedded(data)
    if embeds:
        print(f"\nembedded signatures ({len(embeds)}):")
        for offset, name in embeds[:20]:
            print(f"  0x{offset:08x}  {name}")

    runs = [m.group(0).decode("latin-1") for m in ASCII_RUN.finditer(data)]
    text = "\n".join(runs)

    zw = zero_width_hits(text)
    if zw:
        print(f"\n!! zero-width / bidi characters ({len(zw)}):")
        for index, name, context in zw[:10]:
            print(f"  {name} at char {index}: ...{context}...")
        cleaned = "".join(ch for ch in text if ch not in ZERO_WIDTH)
        print(f"  cleaned copy: {cleaned[:300]!r}")

    flags = sorted(set(FLAG_RE.findall(text)))
    if flags:
        print("\nflag-shaped strings:")
        for flag in flags[:10]:
            print(f"  {flag}")

    keyword_re = re.compile(re.escape(args.grep), re.I) if args.grep else None
    keyword_lines = [line for line in runs
                     if KEYWORDS.search(line) or (keyword_re and keyword_re.search(line))]
    if keyword_lines:
        print(f"\nkeyword strings ({len(keyword_lines)}):")
        for line in keyword_lines[:args.max_strings]:
            print(f"  {line[:200]}")

    metadata(path)

    if data[:2] == b"\x1f\x8b":
        try:
            print("\ngzip contents:\n  " + zlib.decompress(data, 16 + zlib.MAX_WBITS).decode("utf-8", "replace")[:500])
        except Exception:
            pass

    print("\nnext: strings -n 6 file | less   |   exiftool file   |   binwalk -e file   |   zsteg / steghide")


if __name__ == "__main__":
    main()
