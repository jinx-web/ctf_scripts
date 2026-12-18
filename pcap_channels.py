#!/usr/bin/env python3
"""Reassemble covert channels from a PCAP - the "data split across channels" task.

  python pcap_channels.py capture.pcap
  python pcap_channels.py capture.pcap --save out/
  python pcap_channels.py capture.pcap --field tcp.options.timestamp.tsval --filter tcp
  python pcap_channels.py capture.pcap --full

For every suspicious channel (DNS, ICMP payloads, HTTP headers, TLS SNI, TTL,
IP ID, TCP lengths, timing) it collects the values in frame order, joins them
and runs the usual decode cascade: base64, base32, hex, zlib/gzip/bz2, ROT13,
reverse. Numeric channels are also tried as characters / low bytes / deltas.
"""
import argparse
import base64
import binascii
import bz2
import codecs
import gzip
import re
import shutil
import statistics
import subprocess
import sys
import zlib
from collections import defaultdict
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WINDOWS_HINTS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]

# name, display filter, fields (frame.number is added automatically)
CHANNELS = [
    ("dns-query", "dns.flags.response==0", ["dns.qry.name"], "first"),
    ("dns-txt", "dns.txt", ["dns.txt"], "all"),
    ("icmp-data", "icmp && data.data", ["data.data"], "first"),
    ("http-uri", "http.request", ["http.request.uri"], "first"),
    ("http-agent", "http.request", ["http.user_agent"], "first"),
    ("http-referer", "http.request", ["http.referer"], "first"),
    ("http-cookie", "http.request", ["http.cookie"], "first"),
    ("http-host", "http.request", ["http.host"], "first"),
    ("tls-sni", "tls.handshake.extensions_server_name", ["tls.handshake.extensions_server_name"], "first"),
    ("ip-ttl", "ip", ["ip.ttl"], "first"),
    ("ip-id", "ip", ["ip.id"], "first"),
    ("tcp-len", "tcp.len>0", ["tcp.stream", "tcp.len"], "first"),
    ("udp-payload", "udp && data.data", ["data.data"], "first"),
]

MAX_VALUES = 12
MAX_TEXT = 400
HIT_RE = re.compile(r"[A-Za-z0-9_]{2,}\{[^}]{2,}\}")


def find_tshark(explicit=None):
    if explicit:
        return explicit
    found = shutil.which("tshark")
    if found:
        return found
    for hint in WINDOWS_HINTS:
        if Path(hint).exists():
            return hint
    return None


def run_fields(tshark, pcap, display_filter, fields, occurrence="f"):
    cmd = [tshark, "-r", str(pcap)]
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += ["-T", "fields", "-E", "separator=|", "-E", f"occurrence={occurrence}"]
    for field in fields:
        cmd += ["-e", field]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"  tshark failed: {exc}")
        return []
    rows = []
    for line in (proc.stdout or "").splitlines():
        if not line.strip():
            continue
        rows.append([part.strip() for part in line.split("|")])
    return rows


def printable_text(data):
    if not data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    if not text.strip():
        return None
    good = sum(1 for ch in text if 32 <= ord(ch) < 127 or ch in "\r\n\t")
    if good / max(1, len(text)) >= 0.9:
        return text
    return None


def _step(name, data):
    if name == "b64":
        stripped = re.sub(rb"\s", b"", data)
        normalized = stripped.replace(b"-", b"+").replace(b"_", b"/")
        try:
            return base64.b64decode(normalized + b"=" * (-len(normalized) % 4))
        except binascii.Error:
            parts = [part for part in normalized.split(b"=") if part]
            if len(parts) > 1:
                return b"".join(
                    base64.b64decode(part + b"=" * (-len(part) % 4)) for part in parts
                )
            raise
    if name == "b32":
        stripped = data.strip().upper()
        return base64.b32decode(stripped + b"=" * (-len(stripped) % 8))
    if name == "hex":
        return binascii.unhexlify(re.sub(rb"[\s:]", b"", data))
    if name == "zlib":
        return zlib.decompress(data)
    if name == "gzip":
        return gzip.decompress(data)
    if name == "bz2":
        return bz2.decompress(data)
    if name == "rot13":
        return codecs.encode(data.decode("latin-1"), "rot13").encode("latin-1")
    if name == "reverse":
        return data[::-1]
    raise ValueError(name)


STEPS = ["b64", "b32", "hex", "zlib", "gzip", "bz2", "rot13", "reverse"]


def try_decodes(data, depth=0, chain=(), seen=None, out=None):
    if out is None:
        out = []
    if seen is None:
        seen = set()
    if depth > 3 or not data or data in seen:
        return out
    seen.add(data)

    text = printable_text(data)
    if text and chain:
        out.append((" -> ".join(chain), text))
    if depth == 3:
        return out

    for name in STEPS:
        try:
            decoded = _step(name, data)
        except Exception:
            continue
        if decoded and decoded != data:
            try_decodes(decoded, depth + 1, chain + (name,), seen, out)
    return out


def assemble(values):
    """Yield (label, bytes) candidate streams from an ordered list of values."""
    vals = [value for value in values if value]
    if not vals:
        return []
    candidates = [("joined", "".join(vals).encode("latin-1", "replace")),
                  ("joined-space", " ".join(vals).encode("latin-1", "replace"))]

    if all("." in value for value in vals):
        candidates.append(("first-labels",
                           "".join(value.split(".")[0] for value in vals).encode()))

    hex_like = all(re.fullmatch(r"[0-9a-fA-F:\s]+", value) for value in vals)
    if hex_like:
        digits = "".join(re.sub(r"[\s:]", "", value) for value in vals)
        if len(digits) % 2 == 0:
            try:
                candidates.append(("hex-joined", bytes.fromhex(digits)))
            except ValueError:
                pass

    if all(re.fullmatch(r"-?\d+", value) for value in vals):
        nums = [int(value) for value in vals]
        candidates.append(("chr", "".join(chr(n) for n in nums if 32 <= n < 127).encode()))
        candidates.append(("low-byte", bytes(n & 0xFF for n in nums)))
        deltas = [b - a for a, b in zip(nums, nums[1:])]
        candidates.append(("deltas", "".join(chr(abs(d)) for d in deltas if 32 <= abs(d) < 127).encode()))
    return candidates


def show_channel(name, values, save_dir, full):
    print(f"\n=== {name} ({len(values)} values) ===")
    if not values:
        print("  (none)")
        return []
    preview = ", ".join(value[:60] for value in values[:MAX_VALUES])
    print(f"  first: {preview}" + ("" if len(values) <= MAX_VALUES else f" ... +{len(values) - MAX_VALUES}"))

    seen_texts = set()
    saved = []
    hits = []
    for label, data in assemble(values):
        if not data:
            continue
        shown = data.decode("latin-1", "replace")
        print(f"  [{label}] {shown[:MAX_TEXT]}" + ("" if full or len(shown) <= MAX_TEXT else "..."))
        if HIT_RE.search(shown):
            hits.append((name, label, HIT_RE.search(shown).group(0)))
        saved.append((label, data))
        for chain, text in try_decodes(data):
            cleaned = text.strip().replace("\r", "\\r").replace("\n", "\\n")
            key = (chain, cleaned[:120])
            if key in seen_texts or not cleaned:
                continue
            seen_texts.add(key)
            line = f"    {chain}: {cleaned}"
            hit = HIT_RE.search(cleaned)
            if hit:
                hits.append((name, chain, hit.group(0)))
                print((line if full else line[:MAX_TEXT]) + "   <== HIT")
            else:
                print(line if full else line[:MAX_TEXT])

    if save_dir:
        out = Path(save_dir)
        out.mkdir(parents=True, exist_ok=True)
        for index, (label, data) in enumerate(saved):
            (out / f"{name}-{index}-{label}.bin").write_bytes(data)
        print(f"  saved to {out.resolve()}")
    return hits


def timing_analysis(tshark, pcap):
    rows = run_fields(tshark, pcap, "tcp", ["frame.number", "tcp.stream", "frame.time_epoch"])
    per_stream = defaultdict(list)
    for row in rows:
        if len(row) < 3 or not row[2]:
            continue
        try:
            per_stream[row[1]].append(float(row[2]))
        except ValueError:
            continue

    print("\n=== tcp timing (binary quantization per stream) ===")
    found = False
    for stream, times in sorted(per_stream.items()):
        times.sort()
        deltas = [round((b - a) * 1000, 1) for a, b in zip(times, times[1:])]
        if len(deltas) < 16:
            continue
        found = True
        median = statistics.median(deltas)
        bits = "".join("1" if delta > median else "0" for delta in deltas)
        chars = []
        for index in range(0, len(bits) - 7, 8):
            value = int(bits[index:index + 8], 2)
            if 32 <= value < 127:
                chars.append(chr(value))
        print(f"  stream {stream}: {len(deltas)} gaps, median {median}ms")
        print(f"    deltas(ms): {deltas[:24]}{' ...' if len(deltas) > 24 else ''}")
        print(f"    bits>median: {bits[:64]}{' ...' if len(bits) > 64 else ''}")
        print(f"    as ascii:    {''.join(chars)!r}")
    if not found:
        print("  (no stream with enough packets)")


def main():
    ap = argparse.ArgumentParser(description="Covert-channel extractor for PCAPs (tshark)")
    ap.add_argument("pcap")
    ap.add_argument("--tshark", help="path to tshark.exe")
    ap.add_argument("--filter", help="extra channel: display filter")
    ap.add_argument("--field", action="append", help="extra channel: tshark field (with --filter)")
    ap.add_argument("--save", metavar="DIR", help="write every assembled channel to files")
    ap.add_argument("--full", action="store_true", help="do not truncate long output")
    ap.add_argument("--no-timing", action="store_true", help="skip the timing analysis")
    args = ap.parse_args()

    pcap = Path(args.pcap)
    if not pcap.exists():
        sys.exit(f"no such file: {pcap}")

    tshark = find_tshark(args.tshark)
    if not tshark:
        print("tshark not found. Install Wireshark, or pass --tshark \"C:\\Program Files\\Wireshark\\tshark.exe\"")
        print("\nManual fallbacks in Wireshark: Follow > TCP Stream, Export Objects, Statistics > Conversations.")
        return

    print(f"tshark: {tshark}\ncapture: {pcap}")

    hits = []
    for name, display_filter, fields, occurrence in CHANNELS:
        rows = run_fields(tshark, pcap, display_filter, fields, occurrence)
        values = []
        for row in rows:
            parts = [part for part in row if part]
            if parts:
                values.append(parts[-1])
        if values:
            hits.extend(show_channel(name, values, args.save, args.full))

    if args.field:
        if not args.filter:
            sys.exit("--field needs --filter, e.g. --filter tcp --field tcp.options.timestamp.tsval")
        rows = run_fields(tshark, pcap, args.filter, ["frame.number"] + args.field)
        values = [[part for part in row if part][-1] for row in rows if any(row)]
        hits.extend(show_channel("custom", values, args.save, args.full))

    if not args.no_timing:
        timing_analysis(tshark, pcap)

    print()
    if hits:
        print("=== HITS (flag-like strings) ===")
        for channel, where, value in dict.fromkeys(hits):
            print(f"  {channel} [{where}]: {value}")
    else:
        print("no flag-shaped strings found - the data may be split or encoded in a")
        print("way the cascade missed; try --save and inspect the channel dumps by hand.")

    print("\nNothing decoded? Re-check in Wireshark: Statistics > Protocol Hierarchy, then")
    print("Follow > TCP Stream on each stream and look for one field that varies oddly")
    print("(TTL, IP ID, length, timing, a header) - that is usually the hidden channel.")


if __name__ == "__main__":
    main()
