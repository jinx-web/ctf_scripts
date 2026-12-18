#!/usr/bin/env python3
"""Pull the useful bits out of a PCAP without clicking around Wireshark.

  python pcap_extract.py capture.pcap
  python pcap_extract.py capture.pcap --grep "flag" --export out/

Uses tshark. If it is not on PATH, install Wireshark or pass --tshark.
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WINDOWS_HINTS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]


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


def run(tshark, pcap, args, label, limit=40):
    cmd = [tshark, "-r", str(pcap)] + args
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"\n=== {label} ===\n  failed: {exc}")
        return ""
    lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
    print(f"\n=== {label} ({len(lines)} lines) ===")
    for line in lines[:limit]:
        print("  " + line[:300])
    if len(lines) > limit:
        print(f"  ... {len(lines) - limit} more")
    if not lines and proc.stderr.strip():
        print("  " + proc.stderr.strip()[:300])
    return proc.stdout or ""


def main():
    ap = argparse.ArgumentParser(description="PCAP quick extractor (tshark wrapper)")
    ap.add_argument("pcap")
    ap.add_argument("--grep", default="flag", help="keyword to search frame data for")
    ap.add_argument("--export", help="directory to export HTTP objects into")
    ap.add_argument("--tshark", help="path to tshark.exe")
    ap.add_argument("--streams", type=int, default=3, help="how many TCP streams to dump")
    args = ap.parse_args()

    pcap = Path(args.pcap)
    if not pcap.exists():
        sys.exit(f"no such file: {pcap}")

    tshark = find_tshark(args.tshark)
    if not tshark:
        print("tshark not found. Install Wireshark, or pass --tshark \"C:\\Program Files\\Wireshark\\tshark.exe\"")
        print("\nManual fallbacks in Wireshark:")
        print("  http.request || http.response")
        print("  dns")
        print("  File > Export Objects > HTTP")
        print("  Follow > TCP Stream")
        return

    print(f"tshark: {tshark}\ncapture: {pcap}")

    run(tshark, pcap, ["-q", "-z", "io,phs"], "protocol hierarchy", limit=60)
    run(tshark, pcap, ["-Y", "http.request", "-T", "fields",
                       "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri"],
        "HTTP requests")
    run(tshark, pcap, ["-Y", "dns.flags.response==0", "-T", "fields", "-e", "dns.qry.name"],
        "DNS queries")
    run(tshark, pcap, ["-Y", "tls.handshake.extensions_server_name", "-T", "fields",
                       "-e", "tls.handshake.extensions_server_name"], "TLS SNI")
    run(tshark, pcap, ["-Y", "http.authorization or http.cookie or urlencoded-form", "-T", "fields",
                       "-e", "http.authorization", "-e", "http.cookie",
                       "-e", "urlencoded-form.key", "-e", "urlencoded-form.value"],
        "credentials / form data")
    run(tshark, pcap, ["-Y", f'frame contains "{args.grep}"', "-T", "fields",
                       "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "frame.protocols"],
        f'frames containing "{args.grep}"')

    if args.export:
        out = Path(args.export)
        out.mkdir(parents=True, exist_ok=True)
        run(tshark, pcap, ["--export-objects", f"http,{out}"], "exported HTTP objects", limit=20)
        run(tshark, pcap, ["--export-objects", f"smb,{out}"], "exported SMB objects", limit=20)
        print(f"\nexported files in: {out.resolve()}")
        for item in sorted(out.rglob("*")):
            if item.is_file():
                print(f"  {item.name} ({item.stat().st_size} bytes)")

    stream_out = run(tshark, pcap, ["-Y", "tcp", "-T", "fields", "-e", "tcp.stream"],
                     "TCP stream indexes", limit=20)
    stream_ids = sorted({int(value) for line in stream_out.splitlines()
                         for value in [line.strip()] if value.isdigit()})
    if not stream_ids:
        print("\n(no TCP streams in this capture)")
    for index in stream_ids[:args.streams]:
        run(tshark, pcap, ["-q", "-z", f"follow,tcp,ascii,{index}"], f"TCP stream {index}", limit=60)

    print("\nAlso try in Wireshark: Statistics > Conversations, then right-click > Apply as Filter.")


if __name__ == "__main__":
    main()
