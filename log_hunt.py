#!/usr/bin/env python3
"""Summarise an access log and surface the suspicious lines.

  python log_hunt.py access.log
  python log_hunt.py traffic.csv

Works on Apache/Nginx combined logs and falls back to a loose scan for
anything else (CSV, JSON lines, syslog).
"""
import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

SENSITIVE = re.compile(
    r"(admin|\.env|\.git|backup|config|passwd|shadow|\.ssh|wp-admin|phpmyadmin"
    r"|actuator|swagger|graphql|debug|console|\.bak|\.sql|\.zip|flag)", re.I
)
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[ -~]{3,120}\}")
B64ISH = re.compile(r"[?&][^=]+=([A-Za-z0-9+/_-]{16,}={0,2})")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_line(line):
    match = COMBINED.match(line)
    if not match:
        return None
    data = match.groupdict()
    data["status"] = int(data["status"])
    data["size"] = int(data["size"]) if str(data["size"]).isdigit() else 0
    data["ua"] = data.get("ua") or ""
    return data


def analyse_csv(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
    print(f"CSV rows: {len(rows)}")
    if not rows:
        return
    print("columns:", ", ".join(reader.fieldnames or []))
    for column in reader.fieldnames or []:
        values = Counter(row.get(column, "") for row in rows)
        if len(values) <= 12:
            print(f"\n{column} distribution:")
            for value, count in values.most_common(12):
                print(f"  {count:>5}  {value[:80]}")
        else:
            print(f"\n{column}: {len(values)} distinct (sample: {list(values)[:5]})")
    hits = [line for line in rows if any(FLAG_RE.search(str(v)) for v in line.values())]
    for row in hits[:10]:
        print("\nFLAG row:", row)


def main():
    ap = argparse.ArgumentParser(description="Access log / CSV anomaly hunter")
    ap.add_argument("path")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--show", type=int, default=25, help="how many suspicious lines to print")
    args = ap.parse_args()

    path = Path(args.path)
    if path.suffix.lower() == ".csv":
        analyse_csv(path)
        return

    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    print(f"lines: {len(lines)}")

    entries = []
    unparsed = []
    for line in lines:
        parsed = parse_line(line)
        if parsed:
            entries.append(parsed)
        elif line.strip():
            unparsed.append(line)

    print(f"parsed as combined log: {len(entries)}  (unparsed: {len(unparsed)})")

    if entries:
        ips = Counter(e["ip"] for e in entries)
        paths = Counter(e["path"].split("?")[0] for e in entries)
        statuses = Counter(e["status"] for e in entries)
        methods = Counter(e["method"] for e in entries)
        agents = Counter(e["ua"] for e in entries if e["ua"])

        print("\ntop IPs:")
        for ip, count in ips.most_common(args.top):
            print(f"  {count:>5}  {ip}")
        print("\ntop paths:")
        for p, count in paths.most_common(args.top):
            print(f"  {count:>5}  {p[:100]}")
        print("\nstatus codes:", dict(sorted(statuses.items())))
        print("methods:", dict(methods))
        if agents:
            print("\ntop user agents:")
            for agent, count in agents.most_common(8):
                print(f"  {count:>5}  {agent[:110]}")

        suspicious = []

        for ip, count in ips.items():
            misses = sum(1 for e in entries if e["ip"] == ip and e["status"] in (401, 403, 404))
            if misses >= 5:
                suspicious.append((f"{ip} produced {misses} 401/403/404 responses", None))

        for entry in entries:
            if SENSITIVE.search(entry["path"]) and entry["status"] < 400:
                suspicious.append((f"sensitive path {entry['status']}: {entry['path'][:120]}", entry))
            if len(entry["path"]) > 120:
                suspicious.append((f"very long path ({len(entry['path'])} chars): {entry['path'][:90]}...", entry))
            for encoded in B64ISH.findall(entry["path"]):
                suspicious.append((f"base64-looking param: {encoded[:80]}", entry))
            if entry["status"] == 200 and re.search(r"(admin|actuator|console|debug)", entry["path"], re.I):
                suspicious.append((f"200 on privileged path: {entry['path'][:120]}", entry))

        if suspicious:
            print(f"\n!! suspicious findings ({len(suspicious)}):")
            for note, entry in suspicious[:args.show]:
                print(f"  - {note}")
        else:
            print("\nno obvious anomalies in the parsed lines")

    text = path.read_text(encoding="utf-8-sig", errors="replace")
    flags = sorted(set(FLAG_RE.findall(text)))
    if flags:
        print("\nflag-shaped strings in the file:")
        for flag in flags[:10]:
            print(f"  {flag}")

    b64_values = sorted(set(B64ISH.findall(text)))
    if b64_values:
        print(f"\nbase64-looking values ({len(b64_values)}), try decode_all.py on each:")
        for value in b64_values[:10]:
            print(f"  {value[:100]}")

    if unparsed:
        print(f"\nunparsed line samples ({min(10, len(unparsed))} of {len(unparsed)}):")
        for line in unparsed[:10]:
            print(f"  {line[:200]}")
        extra_ips = Counter(IP_RE.findall("\n".join(unparsed)))
        if extra_ips:
            print("\nIPs seen in unparsed lines:")
            for ip, count in extra_ips.most_common(10):
                print(f"  {count:>5}  {ip}")


if __name__ == "__main__":
    main()
