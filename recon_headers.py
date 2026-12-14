import ssl
import socket
import sys
from urllib.parse import urlparse

import requests

SEC_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
]


def inspect_tls(host, port):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                print(f"\nTLS: {ssock.version()} | {ssock.cipher()[0]}")
                print(f"Expires: {cert.get('notAfter', 'n/a')}")
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                if sans:
                    print(f"SANs: {', '.join(sans[:10])}")
    except Exception as e:
        print(f"\nTLS check failed: {e}")


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <url>")
        sys.exit(1)

    url = sys.argv[1]
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    r = requests.get(url, allow_redirects=True, timeout=10)

    if r.history:
        print("Redirects:")
        for hop in r.history:
            print(f"  {hop.status_code} {hop.url} -> {hop.headers.get('location')}")

    print(f"Final: {r.status_code} {r.url} ({len(r.content)} bytes)")

    print("\nHeaders:")
    custom = []
    for k, v in r.headers.items():
        print(f"  {k}: {v}")
        if k.lower().startswith("x-"):
            custom.append(f"{k}: {v}")

    if custom:
        print("\nCustom X- headers:")
        for h in custom:
            print(f"  {h}")

    print("\nMissing security headers:")
    lower = {k.lower() for k in r.headers}
    for h in SEC_HEADERS:
        if h not in lower:
            print(f"  {h}")

    if r.cookies:
        print("\nCookies:")
        for c in r.cookies:
            flags = []
            if c.secure:
                flags.append("Secure")
            if c.has_nonstandard_attr("HttpOnly") or "httponly" in {
                k.lower() for k in c._rest
            }:
                flags.append("HttpOnly")
            samesite = c._rest.get("SameSite") or c._rest.get("samesite")
            if samesite:
                flags.append(f"SameSite={samesite}")
            print(f"  {c.name}={c.value[:40]} [{', '.join(flags) or 'no flags'}]")

    parsed = urlparse(r.url)
    if parsed.scheme == "https":
        inspect_tls(parsed.hostname, parsed.port or 443)


if __name__ == "__main__":
    main()
