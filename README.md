# ctf-kit

Offline-ready helper scripts for the hackathon. Everything runs from this folder
with the local venv:

```powershell
cd D:\ctf-kit
.\.venv\Scripts\Activate.ps1
# or call directly:  .\.venv\Scripts\python.exe script.py ...
```

## Scripts

| Script | What it does | Hint it helps with |
|---|---|---|
| `recon_headers.py <url>` | All response headers, custom `X-*`, missing security headers, cookie flags, redirects, TLS cert/SANs | 1, 4 |
| `web_scraper.py <url> [savedir]` | Saves page + JS/CSS, prints HTML/JS comments, hidden inputs, interesting routes, source maps, keyword hits | 1, 5, 6 |
| `recon_dns.py <url>` | robots.txt, sitemap.xml, security.txt, DNS records, hidden-path scan with soft-404 detection | 1, 6 |
| `jwt_tool.py <token>` | Decode, inspect claims/expiry, crack HS256 from wordlist, change claims, re-sign HS256, emit `alg:none` | 4, 5 |
| `decode_all.py "<text>"` | Recursive brute-force decoder: URL, Base64, Base32, Hex, binary, ROT13, Caesar, reverse, single-byte XOR, gzip/zlib/bz2, charcodes | 3, 6 |
| `regex_lab.py "<regex>"` | Shows what a regex matches against newline / space / NUL / unicode / URL-encoded / prefix-suffix mutations | 3 |
| `enum_ids.py "<url-with-{id}>"` | Walks IDs or a wordlist with your cookie/headers and flags any response that differs from baseline (IDOR) | 2, 5 |
| `bypass_tester.py <url>` | Tries IP-spoof headers, `X-Original-URL`, verb tampering, path normalisation tricks; flags different responses | 2, 4 |
| `race.py <url>` | Sends N identical requests at the same instant and shows if responses diverge (double-spend / OTP race) | 2, 4 |
| `file_inspect.py <file>` | Real type vs extension, hashes, appended data after EOF, embedded file signatures, zero-width/bidi chars, EXIF/PDF metadata, flag strings | 1, 6 |
| `pcap_extract.py <pcap>` | tshark wrapper: protocols, HTTP requests, DNS, SNI, credentials/forms, grep frames, export objects, TCP streams | 6 (and any PCAP task) |
| `log_hunt.py <log-or-csv>` | Top IPs/paths/statuses/UAs, 404 bursts, sensitive paths, base64 params, flag strings | 6 |
| `hash_ioc.py <file-or-string>` | MD5/SHA1/SHA256, magic-byte type, defang/refang URLs and IPs | 6 |
| `sqli_blind.py <url>` | Boolean/time-based blind SQLi extractor: binary-searches any `--expr` character by character | 4 |
| `ssti_probe.py <url>` | Template-injection probe and engine fingerprint (Jinja2, Twig, Freemarker, Thymeleaf, ERB, Razor, ...) | 5 |
| `xss_probe.py <url>` | Reflection context, per-character encoding table, context-aware XSS payloads, RAW/PARTIAL/blocked verdict | 5 |
| `param_fuzz.py <url>` | Hidden query/body/JSON/header/cookie parameter discovery with reflection-aware diffing | 2, 5 |
| `pcap_channels.py <pcap>` | Covert-channel reassembly from a PCAP: DNS, ICMP, HTTP headers, TLS SNI, TTL, IP ID, TCP lengths, timing + decode cascade | 6 |

Wordlists: `wordlists/paths.txt`, `wordlists/jwt_secrets.txt`.
Notes template: `notes.md`. Payload cheat sheet: `cheatsheet.md`.

## Dry run

```powershell
.\.venv\Scripts\python.exe pcap_channels.py tests\sample_channels.pcap
```

Expected: three decoded messages, and under `=== HITS ===` the string
`heCTF{dns_ch4nnel_ftw}` (DNS labels). The ICMP channel decodes to
`icmp-side-channel` and the TTL channel spells `HIDDEN`. Regenerate the capture
with `tests\make_sample_pcap.py` if you want to change the payloads.

## Hint -> first 5 minutes

1. **hidden in plain sight (recon)**
   `recon_headers.py`, `recon_dns.py`, `web_scraper.py`, then `file_inspect.py` on any downloaded file.
   Also check: page source comments, CSS `display:none` / white-on-white, `.git/HEAD`,
   JS `.map` files, custom headers, hidden inputs, zero-width chars, image/PDF metadata.

2. **can you access**
   `enum_ids.py` on every `?id=` / `/user/N` you see, then `bypass_tester.py` on the forbidden URL,
   and `param_fuzz.py` to find the hidden parameter/header the developer left behind.
   Also check: role/isAdmin in cookies + localStorage, mass assignment (`"role":"admin"` in JSON),
   `/api/v1` vs `/api/v2`, GraphQL, CORS with credentials.

3. **regex match (web logic, cyberchef)**
   `regex_lab.py` with the pattern you think the server uses; look for missing `^`/`$`,
   trailing `\n`, unicode lookalikes, double URL-encoding, client-side-only validation.
   Then `decode_all.py` on whatever the server reflects back, or CyberChef Magic.

4. **who may pass ? (web)**
   `recon_headers.py` (cookies), `jwt_tool.py` (alg:none / weak secret / role claim), `bypass_tester.py`,
   `enum_ids.py` on user IDs, and `sqli_blind.py` when the login only answers yes/no
   (boolean-blind or `--time`). Also: SQLi/NoSQLi in login, OTP reuse (`race.py`), password-reset token leaks,
   default creds, `Host` header spoofing.

5. **inkwell (web)**
   Assume a notes/blog/markdown/PDF app. `ssti_probe.py` and `xss_probe.py` on every field that gets rendered,
   `enum_ids.py` for drafts (IDOR), `param_fuzz.py` for hidden flags. Check unpublished drafts, XSS in rendered
   markdown, SSTI (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`), bot/admin visits, file upload, PDF export SSRF/LFI,
   hidden text in exported PDFs (`file_inspect.py`).

6. **unknown (hardest)**
   Chain everything: Burp sitemap of every request, re-read every comment and header, decode every blob,
   reuse credentials/tokens across endpoints, watch timings. For the PCAP challenge run
   `pcap_channels.py capture.pcap` - it reassembles DNS/ICMP/header/TTL/timing channels and decodes them.
   Log everything in `notes.md`.

## Pre-event checklist

- **Burp Suite Community 2026.12.2**: CA cert installed, browser proxy tested on HTTP + HTTPS, FoxyProxy profile switch,
  extensions: JWT Editor, Logger++, Param Miner, Autorize, Turbo Intruder (optional).
  Community has no Collaborator and throttles Intruder - use webhook.site / interactsh for blind XSS/SSRF and
  `sqli_blind.py` / `enum_ids.py` / `param_fuzz.py` for the request-heavy work.
- **CyberChef**: download the standalone HTML so it works offline.
- **Wireshark 5.0.0 + Npcap 1.89**: verified through `tshark`; know `http.request`, `dns`, `tcp.stream eq N`.
  Run the dry run below before the event.
- **VS Code**: open this folder, select `.venv\Scripts\python.exe` as interpreter.
- **Wordlists**: `wordlists/` files are ready; add a small passwords list if you have one.
- **Browser**: second profile with no extensions, DevTools open, proxy off when not needed.

## Burp HTTPS setup (CA certificate)

Burp re-signs HTTPS with its own CA, so the browser must trust it first.

1. Start Burp with a listener on `127.0.0.1:8080`.
2. Get the cert - browse to `http://burp` through the proxy and click **CA Certificate**,
   or use **Settings -> Proxy -> Import / export CA certificate -> Export (DER)**,
   or from a terminal:
   ```powershell
   curl.exe -x http://127.0.0.1:8080 http://burp/cert -o cacert.der
   ```
3. Chrome / Edge (Windows store):
   ```powershell
   certutil -addstore -user Root cacert.der
   ```
4. Firefox (own store): Settings -> Privacy & Security -> Certificates ->
   View Certificates -> Authorities -> Import -> `cacert.der` (rename to `.cer` if
   the picker hides it) -> tick "Trust this CA to identify websites".
5. Verify: proxy on, `https://example.com` loads with no warning and appears in
   Proxy -> HTTP history. Terminal check:
   ```powershell
   curl.exe --ssl-no-revoke -x http://127.0.0.1:8080 -I https://example.com
   ```
   `--ssl-no-revoke` is needed on Windows: Schannel tries to fetch a CRL that a
   Burp-generated CA does not publish (`CRYPT_E_NO_REVOCATION_CHECK`).
   Remove the cert after the event.

## Extras worth adding if you have time

- `git-dump` / `git-dumper` for exposed `.git` folders.
- `ffuf` or `gobuster` for faster fuzzing (wordlists here work with them too).
- `feroxbuster` for recursive content discovery.
- A second browser profile with an admin bot / xss hunter if the event provides one.
- Offline copies of CyberChef, payloadsallthethings (or `cheatsheet.md` here), and your notes.
