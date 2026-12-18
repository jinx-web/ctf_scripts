"""Build a synthetic .pcap that hides messages in three channels:
DNS query labels (base64), ICMP echo payloads, and IP TTL values.
"""
import base64
import socket
import struct
import sys

MAC_SRC = bytes.fromhex("001122334455")
MAC_DST = bytes.fromhex("aabbccddeeff")


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(payload):
    return MAC_DST + MAC_SRC + struct.pack(">H", 0x0800) + payload


def ipv4(src, dst, proto, payload, ttl=64, ident=1):
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                      0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack(">H", csum(hdr)) + hdr[12:]
    return hdr + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_query(name, txid):
    msg = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        msg += bytes([len(label)]) + label.encode()
    return msg + b"\x00" + struct.pack(">HH", 1, 1)


def icmp_echo(ident, seq, payload, ttl, ip_ident):
    body = struct.pack(">BBHHH", 8, 0, 0, ident, seq) + payload
    body = body[:2] + struct.pack(">H", csum(body)) + body[4:]
    return ipv4("10.0.0.5", "10.0.0.1", 1, body, ttl=ttl, ident=ip_ident)


def tcp(sport, dport, seq, payload):
    return struct.pack(">HHIIHHHH", sport, dport, seq, 1, (5 << 12) | 0x18,
                       8192, 0, 0) + payload


def write_pcap(path, packets):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            fh.write(data)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    packets = []
    ts = 1000.0

    # Channel 1: DNS - base64 message split across three query names
    message = "heCTF{dns_ch4nnel_ftw}"
    encoded = base64.b64encode(message.encode()).decode()
    chunks = [encoded[i:i + 12] for i in range(0, len(encoded), 12)]
    for index, chunk in enumerate(chunks):
        query = dns_query(f"{chunk}.updates.example.com", 0x1000 + index)
        packets.append((ts, ethernet(ipv4("10.0.0.5", "10.0.0.53", 17,
                                          udp(5353, 53, query), ttl=64, ident=index + 1))))
        ts += 0.1

    # Channel 2: ICMP payloads
    ts = 1002.0
    for index, part in enumerate(["icmp-side-", "channel"]):
        packets.append((ts, ethernet(icmp_echo(0x0042, index + 1, part.encode(),
                                               ttl=64, ip_ident=0x10 + index))))
        ts += 0.1

    # Channel 3: TTL values spell ASCII when read in order
    ts = 1004.0
    for index, ttl in enumerate([72, 73, 68, 68, 69, 78]):
        packets.append((ts, ethernet(ipv4("10.0.0.5", "10.0.0.9", 17,
                                          udp(40000, 9999, b"x"), ttl=ttl,
                                          ident=0x20 + index))))
        ts += 0.1

    # Decoy HTTP traffic so the http-* channels have something to show
    ts = 1006.0
    request = (b"GET /dashboard HTTP/1.1\r\nHost: app.example.com\r\n"
               b"User-Agent: Mozilla/5.0\r\nCookie: session=abc\r\n\r\n")
    packets.append((ts, ethernet(ipv4("10.0.0.5", "10.0.0.80", 6,
                                      tcp(51000, 80, 1000, request), ttl=64, ident=0x30))))
    ts += 0.1
    request2 = (b"GET /aGVsbG8gd29ybGQ HTTP/1.1\r\nHost: app.example.com\r\n"
                b"User-Agent: Mozilla/5.0\r\n\r\n")
    packets.append((ts, ethernet(ipv4("10.0.0.5", "10.0.0.80", 6,
                                      tcp(51000, 80, 1000 + len(request), request2),
                                      ttl=64, ident=0x31))))

    write_pcap(out, packets)
    print(f"wrote {out}: {len(packets)} packets")
    print(f"dns message: {message}")
    print(f"icmp message: icmp-side-channel")
    print(f"ttl message: HIDDEN")


if __name__ == "__main__":
    main()
