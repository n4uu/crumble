#!/usr/bin/env python3
"""Write the synthetic captures the Suricata rules are tested against.

Everything is made up: RFC 5737 addresses, example host names, a fake
MachineGuid. The positive capture speaks the raw TCP backdoor protocol as
reconstructed by crumble, and a PolinRider NullReceiver stage fetch; the
negative one has the same JSON and similar HTTP headers in places the rules
must ignore (an HTTP body, another app, an inbound connection, ordinary
Sec-Fetch and X-Payload-* headers). The OtterCandy flows are a patched wallet
posting its password, the module's progress beacon, PrintHost.exe checking in,
and the lookup of the operator's QuickNode name over DNS and in a TLS
ClientHello; their negatives are look-alike JSON bodies, the token header on
another path, and other Polygon nodes.

    python3 scripts/gen_suricata_pcaps.py pos.pcap neg.pcap
"""
import struct, sys, time

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ip4(a): return bytes(int(x) for x in a.split("."))

def pkt(src, dst, sp, dp, seq, ack, flags, data=b""):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    ph = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip4(src), ip4(dst))
    iph = iph[:10] + struct.pack("!H", csum(iph)) + iph[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + iph + tcp

def udp(src, dst, sp, dp, data):
    u = struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
    ph = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 17, len(u))
    u = u[:6] + struct.pack("!H", csum(ph + u) or 0xffff) + u[8:]
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, ip4(src), ip4(dst))
    iph = iph[:10] + struct.pack("!H", csum(iph)) + iph[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + iph + u

def dns_query(c, sp, name, txid):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    return [udp(c, "192.0.2.53", sp, 53, struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q)]

def client_hello(sni):
    name = sni.encode()
    ext_sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    ext_ver = struct.pack("!HHB", 43, 3, 2) + b"\x03\x04"
    exts = ext_sni + ext_ver
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", 6) + b"\x13\x01\x13\x02\xc0\x2f" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def session(c, s, cp, sp, turns):
    out, cs, ss = [], 1000, 5000
    out.append(pkt(c, s, cp, sp, cs, 0, 0x02)); cs += 1
    out.append(pkt(s, c, sp, cp, ss, cs, 0x12)); ss += 1
    out.append(pkt(c, s, cp, sp, cs, ss, 0x10))
    for who, data in turns:
        if who == "c":
            out.append(pkt(c, s, cp, sp, cs, ss, 0x18, data)); cs += len(data)
            out.append(pkt(s, c, sp, cp, ss, cs, 0x10))
        else:
            out.append(pkt(s, c, sp, cp, ss, cs, 0x18, data)); ss += len(data)
            out.append(pkt(c, s, cp, sp, cs, ss, 0x10))
    out.append(pkt(c, s, cp, sp, cs, ss, 0x11)); cs += 1
    out.append(pkt(s, c, sp, cp, ss, cs, 0x11)); ss += 1
    out.append(pkt(c, s, cp, sp, cs, ss, 0x10))
    return out

def write(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        t = 1793635200
        for i, p in enumerate(packets):
            f.write(struct.pack("<IIII", t + i, 0, len(p), len(p)) + p)

ts = '"timestamp":"2026-11-02T16:42:21.024Z"}\n'
pos = session("192.0.2.10", "198.51.100.20", 49712, 15152, [
    ("c", ('{"status":"connected","message":"win32?4c4c4544-0042-3510-8051-b4c04f4e3832?DESKTOP-EXAMPLE?0",' + ts).encode()),
    ("c", ('{"status":"keepalive","message":"",' + ts).encode()),
    ("s", b"whoami\n"),
    ("c", ('{"status":"completed","message":"Output: desktop-example\\\\dev\\r\\n",' + ts).encode()),
]) + session("192.0.2.11", "203.0.113.30", 50111, 443, [
    ("c", ('{"status":"connected","message":"darwin?A1B2C3D4-0000-1111-2222-333344445555?dev-mbp.local?1",' + ts).encode()),
])
UA = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
pos += session("192.0.2.15", "203.0.113.40", 50400, 443, [
    ("c", b"HEAD /0x/cls HTTP/1.1\r\nUser-Agent: " + UA + b"\r\nSec-V: A10\r\nHost: 203.0.113.40:443\r\nConnection: close\r\n\r\n"),
    ("s", b"HTTP/1.1 200 OK\r\nX-Powered-By: Express\r\nX-Payload-B64: ZXhhbXBsZQ==\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
])
neg = session("192.0.2.12", "203.0.113.31", 50200, 80, [
    ("c", b'POST /api/status HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 70\r\n\r\n{"status":"connected","message":"win32?a?b?0","timestamp":"2026-11-02"}'),
    ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
]) + session("192.0.2.13", "203.0.113.32", 50300, 9000, [
    ("c", ('{"status":"connected","message":"worker ready",' + ts).encode()),
    ("c", ('{"status":"ok","message":"",' + ts).encode()),
]) + session("203.0.113.33", "192.0.2.14", 40000, 15152, [
    ("c", ('{"status":"connected","message":"linux?abc?host?0",' + ts).encode()),
])
neg += session("192.0.2.16", "203.0.113.41", 50500, 443, [
    ("c", b"GET /0x/tokens?chain=1 HTTP/1.1\r\nUser-Agent: " + UA + b"\r\nSec-Fetch-Mode: cors\r\nHost: 203.0.113.41:443\r\nConnection: close\r\n\r\n"),
    ("s", b"HTTP/1.1 200 OK\r\nX-Payload-Version: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"),
]) + session("192.0.2.17", "203.0.113.42", 50600, 443, [
    ("c", b"GET /api/status HTTP/1.1\r\nSec-V: 1\r\nHost: 203.0.113.42:443\r\nConnection: close\r\n\r\n"),
    ("s", b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"),
])

def post(path, headers, body):
    return ("POST " + path + " HTTP/1.1\r\n" + "".join(h + "\r\n" for h in headers)
            + "Content-Length: %d\r\n\r\n" % len(body) + body).encode()

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
HOOK = '{"t":null,"p":"correct horse battery","uid":"309","host":"dev-laptop","bt":"1","browser":"Chrome","extID":"nkbihf","profile":"Default"}'
PROGRESS = '{"uid":"309","stage":"patch","message":"patched mm-login elapsed=812ms","source":"payload","host":"dev-laptop"}'
QN = "summer-bitter-slug.matic.quiknode.pro"
pos += session("192.0.2.18", "203.0.113.50", 50700, 5000, [
    ("c", post("/api/mmc/report", ["Host: 203.0.113.50:5000", "Content-Type: application/json",
               "Origin: chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn", "User-Agent: " + UA.decode()], HOOK)),
    ("s", OK),
]) + session("192.0.2.18", "203.0.113.50", 50701, 5000, [
    ("c", post("/api/mmc/progress", ["content-type: application/json", "Host: 203.0.113.50:5000", "Connection: close"], PROGRESS)),
    ("s", OK),
]) + session("192.0.2.19", "203.0.113.51", 50800, 7200, [
    ("c", post("/api/client/heartbeat", ["User-Agent: PrintSpoolHost/1.0", "Host: 203.0.113.51:7200",
               "X-Collector-Token: 0000000000000000000000000000000000000000000", "Content-Type: application/json",
               "Accept: application/json", "Connection: close"], '{"clientVersion":"1.0.5"}')),
    ("s", OK),
]) + dns_query("192.0.2.20", 53001, QN, 0x1d2c) + session("192.0.2.20", "203.0.113.52", 50900, 443, [
    ("c", client_hello(QN)),
])
TOKH = ["x-mmc-token: " + "ab" * 32, "x-mmc-nonce: k2j4h5g6f7d8s9a0", "x-mmc-ts: 1765900000000"]
TXA = '{"uid":"104","host":"dev-laptop","extID":"nkbihf","profile":"Default","bt":"1","browser":"Chrome","addr":"0x000000000000000000000000000000000000dEaD","amount":"0x2386f26fc10000","chain":"evm","txData":null}'
pos += session("192.0.2.24", "203.0.113.57", 51300, 5000, [
    ("c", post("/api/mmc/report", ["Host: 203.0.113.57:5000", "Content-Type: application/json"] + TOKH, HOOK)),
    ("s", OK),
]) + session("192.0.2.24", "203.0.113.57", 51301, 5000, [
    ("c", post("/api/mmc/txalert", ["Host: 203.0.113.57:5000", "Content-Type: application/json"] + TOKH, TXA)),
    ("s", OK),
]) + session("192.0.2.25", "203.0.113.58", 51400, 7200, [
    ("c", post("/api/client/identify", ["User-Agent: VantageSync/1.0", "Host: 203.0.113.58:7200",
               "X-Collector-Token: 0000000000000000000000000000000000000000000", "Content-Type: application/json"], '{"clientVersion":"1.0.8"}')),
    ("s", OK),
])
neg += session("192.0.2.21", "203.0.113.53", 51000, 5000, [
    ("c", post("/api/mmc/report", ["Host: 203.0.113.53:5000", "Content-Type: application/json"],
               '{"t":1764806400,"p":"/settings","uid":"u-41","event":"page_view"}')),
    ("s", OK),
]) + session("192.0.2.21", "203.0.113.53", 51001, 80, [
    ("c", post("/api/mmc/progress", ["Host: 203.0.113.53", "Content-Type: application/json"],
               '{"job":"render","stage":"done","source":"scheduler"}')),
    ("s", OK),
]) + session("192.0.2.22", "203.0.113.54", 51100, 443, [
    ("c", post("/metrics", ["User-Agent: Mozilla/5.0 PrintSpoolHost/1.0", "Host: 203.0.113.54",
               "X-Collector-Token: abc"], "up 1")),
    ("s", OK),
]) + dns_query("192.0.2.23", 53002, "winter-quiet-fox.matic.quiknode.pro", 0x2e3d) + dns_query("192.0.2.23", 53003, "polygon-bor.publicnode.com", 0x2e3e) + session("192.0.2.23", "203.0.113.55", 51200, 443, [
    ("c", client_hello("polygon-bor.publicnode.com")),
]) + session("192.0.2.23", "203.0.113.56", 51201, 443, [
    ("c", client_hello("x." + QN)),
])
neg += session("192.0.2.26", "203.0.113.59", 51500, 443, [
    ("c", post("/v1/transfers/notify", ["Host: 203.0.113.59", "Content-Type: application/json", "x-mmc-token: 1"],
               '{"addr":"0x1111111111111111111111111111111111111111","amount":"5","chain":"evm"}')),
    ("s", OK),
])
write(sys.argv[1], pos); write(sys.argv[2], neg)
print(len(pos), len(neg))
