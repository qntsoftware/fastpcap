"""Tiny dependency-free packet builder used by the fastpcap tests."""
import socket
import struct


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth(payload, et=0x0800, vlan=None):
    h = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb"
    if vlan is not None:
        h += struct.pack("!HH", 0x8100, vlan)
    return h + struct.pack("!H", et) + payload


def ipv4(src, dst, proto, payload, ttl=64, ident=1, bad_csum=False):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    c = csum(hdr)
    if bad_csum:
        c ^= 0x1234
    hdr = hdr[:10] + struct.pack("!H", c) + hdr[12:]
    return hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", options=b"", window=65535):
    doff = (20 + len(options)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, doff << 4, flags, window, 0, 0) + options
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def udp(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, 8 + len(payload))
    c = csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


def ipv6(src, dst, nh, payload, hlim=64):
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), nh, hlim,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + payload


def udp6(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack("!IHBB", 8 + len(payload), 0, 0, 17))
    c = csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


def dns_query(name, qtype=1, ident=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def dns_response(name, ips, ident=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    out = struct.pack("!HHHHHH", ident, 0x8180, 1, len(ips), 0, 0) + q + struct.pack("!HH", 1, 1)
    for ip in ips:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return out


def tls_client_hello(sni, grease=True):
    def ext(t, body):
        return struct.pack("!HH", t, len(body)) + body

    host = sni.encode()
    sn = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    exts = b""
    if grease:
        exts += ext(0x0A0A, b"")
    exts += ext(0x0000, sn)
    exts += ext(0x000A, struct.pack("!HHH", 4, 0x001D, 0x0017))  # groups: x25519, secp256r1
    exts += ext(0x000B, b"\x01\x00")
    exts += ext(0x002B, b"\x04\x03\x04\x03\x03")
    ciphers = [0x0A0A, 0x1301, 0x1302, 0xC02B]
    cs = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack("!H", len(cs)) + cs
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def arp_request(sender_ip, target_ip):
    return (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + b"\x00\x11\x22\x33\x44\x55" + socket.inet_aton(sender_ip)
            + b"\x00" * 6 + socket.inet_aton(target_ip))


def write_pcap(path, frames, linktype=1, nano=False, big=False):
    """frames: list of (ts_float, bytes)."""
    e = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for ts, data in frames:
        sec = int(ts)
        frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
        out += struct.pack(e + "IIII", sec, frac, len(data), len(data)) + data
    with open(path, "wb") as f:
        f.write(out)


def write_pcapng(path, frames, linktype=1, tsresol=6):
    def block(btype, body):
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opt = struct.pack("<HHBxxx", 9, 1, tsresol) + struct.pack("<HH", 0, 0)
    idb = block(1, struct.pack("<HHI", linktype, 0, 65535) + opt)
    out = shb + idb
    for ts, data in frames:
        ticks = int(round(ts * (10 ** tsresol)))
        body = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data
        out += block(6, body)
    with open(path, "wb") as f:
        f.write(out)


def sample_frames():
    """A small realistic capture: TCP handshake + data + retransmission, DNS, TLS, HTTP, IPv6, ARP, VLAN."""
    c, s = "10.0.0.2", "93.184.216.34"
    f = []
    t = 1700000000.0
    opts = b"\x02\x04\x05\xb4\x01\x03\x03\x07"  # MSS 1460, NOP, WS 7
    f.append((t, eth(ipv4(c, s, 6, tcp(c, s, 40000, 80, 1000, 0, 0x02, options=opts)))))
    f.append((t + 0.010, eth(ipv4(s, c, 6, tcp(s, c, 80, 40000, 5000, 1001, 0x12, options=opts)))))
    f.append((t + 0.011, eth(ipv4(c, s, 6, tcp(c, s, 40000, 80, 1001, 5001, 0x10)))))
    req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: x\r\n\r\n"
    f.append((t + 0.012, eth(ipv4(c, s, 6, tcp(c, s, 40000, 80, 1001, 5001, 0x18, req)))))
    f.append((t + 0.013, eth(ipv4(c, s, 6, tcp(c, s, 40000, 80, 1001, 5001, 0x18, req)))))  # retransmission
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    f.append((t + 0.030, eth(ipv4(s, c, 6, tcp(s, c, 80, 40000, 5001, 1001 + len(req), 0x18, resp)))))
    f.append((t + 0.1, eth(ipv4(c, "8.8.8.8", 17, udp(c, "8.8.8.8", 5353, 53, dns_query("www.example.com"))))))
    f.append((t + 0.12, eth(ipv4("8.8.8.8", c, 17, udp("8.8.8.8", c, 53, 5353, dns_response("www.example.com", ["93.184.216.34", "1.2.3.4"]))))))
    f.append((t + 0.2, eth(ipv4(c, s, 6, tcp(c, s, 40001, 443, 1, 0, 0x18, tls_client_hello("example.org"))))))
    f.append((t + 0.3, eth(ipv6("2001:db8::1", "2001:db8::2", 17, udp6("2001:db8::1", "2001:db8::2", 1234, 5678, b"hello v6")), 0x86DD)))
    f.append((t + 0.4, eth(arp_request("10.0.0.2", "10.0.0.1"), 0x0806)))
    f.append((t + 0.5, eth(ipv4(c, s, 17, udp(c, s, 1111, 2222, b"vlan!")), vlan=100)))
    f.append((t + 0.6, eth(ipv4(c, s, 1, b"\x08\x00\x00\x00\x00\x01\x00\x01", bad_csum=True))))
    return f
