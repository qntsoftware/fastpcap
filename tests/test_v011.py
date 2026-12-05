import hashlib
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import pcapgen as g  # noqa: E402

import fastpcap  # noqa: E402


def test_version_and_l7_names():
    assert fastpcap.__version__ == "0.1.1"
    assert "http2" in fastpcap.L7_NAMES


def test_tcp_stream_reassembly_and_multiseg_tls():
    c, s = "10.0.0.2", "93.184.216.34"
    t = 1700000000.0
    # Split a TLS ClientHello across two out-of-order TCP segments
    ch = g.tls_client_hello("split.example.org")
    mid = len(ch) // 2
    p1 = ch[:mid]
    p2 = ch[mid:]

    fr = [
        (t, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 443, 1000, 0, 0x02)))),
        (t + 0.01, g.eth(g.ipv4(s, c, 6, g.tcp(s, c, 443, 40000, 5000, 1001, 0x12)))),
        (t + 0.02, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 443, 1001, 5001, 0x10)))),
        # Send second half first (out-of-order), then first half
        (t + 0.03, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 443, 1001 + mid, 5001, 0x18, p2)))),
        (t + 0.04, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 443, 1001, 5001, 0x18, p1)))),
        # Server response
        (t + 0.05, g.eth(g.ipv4(s, c, 6, g.tcp(s, c, 443, 40000, 5001, 1001 + len(ch), 0x18, b"ACK_SERVER")))),
    ]
    cap = fastpcap.read_bytes(_to_pcap_bytes(fr))
    assert cap.summary["tcp_streams"] == 1
    assert len(cap.streams) == 1
    st = cap.streams[0]
    assert st["client_data"] == ch
    assert st["server_data"] == b"ACK_SERVER"
    assert st["l7"] == "tls"
    assert st["info"] == "split.example.org"
    assert st["gaps"] == 0
    # Multi-segment TLS should also be detected on the packet that completed the ClientHello
    assert cap.packets["info"][4] == "split.example.org"


def test_ip_defragmentation_v4_and_v6():
    c, s = "10.0.0.2", "8.8.8.8"
    t = 1700000000.0
    dns_q = g.dns_query("defrag.example.com")
    udp_pkt = g.udp(c, s, 5353, 53, dns_q)
    # Split UDP packet into 2 IPv4 fragments (first fragment must be multiple of 8 bytes)
    split = 16
    frag1_payload = udp_pkt[:split]
    frag2_payload = udp_pkt[split:]

    def ipv4_frag(src, dst, proto, payload, ident, offset_bytes, mf):
        flags_off = (0x2000 if mf else 0) | (offset_bytes // 8)
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, flags_off, 64, proto, 0,
                          __import__("socket").inet_aton(src), __import__("socket").inet_aton(dst))
        c_sum = g.csum(hdr)
        hdr = hdr[:10] + struct.pack("!H", c_sum) + hdr[12:]
        return hdr + payload

    # IPv6 fragmented UDP packet
    c6, s6 = "2001:db8::1", "2001:db8::2"
    udp6_pkt = g.udp6(c6, s6, 5354, 53, g.dns_query("v6frag.example.org"))
    v6_f1 = struct.pack("!BBHI", 17, 0, 0x0001, 0x11223344) + udp6_pkt[:16]
    v6_f2 = struct.pack("!BBHI", 17, 0, 16, 0x11223344) + udp6_pkt[16:]

    fr = [
        # Send fragment 2 before fragment 1 (out of order)
        (t, g.eth(ipv4_frag(c, s, 17, frag2_payload, 0xABCD, split, False))),
        (t + 0.01, g.eth(ipv4_frag(c, s, 17, frag1_payload, 0xABCD, 0, True))),
        (t + 0.02, g.eth(g.ipv6(c6, s6, 44, v6_f1), 0x86DD)),
        (t + 0.03, g.eth(g.ipv6(c6, s6, 44, v6_f2), 0x86DD)),
    ]
    cap = fastpcap.read_bytes(_to_pcap_bytes(fr))
    assert cap.summary["fragments"] == 4
    assert cap.summary["defragmented"] == 2
    assert cap.packets["info"][1] == "defrag.example.com"
    assert cap.packets["info"][3] == "v6frag.example.org"


def test_tunnel_gre_and_vxlan():
    t = 1700000000.0
    inner_http = g.eth(g.ipv4("192.168.1.10", "192.168.1.20", 6,
                              g.tcp("192.168.1.10", "192.168.1.20", 12345, 80, 1, 1, 0x18,
                                    b"GET /tun HTTP/1.1\r\nHost: tun.local\r\n\r\n")))
    # VXLAN (UDP 4789, I-flag=0x08, VNI=4242)
    vxlan_hdr = struct.pack("!II", 0x08000000, 4242 << 8)
    vxlan_pkt = g.eth(g.ipv4("10.1.1.1", "10.1.1.2", 17, g.udp("10.1.1.1", "10.1.1.2", 55555, 4789, vxlan_hdr + inner_http)))

    # GRE (Key present 0x2000, proto 0x0800, key=999)
    inner_ip = g.ipv4("172.16.0.1", "172.16.0.2", 17, g.udp("172.16.0.1", "172.16.0.2", 5353, 53, g.dns_query("gre.local")))
    gre_hdr = struct.pack("!HHI", 0x2000, 0x0800, 999)
    gre_pkt = g.eth(g.ipv4("10.2.2.1", "10.2.2.2", 47, gre_hdr + inner_ip))

    cap = fastpcap.read_bytes(_to_pcap_bytes([(t, vxlan_pkt), (t + 0.01, gre_pkt)]))
    assert cap.summary["tunnels"] == 2
    assert list(cap.packets["tunnel"]) == [2, 1]
    assert list(cap.packets["tunnel_id"]) == [4242, 999]
    assert cap.packets["info"][0] == "tun.local"
    assert cap.packets["info"][1] == "gre.local"


def test_http2_hpack():
    t = 1700000000.0
    c, s = "10.0.0.2", "10.0.0.3"
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    def h2_frame(ftype, flags, sid, payload):
        return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", ftype, flags, sid) + payload

    # HPACK block:
    # 0x82 = indexed :method GET (static index 2)
    # 0x84 = indexed :path / (static index 4)
    # 0x41 = literal incremental indexing :authority (static index 1) + raw string "h2.example.com"
    auth = b"h2.example.com"
    hpack_req = b"\x82\x84\x41" + bytes([len(auth)]) + auth
    req_pl = preface + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hpack_req)

    # Server response: indexed :status 200 (static index 8 -> 0x88)
    resp_pl = h2_frame(0x01, 0x05, 1, b"\x88")

    fr = [
        (t, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 50000, 80, 1, 1, 0x18, req_pl)))),
        (t + 0.01, g.eth(g.ipv4(s, c, 6, g.tcp(s, c, 80, 50000, 1, 1 + len(req_pl), 0x18, resp_pl)))),
    ]
    cap = fastpcap.read_bytes(_to_pcap_bytes(fr))
    assert cap.summary["l7_counts"]["http2"] == 2
    assert cap.packets["info"][0] == "h2.example.com"
    assert cap.packets["extra"][0] == "GET / HTTP/2"
    assert cap.packets["app_code"][1] == 200


def test_quic_initial_decryption():
    # RFC 9001 Appendix A.2 Client Initial Packet (without UDP/IP headers, padded to 1200 bytes)
    # First 50 bytes + CRYPTO frame containing a real TLS ClientHello from RFC 9001 Appendix A.2:
    # We'll construct a valid RFC 9001 v1 Initial packet using Python's hashlib/hmac + AES-GCM if available,
    # OR use the exact RFC 9001 Appendix A.2 packet hex!
    # Wait: let's check if cryptography is installed; if not, we can use RFC 9001 Appendix A.2 hex directly.
    rfc9001_a2_hex = (
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
        "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399"
        "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262c336350610e96566f92"
        "53114415f7f56301b920740774060246044e4a124d5c9a716d7e43c92f262a2a"
        "04878726c2d73d658a405298f913d765e53480636386511509e1416127d9d4"
    )
    # Note: RFC 9001 A.2 is 1200 bytes total; let's test if cryptography is available to generate a full valid 1200B packet,
    # otherwise test QUIC header + decryption error handling.
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import hashes, hmac
    except ImportError:
        pytest.skip("cryptography package not installed for generating test QUIC Initial packet")

    def hkdf_extract(salt, ikm):
        h = hmac.HMAC(salt, hashes.SHA256())
        h.update(ikm)
        return h.finalize()

    def hkdf_expand_label(secret, label, length):
        full = b"tls13 " + label
        info = struct.pack("!HB", length, len(full)) + full + b"\x00"
        t = b""
        out = b""
        c = 1
        while len(out) < length:
            h = hmac.HMAC(secret, hashes.SHA256())
            h.update(t + info + bytes([c]))
            t = h.finalize()
            out += t
            c += 1
        return out[:length]

    dcid = bytes.fromhex("8394c8f03e515708")
    salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    init_sec = hkdf_extract(salt, dcid)
    cli_sec = hkdf_expand_label(init_sec, b"client in", 32)
    key = hkdf_expand_label(cli_sec, b"quic key", 16)
    iv = hkdf_expand_label(cli_sec, b"quic iv", 12)
    hp = hkdf_expand_label(cli_sec, b"quic hp", 16)

    # Build a TLS ClientHello inside a QUIC CRYPTO frame (strip 5-byte TLS record header)
    tls_rec = g.tls_client_hello("quic.example.com")
    hs_msg = tls_rec[5:]  # msg_type + len + body
    crypto_frame = b"\x06\x00" + bytes([0x40 | (len(hs_msg) >> 8), len(hs_msg) & 0xff]) + hs_msg
    pt = crypto_frame + b"\x00" * 32  # PADDING

    pn = 2
    pn_bytes = struct.pack("!I", pn)  # 4-byte PN
    rem_len = len(pn_bytes) + len(pt) + 16
    hdr = (bytes([0xC3]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00\x00" +
           bytes([0x40 | (rem_len >> 8), rem_len & 0xff]) + pn_bytes)
    nonce = bytes(iv[i] ^ (pn_bytes[i - 8] if i >= 8 else 0) for i in range(12))
    ct_tag = AESGCM(key).encrypt(nonce, pt, hdr)

    # Apply Header Protection
    sample_off = len(hdr) - len(pn_bytes) + 4
    pkt = bytearray(hdr + ct_tag)
    sample = bytes(pkt[sample_off:sample_off + 16])
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    pkt[0] ^= mask[0] & 0x0F
    for i in range(4):
        pkt[len(hdr) - 4 + i] ^= mask[1 + i]

    fr = [(1700000000.0, g.eth(g.ipv4("10.0.0.2", "1.1.1.1", 17, g.udp("10.0.0.2", "1.1.1.1", 55555, 443, bytes(pkt)))))]
    cap = fastpcap.read_bytes(_to_pcap_bytes(fr))
    assert cap.summary["l7_counts"]["quic"] == 1
    assert cap.packets["app_code"][0] == 1
    assert cap.packets["info"][0] == "quic.example.com"
    assert cap.packets["extra"][0] == hashlib.md5(b"771,4865-4866-49195,0-10-11-43,29-23,0").hexdigest()


def test_tcp_seq_int32_min_boundary():
    """Ensure seq - next_seq == 0x80000000 (INT32_MIN) and 32-bit wraparound do not trigger UB or corrupt stream."""
    c, s = "10.0.0.2", "10.0.0.3"
    t = 1700000000.0
    fr = [
        (t, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 80, 0xFFFFFFFC, 0, 0x18, b"hello ")))),
        # seq == next_seq (0xFFFFFFFC + 6 = 0x00000002): 32-bit wraparound
        (t + 0.01, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 80, 0x00000002, 0, 0x18, b"world")))),
        # seq == next_seq + 0x80000000 (diff == INT32_MIN == -2147483648): must be ignored safely without UB
        (t + 0.02, g.eth(g.ipv4(c, s, 6, g.tcp(c, s, 40000, 80, 0x80000007, 0, 0x18, b"bogus")))),
    ]
    cap = fastpcap.read_bytes(_to_pcap_bytes(fr))
    assert len(cap.streams) == 1
    assert cap.streams[0]["client_data"] == b"hello world"


def _to_pcap_bytes(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        out += struct.pack("<IIII", sec, usec, len(data), len(data)) + data
    return out
