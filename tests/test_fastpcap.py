import hashlib
import os
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.dirname(__file__))
import pcapgen as g  # noqa: E402

import fastpcap  # noqa: E402


@pytest.fixture(scope="module")
def frames():
    return g.sample_frames()


@pytest.fixture(params=["pcap", "pcap_nano_be", "pcapng", "pcapng_ns"])
def sample(request, tmp_path, frames):
    p = str(tmp_path / "s.cap")
    if request.param == "pcap":
        g.write_pcap(p, frames)
    elif request.param == "pcap_nano_be":
        g.write_pcap(p, frames, nano=True, big=True)
    elif request.param == "pcapng":
        g.write_pcapng(p, frames)
    else:
        g.write_pcapng(p, frames, tsresol=9)
    return p


def test_summary(sample):
    cap = fastpcap.read(sample, verify_checksums=True)
    s = cap.summary
    assert len(cap) == 13 and s["packets"] == 13
    assert (s["ipv4"], s["ipv6"], s["arp"], s["vlan"]) == (11, 1, 1, 1)
    assert s["l7_counts"] == {"dns": 2, "http": 3, "tls": 1, "arp": 1}
    assert s["ip_checksum_bad"] == 1 and s["l4_checksum_bad"] == 1  # the deliberately corrupted ICMP packet
    assert s["duration"] == pytest.approx(0.6, abs=1e-5)
    assert s["packet_size"]["count"] == 13
    assert not cap.meta["truncated"] and not cap.meta["malformed"]


def test_packet_columns(sample):
    p = fastpcap.read(sample).packets
    assert p["src"].shape == (13, 16)
    assert fastpcap.ips(p, "src")[0] == "10.0.0.2"
    assert fastpcap.ips(p, "dst")[9] == "2001:db8::2"
    assert p["tcp_mss"][0] == 1460 and p["tcp_wscale"][0] == 7
    assert p["info"][3] == "example.com" and p["extra"][3].startswith("GET /index.html")
    assert p["app_code"][5] == 200  # HTTP status
    assert p["info"][6] == "www.example.com" and p["app_code"][6] == 1  # A query
    assert p["extra"][7].endswith("ips=93.184.216.34,1.2.3.4")
    assert p["info"][8] == "example.org"
    assert p["extra"][8] == hashlib.md5(b"771,4865-4866-49195,0-10-11-43,29-23,0").hexdigest()  # JA3
    assert p["vlan"][11] == 100


def test_flows(sample):
    f = fastpcap.read(sample).flows
    assert len(f["proto"]) == 6
    assert f["retransmissions"][0] == 1
    assert f["rtt"][0] == pytest.approx(0.010, abs=1e-4)
    assert f["fwd_packets"][0] == 4 and f["bwd_packets"][0] == 2
    assert 0 < f["payload_entropy"][0] <= 8
    assert np.isnan(f["rtt"][1])


def test_bytes_and_file_agree(tmp_path, frames):
    p = str(tmp_path / "a.pcap")
    g.write_pcap(p, frames)
    a = fastpcap.read(p).summary
    b = fastpcap.read_bytes(open(p, "rb").read()).summary
    assert a == b


def test_truncated_and_garbage(tmp_path, frames):
    p = tmp_path / "t.pcap"
    g.write_pcap(str(p), frames)
    raw = p.read_bytes()
    cap = fastpcap.read_bytes(raw[: len(raw) - 7])
    assert cap.meta["truncated"] and cap.summary["packets"] == 12
    with pytest.raises(RuntimeError):
        fastpcap.read_bytes(b"this is not a capture file at all")
    with pytest.raises(RuntimeError):
        fastpcap.read(str(tmp_path / "missing.pcap"))


def test_math_helpers():
    assert fastpcap.entropy(bytes(range(256))) == pytest.approx(8.0)
    assert fastpcap.entropy(b"aaaa") == 0.0
    assert fastpcap.checksum16(b"\x45\x00\x00\x73\x00\x00\x40\x00\x40\x11\x00\x00\xc0\xa8\x00\x01\xc0\xa8\x00\xc7") == 0xB861


def test_beacon_and_scan(tmp_path):
    c, s = "10.0.0.5", "203.0.113.9"
    fr = [(1700000000.0 + i * 5.0, g.eth(g.ipv4(c, s, 17, g.udp(c, s, 5000, 4444, b"ping")))) for i in range(30)]
    for port in range(1, 41):  # SYN scan of 40 ports on another host
        fr.append((1700000200.0 + port * 0.001,
                   g.eth(g.ipv4("10.0.0.66", "10.0.0.7", 6, g.tcp("10.0.0.66", "10.0.0.7", 55555, port, 1, 0, 0x02)))))
    p = str(tmp_path / "b.pcap")
    g.write_pcap(p, fr)
    f = fastpcap.read(p, packets=False).flows
    b = fastpcap.beacon_candidates(f)
    assert len(b) == 1 and b[0]["src"] == c and b[0]["mean_interval"] == pytest.approx(5.0, abs=1e-3)
    sc = fastpcap.port_scan_candidates(f, min_targets=20)
    assert sc and sc[0]["src"] == "10.0.0.66" and sc[0]["ports"] == 40 and sc[0]["hosts"] == 1
    assert fastpcap.top_talkers(f)[0]["flows"] >= 1


def test_flow_timeout(tmp_path):
    c, s = "10.0.0.1", "10.0.0.2"
    fr = [(1700000000.0 + t, g.eth(g.ipv4(c, s, 17, g.udp(c, s, 1, 2, b"x")))) for t in (0, 1, 100, 101)]
    p = str(tmp_path / "t.pcap")
    g.write_pcap(p, fr)
    assert len(fastpcap.read(p, flow_timeout=0).flows["proto"]) == 1
    assert len(fastpcap.read(p, flow_timeout=30).flows["proto"]) == 2


def test_max_packets_and_no_columns(tmp_path, frames):
    p = str(tmp_path / "m.pcap")
    g.write_pcap(p, frames)
    cap = fastpcap.read(p, max_packets=5, flows=False)
    assert len(cap) == 5 and cap.flows is None and len(cap.packets["ts_ns"]) == 5
    assert fastpcap.summary(p)["packets"] == 13
