# fastpcap

Fast, memory-safe pcap/pcapng analysis. C++17 core, NumPy columns, pybind11 bindings. The GIL is released while parsing.

```python
import fastpcap
cap = fastpcap.read("capture.pcap")            # one pass: packets + flows + statistics
cap.summary["packet_size"]["mean"]             # capture-level statistics
cap.packets["ts_ns"], cap.packets["dport"]     # NumPy columns
fastpcap.ips(cap.packets, "src")[:3]           # address text
fastpcap.beacon_candidates(cap.flows)          # regular-interval (C2-like) flows
fastpcap.port_scan_candidates(cap.flows)       # many tiny flows to many targets
fastpcap.summary("huge.pcap")                  # statistics only, minimal memory
```
CLI: `python -m fastpcap capture.pcap [--json] [--checksums]`

## Supported
| Layer | Protocols |
|---|---|
| Container | pcap (usec/nsec, either endianness), pcapng (SHB/IDB/EPB/SPB, if_tsresol) |
| L2 | Ethernet, 802.1Q/QinQ, Linux SLL/SLL2, BSD loopback, raw IP, MPLS, PPPoE |
| L3 | IPv4 (fragments, checksum), IPv6 (extension headers, fragments), ARP |
| L4 | TCP (flags, seq/ack, MSS, window scale), UDP, ICMP, ICMPv6, SCTP ports, IGMP |
| L7 | DNS (names, compression, A/AAAA answers), HTTP/1.x (request line, Host, status), TLS (SNI, version, JA3), DHCP, SSH banner, NTP, QUIC (long header) |

Not yet: TCP stream reassembly, IP defragmentation, tunnels (GRE/VXLAN/IPsec), HTTP/2, QUIC decryption, TLS in multiple segments.

## Math
* Online Welford/Pebay moments per flow and per capture: mean, std, skewness, excess kurtosis, CV
* Shannon entropy of payload bytes (per flow) and of source/destination/port distributions (capture level)
* Inter-arrival jitter (RFC 3550 smoothing), periodicity = 1/(1+CV), pps/bps, TCP handshake RTT, retransmission count (32-bit sequence wraparound safe)
* RFC 1071 checksum verification (IPv4, TCP, UDP, ICMP, ICMPv6 with pseudo headers)

## Packet column `app_code`
DNS: query type; HTTP: status (0 for requests); TLS: version (0x0304 = 1.3); DHCP: message type; NTP: mode; QUIC: version; ARP: opcode.
`info`: DNS name / HTTP Host / TLS SNI / DHCP hostname / SSH banner / ARP sender MAC. `extra`: DNS flags+answers / HTTP first line / JA3 MD5 / etc.
Checksum columns: 1 ok, 0 bad, 2 not checked. Captures taken with NIC offload often show bad TCP/UDP checksums on outgoing packets.

## Robustness
Every read goes through a bounds-checked `Span`; malformed or truncated files stop cleanly and set `meta["truncated"]` / `meta["malformed"]`.
`fuzz/fuzz_reader.cpp` is a libFuzzer entry point plus a standalone mutation fuzzer. CI runs it under ASan+UBSan.

## Build
```bash
pip install -e .                         # needs a C++17 compiler (Kali: sudo apt install build-essential cmake)
pytest tests -q
# standalone C++ CLI, no Python:
g++ -std=c++17 -O3 -o fp_dump tools/fp_dump.cpp && ./fp_dump capture.pcap --flows
```
Release: tag `v0.1.0`; `.github/workflows/wheels.yml` builds cibuildwheel wheels and publishes with PyPI Trusted Publishing.
Check that the name is free on PyPI before the first upload.
