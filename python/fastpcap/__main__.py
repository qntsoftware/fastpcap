"""python -m fastpcap capture.pcap [--top N] [--json] [--checksums]"""
import argparse
import json
import sys

import fastpcap


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fastpcap", description="Fast pcap/pcapng summary and flow analysis")
    ap.add_argument("file")
    ap.add_argument("--top", type=int, default=10, help="rows for talkers / beacons / scans")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    ap.add_argument("--checksums", action="store_true", help="verify IPv4/TCP/UDP/ICMP checksums")
    a = ap.parse_args(argv)
    try:
        cap = fastpcap.read(a.file, packets=False, verify_checksums=a.checksums)
    except (RuntimeError, ValueError) as e:
        print(f"fastpcap: {e}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps({"meta": cap.meta, "summary": cap.summary}, indent=2, default=str))
        return 0
    s, m = cap.summary, cap.meta
    flag = " (TRUNCATED)" if m["truncated"] else (" (MALFORMED)" if m["malformed"] else "")
    print(f"{a.file}: {m['format']}, linktype {m['linktype']}{flag}")
    print(f"  packets {s['packets']}  bytes {s['bytes']}  duration {s['duration']:.3f}s  "
          f"ipv4 {s['ipv4']}  ipv6 {s['ipv6']}  arp {s['arp']}  undecoded {s['undecoded']}")
    ps, ia = s["packet_size"], s["interarrival"]
    print(f"  packet size  mean {ps['mean']:.1f}  std {ps['std']:.1f}  skew {ps['skew']:.2f}  kurt {ps['kurtosis']:.2f}")
    print(f"  inter-arrival mean {ia['mean']*1e3:.3f} ms  cv {ia['cv']:.2f}")
    print(f"  entropy(bits)  src {s['src_entropy']:.2f}  dst {s['dst_entropy']:.2f}  dport {s['dport_entropy']:.2f}")
    if s["l7_counts"]:
        print("  l7:", ", ".join(f"{k}={v}" for k, v in s["l7_counts"].items()))
    print("  top sources by bytes:")
    for t in s["top_src"][: a.top]:
        print(f"    {t['ip']:<40} {t['bytes']:>12} B  {t['packets']:>8} pkts")
    flows = cap.flows
    if flows is not None and len(flows["proto"]):
        b = fastpcap.beacon_candidates(flows, limit=a.top)
        if b:
            print("  beacon candidates:")
            for x in b:
                print(f"    {x['src']} -> {x['dst']}:{x['dport']}  every {x['mean_interval']:.2f}s  "
                      f"cv {x['cv']:.3f}  pkts {x['packets']}")
        sc = fastpcap.port_scan_candidates(flows, limit=a.top)
        if sc:
            print("  scan candidates:")
            for x in sc:
                print(f"    {x['src']}  targets {x['targets']}  hosts {x['hosts']}  ports {x['ports']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
