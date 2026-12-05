// fp_dump - standalone C++ CLI on top of the fastpcap core (no Python needed).
//   fp_dump capture.pcap [--packets N] [--flows] [--checksums]
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../src/analyze.hpp"

using namespace fastpcap;

static const char* L7N[] = {"-", "dns", "http", "tls", "dhcp", "ssh", "ntp", "quic", "arp", "http2"};

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: fp_dump file [--packets N] [--flows] [--checksums]\n");
        return 2;
    }
    Options o;
    int show_packets = 0;
    bool show_flows = false;
    for (int i = 2; i < argc; i++) {
        if (!std::strcmp(argv[i], "--packets") && i + 1 < argc) show_packets = std::atoi(argv[++i]);
        else if (!std::strcmp(argv[i], "--flows")) show_flows = true;
        else if (!std::strcmp(argv[i], "--checksums")) o.verify_checksums = true;
        else if (!std::strcmp(argv[i], "--timeout") && i + 1 < argc) o.flow_timeout_s = std::atof(argv[++i]);
    }
    try {
        MappedFile mf(argv[1]);
        Result r;
        analyze(mf.span(), o, r);
        const Summary& s = r.summary;
        std::printf("format=%s linktype=%u records=%llu truncated=%d malformed=%d\n", r.info.format.c_str(),
                    r.info.linktype, (unsigned long long)r.info.records, r.info.truncated, r.info.malformed);
        std::printf("packets=%llu bytes=%llu undecoded=%llu ipv4=%llu ipv6=%llu arp=%llu frag=%llu\n",
                    (unsigned long long)s.packets, (unsigned long long)s.bytes, (unsigned long long)s.undecoded,
                    (unsigned long long)s.ipv4, (unsigned long long)s.ipv6, (unsigned long long)s.arp,
                    (unsigned long long)s.fragments);
        std::printf("duration=%.6f size_mean=%.3f size_std=%.3f size_skew=%.4f size_kurt=%.4f\n", s.duration_s(),
                    s.size.mean, s.size.stddev(), s.size.skewness(), s.size.kurtosis());
        std::printf("iat_mean=%.6f iat_std=%.6f src_H=%.4f dst_H=%.4f dport_H=%.4f csum_bad=%llu/%llu\n", s.iat.mean,
                    s.iat.stddev(), s.src_entropy, s.dst_entropy, s.dport_entropy, (unsigned long long)s.ip_csum_bad,
                    (unsigned long long)s.l4_csum_bad);
        for (int i = 1; i < 10; i++)
            if (s.l7_counts[i]) std::printf("l7 %s=%llu\n", L7N[i], (unsigned long long)s.l7_counts[i]);
        const PacketColumns& c = r.pk;
        for (int i = 0; i < show_packets && size_t(i) < c.size(); i++) {
            std::printf("#%d vlan=%u t=%.6f len=%u v%u proto=%u %s:%u -> %s:%u flags=0x%02x pl=%u l7=%s code=%u info=%s extra=%s csum=%u/%u\n",
                        i, c.vlan[i], double(c.ts_ns[i]) / 1e9, c.wirelen[i], c.ip_ver[i], c.proto[i],
                        ip_to_string(&c.src[16 * i], c.ip_ver[i]).c_str(), c.sport[i],
                        ip_to_string(&c.dst[16 * i], c.ip_ver[i]).c_str(), c.dport[i], c.tcp_flags[i],
                        c.payload_len[i], L7N[c.l7[i] < 10 ? c.l7[i] : 0], c.app_code[i], c.info[i].c_str(),
                        c.extra[i].c_str(), c.ip_csum[i], c.l4_csum[i]);
        }
        if (show_flows) {
            for (const Flow& f : r.flows) {
                std::printf("flow %s:%u <-> %s:%u p=%u pk=%llu/%llu by=%llu/%llu dur=%.6f iat_cv=%.4f H=%.3f rtt=%lld retr=%u l7=%s info=%s\n",
                            ip_to_string(f.a.b, f.ip_ver).c_str(), f.pa, ip_to_string(f.b.b, f.ip_ver).c_str(), f.pb,
                            f.proto, (unsigned long long)f.pkts[0], (unsigned long long)f.pkts[1],
                            (unsigned long long)f.bytes[0], (unsigned long long)f.bytes[1], f.duration_s(), f.iat.cv(),
                            f.entropy(), (long long)f.rtt_ns, f.retrans, L7N[f.l7 < 10 ? f.l7 : 0], f.info.c_str());
            }
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
