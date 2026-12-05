// fastpcap - single-pass analysis: packet columns, bidirectional flows, capture-level statistics.
#pragma once
#include <map>
#include <memory>
#include <unordered_map>

#include "decode.hpp"
#include "reader.hpp"
#include "reconstruct.hpp"

namespace fastpcap {

struct Options {
    bool packets = true;
    bool flows = true;
    bool l7 = true;
    bool verify_checksums = false;
    bool entropy = true;           // per-flow payload byte entropy (first 4 KiB of payload)
    bool streams = true;           // TCP stream reassembly
    uint64_t max_packets = 0;      // 0 = unlimited
    double flow_timeout_s = 0.0;   // 0 = flows never expire by idle time
    size_t max_stream_bytes = 4 * 1024 * 1024;
    std::string keylog_path;
    std::string keylog_text;
};

// ------------------------------------------------------------------ columns
struct PacketColumns {
    std::vector<uint64_t> ts_ns;
    std::vector<uint32_t> wirelen, caplen, seq, ack, payload_len, app_code, tunnel_id;
    std::vector<uint16_t> ethertype, vlan, ip_id, sport, dport, window, tcp_mss;
    std::vector<uint8_t> ip_ver, proto, ttl, tos, tcp_flags, tcp_ws, frag, ip_csum, l4_csum;
    std::vector<uint8_t> icmp_type, icmp_code, l7, tunnel;
    std::vector<uint8_t> src, dst;  // n * 16 bytes
    std::vector<std::string> info, extra;
    size_t size() const { return ts_ns.size(); }
};

struct Flow {
    Addr a, b;  // a = initiator (source of first packet)
    uint16_t pa = 0, pb = 0;
    uint8_t proto = 0, ip_ver = 0, l7 = 0;
    uint32_t app_code = 0;
    uint64_t t0 = 0, t1 = 0;
    uint64_t pkts[2] = {0, 0}, bytes[2] = {0, 0}, payload[2] = {0, 0};
    OnlineStats size, iat;
    double jitter = 0, prev_iat = 0;
    bool have_prev_iat = false;
    uint32_t syn = 0, synack = 0, fin = 0, rst = 0, psh = 0, urg = 0, retrans = 0;
    uint8_t flags_or = 0;
    uint32_t max_end[2] = {0, 0};
    bool have_end[2] = {false, false};
    uint64_t syn_ts = 0;
    int64_t rtt_ns = -1;
    uint8_t first_ttl = 0;
    uint16_t first_window = 0, mss = 0;
    uint8_t ws = 255;
    std::string info, extra;
    std::unique_ptr<std::array<uint16_t, 256>> hist;
    uint32_t hist_budget = 4096;

    double duration_s() const { return t1 > t0 ? double(t1 - t0) / 1e9 : 0.0; }
    double entropy() const {
        if (!hist) return 0.0;
        return shannon_entropy(hist->begin(), hist->end());
    }
};

struct FlowKey {
    Addr a, b;
    uint16_t pa = 0, pb = 0;
    uint8_t proto = 0, ver = 0;
    bool operator==(const FlowKey& o) const {
        return pa == o.pa && pb == o.pb && proto == o.proto && ver == o.ver && a == o.a && b == o.b;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        uint64_t h = 1469598103934665603ull;
        auto mix = [&](const uint8_t* p, size_t n) {
            for (size_t i = 0; i < n; i++) {
                h ^= p[i];
                h *= 1099511628211ull;
            }
        };
        mix(k.a.b, 16);
        mix(k.b.b, 16);
        mix(reinterpret_cast<const uint8_t*>(&k.pa), 2);
        mix(reinterpret_cast<const uint8_t*>(&k.pb), 2);
        mix(&k.proto, 1);
        mix(&k.ver, 1);
        return size_t(h);
    }
};

class FlowTable {
   public:
    explicit FlowTable(const Options& o)
        : timeout_ns_(o.flow_timeout_s > 0 ? uint64_t(o.flow_timeout_s * 1e9) : 0), entropy_(o.entropy) {}

    void update(const Decoded& d, uint64_t ts, uint32_t wirelen, const Span& frame) {
        FlowKey k;
        int c = d.src.cmp(d.dst);
        if (c == 0) c = d.sport < d.dport ? -1 : (d.sport > d.dport ? 1 : 0);
        if (c <= 0) { k.a = d.src; k.pa = d.sport; k.b = d.dst; k.pb = d.dport; }
        else        { k.a = d.dst; k.pa = d.dport; k.b = d.src; k.pb = d.sport; }
        k.proto = d.proto;
        k.ver = d.ip_ver;

        size_t idx;
        auto it = map_.find(k);
        if (it != map_.end() && !(timeout_ns_ && ts > flows_[it->second].t1 &&
                                  ts - flows_[it->second].t1 > timeout_ns_)) {
            idx = it->second;
        } else {
            idx = flows_.size();
            flows_.emplace_back();
            Flow& nf = flows_.back();
            nf.a = d.src; nf.pa = d.sport; nf.b = d.dst; nf.pb = d.dport;
            nf.proto = d.proto; nf.ip_ver = d.ip_ver;
            nf.t0 = nf.t1 = ts;
            nf.first_ttl = d.ttl;
            nf.first_window = d.window;
            map_[k] = idx;
        }
        Flow& f = flows_[idx];
        int dir = (d.src == f.a && d.sport == f.pa) ? 0 : 1;

        if (f.pkts[0] + f.pkts[1] > 0) {
            double iat = ts >= f.t1 ? double(ts - f.t1) / 1e9 : 0.0;
            f.iat.add(iat);
            if (f.have_prev_iat) f.jitter += (std::fabs(iat - f.prev_iat) - f.jitter) / 16.0;  // RFC 3550 style
            f.prev_iat = iat;
            f.have_prev_iat = true;
        }
        if (ts > f.t1) f.t1 = ts;
        f.pkts[dir]++;
        f.bytes[dir] += wirelen;
        f.payload[dir] += d.payload_len;
        f.size.add(double(wirelen));

        if (d.proto == 6) {
            uint8_t fl = d.tcp_flags;
            f.flags_or |= fl;
            bool syn = fl & 0x02, ack = fl & 0x10;
            if (syn && !ack) {
                f.syn++;
                if (dir == 0 && f.syn_ts == 0) f.syn_ts = ts ? ts : 1;
                if (d.tcp_mss) f.mss = d.tcp_mss;
                if (d.tcp_ws != 255) f.ws = d.tcp_ws;
            }
            if (syn && ack) {
                f.synack++;
                if (f.syn_ts && f.rtt_ns < 0 && ts >= f.syn_ts) f.rtt_ns = int64_t(ts - f.syn_ts);
            }
            if (fl & 0x01) f.fin++;
            if (fl & 0x04) f.rst++;
            if (fl & 0x08) f.psh++;
            if (fl & 0x20) f.urg++;
            uint32_t end = d.seq + d.payload_len + (syn ? 1u : 0u) + ((fl & 0x01) ? 1u : 0u);
            if (d.payload_len > 0) {
                if (f.have_end[dir]) {
                    int32_t diff = int32_t(end - f.max_end[dir]);
                    if (diff <= 0) f.retrans++;
                    else f.max_end[dir] = end;
                } else {
                    f.have_end[dir] = true;
                    f.max_end[dir] = end;
                }
            } else if (syn || (fl & 0x01)) {
                if (!f.have_end[dir] || int32_t(end - f.max_end[dir]) > 0) {
                    f.have_end[dir] = true;
                    f.max_end[dir] = end;
                }
            }
        }

        if (d.l7 != L7_NONE && (f.l7 == L7_NONE || (f.l7 == d.l7 && f.info.empty() && !d.info.empty()))) {
            f.l7 = d.l7;
            f.app_code = d.app_code;
            f.info = d.info;
            f.extra = d.extra;
        }

        if (entropy_ && d.payload_len > 0 && f.hist_budget > 0 && frame.has(d.payload_off, d.payload_len)) {
            if (!f.hist) {
                f.hist.reset(new std::array<uint16_t, 256>());
                f.hist->fill(0);
            }
            uint32_t n = std::min<uint32_t>(d.payload_len, f.hist_budget);
            const uint8_t* p = frame.p + d.payload_off;
            for (uint32_t i = 0; i < n; i++) (*f.hist)[p[i]]++;
            f.hist_budget -= n;
        }
    }

    std::vector<Flow>& flows() { return flows_; }

   private:
    uint64_t timeout_ns_;
    bool entropy_;
    std::unordered_map<FlowKey, size_t, FlowKeyHash> map_;
    std::vector<Flow> flows_;
};

// ------------------------------------------------------------------ summary
struct Talker {
    Addr addr;
    uint8_t ver = 0;
    uint64_t pkts = 0, bytes = 0;
};
struct PortCount {
    uint8_t proto = 0;
    uint16_t port = 0;
    uint64_t count = 0;
};

struct Summary {
    uint64_t packets = 0, bytes = 0, undecoded = 0;
    uint64_t first_ts_ns = 0, last_ts_ns = 0;
    uint64_t ipv4 = 0, ipv6 = 0, arp = 0, vlan = 0, fragments = 0;
    uint64_t defragmented = 0, tunnels = 0, tcp_streams = 0;
    uint64_t ip_csum_bad = 0, l4_csum_bad = 0;
    uint64_t out_of_order_ts = 0;
    std::map<uint8_t, uint64_t> proto_counts;
    uint64_t l7_counts[16] = {0};
    OnlineStats size, iat;
    double src_entropy = 0, dst_entropy = 0, dport_entropy = 0;
    uint64_t unique_src = 0, unique_dst = 0;
    std::vector<Talker> top_src, top_dst;
    std::vector<PortCount> top_ports;
    double duration_s() const { return last_ts_ns > first_ts_ns ? double(last_ts_ns - first_ts_ns) / 1e9 : 0.0; }
};

struct Result {
    FileInfo info;
    Summary summary;
    PacketColumns pk;
    std::vector<Flow> flows;
    std::vector<TcpStream> streams;
};

namespace detail {

struct Count {
    uint64_t pkts = 0, bytes = 0;
};

inline std::vector<Talker> top_n(const std::unordered_map<Addr, Count, AddrHash>& m, size_t n) {
    std::vector<Talker> v;
    v.reserve(m.size());
    for (auto& kv : m) {
        Talker t;
        t.addr = kv.first;
        t.ver = (kv.first.b[10] == 0xff && kv.first.b[11] == 0xff) ? 4 : 6;
        t.pkts = kv.second.pkts;
        t.bytes = kv.second.bytes;
        v.push_back(t);
    }
    size_t k = std::min(n, v.size());
    std::partial_sort(v.begin(), v.begin() + k, v.end(), [](const Talker& x, const Talker& y) {
        return x.bytes != y.bytes ? x.bytes > y.bytes : x.addr.cmp(y.addr) < 0;
    });
    v.resize(k);
    return v;
}

inline double map_entropy(const std::unordered_map<Addr, Count, AddrHash>& m) {
    std::vector<uint64_t> c;
    c.reserve(m.size());
    for (auto& kv : m) c.push_back(kv.second.pkts);
    return shannon_entropy(c.begin(), c.end());
}

}  // namespace detail

inline void analyze(Span file, const Options& o, Result& r) {
    DecodeOptions dop;
    dop.l7 = o.l7;
    dop.verify_checksums = o.verify_checksums;

    Decoded d;
    FlowTable ft(o);
    IpDefragmenter defrag;
    TcpReassembler tcp_re(o.streams, o.max_stream_bytes);
    quic::KeyLog kl;
    if (!o.keylog_path.empty()) kl.load_file(o.keylog_path);
    if (!o.keylog_text.empty()) kl.load_text(o.keylog_text);
    QuicKeyLogTracker quic_tracker(kl);

    Summary& s = r.summary;
    std::unordered_map<Addr, detail::Count, AddrHash> src_map, dst_map;
    std::map<uint32_t, uint64_t> port_map;
    bool have_prev = false;
    uint64_t prev_ts = 0;
    std::vector<uint8_t> reassembled_buf;

    r.info = read_capture(file, [&](const RawPacket& rp) -> bool {
        if (o.max_packets && s.packets >= o.max_packets) return false;
        d.reset();
        decode_frame(rp.data, rp.linktype, dop, d);
        Span active_frame = rp.data;

        if (d.frag) {
            uint8_t rproto = 0;
            if (defrag.feed(d, rp.data, rp.ts_ns, reassembled_buf, rproto)) {
                s.defragmented++;
                d.proto = rproto;
                active_frame = Span{reassembled_buf.data(), reassembled_buf.size()};
                decode_l4(active_frame, 0, active_frame.n, true, d.ip_ver == 6, dop, d);
            }
        }

        if (o.l7 && !kl.empty() && d.proto == 17 && (d.sport == 443 || d.dport == 443) &&
            active_frame.has(d.payload_off, d.payload_len) && d.payload_len > 0) {
            Span pl{active_frame.p + d.payload_off, d.payload_len};
            quic::DecryptedQuicInfo qi;
            if (d.l7 == L7_QUIC) {
                if (quic::decrypt_quic_initial(pl, qi)) {
                    quic_tracker.register_initial(qi, d.src, d.dst, d.sport, d.dport);
                }
            }
            if (!qi.decrypted && quic_tracker.try_decrypt_with_keylog(pl, d.src, d.dst, d.sport, d.dport, qi)) {
                d.l7 = L7_QUIC;
                if (qi.version) d.app_code = qi.version;
                if (!qi.frames_summary.empty()) d.extra = qi.frames_summary;
                if (qi.crypto_data.size() >= 4) {
                    Span cr{qi.crypto_data.data(), qi.crypto_data.size()};
                    uint8_t ht = cr.u8(0);
                    uint32_t saved_ver = d.app_code;
                    if (ht == 1) parse_client_hello_body(cr, 4, d);
                    else if (ht == 2) parse_server_hello_body(cr, 4, d);
                    d.l7 = L7_QUIC;
                    if (saved_ver) d.app_code = saved_ver;
                }
            }
        }

        if (d.proto == 6 && d.ip_ver != 0 && (!d.frag || active_frame.p == reassembled_buf.data())) {
            Span tcp_pl = active_frame.has(d.payload_off, d.payload_len)
                              ? Span{active_frame.p + d.payload_off, d.payload_len}
                              : Span{};
            int new_dir = -1;
            TcpStream* st = tcp_re.feed(d, tcp_pl, new_dir);
            if (st && new_dir >= 0 && o.l7 &&
                (d.l7 == L7_NONE || (d.l7 == L7_TLS && d.info.empty()) || st->l7 == L7_HTTP2)) {
                Span sspan{st->dir[new_dir].data.data(), st->dir[new_dir].data.size()};
                bool matched = false;
                if (d.l7 == L7_NONE || (d.l7 == L7_TLS && d.info.empty())) {
                    if (parse_tls(sspan, d) && !d.info.empty()) matched = true;
                    else if (parse_http2_decoded(sspan, d, st->l7 == L7_HTTP2)) matched = true;
                    else if (d.l7 == L7_NONE && parse_http(sspan, d)) matched = true;
                } else if (st->l7 == L7_HTTP2 && d.l7 == L7_NONE) {
                    if (parse_http2_decoded(tcp_pl, d, true)) matched = true;
                }
                if (matched) {
                    if (st->l7 == L7_NONE || (st->l7 == d.l7 && st->info.empty() && !d.info.empty())) {
                        st->l7 = d.l7;
                        st->app_code = d.app_code;
                        st->info = d.info;
                        st->extra = d.extra;
                    }
                }
            }
        }

        s.packets++;
        s.bytes += rp.wirelen;
        s.size.add(double(rp.wirelen));
        if (!have_prev) {
            s.first_ts_ns = s.last_ts_ns = rp.ts_ns;
        } else {
            if (rp.ts_ns >= prev_ts) s.iat.add(double(rp.ts_ns - prev_ts) / 1e9);
            else s.out_of_order_ts++;
            if (rp.ts_ns < s.first_ts_ns) s.first_ts_ns = rp.ts_ns;
            if (rp.ts_ns > s.last_ts_ns) s.last_ts_ns = rp.ts_ns;
        }
        prev_ts = rp.ts_ns;
        have_prev = true;

        if (!d.l3) s.undecoded++;
        if (d.vlan != 0xFFFF) s.vlan++;
        if (d.tunnel != TUNNEL_NONE) s.tunnels++;
        if (d.ip_ver == 4) s.ipv4++;
        else if (d.ip_ver == 6) s.ipv6++;
        else if (d.l7 == L7_ARP) s.arp++;
        if (d.frag) s.fragments++;
        if (d.ip_csum == 0) s.ip_csum_bad++;
        if (d.l4_csum == 0) s.l4_csum_bad++;
        if (d.l7 < 16) s.l7_counts[d.l7]++;

        if (d.ip_ver != 0) {
            s.proto_counts[d.proto]++;
            auto& sc = src_map[d.src];
            sc.pkts++;
            sc.bytes += rp.wirelen;
            auto& dc = dst_map[d.dst];
            dc.pkts++;
            dc.bytes += rp.wirelen;
            if (d.proto == 6 || d.proto == 17) port_map[(uint32_t(d.proto) << 16) | d.dport]++;
            if (o.flows) ft.update(d, rp.ts_ns, rp.wirelen, active_frame);
        }

        if (o.packets) {
            PacketColumns& c = r.pk;
            c.ts_ns.push_back(rp.ts_ns);
            c.wirelen.push_back(rp.wirelen);
            c.caplen.push_back(rp.caplen);
            c.seq.push_back(d.seq);
            c.ack.push_back(d.ack);
            c.payload_len.push_back(d.payload_len);
            c.app_code.push_back(d.app_code);
            c.tunnel_id.push_back(d.tunnel_id);
            c.ethertype.push_back(d.ethertype);
            c.vlan.push_back(d.vlan);
            c.ip_id.push_back(d.ip_id);
            c.sport.push_back(d.sport);
            c.dport.push_back(d.dport);
            c.window.push_back(d.window);
            c.tcp_mss.push_back(d.tcp_mss);
            c.ip_ver.push_back(d.ip_ver);
            c.proto.push_back(d.proto);
            c.ttl.push_back(d.ttl);
            c.tos.push_back(d.tos);
            c.tcp_flags.push_back(d.tcp_flags);
            c.tcp_ws.push_back(d.tcp_ws);
            c.frag.push_back(d.frag);
            c.ip_csum.push_back(d.ip_csum);
            c.l4_csum.push_back(d.l4_csum);
            c.icmp_type.push_back(d.icmp_type);
            c.icmp_code.push_back(d.icmp_code);
            c.l7.push_back(d.l7);
            c.tunnel.push_back(d.tunnel);
            c.src.insert(c.src.end(), d.src.b, d.src.b + 16);
            c.dst.insert(c.dst.end(), d.dst.b, d.dst.b + 16);
            c.info.push_back(d.info);
            c.extra.push_back(d.extra);
        }
        return true;
    });

    tcp_re.finalize();
    s.tcp_streams = tcp_re.streams().size();
    if (o.streams) r.streams = std::move(tcp_re.streams());

    s.unique_src = src_map.size();
    s.unique_dst = dst_map.size();
    s.src_entropy = detail::map_entropy(src_map);
    s.dst_entropy = detail::map_entropy(dst_map);
    {
        std::vector<uint64_t> pc;
        std::vector<PortCount> ports;
        for (auto& kv : port_map) {
            pc.push_back(kv.second);
            PortCount p;
            p.proto = uint8_t(kv.first >> 16);
            p.port = uint16_t(kv.first & 0xFFFF);
            p.count = kv.second;
            ports.push_back(p);
        }
        s.dport_entropy = shannon_entropy(pc.begin(), pc.end());
        size_t k = std::min<size_t>(10, ports.size());
        std::partial_sort(ports.begin(), ports.begin() + k, ports.end(), [](const PortCount& x, const PortCount& y) {
            return x.count != y.count ? x.count > y.count : (x.proto != y.proto ? x.proto < y.proto : x.port < y.port);
        });
        ports.resize(k);
        s.top_ports = std::move(ports);
    }
    s.top_src = detail::top_n(src_map, 10);
    s.top_dst = detail::top_n(dst_map, 10);
    r.flows = std::move(ft.flows());
}

}  // namespace fastpcap
