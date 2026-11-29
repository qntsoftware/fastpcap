// fastpcap - protocol decoder: L2 (Ethernet, VLAN, SLL, loopback, raw, MPLS, PPPoE),
// L3 (IPv4, IPv6 + extension headers, ARP), L4 (TCP, UDP, ICMP, ICMPv6, SCTP, IGMP),
// L7 (DNS, HTTP, TLS + JA3, DHCP, SSH, NTP, QUIC). All reads are bounds-checked.
#pragma once
#include <string>
#include <string_view>

#include "util.hpp"

namespace fastpcap {

struct DecodeOptions {
    bool l7 = true;
    bool verify_checksums = false;
};

enum : uint8_t {
    L7_NONE = 0, L7_DNS = 1, L7_HTTP = 2, L7_TLS = 3, L7_DHCP = 4,
    L7_SSH = 5, L7_NTP = 6, L7_QUIC = 7, L7_ARP = 8
};

struct Decoded {
    bool l3 = false;  // an IP or ARP header was parsed
    uint16_t ethertype = 0;
    uint16_t vlan = 0xFFFF;
    uint8_t ip_ver = 0;  // 4, 6 or 0 (non-IP)
    uint8_t proto = 0;
    uint8_t ttl = 0, tos = 0;
    uint16_t ip_id = 0;
    Addr src, dst;
    uint16_t sport = 0, dport = 0;
    uint8_t tcp_flags = 0;
    uint32_t seq = 0, ack = 0;
    uint16_t window = 0, tcp_mss = 0;
    uint8_t tcp_ws = 255;  // 255 = option absent
    uint32_t payload_off = 0, payload_len = 0;
    uint8_t frag = 0;                    // 1 = fragmented datagram
    uint8_t ip_csum = 2, l4_csum = 2;    // 1 ok, 0 bad, 2 not checked
    uint8_t icmp_type = 0, icmp_code = 0;
    uint8_t l7 = L7_NONE;
    uint32_t app_code = 0;
    std::string info, extra;

    void reset() {
        std::string i(std::move(info)), e(std::move(extra));
        *this = Decoded();
        i.clear();
        e.clear();
        info = std::move(i);
        extra = std::move(e);
    }
};

// ------------------------------------------------------------------ L7 helpers
inline bool is_grease(uint16_t v) { return (v & 0x0F0F) == 0x0A0A && (v >> 8) == (v & 0xFF); }

inline char printable(uint8_t c) { return (c >= 0x20 && c < 0x7f) ? char(c) : '?'; }

// DNS name with compression pointers; guards against loops and over-long names.
inline bool dns_read_name(const Span& m, size_t pos, std::string& out, size_t& next) {
    out.clear();
    size_t p = pos, total = 0;
    bool jumped = false;
    int jumps = 0;
    next = pos;
    for (;;) {
        if (p >= m.n) return false;
        uint8_t l = m.p[p];
        if (l == 0) {
            if (!jumped) next = p + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (p + 1 >= m.n) return false;
            size_t ptr = (size_t(l & 0x3F) << 8) | m.p[p + 1];
            if (!jumped) {
                next = p + 2;
                jumped = true;
            }
            if (++jumps > 16 || ptr >= m.n) return false;
            p = ptr;
            continue;
        }
        if (l & 0xC0) return false;
        if (p + 1 + l > m.n) return false;
        total += size_t(l) + 1;
        if (total > 255) return false;
        if (!out.empty()) out.push_back('.');
        for (size_t i = 0; i < l; i++) out.push_back(printable(m.p[p + 1 + i]));
        p += 1 + size_t(l);
    }
    if (out.empty()) out = ".";
    return true;
}

inline bool parse_dns(const Span& m, Decoded& d) {
    if (m.n < 12) return false;
    uint16_t flags = m.be16(2), qd = m.be16(4), an = m.be16(6);
    if (((flags >> 11) & 0xF) > 5 || qd == 0 || qd > 8) return false;
    std::string name;
    size_t next = 0;
    if (!dns_read_name(m, 12, name, next) || !m.has(next, 4)) return false;
    bool qr = (flags & 0x8000) != 0;
    d.l7 = L7_DNS;
    d.info = name;
    d.app_code = m.be16(next);
    d.extra = qr ? "R" : "Q";
    d.extra += " rcode=" + std::to_string(flags & 0xF) + " an=" + std::to_string(an);
    if (!qr || an == 0) return true;
    size_t pos = next + 4;
    std::string tmp;
    for (unsigned i = 1; i < qd; i++) {  // skip extra questions
        if (!dns_read_name(m, pos, tmp, next) || !m.has(next, 4)) return true;
        pos = next + 4;
    }
    int shown = 0;
    for (unsigned i = 0; i < an && i < 32 && shown < 4; i++) {
        if (!dns_read_name(m, pos, tmp, next) || !m.has(next, 10)) break;
        uint16_t type = m.be16(next), rdlen = m.be16(next + 8);
        size_t rd = next + 10;
        if (!m.has(rd, rdlen)) break;
        if (type == 1 && rdlen == 4) {
            d.extra += (shown++ ? "," : " ips=") + ip_to_string(Addr::v4(m.p + rd).b, 4);
        } else if (type == 28 && rdlen == 16) {
            d.extra += (shown++ ? "," : " ips=") + ip_to_string(Addr::v6(m.p + rd).b, 6);
        }
        pos = rd + rdlen;
    }
    return true;
}

inline bool starts_with(const Span& m, const char* s) {
    size_t n = std::strlen(s);
    return m.n >= n && std::memcmp(m.p, s, n) == 0;
}

inline bool parse_http(const Span& m, Decoded& d) {
    static const char* const METHODS[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                                          "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "};
    bool req = false;
    for (auto s : METHODS)
        if (starts_with(m, s)) req = true;
    bool resp = !req && starts_with(m, "HTTP/1.");
    if (!req && !resp) return false;
    std::string_view txt(reinterpret_cast<const char*>(m.p), std::min<size_t>(m.n, 2048));
    size_t eol = txt.find('\n');
    std::string_view first = txt.substr(0, eol == std::string_view::npos ? txt.size() : eol);
    if (!first.empty() && first.back() == '\r') first.remove_suffix(1);
    if (first.find("HTTP/") == std::string_view::npos) return false;
    d.l7 = L7_HTTP;
    d.extra.assign(first.substr(0, 160));
    for (auto& c : d.extra) c = printable(uint8_t(c));
    if (resp && first.size() >= 12) {
        uint32_t code = 0;
        for (int i = 9; i < 12; i++) {
            if (first[i] < '0' || first[i] > '9') { code = 0; break; }
            code = code * 10 + uint32_t(first[i] - '0');
        }
        d.app_code = code;
    }
    size_t pos = eol == std::string_view::npos ? txt.size() : eol + 1;
    while (pos < txt.size()) {
        size_t e = txt.find('\n', pos);
        std::string_view line = txt.substr(pos, e == std::string_view::npos ? std::string_view::npos : e - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.empty()) break;
        if (line.size() > 5 && (line[0] | 0x20) == 'h' && (line[1] | 0x20) == 'o' && (line[2] | 0x20) == 's' &&
            (line[3] | 0x20) == 't' && line[4] == ':') {
            std::string_view v = line.substr(5);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
            d.info.assign(v.substr(0, 255));
            for (auto& c : d.info) c = printable(uint8_t(c));
            break;
        }
        if (e == std::string_view::npos) break;
        pos = e + 1;
    }
    return true;
}

inline void tls_join(std::string& out, const std::vector<uint16_t>& v) {
    for (size_t i = 0; i < v.size(); i++) {
        if (i) out += '-';
        out += std::to_string(v[i]);
    }
}

inline void parse_client_hello(const Span& r, Decoded& d) {
    size_t p = 9;
    uint16_t ver = r.be16(p);
    p += 2 + 32;
    if (!r.has(p, 1)) return;
    p += 1 + size_t(r.u8(p));
    if (!r.has(p, 2)) return;
    size_t cl = r.be16(p);
    p += 2;
    if (!r.has(p, cl)) return;
    std::vector<uint16_t> ciphers, exts, groups, fmts;
    for (size_t i = 0; i + 1 < cl; i += 2) {
        uint16_t v = r.be16(p + i);
        if (!is_grease(v)) ciphers.push_back(v);
    }
    p += cl;
    if (!r.has(p, 1)) return;
    p += 1 + size_t(r.u8(p));
    uint16_t best_ver = 0;
    if (r.has(p, 2)) {
        size_t el = r.be16(p);
        p += 2;
        size_t ee = std::min(r.n, p + el);
        while (p + 4 <= ee) {
            uint16_t type = r.be16(p), len = r.be16(p + 2);
            p += 4;
            if (p + len > ee) break;
            if (!is_grease(type)) exts.push_back(type);
            if (type == 0x0000 && len >= 5) {  // server_name
                size_t nl = r.be16(p + 3);
                if (r.has(p + 5, nl) && r.u8(p + 2) == 0) {
                    d.info.assign(reinterpret_cast<const char*>(r.p + p + 5), nl);
                    for (auto& c : d.info) c = printable(uint8_t(c));
                }
            } else if (type == 0x000a && len >= 2) {  // supported_groups
                size_t gl = r.be16(p);
                for (size_t i = 0; i + 1 < gl && 2 + i + 1 < len; i += 2) {
                    uint16_t g = r.be16(p + 2 + i);
                    if (!is_grease(g)) groups.push_back(g);
                }
            } else if (type == 0x000b && len >= 1) {  // ec_point_formats
                size_t fl = r.u8(p);
                for (size_t i = 0; i < fl && 1 + i < len; i++) fmts.push_back(r.u8(p + 1 + i));
            } else if (type == 0x002b && len >= 1) {  // supported_versions
                size_t vl = r.u8(p);
                for (size_t i = 0; i + 1 < vl && 1 + i + 1 < len; i += 2) {
                    uint16_t v = r.be16(p + 1 + i);
                    if (!is_grease(v) && v > best_ver) best_ver = v;
                }
            }
            p += len;
        }
    }
    std::string ja3 = std::to_string(ver) + ",";
    tls_join(ja3, ciphers); ja3 += ',';
    tls_join(ja3, exts);    ja3 += ',';
    tls_join(ja3, groups);  ja3 += ',';
    tls_join(ja3, fmts);
    d.extra = md5_hex(reinterpret_cast<const uint8_t*>(ja3.data()), ja3.size());
    d.app_code = best_ver ? best_ver : ver;
}

inline void parse_server_hello(const Span& r, Decoded& d) {
    size_t p = 9;
    d.app_code = r.be16(p);
    p += 2 + 32;
    if (!r.has(p, 1)) return;
    p += 1 + size_t(r.u8(p));
    if (!r.has(p, 3)) return;
    char buf[40];
    std::snprintf(buf, sizeof buf, "ServerHello cipher=0x%04x", r.be16(p));
    d.extra = buf;
    p += 3;
    if (!r.has(p, 2)) return;
    size_t ee = std::min(r.n, p + 2 + size_t(r.be16(p)));
    p += 2;
    while (p + 4 <= ee) {
        uint16_t type = r.be16(p), len = r.be16(p + 2);
        p += 4;
        if (p + len > ee) break;
        if (type == 0x002b && len == 2) d.app_code = r.be16(p);
        p += len;
    }
}

inline bool parse_tls(const Span& m, Decoded& d) {
    if (m.n < 5) return false;
    uint8_t ct = m.u8(0);
    if (ct < 20 || ct > 23 || m.u8(1) != 3 || m.u8(2) > 4) return false;
    d.l7 = L7_TLS;
    d.app_code = m.be16(1);
    if (ct != 22 || m.n < 10) return true;
    Span r{m.p, std::min<size_t>(m.n, 5 + size_t(m.be16(3)))};
    uint8_t ht = r.u8(5);
    if (ht == 1) parse_client_hello(r, d);
    else if (ht == 2) parse_server_hello(r, d);
    return true;
}

inline bool parse_dhcp(const Span& m, Decoded& d) {
    if (m.n < 241 || m.be32(236) != 0x63825363u) return false;
    d.l7 = L7_DHCP;
    d.extra = m.u8(0) == 1 ? "request" : "reply";
    size_t p = 240;
    while (p < m.n) {
        uint8_t c = m.u8(p);
        if (c == 255) break;
        if (c == 0) { p++; continue; }
        if (p + 1 >= m.n) break;
        size_t l = m.u8(p + 1);
        if (p + 2 + l > m.n) break;
        if (c == 53 && l == 1) d.app_code = m.u8(p + 2);
        if (c == 12) {
            d.info.assign(reinterpret_cast<const char*>(m.p + p + 2), l);
            for (auto& ch : d.info) ch = printable(uint8_t(ch));
        }
        p += 2 + l;
    }
    return true;
}

inline void detect_l7(const Span& f, Decoded& d) {
    if (!f.has(d.payload_off, d.payload_len) || d.payload_len == 0) return;
    Span pl{f.p + d.payload_off, d.payload_len};
    uint16_t sp = d.sport, dp = d.dport;
    if (d.proto == 17) {
        if (sp == 53 || dp == 53 || sp == 5353 || dp == 5353 || sp == 5355 || dp == 5355) {
            if (parse_dns(pl, d)) return;
        }
        if ((sp == 67 || sp == 68) && (dp == 67 || dp == 68)) {
            if (parse_dhcp(pl, d)) return;
        }
        if ((sp == 123 || dp == 123) && pl.n >= 48) {
            unsigned ver = (pl.u8(0) >> 3) & 7, mode = pl.u8(0) & 7;
            if (ver >= 1 && ver <= 4 && mode >= 1 && mode <= 5) {
                d.l7 = L7_NTP;
                d.app_code = mode;
                d.extra = "v" + std::to_string(ver);
                return;
            }
        }
        if ((sp == 443 || dp == 443) && pl.n >= 5 && (pl.u8(0) & 0xC0) == 0xC0 && pl.be32(1) != 0) {
            d.l7 = L7_QUIC;
            d.app_code = pl.be32(1);
            return;
        }
    } else if (d.proto == 6) {
        if (sp == 53 || dp == 53) {
            if (pl.n > 2 && parse_dns(pl.from(2), d)) return;
        }
        if (parse_tls(pl, d)) return;
        if (parse_http(pl, d)) return;
        if (starts_with(pl, "SSH-")) {
            d.l7 = L7_SSH;
            size_t e = 0;
            while (e < pl.n && e < 100 && pl.p[e] != '\r' && pl.p[e] != '\n') e++;
            d.info.assign(reinterpret_cast<const char*>(pl.p), e);
            for (auto& c : d.info) c = printable(uint8_t(c));
        }
    }
}

// ------------------------------------------------------------------ L4
inline uint8_t verify_l4(const Span& f, size_t pos, size_t len, uint8_t proto, bool v6,
                         const Addr& s, const Addr& dd, bool pseudo) {
    if (!f.has(pos, len)) return 2;
    uint64_t sum = 0;
    if (pseudo) {
        if (!v6) {
            sum = csum_acc(s.b + 12, 4);
            sum = csum_acc(dd.b + 12, 4, sum);
            sum += proto;
            sum += len;
        } else {
            sum = csum_acc(s.b, 16);
            sum = csum_acc(dd.b, 16, sum);
            sum += (len >> 16);
            sum += (len & 0xFFFF);
            sum += proto;
        }
    }
    sum = csum_acc(f.p + pos, len, sum);
    return csum_fold(sum) == 0 ? 1 : 0;
}

inline void decode_l4(const Span& f, size_t pos, size_t end, bool complete, bool v6,
                      const DecodeOptions& o, Decoded& d) {
    if (end > f.n) end = f.n;
    if (pos > end) return;
    size_t avail = end - pos;
    bool chk = o.verify_checksums && complete && !d.frag;
    switch (d.proto) {
        case 6: {  // TCP
            if (avail < 20) return;
            d.sport = f.be16(pos);
            d.dport = f.be16(pos + 2);
            d.seq = f.be32(pos + 4);
            d.ack = f.be32(pos + 8);
            size_t doff = size_t(f.u8(pos + 12) >> 4) * 4;
            d.tcp_flags = f.u8(pos + 13);
            d.window = f.be16(pos + 14);
            if (doff < 20 || doff > avail) {
                d.payload_off = uint32_t(pos);
                d.payload_len = 0;
                return;
            }
            size_t q = pos + 20, qe = pos + doff;
            while (q < qe) {
                uint8_t kind = f.u8(q);
                if (kind == 0) break;
                if (kind == 1) { q++; continue; }
                if (q + 1 >= qe) break;
                size_t l = f.u8(q + 1);
                if (l < 2 || q + l > qe) break;
                if (kind == 2 && l == 4) d.tcp_mss = f.be16(q + 2);
                else if (kind == 3 && l == 3) d.tcp_ws = f.u8(q + 2);
                q += l;
            }
            d.payload_off = uint32_t(pos + doff);
            d.payload_len = uint32_t(avail - doff);
            if (chk) d.l4_csum = verify_l4(f, pos, avail, 6, v6, d.src, d.dst, true);
            break;
        }
        case 17: {  // UDP
            if (avail < 8) return;
            d.sport = f.be16(pos);
            d.dport = f.be16(pos + 2);
            size_t ulen = f.be16(pos + 4);
            size_t plen = avail - 8;
            if (ulen >= 8 && ulen - 8 < plen) plen = ulen - 8;
            d.payload_off = uint32_t(pos + 8);
            d.payload_len = uint32_t(plen);
            if (chk && ulen >= 8 && ulen <= avail) {
                if (!v6 && f.be16(pos + 6) == 0) d.l4_csum = 2;
                else d.l4_csum = verify_l4(f, pos, ulen, 17, v6, d.src, d.dst, true);
            }
            break;
        }
        case 1:  // ICMP
            if (avail < 4) return;
            d.icmp_type = f.u8(pos);
            d.icmp_code = f.u8(pos + 1);
            d.payload_off = uint32_t(pos + 4);
            d.payload_len = uint32_t(avail - 4);
            if (chk) d.l4_csum = verify_l4(f, pos, avail, 1, false, d.src, d.dst, false);
            break;
        case 58:  // ICMPv6
            if (avail < 4) return;
            d.icmp_type = f.u8(pos);
            d.icmp_code = f.u8(pos + 1);
            d.payload_off = uint32_t(pos + 4);
            d.payload_len = uint32_t(avail - 4);
            if (chk) d.l4_csum = verify_l4(f, pos, avail, 58, true, d.src, d.dst, true);
            break;
        case 132:  // SCTP
            if (avail < 12) return;
            d.sport = f.be16(pos);
            d.dport = f.be16(pos + 2);
            break;
        case 2:  // IGMP
            if (avail < 4) return;
            d.icmp_type = f.u8(pos);
            d.icmp_code = f.u8(pos + 1);
            break;
        default:
            d.payload_off = uint32_t(pos);
            d.payload_len = uint32_t(avail);
            break;
    }
    if (o.l7) detect_l7(f, d);
}

// ------------------------------------------------------------------ L3
inline void decode_ipv4(const Span& f, size_t off, const DecodeOptions& o, Decoded& d) {
    if (!f.has(off, 20) || (f.u8(off) >> 4) != 4) return;
    size_t ihl = size_t(f.u8(off) & 15) * 4;
    if (ihl < 20 || !f.has(off, ihl)) return;
    size_t total = f.be16(off + 2);
    if (total != 0 && total < ihl) return;
    d.l3 = true;
    d.ip_ver = 4;
    d.tos = f.u8(off + 1);
    d.ip_id = f.be16(off + 4);
    uint16_t ff = f.be16(off + 6);
    d.ttl = f.u8(off + 8);
    d.proto = f.u8(off + 9);
    d.src = Addr::v4(f.p + off + 12);
    d.dst = Addr::v4(f.p + off + 16);
    bool mf = (ff & 0x2000) != 0;
    size_t fo = ff & 0x1FFF;
    d.frag = (mf || fo) ? 1 : 0;
    bool complete = total != 0 && off + total <= f.n;
    size_t end = (total == 0) ? f.n : std::min(f.n, off + total);  // total==0: TSO offload
    if (o.verify_checksums) d.ip_csum = csum_fold(csum_acc(f.p + off, ihl)) == 0 ? 1 : 0;
    size_t pos = off + ihl;
    if (fo != 0) {  // non-first fragment: no L4 header
        d.payload_off = uint32_t(std::min(pos, end));
        d.payload_len = uint32_t(end > pos ? end - pos : 0);
        return;
    }
    decode_l4(f, pos, end, complete, false, o, d);
}

inline void decode_ipv6(const Span& f, size_t off, const DecodeOptions& o, Decoded& d) {
    if (!f.has(off, 40) || (f.u8(off) >> 4) != 6) return;
    d.l3 = true;
    d.ip_ver = 6;
    d.tos = uint8_t((f.be32(off) >> 20) & 0xFF);
    size_t plen = f.be16(off + 4);
    uint8_t nh = f.u8(off + 6);
    d.ttl = f.u8(off + 7);
    d.src = Addr::v6(f.p + off + 8);
    d.dst = Addr::v6(f.p + off + 24);
    bool complete = plen != 0 && off + 40 + plen <= f.n;
    size_t end = plen == 0 ? f.n : std::min(f.n, off + 40 + plen);
    size_t pos = off + 40;
    for (int i = 0; i < 8; i++) {
        if (nh == 0 || nh == 43 || nh == 60) {
            if (pos + 2 > end) { d.proto = nh; return; }
            uint8_t next = f.u8(pos);
            size_t len = (size_t(f.u8(pos + 1)) + 1) * 8;
            nh = next;
            pos += len;
        } else if (nh == 51) {  // AH
            if (pos + 2 > end) { d.proto = nh; return; }
            uint8_t next = f.u8(pos);
            size_t len = (size_t(f.u8(pos + 1)) + 2) * 4;
            nh = next;
            pos += len;
        } else if (nh == 44) {  // fragment
            if (pos + 8 > end) { d.proto = nh; return; }
            uint16_t fr = f.be16(pos + 2);
            nh = f.u8(pos);
            pos += 8;
            d.frag = 1;
            d.ip_id = uint16_t(f.be32(pos - 4) & 0xFFFF);
            if (fr & 0xFFF8) {
                d.proto = nh;
                d.payload_off = uint32_t(std::min(pos, end));
                d.payload_len = uint32_t(end > pos ? end - pos : 0);
                return;
            }
        } else {
            break;
        }
        if (pos > end) { d.proto = nh; return; }
    }
    d.proto = nh;
    if (nh == 50) {  // ESP: opaque
        d.payload_off = uint32_t(std::min(pos, end));
        d.payload_len = uint32_t(end > pos ? end - pos : 0);
        return;
    }
    decode_l4(f, pos, end, complete, true, o, d);
}

inline void decode_arp(const Span& f, size_t off, Decoded& d) {
    if (!f.has(off, 28)) return;
    d.l3 = true;
    d.l7 = L7_ARP;
    d.app_code = f.be16(off + 6);
    if (f.u8(off + 4) == 6 && f.u8(off + 5) == 4 && f.be16(off + 2) == 0x0800) {
        d.src = Addr::v4(f.p + off + 14);
        d.dst = Addr::v4(f.p + off + 24);
        d.info = mac_to_string(f.p + off + 8);
        d.extra = mac_to_string(f.p + off + 18);
    }
}

inline void decode_l3(const Span& f, size_t off, uint16_t et, const DecodeOptions& o, Decoded& d) {
    d.ethertype = et;
    switch (et) {
        case 0x0800: decode_ipv4(f, off, o, d); break;
        case 0x86DD: decode_ipv6(f, off, o, d); break;
        case 0x0806: decode_arp(f, off, d); break;
        case 0x8847:
        case 0x8848: {  // MPLS
            for (int i = 0; i < 8; i++) {
                if (!f.has(off, 4)) return;
                bool bottom = (f.be32(off) >> 8) & 1;
                off += 4;
                if (bottom) break;
            }
            uint8_t nib = f.u8(off) >> 4;
            if (nib == 4) decode_ipv4(f, off, o, d);
            else if (nib == 6) decode_ipv6(f, off, o, d);
            break;
        }
        case 0x8864: {  // PPPoE session
            if (!f.has(off, 8)) return;
            uint16_t ppp = f.be16(off + 6);
            if (ppp == 0x0021) decode_ipv4(f, off + 8, o, d);
            else if (ppp == 0x0057) decode_ipv6(f, off + 8, o, d);
            break;
        }
        default: break;
    }
}

// ------------------------------------------------------------------ L2
inline void decode_frame(const Span& f, uint32_t linktype, const DecodeOptions& o, Decoded& d) {
    switch (linktype) {
        case 1: {  // Ethernet
            if (!f.has(0, 14)) return;
            uint16_t et = f.be16(12);
            size_t off = 14;
            for (int i = 0; i < 3 && (et == 0x8100 || et == 0x88A8 || et == 0x9100); i++) {
                if (!f.has(off, 4)) return;
                if (d.vlan == 0xFFFF) d.vlan = f.be16(off) & 0x0FFF;
                et = f.be16(off + 2);
                off += 4;
            }
            decode_l3(f, off, et, o, d);
            break;
        }
        case 0: {  // BSD loopback
            if (!f.has(0, 4)) return;
            uint32_t af = ld32(f.p, false);
            if (af > 0xFFFF) af = ld32(f.p, true);
            if (af == 2) decode_l3(f, 4, 0x0800, o, d);
            else if (af == 24 || af == 28 || af == 30 || af == 10) decode_l3(f, 4, 0x86DD, o, d);
            break;
        }
        case 12: case 14: case 101: {  // raw IP
            uint8_t nib = f.u8(0) >> 4;
            if (nib == 4) decode_l3(f, 0, 0x0800, o, d);
            else if (nib == 6) decode_l3(f, 0, 0x86DD, o, d);
            break;
        }
        case 228: decode_l3(f, 0, 0x0800, o, d); break;
        case 229: decode_l3(f, 0, 0x86DD, o, d); break;
        case 113:  // Linux cooked v1
            if (f.has(0, 16)) decode_l3(f, 16, f.be16(14), o, d);
            break;
        case 276:  // Linux cooked v2
            if (f.has(0, 20)) decode_l3(f, 20, f.be16(0), o, d);
            break;
        default: break;
    }
}

}  // namespace fastpcap
