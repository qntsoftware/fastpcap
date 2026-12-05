// fastpcap - IPv4/IPv6 defragmentation, TCP stream reassembly, and QUIC session keylog tracking.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "decode.hpp"

namespace fastpcap {

// ------------------------------------------------------------------ IP Defragmentation
struct FragKey {
    Addr src, dst;
    uint8_t ver = 0;
    uint32_t id = 0;
    bool operator==(const FragKey& o) const {
        return ver == o.ver && id == o.id && src == o.src && dst == o.dst;
    }
};

struct FragKeyHash {
    size_t operator()(const FragKey& k) const noexcept {
        uint64_t h = 1469598103934665603ull;
        auto mix = [&](const uint8_t* p, size_t n) {
            for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; }
        };
        mix(k.src.b, 16);
        mix(k.dst.b, 16);
        mix(&k.ver, 1);
        mix(reinterpret_cast<const uint8_t*>(&k.id), 4);
        return size_t(h);
    }
};

class IpDefragmenter {
   public:
    static constexpr size_t MAX_DATAGRAM = 65535;
    static constexpr size_t MAX_ACTIVE = 4096;

    // Returns true when all fragments of a datagram have arrived and out_buf holds the reassembled L4 payload.
    bool feed(const Decoded& d, const Span& frame, uint64_t ts,
              std::vector<uint8_t>& out_buf, uint8_t& out_proto) {
        if (!d.frag || d.ip_ver == 0) return false;
        if (d.l4_off > d.l4_end || !frame.has(d.l4_off, d.l4_end - d.l4_off)) return false;
        size_t flen = d.l4_end - d.l4_off;
        size_t foff = d.frag_off;
        if (foff + flen > MAX_DATAGRAM) return false;
        if (flen == 0 && d.frag_mf) return false;

        FragKey k{d.src, d.dst, d.ip_ver, d.frag_id};
        auto it = entries_.find(k);
        if (it == entries_.end()) {
            if (entries_.size() >= MAX_ACTIVE) evict_oldest();
            it = entries_.emplace(k, Entry{}).first;
        }
        Entry& e = it->second;
        e.ts = ts;
        if (foff == 0) e.proto = d.proto;
        if (foff + flen > e.buf.size()) e.buf.resize(foff + flen, 0);
        if (flen > 0) {
            std::memcpy(e.buf.data() + foff, frame.p + d.l4_off, flen);
            add_range(e.ranges, foff, foff + flen);
        }
        if (!d.frag_mf) {
            e.have_last = true;
            e.total_len = std::max(e.total_len, foff + flen);
        }
        if (e.have_last && e.ranges.size() == 1 && e.ranges[0].first == 0 && e.ranges[0].second >= e.total_len) {
            out_buf = std::move(e.buf);
            out_buf.resize(e.total_len);
            out_proto = e.proto ? e.proto : d.proto;
            entries_.erase(it);
            return true;
        }
        return false;
    }

   private:
    struct Entry {
        std::vector<uint8_t> buf;
        std::vector<std::pair<size_t, size_t>> ranges;
        size_t total_len = 0;
        bool have_last = false;
        uint8_t proto = 0;
        uint64_t ts = 0;
    };

    static void add_range(std::vector<std::pair<size_t, size_t>>& r, size_t s, size_t e) {
        if (s >= e) return;
        r.emplace_back(s, e);
        std::sort(r.begin(), r.end());
        size_t out = 0;
        for (size_t i = 0; i < r.size(); i++) {
            if (out == 0 || r[i].first > r[out - 1].second) {
                r[out++] = r[i];
            } else {
                r[out - 1].second = std::max(r[out - 1].second, r[i].second);
            }
        }
        r.resize(out);
    }

    void evict_oldest() {
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.ts < oldest->second.ts) oldest = it;
        }
        if (oldest != entries_.end()) entries_.erase(oldest);
    }

    std::unordered_map<FragKey, Entry, FragKeyHash> entries_;
};

// ------------------------------------------------------------------ TCP Stream Reassembly
struct StreamKey {
    Addr a, b;
    uint16_t pa = 0, pb = 0;
    uint8_t ver = 0;
    bool operator==(const StreamKey& o) const {
        return pa == o.pa && pb == o.pb && ver == o.ver && a == o.a && b == o.b;
    }
};

struct StreamKeyHash {
    size_t operator()(const StreamKey& k) const noexcept {
        uint64_t h = 1469598103934665603ull;
        auto mix = [&](const uint8_t* p, size_t n) {
            for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; }
        };
        mix(k.a.b, 16);
        mix(k.b.b, 16);
        mix(reinterpret_cast<const uint8_t*>(&k.pa), 2);
        mix(reinterpret_cast<const uint8_t*>(&k.pb), 2);
        mix(&k.ver, 1);
        return size_t(h);
    }
};

struct TcpStream {
    Addr client, server;
    uint16_t sport = 0, dport = 0;
    uint8_t ip_ver = 0;
    uint8_t l7 = L7_NONE;
    uint32_t app_code = 0;
    std::string info, extra;

    struct Dir {
        bool seq_init = false;
        uint32_t next_seq = 0;
        std::vector<uint8_t> data;
        std::map<uint32_t, std::vector<uint8_t>> ooo;
        bool truncated = false;
        uint32_t gaps = 0;
    } dir[2];  // 0 = client->server, 1 = server->client
};

class TcpReassembler {
   public:
    static constexpr size_t MAX_OOO_SEGS = 256;
    static constexpr size_t L7_PROBE_MAX = 16384;

    explicit TcpReassembler(bool store_full, size_t max_bytes = 4 * 1024 * 1024)
        : store_full_(store_full), max_bytes_(store_full ? max_bytes : L7_PROBE_MAX) {}

    // Feeds a TCP segment; returns pointer to the TcpStream (or nullptr if not TCP).
    // If new in-order data was appended, sets new_data_dir = 0 or 1 (else -1).
    TcpStream* feed(const Decoded& d, const Span& payload, int& new_data_dir) {
        new_data_dir = -1;
        if (d.proto != 6 || d.ip_ver == 0) return nullptr;

        StreamKey k;
        int c = d.src.cmp(d.dst);
        if (c == 0) c = d.sport < d.dport ? -1 : (d.sport > d.dport ? 1 : 0);
        if (c <= 0) { k.a = d.src; k.pa = d.sport; k.b = d.dst; k.pb = d.dport; }
        else        { k.a = d.dst; k.pa = d.dport; k.b = d.src; k.pb = d.sport; }
        k.ver = d.ip_ver;

        size_t idx;
        auto it = map_.find(k);
        if (it == map_.end()) {
            if (!store_full_ && streams_.size() >= 65536) return nullptr;
            idx = streams_.size();
            streams_.emplace_back();
            TcpStream& s = streams_.back();
            s.client = d.src; s.sport = d.sport;
            s.server = d.dst; s.dport = d.dport;
            s.ip_ver = d.ip_ver;
            map_[k] = idx;
        } else {
            idx = it->second;
        }
        TcpStream& s = streams_[idx];
        int dir_idx = (d.src == s.client && d.sport == s.sport) ? 0 : 1;
        TcpStream::Dir& st = s.dir[dir_idx];

        bool syn = (d.tcp_flags & 0x02) != 0;
        if (syn) {
            if (!st.seq_init) {
                st.next_seq = d.seq + 1;
                st.seq_init = true;
            }
        }
        if (payload.n > 0) {
            if (!st.seq_init) {
                st.next_seq = d.seq;
                st.seq_init = true;
            }
            int32_t diff = int32_t(d.seq - st.next_seq);
            if (diff <= 0) {
                uint32_t overlap = st.next_seq - d.seq;
                if (overlap < payload.n) {
                    append_data(st, payload.p + overlap, payload.n - overlap);
                    st.next_seq += uint32_t(payload.n - overlap);
                    drain_ooo(st);
                    new_data_dir = dir_idx;
                }
            } else if (uint32_t(diff) < 4 * 1024 * 1024 && st.ooo.size() < MAX_OOO_SEGS) {
                auto oit = st.ooo.find(d.seq);
                if (oit == st.ooo.end() || oit->second.size() < payload.n) {
                    st.ooo[d.seq].assign(payload.p, payload.p + payload.n);
                }
            }
        }

        if (d.l7 != L7_NONE && (s.l7 == L7_NONE || (s.l7 == d.l7 && s.info.empty() && !d.info.empty()))) {
            s.l7 = d.l7;
            s.app_code = d.app_code;
            s.info = d.info;
            s.extra = d.extra;
        }
        return &s;
    }

    // Flush any remaining OOO segments at capture end (counting gaps).
    void finalize() {
        for (auto& s : streams_) {
            for (int i = 0; i < 2; i++) {
                auto& st = s.dir[i];
                while (!st.ooo.empty()) {
                    auto it = st.ooo.begin();
                    int32_t diff = int32_t(it->first - st.next_seq);
                    if (diff > 0) {
                        st.gaps++;
                        st.next_seq = it->first;
                    }
                    int32_t overlap = int32_t(st.next_seq - it->first);
                    if (overlap >= 0 && size_t(overlap) < it->second.size()) {
                        append_data(st, it->second.data() + overlap, it->second.size() - size_t(overlap));
                        st.next_seq += uint32_t(it->second.size() - size_t(overlap));
                    }
                    st.ooo.erase(it);
                }
            }
        }
    }

    std::vector<TcpStream>& streams() { return streams_; }
    const std::vector<TcpStream>& streams() const { return streams_; }

   private:
    void append_data(TcpStream::Dir& st, const uint8_t* p, size_t n) {
        if (st.data.size() >= max_bytes_) {
            st.truncated = true;
            return;
        }
        size_t take = std::min(n, max_bytes_ - st.data.size());
        st.data.insert(st.data.end(), p, p + take);
        if (take < n) st.truncated = true;
    }

    void drain_ooo(TcpStream::Dir& st) {
        while (!st.ooo.empty()) {
            auto it = st.ooo.begin();
            int32_t diff = int32_t(it->first - st.next_seq);
            if (diff > 0) break;
            uint32_t overlap = st.next_seq - it->first;
            if (overlap < it->second.size()) {
                append_data(st, it->second.data() + overlap, it->second.size() - overlap);
                st.next_seq += uint32_t(it->second.size() - overlap);
            }
            st.ooo.erase(it);
        }
    }

    bool store_full_;
    size_t max_bytes_;
    std::unordered_map<StreamKey, size_t, StreamKeyHash> map_;
    std::vector<TcpStream> streams_;
};

// ------------------------------------------------------------------ QUIC KeyLog Session Tracker
class QuicKeyLogTracker {
   public:
    explicit QuicKeyLogTracker(const quic::KeyLog& kl) : kl_(kl) {}

    // Called when a QUIC Initial packet is decrypted and contains a ClientHello.
    void register_initial(const quic::DecryptedQuicInfo& qi, const Addr& src, const Addr& dst,
                          uint16_t sp, uint16_t dp) {
        if (kl_.empty() || qi.crypto_data.size() < 4 + 2 + 32 || qi.crypto_data[0] != 1) return;
        const uint8_t* cr = qi.crypto_data.data() + 4 + 2;
        const quic::KeyLogEntry* e = kl_.find(cr);
        if (!e) return;
        std::string fkey = flow_key(src, dst, sp, dp);
        ConnEntry ce;
        ce.entry = e;
        ce.v2 = (qi.version == 0x6b3343cfU);
        ce.client_addr = src;
        ce.client_port = sp;
        by_flow_[fkey] = ce;
        if (!qi.dcid.empty()) by_cid_[cid_key(qi.dcid)] = ce;
        if (!qi.scid.empty()) by_cid_[cid_key(qi.scid)] = ce;
    }

    bool try_decrypt_with_keylog(const Span& pl, const Addr& src, const Addr& dst,
                                 uint16_t sp, uint16_t dp, quic::DecryptedQuicInfo& out) {
        if (kl_.empty() || pl.n < 21) return false;
        uint8_t b0 = pl.u8(0);
        bool is_long = (b0 & 0x80) != 0;
        const ConnEntry* ce = nullptr;
        std::vector<uint8_t> dcid;

        if (is_long) {
            if (pl.n < 7) return false;
            uint8_t dlen = pl.u8(5);
            if (dlen <= 20 && pl.has(6, dlen)) {
                dcid.assign(pl.p + 6, pl.p + 6 + dlen);
                auto it = by_cid_.find(cid_key(dcid));
                if (it != by_cid_.end()) ce = &it->second;
            }
        }
        if (!ce) {
            auto it = by_flow_.find(flow_key(src, dst, sp, dp));
            if (it != by_flow_.end()) ce = &it->second;
        }
        if (!ce || !ce->entry) return false;

        bool from_client = (src == ce->client_addr && sp == ce->client_port);
        if (is_long) {
            uint32_t ver = pl.be32(1);
            bool v2 = (ver == 0x6b3343cfU);
            uint8_t raw_type = (b0 >> 4) & 0x03;
            uint8_t ptype = v2 ? ((raw_type + 3) & 0x03) : raw_type;
            size_t p = 6 + dcid.size();
            if (p >= pl.n) return false;
            uint8_t slen = pl.u8(p++);
            if (slen > 20 || !pl.has(p, slen)) return false;
            p += slen;
            if (ptype == 0) {
                uint64_t tlen = 0;
                if (!quic::read_varint(pl, p, tlen) || !pl.has(p, size_t(tlen))) return false;
                p += size_t(tlen);
            }
            uint64_t rlen = 0;
            if (!quic::read_varint(pl, p, rlen) || !pl.has(p, size_t(rlen))) return false;
            size_t pkt_len = p + size_t(rlen);
            const std::vector<uint8_t>& sec =
                (ptype == 2) ? (from_client ? ce->entry->client_hs : ce->entry->server_hs)
                             : ce->entry->client_early;
            if (sec.empty()) return false;
            return try_all_ciphers(pl.p, pkt_len, p, false, sec, v2, out, ptype, ver);
        } else {
            // Short Header (1-RTT)
            const std::vector<uint8_t>& sec = from_client ? ce->entry->client_app : ce->entry->server_app;
            if (sec.empty()) return false;
            // Try common DCID lengths (8, 0, 16, 4..20)
            size_t try_lens[] = {8, 0, 16, 4, 12, 20};
            for (size_t dlen : try_lens) {
                size_t pn_off = 1 + dlen;
                if (pl.n < pn_off + 20) continue;
                if (try_all_ciphers(pl.p, pl.n, pn_off, true, sec, ce->v2, out, 4, 0)) return true;
            }
        }
        return false;
    }

   private:
    struct ConnEntry {
        const quic::KeyLogEntry* entry = nullptr;
        bool v2 = false;
        Addr client_addr;
        uint16_t client_port = 0;
    };

    static bool try_all_ciphers(const uint8_t* pkt, size_t pkt_len, size_t pn_off, bool is_short,
                                const std::vector<uint8_t>& sec, bool v2, quic::DecryptedQuicInfo& out,
                                uint8_t ptype, uint32_t ver) {
        std::vector<uint8_t> pt;
        uint64_t pn = 0;
        // 1. AES-128-GCM (most common)
        if (sec.size() == 32) {
            auto k128 = quic::derive_quic_keys(sec.data(), sec.size(), v2, false, 16, false);
            if (quic::unprotect_and_decrypt(pkt, pkt_len, pn_off, is_short, k128, pt, pn)) {
                out.decrypted = true; out.pkt_type = ptype; out.version = ver;
                quic::parse_quic_frames(Span{pt.data(), pt.size()}, out);
                return true;
            }
            // 2. ChaCha20-Poly1305
            auto kcc = quic::derive_quic_keys(sec.data(), sec.size(), v2, true, 32, false);
            if (quic::unprotect_and_decrypt(pkt, pkt_len, pn_off, is_short, kcc, pt, pn)) {
                out.decrypted = true; out.pkt_type = ptype; out.version = ver;
                quic::parse_quic_frames(Span{pt.data(), pt.size()}, out);
                return true;
            }
        } else if (sec.size() == 48) {
            // 3. AES-256-GCM (SHA-384)
            auto k256 = quic::derive_quic_keys(sec.data(), sec.size(), v2, false, 32, true);
            if (quic::unprotect_and_decrypt(pkt, pkt_len, pn_off, is_short, k256, pt, pn)) {
                out.decrypted = true; out.pkt_type = ptype; out.version = ver;
                quic::parse_quic_frames(Span{pt.data(), pt.size()}, out);
                return true;
            }
        }
        return false;
    }

    static std::string cid_key(const std::vector<uint8_t>& cid) {
        return std::string(reinterpret_cast<const char*>(cid.data()), cid.size());
    }

    static std::string flow_key(const Addr& a, const Addr& b, uint16_t pa, uint16_t pb) {
        Addr x = a, y = b;
        uint16_t px = pa, py = pb;
        int c = x.cmp(y);
        if (c > 0 || (c == 0 && px > py)) { std::swap(x, y); std::swap(px, py); }
        std::string k;
        k.append(reinterpret_cast<const char*>(x.b), 16);
        k.append(reinterpret_cast<const char*>(y.b), 16);
        k.append(reinterpret_cast<const char*>(&px), 2);
        k.append(reinterpret_cast<const char*>(&py), 2);
        return k;
    }

    const quic::KeyLog& kl_;
    std::unordered_map<std::string, ConnEntry> by_flow_;
    std::unordered_map<std::string, ConnEntry> by_cid_;
};

}  // namespace fastpcap
