// fastpcap - QUIC packet decryption (Initial RFC 9001 + optional SSLKEYLOGFILE for Handshake/1-RTT) and CRYPTO frame extraction.
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "crypto.hpp"
#include "util.hpp"

namespace fastpcap {
namespace quic {

inline bool read_varint(const Span& s, size_t& pos, uint64_t& out) noexcept {
    if (pos >= s.n) return false;
    uint8_t b0 = s.p[pos];
    size_t len = size_t(1) << (b0 >> 6);
    if (!s.has(pos, len)) return false;
    uint64_t v = b0 & 0x3f;
    for (size_t i = 1; i < len; i++) v = (v << 8) | s.p[pos + i];
    pos += len;
    out = v;
    return true;
}

struct QuicKeys {
    std::vector<uint8_t> key;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> hp;
    bool chacha = false;
    bool valid = false;
};

inline QuicKeys derive_quic_keys(const uint8_t* secret, size_t slen, bool v2, bool chacha = false,
                                 size_t key_len = 16, bool use_sha384 = false) {
    QuicKeys k;
    k.chacha = chacha;
    const char* l_key = v2 ? "quicv2 key" : "quic key";
    const char* l_iv  = v2 ? "quicv2 iv"  : "quic iv";
    const char* l_hp  = v2 ? "quicv2 hp"  : "quic hp";
    k.key = crypto::hkdf_expand_label(secret, slen, l_key, nullptr, 0, chacha ? 32 : key_len, use_sha384);
    k.iv  = crypto::hkdf_expand_label(secret, slen, l_iv, nullptr, 0, 12, use_sha384);
    k.hp  = crypto::hkdf_expand_label(secret, slen, l_hp, nullptr, 0, chacha ? 32 : key_len, use_sha384);
    k.valid = true;
    return k;
}

inline void derive_initial_keys(const uint8_t* dcid, size_t dcid_len, uint32_t version,
                                QuicKeys& client_keys, QuicKeys& server_keys) {
    // RFC 9001 Section 5.2 (v1) and RFC 9369 (v2)
    static const uint8_t SALT_V1[20] = {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
                                        0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a};
    static const uint8_t SALT_V2[20] = {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,
                                        0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9};
    bool v2 = (version == 0x6b3343cfU);
    const uint8_t* salt = v2 ? SALT_V2 : SALT_V1;
    auto init_sec = crypto::hkdf_extract(salt, 20, dcid, dcid_len);
    auto cli_sec = crypto::hkdf_expand_label(init_sec.data(), init_sec.size(), "client in", nullptr, 0, 32);
    auto srv_sec = crypto::hkdf_expand_label(init_sec.data(), init_sec.size(), "server in", nullptr, 0, 32);
    client_keys = derive_quic_keys(cli_sec.data(), cli_sec.size(), v2);
    server_keys = derive_quic_keys(srv_sec.data(), srv_sec.size(), v2);
}

struct KeyLogEntry {
    std::vector<uint8_t> client_hs;
    std::vector<uint8_t> server_hs;
    std::vector<uint8_t> client_app;
    std::vector<uint8_t> server_app;
    std::vector<uint8_t> client_early;
};

class KeyLog {
   public:
    void load_text(const std::string& text) {
        std::istringstream iss(text);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream ls(line);
            std::string label, cr_hex, sec_hex;
            if (!(ls >> label >> cr_hex >> sec_hex)) continue;
            if (cr_hex.size() != 64) continue;
            std::vector<uint8_t> cr, sec;
            if (!hex_to_bytes(cr_hex, cr) || !hex_to_bytes(sec_hex, sec)) continue;
            std::string cr_key(reinterpret_cast<const char*>(cr.data()), cr.size());
            auto& e = entries_[cr_key];
            if (label == "CLIENT_HANDSHAKE_TRAFFIC_SECRET") e.client_hs = std::move(sec);
            else if (label == "SERVER_HANDSHAKE_TRAFFIC_SECRET") e.server_hs = std::move(sec);
            else if (label == "CLIENT_TRAFFIC_SECRET_0") e.client_app = std::move(sec);
            else if (label == "SERVER_TRAFFIC_SECRET_0") e.server_app = std::move(sec);
            else if (label == "CLIENT_EARLY_TRAFFIC_SECRET") e.client_early = std::move(sec);
        }
    }

    bool load_file(const std::string& path) {
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        std::ostringstream ss;
        ss << f.rdbuf();
        load_text(ss.str());
        return true;
    }

    bool empty() const { return entries_.empty(); }

    const KeyLogEntry* find(const uint8_t client_random[32]) const {
        std::string k(reinterpret_cast<const char*>(client_random), 32);
        auto it = entries_.find(k);
        return it == entries_.end() ? nullptr : &it->second;
    }

   private:
    static bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
        if (hex.size() % 2 != 0) return false;
        out.resize(hex.size() / 2);
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        };
        for (size_t i = 0; i < out.size(); i++) {
            int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
            if (hi < 0 || lo < 0) return false;
            out[i] = uint8_t((hi << 4) | lo);
        }
        return true;
    }

    std::unordered_map<std::string, KeyLogEntry> entries_;
};

inline bool unprotect_and_decrypt(const uint8_t* pkt, size_t pkt_len, size_t pn_offset, bool is_short,
                                  const QuicKeys& k, std::vector<uint8_t>& out_pt, uint64_t& out_pn) {
    if (!k.valid || pkt_len < pn_offset + 4 + 16 + 16) {
        // Need at least pn_offset + 4 (sample start) + 16 (sample) and 16 (tag)
        if (!k.valid || pkt_len < pn_offset + 20) return false;
    }
    const uint8_t* sample = pkt + pn_offset + 4;
    uint8_t mask[5] = {0};
    if (k.chacha) {
        uint32_t ctr = crypto::load_le32(sample);
        uint8_t ks[64];
        crypto::chacha20_block(k.hp.data(), ctr, sample + 4, ks);
        std::memcpy(mask, ks, 5);
    } else {
        crypto::AesCtx hp_ctx;
        hp_ctx.init(k.hp.data(), k.hp.size());
        uint8_t out[16];
        hp_ctx.encrypt_block(sample, out);
        std::memcpy(mask, out, 5);
    }

    uint8_t first = pkt[0] ^ (mask[0] & (is_short ? 0x1f : 0x0f));
    size_t pn_len = size_t(first & 0x03) + 1;
    if (pkt_len < pn_offset + pn_len + 16) return false;

    std::vector<uint8_t> aad(pkt, pkt + pn_offset + pn_len);
    aad[0] = first;
    uint64_t pn = 0;
    for (size_t i = 0; i < pn_len; i++) {
        uint8_t b = pkt[pn_offset + i] ^ mask[1 + i];
        aad[pn_offset + i] = b;
        pn = (pn << 8) | b;
    }
    out_pn = pn;

    uint8_t nonce[12];
    std::memcpy(nonce, k.iv.data(), 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= uint8_t(pn >> (8 * i));

    const uint8_t* ct = pkt + pn_offset + pn_len;
    size_t ct_len = pkt_len - (pn_offset + pn_len) - 16;
    const uint8_t* tag = pkt + pkt_len - 16;

    if (k.chacha) {
        return crypto::chacha20_poly1305_decrypt(k.key.data(), nonce, aad.data(), aad.size(), ct, ct_len, tag, out_pt);
    }
    return crypto::aes_gcm_decrypt(k.key.data(), k.key.size(), nonce, aad.data(), aad.size(), ct, ct_len, tag, out_pt);
}

struct DecryptedQuicInfo {
    bool decrypted = false;
    uint32_t version = 0;
    uint8_t pkt_type = 0;  // 0=Initial, 1=0-RTT, 2=Handshake, 3=Retry, 4=1-RTT
    std::vector<uint8_t> dcid;
    std::vector<uint8_t> scid;
    std::vector<uint8_t> crypto_data;  // reassembled CRYPTO frames (starting from offset 0)
    std::vector<uint8_t> stream_data;  // any STREAM frame data seen
    std::string frames_summary;
};

inline void parse_quic_frames(const Span& pt, DecryptedQuicInfo& info) {
    size_t pos = 0;
    // Collect crypto chunks to reassemble out-of-order CRYPTO frames if needed
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> crypto_chunks;
    auto add_frame_name = [&](const char* name) {
        if (info.frames_summary.size() > 80) return;
        if (!info.frames_summary.empty()) info.frames_summary += ',';
        info.frames_summary += name;
    };

    while (pos < pt.n) {
        uint64_t ftype = 0;
        if (!read_varint(pt, pos, ftype)) break;
        if (ftype == 0x00) {  // PADDING
            while (pos < pt.n && pt.p[pos] == 0) pos++;
        } else if (ftype == 0x01) {  // PING
            add_frame_name("PING");
        } else if (ftype == 0x02 || ftype == 0x03) {  // ACK
            add_frame_name("ACK");
            uint64_t la, ad, cnt, fr;
            if (!read_varint(pt, pos, la) || !read_varint(pt, pos, ad) ||
                !read_varint(pt, pos, cnt) || !read_varint(pt, pos, fr)) break;
            for (uint64_t i = 0; i < cnt && i < 256; i++) {
                uint64_t gap, ar;
                if (!read_varint(pt, pos, gap) || !read_varint(pt, pos, ar)) { pos = pt.n; break; }
            }
            if (ftype == 0x03) {
                uint64_t e0, e1, e2;
                if (!read_varint(pt, pos, e0) || !read_varint(pt, pos, e1) || !read_varint(pt, pos, e2)) break;
            }
        } else if (ftype == 0x06) {  // CRYPTO
            add_frame_name("CRYPTO");
            uint64_t off = 0, len = 0;
            if (!read_varint(pt, pos, off) || !read_varint(pt, pos, len)) break;
            if (!pt.has(pos, size_t(len))) break;
            if (off < 65536 && len <= 65536) {
                crypto_chunks.emplace_back(off, std::vector<uint8_t>(pt.p + pos, pt.p + pos + size_t(len)));
            }
            pos += size_t(len);
        } else if (ftype >= 0x08 && ftype <= 0x0f) {  // STREAM
            add_frame_name("STREAM");
            uint64_t sid = 0, off = 0, len = 0;
            if (!read_varint(pt, pos, sid)) break;
            if ((ftype & 0x04) && !read_varint(pt, pos, off)) break;
            if (ftype & 0x02) {
                if (!read_varint(pt, pos, len) || !pt.has(pos, size_t(len))) break;
            } else {
                len = pt.n - pos;
            }
            if (info.stream_data.size() < 4096 && len > 0) {
                size_t take = std::min<size_t>(size_t(len), 4096 - info.stream_data.size());
                info.stream_data.insert(info.stream_data.end(), pt.p + pos, pt.p + pos + take);
            }
            pos += size_t(len);
        } else if (ftype == 0x1c || ftype == 0x1d) {  // CONNECTION_CLOSE
            add_frame_name("CLOSE");
            break;
        } else if (ftype == 0x1e) {  // HANDSHAKE_DONE
            add_frame_name("HS_DONE");
        } else if (ftype == 0x18) {  // NEW_CONNECTION_ID
            add_frame_name("NEW_CID");
            uint64_t seq = 0, rpt = 0;
            if (!read_varint(pt, pos, seq) || !read_varint(pt, pos, rpt) || pos >= pt.n) break;
            uint8_t cid_len = pt.p[pos++];
            if (!pt.has(pos, size_t(cid_len) + 16)) break;
            pos += size_t(cid_len) + 16;
        } else {
            // Unknown or unhandled frame: stop scanning this packet safely
            break;
        }
    }

    if (!crypto_chunks.empty()) {
        std::sort(crypto_chunks.begin(), crypto_chunks.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        size_t cursor = 0;
        for (const auto& ch : crypto_chunks) {
            if (ch.first <= cursor) {
                size_t skip = size_t(cursor - ch.first);
                if (skip < ch.second.size()) {
                    info.crypto_data.insert(info.crypto_data.end(), ch.second.begin() + skip, ch.second.end());
                    cursor += ch.second.size() - skip;
                }
            }
        }
    }
}

inline bool decrypt_quic_initial(const Span& pl, DecryptedQuicInfo& out) {
    size_t pos = 0;
    while (pos < pl.n) {
        Span sub = pl.from(pos);
        if (sub.n < 7) break;
        uint8_t b0 = sub.u8(0);
        if ((b0 & 0x80) == 0) break;  // Short header; not Initial
        uint32_t ver = sub.be32(1);
        if (ver == 0) break;  // Version Negotiation
        bool v2 = (ver == 0x6b3343cfU);
        uint8_t raw_type = (b0 >> 4) & 0x03;
        uint8_t ptype = v2 ? ((raw_type + 3) & 0x03) : raw_type;  // normalize: 0=Initial

        size_t p = 5;
        uint8_t dcid_len = sub.u8(p++);
        if (dcid_len > 20 || !sub.has(p, dcid_len)) break;
        const uint8_t* dcid = sub.p + p;
        p += dcid_len;
        if (p >= sub.n) break;
        uint8_t scid_len = sub.u8(p++);
        if (scid_len > 20 || !sub.has(p, scid_len)) break;
        const uint8_t* scid = sub.p + p;
        p += scid_len;

        if (ptype == 3) break;  // Retry
        if (ptype == 0) {
            uint64_t tok_len = 0;
            if (!read_varint(sub, p, tok_len) || !sub.has(p, size_t(tok_len))) break;
            p += size_t(tok_len);
        }
        uint64_t rem_len = 0;
        if (!read_varint(sub, p, rem_len) || !sub.has(p, size_t(rem_len))) break;
        size_t pkt_len = p + size_t(rem_len);

        if (ptype == 0) {
            out.version = ver;
            out.pkt_type = 0;
            out.dcid.assign(dcid, dcid + dcid_len);
            out.scid.assign(scid, scid + scid_len);
            QuicKeys ck, sk;
            derive_initial_keys(dcid, dcid_len, ver, ck, sk);
            std::vector<uint8_t> pt;
            uint64_t pn = 0;
            if (unprotect_and_decrypt(sub.p, pkt_len, p, false, ck, pt, pn) ||
                unprotect_and_decrypt(sub.p, pkt_len, p, false, sk, pt, pn)) {
                out.decrypted = true;
                parse_quic_frames(Span{pt.data(), pt.size()}, out);
                return true;
            }
        }
        pos += pkt_len;
    }
    return false;
}

}  // namespace quic
}  // namespace fastpcap
