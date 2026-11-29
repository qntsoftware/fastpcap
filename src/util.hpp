// fastpcap - low level helpers: bounds-checked byte views, addresses, statistics, MD5.
#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace fastpcap {

// Every accessor is bounds-checked: out-of-range reads return 0 instead of touching memory.
struct Span {
    const uint8_t* p = nullptr;
    size_t n = 0;
    bool has(size_t off, size_t len) const noexcept { return off <= n && len <= n - off; }
    uint8_t u8(size_t o) const noexcept { return o < n ? p[o] : 0; }
    uint16_t be16(size_t o) const noexcept {
        return has(o, 2) ? uint16_t((p[o] << 8) | p[o + 1]) : uint16_t(0);
    }
    uint32_t be32(size_t o) const noexcept {
        return has(o, 4) ? (uint32_t(p[o]) << 24) | (uint32_t(p[o + 1]) << 16) |
                               (uint32_t(p[o + 2]) << 8) | uint32_t(p[o + 3])
                         : 0u;
    }
    Span sub(size_t off, size_t len) const noexcept {
        return has(off, len) ? Span{p + off, len} : Span{};
    }
    Span from(size_t off) const noexcept { return off <= n ? Span{p + off, n - off} : Span{}; }
};

inline uint16_t ld16(const uint8_t* p, bool be) {
    return be ? uint16_t((p[0] << 8) | p[1]) : uint16_t(p[0] | (p[1] << 8));
}
inline uint32_t ld32(const uint8_t* p, bool be) {
    return be ? (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]
              : (uint32_t(p[3]) << 24) | (uint32_t(p[2]) << 16) | (uint32_t(p[1]) << 8) | p[0];
}

// 16-byte address. IPv4 is stored as an IPv4-mapped IPv6 address (::ffff:a.b.c.d).
struct Addr {
    uint8_t b[16];
    Addr() { std::memset(b, 0, 16); }
    static Addr v4(const uint8_t* p) {
        Addr a;
        a.b[10] = a.b[11] = 0xff;
        std::memcpy(a.b + 12, p, 4);
        return a;
    }
    static Addr v6(const uint8_t* p) {
        Addr a;
        std::memcpy(a.b, p, 16);
        return a;
    }
    bool operator==(const Addr& o) const { return std::memcmp(b, o.b, 16) == 0; }
    int cmp(const Addr& o) const { return std::memcmp(b, o.b, 16); }
};

struct AddrHash {
    size_t operator()(const Addr& a) const noexcept {
        uint64_t h = 1469598103934665603ull;
        for (auto c : a.b) {
            h ^= c;
            h *= 1099511628211ull;
        }
        return size_t(h);
    }
};

inline std::string ip_to_string(const uint8_t* b, int ver) {
    char buf[64];
    if (ver == 0) {
        bool zero = true;
        for (int i = 0; i < 16; i++) zero = zero && b[i] == 0;
        if (zero) return std::string();
        ver = (b[10] == 0xff && b[11] == 0xff) ? 4 : 6;
    }
    if (ver == 4) {
        std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
        return buf;
    }
    uint16_t g[8];
    for (int i = 0; i < 8; i++) g[i] = uint16_t((b[2 * i] << 8) | b[2 * i + 1]);
    int bs = -1, bl = 0;  // longest run of zero groups (RFC 5952)
    for (int i = 0; i < 8;) {
        if (g[i] == 0) {
            int j = i;
            while (j < 8 && g[j] == 0) j++;
            if (j - i > bl) {
                bs = i;
                bl = j - i;
            }
            i = j;
        } else {
            i++;
        }
    }
    if (bl < 2) bs = -1;
    std::string s;
    for (int i = 0; i < 8;) {
        if (i == bs) {
            s += "::";
            i += bl;
            continue;
        }
        if (!s.empty() && s.back() != ':') s += ':';
        std::snprintf(buf, sizeof buf, "%x", g[i]);
        s += buf;
        i++;
    }
    return s;
}

inline std::string mac_to_string(const uint8_t* m) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

// ---------------------------------------------------------------- statistics
// One-pass moments (Welford / Pebay): numerically stable mean, variance, skewness, kurtosis.
struct OnlineStats {
    uint64_t n = 0;
    double mean = 0, M2 = 0, M3 = 0, M4 = 0;
    double min = std::numeric_limits<double>::infinity();
    double max = -std::numeric_limits<double>::infinity();

    void add(double x) {
        double n1 = double(n);
        n++;
        double nn = double(n);
        double delta = x - mean;
        double delta_n = delta / nn;
        double delta_n2 = delta_n * delta_n;
        double term1 = delta * delta_n * n1;
        mean += delta_n;
        M4 += term1 * delta_n2 * (nn * nn - 3 * nn + 3) + 6 * delta_n2 * M2 - 4 * delta_n * M3;
        M3 += term1 * delta_n * (nn - 2) - 3 * delta_n * M2;
        M2 += term1;
        if (x < min) min = x;
        if (x > max) max = x;
    }
    double variance() const { return n > 1 ? M2 / double(n - 1) : 0.0; }  // sample variance
    double stddev() const { return std::sqrt(variance()); }
    double skewness() const { return (n > 2 && M2 > 0) ? std::sqrt(double(n)) * M3 / std::pow(M2, 1.5) : 0.0; }
    double kurtosis() const { return (n > 3 && M2 > 0) ? double(n) * M4 / (M2 * M2) - 3.0 : 0.0; }  // excess
    double cv() const { return (n > 1 && mean != 0) ? stddev() / std::fabs(mean) : 0.0; }
    double min_or0() const { return n ? min : 0.0; }
    double max_or0() const { return n ? max : 0.0; }
};

// Shannon entropy (bits) of a count histogram.
template <class It>
inline double shannon_entropy(It first, It last) {
    double total = 0;
    for (It i = first; i != last; ++i) total += double(*i);
    if (total <= 0) return 0.0;
    double h = 0;
    for (It i = first; i != last; ++i) {
        double c = double(*i);
        if (c > 0) {
            double p = c / total;
            h -= p * std::log2(p);
        }
    }
    return h;
}

inline double byte_entropy(const uint8_t* p, size_t n) {
    if (!n) return 0.0;
    uint64_t hist[256] = {0};
    for (size_t i = 0; i < n; i++) hist[p[i]]++;
    return shannon_entropy(hist, hist + 256);
}

// RFC 1071 internet checksum.
inline uint64_t csum_acc(const uint8_t* p, size_t n, uint64_t sum = 0) {
    size_t i = 0;
    for (; i + 1 < n; i += 2) sum += (uint32_t(p[i]) << 8) | p[i + 1];
    if (i < n) sum += uint32_t(p[i]) << 8;
    return sum;
}
inline uint16_t csum_fold(uint64_t s) {
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return uint16_t(~s & 0xFFFF);
}

// ---------------------------------------------------------------- MD5 (for JA3)
inline std::string md5_hex(const uint8_t* data, size_t len) {
    static const std::array<uint32_t, 64> K = [] {
        std::array<uint32_t, 64> k{};
        for (int i = 0; i < 64; i++) k[i] = uint32_t(std::floor(std::fabs(std::sin(double(i + 1))) * 4294967296.0));
        return k;
    }();
    static const int S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                              5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    std::vector<uint8_t> m(data, data + len);
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    uint64_t bits = uint64_t(len) * 8;
    for (int i = 0; i < 8; i++) m.push_back(uint8_t(bits >> (8 * i)));
    uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t M[16];
        for (int i = 0; i < 16; i++) M[i] = ld32(&m[off + 4 * i], false);
        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (int i = 0; i < 64; i++) {
            uint32_t F;
            int g;
            if (i < 16) { F = (B & C) | (~B & D); g = i; }
            else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | ~D); g = (7 * i) % 16; }
            F = F + A + K[i] + M[g];
            A = D; D = C; C = B;
            B = B + ((F << S[i]) | (F >> (32 - S[i])));
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }
    char out[33];
    uint32_t v[4] = {a0, b0, c0, d0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) std::snprintf(out + i * 8 + j * 2, 3, "%02x", (v[i] >> (8 * j)) & 0xff);
    return std::string(out, 32);
}

}  // namespace fastpcap
