// fastpcap - pure C++17 cryptographic primitives for QUIC decryption (SHA-256, SHA-384, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305).
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>

namespace fastpcap {
namespace crypto {

inline uint32_t rotr32(uint32_t x, int n) noexcept { return (x >> n) | (x << (32 - n)); }
inline uint64_t rotr64(uint64_t x, int n) noexcept { return (x >> n) | (x << (64 - n)); }
inline uint32_t rotl32(uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); }

inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t load_be64(const uint8_t* p) noexcept {
    return (uint64_t(load_be32(p)) << 32) | uint64_t(load_be32(p + 4));
}
inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}
inline void store_be64(uint8_t* p, uint64_t v) noexcept {
    store_be32(p, uint32_t(v >> 32));
    store_be32(p + 4, uint32_t(v));
}
inline uint32_t load_le32(const uint8_t* p) noexcept {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
    p[2] = uint8_t(v >> 16);
    p[3] = uint8_t(v >> 24);
}
inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    store_le32(p, uint32_t(v));
    store_le32(p + 4, uint32_t(v >> 32));
}

// ------------------------------------------------------------------ SHA-256
inline std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::vector<uint8_t> m(data, data + len);
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    uint64_t bits = uint64_t(len) * 8;
    for (int i = 7; i >= 0; i--) m.push_back(uint8_t(bits >> (i * 8)));
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) w[i] = load_be32(&m[off + 4 * i]);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; i++) store_be32(out.data() + 4 * i, H[i]);
    return out;
}

inline std::vector<uint8_t> hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen) {
    uint8_t k0[64] = {0};
    if (klen > 64) {
        auto hk = sha256(key, klen);
        std::memcpy(k0, hk.data(), 32);
    } else if (klen > 0) {
        std::memcpy(k0, key, klen);
    }
    std::vector<uint8_t> inner(64 + dlen);
    for (int i = 0; i < 64; i++) inner[i] = k0[i] ^ 0x36;
    if (dlen) std::memcpy(inner.data() + 64, data, dlen);
    auto ih = sha256(inner.data(), inner.size());
    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; i++) outer[i] = k0[i] ^ 0x5c;
    std::memcpy(outer + 64, ih.data(), 32);
    auto res = sha256(outer, sizeof(outer));
    return std::vector<uint8_t>(res.begin(), res.end());
}

// ------------------------------------------------------------------ SHA-384
inline std::array<uint8_t, 48> sha384(const uint8_t* data, size_t len) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};
    uint64_t H[8] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
                     0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
    std::vector<uint8_t> m(data, data + len);
    m.push_back(0x80);
    while (m.size() % 128 != 112) m.push_back(0);
    for (int i = 0; i < 8; i++) m.push_back(0);
    uint64_t bits = uint64_t(len) * 8;
    for (int i = 7; i >= 0; i--) m.push_back(uint8_t(bits >> (i * 8)));
    for (size_t off = 0; off < m.size(); off += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; i++) w[i] = load_be64(&m[off + 8 * i]);
        for (int i = 16; i < 80; i++) {
            uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        for (int i = 0; i < 80; i++) {
            uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            uint64_t ch = (e & f) ^ ((~e) & g);
            uint64_t t1 = h + S1 + ch + K[i] + w[i];
            uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    std::array<uint8_t, 48> out{};
    for (int i = 0; i < 6; i++) store_be64(out.data() + 8 * i, H[i]);
    return out;
}

inline std::vector<uint8_t> hmac_sha384(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen) {
    uint8_t k0[128] = {0};
    if (klen > 128) {
        auto hk = sha384(key, klen);
        std::memcpy(k0, hk.data(), 48);
    } else if (klen > 0) {
        std::memcpy(k0, key, klen);
    }
    std::vector<uint8_t> inner(128 + dlen);
    for (int i = 0; i < 128; i++) inner[i] = k0[i] ^ 0x36;
    if (dlen) std::memcpy(inner.data() + 128, data, dlen);
    auto ih = sha384(inner.data(), inner.size());
    uint8_t outer[128 + 48];
    for (int i = 0; i < 128; i++) outer[i] = k0[i] ^ 0x5c;
    std::memcpy(outer + 128, ih.data(), 48);
    auto res = sha384(outer, sizeof(outer));
    return std::vector<uint8_t>(res.begin(), res.end());
}

// ------------------------------------------------------------------ HKDF (RFC 5869 + RFC 8446 Expand-Label)
inline std::vector<uint8_t> hkdf_extract(const uint8_t* salt, size_t slen, const uint8_t* ikm, size_t ilen,
                                         bool use_sha384 = false) {
    return use_sha384 ? hmac_sha384(salt, slen, ikm, ilen) : hmac_sha256(salt, slen, ikm, ilen);
}

inline std::vector<uint8_t> hkdf_expand(const uint8_t* prk, size_t plen, const uint8_t* info, size_t ilen, size_t L,
                                        bool use_sha384 = false) {
    std::vector<uint8_t> okm;
    okm.reserve(L);
    std::vector<uint8_t> t;
    uint8_t ctr = 1;
    while (okm.size() < L) {
        std::vector<uint8_t> in;
        in.reserve(t.size() + ilen + 1);
        in.insert(in.end(), t.begin(), t.end());
        if (ilen) in.insert(in.end(), info, info + ilen);
        in.push_back(ctr++);
        t = use_sha384 ? hmac_sha384(prk, plen, in.data(), in.size())
                       : hmac_sha256(prk, plen, in.data(), in.size());
        size_t take = std::min(t.size(), L - okm.size());
        okm.insert(okm.end(), t.begin(), t.begin() + take);
    }
    return okm;
}

inline std::vector<uint8_t> hkdf_expand_label(const uint8_t* secret, size_t slen, std::string_view label,
                                              const uint8_t* ctx, size_t clen, size_t L, bool use_sha384 = false) {
    std::string full = "tls13 ";
    full.append(label);
    std::vector<uint8_t> info;
    info.reserve(4 + full.size() + clen);
    info.push_back(uint8_t(L >> 8));
    info.push_back(uint8_t(L & 0xFF));
    info.push_back(uint8_t(full.size()));
    info.insert(info.end(), full.begin(), full.end());
    info.push_back(uint8_t(clen));
    if (clen) info.insert(info.end(), ctx, ctx + clen);
    return hkdf_expand(secret, slen, info.data(), info.size(), L, use_sha384);
}

// ------------------------------------------------------------------ AES (128 / 256) + GCM
namespace detail {
inline const uint8_t* sbox() {
    static const uint8_t S[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
    return S;
}
inline uint8_t xtime(uint8_t x) noexcept { return uint8_t((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
}  // namespace detail

struct AesCtx {
    int nr = 10;
    uint32_t rk[60] = {0};

    void init(const uint8_t* key, size_t klen) {
        static const uint32_t RCON[10] = {0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
                                          0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000};
        const uint8_t* S = detail::sbox();
        int nk = (klen == 32) ? 8 : 4;
        nr = (klen == 32) ? 14 : 10;
        for (int i = 0; i < nk; i++) rk[i] = load_be32(key + 4 * i);
        for (int i = nk; i < 4 * (nr + 1); i++) {
            uint32_t t = rk[i - 1];
            if (i % nk == 0) {
                t = (uint32_t(S[(t >> 16) & 0xff]) << 24) | (uint32_t(S[(t >> 8) & 0xff]) << 16) |
                    (uint32_t(S[t & 0xff]) << 8) | uint32_t(S[(t >> 24) & 0xff]);
                t ^= RCON[i / nk - 1];
            } else if (nk > 6 && i % nk == 4) {
                t = (uint32_t(S[(t >> 24) & 0xff]) << 24) | (uint32_t(S[(t >> 16) & 0xff]) << 16) |
                    (uint32_t(S[(t >> 8) & 0xff]) << 8) | uint32_t(S[t & 0xff]);
            }
            rk[i] = rk[i - nk] ^ t;
        }
    }

    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        const uint8_t* S = detail::sbox();
        uint8_t st[16];
        for (int i = 0; i < 4; i++) {
            uint32_t w = load_be32(in + 4 * i) ^ rk[i];
            st[4 * i] = uint8_t(w >> 24);
            st[4 * i + 1] = uint8_t(w >> 16);
            st[4 * i + 2] = uint8_t(w >> 8);
            st[4 * i + 3] = uint8_t(w);
        }
        for (int r = 1; r <= nr; r++) {
            for (int i = 0; i < 16; i++) st[i] = S[st[i]];
            uint8_t t[16];
            // ShiftRows (column-major state)
            t[0] = st[0];  t[4] = st[4];  t[8]  = st[8];  t[12] = st[12];
            t[1] = st[5];  t[5] = st[9];  t[9]  = st[13]; t[13] = st[1];
            t[2] = st[10]; t[6] = st[14]; t[10] = st[2];  t[14] = st[6];
            t[3] = st[15]; t[7] = st[3];  t[11] = st[7];  t[15] = st[11];
            if (r < nr) {
                for (int c = 0; c < 4; c++) {
                    uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                    uint8_t x = a0 ^ a1 ^ a2 ^ a3;
                    st[4 * c]     = a0 ^ x ^ detail::xtime(a0 ^ a1);
                    st[4 * c + 1] = a1 ^ x ^ detail::xtime(a1 ^ a2);
                    st[4 * c + 2] = a2 ^ x ^ detail::xtime(a2 ^ a3);
                    st[4 * c + 3] = a3 ^ x ^ detail::xtime(a3 ^ a0);
                }
            } else {
                std::memcpy(st, t, 16);
            }
            for (int c = 0; c < 4; c++) {
                uint32_t k = rk[4 * r + c];
                st[4 * c]     ^= uint8_t(k >> 24);
                st[4 * c + 1] ^= uint8_t(k >> 16);
                st[4 * c + 2] ^= uint8_t(k >> 8);
                st[4 * c + 3] ^= uint8_t(k);
            }
        }
        std::memcpy(out, st, 16);
    }
};

inline void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16]) {
    uint8_t V[16];
    std::memset(Z, 0, 16);
    std::memcpy(V, Y, 16);
    for (int i = 0; i < 128; i++) {
        if ((X[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int j = 0; j < 16; j++) Z[j] ^= V[j];
        }
        bool lsb = (V[15] & 1) != 0;
        for (int j = 15; j > 0; j--) V[j] = uint8_t((V[j] >> 1) | ((V[j - 1] & 1) << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xe1;
    }
}

inline void ghash_update(const uint8_t H[16], const uint8_t* data, size_t len, uint8_t Y[16]) {
    for (size_t off = 0; off < len; off += 16) {
        size_t n = std::min<size_t>(16, len - off);
        for (size_t i = 0; i < n; i++) Y[i] ^= data[off + i];
        uint8_t Z[16];
        gf128_mul(Y, H, Z);
        std::memcpy(Y, Z, 16);
    }
}

inline bool aes_gcm_decrypt(const uint8_t* key, size_t klen, const uint8_t iv[12],
                            const uint8_t* aad, size_t aad_len,
                            const uint8_t* ct, size_t ct_len,
                            const uint8_t tag[16], std::vector<uint8_t>& pt) {
    AesCtx ctx;
    ctx.init(key, klen);
    uint8_t zero[16] = {0}, H[16];
    ctx.encrypt_block(zero, H);

    uint8_t Y[16] = {0};
    ghash_update(H, aad, aad_len, Y);
    ghash_update(H, ct, ct_len, Y);
    uint8_t len_blk[16];
    store_be64(len_blk, uint64_t(aad_len) * 8);
    store_be64(len_blk + 8, uint64_t(ct_len) * 8);
    ghash_update(H, len_blk, 16, Y);

    uint8_t J0[16];
    std::memcpy(J0, iv, 12);
    J0[12] = J0[13] = J0[14] = 0;
    J0[15] = 1;

    uint8_t S[16];
    ctx.encrypt_block(J0, S);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= uint8_t((Y[i] ^ S[i]) ^ tag[i]);
    if (diff != 0) return false;

    pt.resize(ct_len);
    uint8_t ctr[16];
    std::memcpy(ctr, J0, 16);
    uint32_t c = 2;
    for (size_t off = 0; off < ct_len; off += 16) {
        store_be32(ctr + 12, c++);
        uint8_t ks[16];
        ctx.encrypt_block(ctr, ks);
        size_t n = std::min<size_t>(16, ct_len - off);
        for (size_t i = 0; i < n; i++) pt[off + i] = ct[off + i] ^ ks[i];
    }
    return true;
}

// ------------------------------------------------------------------ ChaCha20-Poly1305 (RFC 8439)
inline void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
                      load_le32(key), load_le32(key + 4), load_le32(key + 8), load_le32(key + 12),
                      load_le32(key + 16), load_le32(key + 20), load_le32(key + 24), load_le32(key + 28),
                      counter, load_le32(nonce), load_le32(nonce + 4), load_le32(nonce + 8)};
    uint32_t x[16];
    std::memcpy(x, s, sizeof(x));
    auto qr = [&](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; i++) {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) store_le32(out + 4 * i, x[i] + s[i]);
}

inline void poly1305_mac(const uint8_t key[32], const uint8_t* aad, size_t aad_len,
                         const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
    uint32_t r0 = load_le32(key + 0) & 0x0fffffff;
    uint32_t r1 = load_le32(key + 4) & 0x0ffffffc;
    uint32_t r2 = load_le32(key + 8) & 0x0ffffffc;
    uint32_t r3 = load_le32(key + 12) & 0x0ffffffc;
    // 26-bit limbs
    uint32_t r[5] = {
        r0 & 0x3ffffff,
        ((r0 >> 26) | (r1 << 6)) & 0x3ffffff,
        ((r1 >> 20) | (r2 << 12)) & 0x3ffffff,
        ((r2 >> 14) | (r3 << 18)) & 0x3ffffff,
        (r3 >> 8) & 0x3ffffff};
    uint32_t s1 = r[1] * 5, s2 = r[2] * 5, s3 = r[3] * 5, s4 = r[4] * 5;
    uint32_t h[5] = {0, 0, 0, 0, 0};

    auto feed = [&](const uint8_t* p, size_t n, bool pad16) {
        size_t off = 0;
        while (off < n) {
            uint8_t blk[17] = {0};
            size_t take = std::min<size_t>(16, n - off);
            std::memcpy(blk, p + off, take);
            blk[take] = 1;
            off += take;
            uint32_t hibit = (take == 16) ? (1u << 24) : 0u;
            h[0] += load_le32(blk) & 0x3ffffff;
            h[1] += (load_le32(blk + 3) >> 2) & 0x3ffffff;
            h[2] += (load_le32(blk + 6) >> 4) & 0x3ffffff;
            h[3] += (load_le32(blk + 9) >> 6) & 0x3ffffff;
            h[4] += (load_le32(blk + 12) >> 8) | hibit;

            uint64_t d0 = uint64_t(h[0])*r[0] + uint64_t(h[1])*s4 + uint64_t(h[2])*s3 + uint64_t(h[3])*s2 + uint64_t(h[4])*s1;
            uint64_t d1 = uint64_t(h[0])*r[1] + uint64_t(h[1])*r[0] + uint64_t(h[2])*s4 + uint64_t(h[3])*s3 + uint64_t(h[4])*s2;
            uint64_t d2 = uint64_t(h[0])*r[2] + uint64_t(h[1])*r[1] + uint64_t(h[2])*r[0] + uint64_t(h[3])*s4 + uint64_t(h[4])*s3;
            uint64_t d3 = uint64_t(h[0])*r[3] + uint64_t(h[1])*r[2] + uint64_t(h[2])*r[1] + uint64_t(h[3])*r[0] + uint64_t(h[4])*s4;
            uint64_t d4 = uint64_t(h[0])*r[4] + uint64_t(h[1])*r[3] + uint64_t(h[2])*r[2] + uint64_t(h[3])*r[1] + uint64_t(h[4])*r[0];

            uint32_t c;
            c = uint32_t(d0 >> 26); h[0] = uint32_t(d0) & 0x3ffffff; d1 += c;
            c = uint32_t(d1 >> 26); h[1] = uint32_t(d1) & 0x3ffffff; d2 += c;
            c = uint32_t(d2 >> 26); h[2] = uint32_t(d2) & 0x3ffffff; d3 += c;
            c = uint32_t(d3 >> 26); h[3] = uint32_t(d3) & 0x3ffffff; d4 += c;
            c = uint32_t(d4 >> 26); h[4] = uint32_t(d4) & 0x3ffffff; h[0] += c * 5;
            c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;
        }
        if (pad16 && (n % 16) != 0) {
            uint8_t zeros[16] = {0};
            size_t rem = 16 - (n % 16);
            // feed zeros as part of padded block: actually Poly1305 pads AAD/CT to 16-byte boundary with 0s BEFORE hi-bit
            // Wait: we already processed partial block above! For RFC 8439, padding is 0 bytes inside the 16-byte block.
            (void)zeros; (void)rem;
        }
    };
    // Build padded stream cleanly for exact RFC 8439 compliance
    std::vector<uint8_t> mac_data;
    mac_data.reserve(aad_len + 16 + ct_len + 16 + 16);
    if (aad_len) mac_data.insert(mac_data.end(), aad, aad + aad_len);
    while (mac_data.size() % 16 != 0) mac_data.push_back(0);
    if (ct_len) mac_data.insert(mac_data.end(), ct, ct + ct_len);
    while (mac_data.size() % 16 != 0) mac_data.push_back(0);
    uint8_t lens[16];
    store_le64(lens, uint64_t(aad_len));
    store_le64(lens + 8, uint64_t(ct_len));
    mac_data.insert(mac_data.end(), lens, lens + 16);
    feed(mac_data.data(), mac_data.size(), false);

    uint32_t c;
    c = h[1] >> 26; h[1] &= 0x3ffffff; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3ffffff; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3ffffff; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3ffffff; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;

    uint32_t g[5];
    g[0] = h[0] + 5; c = g[0] >> 26; g[0] &= 0x3ffffff;
    g[1] = h[1] + c; c = g[1] >> 26; g[1] &= 0x3ffffff;
    g[2] = h[2] + c; c = g[2] >> 26; g[2] &= 0x3ffffff;
    g[3] = h[3] + c; c = g[3] >> 26; g[3] &= 0x3ffffff;
    g[4] = h[4] + c - (1u << 26);

    uint32_t mask = (g[4] >> 31) - 1;
    for (int i = 0; i < 5; i++) h[i] = (h[i] & ~mask) | (g[i] & mask);

    uint32_t f0 = (h[0]) | (h[1] << 26);
    uint32_t f1 = (h[1] >> 6) | (h[2] << 20);
    uint32_t f2 = (h[2] >> 12) | (h[3] << 14);
    uint32_t f3 = (h[3] >> 18) | (h[4] << 8);

    uint64_t f;
    f = uint64_t(f0) + load_le32(key + 16); f0 = uint32_t(f);
    f = uint64_t(f1) + load_le32(key + 20) + (f >> 32); f1 = uint32_t(f);
    f = uint64_t(f2) + load_le32(key + 24) + (f >> 32); f2 = uint32_t(f);
    f = uint64_t(f3) + load_le32(key + 28) + (f >> 32); f3 = uint32_t(f);
    store_le32(tag + 0, f0);
    store_le32(tag + 4, f1);
    store_le32(tag + 8, f2);
    store_le32(tag + 12, f3);
}

inline bool chacha20_poly1305_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                                      const uint8_t* aad, size_t aad_len,
                                      const uint8_t* ct, size_t ct_len,
                                      const uint8_t tag[16], std::vector<uint8_t>& pt) {
    uint8_t otk[64];
    chacha20_block(key, 0, nonce, otk);
    uint8_t calc[16];
    poly1305_mac(otk, aad, aad_len, ct, ct_len, calc);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= uint8_t(calc[i] ^ tag[i]);
    if (diff != 0) return false;
    pt.resize(ct_len);
    uint32_t ctr = 1;
    for (size_t off = 0; off < ct_len; off += 64) {
        uint8_t ks[64];
        chacha20_block(key, ctr++, nonce, ks);
        size_t n = std::min<size_t>(64, ct_len - off);
        for (size_t i = 0; i < n; i++) pt[off + i] = ct[off + i] ^ ks[i];
    }
    return true;
}

}  // namespace crypto
}  // namespace fastpcap
