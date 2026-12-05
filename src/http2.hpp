// fastpcap - HTTP/2 frame parser and HPACK header decoder (RFC 7540 / RFC
// 7541).
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "util.hpp"

namespace fastpcap {
namespace http2 {

inline constexpr const char PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
inline constexpr size_t PREFACE_LEN = 24;

inline bool has_preface(const Span &m) noexcept {
  return m.n >= PREFACE_LEN && std::memcmp(m.p, PREFACE, PREFACE_LEN) == 0;
}

inline bool read_hpack_int(const Span &s, size_t &pos, uint8_t prefix_bits,
                           uint64_t &out) noexcept {
  if (pos >= s.n)
    return false;
  uint8_t mask = uint8_t((1u << prefix_bits) - 1u);
  uint64_t val = s.p[pos++] & mask;
  if (val < mask) {
    out = val;
    return true;
  }
  uint64_t m = 0;
  while (pos < s.n) {
    uint8_t b = s.p[pos++];
    if (m >= 63)
      return false;
    val += uint64_t(b & 0x7f) << m;
    m += 7;
    if ((b & 0x80) == 0) {
      out = val;
      return true;
    }
  }
  return false;
}

// RFC 7541 Appendix B Huffman decoder (256 symbols + EOS=256).
struct HuffNode {
  int16_t left = -1;
  int16_t right = -1;
  int16_t sym = -1;
};

inline const std::vector<HuffNode> &huff_tree() {
  static const std::vector<HuffNode> tree = [] {
    struct Entry {
      uint32_t code;
      uint8_t bits;
    };
    static const Entry T[257] = {
        {0x1ff8, 13},    {0x7fffd8, 23},   {0xfffffe2, 28},  {0xfffffe3, 28},
        {0xfffffe4, 28}, {0xfffffe5, 28},  {0xfffffe6, 28},  {0xfffffe7, 28},
        {0xfffffe8, 28}, {0xffffea, 24},   {0x3ffffffc, 30}, {0xfffffe9, 28},
        {0xfffffea, 28}, {0x3ffffffd, 30}, {0xfffffeb, 28},  {0xfffffec, 28},
        {0xfffffed, 28}, {0xfffffee, 28},  {0xfffffef, 28},  {0xffffff0, 28},
        {0xffffff1, 28}, {0xffffff2, 28},  {0x3ffffffe, 30}, {0xffffff3, 28},
        {0xffffff4, 28}, {0xffffff5, 28},  {0xffffff6, 28},  {0xffffff7, 28},
        {0xffffff8, 28}, {0xffffff9, 28},  {0xffffffa, 28},  {0xffffffb, 28},
        {0x14, 6},       {0x3f8, 10},      {0x3f9, 10},      {0xffa, 12},
        {0x1ff9, 13},    {0x15, 6},        {0xf8, 8},        {0x7fa, 11},
        {0x3fa, 10},     {0x3fb, 10},      {0xf9, 8},        {0x7fb, 11},
        {0xfa, 8},       {0x16, 6},        {0x17, 6},        {0x18, 6},
        {0x0, 5},        {0x1, 5},         {0x2, 5},         {0x19, 6},
        {0x1a, 6},       {0x1b, 6},        {0x1c, 6},        {0x1d, 6},
        {0x1e, 6},       {0x1f, 6},        {0x5c, 7},        {0xfb, 8},
        {0x7ffc, 15},    {0x20, 6},        {0xffb, 12},      {0x3fc, 10},
        {0x1ffa, 13},    {0x21, 6},        {0x5d, 7},        {0x5e, 7},
        {0x5f, 7},       {0x60, 7},        {0x61, 7},        {0x62, 7},
        {0x63, 7},       {0x64, 7},        {0x65, 7},        {0x66, 7},
        {0x67, 7},       {0x68, 7},        {0x69, 7},        {0x6a, 7},
        {0x6b, 7},       {0x6c, 7},        {0x6d, 7},        {0x6e, 7},
        {0x6f, 7},       {0x70, 7},        {0x71, 7},        {0x72, 7},
        {0xfc, 8},       {0x73, 7},        {0xfd, 8},        {0x1ffb, 13},
        {0x7fff0, 19},   {0x1ffc, 13},     {0x3ffc, 14},     {0x22, 6},
        {0x7ffd, 15},    {0x3, 5},         {0x23, 6},        {0x4, 5},
        {0x24, 6},       {0x5, 5},         {0x25, 6},        {0x26, 6},
        {0x27, 6},       {0x6, 5},         {0x74, 7},        {0x75, 7},
        {0x28, 6},       {0x29, 6},        {0x2a, 6},        {0x7, 5},
        {0x2b, 6},       {0x76, 7},        {0x2c, 6},        {0x8, 5},
        {0x9, 5},        {0x2d, 6},        {0x77, 7},        {0x78, 7},
        {0x79, 7},       {0x7a, 7},        {0x7b, 7},        {0x7ffe, 15},
        {0x7fc, 11},     {0x3ffd, 14},     {0x1ffd, 13},     {0xffffffc, 28},
        {0xfffe6, 20},   {0x3fffd2, 22},   {0xfffe7, 20},    {0xfffe8, 20},
        {0x3fffd3, 22},  {0x3fffd4, 22},   {0x3fffd5, 22},   {0x7fffd9, 23},
        {0x3fffd6, 22},  {0x7fffda, 23},   {0x7fffdb, 23},   {0x7fffdc, 23},
        {0x7fffdd, 23},  {0x7fffde, 23},   {0xffffeb, 24},   {0x7fffdf, 23},
        {0xffffec, 24},  {0xffffed, 24},   {0x3fffd7, 22},   {0x7fffe0, 23},
        {0xffffee, 24},  {0x7fffe1, 23},   {0x7fffe2, 23},   {0x7fffe3, 23},
        {0x7fffe4, 23},  {0x1fffdc, 21},   {0x3fffd8, 22},   {0x7fffe5, 23},
        {0x3fffd9, 22},  {0x7fffe6, 23},   {0x7fffe7, 23},   {0xffffef, 24},
        {0x3fffda, 22},  {0x1fffdd, 21},   {0xfffe9, 20},    {0x3fffdb, 22},
        {0x3fffdc, 22},  {0x7fffe8, 23},   {0x7fffe9, 23},   {0x1fffde, 21},
        {0x7fffea, 23},  {0x3fffdd, 22},   {0x3fffde, 22},   {0xfffff0, 24},
        {0x1fffdf, 21},  {0x3fffdf, 22},   {0x7fffeb, 23},   {0x7fffec, 23},
        {0x1fffe0, 21},  {0x1fffe1, 21},   {0x3fffe0, 22},   {0x1fffe2, 21},
        {0x7fffed, 23},  {0x3fffe1, 22},   {0x7fffee, 23},   {0x7fffef, 23},
        {0xfffea, 20},   {0x3fffe2, 22},   {0x3fffe3, 22},   {0x3fffe4, 22},
        {0x7ffff0, 23},  {0x3fffe5, 22},   {0x3fffe6, 22},   {0x7ffff1, 23},
        {0x3ffffe0, 26}, {0x3ffffe1, 26},  {0xfffeb, 20},    {0x7fff1, 19},
        {0x3fffe7, 22},  {0x7ffff2, 23},   {0x3fffe8, 22},   {0x1ffffec, 25},
        {0x3ffffe2, 26}, {0x3ffffe3, 26},  {0x3ffffe4, 26},  {0x7ffffde, 27},
        {0x7ffffdf, 27}, {0x3ffffe5, 26},  {0xfffff1, 24},   {0x1ffffed, 25},
        {0x7fff2, 19},   {0x1fffe3, 21},   {0x3ffffe6, 26},  {0x7ffffe0, 27},
        {0x7ffffe1, 27}, {0x3ffffe7, 26},  {0x7ffffe2, 27},  {0xfffff2, 24},
        {0x1fffe4, 21},  {0x1fffe5, 21},   {0x3ffffe8, 26},  {0x3ffffe9, 26},
        {0xffffffd, 28}, {0x7ffffe3, 27},  {0x7ffffe4, 27},  {0x7ffffe5, 27},
        {0xfffec, 20},   {0xfffff3, 24},   {0xfffed, 20},    {0x1fffe6, 21},
        {0x3fffe9, 22},  {0x1fffe7, 21},   {0x1fffe8, 21},   {0x7ffff3, 23},
        {0x3fffea, 22},  {0x3fffeb, 22},   {0x1ffffee, 25},  {0x1ffffef, 25},
        {0xfffff4, 24},  {0xfffff5, 24},   {0x3ffffea, 26},  {0x7ffff4, 23},
        {0x3ffffeb, 26}, {0x7ffffe6, 27},  {0x3ffffec, 26},  {0x3ffffed, 26},
        {0x7ffffe7, 27}, {0x7ffffe8, 27},  {0x7ffffe9, 27},  {0x7ffffea, 27},
        {0x7ffffeb, 27}, {0xffffffe, 28},  {0x7ffffec, 27},  {0x7ffffed, 27},
        {0x7ffffee, 27}, {0x7ffffef, 27},  {0x7fffff0, 27},  {0x3fffffc, 26},
        {0x3fffffff, 30}};
    std::vector<HuffNode> t(1);
    for (int sym = 0; sym < 257; sym++) {
      int cur = 0;
      for (int b = T[sym].bits - 1; b >= 0; b--) {
        int bit = (T[sym].code >> b) & 1;
        int16_t &next = bit ? t[cur].right : t[cur].left;
        if (next < 0) {
          next = int16_t(t.size());
          t.emplace_back();
        }
        cur = next;
      }
      t[cur].sym = int16_t(sym);
    }
    return t;
  }();
  return tree;
}

inline bool decode_hpack_str(const Span &s, size_t &pos, std::string &out) {
  out.clear();
  if (pos >= s.n)
    return false;
  bool huff = (s.p[pos] & 0x80) != 0;
  uint64_t len = 0;
  if (!read_hpack_int(s, pos, 7, len) || !s.has(pos, size_t(len)) || len > 4096)
    return false;
  if (!huff) {
    out.assign(reinterpret_cast<const char *>(s.p + pos), size_t(len));
    pos += size_t(len);
    return true;
  }
  const auto &tree = huff_tree();
  int cur = 0;
  for (size_t i = 0; i < size_t(len); i++) {
    uint8_t byte = s.p[pos + i];
    for (int b = 7; b >= 0; b--) {
      int bit = (byte >> b) & 1;
      cur = bit ? tree[cur].right : tree[cur].left;
      if (cur < 0)
        return false;
      if (tree[cur].sym >= 0) {
        if (tree[cur].sym == 256) {
          pos += size_t(len);
          return true;
        }
        out.push_back(char(tree[cur].sym));
        cur = 0;
      }
    }
  }
  pos += size_t(len);
  return true;
}

inline std::pair<const char *, const char *> static_table(uint64_t idx) {
  static const std::pair<const char *, const char *> ST[62] = {
      {"", ""},
      {":authority", ""},
      {":method", "GET"},
      {":method", "POST"},
      {":path", "/"},
      {":path", "/index.html"},
      {":scheme", "http"},
      {":scheme", "https"},
      {":status", "200"},
      {":status", "204"},
      {":status", "206"},
      {":status", "304"},
      {":status", "400"},
      {":status", "404"},
      {":status", "500"},
      {"accept-charset", ""},
      {"accept-encoding", "gzip, deflate"},
      {"accept-language", ""},
      {"accept-ranges", ""},
      {"accept", ""},
      {"access-control-allow-origin", ""},
      {"age", ""},
      {"allow", ""},
      {"authorization", ""},
      {"cache-control", ""},
      {"content-disposition", ""},
      {"content-encoding", ""},
      {"content-language", ""},
      {"content-length", ""},
      {"content-location", ""},
      {"content-range", ""},
      {"content-type", ""},
      {"cookie", ""},
      {"date", ""},
      {"etag", ""},
      {"expect", ""},
      {"expires", ""},
      {"from", ""},
      {"host", ""},
      {"if-match", ""},
      {"if-modified-since", ""},
      {"if-none-match", ""},
      {"if-range", ""},
      {"if-unmodified-since", ""},
      {"last-modified", ""},
      {"link", ""},
      {"location", ""},
      {"max-forwards", ""},
      {"proxy-authenticate", ""},
      {"proxy-authorization", ""},
      {"range", ""},
      {"referer", ""},
      {"refresh", ""},
      {"retry-after", ""},
      {"server", ""},
      {"set-cookie", ""},
      {"strict-transport-security", ""},
      {"transfer-encoding", ""},
      {"user-agent", ""},
      {"vary", ""},
      {"via", ""},
      {"www-authenticate", ""}};
  return (idx >= 1 && idx <= 61)
             ? ST[idx]
             : std::pair<const char *, const char *>{"", ""};
}

struct Http2Result {
  bool is_http2 = false;
  uint32_t status = 0;
  std::string authority;
  std::string method;
  std::string path;
  std::string summary;
};

inline void decode_hpack_block(const Span &blk, Http2Result &res) {
  size_t pos = 0;
  std::vector<std::pair<std::string, std::string>> dyn;
  auto lookup_name = [&](uint64_t idx) -> std::string {
    if (idx <= 61)
      return static_table(idx).first;
    size_t di = size_t(idx - 62);
    return di < dyn.size() ? dyn[di].first : "";
  };
  auto lookup_kv = [&](uint64_t idx) -> std::pair<std::string, std::string> {
    if (idx <= 61) {
      auto p = static_table(idx);
      return {p.first, p.second};
    }
    size_t di = size_t(idx - 62);
    return di < dyn.size() ? dyn[di]
                           : std::pair<std::string, std::string>{"", ""};
  };
  auto record = [&](const std::string &name, const std::string &val) {
    if (name == ":method" && res.method.empty())
      res.method = val;
    else if (name == ":path" && res.path.empty())
      res.path = val;
    else if ((name == ":authority" || name == "host") && res.authority.empty())
      res.authority = val;
    else if (name == ":status" && res.status == 0) {
      uint32_t code = 0;
      for (char c : val) {
        if (c < '0' || c > '9') {
          code = 0;
          break;
        }
        code = code * 10 + uint32_t(c - '0');
      }
      res.status = code;
    }
  };

  while (pos < blk.n) {
    uint8_t b = blk.p[pos];
    if (b & 0x80) { // Indexed Header Field
      uint64_t idx = 0;
      if (!read_hpack_int(blk, pos, 7, idx))
        break;
      auto kv = lookup_kv(idx);
      record(kv.first, kv.second);
    } else if ((b & 0xC0) == 0x40) { // Literal with Incremental Indexing
      uint64_t idx = 0;
      if (!read_hpack_int(blk, pos, 6, idx))
        break;
      std::string name, val;
      if (idx == 0) {
        if (!decode_hpack_str(blk, pos, name))
          break;
      } else {
        name = lookup_name(idx);
      }
      if (!decode_hpack_str(blk, pos, val))
        break;
      record(name, val);
      if (dyn.size() < 128)
        dyn.insert(dyn.begin(), {name, val});
    } else if ((b & 0xE0) == 0x20) { // Dynamic Table Size Update
      uint64_t sz = 0;
      if (!read_hpack_int(blk, pos, 5, sz))
        break;
    } else { // Literal without Indexing / Never Indexed
      uint64_t idx = 0;
      if (!read_hpack_int(blk, pos, 4, idx))
        break;
      std::string name, val;
      if (idx == 0) {
        if (!decode_hpack_str(blk, pos, name))
          break;
      } else {
        name = lookup_name(idx);
      }
      if (!decode_hpack_str(blk, pos, val))
        break;
      record(name, val);
    }
  }
}

inline Http2Result parse_http2(const Span &m, bool allow_no_preface = false) {
  Http2Result res;
  size_t pos = 0;
  bool saw_preface = has_preface(m);
  if (saw_preface) {
    pos = PREFACE_LEN;
    res.is_http2 = true;
  } else if (!allow_no_preface) {
    return res;
  }
  if (pos == m.n && saw_preface) {
    res.summary = "HTTP/2 PREFACE";
    return res;
  }

  int frames = 0;
  while (pos + 9 <= m.n && frames < 16) {
    uint32_t flen = (uint32_t(m.p[pos]) << 16) | (uint32_t(m.p[pos + 1]) << 8) |
                    m.p[pos + 2];
    uint8_t ftype = m.p[pos + 3];
    uint8_t flags = m.p[pos + 4];
    if (ftype > 0x09 || flen > 16384 * 1024)
      break;
    if (!m.has(pos + 9, flen)) {
      // Partial frame at end: if we saw preface, still valid HTTP/2
      break;
    }
    res.is_http2 = true;
    frames++;
    if (ftype == 0x01) { // HEADERS
      size_t hpos = pos + 9;
      size_t hend = hpos + flen;
      if (flags & 0x08) { // PADDED
        if (hpos >= hend)
          break;
        uint8_t pad = m.p[hpos++];
        if (pad > hend - hpos)
          break;
        hend -= pad;
      }
      if (flags & 0x20) { // PRIORITY
        if (hpos + 5 > hend)
          break;
        hpos += 5;
      }
      decode_hpack_block(Span{m.p + hpos, hend - hpos}, res);
    }
    pos += 9 + flen;
  }

  if (!res.is_http2)
    return res;
  if (!res.method.empty()) {
    res.summary =
        res.method + " " + (res.path.empty() ? "/" : res.path) + " HTTP/2";
  } else if (res.status > 0) {
    res.summary = "HTTP/2 " + std::to_string(res.status);
  } else {
    res.summary = saw_preface ? "HTTP/2 PREFACE" : "HTTP/2";
  }
  return res;
}

} // namespace http2
} // namespace fastpcap
