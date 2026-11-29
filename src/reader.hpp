// fastpcap - capture file reading: classic pcap (4 magics) and pcapng, zero-copy via mmap.
#pragma once
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "util.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace fastpcap {

class MappedFile {
   public:
    explicit MappedFile(const std::string& path) {
#ifdef _WIN32
        std::ifstream f(path, std::ios::binary);
        if (!f) throw std::runtime_error("cannot open file: " + path);
        buf_.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        span_ = Span{reinterpret_cast<const uint8_t*>(buf_.data()), buf_.size()};
#else
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) throw std::runtime_error("cannot open file: " + path + " (" + std::strerror(errno) + ")");
        struct stat st;
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            throw std::runtime_error("cannot stat file: " + path);
        }
        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            throw std::runtime_error("not a regular file: " + path);
        }
        len_ = size_t(st.st_size);
        if (len_ > 0) {
            void* a = ::mmap(nullptr, len_, PROT_READ, MAP_PRIVATE, fd, 0);
            if (a == MAP_FAILED) {
                ::close(fd);
                throw std::runtime_error("mmap failed: " + path);
            }
            addr_ = a;
#ifdef MADV_SEQUENTIAL
            ::madvise(addr_, len_, MADV_SEQUENTIAL);
#endif
            span_ = Span{static_cast<const uint8_t*>(addr_), len_};
        }
        ::close(fd);
#endif
    }
    ~MappedFile() {
#ifndef _WIN32
        if (addr_) ::munmap(addr_, len_);
#endif
    }
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;
    Span span() const { return span_; }

   private:
    Span span_;
#ifdef _WIN32
    std::vector<char> buf_;
#else
    void* addr_ = nullptr;
    size_t len_ = 0;
#endif
};

struct RawPacket {
    uint64_t ts_ns = 0;
    uint32_t caplen = 0;
    uint32_t wirelen = 0;
    uint32_t linktype = 0;
    Span data;
};

struct FileInfo {
    std::string format;     // "pcap-usec", "pcap-nsec", "pcapng"
    bool big_endian = false;
    uint32_t linktype = 0;  // first interface / file link type
    uint32_t snaplen = 0;
    uint64_t records = 0;   // packets delivered
    bool truncated = false; // file ends in the middle of a record
    bool malformed = false; // structure error; reading stopped early
    uint64_t skipped_blocks = 0;
};

namespace detail {

inline uint64_t pow10u(unsigned e) {
    uint64_t r = 1;
    while (e--) r *= 10;
    return r;
}

struct Iface {
    uint32_t linktype = 0;
    uint32_t snaplen = 0;
    uint8_t tsresol = 6;  // raw if_tsresol byte (default: microseconds)
};

inline uint64_t ticks_to_ns(uint64_t ticks, uint8_t res) {
    unsigned e = res & 0x7f;
    if (!(res & 0x80)) {
        if (e > 18) e = 6;
        if (e <= 9) return ticks * pow10u(9 - e);
        return ticks / pow10u(e - 9);
    }
    if (e > 62) e = 20;
    return uint64_t((long double)ticks * 1e9L / std::ldexp(1.0L, int(e)));
}

}  // namespace detail

// Calls cb(const RawPacket&) -> bool (false = stop). Throws std::runtime_error for unknown formats.
template <class F>
FileInfo read_capture(Span file, F&& cb) {
    FileInfo info;
    if (file.n < 4) throw std::runtime_error("file too small to be a capture file");
    if (file.p[0] == 0x1f && file.p[1] == 0x8b)
        throw std::runtime_error("gzip-compressed capture: decompress it first");

    uint32_t magic = ld32(file.p, false);

    // ------------------------------------------------------------ pcapng
    if (magic == 0x0A0D0D0Au) {
        info.format = "pcapng";
        std::vector<detail::Iface> ifs;
        bool be = false, have_shb = false, first_if = true;
        size_t off = 0;
        while (off + 12 <= file.n) {
            if (ld32(file.p + off, false) == 0x0A0D0D0Au) {
                uint32_t bom = ld32(file.p + off + 8, false);
                if (bom == 0x1A2B3C4Du) be = false;
                else if (bom == 0x4D3C2B1Au) be = true;
                else { info.malformed = true; break; }
                ifs.clear();
                have_shb = true;
                info.big_endian = be;
            } else if (!have_shb) {
                info.malformed = true;
                break;
            }
            uint32_t btype = ld32(file.p + off, be);
            uint32_t blen = ld32(file.p + off + 4, be);
            if (blen < 12 || (blen & 3)) { info.malformed = true; break; }
            if (blen > file.n - off) { info.truncated = true; break; }
            if (ld32(file.p + off + blen - 4, be) != blen) { info.malformed = true; break; }
            const uint8_t* body = file.p + off + 8;
            size_t blen_body = blen - 12;

            if (btype == 1) {  // Interface Description Block
                if (blen_body >= 8) {
                    detail::Iface itf;
                    itf.linktype = ld16(body, be);
                    itf.snaplen = ld32(body + 4, be);
                    size_t o = 8;
                    while (o + 4 <= blen_body) {
                        uint16_t code = ld16(body + o, be), len = ld16(body + o + 2, be);
                        o += 4;
                        if (code == 0) break;
                        if (len > blen_body - o) break;
                        if (code == 9 && len == 1) itf.tsresol = body[o];
                        o += (size_t(len) + 3) & ~size_t(3);
                    }
                    if (first_if) {
                        info.linktype = itf.linktype;
                        info.snaplen = itf.snaplen;
                        first_if = false;
                    }
                    ifs.push_back(itf);
                }
            } else if (btype == 6) {  // Enhanced Packet Block
                if (blen_body >= 20) {
                    uint32_t iid = ld32(body, be), hi = ld32(body + 4, be), lo = ld32(body + 8, be);
                    uint32_t cap = ld32(body + 12, be), orig = ld32(body + 16, be);
                    if (iid < ifs.size() && cap <= blen_body - 20) {
                        RawPacket rp;
                        rp.ts_ns = detail::ticks_to_ns((uint64_t(hi) << 32) | lo, ifs[iid].tsresol);
                        rp.caplen = cap;
                        rp.wirelen = orig;
                        rp.linktype = ifs[iid].linktype;
                        rp.data = Span{body + 20, cap};
                        info.records++;
                        if (!cb(rp)) return info;
                    } else {
                        info.skipped_blocks++;
                    }
                }
            } else if (btype == 3) {  // Simple Packet Block (no timestamp)
                if (blen_body >= 4 && !ifs.empty()) {
                    uint32_t orig = ld32(body, be);
                    size_t cap = std::min<size_t>(orig, blen_body - 4);
                    if (ifs[0].snaplen) cap = std::min<size_t>(cap, ifs[0].snaplen);
                    RawPacket rp;
                    rp.ts_ns = 0;
                    rp.caplen = uint32_t(cap);
                    rp.wirelen = orig;
                    rp.linktype = ifs[0].linktype;
                    rp.data = Span{body + 4, cap};
                    info.records++;
                    if (!cb(rp)) return info;
                }
            } else if (btype != 0x0A0D0D0Au) {
                info.skipped_blocks++;
            }
            off += blen;
        }
        if (!info.truncated && !info.malformed && off != file.n) info.truncated = true;
        return info;
    }

    // ------------------------------------------------------------ classic pcap
    bool be = false, nano = false;
    switch (magic) {
        case 0xa1b2c3d4u: break;
        case 0xa1b23c4du: nano = true; break;
        case 0xd4c3b2a1u: be = true; break;
        case 0x4d3cb2a1u: be = true; nano = true; break;
        default: throw std::runtime_error("not a pcap/pcapng file (bad magic)");
    }
    if (file.n < 24) throw std::runtime_error("truncated pcap global header");
    info.format = nano ? "pcap-nsec" : "pcap-usec";
    info.big_endian = be;
    info.snaplen = ld32(file.p + 16, be);
    info.linktype = ld32(file.p + 20, be) & 0x0FFFFFFFu;

    size_t off = 24;
    while (off + 16 <= file.n) {
        uint32_t sec = ld32(file.p + off, be), frac = ld32(file.p + off + 4, be);
        uint32_t cap = ld32(file.p + off + 8, be), orig = ld32(file.p + off + 12, be);
        off += 16;
        if (cap > 0x04000000u) { info.malformed = true; break; }
        if (cap > file.n - off) { info.truncated = true; break; }
        RawPacket rp;
        rp.ts_ns = uint64_t(sec) * 1000000000ull + (nano ? uint64_t(frac) : uint64_t(frac) * 1000ull);
        rp.caplen = cap;
        rp.wirelen = orig;
        rp.linktype = info.linktype;
        rp.data = Span{file.p + off, cap};
        info.records++;
        if (!cb(rp)) return info;
        off += cap;
    }
    if (!info.truncated && !info.malformed && off != file.n) info.truncated = true;
    return info;
}

}  // namespace fastpcap
