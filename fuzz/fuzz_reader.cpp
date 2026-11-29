// libFuzzer entry point:  clang++ -g -O1 -fsanitize=fuzzer,address,undefined fuzz/fuzz_reader.cpp -o fuzz_reader
// Standalone mutation fuzzer (no clang needed):  g++ -DFP_STANDALONE ... ; ./fuzz_standalone seed.pcap 200000
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <random>

#include "../src/analyze.hpp"

static void run_one(const uint8_t* data, size_t size) {
    fastpcap::Options o;
    o.verify_checksums = true;
    o.flow_timeout_s = 1.0;
    fastpcap::Result r;
    try {
        fastpcap::analyze(fastpcap::Span{data, size}, o, r);
    } catch (const std::exception&) {  // clean rejection of garbage is fine
    }
}

#ifdef FP_STANDALONE
int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::ifstream f(argv[1], std::ios::binary);
    std::vector<uint8_t> seed((std::istreambuf_iterator<char>(f)), {});
    long iters = std::atol(argv[2]);
    std::mt19937_64 rng(12345);
    for (long i = 0; i < iters; i++) {
        std::vector<uint8_t> v = seed;
        int muts = 1 + int(rng() % 8);
        for (int m = 0; m < muts && !v.empty(); m++) {
            size_t pos = rng() % v.size();
            switch (rng() % 5) {
                case 0: v[pos] = uint8_t(rng()); break;
                case 1: v[pos] ^= uint8_t(1u << (rng() % 8)); break;
                case 2: v.resize(pos); break;                               // truncate
                case 3: v.insert(v.begin() + pos, uint8_t(rng())); break;   // insert
                case 4: { size_t n = std::min<size_t>(v.size() - pos, 1 + rng() % 16);
                          for (size_t k = 0; k < n; k++) v[pos + k] = uint8_t(rng()); } break;
            }
        }
        run_one(v.data(), v.size());
    }
    std::printf("ok: %ld iterations\n", iters);
    return 0;
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    run_one(data, size);
    return 0;
}
#endif
