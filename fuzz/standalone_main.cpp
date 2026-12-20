// Fallback driver for compilers without libFuzzer: replays files, then runs N random inputs.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <random>
#include <vector>
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t*, std::size_t);

int main(int argc, char** argv) {
    long iters = 200000;
    for (int i = 1; i < argc; ++i) {
        std::ifstream f(argv[i], std::ios::binary);
        std::vector<std::uint8_t> d((std::istreambuf_iterator<char>(f)), {});
        LLVMFuzzerTestOneInput(d.data(), d.size());
    }
    if (const char* e = std::getenv("NOS_FUZZ_ITERS")) iters = std::atol(e);
    std::mt19937_64 g(12345);
    for (long i = 0; i < iters; ++i) {
        std::vector<std::uint8_t> d(g() % 600);
        for (auto& x : d) x = std::uint8_t(g());
        LLVMFuzzerTestOneInput(d.data(), d.size());
    }
    std::printf("standalone fuzz: %ld random inputs OK\n", iters);
}
