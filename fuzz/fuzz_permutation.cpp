// libFuzzer target: permutation must be deterministic and never map two close inputs to the same output.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "nos/permutation.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < sizeof(nos::State) + 2) return 0;
    nos::State a;
    std::memcpy(a.data(), data, sizeof a);
    nos::State b = a, c = a;
    nos::permute(b); nos::permute(c);
    if (b != c) __builtin_trap();                        // determinism
    const unsigned bit = (data[sizeof a] | (data[sizeof a + 1] << 8)) % 512;
    a[bit / 64] ^= 1ull << (bit % 64);
    nos::permute(a);
    if (a == b) __builtin_trap();                        // collision on 1-bit difference = broken bijection
    return 0;
}
