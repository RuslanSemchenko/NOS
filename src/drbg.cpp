#include "nos/drbg.hpp"

#include "nos/random.hpp"

namespace nos {

Drbg::Drbg() : sp_(kDomDrbg) {
    std::array<std::uint8_t, 48> seed{};
    random_bytes(seed);
    sp_.absorb_lv(seed);
    sp_.finalize();
    wipe(seed.data(), seed.size());
}
Drbg::Drbg(ByteView seed) : sp_(kDomDrbg) {
    sp_.absorb_lv(seed);
    sp_.finalize();
}
void Drbg::reseed(ByteView extra) {
    sp_.restart();
    sp_.absorb_lv(extra);
    sp_.finalize();
    calls_ = 0;
}
void Drbg::generate(MutBytes out) {
    if (calls_++ >= (1ull << 32)) {   // automatic reseed from the OS
        std::array<std::uint8_t, 32> fresh{};
        random_bytes(fresh);
        reseed(fresh);
        wipe(fresh.data(), fresh.size());
        calls_ = 1;
    }
    sp_.squeeze(out);
    sp_.ratchet();
}
Bytes Drbg::bytes(std::size_t n) { Bytes b(n); generate(b); return b; }

std::uint64_t Drbg::uniform(std::uint64_t bound) {
    if (bound <= 1) return 0;
    const std::uint64_t threshold = (0 - bound) % bound;   // rejection sampling, no bias
    for (;;) {
        std::uint8_t b[8]; generate(b);
        const std::uint64_t r = load64(b);
        if (r >= threshold) return r % bound;
    }
}

}  // namespace nos
