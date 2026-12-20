#pragma once
// Forward-secure deterministic random bit generator (sponge ratchet).
#include "nos/sponge.hpp"

namespace nos {

class Drbg {
public:
    Drbg();                              // seeded from the OS CSPRNG
    explicit Drbg(ByteView seed);        // deterministic (tests, reproducible streams)
    void reseed(ByteView extra);         // mix in more entropy
    void generate(MutBytes out);         // output, then ratchet: past outputs unrecoverable
    Bytes bytes(std::size_t n);
    std::uint64_t uniform(std::uint64_t bound);   // unbiased value in [0, bound)
private:
    Sponge sp_;
    std::uint64_t calls_ = 0;
};

}  // namespace nos
