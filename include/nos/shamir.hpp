#pragma once
// Shamir secret sharing over GF(256) with built-in integrity check.
#include <span>

#include "nos/drbg.hpp"

namespace nos {

struct Share {
    std::uint8_t x = 0;   // 1..255
    Bytes y;
};

// k-of-n, 2 <= k <= n <= 255. Fewer than k shares reveal nothing about the secret.
std::vector<Share> shamir_split(ByteView secret, unsigned k, unsigned n, Drbg& rng);
// nullopt if shares are insufficient, inconsistent or tampered.
std::optional<Bytes> shamir_combine(std::span<const Share> shares);

}  // namespace nos
