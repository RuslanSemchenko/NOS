#pragma once
// NOS-PH: memory-hard password hashing. Pass 0 uses password-independent addressing
// (side-channel resistant), later passes use data-dependent addressing (GPU/ASIC resistant).
#include <cstdint>
#include <string>
#include <string_view>

#include "nos/hash.hpp"

namespace nos {

// Upper bound on passes for anything that is stored and verified later (DoS guard).
inline constexpr std::uint32_t kMaxStoredPasses = 16;

struct PwParams {
    std::uint32_t memory_kib = 65536;  // 8 .. 4194304
    std::uint32_t passes = 3;          // 1 .. 64
};

Digest pwhash(ByteView password, ByteView salt, PwParams params = {});   // salt >= 8 bytes
std::string pwhash_encode(std::string_view password, PwParams params = {});  // random salt
// Parses "$nos1.1$m=..,t=..$salt$hash"; refuses memory above max_memory_kib (DoS guard).
bool pwhash_verify(std::string_view password, std::string_view encoded,
                   std::uint32_t max_memory_kib = 1u << 18);

// NOS-PH v2 (hybrid, NOS-512Q based): in every pass the first half of the blocks uses
// password-independent addressing, the second half data-dependent; the final digest
// folds ALL blocks. Encoding: "$nos2.1$m=..,t=..$salt$hash". Not compatible with v1.
Digest pwhash2(ByteView password, ByteView salt, PwParams params = {});
std::string pwhash2_encode(std::string_view password, PwParams params = {});
bool pwhash2_verify(std::string_view password, std::string_view encoded,
                    std::uint32_t max_memory_kib = 1u << 18);

}  // namespace nos
