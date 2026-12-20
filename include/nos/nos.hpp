#pragma once
// NOS authenticated cipher: duplex sponge over NOS-P.
// 256-bit key, 128-bit nonce, 128-bit tag. C++23, no third-party code.
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "nos/permutation.hpp"

namespace nos {

inline constexpr std::size_t kKeySize = 32, kNonceSize = 16, kTagSize = 16;
using Key = std::array<std::uint8_t, kKeySize>;
using Nonce = std::array<std::uint8_t, kNonceSize>;

// Returns ciphertext || tag. Never reuse a (key, nonce) pair.
std::vector<std::uint8_t> seal(const Key&, const Nonce&,
                               std::span<const std::uint8_t> associated_data,
                               std::span<const std::uint8_t> plaintext);

// Returns plaintext, or nullopt if authentication fails (no plaintext leaks).
std::optional<std::vector<std::uint8_t>> open(const Key&, const Nonce&,
                                              std::span<const std::uint8_t> associated_data,
                                              std::span<const std::uint8_t> ciphertext_and_tag);

// --- Safer helpers (prefer these in new code) --------------------------------

Key random_key();       // 32 bytes from the OS CSPRNG
Nonce random_nonce();   // 16 bytes from the OS CSPRNG

// Random nonce prepended: wire = nonce(16) || ciphertext || tag(16).
// Avoids nonce-reuse footguns when the caller cannot track nonces.
std::vector<std::uint8_t> seal_auto(const Key&,
                                    std::span<const std::uint8_t> associated_data,
                                    std::span<const std::uint8_t> plaintext);

std::optional<std::vector<std::uint8_t>> open_auto(const Key&,
                                                   std::span<const std::uint8_t> associated_data,
                                                   std::span<const std::uint8_t> nonce_ciphertext_tag);

}  // namespace nos
