#pragma once
// NOS-P: original 512-bit permutation (8 x 64-bit lanes), 24 rounds.
// Round = constant add -> nonlinear sequential layer -> multiplicative
// diffusion -> Feistel lane mix -> linear sigma -> lane shuffle.
// Every step is invertible (security margin over the v0 round function).
#include <array>
#include <bit>
#include <cstdint>

namespace nos {

using State = std::array<std::uint64_t, 8>;
inline constexpr int kRounds = 24;

namespace detail {

constexpr std::uint64_t mix64(std::uint64_t& x) noexcept {
    x += 0x9E3779B97F4A7C15ull;
    std::uint64_t z = x;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

constexpr std::array<std::uint64_t, kRounds> make_rc() {
    std::array<std::uint64_t, kRounds> rc{};
    std::uint64_t x = 0x4E4F532D52433032ull;  // "NOS-RC02" (v1 constants)
    for (auto& v : rc) v = mix64(x);
    return rc;
}

constexpr std::array<std::uint64_t, 8> make_mul() {
    std::array<std::uint64_t, 8> m{};
    std::uint64_t x = 0x4E4F532D4D554C32ull;  // "NOS-MUL2"
    for (auto& v : m) v = mix64(x) | 1ull;    // odd => invertible
    return m;
}

inline constexpr auto kRC  = make_rc();
inline constexpr auto kMul = make_mul();

inline constexpr int kA[8]  = {13, 29, 47, 5, 37, 19, 53, 23};
inline constexpr int kB[8]  = {7, 41, 17, 59, 31, 3, 43, 11};
inline constexpr int kC[8]  = {27, 9, 51, 21, 61, 35, 15, 45};
inline constexpr int kS1[8] = {19, 28, 61, 7, 41, 23, 53, 37};
inline constexpr int kS2[8] = {37, 6, 17, 39, 13, 47, 3, 29};

// Invertible 4+4 Feistel: strengthens cross-half diffusion each round.
inline void feistel_mix(State& s) noexcept {
    for (int i = 0; i < 4; ++i) s[i] ^= std::rotl(s[i + 4], 11 + 2 * i);
    for (int i = 0; i < 4; ++i) s[i + 4] ^= std::rotl(s[i], 23 - 2 * i);
}

}  // namespace detail

inline void round_fn(State& s, std::uint64_t rc) noexcept {
    using namespace detail;
    s[0] ^= rc;
    // Nonlinear layer: s[i] ^= f(other lanes). Invertible step by step.
    for (int i = 0; i < 8; ++i) {
        const std::uint64_t a = s[(i + 1) & 7];
        const std::uint64_t b = s[(i + 3) & 7];
        const std::uint64_t c = s[(i + 5) & 7];
        s[i] ^= (std::rotl(a, kA[i]) & ~std::rotl(b, kB[i])) ^ (std::rotl(c, kC[i]) + a);
    }
    // Multiplicative diffusion: odd multiply + xorshift-right (both bijective).
    for (int i = 0; i < 8; ++i) {
        s[i] *= kMul[i];
        s[i] ^= s[i] >> 31;
    }
    feistel_mix(s);
    // Linear sigma: x ^ rotl(x,p) ^ rotl(x,q) (odd weight => invertible).
    for (int i = 0; i < 8; ++i) s[i] ^= std::rotl(s[i], kS1[i]) ^ std::rotl(s[i], kS2[i]);
    // Lane shuffle i -> 3i+1 (mod 8).
    State t;
    for (int i = 0; i < 8; ++i) t[(3 * i + 1) & 7] = s[i];
    s = t;
}

inline void permute(State& s, int rounds = kRounds) noexcept {
    for (int r = 0; r < rounds; ++r) round_fn(s, detail::kRC[r % kRounds]);
}

}  // namespace nos
