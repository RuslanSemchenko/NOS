#pragma once
// NOS-X: P numbers, key-dependent NOS layers, 4096-bit long keys, cascade AEAD, Q-ratchet.
//
// P numbers: p = a + b*pi + c*pi^2 over Z/2^64 with pi^3 = pi + 1 (third axis family).
// Invertible iff its reduction mod 2 is non-zero (F2[pi]/(pi^3+pi+1) is a field), so
// multiplication by such a number is a bijection on (Z/2^64)^3 -> usable as a mixing layer.
//
// IMPORTANT (key size): every NOS primitive has a 512-bit state. A 4096-bit key is accepted
// and fully absorbed, but the security level can never exceed the sponge capacity
// (384 bits for NOS-512Q) - longer keys do not add strength beyond that. 256-bit keys are
// already ~2^128 against Grover; LongKey exists for "key = file of entropy" use cases.
#include "nos/q.hpp"

namespace nos::x {

struct NosP {
    std::uint64_t a = 0, b = 0, c = 0;  // 1, pi, pi^2 axes

    friend constexpr NosP operator+(NosP u, NosP v) noexcept { return {u.a + v.a, u.b + v.b, u.c + v.c}; }
    friend constexpr NosP operator*(NosP u, NosP v) noexcept {
        const std::uint64_t c0 = u.a * v.a, c1 = u.a * v.b + u.b * v.a,
                            c2 = u.a * v.c + u.b * v.b + u.c * v.a, c3 = u.b * v.c + u.c * v.b,
                            c4 = u.c * v.c;
        return {c0 + c3, c1 + c3 + c4, c2 + c4};  // pi^3 = pi + 1, pi^4 = pi^2 + pi
    }
    friend constexpr bool operator==(NosP, NosP) = default;

    constexpr bool invertible() const noexcept { return ((a | b | c) & 1u) != 0; }
    constexpr NosP inverse() const noexcept {  // requires invertible()
        NosP inv{};
        for (std::uint64_t m = 1; m < 8; ++m) {  // inverse mod 2 in F8
            const NosP t{m & 1, (m >> 1) & 1, (m >> 2) & 1};
            const NosP r = *this * t;
            if ((r.a & 1) == 1 && (r.b & 1) == 0 && (r.c & 1) == 0) { inv = t; break; }
        }
        for (int i = 0; i < 7; ++i) {  // Newton/Hensel lifting: inv *= 2 - x*inv
            const NosP e = *this * inv;
            inv = inv * NosP{2 - e.a, 0 - e.b, 0 - e.c};
        }
        return inv;
    }
};

inline constexpr std::size_t kLongKeySize = 512;  // 4096 bits
using LongKey = std::array<std::uint8_t, kLongKeySize>;
LongKey random_long_key();

// Key-dependent permutation: NOS-P round + keyed NOS-number layer + keyed P-number layer.
class KeyedPerm {
public:
    explicit KeyedPerm(const Key& k) noexcept;
    ~KeyedPerm();
    void permute(State& s) const noexcept;
    void inverse_layers(State& s) const noexcept;  // inverse of the two keyed layers (tests)
    void layers(State& s) const noexcept;
private:
    std::array<NosNum, 4> w_{}, wi_{};
    std::array<NosP, 2> p_{}, pi_{};
};

// Cascade AEAD: inner NOS-512Q AEAD v4 (k1) -> outer keyed-permutation AEAD (k2, keyed layers k3).
// Both layers would have to break. wire = nonce(24) || inner-and-outer ct || tag(32).
Bytes seal_cascade(const LongKey&, ByteView ad, ByteView plaintext);
std::optional<Bytes> open_cascade(const LongKey&, ByteView ad, ByteView wire);

// Forward-secret symmetric ratchet on NOS-512Q: chain key advances after every message
// (old keys wiped), so leaking the current state does not reveal past messages.
// In-order delivery; a message number is bound into AD.
class QRatchet {
public:
    explicit QRatchet(const Key& shared_root);
    ~QRatchet();
    Bytes seal(ByteView ad, ByteView plaintext);
    std::optional<Bytes> open(ByteView ad, ByteView wire);  // state advances only on success
    std::uint64_t counter() const noexcept { return n_; }
private:
    Key ck_{};
    std::uint64_t n_ = 0;
};

}  // namespace nos::x
