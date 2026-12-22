#pragma once
// NOS numbers: z = x + y*nu over Z/2^64, where nu is a new unit axis with nu^2 = kNu2.
// A "pure NOS" number (0 + y*nu, y != 0) is neither positive, nor negative, nor zero:
// it lives on its own axis, orthogonal to the ordinary number line.
// Multiplication by a NOS number with odd norm is a bijection on (Z/2^64)^2, which
// lets NOS-PQ use it as an extra invertible lane-mixing layer.
#include <cstdint>

namespace nos {

inline constexpr std::uint64_t kNu2 = 0xFFFFFFFFFFFFFFFBull;  // nu^2 = -5 (mod 2^64)

struct NosNum {
    std::uint64_t x = 0;  // ordinary (real-line) part
    std::uint64_t y = 0;  // NOS-axis part

    friend constexpr NosNum operator+(NosNum a, NosNum b) noexcept { return {a.x + b.x, a.y + b.y}; }
    friend constexpr NosNum operator-(NosNum a, NosNum b) noexcept { return {a.x - b.x, a.y - b.y}; }
    friend constexpr NosNum operator*(NosNum a, NosNum b) noexcept {
        return {a.x * b.x + kNu2 * a.y * b.y, a.x * b.y + a.y * b.x};
    }
    friend constexpr bool operator==(NosNum, NosNum) = default;

    constexpr NosNum conj() const noexcept { return {x, 0 - y}; }
    // N(z) = z * conj(z) = x^2 - nu^2 y^2 (lands on the ordinary axis).
    constexpr std::uint64_t norm() const noexcept { return x * x - kNu2 * y * y; }
    // Invertible iff the norm is odd (i.e. x + y is odd).
    constexpr bool invertible() const noexcept { return (norm() & 1u) != 0; }
    constexpr NosNum inverse() const noexcept {   // requires invertible()
        std::uint64_t n = norm(), inv = n;        // Newton: inverse of odd n mod 2^64
        for (int i = 0; i < 6; ++i) inv *= 2 - n * inv;
        const NosNum c = conj();
        return {c.x * inv, c.y * inv};
    }
};

inline constexpr NosNum kNu{0, 1};  // the NOS unit: not +, not -, not 0

}  // namespace nos
