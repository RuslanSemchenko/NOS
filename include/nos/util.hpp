#pragma once
// Common helpers: byte views, secure wipe, constant-time compare, encodings.
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nos {

using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;
using MutBytes = std::span<std::uint8_t>;

inline std::uint64_t load64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline void store64(std::uint8_t* p, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}
inline std::uint32_t load32(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) |
           (std::uint32_t(p[3]) << 24);
}
inline void store32(std::uint8_t* p, std::uint32_t v) noexcept {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}

// Zeroization the optimizer cannot remove.
inline void wipe(void* p, std::size_t n) noexcept {
    volatile std::uint8_t* v = static_cast<volatile std::uint8_t*>(p);
    while (n--) *v++ = 0;
}

// Constant-time (for equal sizes) comparison.
inline bool ct_equal(ByteView a, ByteView b) noexcept {
    if (a.size() != b.size()) return false;
    std::uint8_t d = 0;
    for (std::size_t i = 0; i < a.size(); ++i) d |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    return d == 0;
}

inline ByteView as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

// Heap buffer that is zeroed on destruction. Move-only.
class SecureBytes {
public:
    SecureBytes() = default;
    explicit SecureBytes(std::size_t n) : v_(n) {}
    SecureBytes(const SecureBytes&) = delete;
    SecureBytes& operator=(const SecureBytes&) = delete;
    SecureBytes(SecureBytes&& o) noexcept : v_(std::move(o.v_)) { o.v_.clear(); }
    SecureBytes& operator=(SecureBytes&& o) noexcept {
        if (this != &o) { clear(); v_ = std::move(o.v_); o.v_.clear(); }
        return *this;
    }
    ~SecureBytes() { clear(); }
    std::uint8_t* data() noexcept { return v_.data(); }
    const std::uint8_t* data() const noexcept { return v_.data(); }
    std::size_t size() const noexcept { return v_.size(); }
    std::uint8_t& operator[](std::size_t i) noexcept { return v_[i]; }
    MutBytes span() noexcept { return {v_.data(), v_.size()}; }
    ByteView view() const noexcept { return {v_.data(), v_.size()}; }
    void clear() noexcept { wipe(v_.data(), v_.size()); }
private:
    Bytes v_;
};

std::string to_hex(ByteView);
std::optional<Bytes> from_hex(std::string_view);        // accepts upper/lower case
std::string to_base64(ByteView);                         // RFC 4648, padded
std::optional<Bytes> from_base64(std::string_view);      // strict, canonical only

}  // namespace nos
