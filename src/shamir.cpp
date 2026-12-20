#include "nos/shamir.hpp"

#include <stdexcept>

#include "nos/hash.hpp"

namespace nos {
namespace {

constexpr std::size_t kCheck = 16;

std::uint8_t gmul(std::uint8_t a, std::uint8_t b) {            // GF(2^8), poly 0x11B, branch-free
    std::uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        p ^= static_cast<std::uint8_t>(-(b & 1) & a);
        const std::uint8_t hi = static_cast<std::uint8_t>(-((a >> 7) & 1));
        a = static_cast<std::uint8_t>((a << 1) ^ (hi & 0x1B));
        b >>= 1;
    }
    return p;
}
std::uint8_t ginv(std::uint8_t a) {                            // a^254
    std::uint8_t r = 1, base = a;
    for (unsigned e = 254; e; e >>= 1) {
        if (e & 1) r = gmul(r, base);
        base = gmul(base, base);
    }
    return r;
}

}  // namespace

std::vector<Share> shamir_split(ByteView secret, unsigned k, unsigned n, Drbg& rng) {
    if (k < 2 || k > n || n > 255) throw std::invalid_argument("nos::shamir_split: need 2<=k<=n<=255");
    Bytes payload(secret.begin(), secret.end());
    const Digest chk = hash(secret);
    payload.insert(payload.end(), chk.begin(), chk.begin() + kCheck);

    std::vector<Share> shares(n);
    for (unsigned i = 0; i < n; ++i) { shares[i].x = static_cast<std::uint8_t>(i + 1); shares[i].y.resize(payload.size()); }

    Bytes coef(k - 1);
    for (std::size_t b = 0; b < payload.size(); ++b) {
        rng.generate(coef);
        for (unsigned i = 0; i < n; ++i) {                     // Horner evaluation at x
            const std::uint8_t x = shares[i].x;
            std::uint8_t acc = 0;
            for (unsigned c = k - 1; c-- > 0;) acc = static_cast<std::uint8_t>(gmul(acc, x) ^ coef[c]);
            shares[i].y[b] = static_cast<std::uint8_t>(gmul(acc, x) ^ payload[b]);
        }
    }
    wipe(coef.data(), coef.size());
    wipe(payload.data(), payload.size());
    return shares;
}

std::optional<Bytes> shamir_combine(std::span<const Share> shares) {
    if (shares.size() < 2) return std::nullopt;
    const std::size_t len = shares[0].y.size();
    if (len < kCheck) return std::nullopt;
    for (std::size_t i = 0; i < shares.size(); ++i) {
        if (shares[i].x == 0 || shares[i].y.size() != len) return std::nullopt;
        for (std::size_t j = 0; j < i; ++j) if (shares[j].x == shares[i].x) return std::nullopt;
    }
    Bytes payload(len, 0);
    for (std::size_t i = 0; i < shares.size(); ++i) {          // Lagrange interpolation at 0
        std::uint8_t num = 1, den = 1;
        for (std::size_t j = 0; j < shares.size(); ++j) {
            if (j == i) continue;
            num = gmul(num, shares[j].x);
            den = gmul(den, static_cast<std::uint8_t>(shares[i].x ^ shares[j].x));
        }
        const std::uint8_t li = gmul(num, ginv(den));
        for (std::size_t b = 0; b < len; ++b) payload[b] ^= gmul(shares[i].y[b], li);
    }
    const ByteView secret(payload.data(), len - kCheck);
    const Digest chk = hash(secret);
    if (!ct_equal(ByteView(chk.data(), kCheck), ByteView(payload.data() + len - kCheck, kCheck))) {
        wipe(payload.data(), payload.size());
        return std::nullopt;
    }
    payload.resize(len - kCheck);
    return payload;
}

}  // namespace nos
