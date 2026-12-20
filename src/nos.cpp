#include "nos/nos.hpp"

#include <algorithm>

#include "nos/random.hpp"
#include "nos/util.hpp"

namespace nos {
namespace {

constexpr std::size_t kRate = 32;  // lanes 0..3 rate, 4..7 capacity
// Protocol version packed into IV (bumped with AEAD/permutation hardening).
constexpr std::uint64_t kIV = 0x534F4E2D4E4F5333ull;  // "SON-NOS3"

std::uint8_t get_byte(const State& s, std::size_t j) {
    return static_cast<std::uint8_t>(s[j >> 3] >> (8 * (j & 7)));
}
void xor_byte(State& s, std::size_t j, std::uint8_t b) {
    s[j >> 3] ^= std::uint64_t(b) << (8 * (j & 7));
}
void set_byte(State& s, std::size_t j, std::uint8_t b) {
    const unsigned sh = 8 * (j & 7);
    s[j >> 3] = (s[j >> 3] & ~(std::uint64_t(0xFF) << sh)) | (std::uint64_t(b) << sh);
}

State init(const Key& k, const Nonce& n) {
    State s{};
    s[0] = load64(n.data());
    s[1] = load64(n.data() + 8);
    s[2] = kIV;
    // Bind key size, tag size, rounds, rate into the initial capacity-adjacent lane.
    s[3] = (kKeySize * 8) | (std::uint64_t(kTagSize * 8) << 16) | (std::uint64_t(kRounds) << 32) |
           (std::uint64_t(kRate) << 40);
    for (int i = 0; i < 4; ++i) s[4 + i] = load64(k.data() + 8 * i);
    permute(s);
    // Second mix: XOR key again into capacity (stronger key commitment / init diffusion).
    for (int i = 0; i < 4; ++i) s[4 + i] ^= load64(k.data() + 8 * i);
    permute(s);
    return s;
}

void absorb_ad(State& s, std::span<const std::uint8_t> ad) {
    std::size_t off = 0;
    while (ad.size() - off >= kRate) {
        for (std::size_t j = 0; j < kRate; ++j) xor_byte(s, j, ad[off + j]);
        permute(s);
        off += kRate;
    }
    const std::size_t rem = ad.size() - off;
    for (std::size_t j = 0; j < rem; ++j) xor_byte(s, j, ad[off + j]);
    xor_byte(s, rem, 0x01);
    s[7] ^= 1;  // domain: associated data
    permute(s);
}

template <bool Encrypt>
void crypt(State& s, const std::uint8_t* in, std::uint8_t* out, std::size_t n) {
    std::size_t off = 0;
    auto lane_bytes = [&](std::size_t count) {
        for (std::size_t j = 0; j < count; ++j) {
            const std::uint8_t i = in[off + j];
            const std::uint8_t o = i ^ get_byte(s, j);
            out[off + j] = o;
            set_byte(s, j, Encrypt ? o : i);  // state always absorbs ciphertext
        }
    };
    while (n - off >= kRate) {
        lane_bytes(kRate);
        permute(s);
        off += kRate;
    }
    const std::size_t rem = n - off;
    lane_bytes(rem);
    xor_byte(s, rem, 0x01);
    s[7] ^= 2;  // domain: message
}

std::array<std::uint8_t, kTagSize> finalize(State& s, const Key& k) {
    s[7] ^= 4;  // domain: finalization
    std::uint64_t kl[4];
    for (int i = 0; i < 4; ++i) {
        kl[i] = load64(k.data() + 8 * i);
        s[4 + i] ^= kl[i];
    }
    permute(s);
    // Second key reinjection (Ascon-style): improves key-commitment.
    for (int i = 0; i < 4; ++i) s[4 + i] ^= kl[i];
    std::array<std::uint8_t, kTagSize> tag{};
    store64(tag.data(), s[0]);
    store64(tag.data() + 8, s[1]);
    wipe(kl, sizeof kl);
    return tag;
}

}  // namespace

std::vector<std::uint8_t> seal(const Key& key, const Nonce& nonce,
                               std::span<const std::uint8_t> ad,
                               std::span<const std::uint8_t> pt) {
    State s = init(key, nonce);
    absorb_ad(s, ad);
    std::vector<std::uint8_t> out(pt.size() + kTagSize);
    crypt<true>(s, pt.data(), out.data(), pt.size());
    const auto tag = finalize(s, key);
    std::copy(tag.begin(), tag.end(), out.begin() + static_cast<std::ptrdiff_t>(pt.size()));
    wipe(s.data(), sizeof s);
    return out;
}

std::optional<std::vector<std::uint8_t>> open(const Key& key, const Nonce& nonce,
                                              std::span<const std::uint8_t> ad,
                                              std::span<const std::uint8_t> ct) {
    if (ct.size() < kTagSize) return std::nullopt;
    const std::size_t n = ct.size() - kTagSize;
    State s = init(key, nonce);
    absorb_ad(s, ad);
    std::vector<std::uint8_t> out(n);
    crypt<false>(s, ct.data(), out.data(), n);
    const auto tag = finalize(s, key);
    wipe(s.data(), sizeof s);
    const bool ok = ct_equal(tag, ct.subspan(n));
    if (!ok) {
        wipe(out.data(), out.size());
        return std::nullopt;
    }
    return out;
}

Key random_key() {
    Key k{};
    random_bytes(k);
    return k;
}

Nonce random_nonce() {
    Nonce n{};
    random_bytes(n);
    return n;
}

std::vector<std::uint8_t> seal_auto(const Key& key, std::span<const std::uint8_t> ad,
                                    std::span<const std::uint8_t> pt) {
    const Nonce nonce = random_nonce();
    auto body = seal(key, nonce, ad, pt);
    std::vector<std::uint8_t> out;
    out.reserve(kNonceSize + body.size());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::optional<std::vector<std::uint8_t>> open_auto(const Key& key, std::span<const std::uint8_t> ad,
                                                  std::span<const std::uint8_t> blob) {
    if (blob.size() < kNonceSize + kTagSize) return std::nullopt;
    Nonce nonce{};
    std::copy_n(blob.begin(), kNonceSize, nonce.begin());
    return open(key, nonce, ad, blob.subspan(kNonceSize));
}

}  // namespace nos
