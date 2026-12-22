#pragma once
// NOS-512Q: quantum-margin profile.
//  * NOS-PQ permutation = NOS-P round + NOS-number layer (x + y*nu lane pairs).
//  * Sponge rate 16 bytes / capacity 384 bits (generic security 192 bits).
//  * Hash 384-bit, MAC 256-bit tag, AEAD v4: 256-bit key, 192-bit nonce, 256-bit tag.
// Separate IVs: outputs never coincide with the classic NOS-512 profile.
#include <functional>

#include "nos/nos.hpp"
#include "nos/nosnum.hpp"
#include "nos/util.hpp"

namespace nos::q {

inline constexpr std::size_t kRate = 16, kHashSize = 48, kTagSize = 32, kNonceSize = 24;
using Digest = std::array<std::uint8_t, kHashSize>;
using Tag = std::array<std::uint8_t, kTagSize>;
using Nonce = std::array<std::uint8_t, kNonceSize>;

void nos_layer(State& s) noexcept;          // NOS-number mixing of lane pairs (i, i+4)
void nos_layer_inverse(State& s) noexcept;
void permute(State& s, int rounds = kRounds) noexcept;

class Sponge {
public:
    explicit Sponge(std::uint8_t domain) noexcept;
    Sponge(const Sponge&) = default;
    Sponge& operator=(const Sponge&) = default;
    ~Sponge() { wipe(s_.data(), sizeof s_); }
    void absorb(ByteView in);
    void absorb_u64(std::uint64_t v);
    void absorb_lv(ByteView in);
    void squeeze(MutBytes out);
private:
    State s_{};
    std::size_t pos_ = 0;
    bool squeezing_ = false;
};

Digest hash(ByteView data);
Bytes xof(ByteView data, std::size_t out_len);
Tag mac(const Key& key, ByteView msg);
bool mac_verify(const Key& key, ByteView msg, ByteView tag);

// AEAD v4. Returns ciphertext || tag(32). Random 192-bit nonces are safe to use.
Bytes seal(const Key&, const Nonce&, ByteView ad, ByteView plaintext);
std::optional<Bytes> open(const Key&, const Nonce&, ByteView ad, ByteView ct_and_tag);
Bytes seal_auto(const Key&, ByteView ad, ByteView plaintext);          // nonce || ct || tag
std::optional<Bytes> open_auto(const Key&, ByteView ad, ByteView wire);

}  // namespace nos::q
