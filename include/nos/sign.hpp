#pragma once
// NOS-Sig: post-quantum, hash-based, stateful signatures (Winternitz one-time keys
// under a Merkle tree, built only on NOS-Hash). Security rests on the hash alone.
// STATE WARNING: never reuse or roll back signer state; an index must never sign twice.
#include <cstdint>
#include <functional>
#include <optional>

#include "nos/util.hpp"

namespace nos::sig {

constexpr std::size_t kStateSize = 58;                           // v2: 42 bytes + 16B checksum
constexpr std::size_t kPublicKeySize = 65;                       // height || root || pub_seed
constexpr std::size_t signature_size(unsigned height) { return 4 + 32 + 67 * 32 + 32 * height; }

class Signer {
public:
    static Signer generate(unsigned height = 10);                       // 2^height signatures
    static Signer from_seed(ByteView seed32, unsigned height);          // deterministic
    static std::optional<Signer> import_state(ByteView state);
    Signer(Signer&&) noexcept = default;
    Signer& operator=(Signer&&) noexcept = default;
    Signer(const Signer&) = delete;
    Signer& operator=(const Signer&) = delete;
    ~Signer();

    Bytes sign(ByteView msg);               // throws std::runtime_error when exhausted
    // Crash-safe signing: the advanced state is handed to `persist` FIRST; the signature
    // is produced only if persist returns true. On failure the index stays burned
    // (never reused) and std::runtime_error is thrown.
    Bytes sign_persisted(ByteView msg, const std::function<bool(ByteView state)>& persist);
    Bytes public_key() const;
    Bytes export_state() const;             // kStateSize bytes; SECRET; persist BEFORE using a signature
    std::uint64_t remaining() const;
    unsigned height() const { return height_; }
private:
    Signer() = default;
    void build();
    std::array<std::uint8_t, 32> sk_seed_{}, pub_seed_{}, sk_prf_{};
    unsigned height_ = 0;
    std::uint64_t idx_ = 0;
    std::vector<std::vector<std::array<std::uint8_t, 32>>> tree_;
};

bool verify(ByteView public_key, ByteView msg, ByteView signature);

}  // namespace nos::sig
