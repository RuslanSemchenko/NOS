#pragma once
// Generic sponge over NOS-P (rate 32 bytes, capacity 32 bytes, pad10*1).
// Every NOS primitive uses its own domain byte, so outputs never collide across uses.
#include "nos/permutation.hpp"
#include "nos/util.hpp"

namespace nos {

enum Domain : std::uint8_t {
    kDomHash = 1, kDomXof = 2, kDomMac = 3, kDomKdf = 4, kDomDrbg = 5, kDomPw = 6,
    kDomSivTag = 7, kDomSivKs = 8, kDomSigChain = 9, kDomSigPk = 10, kDomSigNode = 11,
    kDomSigMsg = 12, kDomSigPrf = 13, kDomMacKey = 14
};

class Sponge {
public:
    static constexpr std::size_t kRate = 32;
    explicit Sponge(std::uint8_t domain) noexcept;
    Sponge(const Sponge&) = default;
    Sponge& operator=(const Sponge&) = default;
    ~Sponge() { wipe(s_.data(), sizeof s_); }

    void absorb(ByteView in);
    void absorb_u32(std::uint32_t v);
    void absorb_lv(ByteView in);       // 8-byte length prefix + data (unambiguous framing)
    void finalize();                   // pad10*1, switch to squeezing
    void squeeze(MutBytes out);        // finalizes implicitly
    void ratchet();                    // erase rate part + permute (forward secrecy)
    void restart() noexcept;           // back to absorbing, state retained
private:
    State s_{};
    std::size_t pos_ = 0;
    bool squeezing_ = false;
};

}  // namespace nos
