#include "nos/sponge.hpp"

namespace nos {
namespace {
inline std::uint8_t get_byte(const State& s, std::size_t j) {
    return static_cast<std::uint8_t>(s[j >> 3] >> (8 * (j & 7)));
}
inline void xor_byte(State& s, std::size_t j, std::uint8_t b) {
    s[j >> 3] ^= std::uint64_t(b) << (8 * (j & 7));
}
}  // namespace

// The domain IV must sit in the capacity (lanes 4..7): rate lanes are attacker-controlled.
Sponge::Sponge(std::uint8_t domain) noexcept { s_[7] = (std::uint64_t{0x4E4F5350} << 32) | domain; }

void Sponge::absorb(ByteView in) {
    if (squeezing_) restart();
    for (auto b : in) {
        xor_byte(s_, pos_, b);
        if (++pos_ == kRate) { permute(s_); pos_ = 0; }
    }
}
void Sponge::absorb_u32(std::uint32_t v) {
    std::uint8_t b[4]; store32(b, v); absorb(b);
}
void Sponge::absorb_lv(ByteView in) {
    std::uint8_t b[8]; store64(b, in.size()); absorb(b); absorb(in);
}
void Sponge::finalize() {
    if (squeezing_) return;
    xor_byte(s_, pos_, 0x01);
    xor_byte(s_, kRate - 1, 0x80);
    permute(s_);
    pos_ = 0;
    squeezing_ = true;
}
void Sponge::squeeze(MutBytes out) {
    if (!squeezing_) finalize();
    for (auto& o : out) {
        if (pos_ == kRate) { permute(s_); pos_ = 0; }
        o = get_byte(s_, pos_++);
    }
}
void Sponge::ratchet() {
    if (!squeezing_) finalize();
    for (int i = 0; i < 4; ++i) s_[i] = 0;
    permute(s_);
    pos_ = 0;
}
void Sponge::restart() noexcept { squeezing_ = false; pos_ = 0; }

}  // namespace nos
