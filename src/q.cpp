#include "nos/q.hpp"

#include <algorithm>

#include "nos/random.hpp"
#include "nos/sponge.hpp"

namespace nos::q {
namespace {

constexpr std::array<NosNum, 4> make_w() {
    std::array<NosNum, 4> w{};
    std::uint64_t x = 0x4E4F532D4E554D31ull;  // "NOS-NUM1"
    for (auto& v : w) {
        v.x = detail::mix64(x) | 1ull;           // odd real part
        v.y = detail::mix64(x) & ~1ull;          // even nu part => odd norm => invertible //-V537
    }
    return w;
}
constexpr auto kW = make_w();
constexpr std::array<NosNum, 4> make_winv() {
    std::array<NosNum, 4> w{};
    for (int i = 0; i < 4; ++i) w[i] = kW[i].inverse();
    return w;
}
constexpr auto kWInv = make_winv();
static_assert((kW[0] * kWInv[0]) == NosNum{1, 0});

constexpr std::uint64_t kIvQ = 0x4E4F53513034ull;  // "NOSQ04"

inline std::uint8_t get_byte(const State& s, std::size_t j) {
    return static_cast<std::uint8_t>(s[j >> 3] >> (8 * (j & 7)));
}
inline void xor_byte(State& s, std::size_t j, std::uint8_t b) {
    s[j >> 3] ^= std::uint64_t(b) << (8 * (j & 7));
}
inline void set_byte(State& s, std::size_t j, std::uint8_t b) {
    const unsigned sh = 8 * (j & 7);
    s[j >> 3] = (s[j >> 3] & ~(std::uint64_t{0xFF} << sh)) | (std::uint64_t(b) << sh);
}
inline void pad(State& s, std::size_t pos) {
    xor_byte(s, pos, 0x01);
    xor_byte(s, kRate - 1, 0x80);
}

}  // namespace

void nos_layer(State& s) noexcept {
    for (int i = 0; i < 4; ++i) {
        const NosNum z = NosNum{s[i], s[i + 4]} * kW[i];
        s[i] = z.x;
        s[i + 4] = z.y;
    }
}

void nos_layer_inverse(State& s) noexcept {
    for (int i = 0; i < 4; ++i) {
        const NosNum z = NosNum{s[i], s[i + 4]} * kWInv[i];
        s[i] = z.x;
        s[i + 4] = z.y;
    }
}

void permute(State& s, int rounds) noexcept {
    for (int r = 0; r < rounds; ++r) {
        round_fn(s, detail::kRC[r % kRounds] ^ 0x5151515151515151ull);
        nos_layer(s);
    }
}

// --- Sponge ------------------------------------------------------------------
Sponge::Sponge(std::uint8_t domain) noexcept { s_[7] = (kIvQ << 16) | domain; }

void Sponge::absorb(ByteView in) {
    if (squeezing_) { squeezing_ = false; pos_ = 0; }
    for (auto b : in) {
        xor_byte(s_, pos_, b);
        if (++pos_ == kRate) { permute(s_); pos_ = 0; }
    }
}
void Sponge::absorb_u64(std::uint64_t v) { std::uint8_t b[8]; store64(b, v); absorb(b); }
void Sponge::absorb_lv(ByteView in) { absorb_u64(in.size()); absorb(in); }
void Sponge::squeeze(MutBytes out) {
    if (!squeezing_) { pad(s_, pos_); permute(s_); pos_ = 0; squeezing_ = true; }
    for (auto& o : out) {
        if (pos_ == kRate) { permute(s_); pos_ = 0; }
        o = get_byte(s_, pos_++);
    }
}

// --- Hash / XOF / MAC ----------------------------------------------------------
Digest hash(ByteView data) {
    Sponge sp(kDomHash); sp.absorb(data);
    Digest d{}; sp.squeeze(d); return d;
}
Bytes xof(ByteView data, std::size_t out_len) {
    Sponge sp(kDomXof); sp.absorb(data);
    Bytes o(out_len); sp.squeeze(o); return o;
}
Tag mac(const Key& key, ByteView msg) {
    Sponge sp(kDomMac); sp.absorb(key); sp.absorb_lv(msg); sp.absorb(key);
    Tag t{}; sp.squeeze(t); return t;
}
bool mac_verify(const Key& key, ByteView msg, ByteView tag) {
    const Tag t = mac(key, msg);
    return ct_equal(t, tag);
}

// --- AEAD v4 (overwrite duplex) ------------------------------------------------
namespace {
void key_into_capacity(State& s, const Key& k) {
    for (int i = 0; i < 4; ++i) s[4 + i] ^= load64(k.data() + 8 * i);
}
State aead_init(const Key& k, const Nonce& n, ByteView ad) {
    State s{};
    for (int i = 0; i < 3; ++i) s[i] = load64(n.data() + 8 * i);
    s[3] = (kIvQ << 16) | 0xAE;
    key_into_capacity(s, k);
    permute(s);
    key_into_capacity(s, k);
    std::size_t pos = 0;
    for (auto b : ad) {
        xor_byte(s, pos, b);
        if (++pos == kRate) { permute(s); pos = 0; }
    }
    pad(s, pos); permute(s);
    s[7] ^= 1;  // AD -> message domain switch
    return s;
}
Tag aead_final(State& s, const Key& k) {
    s[7] ^= 2;
    key_into_capacity(s, k);
    permute(s);
    key_into_capacity(s, k);
    Tag t{};
    for (std::size_t i = 0; i < kTagSize; ++i) {
        if (i == kRate) permute(s);
        t[i] = get_byte(s, i % kRate);
    }
    wipe(s.data(), sizeof s);
    return t;
}
}  // namespace

Bytes seal(const Key& k, const Nonce& n, ByteView ad, ByteView pt) {
    State s = aead_init(k, n, ad);
    Bytes out(pt.size() + kTagSize);
    std::size_t pos = 0;
    for (std::size_t i = 0; i < pt.size(); ++i) {
        const std::uint8_t c = static_cast<std::uint8_t>(pt[i] ^ get_byte(s, pos));
        out[i] = c;
        set_byte(s, pos, c);
        if (++pos == kRate) { permute(s); pos = 0; }
    }
    pad(s, pos); permute(s);
    const Tag t = aead_final(s, k);
    std::copy(t.begin(), t.end(), out.begin() + static_cast<std::ptrdiff_t>(pt.size()));
    return out;
}

std::optional<Bytes> open(const Key& k, const Nonce& n, ByteView ad, ByteView ct) {
    if (ct.size() < kTagSize) return std::nullopt;
    const std::size_t m = ct.size() - kTagSize;
    State s = aead_init(k, n, ad);
    Bytes pt(m);
    std::size_t pos = 0;
    for (std::size_t i = 0; i < m; ++i) {
        pt[i] = static_cast<std::uint8_t>(ct[i] ^ get_byte(s, pos));
        set_byte(s, pos, ct[i]);
        if (++pos == kRate) { permute(s); pos = 0; }
    }
    pad(s, pos); permute(s);
    const Tag t = aead_final(s, k);
    if (!ct_equal(t, ct.subspan(m))) {
        wipe(pt.data(), pt.size());
        return std::nullopt;
    }
    return pt;
}

Bytes seal_auto(const Key& k, ByteView ad, ByteView pt) {
    Nonce n{};
    random_bytes(n);
    Bytes body = seal(k, n, ad, pt);
    Bytes out(n.begin(), n.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::optional<Bytes> open_auto(const Key& k, ByteView ad, ByteView wire) {
    if (wire.size() < kNonceSize + kTagSize) return std::nullopt;
    Nonce n{};
    std::copy_n(wire.begin(), kNonceSize, n.begin());
    return open(k, n, ad, wire.subspan(kNonceSize));
}

}  // namespace nos::q
