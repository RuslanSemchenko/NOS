#include "nos/x.hpp"

#include <algorithm>

#include "nos/random.hpp"
#include "nos/sponge.hpp"

namespace nos::x {
namespace {

constexpr std::uint64_t kIvX = 0x4E4F53583031ull;  // "NOSX01"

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
constexpr std::size_t kRate = q::kRate;

Bytes derive(ByteView key, std::uint8_t label, std::size_t n) {
    q::Sponge sp(kDomKdf);
    sp.absorb_u64(kIvX);
    sp.absorb_u64(label);
    sp.absorb_lv(key);
    Bytes out(n);
    sp.squeeze(out);
    return out;
}
Key to_key(ByteView b) { Key k{}; std::copy_n(b.begin(), k.size(), k.begin()); return k; }

}  // namespace

LongKey random_long_key() { LongKey k{}; random_bytes(k); return k; }

// --- Keyed permutation ---------------------------------------------------------
KeyedPerm::KeyedPerm(const Key& k) noexcept {
    Bytes m = derive(k, 0x50, 8 * (8 + 6));
    std::size_t o = 0;
    auto next = [&] { const std::uint64_t v = load64(m.data() + o); o += 8; return v; };
    for (int i = 0; i < 4; ++i) {
        w_[i] = {next() | 1ull, next() & ~1ull};  // odd norm => invertible
        wi_[i] = w_[i].inverse();
    }
    for (int i = 0; i < 2; ++i) {
        p_[i] = {next() | 1ull, next(), next()};  // odd 1-part => invertible
        pi_[i] = p_[i].inverse();
    }
    wipe(m.data(), m.size());
}
KeyedPerm::~KeyedPerm() {
    wipe(w_.data(), sizeof w_); wipe(wi_.data(), sizeof wi_);
    wipe(p_.data(), sizeof p_); wipe(pi_.data(), sizeof pi_);
}

void KeyedPerm::layers(State& s) const noexcept {
    for (int i = 0; i < 4; ++i) {
        const NosNum z = NosNum{s[i], s[i + 4]} * w_[i];
        s[i] = z.x; s[i + 4] = z.y;
    }
    for (int i = 0; i < 2; ++i) {  // P-number lane triples (0,3,6) and (1,4,7)
        const NosP z = NosP{s[i], s[i + 3], s[i + 6]} * p_[i];
        s[i] = z.a; s[i + 3] = z.b; s[i + 6] = z.c;
    }
}
void KeyedPerm::inverse_layers(State& s) const noexcept {
    for (int i = 1; i >= 0; --i) {
        const NosP z = NosP{s[i], s[i + 3], s[i + 6]} * pi_[i];
        s[i] = z.a; s[i + 3] = z.b; s[i + 6] = z.c;
    }
    for (int i = 0; i < 4; ++i) {
        const NosNum z = NosNum{s[i], s[i + 4]} * wi_[i];
        s[i] = z.x; s[i + 4] = z.y;
    }
}
void KeyedPerm::permute(State& s) const noexcept {
    for (int r = 0; r < kRounds; ++r) {
        round_fn(s, detail::kRC[r] ^ 0x5858585858585858ull);
        layers(s);
    }
}

// --- Outer keyed AEAD ------------------------------------------------------------
namespace {
struct Outer {
    const KeyedPerm& p;
    const Key& k;
    void key_in(State& s) const { for (int i = 0; i < 4; ++i) s[4 + i] ^= load64(k.data() + 8 * i); }
    void pad_perm(State& s, std::size_t pos) const {
        xor_byte(s, pos, 0x01); xor_byte(s, kRate - 1, 0x80); p.permute(s);
    }
    State init(const q::Nonce& n, ByteView ad) const {
        State s{};
        for (int i = 0; i < 3; ++i) s[i] = load64(n.data() + 8 * i);
        s[3] = (kIvX << 16) | 0xCA;
        key_in(s); p.permute(s); key_in(s);
        std::size_t pos = 0;
        for (auto b : ad) { xor_byte(s, pos, b); if (++pos == kRate) { p.permute(s); pos = 0; } }
        pad_perm(s, pos);
        s[7] ^= 1;
        return s;
    }
    q::Tag fin(State& s) const {
        s[7] ^= 2;
        key_in(s); p.permute(s); key_in(s);
        q::Tag t{};
        for (std::size_t i = 0; i < q::kTagSize; ++i) {
            if (i == kRate) p.permute(s);
            t[i] = get_byte(s, i % kRate);
        }
        wipe(s.data(), sizeof s);
        return t;
    }
};

struct CascadeKeys {
    Key k1{}, k2{}, k3{};
    explicit CascadeKeys(const LongKey& lk) {
        Bytes m = derive(lk, 0xCC, 96);
        k1 = to_key({m.data(), 32}); k2 = to_key({m.data() + 32, 32}); k3 = to_key({m.data() + 64, 32});
        wipe(m.data(), m.size());
    }
    ~CascadeKeys() { wipe(k1.data(), 32); wipe(k2.data(), 32); wipe(k3.data(), 32); }
};
}  // namespace

Bytes seal_cascade(const LongKey& lk, ByteView ad, ByteView pt) {
    const CascadeKeys ks(lk);
    const Bytes inner = q::seal_auto(ks.k1, ad, pt);
    const KeyedPerm perm(ks.k3);
    const Outer o{perm, ks.k2};
    q::Nonce n{};
    random_bytes(n);
    State s = o.init(n, ad);
    Bytes out(n.begin(), n.end());
    out.resize(n.size() + inner.size() + q::kTagSize);
    std::size_t pos = 0;
    for (std::size_t i = 0; i < inner.size(); ++i) {
        const auto c = static_cast<std::uint8_t>(inner[i] ^ get_byte(s, pos));
        out[n.size() + i] = c;
        set_byte(s, pos, c);
        if (++pos == kRate) { perm.permute(s); pos = 0; }
    }
    o.pad_perm(s, pos);
    const q::Tag t = o.fin(s);
    std::copy(t.begin(), t.end(), out.end() - static_cast<std::ptrdiff_t>(q::kTagSize));
    return out;
}

std::optional<Bytes> open_cascade(const LongKey& lk, ByteView ad, ByteView wire) {
    if (wire.size() < q::kNonceSize + q::kTagSize) return std::nullopt;
    const CascadeKeys ks(lk);
    const KeyedPerm perm(ks.k3);
    const Outer o{perm, ks.k2};
    q::Nonce n{};
    std::copy_n(wire.begin(), q::kNonceSize, n.begin());
    const ByteView ct = wire.subspan(q::kNonceSize, wire.size() - q::kNonceSize - q::kTagSize);
    State s = o.init(n, ad);
    Bytes inner(ct.size());
    std::size_t pos = 0;
    for (std::size_t i = 0; i < ct.size(); ++i) {
        inner[i] = static_cast<std::uint8_t>(ct[i] ^ get_byte(s, pos));
        set_byte(s, pos, ct[i]);
        if (++pos == kRate) { perm.permute(s); pos = 0; }
    }
    o.pad_perm(s, pos);
    const q::Tag t = o.fin(s);
    if (!ct_equal(t, wire.subspan(wire.size() - q::kTagSize))) {
        wipe(inner.data(), inner.size());
        return std::nullopt;
    }
    auto pt = q::open_auto(ks.k1, ad, inner);
    wipe(inner.data(), inner.size());
    return pt;
}

// --- Q-ratchet -------------------------------------------------------------------
QRatchet::QRatchet(const Key& root) {
    Bytes m = derive(root, 0xA0, 32);
    ck_ = to_key(m);
    wipe(m.data(), m.size());
}
QRatchet::~QRatchet() { wipe(ck_.data(), ck_.size()); }

namespace {
Bytes bound_ad(std::uint64_t n, ByteView ad) {
    Bytes b(8);
    store64(b.data(), n);
    b.insert(b.end(), ad.begin(), ad.end());
    return b;
}
}  // namespace

Bytes QRatchet::seal(ByteView ad, ByteView pt) {
    Bytes mk = derive(ck_, 0xA1, 32), next = derive(ck_, 0xA2, 32);
    Key k = to_key(mk);
    Bytes out = q::seal_auto(k, bound_ad(n_, ad), pt);
    ck_ = to_key(next);
    ++n_;
    wipe(mk.data(), mk.size()); wipe(next.data(), next.size()); wipe(k.data(), k.size());
    return out;
}

std::optional<Bytes> QRatchet::open(ByteView ad, ByteView wire) {
    Bytes mk = derive(ck_, 0xA1, 32);
    Key k = to_key(mk);
    wipe(mk.data(), mk.size());
    auto pt = q::open_auto(k, bound_ad(n_, ad), wire);
    wipe(k.data(), k.size());
    if (pt) {
        Bytes next = derive(ck_, 0xA2, 32);
        ck_ = to_key(next);
        wipe(next.data(), next.size());
        ++n_;
    }
    return pt;
}

}  // namespace nos::x
