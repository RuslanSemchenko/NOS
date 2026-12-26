#include "nos/sign.hpp"

#include <algorithm>
#include <stdexcept>

#include "nos/hash.hpp"
#include "nos/random.hpp"
#include "nos/sponge.hpp"

namespace nos::sig {
namespace {

using H = std::array<std::uint8_t, 32>;
constexpr int kLen = 67;     // 64 message digits + 3 checksum digits, base 16
constexpr unsigned kMaxHeight = 16;

H take(Sponge& sp) { H o{}; sp.squeeze(o); return o; }

H chain_step(const H& pub_seed, std::uint32_t leaf, std::uint32_t chain, std::uint32_t step, const H& x) {
    Sponge sp(kDomSigChain);
    sp.absorb(pub_seed); sp.absorb_u32(leaf); sp.absorb_u32(chain); sp.absorb_u32(step); sp.absorb(x);
    return take(sp);
}
H chain_run(const H& pub_seed, std::uint32_t leaf, std::uint32_t chain, H x, unsigned start, unsigned steps) {
    for (unsigned s = start; s < start + steps; ++s) x = chain_step(pub_seed, leaf, chain, s, x);
    return x;
}
H wots_sk(const H& sk_seed, std::uint32_t leaf, std::uint32_t chain) {
    Sponge sp(kDomSigPrf);
    sp.absorb_u32(0); sp.absorb(sk_seed); sp.absorb_u32(leaf); sp.absorb_u32(chain);
    return take(sp);
}
H leaf_hash(const H& pub_seed, std::uint32_t leaf, const std::array<H, kLen>& pk) {
    Sponge sp(kDomSigPk);
    sp.absorb(pub_seed); sp.absorb_u32(leaf);
    for (const auto& h : pk) sp.absorb(h);
    return take(sp);
}
H node_hash(const H& pub_seed, std::uint32_t level, std::uint32_t index, const H& l, const H& r) {
    Sponge sp(kDomSigNode);
    sp.absorb(pub_seed); sp.absorb_u32(level); sp.absorb_u32(index); sp.absorb(l); sp.absorb(r);
    return take(sp);
}
H msg_digest(const H& r, const H& root, std::uint32_t idx, ByteView msg) {
    Sponge sp(kDomSigMsg);
    sp.absorb(r); sp.absorb(root); sp.absorb_u32(idx); sp.absorb(msg);
    return take(sp);
}
std::array<std::uint8_t, kLen> digits(const H& md) {
    std::array<std::uint8_t, kLen> d{};
    unsigned csum = 0;
    for (std::size_t i = 0; i < 32; ++i) { d[2 * i] = md[i] & 15; d[2 * i + 1] = md[i] >> 4; }
    for (std::size_t i = 0; i < 64; ++i) csum += 15u - d[i];
    d[64] = (csum >> 8) & 15; d[65] = (csum >> 4) & 15; d[66] = csum & 15;
    return d;
}
H leaf_from_seed(const H& sk_seed, const H& pub_seed, std::uint32_t leaf) {
    std::array<H, kLen> pk;
    for (int c = 0; c < kLen; ++c) pk[c] = chain_run(pub_seed, leaf, c, wots_sk(sk_seed, leaf, c), 0, 15);
    return leaf_hash(pub_seed, leaf, pk);
}
H derive32(const H& seed, const char* label) {
    const Bytes b = kdf(seed, label, 32);
    H o{}; std::copy(b.begin(), b.end(), o.begin());
    return o;
}

}  // namespace

Signer::~Signer() {
    wipe(sk_seed_.data(), 32); wipe(sk_prf_.data(), 32);
}

void Signer::build() {
    pub_seed_ = derive32(sk_seed_, "nos-sig pub_seed");
    sk_prf_ = derive32(sk_seed_, "nos-sig prf");
    tree_.assign(height_ + 1, {});
    const std::uint32_t leaves = 1u << height_;
    tree_[0].resize(leaves);
    for (std::uint32_t i = 0; i < leaves; ++i) tree_[0][i] = leaf_from_seed(sk_seed_, pub_seed_, i);
    for (unsigned l = 1; l <= height_; ++l) {
        tree_[l].resize(leaves >> l);
        for (std::uint32_t i = 0; i < (leaves >> l); ++i)
            tree_[l][i] = node_hash(pub_seed_, l, i, tree_[l - 1][2 * i], tree_[l - 1][2 * i + 1]);
    }
}

Signer Signer::from_seed(ByteView seed, unsigned height) {
    if (seed.size() != 32 || height < 1 || height > kMaxHeight)
        throw std::invalid_argument("nos::sig: need 32-byte seed and height 1..16");
    Signer s;
    s.height_ = height;
    std::copy(seed.begin(), seed.end(), s.sk_seed_.begin());
    s.build();
    return s;
}

Signer Signer::generate(unsigned height) {
    std::array<std::uint8_t, 32> seed{};
    random_bytes(seed);
    Signer s = from_seed(seed, height);
    wipe(seed.data(), seed.size());
    return s;
}

Bytes Signer::public_key() const {
    Bytes pk(kPublicKeySize);
    pk[0] = static_cast<std::uint8_t>(height_);
    std::copy(tree_[height_][0].begin(), tree_[height_][0].end(), pk.begin() + 1);
    std::copy(pub_seed_.begin(), pub_seed_.end(), pk.begin() + 33);
    return pk;
}

std::uint64_t Signer::remaining() const { return (std::uint64_t{1} << height_) - idx_; }

Bytes Signer::export_state() const {
    Bytes st(kStateSize);
    st[0] = 2;
    st[1] = static_cast<std::uint8_t>(height_);
    store64(st.data() + 2, idx_);
    std::copy(sk_seed_.begin(), sk_seed_.end(), st.begin() + 10);
    const Digest sum = hash(ByteView(st.data(), 42));   // detects corruption, not tampering
    std::copy_n(sum.begin(), 16, st.begin() + 42);
    return st;
}

std::optional<Signer> Signer::import_state(ByteView st) {
    if (st.size() != kStateSize || st[0] != 2 || st[1] < 1 || st[1] > kMaxHeight) return std::nullopt;
    const Digest sum = hash(st.first(42));
    if (!ct_equal(ByteView(sum.data(), 16), st.subspan(42))) return std::nullopt;
    const std::uint64_t idx = load64(st.data() + 2);
    if (idx > (std::uint64_t{1} << st[1])) return std::nullopt;
    Signer s = from_seed(st.subspan(10, 32), st[1]);
    s.idx_ = idx;
    return s;
}

Bytes Signer::sign_persisted(ByteView msg, const std::function<bool(ByteView)>& persist) {
    if (idx_ >= (std::uint64_t{1} << height_)) throw std::runtime_error("nos::sig: signer exhausted");
    ++idx_;                                    // burn the index before anything else
    Bytes st = export_state();
    const bool ok = persist(st);
    wipe(st.data(), st.size());
    if (!ok) throw std::runtime_error("nos::sig: state persist failed (index burned)");
    --idx_;                                    // sign() re-advances to the persisted value
    return sign(msg);
}

Bytes Signer::sign(ByteView msg) {
    if (idx_ >= (std::uint64_t{1} << height_)) throw std::runtime_error("nos::sig: signer exhausted");
    const std::uint32_t idx = static_cast<std::uint32_t>(idx_++);
    const H& root = tree_[height_][0];

    Sponge rs(kDomSigPrf);
    rs.absorb_u32(1); rs.absorb(sk_prf_); rs.absorb_u32(idx); rs.absorb(msg);
    const H r = take(rs);
    const auto d = digits(msg_digest(r, root, idx, msg));

    Bytes sig;
    sig.reserve(signature_size(height_));
    sig.resize(4); store32(sig.data(), idx);
    sig.insert(sig.end(), r.begin(), r.end());
    for (int c = 0; c < kLen; ++c) {
        const H x = chain_run(pub_seed_, idx, c, wots_sk(sk_seed_, idx, c), 0, d[c]);
        sig.insert(sig.end(), x.begin(), x.end());
    }
    std::uint32_t node = idx;
    for (unsigned l = 0; l < height_; ++l, node >>= 1) {
        const H& sib = tree_[l][node ^ 1];
        sig.insert(sig.end(), sib.begin(), sib.end());
    }
    return sig;
}

bool verify(ByteView pk, ByteView msg, ByteView sig) {
    if (pk.size() != kPublicKeySize) return false;
    const unsigned height = pk[0];
    if (height < 1 || height > kMaxHeight || sig.size() != signature_size(height)) return false;
    H root, pub_seed, r;
    std::copy_n(pk.begin() + 1, 32, root.begin());
    std::copy_n(pk.begin() + 33, 32, pub_seed.begin());
    const std::uint32_t idx = load32(sig.data());
    if (idx >= (1u << height)) return false;
    std::copy_n(sig.begin() + 4, 32, r.begin());
    const auto d = digits(msg_digest(r, root, idx, msg));

    std::array<H, kLen> pkc;
    const std::uint8_t* p = sig.data() + 36;
    for (int c = 0; c < kLen; ++c, p += 32) {
        H x; std::copy_n(p, 32, x.begin());
        pkc[c] = chain_run(pub_seed, idx, c, x, d[c], 15u - d[c]);
    }
    H node = leaf_hash(pub_seed, idx, pkc);
    std::uint32_t index = idx;
    for (unsigned l = 0; l < height; ++l, p += 32) {
        H sib; std::copy_n(p, 32, sib.begin());
        node = (index & 1) ? node_hash(pub_seed, l + 1, index >> 1, sib, node)
                           : node_hash(pub_seed, l + 1, index >> 1, node, sib);
        index >>= 1;
    }
    return ct_equal(node, root);
}

}  // namespace nos::sig
