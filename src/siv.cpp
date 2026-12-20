#include "nos/siv.hpp"

#include <algorithm>

#include "nos/hash.hpp"
#include "nos/sponge.hpp"

namespace nos {
namespace {

// Split master key into MAC / enc subkeys so one path cannot be reused as the other.
void derive_siv_keys(const Key& master, Key& mac_key, Key& enc_key) {
    Bytes mk = kdf(master, "nos-siv-mac-v1", 32);
    Bytes ek = kdf(master, "nos-siv-enc-v1", 32);
    std::copy(mk.begin(), mk.end(), mac_key.begin());
    std::copy(ek.begin(), ek.end(), enc_key.begin());
    wipe(mk.data(), mk.size());
    wipe(ek.data(), ek.size());
}

std::array<std::uint8_t, kTagSize> siv_tag(const Key& mac_key, ByteView ad, ByteView pt) {
    Sponge sp(kDomSivTag);
    sp.absorb(mac_key);
    sp.absorb_u32(1);  // SIV construction version
    sp.absorb_lv(ad);
    sp.absorb_lv(pt);
    std::array<std::uint8_t, kTagSize> t{};
    sp.squeeze(t);
    return t;
}

void keystream_xor(const Key& enc_key, ByteView tag, ByteView in, std::uint8_t* out) {
    Sponge sp(kDomSivKs);
    sp.absorb(enc_key);
    sp.absorb_u32(1);
    sp.absorb(tag);
    Bytes ks(in.size());
    sp.squeeze(ks);
    for (std::size_t i = 0; i < in.size(); ++i) out[i] = in[i] ^ ks[i];
    wipe(ks.data(), ks.size());
}

}  // namespace

Bytes seal_siv(const Key& key, ByteView ad, ByteView pt) {
    Key mac_key{}, enc_key{};
    derive_siv_keys(key, mac_key, enc_key);
    const auto tag = siv_tag(mac_key, ad, pt);
    Bytes out(pt.size() + kTagSize);
    keystream_xor(enc_key, tag, pt, out.data());
    std::copy(tag.begin(), tag.end(), out.begin() + static_cast<std::ptrdiff_t>(pt.size()));
    wipe(mac_key.data(), mac_key.size());
    wipe(enc_key.data(), enc_key.size());
    return out;
}

std::optional<Bytes> open_siv(const Key& key, ByteView ad, ByteView ct) {
    if (ct.size() < kTagSize) return std::nullopt;
    Key mac_key{}, enc_key{};
    derive_siv_keys(key, mac_key, enc_key);
    const std::size_t n = ct.size() - kTagSize;
    const ByteView tag = ct.subspan(n);
    Bytes pt(n);
    keystream_xor(enc_key, tag, ct.first(n), pt.data());
    const bool ok = ct_equal(siv_tag(mac_key, ad, pt), tag);
    wipe(mac_key.data(), mac_key.size());
    wipe(enc_key.data(), enc_key.size());
    if (!ok) {
        wipe(pt.data(), pt.size());
        return std::nullopt;
    }
    return pt;
}

}  // namespace nos
