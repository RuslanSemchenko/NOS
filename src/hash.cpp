#include "nos/hash.hpp"

#include <stdexcept>

namespace nos {

Digest Hasher::finish() {
    sp_.finalize();
    Digest d{};
    sp_.squeeze(d);
    return d;
}
Digest hash(ByteView data) { Hasher h; h.update(data); return h.finish(); }

Bytes xof(ByteView data, std::size_t out_len) {
    Sponge sp(kDomXof);
    sp.absorb(data);
    Bytes out(out_len);
    sp.squeeze(out);
    return out;
}

Digest mac(const Key& key, ByteView msg) {
    // Prefixed key absorption under a dedicated domain, then message under MAC domain.
    // Avoids accidental domain collisions with raw absorb(key)||absorb(msg) patterns.
    Sponge keyed(kDomMacKey);
    keyed.absorb(key);
    Digest km{};
    keyed.squeeze(km);

    Sponge sp(kDomMac);
    sp.absorb(km);
    wipe(km.data(), km.size());
    sp.absorb_lv(msg);       // length-prefixed: unambiguous framing
    Digest d{};
    sp.squeeze(d);
    return d;
}
bool mac_verify(const Key& key, ByteView msg, ByteView tag) { return ct_equal(mac(key, msg), tag); }

Bytes kdf(ByteView ikm, std::string_view context, std::size_t out_len) {
    if (out_len > 0x100000u)  // 1 MiB hard cap — guards accidental huge squeezes
        throw std::invalid_argument("nos::kdf: out_len too large");
    Sponge sp(kDomKdf);
    sp.absorb_lv(ikm);
    sp.absorb_lv(as_bytes(context));
    sp.absorb_u32(static_cast<std::uint32_t>(out_len));
    sp.absorb_u32(1);  // KDF version
    Bytes out(out_len);
    sp.squeeze(out);
    return out;
}

}  // namespace nos
