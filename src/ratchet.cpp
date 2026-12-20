#include "nos/ratchet.hpp"

#include <algorithm>
#include <array>

#include "nos/sponge.hpp"
#include "nos/util.hpp"

namespace nos {

Ratchet::~Ratchet() { wipe(ck_.data(), ck_.size()); }

Key Ratchet::next_message_key() {
    // Bind the step index into both derivations so skipped/forked states diverge hard.
    std::array<std::uint8_t, 8> idx{};
    store64(idx.data(), n_);
    Sponge sp_msg(kDomKdf);
    sp_msg.absorb_lv(ck_);
    sp_msg.absorb_lv(as_bytes("nos ratchet message v1"));
    sp_msg.absorb(idx);
    Bytes mk(32);
    sp_msg.squeeze(mk);

    Sponge sp_ck(kDomKdf);
    sp_ck.absorb_lv(ck_);
    sp_ck.absorb_lv(as_bytes("nos ratchet chain v1"));
    sp_ck.absorb(idx);
    Bytes nc(32);
    sp_ck.squeeze(nc);

    wipe(ck_.data(), ck_.size());
    std::copy(nc.begin(), nc.end(), ck_.begin());
    wipe(nc.data(), nc.size());
    Key out{};
    std::copy(mk.begin(), mk.end(), out.begin());
    wipe(mk.data(), mk.size());
    ++n_;
    return out;
}

}  // namespace nos
