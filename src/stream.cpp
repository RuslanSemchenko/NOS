#include "nos/stream.hpp"

#include <stdexcept>

#include "nos/util.hpp"

namespace nos {
namespace {
constexpr std::uint64_t kMaxChunks = 1ull << 56;
Nonce make_nonce(const StreamNonce& base, std::uint64_t counter, bool last) {
    Nonce n{};
    for (int i = 0; i < 8; ++i) n[i] = base[i];
    for (int i = 0; i < 7; ++i) n[8 + i] = static_cast<std::uint8_t>(counter >> (8 * i));
    n[15] = last ? 1 : 0;
    return n;
}
}  // namespace

Bytes StreamSealer::seal_chunk(ByteView pt, ByteView ad, bool last) {
    if (done_ || counter_ >= kMaxChunks) throw std::logic_error("nos::StreamSealer: stream finished");
    Nonce n = make_nonce(base_, counter_++, last);
    Bytes ct = seal(key_, n, ad, pt);
    wipe(n.data(), n.size());
    done_ = last;
    return ct;
}
std::optional<Bytes> StreamOpener::open_chunk(ByteView ct, ByteView ad, bool last) {
    if (done_ || counter_ >= kMaxChunks) return std::nullopt;
    Nonce n = make_nonce(base_, counter_++, last);
    auto pt = open(key_, n, ad, ct);
    wipe(n.data(), n.size());
    if (!pt) return std::nullopt;
    if (last) done_ = true;
    return pt;
}

}  // namespace nos
