// libFuzzer target: arbitrary bytes must never crash open(); seal/open must round-trip.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include "nos/nos.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < nos::kKeySize + nos::kNonceSize + 1) return 0;
    nos::Key key; nos::Nonce nonce;
    std::memcpy(key.data(), data, key.size());
    std::memcpy(nonce.data(), data + key.size(), nonce.size());
    const std::uint8_t* p = data + key.size() + nonce.size();
    std::size_t rest = size - key.size() - nonce.size();
    const std::size_t ad_len = p[0] % (rest > 1 ? rest : 1);
    ++p; --rest;
    const std::size_t adl = ad_len < rest ? ad_len : rest;
    std::span<const std::uint8_t> ad(p, adl), body(p + adl, rest - adl);

    (void)nos::open(key, nonce, ad, body);               // hostile input: must not crash

    auto ct = nos::seal(key, nonce, ad, body);           // round-trip invariant
    auto pt = nos::open(key, nonce, ad, ct);
    if (!pt || pt->size() != body.size() || (body.size() && std::memcmp(pt->data(), body.data(), body.size()) != 0))
        __builtin_trap();
    if (!ct.empty()) {                                   // any single-bit flip must be rejected
        ct[size % ct.size()] ^= 1;
        if (nos::open(key, nonce, ad, ct)) __builtin_trap();
    }
    return 0;
}
