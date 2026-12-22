// libFuzzer target: NOS-512Q AEAD v4 and pwhash2 parser must survive hostile input.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include "nos/pwhash.hpp"
#include "nos/q.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Arbitrary text as a "$nos2$" record: must be rejected or verified, never crash.
    (void)nos::pwhash2_verify("pw", std::string_view(reinterpret_cast<const char*>(data), size), 64);

    if (size < nos::kKeySize + nos::q::kNonceSize + 1) return 0;
    nos::Key key; nos::q::Nonce nonce;
    std::memcpy(key.data(), data, key.size());
    std::memcpy(nonce.data(), data + key.size(), nonce.size());
    const std::uint8_t* p = data + key.size() + nonce.size();
    std::size_t rest = size - key.size() - nonce.size();
    const std::size_t adl = p[0] % rest;
    ++p; --rest;
    const std::size_t al = adl < rest ? adl : rest;
    std::span<const std::uint8_t> ad(p, al), body(p + al, rest - al);

    (void)nos::q::open(key, nonce, ad, body);
    (void)nos::q::open_auto(key, ad, body);

    auto ct = nos::q::seal(key, nonce, ad, body);
    auto pt = nos::q::open(key, nonce, ad, ct);
    if (!pt || pt->size() != body.size() || (body.size() && std::memcmp(pt->data(), body.data(), body.size()) != 0))
        __builtin_trap();
    ct[size % ct.size()] ^= 1;  // ct always holds a 32-byte tag
    if (nos::q::open(key, nonce, ad, ct)) __builtin_trap();
    return 0;
}
