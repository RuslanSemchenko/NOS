// libFuzzer target: NOS-X - NOS/P number algebra, keyed layers, cascade AEAD, Q-ratchet.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include "nos/x.hpp"

namespace {
std::uint64_t rd(const std::uint8_t* d, std::size_t n, std::size_t i) {
    std::uint64_t v = 0;
    for (std::size_t j = 0; j < 8; ++j) v = (v << 8) | (n ? d[(i * 8 + j) % n] : 0);
    return v;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Algebra invariants on fuzzer-chosen numbers.
    const nos::NosNum w{rd(data, size, 0), rd(data, size, 1)};
    if (w.invertible() && !(w * w.inverse() == nos::NosNum{1, 0})) __builtin_trap();
    const nos::x::NosP a{rd(data, size, 2), rd(data, size, 3), rd(data, size, 4)};
    const nos::x::NosP b{rd(data, size, 5), rd(data, size, 6), rd(data, size, 7)};
    if (!(a * b == b * a)) __builtin_trap(); //-V584
    if (a.invertible() && !(a * a.inverse() == nos::x::NosP{1, 0, 0})) __builtin_trap();

    if (size < nos::kKeySize) return 0;
    nos::Key key;
    std::memcpy(key.data(), data, key.size());
    std::span<const std::uint8_t> body(data + key.size(), size - key.size());

    // Keyed layers must be exactly invertible.
    const nos::x::KeyedPerm perm(key);
    nos::State s{};
    for (int i = 0; i < 8; ++i) s[i] = rd(data, size, 8 + i);
    nos::State t = s;
    perm.layers(t);
    perm.inverse_layers(t);
    if (t != s) __builtin_trap();

    // Cascade: hostile wire must not crash; round-trip must hold.
    nos::x::LongKey lk{};
    for (std::size_t i = 0; i < lk.size(); ++i) lk[i] = data[i % size];
    (void)nos::x::open_cascade(lk, {}, body);
    auto w2 = nos::x::seal_cascade(lk, {}, body);
    auto pt = nos::x::open_cascade(lk, {}, w2);
    if (!pt || pt->size() != body.size() || (body.size() && std::memcmp(pt->data(), body.data(), body.size()) != 0))
        __builtin_trap();

    // Ratchet: garbage must be rejected without advancing state.
    nos::x::QRatchet r(key);
    if (r.open({}, body) || r.counter() != 0) __builtin_trap();
    return 0;
}
