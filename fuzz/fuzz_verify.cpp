// Mutates a genuine signature: any actually-changed signature/message/key must be rejected,
// the untouched one must verify. Also feeds raw bytes as hostile key/signature.
#include <cstddef>
#include <cstdint>
#include "nos/sign.hpp"

namespace {
struct Fixture {
    nos::Bytes pk, msg, sig;
    Fixture() {
        nos::Bytes seed(32, 7);
        auto s = nos::sig::Signer::from_seed(seed, 2);
        pk = s.public_key();
        msg = {'n', 'o', 's'};
        sig = s.sign(msg);
    }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* d, std::size_t n) {
    static const Fixture f;
    nos::Bytes sig = f.sig, msg = f.msg, pk = f.pk;
    for (std::size_t i = 0; i + 4 <= n; i += 4) {                 // (target, pos-hi, xor-value, pos-lo)
        const std::uint8_t v = d[i + 2];
        nos::Bytes& t = d[i] % 3 == 0 ? sig : d[i] % 3 == 1 ? msg : pk;
        t[(std::size_t(d[i + 1]) << 8 | d[i + 3]) % t.size()] ^= v;
    }
    const bool changed = sig != f.sig || msg != f.msg || pk != f.pk;   // real difference, not a flag
    const bool ok = nos::sig::verify(pk, msg, sig);
    if (ok == changed) __builtin_trap();     // changed must fail, unchanged must pass
    if (n > 2) {                             // raw hostile input: must not crash
        const std::size_t a = d[0] % n, b = a + (d[1] % (n - a));
        (void)nos::sig::verify(nos::ByteView(d, a), nos::ByteView(d + a, b - a),
                               nos::ByteView(d + b, n - b));
    }
    return 0;
}
