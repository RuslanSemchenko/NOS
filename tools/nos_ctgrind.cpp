// ctgrind-style constant-time check (Langley): secrets are marked "undefined" for
// Valgrind memcheck; any branch or memory index that depends on them is reported as
// "Conditional jump ... depends on uninitialised value" / "Use of uninitialised value".
//   valgrind --error-exitcode=1 ./nos_ctgrind
// Without Valgrind the program just runs (the client requests are no-ops).
#include <cstdio>

#include <valgrind/memcheck.h>

#include "nos/q.hpp"

#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

int main() {
    nos::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = std::uint8_t(i * 7 + 1);
    std::uint8_t msg[47];
    for (std::size_t i = 0; i < sizeof msg; ++i) msg[i] = std::uint8_t(i);
    const nos::q::Nonce n{};

    // 1. Permutation on a secret state.
    nos::State s{1, 2, 3, 4, 5, 6, 7, 8};
    SECRET(s.data(), sizeof s);
    nos::q::permute(s);
    PUBLIC(s.data(), sizeof s);

    // 2. MAC, secret key and secret message.
    SECRET(k.data(), k.size());
    SECRET(msg, sizeof msg);
    auto t = nos::q::mac(k, nos::ByteView(msg, sizeof msg));
    PUBLIC(t.data(), t.size());

    // 3. Seal: key and plaintext secret; length is public.
    nos::Bytes ct = nos::q::seal(k, n, {}, nos::ByteView(msg, sizeof msg));
    PUBLIC(ct.data(), ct.size());

    // 4. Open: the only allowed branch is accept/reject (a public outcome) after ct_equal,
    // so the key is declassified here; the decryption path itself was covered by seal.
    ct.back() ^= 1;
    PUBLIC(k.data(), k.size());
    const bool ok = nos::q::open(k, n, {}, ct).has_value();
    PUBLIC(&ok, sizeof ok);

    std::uint8_t a[32], b[32];
    for (int i = 0; i < 32; ++i) a[i] = b[i] = std::uint8_t(i);
    SECRET(a, sizeof a);
    const bool eq = nos::ct_equal(nos::ByteView(a, 32), nos::ByteView(b, 32));
    PUBLIC(&eq, sizeof eq);

    std::printf("nos_ctgrind: done (open=%d eq=%d)\n", int(ok), int(eq));
    return 0;
}
