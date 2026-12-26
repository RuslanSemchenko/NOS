// Endless keystream to stdout for statistical batteries (PractRand, TestU01, dieharder).
//   nos_stream [p|pq|xof] [rounds]       e.g.  nos_stream pq 3 | RNG_test stdin64
// p/pq: counter mode over NOS-P / NOS-PQ (state = counter, output = full permuted state),
// optionally reduced-round to find where the battery stops failing.
// xof: NOS-512Q XOF of an empty input (the real squeeze path, rate 16 bytes).
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "nos/permutation.hpp"
#include "nos/q.hpp"

#if defined(_WIN32)
  #include <fcntl.h>
  #include <io.h>
#endif

int main(int argc, char** argv) {
#if defined(_WIN32)
    (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
    const char* mode = argc > 1 ? argv[1] : "pq";
    const int rounds = argc > 2 ? std::atoi(argv[2]) : nos::kRounds;
    static std::uint8_t buf[1 << 16];
    if (std::strcmp(mode, "xof") == 0) {
        nos::q::Sponge sp(0x5E);
        for (;;) {
            sp.squeeze(buf);
            if (std::fwrite(buf, 1, sizeof buf, stdout) != sizeof buf) return 0;
        }
    }
    const bool q = std::strcmp(mode, "pq") == 0;
    std::uint64_t ctr = 0;
    for (;;) {
        for (std::size_t o = 0; o < sizeof buf; o += 64) {
            nos::State s{ctr++, 0, 0, 0, 0, 0, 0, 0};
            if (q) nos::q::permute(s, rounds); else nos::permute(s, rounds);
            for (int i = 0; i < 8; ++i) nos::store64(buf + o + 8 * i, s[i]);
        }
        if (std::fwrite(buf, 1, sizeof buf, stdout) != sizeof buf) return 0;
    }
}
