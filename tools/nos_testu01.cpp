// TestU01 batteries over NOS keystreams (built only when TestU01 is installed).
//   nos_testu01 [small|crush|big] [p|pq|xof] [rounds]
// p/pq: counter mode over NOS-P / NOS-PQ (reduced rounds allowed); xof: NOS-512Q XOF.
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include <testu01/bbattery.h>
#include <testu01/unif01.h>
}

#include "nos/permutation.hpp"
#include "nos/q.hpp"

namespace {
int g_mode = 1, g_rounds = nos::kRounds;
std::uint64_t g_ctr = 0;
std::uint8_t g_buf[64];
std::size_t g_pos = 64;
nos::q::Sponge* g_sp = nullptr;

void refill() {
    if (g_mode == 2) {
        g_sp->squeeze(nos::MutBytes(g_buf, 64));
    } else {
        nos::State s{g_ctr++, 0, 0, 0, 0, 0, 0, 0};
        if (g_mode == 1) nos::q::permute(s, g_rounds); else nos::permute(s, g_rounds);
        for (int i = 0; i < 8; ++i) nos::store64(g_buf + 8 * i, s[i]);
    }
    g_pos = 0;
}
unsigned int next32() {
    if (g_pos + 4 > 64) refill();
    const unsigned int v = unsigned(g_buf[g_pos]) | unsigned(g_buf[g_pos + 1]) << 8 |
                           unsigned(g_buf[g_pos + 2]) << 16 | unsigned(g_buf[g_pos + 3]) << 24;
    g_pos += 4;
    return v;
}
}  // namespace

int main(int argc, char** argv) {
    const char* bat = argc > 1 ? argv[1] : "small";
    const char* mode = argc > 2 ? argv[2] : "pq";
    g_mode = std::strcmp(mode, "p") == 0 ? 0 : std::strcmp(mode, "xof") == 0 ? 2 : 1;
    if (argc > 3) g_rounds = std::atoi(argv[3]);
    nos::q::Sponge sp(0x5E);
    g_sp = &sp; //-V506
    char name[64];
    std::snprintf(name, sizeof name, "NOS-%s r=%d", mode, g_rounds);
    unif01_Gen* gen = unif01_CreateExternGenBits(name, next32);
    if (std::strcmp(bat, "big") == 0) bbattery_BigCrush(gen);
    else if (std::strcmp(bat, "crush") == 0) bbattery_Crush(gen);
    else bbattery_SmallCrush(gen);
    unif01_DeleteExternGenBits(gen);
    return 0;
}
