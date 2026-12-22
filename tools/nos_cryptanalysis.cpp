// Reduced-round cryptanalysis harness for NOS-P and NOS-PQ (see SPEC.md, section 7).
// For r = 1..R rounds it runs four distinguishers; a value far from the "random" column
// means r rounds are distinguishable by that attack class.
//  * diff : 1-bit input difference, most frequent 16-bit truncated output difference
//           (count out of N; random permutation ~ max-of-Poisson, a few units)
//  * lin  : max |correlation| between an input bit and a 1/2-bit output mask (noise ~4/sqrt(N))
//  * rot  : mean HW(rotl(P(x),k) ^ P(rotl(x,k))) per 512 bits (random = 256)
//  * cube : zero-sum test, sum of P over a 2^d cube; output bits always 0 over all trials
//           (random ~ 512/2^trials ~ 0; >0 => algebraic degree < d)
// Usage: nos_cryptanalysis [max_rounds=6] [log2_samples=16] [cube_dim=10]
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <unordered_map>
#include <vector>

#include "nos/permutation.hpp"
#include "nos/q.hpp"

namespace {
std::uint64_t rng = 0x4E4F534352595054ull;  // "NOSCRYPT"
std::uint64_t rnd() { return nos::detail::mix64(rng); }
nos::State rstate() { nos::State s; for (auto& v : s) v = rnd(); return s; }
int hw(const nos::State& a, const nos::State& b) {
    int h = 0;
    for (int i = 0; i < 8; ++i) h += std::popcount(a[i] ^ b[i]);
    return h;
}

template <class P>
void run(const char* name, P perm, int max_r, int lg, int d) {
    const int n = 1 << lg;
    std::printf("\n%s  N=2^%d  cube d=%d\n rounds |  diff(max/N) | lin max|c| (noise %.3f) | rot HW | cube zero bits\n",
                name, lg, d, 4.0 / std::sqrt(double(n)));
    for (int r = 1; r <= max_r; ++r) {
        // Differential: input bits in lanes 0 and 7, output window = low 16 bits of each lane.
        int best = 0;
        for (int ib : {0, 63, 448, 511}) {
            for (int lane = 0; lane < 8; ++lane) {
                std::unordered_map<std::uint32_t, int> h;
                for (int s = 0; s < n / 8; ++s) {
                    nos::State a = rstate(), b = a;
                    b[ib >> 6] ^= std::uint64_t{1} << (ib & 63);
                    perm(a, r); perm(b, r);
                    best = std::max(best, ++h[std::uint32_t((a[lane] ^ b[lane]) & 0xFFFF)]);
                }
            }
        }
        // Linear: correlation of input bit i with output parity of mask (1 or 2 bits).
        double lin = 0;
        const int pairs = 32;
        std::vector<int> ib(pairs), o1(pairs), o2(pairs), acc(pairs, 0);
        for (int p = 0; p < pairs; ++p) { ib[p] = int(rnd() % 512); o1[p] = int(rnd() % 512); o2[p] = p & 1 ? int(rnd() % 512) : -1; }
        for (int s = 0; s < n; ++s) {
            nos::State x = rstate(), y = x;
            perm(y, r);
            for (int p = 0; p < pairs; ++p) {
                int v = int((x[ib[p] >> 6] >> (ib[p] & 63)) & 1) ^ int((y[o1[p] >> 6] >> (o1[p] & 63)) & 1);
                if (o2[p] >= 0) v ^= int((y[o2[p] >> 6] >> (o2[p] & 63)) & 1);
                acc[p] += v ? -1 : 1;
            }
        }
        for (int p = 0; p < pairs; ++p) lin = std::max(lin, std::abs(double(acc[p]) / n));
        // Rotational.
        double rot = 0;
        const int rs = 256;
        for (int s = 0; s < rs; ++s) {
            const int k = 1 + int(rnd() % 63);
            nos::State x = rstate(), xr = x;
            for (auto& v : xr) v = std::rotl(v, k);
            perm(x, r); perm(xr, r);
            for (auto& v : x) v = std::rotl(v, k);
            rot += hw(x, xr);
        }
        // Cube / zero-sum over the low d bits of lane 0.
        nos::State always_zero;
        always_zero.fill(~0ull);
        for (int t = 0; t < 8; ++t) {
            const nos::State base = rstate();
            nos::State sum{};
            for (std::uint64_t c = 0; c < (std::uint64_t{1} << d); ++c) {
                nos::State x = base;
                x[0] = (x[0] & ~((std::uint64_t{1} << d) - 1)) | c;
                perm(x, r);
                for (int i = 0; i < 8; ++i) sum[i] ^= x[i];
            }
            for (int i = 0; i < 8; ++i) always_zero[i] &= ~sum[i];
        }
        int zeros = 0;
        for (auto v : always_zero) zeros += std::popcount(v);
        std::printf(" %6d | %6d/%-6d | %22.4f | %6.1f | %d\n", r, best, n / 8, lin, rot / rs, zeros);
    }
}
}  // namespace

int main(int argc, char** argv) {
    const int max_r = argc > 1 ? std::atoi(argv[1]) : 6;
    const int lg = argc > 2 ? std::atoi(argv[2]) : 16;
    const int d = argc > 3 ? std::atoi(argv[3]) : 10;
    run("NOS-P", [](nos::State& s, int r) { nos::permute(s, r); }, max_r, lg, d);
    run("NOS-PQ", [](nos::State& s, int r) { nos::q::permute(s, r); }, max_r, lg, d);
    return 0;
}
