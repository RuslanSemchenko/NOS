// Reduced-round statistical analysis of NOS-P and NOS-PQ.
// For each round count r: flip one input bit, measure output differences.
//  * avalanche: mean flipped output bits (ideal 256 of 512), worst input bit
//  * bias: max |P(output bit flips) - 0.5| over all (input bit, output bit) pairs
//    -- a large value is a usable differential distinguisher at r rounds.
// The smallest r where bias drops to noise level is the "full diffusion" round;
// security margin = 24 / that r. Not a proof, but a reproducible baseline.
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "nos/permutation.hpp"
#include "nos/q.hpp"

namespace {
std::uint64_t rng = 0x4E4F53414E414C59ull;
std::uint64_t next() { return nos::detail::mix64(rng); }

template <class P>
void analyse(const char* name, P perm, int max_r, int samples) {
    std::printf("\n%s (samples per input bit: %d, max-bias noise ~%.3f)\n", name, samples,
                5.0 * 0.5 / std::sqrt(double(samples)));
    std::printf(" rounds | mean flips | worst-bit mean | max bias\n");
    std::vector<int> cnt(512);
    for (int r = 1; r <= max_r; ++r) {
        double total = 0, worst = 256, max_bias = 0;
        for (int ib = 0; ib < 512; ++ib) {
            std::fill(cnt.begin(), cnt.end(), 0);
            long flips = 0;
            for (int s = 0; s < samples; ++s) {
                nos::State a;
                for (auto& v : a) v = next();
                nos::State b = a;
                b[ib >> 6] ^= std::uint64_t{1} << (ib & 63);
                perm(a, r); perm(b, r);
                for (int l = 0; l < 8; ++l) {
                    const std::uint64_t d = a[l] ^ b[l];
                    flips += std::popcount(d);
                    for (int k = 0; k < 64; ++k) cnt[l * 64 + k] += int((d >> k) & 1);
                }
            }
            const double m = double(flips) / samples;
            total += m;
            if (std::abs(m - 256) > std::abs(worst - 256)) worst = m;
            for (int ob = 0; ob < 512; ++ob)
                max_bias = std::max(max_bias, std::abs(double(cnt[ob]) / samples - 0.5));
        }
        std::printf(" %6d | %10.2f | %14.2f | %.3f\n", r, total / 512, worst, max_bias);
    }
}
}  // namespace

int main(int argc, char** argv) {
    const int max_r = argc > 1 ? std::atoi(argv[1]) : 6;
    const int samples = argc > 2 ? std::atoi(argv[2]) : 256;
    analyse("NOS-P", [](nos::State& s, int r) { nos::permute(s, r); }, max_r, samples);
    analyse("NOS-PQ", [](nos::State& s, int r) { nos::q::permute(s, r); }, max_r, samples);
    return 0;
}
