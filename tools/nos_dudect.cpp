// dudect-style constant-time test (Reparaz, Balasch, Verbauwhede 2017).
// Two input classes (fixed vs random secret), interleaved at random; Welch t-test on
// execution times after cropping the slowest 10%. |t| > 4.5 => timing leak (exit 1).
//   nos_dudect [measurements_per_target=200000]
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <vector>

#include "nos/q.hpp"
#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
static inline std::uint64_t ticks() { return __rdtsc(); }
#else
static inline std::uint64_t ticks() {
    return std::uint64_t(std::chrono::steady_clock::now().time_since_epoch().count());
}
#endif

namespace {
std::uint64_t rng = 0x4E4F534455444543ull;
std::uint64_t rnd() { return nos::detail::mix64(rng); }
void fill(std::uint8_t* p, std::size_t n) { for (std::size_t i = 0; i < n; ++i) p[i] = std::uint8_t(rnd()); }
volatile std::uint64_t sink;

// prep(i, cls) writes input slot i for class cls; op(i) runs the operation on slot i.
// All inputs are prepared before timing starts (as in dudect), so preparation cost
// and cache effects of the class generator do not leak into the measurements.
double ttest(const char* name, std::size_t n, const std::function<void(std::size_t, int)>& prep,
             const std::function<void(std::size_t)>& op) {
    std::vector<int> cls(n);
    for (std::size_t i = 0; i < n; ++i) { cls[i] = int(rnd() & 1); prep(i, cls[i]); }
    for (std::size_t i = 0; i < n / 10; ++i) op(i);  // warm-up
    std::vector<double> t[2];
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint64_t a = ticks();
        op(i);
        const std::uint64_t b = ticks();
        t[cls[i]].push_back(double(b - a));
    }
    double mean[2], var[2];
    for (int c = 0; c < 2; ++c) {
        auto& v = t[c];
        std::sort(v.begin(), v.end());
        v.resize(v.size() * 9 / 10);  // crop outliers (interrupts, migrations)
        double m = 0, q = 0;
        for (double x : v) m += x;
        m /= double(v.size());
        for (double x : v) q += (x - m) * (x - m);
        mean[c] = m; var[c] = q / double(v.size() - 1);
    }
    const double tv = (mean[0] - mean[1]) /
                      std::sqrt(var[0] / double(t[0].size()) + var[1] / double(t[1].size()));
    std::printf("%-28s t = %8.2f  %s\n", name, tv, std::abs(tv) > 4.5 ? "LEAK?" : "ok");
    return std::abs(tv);
}
}  // namespace

int main(int argc, char** argv) {
    const std::size_t n = argc > 1 ? std::size_t(std::atoll(argv[1])) : 200000;
    double worst = 0;

    // ct_equal: class 0 = equal buffers, class 1 = differ in the first byte (early-exit bait).
    std::vector<std::array<std::uint8_t, 64>> a(n), b(n);
    worst = std::max(worst, ttest("ct_equal", n,
        [&](std::size_t i, int c) { fill(a[i].data(), 64); b[i] = a[i]; if (c) b[i][0] ^= 1; },
        [&](std::size_t i) { sink = nos::ct_equal(a[i], b[i]); }));

    // NOS-PQ permutation: class 0 = all-zero state, class 1 = random state.
    std::vector<nos::State> st(n);
    worst = std::max(worst, ttest("q::permute", n,
        [&](std::size_t i, int c) { st[i] = {}; if (c) for (auto& v : st[i]) v = rnd(); },
        [&](std::size_t i) { nos::q::permute(st[i]); sink = st[i][0]; }));

    // MAC: class 0 = fixed (all-zero) key, class 1 = random key.
    const std::size_t m = n / 4;
    std::vector<nos::Key> keys(m);
    std::uint8_t msg[48];
    fill(msg, sizeof msg);
    worst = std::max(worst, ttest("q::mac (key)", m,
        [&](std::size_t i, int c) { keys[i] = {}; if (c) fill(keys[i].data(), 32); },
        [&](std::size_t i) { sink = nos::q::mac(keys[i], nos::ByteView(msg, sizeof msg))[0]; }));

    // AEAD open with forged tag: class 0 = wrong first tag byte, class 1 = wrong last byte.
    nos::Key k{};
    fill(k.data(), 32);
    const nos::q::Nonce nn{};
    const nos::Bytes good = nos::q::seal(k, nn, {}, nos::ByteView(msg, sizeof msg));
    std::vector<nos::Bytes> cts(m);
    worst = std::max(worst, ttest("q::open (forged tag pos)", m,
        [&](std::size_t i, int c) { cts[i] = good; cts[i][c ? good.size() - 1 : sizeof msg] ^= 1; },
        [&](std::size_t i) { sink = nos::q::open(k, nn, {}, cts[i]).has_value(); }));

    std::printf("max |t| = %.2f -> %s\n", worst, worst > 4.5 ? "possible timing leak" : "no leak detected");
    return worst > 4.5 ? 1 : 0;
}
