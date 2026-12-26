#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>

#include "nos/nos.hpp"

#ifndef KAT_EXPECTED
#define KAT_EXPECTED "a3473cfef54466d340891cf7f146a1f213da9639e21cf2f32bc54557bf76da69c321ce65fc5b7751c4"
#endif

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

using Bytes = std::vector<std::uint8_t>;

static Bytes rnd(std::mt19937_64& g, std::size_t n) {
    Bytes b(n);
    for (auto& x : b) x = static_cast<std::uint8_t>(g());
    return b;
}
template <class A> static A arr(std::mt19937_64& g) {
    A a{};
    for (auto& x : a) x = static_cast<std::uint8_t>(g());
    return a;
}
static int popdiff(const Bytes& a, const Bytes& b) {
    int d = 0;
    for (std::size_t i = 0; i < a.size(); ++i) d += std::popcount(static_cast<unsigned>(a[i] ^ b[i])); //-V1026
    return d;
}

static void test_roundtrip(std::mt19937_64& g) {
    for (std::size_t len = 0; len <= 200; ++len) {
        auto key = arr<nos::Key>(g); auto nonce = arr<nos::Nonce>(g);
        auto ad = rnd(g, len % 70); auto pt = rnd(g, len);
        auto ct = nos::seal(key, nonce, ad, pt);
        CHECK(ct.size() == len + nos::kTagSize);
        auto back = nos::open(key, nonce, ad, ct);
        CHECK(back && *back == pt);
    }
}

static void test_tamper(std::mt19937_64& g) {
    auto key = arr<nos::Key>(g); auto nonce = arr<nos::Nonce>(g);
    auto ad = rnd(g, 37); auto pt = rnd(g, 100);
    auto ct = nos::seal(key, nonce, ad, pt);
    for (std::size_t i = 0; i < ct.size() * 8; ++i) {          // every ciphertext/tag bit
        auto c = ct; c[i / 8] ^= std::uint8_t(1u << (i % 8));
        CHECK(!nos::open(key, nonce, ad, c));
    }
    for (std::size_t i = 0; i < ad.size() * 8; ++i) {          // every AD bit
        auto a = ad; a[i / 8] ^= std::uint8_t(1u << (i % 8));
        CHECK(!nos::open(key, nonce, a, ct));
    }
    for (std::size_t i = 0; i < 128; ++i) {                    // every nonce bit
        auto n = nonce; n[i / 8] ^= std::uint8_t(1u << (i % 8));
        CHECK(!nos::open(key, n, ad, ct));
    }
    for (std::size_t i = 0; i < 256; ++i) {                    // every key bit
        auto k = key; k[i / 8] ^= std::uint8_t(1u << (i % 8));
        CHECK(!nos::open(k, nonce, ad, ct));
    }
    CHECK(!nos::open(key, nonce, ad, std::span<const std::uint8_t>(ct.data(), 5)));
    auto ext = ct; ext.push_back(0);
    CHECK(!nos::open(key, nonce, ad, ext));
}

// Permutation: flip 1 input bit, average output bits changed should be ~256/512.
static double perm_avalanche(std::mt19937_64& g, int rounds, int trials) {
    double total = 0;
    for (int t = 0; t < trials; ++t) {
        nos::State a; for (auto& x : a) x = g();
        nos::State b = a;
        b[g() & 7] ^= 1ull << (g() & 63);
        nos::permute(a, rounds); nos::permute(b, rounds);
        int d = 0; for (int i = 0; i < 8; ++i) d += std::popcount(a[i] ^ b[i]);
        total += d;
    }
    return total / trials;
}
static void test_permutation(std::mt19937_64& g) {
    std::printf("permutation avalanche (ideal 256.0 of 512 bits):\n");
    for (int r : {1, 2, 3, 4, 6, 8, 12, 24})
        std::printf("  %2d rounds: %.2f\n", r, perm_avalanche(g, r, 2000));
    double full = perm_avalanche(g, nos::kRounds, 20000);
    CHECK(std::fabs(full - 256.0) < 1.5);
    // no fixed point on zero state
    nos::State z{}; nos::permute(z);
    bool allzero = true; for (auto x : z) allzero &= (x == 0);
    CHECK(!allzero);
}

static void test_cipher_avalanche(std::mt19937_64& g) {
    double kd = 0, nd = 0, pd = 0; const int T = 2000;
    for (int t = 0; t < T; ++t) {
        auto key = arr<nos::Key>(g); auto nonce = arr<nos::Nonce>(g); auto pt = rnd(g, 64);
        auto base = nos::seal(key, nonce, {}, pt);
        auto k2 = key; k2[g() % 32] ^= std::uint8_t(1u << (g() % 8));
        auto n2 = nonce; n2[g() % 16] ^= std::uint8_t(1u << (g() % 8));
        auto p2 = pt; p2[g() % 64] ^= std::uint8_t(1u << (g() % 8));
        kd += popdiff(base, nos::seal(k2, nonce, {}, pt));
        nd += popdiff(base, nos::seal(key, n2, {}, pt));
        pd += popdiff(base, nos::seal(key, nonce, {}, p2));
    }
    const double bits = (64 + 16) * 8;
    std::printf("cipher avalanche (ideal 50%%): key %.2f%%  nonce %.2f%%  plaintext(local) %.2f%%\n",
                100 * kd / T / bits, 100 * nd / T / bits, 100 * pd / T / bits);
    CHECK(std::fabs(kd / T / bits - 0.5) < 0.01);
    CHECK(std::fabs(nd / T / bits - 0.5) < 0.01);
}

static void test_keystream(std::mt19937_64& g) {
    auto key = arr<nos::Key>(g); auto nonce = arr<nos::Nonce>(g);
    Bytes zeros(1 << 22);  // 4 MiB
    auto ks = nos::seal(key, nonce, {}, zeros);
    std::size_t cnt[256] = {}; std::size_t ones = 0;
    for (std::size_t i = 0; i < zeros.size(); ++i) { ++cnt[ks[i]]; ones += std::popcount(unsigned(ks[i])); }
    const double exp = double(zeros.size()) / 256; double chi = 0;
    for (auto c : cnt) chi += (c - exp) * (c - exp) / exp;
    const double bitfrac = double(ones) / (zeros.size() * 8.0);
    std::printf("keystream 4 MiB: chi2(255 dof)=%.1f (mean 255, sd 22.6)  ones=%.5f\n", chi, bitfrac);
    CHECK(chi > 170 && chi < 360);
    CHECK(std::fabs(bitfrac - 0.5) < 0.001);
    // serial correlation of adjacent bytes
    double sx = 0, sxy = 0, sx2 = 0; const std::size_t n = zeros.size() - 1;
    for (std::size_t i = 0; i < n; ++i) { sx += ks[i]; sx2 += double(ks[i]) * ks[i]; sxy += double(ks[i]) * ks[i + 1]; }
    const double mean = sx / n, cov = sxy / n - mean * mean, var = sx2 / n - mean * mean;
    std::printf("  serial correlation: %.6f\n", cov / var);
    CHECK(std::fabs(cov / var) < 0.01);
}

static void test_determinism_and_random() {
    nos::Key k{}; nos::Nonce n{};
    const Bytes pt = {'N', 'O', 'S'};
    CHECK(nos::seal(k, n, {}, pt) == nos::seal(k, n, {}, pt)); //-V501
    n[0] = 1;
    CHECK(nos::seal(k, n, {}, pt) != nos::seal(k, nos::Nonce{}, {}, pt));
    nos::Key a = nos::random_key(), b = nos::random_key();
    CHECK(a != b);
    CHECK(nos::random_nonce() != nos::random_nonce()); //-V501

    // seal_auto: nonce || ct||tag, round-trip + distinct nonces
    const auto auto1 = nos::seal_auto(k, {}, pt);
    const auto auto2 = nos::seal_auto(k, {}, pt); //-V656
    CHECK(auto1.size() == nos::kNonceSize + pt.size() + nos::kTagSize);
    CHECK(auto1 != auto2);  // random nonces
    auto back = nos::open_auto(k, {}, auto1);
    CHECK(back && *back == pt);
    CHECK(!nos::open_auto(k, {}, Bytes(auto1.begin() + 1, auto1.end())));  // truncated nonce
    auto tampered = auto1; tampered.back() ^= 1;
    CHECK(!nos::open_auto(k, {}, tampered));
}

static void test_kat() {
    nos::Key k; nos::Nonce n;
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = std::uint8_t(i);
    for (std::size_t i = 0; i < n.size(); ++i) n[i] = std::uint8_t(0xA0 + i);
    const std::string m = "NOS: original sponge AEAD";
    const std::string a = "header";
    auto ct = nos::seal(k, n, {reinterpret_cast<const std::uint8_t*>(a.data()), a.size()},
                        {reinterpret_cast<const std::uint8_t*>(m.data()), m.size()});
    std::string hex; char buf[3];
    for (auto x : ct) { std::snprintf(buf, 3, "%02x", x); hex += buf; }
    std::printf("KAT: %s\n", hex.c_str());
    CHECK(hex == KAT_EXPECTED);
}

int main() {
    std::mt19937_64 g(0x4E4F53);
    test_roundtrip(g); test_tamper(g); test_permutation(g);
    test_cipher_avalanche(g); test_keystream(g); test_determinism_and_random(); test_kat();
    std::printf(g_fail ? "FAILED (%d)\n" : "ALL OK\n", g_fail);
    return g_fail ? 1 : 0;
}
