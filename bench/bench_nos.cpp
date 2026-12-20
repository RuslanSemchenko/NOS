#include <chrono>
#include <cstdio>

#include "nos/nos_all.hpp"

template <class F> static double mbps(std::size_t bytes_per_iter, int iters, F f) {
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) f();
    const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return double(bytes_per_iter) * iters / s / (1 << 20);
}

int main() {
    using namespace nos;
    Bytes buf(1 << 20, 0x5A);
    Key k{}; Nonce n{};
    std::printf("NOS-P permutation : %8.1f MiB/s of state\n", mbps(64 * 4096, 20, [] {
        State s{}; for (int i = 0; i < 4096; ++i) permute(s);
        volatile auto sink = s[0]; (void)sink; }));
    std::printf("AEAD seal+tag     : %8.1f MiB/s\n", mbps(buf.size(), 10, [&] { auto c = seal(k, n, {}, buf); (void)c; }));
    std::printf("Hash              : %8.1f MiB/s\n", mbps(buf.size(), 10, [&] { auto d = hash(buf); (void)d; }));
    std::printf("SIV seal          : %8.1f MiB/s\n", mbps(buf.size(), 10, [&] { auto c = seal_siv(k, {}, buf); (void)c; }));
    auto t0 = std::chrono::steady_clock::now();
    auto d = pwhash(as_bytes("pw"), as_bytes("saltsalt"), {65536, 3}); (void)d;
    std::printf("pwhash 64MiB x3   : %8.1f ms\n", std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    t0 = std::chrono::steady_clock::now();
    auto s = sig::Signer::generate(8);
    std::printf("sig keygen h=8    : %8.1f ms\n", std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    t0 = std::chrono::steady_clock::now();
    auto sg = s.sign(as_bytes("hello"));
    std::printf("sig sign / verify : %8.2f ms / ", std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    t0 = std::chrono::steady_clock::now();
    bool ok = sig::verify(s.public_key(), as_bytes("hello"), sg);
    std::printf("%.2f ms (%s), signature %zu bytes\n", std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(), ok ? "ok" : "BAD", sg.size());
}
