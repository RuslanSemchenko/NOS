// Tests for NOS-X: P numbers, keyed layers, 4096-bit cascade AEAD, Q-ratchet.
#include <cstdio>

#include "nos/x.hpp"

namespace {
int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); ++failures; } } while (0)

void test_p() {
    using nos::x::NosP;
    const NosP pi{0, 1, 0};
    CHECK(pi * pi * pi == (NosP{1, 1, 0}));            // pi^3 = pi + 1
    const NosP a{0x1234567, 0xABCDEF, 99}, b{7, 0, 5};
    CHECK(a * b == b * a); //-V584
    CHECK(a.invertible());
    CHECK(a * a.inverse() == (NosP{1, 0, 0}));
    const NosP c{2, 0, 1};                              // even 1-part, but non-zero mod 2
    CHECK(c.invertible() && c * c.inverse() == (NosP{1, 0, 0}));
    CHECK(!(NosP{2, 4, 6}).invertible());
}

void test_keyed() {
    nos::Key k1{}, k2{};
    k2[0] = 1;
    const nos::x::KeyedPerm p1(k1), p2(k2);
    nos::State s{1, 2, 3, 4, 5, 6, 7, 8}, t = s, u = s;
    p1.layers(t);
    CHECK(t != s);
    p1.inverse_layers(t);
    CHECK(t == s);
    t = s;
    p1.permute(t); p2.permute(u);
    CHECK(t != u);                                      // layer depends on the key
}

void test_cascade() {
    const auto k = nos::x::random_long_key();
    auto bad = k;
    bad[511] ^= 1;                                      // last bit of a 4096-bit key matters
    const auto ad = nos::as_bytes("hdr");
    const auto msg = nos::as_bytes("cascade message spanning more than one rate block!");
    const auto w = nos::x::seal_cascade(k, ad, msg);
    auto o = nos::x::open_cascade(k, ad, w);
    CHECK(o && nos::Bytes(msg.begin(), msg.end()) == *o);
    CHECK(!nos::x::open_cascade(bad, ad, w));
    CHECK(!nos::x::open_cascade(k, nos::as_bytes("hdX"), w));
    for (std::size_t i = 0; i < w.size(); i += 7) {
        auto t = w; t[i] ^= 0x10;
        CHECK(!nos::x::open_cascade(k, ad, t));
    }
    CHECK(!nos::x::open_cascade(k, ad, nos::ByteView(w).first(20)));
}

void test_ratchet() {
    nos::Key root{};
    root[3] = 9;
    nos::x::QRatchet a(root), b(root);
    const auto m1 = a.seal({}, nos::as_bytes("one"));
    const auto m2 = a.seal({}, nos::as_bytes("two"));
    CHECK(!b.open({}, m2));                             // out of order rejected, state kept
    CHECK(b.counter() == 0);
    CHECK(b.open({}, m1) && b.open({}, m2));
    CHECK(b.counter() == 2);
    CHECK(!b.open({}, m1));                             // replay rejected
}
}  // namespace

int main() {
    test_p();
    test_keyed();
    test_cascade();
    test_ratchet();
    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("test_x: all passed\n");
    return 0;
}
