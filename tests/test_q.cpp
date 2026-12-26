#include <algorithm>
// Tests for NOS numbers, NOS-512Q (hash/MAC/AEAD v4), pwhash v2, crash-safe signing.
#include <cstdio>
#include <cstdlib>
#include <stdexcept>

#include "nos/nos_all.hpp"
#include "nos/q.hpp"

namespace {
int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); ++failures; } } while (0)

void test_nosnum() {
    using nos::NosNum;
    const NosNum nu = nos::kNu;
    CHECK(nu * nu == (NosNum{nos::kNu2, 0}));          // nu^2 = -5: back on ordinary axis
    CHECK(!(nu == NosNum{}));                          // not zero
    const NosNum a{12345, 678}, b{0xDEADBEEFull, 42}; // a: 12345+678 odd => invertible
    CHECK(a.invertible());
    CHECK(a * a.inverse() == (NosNum{1, 0}));
    CHECK(a * b == b * a); //-V584
    CHECK((a * b).norm() == a.norm() * b.norm());      // multiplicative norm
    CHECK(!(NosNum{2, 4}).invertible());
}

void test_layer() {
    nos::State s{1, 2, 3, 4, 5, 6, 7, 8}, t = s;
    nos::q::nos_layer(t);
    CHECK(t != s);
    nos::q::nos_layer_inverse(t);
    CHECK(t == s);
}

void test_hash_mac() {
    const auto h1 = nos::q::hash(nos::as_bytes("abc"));
    const auto h2 = nos::q::hash(nos::as_bytes("abd"));
    CHECK(h1 != h2);
    CHECK(h1 == nos::q::hash(nos::as_bytes("abc")));
    const auto x = nos::q::xof(nos::as_bytes("abc"), 100);
    CHECK(x.size() == 100);
    const auto cls = nos::hash(nos::as_bytes("abc"));
    CHECK(!std::equal(cls.begin(), cls.end(), h1.begin()));   // separate profile
    nos::Key k{}; k[0] = 7;
    const auto t = nos::q::mac(k, nos::as_bytes("msg"));
    CHECK(nos::q::mac_verify(k, nos::as_bytes("msg"), t));
    CHECK(!nos::q::mac_verify(k, nos::as_bytes("msh"), t));
}

void test_aead() {
    const nos::Key k = nos::random_key();
    nos::q::Nonce n{}; n[5] = 9;
    const nos::Bytes ad = {1, 2, 3};
    for (std::size_t len : {0u, 1u, 15u, 16u, 17u, 31u, 32u, 100u}) {
        nos::Bytes pt(len);
        for (std::size_t i = 0; i < len; ++i) pt[i] = static_cast<std::uint8_t>(i * 7);
        const auto ct = nos::q::seal(k, n, ad, pt);
        CHECK(ct.size() == len + nos::q::kTagSize);
        auto back = nos::q::open(k, n, ad, ct);
        CHECK(back && *back == pt);
        for (std::size_t bit = 0; bit < ct.size() * 8; bit += 5) {
            auto bad = ct; bad[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
            CHECK(!nos::q::open(k, n, ad, bad));
        }
        CHECK(!nos::q::open(k, n, nos::Bytes{1, 2}, ct));
        nos::Key k2 = k; k2[31] ^= 1;
        CHECK(!nos::q::open(k2, n, ad, ct));
    }
    const auto w = nos::q::seal_auto(k, {}, nos::as_bytes("hello"));
    auto o = nos::q::open_auto(k, {}, w);
    CHECK(o && o->size() == 5);
}

void test_pwhash2() {
    const nos::PwParams p{64, 2};
    const auto enc = nos::pwhash2_encode("secret", p);
    CHECK(enc.starts_with("$nos2.1$"));
    CHECK(nos::pwhash2_verify("secret", enc));
    CHECK(!nos::pwhash2_verify("secreT", enc));
    CHECK(!nos::pwhash_verify("secret", enc));     // v1 parser rejects v2
    const nos::Bytes salt(16, 1);
    CHECK(nos::pwhash2(nos::as_bytes("a"), salt, p) != nos::pwhash(nos::as_bytes("a"), salt, p));
}

void test_sign_persisted() {
    auto s = nos::sig::Signer::generate(3);
    const auto pk = s.public_key();
    nos::Bytes saved;
    const auto sig = s.sign_persisted(nos::as_bytes("m"), [&](nos::ByteView st) {
        saved.assign(st.begin(), st.end()); return true; });
    CHECK(nos::sig::verify(pk, nos::as_bytes("m"), sig));
    CHECK(saved == s.export_state());              // persisted state == state after signing
    const auto before = s.remaining();
    bool threw = false;
    try { (void)s.sign_persisted(nos::as_bytes("x"), [](nos::ByteView) { return false; }); }
    catch (const std::runtime_error&) { threw = true; }
    CHECK(threw);
    CHECK(s.remaining() == before - 1);            // index burned, never reused
}
}  // namespace

int main() {
    test_nosnum();
    test_layer();
    test_hash_mac();
    test_aead();
    test_pwhash2();
    test_sign_persisted();
    std::printf(failures ? "test_q: %d FAILED\n" : "test_q: OK (%d)\n", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
