#include <algorithm>
#include <cmath>
#include <cstdio>
#include <random>
#include <sstream>
#include <stdexcept>

#include "nos/nos_all.hpp"

#ifndef KAT_HASH_EMPTY
#define KAT_HASH_EMPTY "ecbae670099b4be3b8289d4a8060107a018becc31c5b77eb55a74aa1dbcf97e8"
#endif
#ifndef KAT_HASH_ABC
#define KAT_HASH_ABC "b702365ea79c70ef771c9e6a6d471d2d6a74028f238d2383c6f70dde2264149d"
#endif
#ifndef KAT_SIG_PK
#define KAT_SIG_PK "0214316d3b0f93776e377a17662817caa2823c5cb304f111153f892bb6c267b47d2b33ce4fb9217d170b599b2bd5e3f5547ef358d5b91425f93d0e86659065843d"
#endif
#ifndef KAT_PW
#define KAT_PW "d1b2b11c181c98feade3c1b1d311dbf6583637500469a80153cbb3e3bc2604ec"
#endif

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

using namespace nos;
static std::mt19937_64 g(0xFEA7);
static Bytes rnd(std::size_t n) { Bytes b(n); for (auto& x : b) x = std::uint8_t(g()); return b; }
static Key rkey() { Key k; for (auto& x : k) x = std::uint8_t(g()); return k; }
static int popdiff(ByteView a, ByteView b) {
    int d = 0; for (std::size_t i = 0; i < a.size(); ++i) d += std::popcount(unsigned(a[i] ^ b[i])); return d; //-V1026
}

static void test_encoding() {
    for (std::size_t n = 0; n < 100; ++n) {
        auto b = rnd(n);
        CHECK(from_hex(to_hex(b)) == b);
        CHECK(from_base64(to_base64(b)) == b);
    }
    CHECK(to_base64(as_bytes("Man")) == "TWFu");
    CHECK(to_base64(as_bytes("Ma")) == "TWE=");
    CHECK(to_base64(as_bytes("M")) == "TQ==");
    CHECK(from_hex("AbCd") == Bytes({0xAB, 0xCD}));
    for (auto bad : {"abc", "zz", "a g"}) CHECK(!from_hex(bad));
    for (auto bad : {"TQ=", "TQ==x", "TR==", "TWF=", "=AAA", "T===", "TW E", "TQ=A"}) CHECK(!from_base64(bad));
    CHECK(ct_equal(as_bytes("abc"), as_bytes("abc")));
    CHECK(!ct_equal(as_bytes("abc"), as_bytes("abd")));
    CHECK(!ct_equal(as_bytes("abc"), as_bytes("ab")));
}

static void test_hash() {
    const std::string e = to_hex(hash(ByteView{})), a = to_hex(hash("abc"));
    std::printf("hash(\"\")    = %s\nhash(\"abc\") = %s\n", e.c_str(), a.c_str());
    CHECK(e == KAT_HASH_EMPTY); CHECK(a == KAT_HASH_ABC);
    CHECK(e != a);
    // incremental == one-shot for every split point
    const Bytes m = rnd(200);
    const auto whole = hash(m);
    for (std::size_t s = 0; s <= m.size(); s += 7) {
        Hasher h; h.update(ByteView(m.data(), s)); h.update(ByteView(m.data() + s, m.size() - s));
        CHECK(h.finish() == whole);
    }
    // block-boundary lengths are all distinct
    std::vector<Digest> seen;
    for (std::size_t n : {0, 1, 31, 32, 33, 63, 64, 65}) { Bytes z(n, 0); seen.push_back(hash(z)); }
    for (std::size_t i = 0; i < seen.size(); ++i) for (std::size_t j = 0; j < i; ++j) CHECK(seen[i] != seen[j]);
    // avalanche
    double tot = 0; const int T = 1000;
    for (int t = 0; t < T; ++t) {
        auto x = rnd(48); auto y = x; y[g() % 48] ^= std::uint8_t(1u << (g() % 8));
        tot += popdiff(hash(x), hash(y));
    }
    std::printf("hash avalanche: %.2f / 256 bits\n", tot / T);
    CHECK(std::fabs(tot / T - 128) < 2);
    // xof: prefix property + domain separation from hash
    const auto x64 = xof(as_bytes("abc"), 64), x32 = xof(as_bytes("abc"), 32);
    CHECK(std::equal(x32.begin(), x32.end(), x64.begin()));
    CHECK(!std::equal(x32.begin(), x32.end(), hash("abc").begin()));
    CHECK(xof(as_bytes("abc"), 1000).size() == 1000);
}

static void test_mac_kdf() {
    const Key k = rkey(); const Bytes m = rnd(77);
    const auto t = mac(k, m);
    CHECK(mac_verify(k, m, t));
    for (std::size_t i = 0; i < 256; ++i) { auto tt = t; tt[i / 8] ^= std::uint8_t(1u << (i % 8)); CHECK(!mac_verify(k, m, tt)); }
    auto m2 = m; m2[3] ^= 1; CHECK(!mac_verify(k, m2, t));
    auto k2 = k; k2[0] ^= 1; CHECK(!mac_verify(k2, m, t));
    CHECK(!mac_verify(k, m, ByteView(t.data(), 16)));
    // length-prefix framing distinguishes messages that share ambiguous concatenations
    CHECK(mac(k, as_bytes("abc")) != mac(k, Bytes{'a', 'b', 0, 'c'}));
    CHECK(kdf(k, "a", 32) != kdf(k, "b", 32));
    CHECK(kdf(k, "a", 32) == kdf(k, "a", 32)); //-V501
    const auto d1 = kdf(k, "ctx", 32), d2 = kdf(k, "ctx", 64);
    CHECK(!std::equal(d1.begin(), d1.end(), d2.begin()));   // length is bound into the derivation
    bool threw = false;
    try { (void)kdf(k, "x", 0x100001u); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
}

static void test_drbg() {
    const Bytes seed = rnd(32);
    Drbg a(seed), b(seed);
    CHECK(a.bytes(100) == b.bytes(100));
    CHECK(a.bytes(100) == b.bytes(100));
    b.reseed(as_bytes("more"));
    CHECK(a.bytes(32) != b.bytes(32));
    Drbg os1, os2;
    CHECK(os1.bytes(32) != os2.bytes(32));
    Drbg d(seed);
    std::size_t ones = 0, total = 1 << 20;
    const Bytes big = d.bytes(total);
    for (auto x : big) ones += std::popcount(unsigned(x));
    CHECK(std::fabs(double(ones) / (total * 8.0) - 0.5) < 0.001);
    unsigned hist[7] = {};
    for (int i = 0; i < 70000; ++i) { auto v = d.uniform(7); CHECK(v < 7); if (v < 7) ++hist[v]; }
    for (auto h : hist) CHECK(h > 9500 && h < 10500);
    CHECK(d.uniform(0) == 0 && d.uniform(1) == 0);
}

static void test_pwhash() {
    const PwParams p{64, 2};
    const auto salt = as_bytes("somesalt12345678");
    const auto h1 = pwhash(as_bytes("pw"), salt, p);
    std::printf("pwhash KAT = %s\n", to_hex(h1).c_str());
    CHECK(to_hex(h1) == KAT_PW);
    CHECK(h1 == pwhash(as_bytes("pw"), salt, p));
    CHECK(h1 != pwhash(as_bytes("pW"), salt, p));
    CHECK(h1 != pwhash(as_bytes("pw"), as_bytes("somesalt12345679"), p));
    CHECK(h1 != pwhash(as_bytes("pw"), salt, {64, 3}));
    CHECK(h1 != pwhash(as_bytes("pw"), salt, {72, 2}));
    const auto enc = pwhash_encode("correct horse", p);
    CHECK(enc.starts_with("$nos1.1$m=64,t=2$"));
    CHECK(pwhash_verify("correct horse", enc));
    CHECK(!pwhash_verify("wrong", enc));
    CHECK(!pwhash_verify("correct horse", enc, 32));          // memory above caller's cap
    for (std::string_view bad : {"", "$nos1.1$", "$nos1.1$m=64,t=2$ab$cd", "$nos1.1$m=x,t=2$00$00",
                                 "$nos2$m=64,t=2$0011223344556677$00"})
        CHECK(!pwhash_verify("x", bad));
    auto tampered = enc; tampered.back() = tampered.back() == '0' ? '1' : '0';
    CHECK(!pwhash_verify("correct horse", tampered));
    bool threw = false; try { pwhash(as_bytes("x"), as_bytes("short"), p); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
    threw = false; try { pwhash(as_bytes("x"), salt, {4, 1}); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
}

static void test_stream() {
    const Key k = rkey(); StreamNonce base{}; for (auto& x : base) x = std::uint8_t(g());
    const Bytes ad = rnd(5);
    std::vector<Bytes> pts = {rnd(100), rnd(100), rnd(7)}, cts;
    { StreamSealer s(k, base); for (std::size_t i = 0; i < 3; ++i) cts.push_back(s.seal_chunk(pts[i], ad, i == 2));
      bool threw = false; try { s.seal_chunk(pts[0], ad, false); } catch (const std::logic_error&) { threw = true; } CHECK(threw); }
    { StreamOpener o(k, base); for (std::size_t i = 0; i < 3; ++i) { auto p = o.open_chunk(cts[i], ad, i == 2); CHECK(p && *p == pts[i]); } }
    { StreamOpener o(k, base); CHECK(!o.open_chunk(cts[1], ad, false)); }                       // reorder
    { StreamOpener o(k, base); CHECK(o.open_chunk(cts[0], ad, false)); CHECK(!o.open_chunk(cts[1], ad, true)); } // truncation
    { StreamOpener o(k, base); CHECK(o.open_chunk(cts[0], ad, false)); CHECK(o.open_chunk(cts[1], ad, false));
      CHECK(o.open_chunk(cts[2], ad, true)); CHECK(!o.open_chunk(cts[2], ad, false)); }          // extension
    { StreamOpener o(k, base); CHECK(!o.open_chunk(cts[0], rnd(5), false)); }                    // AD binding
}

static void test_file() {
    FileOptions opt; opt.pw = {64, 1}; opt.chunk_size = 1000;
    for (std::size_t n : {std::size_t(0), std::size_t(1), std::size_t(999), std::size_t(1000), std::size_t(1001), std::size_t(3500)}) {
        const Bytes data = rnd(n);
        std::stringstream in(std::string(data.begin(), data.end())), enc;
        encrypt_stream(in, enc, "pw", opt);
        const std::string ct = enc.str();
        { std::stringstream i2(ct), out; CHECK(decrypt_stream(i2, out, "pw")); CHECK(out.str() == std::string(data.begin(), data.end())); }
        { std::stringstream i2(ct), out; CHECK(!decrypt_stream(i2, out, "wrong")); }
        if (n == 3500) {
            for (std::size_t i = 0; i < ct.size(); ++i) {           // every single byte flipped -> rejected
                std::string t = ct; t[i] = char(t[i] ^ 1);
                std::stringstream i2(t), out; CHECK(!decrypt_stream(i2, out, "pw"));
            }
            for (std::size_t len = 0; len < ct.size(); ++len) {     // every truncation -> rejected
                std::stringstream i2(ct.substr(0, len)), out; CHECK(!decrypt_stream(i2, out, "pw"));
            }
            for (std::size_t extra : {std::size_t(1), std::size_t(16), std::size_t(1016)}) {
                std::stringstream i2(ct + std::string(extra, 'x')), out; CHECK(!decrypt_stream(i2, out, "pw"));
            }
        }
    }
    std::stringstream in("x"), enc;
    encrypt_stream(in, enc, "pw", opt);
    std::stringstream i2(enc.str()), out;
    CHECK(!decrypt_stream(i2, out, "pw", 32));                      // header asks for more memory than allowed
}

static void test_siv() {
    const Key k = rkey();
    for (std::size_t n = 0; n < 100; n += 3) {
        const Bytes pt = rnd(n), ad = rnd(n % 13);
        const auto c = seal_siv(k, ad, pt);
        CHECK(c == seal_siv(k, ad, pt));                           // deterministic
        auto p = open_siv(k, ad, c); CHECK(p && *p == pt);
        for (std::size_t i = 0; i < c.size(); i += 5) { auto t = c; t[i] ^= 1; CHECK(!open_siv(k, ad, t)); }
        auto ad2 = ad; ad2.push_back(0); CHECK(!open_siv(k, ad2, c));
        auto k2 = k; k2[1] ^= 1; CHECK(!open_siv(k2, ad, c));
    }
    CHECK(seal_siv(k, {}, rnd(10)) != seal_siv(k, {}, rnd(10))); //-V501
    CHECK(!open_siv(k, {}, rnd(5)));
}

static void test_shamir() {
    Drbg rng(rnd(32));
    const Bytes secret = rnd(40);
    auto sh = shamir_split(secret, 3, 5, rng);
    CHECK(sh.size() == 5);
    for (unsigned mask = 0; mask < 32; ++mask) {
        std::vector<Share> sub; for (unsigned i = 0; i < 5; ++i) if (mask >> i & 1) sub.push_back(sh[i]);
        auto r = shamir_combine(sub);
        if (sub.size() >= 3) CHECK(r && *r == secret); else CHECK(!r);
    }
    auto bad = sh; bad[0].y[3] ^= 1;
    CHECK(!shamir_combine(std::span<const Share>(bad.data(), 3)));
    auto dup = std::vector<Share>{sh[0], sh[0], sh[1]}; CHECK(!shamir_combine(dup));
    CHECK(shamir_split(Bytes{}, 2, 2, rng).size() == 2);
    bool threw = false; try { shamir_split(secret, 1, 3, rng); } catch (const std::invalid_argument&) { threw = true; } CHECK(threw);
    threw = false; try { shamir_split(secret, 4, 3, rng); } catch (const std::invalid_argument&) { threw = true; } CHECK(threw);
    // information-theoretic sanity: a single share byte is uniform across many splits (k=2)
    unsigned cnt[256] = {};
    for (int i = 0; i < 25600; ++i) { auto s = shamir_split(as_bytes("A"), 2, 2, rng); ++cnt[s[0].y[0]]; }
    double chi = 0; for (auto c : cnt) chi += (c - 100.0) * (c - 100.0) / 100.0;
    std::printf("shamir single-share chi2 = %.1f (255 dof)\n", chi);
    CHECK(chi > 170 && chi < 360);
}

static void test_ratchet() {
    const Key root = rkey();
    Ratchet a(root), b(root);
    std::vector<Key> ka;
    for (int i = 0; i < 50; ++i) { ka.push_back(a.next_message_key()); CHECK(ka.back() == b.next_message_key()); }
    for (std::size_t i = 0; i < ka.size(); ++i) for (std::size_t j = 0; j < i; ++j) CHECK(ka[i] != ka[j]);
    CHECK(a.index() == 50);
}

static void test_sig() {
    Bytes seed = rnd(32);
    auto s = sig::Signer::from_seed(seed, 3);
    const Bytes pk = s.public_key();
    CHECK(pk.size() == sig::kPublicKeySize);
    std::printf("sig public key (h=3) = %s\n", to_hex(pk).c_str());
    CHECK(to_hex(pk) == to_hex(sig::Signer::from_seed(seed, 3).public_key()));   // deterministic
    CHECK(s.remaining() == 8);
    std::vector<Bytes> sigs;
    for (int i = 0; i < 8; ++i) {
        const Bytes m = rnd(10 + i);
        sigs.push_back(s.sign(m));
        CHECK(sigs.back().size() == sig::signature_size(3));
        CHECK(sig::verify(pk, m, sigs.back()));
        auto m2 = m; m2[0] ^= 1; CHECK(!sig::verify(pk, m2, sigs.back()));
    }
    bool threw = false; try { s.sign(as_bytes("x")); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && s.remaining() == 0);
    // flip every byte of a signature
    const Bytes m = rnd(32);
    auto t = sig::Signer::from_seed(seed, 3);
    const Bytes sg = t.sign(m);
    for (std::size_t i = 0; i < sg.size(); ++i) { auto bad = sg; bad[i] ^= 0x80; CHECK(!sig::verify(pk, m, bad)); }
    CHECK(!sig::verify(pk, m, ByteView(sg.data(), sg.size() - 1)));
    CHECK(!sig::verify(pk, m, Bytes{}));
    auto pk2 = pk; pk2[5] ^= 1; CHECK(!sig::verify(pk2, m, sg));
    auto pk3 = pk; pk3[0] = 4; CHECK(!sig::verify(pk3, m, sg));
    CHECK(!sig::verify(Bytes(10), m, sg));
    // state export/import continues without index reuse
    auto a = sig::Signer::from_seed(seed, 3);
    a.sign(as_bytes("one")); a.sign(as_bytes("two"));
    auto b = sig::Signer::import_state(a.export_state());
    CHECK(b && b->remaining() == 6 && b->public_key() == pk);
    if (b) {
        const Bytes s3 = b->sign(as_bytes("three"));
        CHECK(sig::verify(pk, as_bytes("three"), s3) && load32(s3.data()) == 2);
    }
    CHECK(!sig::Signer::import_state(Bytes(41)));
    auto st = a.export_state(); st[1] = 40; CHECK(!sig::Signer::import_state(st));
    // two different messages must never share a one-time key: signer indices are distinct
    CHECK(load32(sigs[0].data()) == 0 && load32(sigs[7].data()) == 7);
    // known-answer test: fixed seed 00..1f, height 2
    { Bytes fixed(32); for (std::size_t i = 0; i < 32; ++i) fixed[i] = std::uint8_t(i);
      auto f = sig::Signer::from_seed(fixed, 2);
      std::printf("sig KAT pk = %s\n", to_hex(f.public_key()).c_str());
      CHECK(to_hex(f.public_key()) == KAT_SIG_PK); }
    // key generation with the OS RNG gives distinct keys
    CHECK(sig::Signer::generate(2).public_key() != sig::Signer::generate(2).public_key()); //-V501
}

int main() {
    test_encoding(); test_hash(); test_mac_kdf(); test_drbg(); test_pwhash();
    test_stream(); test_file(); test_siv(); test_shamir(); test_ratchet(); test_sig();
    std::printf(g_fail ? "FAILED (%d)\n" : "ALL OK\n", g_fail);
    return g_fail ? 1 : 0;
}
