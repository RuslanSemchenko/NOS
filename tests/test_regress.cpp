// Regression tests for audit findings.
#include <cstdio>
#include <sstream>
#include <stdexcept>
#include <streambuf>

#include "nos/nos_all.hpp"

using namespace nos;
static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

template <class F> static bool throws(F f) {
    try { f(); } catch (const std::exception&) { return true; }
    return false;
}
struct BrokenBuf : std::streambuf {
    int_type underflow() override { throw std::runtime_error("io"); }
};

int main() {
    // Domain byte cannot be cancelled by message bytes.
    const Bytes m(32, 'A');
    for (std::size_t i = 0; i < 32; ++i) {
        Bytes m2 = m;
        m2[i] ^= kDomHash ^ kDomXof;
        CHECK(to_hex(hash(m)) != to_hex(xof(m2, 32)));
    }
    // Passes accepted on write are accepted on read.
    CHECK(throws([] { pwhash_encode("pw", {8, kMaxStoredPasses + 1}); }));
    CHECK(throws([] { pwhash2_encode("pw", {8, kMaxStoredPasses + 1}); }));
    CHECK(pwhash_verify("pw", pwhash_encode("pw", {8, kMaxStoredPasses})));
    {
        std::stringstream in("data"), enc, dec;
        FileOptions o;
        o.pw = {8, kMaxStoredPasses + 1};
        CHECK(throws([&] { encrypt_stream(in, enc, "pw", o); }));
        o.pw.passes = kMaxStoredPasses;
        encrypt_stream(in, enc, "pw", o);
        CHECK(decrypt_stream(enc, dec, "pw"));
        CHECK(dec.str() == "data");
    }
    // Read errors are errors, not end of file.
    {
        BrokenBuf b;
        std::istream in(&b);
        std::stringstream out;
        CHECK(throws([&] { encrypt_stream(in, out, "pw", {{8, 1}, 64}); }));
    }
    // Corrupted signer state (e.g. a lowered index) is rejected.
    {
        auto s = sig::Signer::generate(2);
        s.sign(m);
        Bytes st = s.export_state();
        CHECK(sig::Signer::import_state(st).has_value());
        st[2] ^= 1;
        CHECK(!sig::Signer::import_state(st));
    }
    if (g_fail) return 1;
    std::puts("test_regress: all passed");
    return 0;
}
