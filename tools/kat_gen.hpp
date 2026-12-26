#pragma once
// Deterministic known-answer vectors for NOS-P, NOS-PQ and NOS-512Q (see SPEC.md).
// Shared by tools/nos_kat (prints them) and tests/test_kat (compares with tests/kat.txt).
#include <cstdio>
#include <string>

#include "nos/hash.hpp"
#include "nos/nos.hpp"
#include "nos/permutation.hpp"
#include "nos/siv.hpp"
#include "nos/q.hpp"

namespace nos::kat {

inline std::string hex(const std::uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
inline std::string hex_state(const State& s) {
    std::uint8_t b[64];
    for (int i = 0; i < 8; ++i) store64(b + 8 * i, s[i]);
    return hex(b, 64);
}
inline Bytes seq(std::size_t n) { Bytes b(n); for (std::size_t i = 0; i < n; ++i) b[i] = std::uint8_t(i); return b; }

inline std::string generate() {
    std::string o;
    auto line = [&](const std::string& k, const std::string& v) { o += k + " = " + v + "\n"; };
    State z{}, c{0, 1, 2, 3, 4, 5, 6, 7};
    { State s = z; permute(s); line("NOS-P(0)", hex_state(s)); }
    { State s = c; permute(s); line("NOS-P(0..7)", hex_state(s)); }
    { State s = c; permute(s, 1); line("NOS-P_r1(0..7)", hex_state(s)); }
    { State s = z; q::permute(s); line("NOS-PQ(0)", hex_state(s)); }
    { State s = c; q::permute(s); line("NOS-PQ(0..7)", hex_state(s)); }
    for (std::size_t n : {0u, 3u, 16u, 17u, 200u}) {
        const Bytes m = seq(n);
        const auto h = q::hash(m);
        line("Q-HASH(seq" + std::to_string(n) + ")", hex(h.data(), h.size()));
    }
    const Bytes x = q::xof(seq(5), 80);
    line("Q-XOF(seq5,80)", hex(x.data(), x.size()));
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = std::uint8_t(0x40 + i);
    const auto t = q::mac(k, seq(33));
    line("Q-MAC(k,seq33)", hex(t.data(), t.size()));
    q::Nonce n{};
    for (std::size_t i = 0; i < n.size(); ++i) n[i] = std::uint8_t(0xA0 + i);
    for (std::size_t len : {0u, 15u, 16u, 47u}) {
        const Bytes ct = q::seal(k, n, seq(7), seq(len));
        line("Q-AEAD(k,n,ad=seq7,pt=seq" + std::to_string(len) + ")", hex(ct.data(), ct.size()));
    }
    // Classic NOS-512 profile.
    Nonce cn{};
    for (std::size_t i = 0; i < cn.size(); ++i) cn[i] = std::uint8_t(0xA0 + i);
    for (std::size_t len : {0u, 31u, 32u, 70u}) {
        const std::string id = "(seq" + std::to_string(len) + ")";
        const auto h = hash(seq(len));
        line("HASH" + id, hex(h.data(), h.size()));
        const Bytes xo = xof(seq(len), 40);
        line("XOF" + id, hex(xo.data(), xo.size()));
        const auto tg = mac(k, seq(len));
        line("MAC" + id, hex(tg.data(), tg.size()));
        const auto ct = seal(k, cn, seq(7), seq(len));
        line("AEAD" + id, hex(ct.data(), ct.size()));
        const auto sv = seal_siv(k, seq(7), seq(len));
        line("SIV" + id, hex(sv.data(), sv.size()));
    }
    return o;
}

}  // namespace nos::kat
