#include "nos/pwhash.hpp"

#include <charconv>
#include <stdexcept>

#include "nos/q.hpp"
#include "nos/random.hpp"

namespace nos {

Digest pwhash(ByteView password, ByteView salt, PwParams p) {
    if (p.memory_kib < 8 || p.memory_kib > (1u << 22) || p.passes < 1 || p.passes > 64 ||
        salt.size() < 8)
        throw std::invalid_argument("nos::pwhash: bad parameters");

    Sponge sp(kDomPw);
    sp.absorb_lv(password);
    sp.absorb_lv(salt);
    sp.absorb_u32(p.memory_kib);
    sp.absorb_u32(p.passes);
    std::array<std::uint8_t, 64> seed{};
    sp.squeeze(seed);

    const std::size_t n = std::size_t(p.memory_kib) * 16;   // 64-byte blocks
    std::vector<State> b(n);
    for (int l = 0; l < 8; ++l) b[0][l] = load64(seed.data() + 8 * l);
    wipe(seed.data(), seed.size());

    for (std::uint32_t pass = 0; pass < p.passes; ++pass) {
        for (std::size_t i = (pass == 0 ? 1 : 0); i < n; ++i) {
            const State prev = b[(i + n - 1) % n];
            std::size_t j;
            if (pass == 0) {                       // password-independent addressing
                std::uint64_t x = i;
                j = static_cast<std::size_t>(detail::mix64(x) % i); //-V609
            } else {                               // data-dependent addressing
                j = static_cast<std::size_t>(prev[0] % n);
            }
            State cur = prev;
            if (j != (i + n - 1) % n)          // j == previous block would cancel to zero
                for (int l = 0; l < 8; ++l) cur[l] ^= b[j][l];
            cur[1] ^= pass;
            permute(cur);
            if (pass > 0) for (int l = 0; l < 8; ++l) cur[l] ^= b[i][l];
            b[i] = cur;
        }
    }

    Sponge fin(kDomPw);
    fin.absorb_u32(0xF1F1F1F1u);
    std::uint8_t buf[64];
    for (const std::size_t idx : {n - 1, n / 2}) {
        for (int l = 0; l < 8; ++l) store64(buf + 8 * l, b[idx][l]);
        fin.absorb(buf);
    }
    wipe(buf, sizeof buf);
    wipe(b.data(), b.size() * sizeof(State));
    Digest out{};
    fin.squeeze(out);
    return out;
}

std::string pwhash_encode(std::string_view password, PwParams p) {
    if (p.passes > kMaxStoredPasses)
        throw std::invalid_argument("nos::pwhash: passes above the verify limit");
    std::array<std::uint8_t, 16> salt{};
    random_bytes(salt);
    const Digest d = pwhash(as_bytes(password), salt, p);
    return "$nos1.1$m=" + std::to_string(p.memory_kib) + ",t=" + std::to_string(p.passes) + "$" +
           to_hex(salt) + "$" + to_hex(d);
}

namespace {
bool parse_u32(std::string_view s, std::uint32_t& v) {
    if (s.empty()) return false;
    auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    return r.ec == std::errc() && r.ptr == s.data() + s.size();
}
}  // namespace

namespace {
bool pwhash_verify_impl(std::string_view password, std::string_view enc,
                        std::uint32_t max_memory_kib, std::string_view kPrefix,
                        Digest (*fn)(ByteView, ByteView, PwParams)) {
    if (!enc.starts_with(kPrefix)) return false;
    enc.remove_prefix(kPrefix.size());
    const auto comma = enc.find(",t=");
    if (comma == std::string_view::npos) return false;
    PwParams p;
    if (!parse_u32(enc.substr(0, comma), p.memory_kib)) return false;
    enc.remove_prefix(comma + 3);
    const auto d1 = enc.find('$');
    if (d1 == std::string_view::npos || !parse_u32(enc.substr(0, d1), p.passes)) return false;
    enc.remove_prefix(d1 + 1);
    const auto d2 = enc.find('$');
    if (d2 == std::string_view::npos) return false;
    auto salt = from_hex(enc.substr(0, d2));
    auto want = from_hex(enc.substr(d2 + 1));
    if (!salt || !want || salt->size() < 8 || want->size() != kHashSize) return false;
    if (p.memory_kib < 8 || p.memory_kib > max_memory_kib || p.passes < 1 || p.passes > kMaxStoredPasses) return false;
    return ct_equal(fn(as_bytes(password), *salt, p), *want);
}
}  // namespace

bool pwhash_verify(std::string_view password, std::string_view enc, std::uint32_t max_memory_kib) {
    return pwhash_verify_impl(password, enc, max_memory_kib, "$nos1.1$m=", &pwhash);
}

Digest pwhash2(ByteView password, ByteView salt, PwParams p) {
    if (p.memory_kib < 8 || p.memory_kib > (1u << 22) || p.passes < 1 || p.passes > 64 ||
        salt.size() < 8)
        throw std::invalid_argument("nos::pwhash2: bad parameters");

    q::Sponge sp(kDomPw);
    sp.absorb_lv(password);
    sp.absorb_lv(salt);
    sp.absorb_u64(p.memory_kib);
    sp.absorb_u64(p.passes);
    std::array<std::uint8_t, 64> seed{};
    sp.squeeze(seed);

    const std::size_t n = std::size_t(p.memory_kib) * 16;
    std::vector<State> b(n);
    for (int l = 0; l < 8; ++l) b[0][l] = load64(seed.data() + 8 * l);
    wipe(seed.data(), seed.size());

    for (std::uint32_t pass = 0; pass < p.passes; ++pass) {
        for (std::size_t i = (pass == 0 ? 1 : 0); i < n; ++i) {
            const State prev = b[(i + n - 1) % n];
            const std::size_t span = pass == 0 ? i : n;
            std::size_t j;
            if (i < n / 2) {                       // password-independent half
                std::uint64_t x = (std::uint64_t{pass} << 40) ^ i;
                j = static_cast<std::size_t>(detail::mix64(x) % span); //-V609
            } else {                               // data-dependent half
                j = static_cast<std::size_t>(prev[0] % span); //-V609
            }
            State cur = prev;
            if (j != (i + n - 1) % n)          // j == previous block would cancel to zero
                for (int l = 0; l < 8; ++l) cur[l] ^= b[j][l];
            cur[1] ^= pass;
            q::permute(cur);
            if (pass > 0) for (int l = 0; l < 8; ++l) cur[l] ^= b[i][l];
            b[i] = cur;
        }
    }

    q::Sponge fin(kDomPw);
    fin.absorb_u64(0xF2F2F2F2u);
    std::uint8_t buf[64];
    for (std::size_t idx = 0; idx < n; ++idx) {    // fold every block
        for (int l = 0; l < 8; ++l) store64(buf + 8 * l, b[idx][l]);
        fin.absorb(buf);
    }
    wipe(buf, sizeof buf);
    wipe(b.data(), b.size() * sizeof(State));
    Digest out{};
    fin.squeeze(out);
    return out;
}

std::string pwhash2_encode(std::string_view password, PwParams p) {
    if (p.passes > kMaxStoredPasses)
        throw std::invalid_argument("nos::pwhash: passes above the verify limit");
    std::array<std::uint8_t, 16> salt{};
    random_bytes(salt);
    const Digest d = pwhash2(as_bytes(password), salt, p);
    return "$nos2.1$m=" + std::to_string(p.memory_kib) + ",t=" + std::to_string(p.passes) + "$" +
           to_hex(salt) + "$" + to_hex(d);
}

bool pwhash2_verify(std::string_view password, std::string_view enc, std::uint32_t max_memory_kib) {
    return pwhash_verify_impl(password, enc, max_memory_kib, "$nos2.1$m=", &pwhash2);
}

}  // namespace nos
