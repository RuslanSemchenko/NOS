#include "nos/file.hpp"

#include <cstring>
#include <istream>
#include <ostream>
#include <stdexcept>

#include "nos/random.hpp"
#include "nos/stream.hpp"

namespace nos {
namespace {

constexpr char kMagic[4] = {'N', 'O', 'S', 'F'};
constexpr std::size_t kHeader = 4 + 1 + 4 + 4 + 4 + 16 + 8;   // 41 bytes
constexpr std::uint32_t kMaxChunk = 1u << 24;

std::size_t read_block(std::istream& in, Bytes& buf, std::size_t n) {
    buf.resize(n);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    // A read error must never look like end of file.
    if (in.bad() || (in.fail() && !in.eof())) throw std::runtime_error("nos: read failed");
    buf.resize(static_cast<std::size_t>(in.gcount()));
    return buf.size();
}

}  // namespace

void encrypt_stream(std::istream& in, std::ostream& out, std::string_view password,
                    const FileOptions& opt) {
    if (opt.chunk_size < 1 || opt.chunk_size > kMaxChunk)
        throw std::invalid_argument("nos: bad chunk size");
    if (opt.pw.passes > kMaxStoredPasses)
        throw std::invalid_argument("nos: passes above the decrypt limit");
    std::array<std::uint8_t, 16> salt{};
    StreamNonce base{};
    random_bytes(salt);
    random_bytes(base);

    std::uint8_t h[kHeader];
    std::memcpy(h, kMagic, 4);
    h[4] = 2;
    store32(h + 5, opt.pw.memory_kib);
    store32(h + 9, opt.pw.passes);
    store32(h + 13, opt.chunk_size);
    std::memcpy(h + 17, salt.data(), 16);
    std::memcpy(h + 33, base.data(), 8);
    out.write(reinterpret_cast<const char*>(h), kHeader);

    Key key = pwhash(as_bytes(password), salt, opt.pw);
    StreamSealer sealer(key, base);
    wipe(key.data(), key.size());
    wipe(salt.data(), salt.size());

    Bytes cur, next;
    read_block(in, cur, opt.chunk_size);
    for (;;) {
        read_block(in, next, opt.chunk_size);
        const bool last = next.empty();
        const Bytes ct = sealer.seal_chunk(cur, ByteView(h, kHeader), last);
        out.write(reinterpret_cast<const char*>(ct.data()), static_cast<std::streamsize>(ct.size()));
        wipe(cur.data(), cur.size());
        if (last) break;
        cur.swap(next);
    }
    wipe(base.data(), base.size());
    if (!out) throw std::runtime_error("nos: write failed");
}

bool decrypt_stream(std::istream& in, std::ostream& out, std::string_view password,
                    std::uint32_t max_memory_kib) {
    std::uint8_t h[kHeader];
    in.read(reinterpret_cast<char*>(h), kHeader);
    if (in.gcount() != static_cast<std::streamsize>(kHeader)) return false;
    if (std::memcmp(h, kMagic, 4) != 0 || h[4] != 2) return false;
    FileOptions opt;
    opt.pw.memory_kib = load32(h + 5);
    opt.pw.passes = load32(h + 9);
    opt.chunk_size = load32(h + 13);
    if (opt.pw.memory_kib < 8 || opt.pw.memory_kib > max_memory_kib || opt.pw.passes < 1 ||
        opt.pw.passes > kMaxStoredPasses || opt.chunk_size < 1 || opt.chunk_size > kMaxChunk)
        return false;
    StreamNonce base{};
    std::memcpy(base.data(), h + 33, 8);

    Key key = pwhash(as_bytes(password), ByteView(h + 17, 16), opt.pw);
    StreamOpener opener(key, base);
    wipe(key.data(), key.size());
    wipe(base.data(), base.size());

    const std::size_t block = std::size_t(opt.chunk_size) + kTagSize;
    Bytes cur, next;
    read_block(in, cur, block);
    for (;;) {
        read_block(in, next, block);
        const bool last = next.empty();
        if (cur.size() < kTagSize) {
            wipe(cur.data(), cur.size());
            wipe(next.data(), next.size());
            return false;
        }
        auto pt = opener.open_chunk(cur, ByteView(h, kHeader), last);
        wipe(cur.data(), cur.size());
        if (!pt) {
            wipe(next.data(), next.size());
            return false;
        }
        out.write(reinterpret_cast<const char*>(pt->data()), static_cast<std::streamsize>(pt->size()));
        wipe(pt->data(), pt->size());
        if (last) return static_cast<bool>(out);
        cur.swap(next);
    }
}

}  // namespace nos
