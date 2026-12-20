#include "nos/util.hpp"

namespace nos {

std::string to_hex(ByteView in) {
    static constexpr char d[] = "0123456789abcdef";
    std::string o; o.reserve(in.size() * 2);
    for (auto b : in) { o += d[b >> 4]; o += d[b & 15]; }
    return o;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Bytes> from_hex(std::string_view s) {
    if (s.size() % 2) return std::nullopt;
    Bytes o(s.size() / 2);
    for (std::size_t i = 0; i < o.size(); ++i) {
        int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return std::nullopt;
        o[i] = static_cast<std::uint8_t>(a * 16 + b);
    }
    return o;
}

static constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string to_base64(ByteView in) {
    std::string o; o.reserve((in.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        std::uint32_t v = (std::uint32_t(in[i]) << 16) | (std::uint32_t(in[i + 1]) << 8) | in[i + 2];
        o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; o += kB64[(v >> 6) & 63]; o += kB64[v & 63];
    }
    if (in.size() - i == 1) {
        std::uint32_t v = std::uint32_t(in[i]) << 16;
        o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; o += "==";
    } else if (in.size() - i == 2) {
        std::uint32_t v = (std::uint32_t(in[i]) << 16) | (std::uint32_t(in[i + 1]) << 8);
        o += kB64[v >> 18]; o += kB64[(v >> 12) & 63]; o += kB64[(v >> 6) & 63]; o += '=';
    }
    return o;
}

std::optional<Bytes> from_base64(std::string_view s) {
    if (s.size() % 4) return std::nullopt;
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    Bytes o; o.reserve(s.size() / 4 * 3);
    for (std::size_t i = 0; i < s.size(); i += 4) {
        const bool last = i + 4 == s.size();
        int a = val(s[i]), b = val(s[i + 1]);
        if (a < 0 || b < 0) return std::nullopt;
        if (last && s[i + 2] == '=') {
            if (s[i + 3] != '=' || (b & 15)) return std::nullopt;       // canonical padding bits
            o.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
            break;
        }
        int c = val(s[i + 2]);
        if (c < 0) return std::nullopt;
        if (last && s[i + 3] == '=') {
            if (c & 3) return std::nullopt;
            o.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
            o.push_back(static_cast<std::uint8_t>((b << 4) | (c >> 2)));
            break;
        }
        int d = val(s[i + 3]);
        if (d < 0) return std::nullopt;
        o.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
        o.push_back(static_cast<std::uint8_t>((b << 4) | (c >> 2)));
        o.push_back(static_cast<std::uint8_t>((c << 6) | d));
    }
    return o;
}

}  // namespace nos
