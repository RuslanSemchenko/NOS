// Parsers (hex, base64, password-hash strings, container format) must reject garbage safely.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
#include "nos/file.hpp"
#include "nos/pwhash.hpp"
#include "nos/util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* d, std::size_t n) {
    const std::string_view sv(reinterpret_cast<const char*>(d), n);
    if (auto h = nos::from_hex(sv)) {
        std::string lower(sv);
        for (auto& c : lower) if (c >= 'A' && c <= 'F') c = char(c - 'A' + 'a');
        if (nos::to_hex(*h) != lower) __builtin_trap();
    }
    if (auto b = nos::from_base64(sv)) if (nos::to_base64(*b) != sv) __builtin_trap();   // canonical
    (void)nos::pwhash_verify("pw", sv, 64);
    std::istringstream in{std::string(sv)};
    std::ostringstream out;
    (void)nos::decrypt_stream(in, out, "pw", 64);
    return 0;
}
