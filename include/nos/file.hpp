#pragma once
// Password-based file/stream encryption ("NOSF" container v1).
#include <cstdint>
#include <iosfwd>
#include <string_view>

#include "nos/pwhash.hpp"

namespace nos {

struct FileOptions {
    PwParams pw{};
    std::uint32_t chunk_size = 65536;   // 1 .. 16 MiB
};

void encrypt_stream(std::istream& in, std::ostream& out, std::string_view password,
                    const FileOptions& opt = {});
// Returns false on wrong password, tampering, truncation or malformed header.
// On false, bytes already written to `out` must be discarded.
bool decrypt_stream(std::istream& in, std::ostream& out, std::string_view password,
                    std::uint32_t max_memory_kib = 1u << 18);

}  // namespace nos
