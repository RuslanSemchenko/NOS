#pragma once
#include <cstdint>
#include <span>

namespace nos {
// Fills the buffer from the OS CSPRNG. Throws std::runtime_error on failure.
void random_bytes(std::span<std::uint8_t> out);
}
