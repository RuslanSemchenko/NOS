#include "nos/random.hpp"

#include <stdexcept>

#if defined(_WIN32)
  #include <windows.h>
  #include <bcrypt.h>
  #if defined(_MSC_VER)
    #pragma comment(lib, "bcrypt.lib")
  #endif
#elif defined(__linux__)
  #include <sys/random.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
  #include <stdlib.h>
#else
  #include <fstream>
#endif

namespace nos {
void random_bytes(std::span<std::uint8_t> out) {
#if defined(_WIN32)
    if (BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("BCryptGenRandom failed");
#elif defined(__linux__)
    std::size_t off = 0;
    while (off < out.size()) {
        ssize_t r = getrandom(out.data() + off, out.size() - off, 0);
        if (r <= 0) throw std::runtime_error("getrandom failed");
        off += static_cast<std::size_t>(r);
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out.data(), out.size());
#else
    std::ifstream f("/dev/urandom", std::ios::binary);
    if (!f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size())))
        throw std::runtime_error("/dev/urandom failed");
#endif
}
}  // namespace nos
