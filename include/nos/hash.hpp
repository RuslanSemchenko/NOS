#pragma once
// NOS-Hash (256-bit), XOF, keyed MAC and KDF.
#include "nos/nos.hpp"
#include "nos/sponge.hpp"

namespace nos {

inline constexpr std::size_t kHashSize = 32;
using Digest = Key;  // 32 bytes

class Hasher {
public:
    Hasher() : sp_(kDomHash) {}
    Hasher& update(ByteView in) { sp_.absorb(in); return *this; }
    Digest finish();
private:
    Sponge sp_;
};

Digest hash(ByteView data);
inline Digest hash(std::string_view s) { return hash(as_bytes(s)); }
Bytes xof(ByteView data, std::size_t out_len);                 // arbitrary-length output
Digest mac(const Key& key, ByteView msg);                      // 256-bit keyed MAC
bool mac_verify(const Key& key, ByteView msg, ByteView tag);   // constant time
Bytes kdf(ByteView ikm, std::string_view context, std::size_t out_len);

}  // namespace nos
