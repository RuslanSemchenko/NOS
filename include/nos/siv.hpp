#pragma once
// Nonce-misuse-resistant deterministic AEAD (synthetic IV): equal inputs -> equal output,
// nothing else leaks. Use when a unique nonce cannot be guaranteed.
#include <optional>

#include "nos/nos.hpp"
#include "nos/util.hpp"

namespace nos {
Bytes seal_siv(const Key& key, ByteView ad, ByteView plaintext);              // ct || 16B tag
std::optional<Bytes> open_siv(const Key& key, ByteView ad, ByteView ct_tag);
}
