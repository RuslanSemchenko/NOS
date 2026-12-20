#pragma once
// Chunked AEAD (STREAM construction): detects reordering, truncation, extension.
#include "nos/nos.hpp"
#include "nos/util.hpp"

namespace nos {

using StreamNonce = std::array<std::uint8_t, 8>;

class StreamSealer {
public:
    StreamSealer(const Key& key, const StreamNonce& base) : key_(key), base_(base) {}
    ~StreamSealer() { wipe(key_.data(), key_.size()); }
    StreamSealer(const StreamSealer&) = delete;
    StreamSealer& operator=(const StreamSealer&) = delete;
    Bytes seal_chunk(ByteView plaintext, ByteView ad, bool last);   // throws after last chunk
private:
    Key key_; StreamNonce base_; std::uint64_t counter_ = 0; bool done_ = false;
};

class StreamOpener {
public:
    StreamOpener(const Key& key, const StreamNonce& base) : key_(key), base_(base) {}
    ~StreamOpener() { wipe(key_.data(), key_.size()); }
    StreamOpener(const StreamOpener&) = delete;
    StreamOpener& operator=(const StreamOpener&) = delete;
    std::optional<Bytes> open_chunk(ByteView ct, ByteView ad, bool last);
private:
    Key key_; StreamNonce base_; std::uint64_t counter_ = 0; bool done_ = false;
};

}  // namespace nos
