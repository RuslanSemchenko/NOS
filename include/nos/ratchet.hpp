#pragma once
// Symmetric key ratchet: each message key is derived then the chain key is destroyed,
// so compromise of the current state does not expose earlier message keys.
#include "nos/nos.hpp"

namespace nos {

class Ratchet {
public:
    explicit Ratchet(const Key& root) : ck_(root) {}
    ~Ratchet();
    Ratchet(const Ratchet&) = delete;
    Ratchet& operator=(const Ratchet&) = delete;
    Key next_message_key();
    std::uint64_t index() const noexcept { return n_; }
private:
    Key ck_; std::uint64_t n_ = 0;
};

}  // namespace nos
