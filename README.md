# NOS

**NOS** is an original cryptographic library in **pure C++23**. No third-party crypto
and no borrowed building blocks. Every primitive is built
on one home-grown permutation, **NOS-P**, used in a sponge construction with domain
separation.

| | |
|---|---|
| Language | C++23 (`CMAKE_CXX_EXTENSIONS OFF`) |
| Compiler (primary) | **Clang 23** (`clang++-23`) |
| Dependencies | none (OS CSPRNG only: `getrandom` / `BCryptGenRandom`) |
| License mindset | experimental research code — not production-ready |

```
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

---

## Status: experimental — read this first

NOS-P is a **new design with no third-party cryptanalysis**. No cipher can be proven
“unbreakable”. Do **not** protect real secrets with NOS until independent review and
time in the wild.

Hard rules:

- **Never reuse a `(key, nonce)` pair** with `seal` / STREAM. Prefer `seal_siv` when
  uniqueness cannot be guaranteed.
- `sig::Signer` is **stateful**: persist state **before** releasing each signature;
  never reuse or roll back an index.
- Authentication failures return `nullopt` / `false` and must not leak plaintext.
- Wrong password / truncated / tampered NOSF files fail closed.
- **Not included:** public-key encryption / key exchange (lattice KEMs are too
  error-prone to ship unreviewed).

---

## Design overview

### NOS-P permutation

- **State:** 512 bits = 8 × `uint64_t` lanes  
- **Rounds:** 24  
- **Each round (all steps invertible):**
  1. XOR round constant  
  2. Nonlinear sequential layer (AND / OR-style mixing with rotates)  
  3. Odd multiply + xorshift-right (bijective diffusion)  
  4. Feistel mix of the two 4-lane halves  
  5. Linear σ: `x ⊕ rotl(x,p) ⊕ rotl(x,q)`  
  6. Lane shuffle `i → 3i+1 (mod 8)`

Constants are derived from tagged seeds (`"NOS-RC02"`, `"NOS-MUL2"`) via a fixed
`mix64` expander — no magic tables copied from other ciphers.

### Sponge

| Parameter | Value |
|---|---|
| Rate | 32 bytes |
| Capacity | 32 bytes |
| Padding | `pad10*1` |
| Domains | separate byte per use (hash / XOF / MAC / KDF / DRBG / PW / SIV / sig …) |

Domain separation means a hash output cannot collide with a MAC, KDF, or signature
leaf under the same underlying permutation.

### Security targets (design intent, not proven)

| Primitive | Intent |
|---|---|
| AEAD `seal`/`open` | 256-bit key, 128-bit nonce, 128-bit tag; IND-CPA + INT-CTXT style goals under unique nonces |
| `seal_siv` | Nonce-misuse resistance: equal inputs → equal outputs; nothing else |
| STREAM | Detect reorder / truncate / extend of chunk sequences |
| Hash / MAC | 256-bit digest; keyed MAC with constant-time verify |
| NOS-PH | Memory-hard password hashing (side-channel pass + data-dependent passes) |
| DRBG / Ratchet | Forward secrecy of past outputs / message keys |
| NOS-Sig | Hash-based PQ signatures; security reduces to the hash (stateful!) |

---

## Module map

| Header | Feature |
|---|---|
| `nos/permutation.hpp` | NOS-P permutation |
| `nos/sponge.hpp` | Generic sponge + domain tags |
| `nos/nos.hpp` | AEAD `seal` / `open` |
| `nos/siv.hpp` | Deterministic AEAD (`seal_siv` / `open_siv`) |
| `nos/stream.hpp` | Chunked AEAD (STREAM) |
| `nos/file.hpp` | Password file/stream container **NOSF** |
| `nos/hash.hpp` | Hash, XOF, MAC, KDF |
| `nos/pwhash.hpp` | Memory-hard NOS-PH + encoded verify strings |
| `nos/drbg.hpp` | Forward-secure DRBG |
| `nos/ratchet.hpp` | Symmetric key ratchet |
| `nos/shamir.hpp` | k-of-n secret sharing over GF(256) + integrity |
| `nos/sign.hpp` | Post-quantum hash-based signatures (Winternitz + Merkle) |
| `nos/random.hpp` | OS CSPRNG fill |
| `nos/util.hpp` | wipe, `ct_equal`, `SecureBytes`, hex/base64 |
| `nos/nos_all.hpp` | umbrella include |

Also in-tree: `tools/nos_cli.cpp` (`nos` CLI), `bench/`, `tests/`, `fuzz/`,
`.github/workflows/ci.yml`.

---

## Quick start (library)

```cpp
#include "nos/nos_all.hpp"
using namespace nos;

Key key{};
Nonce nonce{};
random_bytes(key);
random_bytes(nonce);

auto ct = seal(key, nonce, as_bytes("hdr"), as_bytes("secret"));
auto pt = open(key, nonce, as_bytes("hdr"), ct);
assert(pt && *pt == Bytes(as_bytes("secret").begin(), as_bytes("secret").end()));

// No unique nonce? Use SIV:
auto ct2 = seal_siv(key, {}, as_bytes("secret"));
auto pt2 = open_siv(key, {}, ct2);

// Hash / MAC / KDF
Digest h = hash(as_bytes("hello"));
Digest t = mac(key, as_bytes("msg"));
Bytes okm = kdf(key, "context/v1", 64);

// Password hash string
std::string enc = pwhash_encode("hunter2");          // $nos1.1$m=...,t=...$salt$hash
bool ok = pwhash_verify("hunter2", enc);

wipe(key.data(), key.size());
```

### STREAM (chunked AEAD)

```cpp
StreamNonce base{};
random_bytes(base);
StreamSealer sealer(key, base);
auto c0 = sealer.seal_chunk(chunk0, {}, /*last=*/false);
auto c1 = sealer.seal_chunk(chunk1, {}, /*last=*/true);

StreamOpener opener(key, base);
auto p0 = opener.open_chunk(c0, {}, false);
auto p1 = opener.open_chunk(c1, {}, true);
```

### Ratchet + DRBG

```cpp
Ratchet r(root_key);
Key mk0 = r.next_message_key();  // old chain key wiped forward
Key mk1 = r.next_message_key();

Drbg rng;                        // OS-seeded
Bytes b = rng.bytes(32);
std::uint64_t u = rng.uniform(1000);
```

### Shamir (k-of-n)

```cpp
Drbg rng;
auto shares = shamir_split(secret, /*k=*/3, /*n=*/5, rng);
auto back = shamir_combine(std::span(shares.data(), 3));
```

### Signatures (stateful!)

```cpp
auto s = sig::Signer::generate(/*height=*/10);  // 2^10 signatures
write(state_path, s.export_state());            // SECRET
write(pub_path, s.public_key());

// On each sign: load → sign → persist state BEFORE publishing the signature
auto s2 = *sig::Signer::import_state(read(state_path));
Bytes sg = s2.sign(msg);
write_atomic(state_path, s2.export_state());
write(sig_path, sg);

bool valid = sig::verify(read(pub_path), msg, sg);
```

`signature_size(h) = 4 + 32 + 67·32 + 32·h` bytes. Exhausted signers throw.

---

## CLI (`nos`)

Built when `NOS_BUILD_TOOLS=ON` (default). Binary name: `nos`.

```
nos hash [file]                      256-bit hash (stdin if no file)
nos rand <bytes>                     random bytes as hex
nos enc <in> <out>                   encrypt file (password: NOS_PASSWORD or prompt)
nos dec <in> <out>                   decrypt file
nos pwhash                           memory-hard password hash string
nos pwverify <encoded>               verify password against string
nos split <k> <n>                    secret hex on stdin → n share lines
nos combine                          share lines on stdin → secret hex
nos sig-keygen <state> <pub> [h]     new signer (2^h signatures, default 10)
nos sig-sign <state> <msg> <sig>     sign (state updated first)
nos sig-verify <pub> <msg> <sig>     verify
```

Examples:

```bash
export NOS_PASSWORD='correct horse battery staple'
./build/nos enc secret.txt secret.nosf
./build/nos dec secret.nosf secret.out

echo -n 'hello' | ./build/nos hash
./build/nos rand 32

./build/nos pwhash
./build/nos pwverify '$nos1.1$m=65536,t=3$....'

printf '%s\n' "$(./build/nos rand 32)" | ./build/nos split 3 5 > shares.txt
./build/nos combine < shares.txt

./build/nos sig-keygen state.bin pub.bin 8
./build/nos sig-sign state.bin msg.bin msg.sig
./build/nos sig-verify pub.bin msg.bin msg.sig
```

Password prompt echoes input (terminal limitation); prefer `NOS_PASSWORD`.

---

## NOSF file format (v1)

Password-encrypted stream container used by `encrypt_stream` / `decrypt_stream`
and `nos enc` / `nos dec`.

Conceptual layout:

```
magic "NOSF" | version (2) | params | salt | STREAM chunks (AEAD) …
```

- Key material from **NOS-PH** (password + salt + memory/passes).  
- Payload encrypted with **STREAM** (reorder / truncation / extension detected).  
- Default chunk size: 64 KiB (1 B … 16 MiB).  
- Decrypt refuses encoded memory above `max_memory_kib` (DoS guard, default 256 MiB).

On decrypt failure, discard any bytes already written to the output stream.

---

## Password hashing (NOS-PH)

| Param | Default | Range |
|---|---|---|
| `memory_kib` | 65536 (64 MiB) | 8 … 4 194 304 |
| `passes` | 3 | 1 … 64 |

- Pass 0: password-independent addressing (side-channel resistant).  
- Later passes: data-dependent addressing (GPU/ASIC cost).  
- Encoded form: `$nos1.1$m=<kib>,t=<passes>$<salt>$<hash>`.

---

## Build

### Requirements

- **CMake ≥ 3.20**
- **Clang 23** recommended (`clang++-23`); any C++23 compiler may work
- Ninja or Make; on Windows, MSVC or Clang-cl

### Configure options

| Option | Default | Meaning |
|---|---|---|
| `NOS_BUILD_TESTS` | ON | `test_nos`, `test_features` |
| `NOS_BUILD_TOOLS` | ON | `nos` CLI |
| `NOS_BUILD_BENCH` | OFF | throughput bench |
| `NOS_BUILD_FUZZ` | OFF | libFuzzer targets (Clang) / standalone driver |
| `NOS_SANITIZE` | OFF | ASan + UBSan |

### Recipes (Clang 23)

```bash
# Release + tests + CLI
CC=clang-23 CXX=clang++-23 cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# Sanitizers
CC=clang-23 CXX=clang++-23 cmake -S . -B build-san -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNOS_SANITIZE=ON
cmake --build build-san --parallel && ctest --test-dir build-san --output-on-failure

# libFuzzer
CC=clang-23 CXX=clang++-23 cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNOS_BUILD_FUZZ=ON -DNOS_BUILD_TESTS=OFF -DNOS_BUILD_TOOLS=OFF
cmake --build build-fuzz --parallel
./build-fuzz/fuzz_open -max_total_time=60 -max_len=2048 corpus/open

# Benchmarks
CC=clang-23 CXX=clang++-23 cmake -S . -B build -DNOS_BUILD_BENCH=ON
cmake --build build --parallel
./build/nos_bench
```

CMake enforces:

- `CMAKE_CXX_STANDARD 23` + `STANDARD_REQUIRED ON`
- `CMAKE_CXX_EXTENSIONS OFF` (no GNU dialect)
- `-Wall -Wextra -Wpedantic -Werror` (non-MSVC) / `/W4 /WX` (MSVC)

---

## Tests

| Target | What it covers |
|---|---|
| `test_nos` | AEAD round-trip, full bit-flip tamper, permutation/cipher avalanche, KAT |
| `test_features` | SIV, STREAM, hash/MAC/KDF, pwhash, DRBG, ratchet, Shamir, signatures, encodings |

```bash
ctest --test-dir build --output-on-failure
```

### Fuzz targets (libFuzzer + ASan/UBSan on Clang)

| Binary | Focus |
|---|---|
| `fuzz_open` | AEAD open / malformed ciphertext |
| `fuzz_permutation` | permutation edge behaviour |
| `fuzz_verify` | signature verify |
| `fuzz_parse` | parsers / encodings / pwhash strings |

Weekly CI schedule runs longer fuzz jobs.

---

## Project layout

```
include/nos/     public headers
src/             library sources
tools/           nos CLI
tests/           unit / statistical tests
fuzz/            libFuzzer harnesses (+ standalone_main for non-Clang)
bench/           microbenchmarks
.github/workflows/ci.yml
```

---

## Integration (CMake)

```cmake
add_subdirectory(path/to/nos)
target_link_libraries(your_app PRIVATE nos::nos)
# or: target_include_directories + link libnos.a
```

Single umbrella header: `#include "nos/nos_all.hpp"`.

---

## Threat model (short)

**Assumes:** attacker sees ciphertexts, tags, public keys, encoded pwhash strings,
NOSF headers; can reorder/drop/inject STREAM chunks; can try wrong passwords.

**Protects (design intent):** confidentiality + integrity under unique nonces;
misuse resistance via SIV; password offline attack cost via NOS-PH memory;
forward secrecy of past DRBG/ratchet outputs; PQ unforgeability of signatures
**if** signer state is never reused.

**Does not protect against:** side channels beyond best-effort constant-time
compare / wipe; compromised host; reused AEAD nonces; rolled-back signer state;
bugs in unreviewed crypto; quantum attacks on *symmetric* parameters smaller
than intended (signatures are hash-based; AEAD key is 256-bit).

---

## NOS numbers and the NOS-512Q profile

**NOS numbers** (`nos/nosnum.hpp`) have the form `z = x + y·ν` over Z/2^64. Here `ν` is a
new unit on its own axis with `ν² = −5`. A pure NOS number `y·ν` (y ≠ 0) is neither
positive, nor negative, nor zero. Multiplying by a NOS number with odd norm
`x² + 5y²` is a bijection. NOS-PQ uses this as an extra lane-mixing layer: each round
lane pairs `(i, i+4)` are treated as NOS numbers and multiplied by fixed constants.

**NOS-512Q** (`nos/q.hpp`, namespace `nos::q`) is the quantum-margin profile:

| Item | Value |
|---|---|
| Permutation | NOS-PQ = NOS-P round + NOS-number layer, 24 rounds |
| Sponge | rate 16 B, capacity 384 bit |
| Hash / MAC | 384-bit digest / 256-bit tag |
| AEAD v4 | 256-bit key, 192-bit nonce (random is safe), 256-bit tag |

Also new:
- `pwhash2` (`$nos2.1$`): in every pass, half of the addressing is password-independent; all blocks are folded into the final hash.
- `Signer::sign_persisted`: the state is saved before the signature is produced, so a crash can never reuse an index.
- `nos_analysis [rounds] [samples]`: reduced-round avalanche/bias analysis of NOS-P and NOS-PQ.

---

## What is intentionally missing

- Public-key KEM / key exchange (only NOS-native hash-based signatures are provided)  
- Protocol stacks (transport handshakes)  
- Hardware crypto extensions (by design: original permutation only)  
- Stable wire format guarantees across major versions until review  

---

## Contributing / review

Useful help: cryptanalysis of NOS-P, differential / linear / algebraic notes,
independent KATs, more fuzz corpora, formal specs. Open issues/PRs with
reproducible findings. Treat security bugs as high priority; do not open public
issues with working exploits against production users (there should be none yet).

---

## Disclaimer

THIS SOFTWARE IS PROVIDED AS-IS FOR RESEARCH AND EDUCATION. THE AUTHORS ACCEPT
NO LIABILITY FOR LOSS OF DATA, SECRETS, OR MONEY ARISING FROM ITS USE. IF YOU
NEED REAL SECURITY, USE PEER-REVIEWED LIBRARIES until
NOS has independent analysis and a clear security track record.

## NOS-X: P numbers, keyed layers, 4096-bit keys (`nos/x.hpp`)

- **P numbers** `a + b·π + c·π²`, `π³ = π + 1` over Z/2^64. Invertible iff non-zero mod 2; used as a lane-triple mixing layer.
- **KeyedPerm** — NOS-P rounds + NOS-number and P-number layers whose constants are derived from the key.
- **LongKey (4096 bits)** + `seal_cascade` / `open_cascade`: inner NOS-512Q AEAD v4, outer keyed-permutation AEAD, three independent subkeys.
- **QRatchet** — forward-secret symmetric ratchet (in-order, replay rejected).

Key size note: every NOS primitive has a 512-bit state, so security is capped by the capacity
(384 bits for NOS-512Q). A 4096-bit key is fully used but does **not** give 4096-bit security;
256-bit keys already give ~2^128 against quantum (Grover) search.

## Breaking changes (format revision)

Domain IVs moved into the sponge capacity and AEAD tags were redefined, so hashes, MACs,
KDF output, ciphertexts, signature keys and password hashes differ from the previous revision.
NOSF files (v1), `$nos1$` / `$nos2$` strings and signer state v1 are rejected.
Decrypt old data with the old build first, then encrypt it again with this one.
Stored passes are limited to 16. A restored backup of a signer state still reuses one-time keys:
never restore it.
