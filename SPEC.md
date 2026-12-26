# NOS specification (NOS-P, NOS-PQ, NOS-512Q)

Status: experimental. This document is normative; `tests/kat.txt` holds the frozen
known-answer vectors and `test_kat` checks that the code reproduces them byte for byte.

## 1. Conventions
- State: 8 lanes `s[0..7]` of 64 bits (512 bits). All arithmetic is mod 2^64.
- Bytes ↔ lanes: little-endian; byte `j` of the state is bits `8*(j%8)..` of lane `j/8`.
- `rotl(x, k)`: left rotation of a 64-bit word.
- `mix64(x)`: `x += 0x9E3779B97F4A7C15; z = x; z = (z ^ z>>30) * 0xBF58476D1CE4E5B9;
  z = (z ^ z>>27) * 0x94D049BB133111EB; return z ^ z>>31` (x is updated in place).

## 2. Constants
- `RC[r]`, r = 0..23: successive `mix64` outputs from seed `0x4E4F532D52433032` ("NOS-RC02").
- `MUL[i]`, i = 0..7: successive `mix64` outputs from seed `0x4E4F532D4D554C32`, OR 1.
- Rotation tables:
  `A = {13,29,47,5,37,19,53,23}`, `B = {7,41,17,59,31,3,43,11}`, `C = {27,9,51,21,61,35,15,45}`,
  `S1 = {19,28,61,7,41,23,53,37}`, `S2 = {37,6,17,39,13,47,3,29}`.

## 3. NOS-P round `R(s, rc)` (24 rounds, round r uses `RC[r]`)
1. `s[0] ^= rc`.
2. Nonlinear layer, for i = 0..7 **in order** (uses already updated lanes):
   `a = s[(i+1)%8], b = s[(i+3)%8], c = s[(i+5)%8]`;
   `s[i] ^= (rotl(a,A[i]) & ~rotl(b,B[i])) ^ (rotl(c,C[i]) + a)`.
3. For i = 0..7: `s[i] *= MUL[i]; s[i] ^= s[i] >> 31`.
4. Feistel: for i = 0..3 `s[i] ^= rotl(s[i+4], 11+2i)`; then for i = 0..3 `s[i+4] ^= rotl(s[i], 23-2i)`.
5. For i = 0..7: `s[i] ^= rotl(s[i],S1[i]) ^ rotl(s[i],S2[i])`.
6. Lane shuffle: `t[(3i+1) % 8] = s[i]`, `s = t`.

Every step is a bijection, so NOS-P is a permutation of {0,1}^512.

## 4. NOS numbers and NOS-PQ
- NOS number `z = x + y·ν`, `ν² = -5` (mod 2^64):
  `(a + bν)(c + dν) = (ac − 5bd) + (ad + bc)ν`. Norm `N = x² + 5y²`; invertible iff N is odd.
- `W[i]`, i = 0..3, from seed `0x4E4F532D4E554D31` ("NOS-NUM1"): `x = mix64 | 1`, `y = mix64 & ~1`.
- NOS layer: for i = 0..3, `(s[i], s[i+4]) ← (s[i] + s[i+4]·ν) · W[i]`.
- NOS-PQ round r: `R(s, RC[r] ^ 0x5151515151515151)` followed by the NOS layer, 24 rounds.

## 5. NOS-512Q sponge
- Rate 16 bytes (lanes 0–1), capacity 384 bits. IV: `s[7] = (0x4E4F53513034 << 16) | domain`.
- Absorb: XOR bytes at position `pos`; when `pos = 16`, permute (NOS-PQ).
- Padding: `byte[pos] ^= 0x01; byte[15] ^= 0x80;` permute; then squeeze 16 bytes per permutation.
- `absorb_u64(v)` = absorb 8 bytes little-endian; `absorb_lv(m)` = `absorb_u64(|m|) || m`.
- Hash (48 B) = domain `kDomHash`; XOF = `kDomXof`; MAC (32 B) = domain `kDomMac`,
  absorb `key || lv(msg) || key`. Domain byte values are in `include/nos/sponge.hpp`.
- Classic NOS-512 sponge: rate 32 bytes (lanes 0–3); IV `s[7] = (0x4E4F5350 << 32) | domain` (capacity).
- Classic AEAD: IV `0x534F4E2D4E4F5334`; tag = `(s[4] ^ k0) || (s[5] ^ k1)` after the final permutation.

## 6. AEAD v4 (NOS-512Q), key 32 B, nonce 24 B, tag 32 B
1. `s = 0; s[0..2] = nonce; s[3] = (IVQ << 16) | 0xAE`; `s[4..7] ^= key`; permute; `s[4..7] ^= key`.
2. Absorb AD in 16-byte blocks (XOR), pad, permute; `s[7] ^= 1`.
3. Encrypt (overwrite duplex): `c = p ^ byte[pos]; byte[pos] = c`; permute every 16 bytes; pad, permute.
4. Finalize: `s[7] ^= 2`; `s[4..7] ^= key`; permute; `s[4..7] ^= key`; tag = lanes 4..7.
   Output `ct || tag`. `seal_auto` prepends a random nonce.

## 7. Cryptanalysis status (`nos_analysis`, `nos_cryptanalysis`)
Reduced-round distinguishers, N = 2^15 (reproduce: `nos_cryptanalysis 4 15 10`):

| rounds | NOS-P diff | NOS-PQ diff | linear max\|c\| (noise 0.022) | rotational HW (256 ideal) | cube d=10 zero bits |
|---|---|---|---|---|---|
| 1 | 4096/4096 (prob. 1) | 2077/4096 | ≤0.017 | 256 | 132 / 128 |
| 2 | 4/4096 | 4/4096 | ≤0.015 | 256 | 2 / 2 (≈ random) |
| 3–4 | 4/4096 | 4/4096 | ≤0.016 | 256 | ≤3 (≈ random) |

Reading: one round is trivially distinguishable; from round 2 the simple distinguishers
(1-bit differentials, single-bit linear masks, rotational pairs, 10-dim cubes) see noise.
This is a **lower bound only**: no optimised trail search (MILP/SAT), no multi-round
characteristics, no higher-dimensional cubes, no related-key / keyed-layer analysis.
Planned before any stability claim: MILP/SAT differential and linear trail bounds for
2–6 rounds, division-property degree bounds, and third-party review.

## 8. Statistical batteries
`nos_stream [p|pq|xof] [rounds]` writes an endless stream to stdout:
```
nos_stream pq    | RNG_test stdin64 -tlmax 1TB      # PractRand
nos_stream xof   | ./testu01_bigcrush_stdin           # TestU01 (stdin wrapper)
nos_stream p 2   | RNG_test stdin64                   # reduced rounds: find the failing r
```
`nos_testu01 [small|crush|big] [p|pq|xof] [rounds]` runs TestU01 directly (built when TestU01 is found).
SmallCrush results: NOS-P, NOS-PQ, XOF at 24 rounds — all passed; 1 round — 14 failures
(p ≈ 0); 2 rounds — all passed. Crush/BigCrush not yet run.

Passing these batteries filters gross defects only; it does not prove security.

## 9. Side channels
- `nos_dudect [n]`: dudect Welch t-test (fixed vs random class, inputs prepared before timing,
  10% crop). Targets: `ct_equal`, `q::permute`, `q::mac` (key), `q::open` (forged tag position).
  Result on x86-64 Linux, n = 400000, two runs: max |t| < 2 (threshold 4.5) → no leak detected.
- Known by design: pwhash / pwhash2 data-dependent passes use password-dependent memory
  addresses (cache-timing); pwhash2 keeps half of every pass password-independent.
- `valgrind --error-exitcode=1 nos_ctgrind` (ctgrind: secrets marked undefined): `q::permute`,
  `q::mac`, `q::seal`, `ct_equal` — no secret-dependent branches or addresses. `q::open` branches
  only on the accept/reject result, which is public by definition.
