# TYR — System Architecture Specification

## 1. Keccak-256 Sponge Construction
`TYR` implements the 1600-bit Keccak-f[1600] state permutation (`uint64_t state_[25]`) at a 1088-bit rate (`RATE_BYTES = 136`) and 512-bit capacity:
- **Compile-Time LFSR Constants:** All 24 round constants are derived via `constexpr` polynomial feedback (`0x71`) at compile time.
- **Ethereum Domain Separation:** Finalization applies Ethereum's `0x01 ... 0x80` multi-rate padding rule (distinct from NIST SHA-3's `0x06` suffix) to match mainnet transaction hashes, function selectors, and EIP-55 mixed-case address checksums.

## 2. Canonical RLP Wire Codec
Ethereum serializes transactions, receipts, and state nodes using Recursive Length Prefix (RLP):
- **Single Byte (`0x00`–`0x7F`):** Encoded directly as its own byte value.
- **Byte Strings (`0x80`–`0xBF`):** Short strings (`0`–`55` bytes) use `0x80 + len`; long strings (`>= 56` bytes) prefix a big-endian byte-length header (`0xB7 + len_of_len`).
- **Nested Lists (`0xC0`–`0xFF`):** Recursive concatenation of encoded child items with `0xC0` / `0xF7` length headers.
- **Canonical Enforcement:** `RlpCodec::decode()` rejects non-minimal representations (such as `0x81 0x42` for a single byte `< 0x80` or leading zeros in multi-byte lengths) to prevent transaction malleability.

## 3. Pure ISO C++20 256-Bit Arithmetic (`uint256_t`)
To execute Ethereum Virtual Machine stack words without external multiprecision libraries (`GMP`/`Boost`) or compiler-specific `__int128` extensions:
- Each 256-bit word is represented as four little-endian `uint64_t` limbs (`limbs[0..3]`).
- Addition and subtraction propagate carry/borrow bits explicitly across limbs with wrap-around modulo $2^{256}$.
- Multiplication decomposes 64×64-bit limb products into 32-bit half-words (`mul64`) for strict ISO C++20 portability under `-Wpedantic`.

## 4. Deterministic EVM Execution & Security Guards
- **Static `JUMPDEST` Analysis:** Before execution begins, `execute()` scans the bytecode once to index valid `0x5B` (`JUMPDEST`) offsets while skipping immediate data bytes inside `PUSH1`–`PUSH32` instructions.
- **Resource & Gas Accounting:** Enforces a 1,024-word stack limit, a 1 MB dynamic memory expansion cap, and deterministic per-opcode gas deductions prior to mutating state.

