# TYR — Development Roadmap

## Phase 1: Keccak-256 Cryptographic Sponge Engine [COMPLETED]
- [x] Project directory architecture (`include/`, `src/`, `tests/`, `bin/`, `docs/`)
- [x] Compile-time FIPS-202 LFSR round-constant generation & 1600-bit Keccak-f[1600] sponge permutation (`include/keccak256.hpp`, `src/keccak256.cpp`)
- [x] Ethereum `0x01` domain padding, ERC-20 4-byte selector hashing, and EIP-55 mixed-case address checksum formatting

## Phase 2: Recursive Length Prefix (RLP) Binary Codec [COMPLETED]
- [x] Canonical RLP encoder and zero-copy `std::span` stream decoder (`include/rlp.hpp`, `src/rlp.cpp`)
- [x] Strict rejection of non-minimal length prefixes and malformed payload bounds
- [x] Legacy / EIP-155 raw transaction payload decoder and Keccak-256 transaction hash computation

## Phase 3: Deterministic 256-Bit EVM Stack & Gas Virtual Machine [COMPLETED]
- [x] Pure ISO C++20 4×64-bit limb `uint256_t` modular arithmetic (`+`, `-`, `*`, `/`, `%`, bitwise shifts) (`include/evm.hpp`, `src/evm.cpp`)
- [x] EVM bytecode disassembler and deterministic stack/memory/storage execution engine with cycle-accurate gas metering
- [x] Pre-execution `JUMPDEST` validation (ignoring `PUSH` immediate payloads) and out-of-gas / stack bounds traps

## Phase 4: CLI Protocol Inspector, Verification Suite & Documentation [COMPLETED]
- [x] Interactive CLI (`hash`, `disasm`, `exec`, `tx`) and built-in end-to-end demonstration (`src/main.cpp`)
- [x] Automated cryptographic, RLP, `uint256_t`, and EVM execution test suite (`tests/test_tyr.cpp`)
- [x] System architecture specification, operator manual, and MIT license (`README.md`, `docs/`)

