# TYR — Zero-Dependency C++20 EVM & Cryptographic Protocol Engine

<p align="center">
  <img src="assets/tyr.png" alt="TYR"></p>

**TYR** is a bare-metal, zero-dependency C++20 Ethereum Virtual Machine (EVM), Recursive Length Prefix (RLP) binary codec, and Keccak-256 cryptographic engine built entirely from scratch. Designed for offline transaction inspection, deterministic smart-contract bytecode tracing, and cryptographic verification without Node.js dependencies, browser extensions, or external big-integer libraries.

## Core Architecture & Features
- **FIPS-202 Keccak-256 & EIP-55 Engine:** Full 1600-bit sponge permutation with compile-time LFSR round constants, Ethereum domain separation (`0x01`), ERC-20 function selector derivation, and mixed-case EIP-55 address checksums.
- **Canonical RLP Wire Codec & Transaction Decoder:** Zero-copy `std::span` RLP stream parser that enforces strict canonical encoding rules and unpacks raw legacy / EIP-155 transactions (`nonce`, `gasPrice`, `gasLimit`, `to`, `value`, `data`, `v`, `r`, `s`, and `tx_hash`).
- **Deterministic 256-Bit EVM Stack & Gas VM:** Pure ISO C++20 4×64-bit limb `uint256_t` arithmetic supporting EVM bytecode disassembly, step-by-step execution tracing, `SSTORE`/`SLOAD` persistent storage, static `JUMPDEST` validation, and strict stack/gas bounds traps.

## Quick Start
```bash
make
make test
./bin/tyr
```

## Documentation
- [System Architecture Specification](docs/ARCHITECTURE.md)
- [Operator & CLI Manual](docs/MANUAL.md)
- [Development Roadmap](docs/ROADMAP.md)

## License
MIT License — Copyright (c) 2026 Alistair Fontaine

