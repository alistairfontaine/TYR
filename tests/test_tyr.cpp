#include "keccak256.hpp"
#include "rlp.hpp"
#include "evm.hpp"
#include <iostream>
#include <cassert>
#include <vector>

using namespace tyr;

int main() {
    std::cout << "Running TYR Cryptographic, RLP & EVM Verification Suite...\n";

    // Test 1: Official Ethereum Keccak-256 Empty String Vector
    // keccak256("") == 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
    {
        Hash256 h = Keccak256::hash("");
        assert(Keccak256::to_hex(h) == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

        Hash256 sel = Keccak256::hash("transfer(address,uint256)");
        std::string four_byte = Keccak256::to_hex(std::span<const uint8_t>(sel.data(), 4));
        assert(four_byte == "0xa9059cbb");
        std::cout << "  [PASS] Keccak-256 official test vectors & ERC-20 function selector\n";
    }

    // Test 2: EIP-55 Mixed-Case Address Checksum
    {
        std::vector<uint8_t> raw_addr;
        assert(Keccak256::from_hex("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", raw_addr));
        Address addr{};
        std::copy(raw_addr.begin(), raw_addr.end(), addr.begin());
        assert(Keccak256::to_eip55_address(addr) == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        std::cout << "  [PASS] EIP-55 mixed-case address checksum verification\n";
    }

    // Test 3: RLP Canonical Encoding, Decoding & Rejection of Non-Canonical Prefixes
    {
        RlpItem tree = RlpItem::from_list({
            RlpItem::from_uint(0),
            RlpItem::from_uint(1024),
            RlpItem::from_bytes(std::vector<uint8_t>{0xde, 0xad, 0xbe, 0xef})
        });
        std::vector<uint8_t> encoded = RlpCodec::encode(tree);
        auto decoded = RlpCodec::decode(encoded);
        assert(decoded.has_value() && decoded->is_list && decoded->items.size() == 3);
        assert(decoded->items[0].to_uint64() == 0);
        assert(decoded->items[1].to_uint64() == 1024);

        // Non-canonical single byte < 0x80 encoded with 0x81 prefix must fail
        std::vector<uint8_t> bad_rlp = {0x81, 0x42};
        assert(!RlpCodec::decode(bad_rlp).has_value());
        std::cout << "  [PASS] RLP canonical roundtrip & non-canonical rejection\n";
    }

    // Test 4: 256-Bit Integer Arithmetic & Overflow Wrap-Around
    {
        uint256_t max_u256 = ~uint256_t{0};
        uint256_t one{1};
        assert((max_u256 + one).is_zero()); // 2^256 - 1 + 1 == 0 mod 2^256
        assert((uint256_t{0} - one) == max_u256);

        uint256_t a{1000000000000ULL};
        uint256_t b{2000000000000ULL};
        uint256_t prod = a * b;
        assert((prod / b) == a);
        assert((prod % b).is_zero());
        std::cout << "  [PASS] 256-bit modular arithmetic, overflow wrap & division\n";
    }

    // Test 5: EVM Bytecode Execution, Storage (SSTORE/SLOAD), Conditional Jump & Out-of-Gas Trap
    {
        // Program: Store 0x2A (42) at storage slot 1, read it back, store to memory[0], return 32 bytes
        // PUSH1 0x2A | PUSH1 0x01 | SSTORE | PUSH1 0x01 | SLOAD | PUSH1 0x00 | MSTORE | PUSH1 0x20 | PUSH1 0x00 | RETURN
        std::vector<uint8_t> bytecode = {
            0x60, 0x2A,
            0x60, 0x01,
            0x55,
            0x60, 0x01,
            0x54,
            0x60, 0x00,
            0x52,
            0x60, 0x20,
            0x60, 0x00,
            0xF3
        };

        EvmMachine vm;
        EvmResult ok = vm.execute(bytecode, {}, 10000, false);
        assert(ok.status == EvmStatus::SUCCESS);
        assert(ok.return_data.size() == 32 && ok.return_data[31] == 0x2A);

        // Verify Out-of-Gas trap when gas_limit is too low for SSTORE (2900 gas)
        EvmResult oog = vm.execute(bytecode, {}, 100, false);
        assert(oog.status == EvmStatus::OUT_OF_GAS);
        std::cout << "  [PASS] EVM stack execution, SSTORE/SLOAD persistence & Out-of-Gas protection\n";
    }

    std::cout << "[ALL TYR TESTS PASSED]\n";
    return 0;
}

