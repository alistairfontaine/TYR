#include "keccak256.hpp"
#include "rlp.hpp"
#include "evm.hpp"
#include <iostream>
#include <string>
#include <vector>

using namespace tyr;

namespace {

const char* status_str(EvmStatus s) noexcept {
    switch (s) {
        case EvmStatus::SUCCESS:         return "SUCCESS";
        case EvmStatus::REVERTED:        return "REVERTED";
        case EvmStatus::OUT_OF_GAS:      return "OUT_OF_GAS";
        case EvmStatus::STACK_UNDERFLOW: return "STACK_UNDERFLOW";
        case EvmStatus::STACK_OVERFLOW:  return "STACK_OVERFLOW";
        case EvmStatus::INVALID_OPCODE:  return "INVALID_OPCODE";
        case EvmStatus::INVALID_JUMP:    return "INVALID_JUMP";
        default:                         return "UNKNOWN";
    }
}

void run_demo() {
    std::cout << "====================================================================\n";
    std::cout << "  TYR // ZERO-DEPENDENCY C++20 EVM & CRYPTOGRAPHIC PROTOCOL ENGINE\n";
    std::cout << "====================================================================\n\n";

    // 1. Keccak-256 Digest & EIP-55 Address Derivation Demo
    std::string msg = "transfer(address,uint256)";
    Hash256 selector_hash = Keccak256::hash(msg);
    std::cout << "[1] Keccak-256 Function Selector\n";
    std::cout << "    Signature : " << msg << "\n";
    std::cout << "    Keccak256 : " << Keccak256::to_hex(selector_hash) << "\n";
    std::cout << "    Selector  : " << Keccak256::to_hex(std::span<const uint8_t>(selector_hash.data(), 4)) << "\n\n";

    // 2. RLP Transaction Encoding & Decoding Demo
    std::vector<uint8_t> to_addr(20, 0xAB);
    std::vector<uint8_t> call_payload = {0xa9, 0x05, 0x9c, 0xbb};
    RlpItem tx_list = RlpItem::from_list({
        RlpItem::from_uint(7),           // nonce
        RlpItem::from_uint(25000000000), // 25 gwei gasPrice
        RlpItem::from_uint(21000),       // gasLimit
        RlpItem::from_bytes(to_addr),    // to
        RlpItem::from_uint(1000000000),  // value (1 gwei)
        RlpItem::from_bytes(call_payload),
        RlpItem::from_uint(37),          // v (EIP-155 mainnet)
        RlpItem::from_uint(0x123456),    // r
        RlpItem::from_uint(0x789abc)     // s
    });

    std::vector<uint8_t> raw_tx = RlpCodec::encode(tx_list);
    auto decoded = RlpCodec::decode_transaction(raw_tx);

    std::cout << "[2] RLP Transaction Wire Inspection\n";
    std::cout << "    Raw RLP   : " << Keccak256::to_hex(raw_tx) << "\n";
    if (decoded) {
        std::cout << "    Tx Hash   : " << Keccak256::to_hex(decoded->tx_hash) << "\n";
        std::cout << "    Nonce     : " << decoded->nonce << " | Gas Limit: " << decoded->gas_limit << "\n";
        std::cout << "    Recipient : " << Keccak256::to_hex(decoded->to) << "\n\n";
    }

    // 3. EVM Bytecode Disassembly & Execution Demo:
    //    Computes (6 * 7) + 100 = 142, stores in memory[0..31], and returns 32 bytes
    //    PUSH1 0x06 | PUSH1 0x07 | MUL | PUSH1 0x64 | ADD | PUSH1 0x00 | MSTORE | PUSH1 0x20 | PUSH1 0x00 | RETURN
    std::vector<uint8_t> code = {
        0x60, 0x06,
        0x60, 0x07,
        0x02,
        0x60, 0x64,
        0x01,
        0x60, 0x00,
        0x52,
        0x60, 0x20,
        0x60, 0x00,
        0xF3
    };

    std::cout << "[3] EVM Bytecode Disassembly\n";
    std::cout << EvmMachine::disassemble(code) << "\n";

    EvmMachine vm;
    EvmResult res = vm.execute(code, {}, 50000, true);
    std::cout << "\n[4] EVM Execution Result\n";
    std::cout << "    Status    : " << status_str(res.status) << "\n";
    std::cout << "    Gas Used  : " << res.gas_used << " | Steps: " << res.steps_executed << "\n";
    std::cout << "    Return    : " << Keccak256::to_hex(res.return_data) << " (decimal 142)\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        run_demo();
        return 0;
    }

    std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h") {
        std::cout << "TYR — Zero-Dependency C++20 EVM & Cryptographic Protocol Engine\n"
                  << "Usage:\n"
                  << "  ./bin/tyr                         Run built-in Keccak-256, RLP & EVM demo\n"
                  << "  ./bin/tyr hash <text>             Compute Keccak-256 hash of UTF-8 text\n"
                  << "  ./bin/tyr disasm <hex_bytecode>   Disassemble raw EVM hex bytecode\n"
                  << "  ./bin/tyr exec <hex_bytecode>     Execute EVM hex bytecode with live trace\n"
                  << "  ./bin/tyr tx <raw_rlp_hex>        Decode raw RLP-encoded legacy transaction\n";
        return 0;
    }

    if (cmd == "hash" && argc >= 3) {
        Hash256 h = Keccak256::hash(argv[2]);
        std::cout << Keccak256::to_hex(h) << "\n";
        return 0;
    }

    if (cmd == "disasm" && argc >= 3) {
        std::vector<uint8_t> code;
        if (!Keccak256::from_hex(argv[2], code)) {
            std::cerr << "[ERROR] Invalid hex bytecode.\n";
            return 1;
        }
        std::cout << EvmMachine::disassemble(code);
        return 0;
    }

    if (cmd == "exec" && argc >= 3) {
        std::vector<uint8_t> code;
        if (!Keccak256::from_hex(argv[2], code)) {
            std::cerr << "[ERROR] Invalid hex bytecode.\n";
            return 1;
        }
        EvmMachine vm;
        EvmResult res = vm.execute(code, {}, 100000, true);
        std::cout << "Status   : " << status_str(res.status) << "\n"
                  << "Gas Used : " << res.gas_used << "\n"
                  << "Return   : " << Keccak256::to_hex(res.return_data) << "\n";
        return 0;
    }

    if (cmd == "tx" && argc >= 3) {
        std::vector<uint8_t> raw;
        if (!Keccak256::from_hex(argv[2], raw)) {
            std::cerr << "[ERROR] Invalid hex transaction payload.\n";
            return 1;
        }
        auto tx = RlpCodec::decode_transaction(raw);
        if (!tx) {
            std::cerr << "[ERROR] Failed to decode canonical RLP transaction.\n";
            return 1;
        }
        std::cout << "Tx Hash   : " << Keccak256::to_hex(tx->tx_hash) << "\n"
                  << "Nonce     : " << tx->nonce << "\n"
                  << "Gas Price : " << tx->gas_price << "\n"
                  << "Gas Limit : " << tx->gas_limit << "\n"
                  << "To        : " << Keccak256::to_hex(tx->to) << "\n"
                  << "Value     : " << Keccak256::to_hex(tx->value) << "\n"
                  << "Data      : " << Keccak256::to_hex(tx->data) << "\n"
                  << "v         : " << tx->v << "\n";
        return 0;
    }

    std::cerr << "[ERROR] Unknown command. Run ./bin/tyr --help\n";
    return 1;
}

