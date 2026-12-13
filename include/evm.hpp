#ifndef TYR_EVM_HPP
#define TYR_EVM_HPP

#include "keccak256.hpp"
#include <array>
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <string>
#include <unordered_map>

namespace tyr {

// 256-bit unsigned integer stored as 4 little-endian 64-bit limbs
struct uint256_t {
    std::array<uint64_t, 4> limbs{0, 0, 0, 0};

    constexpr uint256_t() = default;
    constexpr explicit uint256_t(uint64_t low) : limbs{low, 0, 0, 0} {}

    static uint256_t from_be_bytes(std::span<const uint8_t> bytes) noexcept;
    std::array<uint8_t, 32> to_be_bytes() const noexcept;
    std::string to_hex() const;

    bool is_zero() const noexcept;
    bool operator==(const uint256_t& o) const noexcept = default;
    bool operator<(const uint256_t& o) const noexcept;
    bool operator>(const uint256_t& o) const noexcept { return o < *this; }

    uint256_t operator+(const uint256_t& o) const noexcept;
    uint256_t operator-(const uint256_t& o) const noexcept;
    uint256_t operator*(const uint256_t& o) const noexcept;
    uint256_t operator/(const uint256_t& o) const noexcept;
    uint256_t operator%(const uint256_t& o) const noexcept;

    uint256_t operator&(const uint256_t& o) const noexcept;
    uint256_t operator|(const uint256_t& o) const noexcept;
    uint256_t operator^(const uint256_t& o) const noexcept;
    uint256_t operator~() const noexcept;
    uint256_t shl(unsigned int shift) const noexcept;
    uint256_t shr(unsigned int shift) const noexcept;
};

struct uint256_hash {
    std::size_t operator()(const uint256_t& v) const noexcept {
        return static_cast<std::size_t>(v.limbs[0] ^ (v.limbs[1] * 0x9e3779b97f4a7c15ULL));
    }
};

enum class EvmStatus {
    SUCCESS,
    REVERTED,
    OUT_OF_GAS,
    STACK_UNDERFLOW,
    STACK_OVERFLOW,
    INVALID_OPCODE,
    INVALID_JUMP
};

struct EvmResult {
    EvmStatus status{EvmStatus::SUCCESS};
    uint64_t gas_used{0};
    uint64_t gas_remaining{0};
    std::vector<uint8_t> return_data{};
    std::size_t steps_executed{0};
};

class EvmMachine {
public:
    static constexpr std::size_t MAX_STACK_DEPTH = 1024;
    static constexpr std::size_t MAX_MEMORY_BYTES = 1024 * 1024; // 1 MB safety cap

    EvmMachine() = default;

    // Disassembles raw EVM bytecode into human-readable mnemonics & PC offsets
    static std::string disassemble(std::span<const uint8_t> bytecode);

    // Executes EVM bytecode deterministically with strict gas & stack bounds
    EvmResult execute(std::span<const uint8_t> bytecode,
                      std::span<const uint8_t> calldata = {},
                      uint64_t gas_limit = 100000,
                      bool trace = false);

    const std::vector<uint256_t>& stack() const noexcept { return stack_; }
    const std::unordered_map<uint256_t, uint256_t, uint256_hash>& storage() const noexcept { return storage_; }

private:
    std::vector<uint256_t> stack_;
    std::vector<uint8_t> memory_;
    std::unordered_map<uint256_t, uint256_t, uint256_hash> storage_;

    bool expand_memory(std::size_t offset, std::size_t size, uint64_t& gas_rem);
};

} // namespace tyr

#endif // TYR_EVM_HPP

