#include "evm.hpp"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <algorithm>

namespace tyr {

uint256_t uint256_t::from_be_bytes(std::span<const uint8_t> bytes) noexcept {
    uint256_t out{};
    std::size_t len = std::min<std::size_t>(bytes.size(), 32);
    for (std::size_t i = 0; i < len; ++i) {
        uint8_t b = bytes[bytes.size() - 1 - i];
        out.limbs[i / 8] |= static_cast<uint64_t>(b) << ((i % 8) * 8);
    }
    return out;
}

std::array<uint8_t, 32> uint256_t::to_be_bytes() const noexcept {
    std::array<uint8_t, 32> out{};
    for (std::size_t i = 0; i < 32; ++i) {
        out[31 - i] = static_cast<uint8_t>((limbs[i / 8] >> ((i % 8) * 8)) & 0xFFULL);
    }
    return out;
}

std::string uint256_t::to_hex() const {
    auto bytes = to_be_bytes();
    return Keccak256::to_hex(bytes, true);
}

bool uint256_t::is_zero() const noexcept {
    return (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0;
}

bool uint256_t::operator<(const uint256_t& o) const noexcept {
    for (int i = 3; i >= 0; --i) {
        if (limbs[i] != o.limbs[i]) return limbs[i] < o.limbs[i];
    }
    return false;
}

uint256_t uint256_t::operator+(const uint256_t& o) const noexcept {
    uint256_t res{};
    uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t a = limbs[i];
        uint64_t b = o.limbs[i];
        uint64_t sum1 = a + b;
        uint64_t c1 = (sum1 < a) ? 1ULL : 0ULL;
        uint64_t sum2 = sum1 + carry;
        uint64_t c2 = (sum2 < sum1) ? 1ULL : 0ULL;
        res.limbs[i] = sum2;
        carry = c1 | c2;
    }
    return res;
}

uint256_t uint256_t::operator-(const uint256_t& o) const noexcept {
    uint256_t res{};
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t a = limbs[i];
        uint64_t b = o.limbs[i];
        uint64_t diff1 = a - b;
        uint64_t b1 = (a < b) ? 1ULL : 0ULL;
        uint64_t diff2 = diff1 - borrow;
        uint64_t b2 = (diff1 < borrow) ? 1ULL : 0ULL;
        res.limbs[i] = diff2;
        borrow = b1 | b2;
    }
    return res;
}

namespace {
// Pure ISO C++ 64x64 -> 128-bit multiplication helper (hi, lo)
void mul64(uint64_t a, uint64_t b, uint64_t& hi, uint64_t& lo) noexcept {
    uint64_t a_lo = a & 0xFFFFFFFFULL;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL;
    uint64_t b_hi = b >> 32;

    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;

    uint64_t mid1 = (p0 >> 32) + (p1 & 0xFFFFFFFFULL);
    uint64_t mid2 = mid1 + (p2 & 0xFFFFFFFFULL);

    lo = (mid2 << 32) | (p0 & 0xFFFFFFFFULL);
    hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid2 >> 32);
}
} // namespace

uint256_t uint256_t::operator*(const uint256_t& o) const noexcept {
    uint256_t res{};
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; i + j < 4; ++j) {
            uint64_t hi = 0, lo = 0;
            mul64(limbs[i], o.limbs[j], hi, lo);

            uint64_t sum1 = res.limbs[i + j] + lo;
            uint64_t c1 = (sum1 < res.limbs[i + j]) ? 1ULL : 0ULL;

            uint64_t sum2 = sum1 + carry;
            uint64_t c2 = (sum2 < sum1) ? 1ULL : 0ULL;

            res.limbs[i + j] = sum2;
            carry = hi + c1 + c2;
        }
    }
    return res;
}

uint256_t uint256_t::operator&(const uint256_t& o) const noexcept {
    uint256_t res{};
    for (int i = 0; i < 4; ++i) res.limbs[i] = limbs[i] & o.limbs[i];
    return res;
}

uint256_t uint256_t::operator|(const uint256_t& o) const noexcept {
    uint256_t res{};
    for (int i = 0; i < 4; ++i) res.limbs[i] = limbs[i] | o.limbs[i];
    return res;
}

uint256_t uint256_t::operator^(const uint256_t& o) const noexcept {
    uint256_t res{};
    for (int i = 0; i < 4; ++i) res.limbs[i] = limbs[i] ^ o.limbs[i];
    return res;
}

uint256_t uint256_t::operator~() const noexcept {
    uint256_t res{};
    for (int i = 0; i < 4; ++i) res.limbs[i] = ~limbs[i];
    return res;
}

uint256_t uint256_t::shl(unsigned int shift) const noexcept {
    if (shift >= 256) return uint256_t{};
    if (shift == 0) return *this;
    uint256_t res{};
    unsigned int word_shift = shift / 64;
    unsigned int bit_shift = shift % 64;
    for (unsigned int i = word_shift; i < 4; ++i) {
        res.limbs[i] = limbs[i - word_shift] << bit_shift;
        if (bit_shift > 0 && i > word_shift) {
            res.limbs[i] |= limbs[i - word_shift - 1] >> (64 - bit_shift);
        }
    }
    return res;
}

uint256_t uint256_t::shr(unsigned int shift) const noexcept {
    if (shift >= 256) return uint256_t{};
    if (shift == 0) return *this;
    uint256_t res{};
    unsigned int word_shift = shift / 64;
    unsigned int bit_shift = shift % 64;
    for (unsigned int i = 0; i + word_shift < 4; ++i) {
        res.limbs[i] = limbs[i + word_shift] >> bit_shift;
        if (bit_shift > 0 && i + word_shift + 1 < 4) {
            res.limbs[i] |= limbs[i + word_shift + 1] << (64 - bit_shift);
        }
    }
    return res;
}

uint256_t uint256_t::operator/(const uint256_t& divisor) const noexcept {
    if (divisor.is_zero()) return uint256_t{};
    uint256_t quotient{};
    uint256_t remainder{};
    for (int bit = 255; bit >= 0; --bit) {
        remainder = remainder.shl(1);
        uint64_t b = (limbs[bit / 64] >> (bit % 64)) & 1ULL;
        remainder.limbs[0] |= b;
        if (!(remainder < divisor)) {
            remainder = remainder - divisor;
            quotient.limbs[bit / 64] |= (1ULL << (bit % 64));
        }
    }
    return quotient;
}

uint256_t uint256_t::operator%(const uint256_t& divisor) const noexcept {
    if (divisor.is_zero()) return uint256_t{};
    uint256_t remainder{};
    for (int bit = 255; bit >= 0; --bit) {
        remainder = remainder.shl(1);
        uint64_t b = (limbs[bit / 64] >> (bit % 64)) & 1ULL;
        remainder.limbs[0] |= b;
        if (!(remainder < divisor)) {
            remainder = remainder - divisor;
        }
    }
    return remainder;
}

namespace {

const char* opcode_name(uint8_t op) noexcept {
    switch (op) {
        case 0x00: return "STOP";
        case 0x01: return "ADD";
        case 0x02: return "MUL";
        case 0x03: return "SUB";
        case 0x04: return "DIV";
        case 0x06: return "MOD";
        case 0x10: return "LT";
        case 0x11: return "GT";
        case 0x14: return "EQ";
        case 0x15: return "ISZERO";
        case 0x16: return "AND";
        case 0x17: return "OR";
        case 0x18: return "XOR";
        case 0x19: return "NOT";
        case 0x20: return "SHA3";
        case 0x35: return "CALLDATALOAD";
        case 0x36: return "CALLDATASIZE";
        case 0x50: return "POP";
        case 0x51: return "MLOAD";
        case 0x52: return "MSTORE";
        case 0x54: return "SLOAD";
        case 0x55: return "SSTORE";
        case 0x56: return "JUMP";
        case 0x57: return "JUMPI";
        case 0x58: return "PC";
        case 0x59: return "MSIZE";
        case 0x5A: return "GAS";
        case 0x5B: return "JUMPDEST";
        case 0xF3: return "RETURN";
        case 0xFD: return "REVERT";
        default:   return "UNKNOWN";
    }
}

} // namespace

std::string EvmMachine::disassemble(std::span<const uint8_t> bytecode) {
    std::ostringstream oss;
    std::size_t pc = 0;
    while (pc < bytecode.size()) {
        uint8_t op = bytecode[pc];
        oss << "0x" << std::hex << std::setw(4) << std::setfill('0') << pc << ": ";
        if (op >= 0x60 && op <= 0x7F) {
            std::size_t push_len = static_cast<std::size_t>(op - 0x60 + 1);
            oss << "PUSH" << std::dec << push_len << " ";
            std::size_t avail = std::min(push_len, bytecode.size() - pc - 1);
            oss << Keccak256::to_hex(bytecode.subspan(pc + 1, avail), true) << "\n";
            pc += 1 + push_len;
        } else if (op >= 0x80 && op <= 0x8F) {
            oss << "DUP" << std::dec << (op - 0x80 + 1) << "\n";
            ++pc;
        } else if (op >= 0x90 && op <= 0x9F) {
            oss << "SWAP" << std::dec << (op - 0x90 + 1) << "\n";
            ++pc;
        } else {
            oss << opcode_name(op) << "\n";
            ++pc;
        }
    }
    return oss.str();
}

bool EvmMachine::expand_memory(std::size_t offset, std::size_t size, uint64_t& gas_rem) {
    if (size == 0) return true;
    std::size_t end = offset + size;
    if (end > MAX_MEMORY_BYTES) return false;
    std::size_t new_words = (end + 31) / 32;
    std::size_t old_words = memory_.size() / 32;
    if (new_words > old_words) {
        uint64_t cost = (new_words - old_words) * 3;
        if (gas_rem < cost) return false;
        gas_rem -= cost;
        memory_.resize(new_words * 32, 0);
    }
    return true;
}

EvmResult EvmMachine::execute(std::span<const uint8_t> bytecode,
                              std::span<const uint8_t> calldata,
                              uint64_t gas_limit,
                              bool trace) {
    stack_.clear();
    memory_.clear();
    storage_.clear();

    EvmResult res{};
    uint64_t gas = gas_limit;
    std::size_t pc = 0;

    std::vector<bool> valid_jumpdest(bytecode.size(), false);
    for (std::size_t i = 0; i < bytecode.size();) {
        uint8_t op = bytecode[i];
        if (op == 0x5B) {
            valid_jumpdest[i] = true;
            ++i;
        } else if (op >= 0x60 && op <= 0x7F) {
            i += 1 + static_cast<std::size_t>(op - 0x60 + 1);
        } else {
            ++i;
        }
    }

    auto charge_gas = [&](uint64_t cost) -> bool {
        if (gas < cost) {
            res.status = EvmStatus::OUT_OF_GAS;
            return false;
        }
        gas -= cost;
        return true;
    };

        auto pop = [&](uint256_t& out) -> bool {
        if (stack_.empty()) {
            res.status = EvmStatus::STACK_UNDERFLOW;
            return false;
        }
        out = stack_.back();
        stack_.pop_back();
        return true;
    };

    auto push = [&](const uint256_t& val) -> bool {
        if (stack_.size() >= MAX_STACK_DEPTH) {
            res.status = EvmStatus::STACK_OVERFLOW;
            return false;
        }
        stack_.push_back(val);
        return true;
    };

    while (pc < bytecode.size()) {
        uint8_t op = bytecode[pc];
        ++res.steps_executed;

        if (trace) {
            std::cout << "[PC 0x" << std::hex << std::setw(3) << std::setfill('0') << pc
                      << " | Gas " << std::dec << gas << "] ";
            if (op >= 0x60 && op <= 0x7F) std::cout << "PUSH" << (op - 0x60 + 1);
            else if (op >= 0x80 && op <= 0x8F) std::cout << "DUP" << (op - 0x80 + 1);
            else if (op >= 0x90 && op <= 0x9F) std::cout << "SWAP" << (op - 0x90 + 1);
            else std::cout << opcode_name(op);
            std::cout << " (stack=" << stack_.size() << ")\n";
        }

        if (op == 0x00) { // STOP
            break;
        } else if (op == 0x01) { // ADD
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a + b)) break;
            ++pc;
        } else if (op == 0x02) { // MUL
            if (!charge_gas(5)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a * b)) break;
            ++pc;
        } else if (op == 0x03) { // SUB
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a - b)) break;
            ++pc;
        } else if (op == 0x04) { // DIV
            if (!charge_gas(5)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a / b)) break;
            ++pc;
        } else if (op == 0x06) { // MOD
            if (!charge_gas(5)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a % b)) break;
            ++pc;
        } else if (op == 0x10) { // LT
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(uint256_t{(a < b) ? 1ULL : 0ULL})) break;
            ++pc;
        } else if (op == 0x11) { // GT
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(uint256_t{(a > b) ? 1ULL : 0ULL})) break;
            ++pc;
        } else if (op == 0x14) { // EQ
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(uint256_t{(a == b) ? 1ULL : 0ULL})) break;
            ++pc;
        } else if (op == 0x15) { // ISZERO
            if (!charge_gas(3)) break;
            uint256_t a;
            if (!pop(a) || !push(uint256_t{a.is_zero() ? 1ULL : 0ULL})) break;
            ++pc;
        } else if (op == 0x16) { // AND
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a & b)) break;
            ++pc;
        } else if (op == 0x17) { // OR
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a | b)) break;
            ++pc;
        } else if (op == 0x18) { // XOR
            if (!charge_gas(3)) break;
            uint256_t a, b;
            if (!pop(a) || !pop(b) || !push(a ^ b)) break;
            ++pc;
        } else if (op == 0x19) { // NOT
            if (!charge_gas(3)) break;
            uint256_t a;
            if (!pop(a) || !push(~a)) break;
            ++pc;
        } else if (op == 0x20) { // SHA3 / KECCAK256
            uint256_t offset_u, size_u;
            if (!pop(offset_u) || !pop(size_u)) break;
            std::size_t off = static_cast<std::size_t>(offset_u.limbs[0]);
            std::size_t sz = static_cast<std::size_t>(size_u.limbs[0]);
            uint64_t words = (sz + 31) / 32;
            if (!charge_gas(30 + words * 6)) break;
            if (!expand_memory(off, sz, gas)) { res.status = EvmStatus::OUT_OF_GAS; break; }
            Hash256 h = Keccak256::hash(std::span<const uint8_t>(memory_.data() + off, sz));
            if (!push(uint256_t::from_be_bytes(h))) break;
            ++pc;
        } else if (op == 0x35) { // CALLDATALOAD
            if (!charge_gas(3)) break;
            uint256_t offset_u;
            if (!pop(offset_u)) break;
            std::array<uint8_t, 32> word{};
            std::size_t off = static_cast<std::size_t>(offset_u.limbs[0]);
            for (std::size_t i = 0; i < 32; ++i) {
                if (off + i < calldata.size()) word[i] = calldata[off + i];
            }
            if (!push(uint256_t::from_be_bytes(word))) break;
            ++pc;
        } else if (op == 0x36) { // CALLDATASIZE
            if (!charge_gas(2)) break;
            if (!push(uint256_t{calldata.size()})) break;
            ++pc;
        } else if (op == 0x50) { // POP
            if (!charge_gas(2)) break;
            uint256_t dummy;
            if (!pop(dummy)) break;
            ++pc;
        } else if (op == 0x51) { // MLOAD
            if (!charge_gas(3)) break;
            uint256_t offset_u;
            if (!pop(offset_u)) break;
            std::size_t off = static_cast<std::size_t>(offset_u.limbs[0]);
            if (!expand_memory(off, 32, gas)) { res.status = EvmStatus::OUT_OF_GAS; break; }
            if (!push(uint256_t::from_be_bytes(std::span<const uint8_t>(memory_.data() + off, 32)))) break;
            ++pc;
        } else if (op == 0x52) { // MSTORE
            if (!charge_gas(3)) break;
            uint256_t offset_u, val;
            if (!pop(offset_u) || !pop(val)) break;
            std::size_t off = static_cast<std::size_t>(offset_u.limbs[0]);
            if (!expand_memory(off, 32, gas)) { res.status = EvmStatus::OUT_OF_GAS; break; }
            auto bytes = val.to_be_bytes();
            std::memcpy(memory_.data() + off, bytes.data(), 32);
            ++pc;
        } else if (op == 0x54) { // SLOAD
            if (!charge_gas(100)) break;
            uint256_t key;
            if (!pop(key)) break;
            auto it = storage_.find(key);
            uint256_t val = (it != storage_.end()) ? it->second : uint256_t{0};
            if (!push(val)) break;
            ++pc;
        } else if (op == 0x55) { // SSTORE
            if (!charge_gas(2900)) break;
            uint256_t key, val;
            if (!pop(key) || !pop(val)) break;
            storage_[key] = val;
            ++pc;
        } else if (op == 0x56) { // JUMP
            if (!charge_gas(8)) break;
            uint256_t dest_u;
            if (!pop(dest_u)) break;
            std::size_t dest = static_cast<std::size_t>(dest_u.limbs[0]);
            if (dest >= bytecode.size() || !valid_jumpdest[dest]) {
                res.status = EvmStatus::INVALID_JUMP;
                break;
            }
            pc = dest;
        } else if (op == 0x57) { // JUMPI
            if (!charge_gas(10)) break;
            uint256_t dest_u, cond;
            if (!pop(dest_u) || !pop(cond)) break;
            if (!cond.is_zero()) {
                std::size_t dest = static_cast<std::size_t>(dest_u.limbs[0]);
                if (dest >= bytecode.size() || !valid_jumpdest[dest]) {
                    res.status = EvmStatus::INVALID_JUMP;
                    break;
                }
                pc = dest;
            } else {
                ++pc;
            }
        } else if (op == 0x58) { // PC
            if (!charge_gas(2)) break;
            if (!push(uint256_t{pc})) break;
            ++pc;
        } else if (op == 0x59) { // MSIZE
            if (!charge_gas(2)) break;
            if (!push(uint256_t{memory_.size()})) break;
            ++pc;
        } else if (op == 0x5A) { // GAS
            if (!charge_gas(2)) break;
            if (!push(uint256_t{gas})) break;
            ++pc;
        } else if (op == 0x5B) { // JUMPDEST
            if (!charge_gas(1)) break;
            ++pc;
        } else if (op >= 0x60 && op <= 0x7F) { // PUSH1..PUSH32
            if (!charge_gas(3)) break;
            std::size_t len = static_cast<std::size_t>(op - 0x60 + 1);
            std::array<uint8_t, 32> padded{};
            for (std::size_t i = 0; i < len && (pc + 1 + i) < bytecode.size(); ++i) {
                padded[32 - len + i] = bytecode[pc + 1 + i];
            }
                        if (!push(uint256_t::from_be_bytes(padded))) break;
            pc += 1 + len;
        } else if (op >= 0x80 && op <= 0x8F) { // DUP1..DUP16
            if (!charge_gas(3)) break;
            std::size_t depth = static_cast<std::size_t>(op - 0x80 + 1);
            if (stack_.size() < depth) { res.status = EvmStatus::STACK_UNDERFLOW; break; }
            if (!push(stack_[stack_.size() - depth])) break;
            ++pc;
        } else if (op >= 0x90 && op <= 0x9F) { // SWAP1..SWAP16
            if (!charge_gas(3)) break;
            std::size_t depth = static_cast<std::size_t>(op - 0x90 + 1);
            if (stack_.size() <= depth) { res.status = EvmStatus::STACK_UNDERFLOW; break; }
            std::swap(stack_.back(), stack_[stack_.size() - 1 - depth]);
            ++pc;
        } else if (op == 0xF3 || op == 0xFD) { // RETURN / REVERT
            uint256_t offset_u, size_u;
            if (!pop(offset_u) || !pop(size_u)) break;
            std::size_t off = static_cast<std::size_t>(offset_u.limbs[0]);
            std::size_t sz = static_cast<std::size_t>(size_u.limbs[0]);
            if (!expand_memory(off, sz, gas)) { res.status = EvmStatus::OUT_OF_GAS; break; }
            res.return_data.assign(memory_.begin() + static_cast<std::ptrdiff_t>(off),
                                   memory_.begin() + static_cast<std::ptrdiff_t>(off + sz));
            res.status = (op == 0xF3) ? EvmStatus::SUCCESS : EvmStatus::REVERTED;
            break;
        } else {
            res.status = EvmStatus::INVALID_OPCODE;
            break;
        }
    }

    res.gas_used = gas_limit - gas;
    res.gas_remaining = gas;
    return res;
}

} // namespace tyr

