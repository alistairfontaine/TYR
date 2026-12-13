#include "keccak256.hpp"
#include <cstring>
#include <cctype>

namespace tyr {

namespace {

constexpr std::array<uint64_t, 24> generate_round_constants() noexcept {
    std::array<uint64_t, 24> rc{};
    uint8_t lfsr = 0x01;
    for (std::size_t round = 0; round < 24; ++round) {
        uint64_t val = 0;
        for (int j = 0; j < 7; ++j) {
            if (lfsr & 0x01) {
                val |= (1ULL << ((1 << j) - 1));
            }
            bool carry = (lfsr & 0x80) != 0;
            lfsr = static_cast<uint8_t>(lfsr << 1);
            if (carry) {
                lfsr ^= 0x71;
            }
        }
        rc[round] = val;
    }
    return rc;
}

constexpr auto ROUND_CONSTANTS = generate_round_constants();



constexpr unsigned int ROTATION_OFFSETS[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

constexpr std::size_t PILN_INDICES[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

constexpr uint64_t rotl64(uint64_t x, unsigned int s) noexcept {
    return (x << s) | (x >> (64 - s));
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

Keccak256::Keccak256() noexcept {
    reset();
}

void Keccak256::reset() noexcept {
    std::memset(state_, 0, sizeof(state_));
    std::memset(buffer_, 0, sizeof(buffer_));
    buffer_len_ = 0;
}

void Keccak256::permute() noexcept {
    uint64_t bc[5];
    for (int round = 0; round < 24; ++round) {
        // Theta
        for (int i = 0; i < 5; ++i) {
            bc[i] = state_[i] ^ state_[i + 5] ^ state_[i + 10] ^ state_[i + 15] ^ state_[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                state_[j + i] ^= t;
            }
        }

        // Rho & Pi
        uint64_t t = state_[1];
        for (int i = 0; i < 24; ++i) {
            std::size_t j = PILN_INDICES[i];
            bc[0] = state_[j];
            state_[j] = rotl64(t, ROTATION_OFFSETS[i]);
            t = bc[0];
        }

        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) {
                bc[i] = state_[j + i];
            }
            for (int i = 0; i < 5; ++i) {
                state_[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        // Iota
        state_[0] ^= ROUND_CONSTANTS[round];
    }
}

void Keccak256::update(std::span<const uint8_t> data) noexcept {
    std::size_t offset = 0;
    while (offset < data.size()) {
        std::size_t space = RATE_BYTES - buffer_len_;
        std::size_t chunk = (data.size() - offset < space) ? (data.size() - offset) : space;
        std::memcpy(buffer_ + buffer_len_, data.data() + offset, chunk);
        buffer_len_ += chunk;
        offset += chunk;

        if (buffer_len_ == RATE_BYTES) {
            for (std::size_t i = 0; i < RATE_BYTES / 8; ++i) {
                uint64_t word = 0;
                for (std::size_t b = 0; b < 8; ++b) {
                    word |= static_cast<uint64_t>(buffer_[i * 8 + b]) << (8 * b);
                }
                state_[i] ^= word;
            }
            permute();
            buffer_len_ = 0;
        }
    }
}

void Keccak256::update(std::string_view text) noexcept {
    update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

Hash256 Keccak256::finalize() noexcept {
    // Ethereum / original Keccak-256 domain padding: 0x01 ... 0x80
    buffer_[buffer_len_++] = 0x01;
    while (buffer_len_ < RATE_BYTES) {
        buffer_[buffer_len_++] = 0x00;
    }
    buffer_[RATE_BYTES - 1] |= 0x80;

    for (std::size_t i = 0; i < RATE_BYTES / 8; ++i) {
        uint64_t word = 0;
        for (std::size_t b = 0; b < 8; ++b) {
            word |= static_cast<uint64_t>(buffer_[i * 8 + b]) << (8 * b);
        }
        state_[i] ^= word;
    }
    permute();

    Hash256 out{};
    for (std::size_t i = 0; i < 4; ++i) {
        for (std::size_t b = 0; b < 8; ++b) {
            out[i * 8 + b] = static_cast<uint8_t>((state_[i] >> (8 * b)) & 0xFFULL);
        }
    }
    return out;
}

Hash256 Keccak256::hash(std::span<const uint8_t> data) noexcept {
    Keccak256 ctx;
    ctx.update(data);
    return ctx.finalize();
}

Hash256 Keccak256::hash(std::string_view text) noexcept {
    Keccak256 ctx;
    ctx.update(text);
    return ctx.finalize();
}

Address Keccak256::derive_address(std::span<const uint8_t, 64> pubkey_xy) noexcept {
    Hash256 digest = hash(pubkey_xy);
    Address addr{};
    std::memcpy(addr.data(), digest.data() + 12, 20);
    return addr;
}

std::string Keccak256::to_eip55_address(const Address& addr) {
    std::string lower_hex = to_hex(addr, false);
    Hash256 addr_hash = hash(lower_hex);

    std::string result = "0x";
    result.reserve(42);
    for (std::size_t i = 0; i < 40; ++i) {
        char c = lower_hex[i];
        if (c >= 'a' && c <= 'f') {
            uint8_t hash_nibble = (addr_hash[i / 2] >> ((i % 2 == 0) ? 4 : 0)) & 0x0F;
            if (hash_nibble >= 8) {
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            }
        }
        result.push_back(c);
    }
    return result;
}

std::string Keccak256::to_hex(std::span<const uint8_t> bytes, bool prefix) {
    static constexpr char HEX_CHARS[] = "0123456789abcdef";
    std::string out;
    out.reserve((prefix ? 2 : 0) + bytes.size() * 2);
    if (prefix) {
        out.append("0x");
    }
    for (uint8_t b : bytes) {
        out.push_back(HEX_CHARS[(b >> 4) & 0x0F]);
        out.push_back(HEX_CHARS[b & 0x0F]);
    }
    return out;
}

bool Keccak256::from_hex(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.starts_with("0x") || hex.starts_with("0X")) {
        hex.remove_prefix(2);
    }
    if (hex.size() % 2 != 0) {
        return false;
    }
    out.clear();
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

} // namespace tyr

