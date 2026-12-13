#ifndef TYR_KECCAK256_HPP
#define TYR_KECCAK256_HPP

#include <array>
#include <cstdint>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tyr {

using Hash256 = std::array<uint8_t, 32>;
using Address = std::array<uint8_t, 20>;

class Keccak256 {
public:
    static constexpr std::size_t RATE_BYTES = 136; // 1088 bits (256-bit security level)

    Keccak256() noexcept;

    void reset() noexcept;
    void update(std::span<const uint8_t> data) noexcept;
    void update(std::string_view text) noexcept;
    Hash256 finalize() noexcept;

    static Hash256 hash(std::span<const uint8_t> data) noexcept;
    static Hash256 hash(std::string_view text) noexcept;

    // Derives 20-byte Ethereum address from uncompressed 64-byte public key (X || Y)
    static Address derive_address(std::span<const uint8_t, 64> pubkey_xy) noexcept;

    // Formats 20-byte address with EIP-55 mixed-case checksum
    static std::string to_eip55_address(const Address& addr);

    // Hex encoding / decoding utilities
    static std::string to_hex(std::span<const uint8_t> bytes, bool prefix = true);
    static bool from_hex(std::string_view hex, std::vector<uint8_t>& out);

private:
    uint64_t state_[25]{};
    uint8_t buffer_[RATE_BYTES]{};
    std::size_t buffer_len_{0};

    void permute() noexcept;
};

} // namespace tyr

#endif // TYR_KECCAK256_HPP

