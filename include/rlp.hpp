#ifndef TYR_RLP_HPP
#define TYR_RLP_HPP

#include "keccak256.hpp"
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <string>
#include <optional>

namespace tyr {

struct RlpItem {
    bool is_list{false};
    std::vector<uint8_t> bytes{};
    std::vector<RlpItem> items{};

    static RlpItem from_bytes(std::span<const uint8_t> data) {
        RlpItem out;
        out.is_list = false;
        out.bytes.assign(data.begin(), data.end());
        return out;
    }

    static RlpItem from_uint(uint64_t val) {
        RlpItem out;
        out.is_list = false;
        if (val == 0) return out;
        uint8_t buf[8];
        int len = 0;
        while (val > 0) {
            buf[7 - len] = static_cast<uint8_t>(val & 0xFFULL);
            val >>= 8;
            ++len;
        }
        out.bytes.assign(buf + (8 - len), buf + 8);
        return out;
    }

    static RlpItem from_list(std::vector<RlpItem> children) {
        RlpItem out;
        out.is_list = true;
        out.items = std::move(children);
        return out;
    }

    uint64_t to_uint64() const noexcept {
        uint64_t v = 0;
        for (uint8_t b : bytes) {
            v = (v << 8) | static_cast<uint64_t>(b);
        }
        return v;
    }
};

struct EthTransaction {
    uint64_t nonce{0};
    uint64_t gas_price{0};
    uint64_t gas_limit{0};
    std::vector<uint8_t> to{};
    std::vector<uint8_t> value{};
    std::vector<uint8_t> data{};
    uint64_t v{0};
    std::vector<uint8_t> r{};
    std::vector<uint8_t> s{};
    Hash256 tx_hash{};
};

class RlpCodec {
public:
    // Encodes an RlpItem tree into canonical Ethereum RLP bytes
    static std::vector<uint8_t> encode(const RlpItem& item);

    // Decodes canonical RLP bytes into an RlpItem tree (rejects non-canonical encodings)
    static std::optional<RlpItem> decode(std::span<const uint8_t> input);

    // Decodes a raw legacy / EIP-155 Ethereum transaction and computes its Keccak-256 hash
    static std::optional<EthTransaction> decode_transaction(std::span<const uint8_t> raw_tx);

private:
    static std::optional<RlpItem> decode_stream(std::span<const uint8_t> input, std::size_t& offset);
    static void encode_length(std::size_t len, uint8_t base_offset, std::vector<uint8_t>& out);
};

} // namespace tyr

#endif // TYR_RLP_HPP

