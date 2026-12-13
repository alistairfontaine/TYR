#include "rlp.hpp"
#include <algorithm>

namespace tyr {

void RlpCodec::encode_length(std::size_t len, uint8_t base_offset, std::vector<uint8_t>& out) {
    if (len < 56) {
        out.push_back(static_cast<uint8_t>(base_offset + len));
        return;
    }
    uint8_t len_bytes[8];
    int count = 0;
    std::size_t tmp = len;
    while (tmp > 0) {
        len_bytes[7 - count] = static_cast<uint8_t>(tmp & 0xFF);
        tmp >>= 8;
        ++count;
    }
    out.push_back(static_cast<uint8_t>(base_offset + 55 + count));
    for (int i = 0; i < count; ++i) {
        out.push_back(len_bytes[8 - count + i]);
    }
}

std::vector<uint8_t> RlpCodec::encode(const RlpItem& item) {
    std::vector<uint8_t> out;
    if (!item.is_list) {
        if (item.bytes.size() == 1 && item.bytes[0] < 0x80) {
            out.push_back(item.bytes[0]);
        } else {
            encode_length(item.bytes.size(), 0x80, out);
            out.insert(out.end(), item.bytes.begin(), item.bytes.end());
        }
    } else {
        std::vector<uint8_t> payload;
        for (const auto& child : item.items) {
            auto encoded_child = encode(child);
            payload.insert(payload.end(), encoded_child.begin(), encoded_child.end());
        }
        encode_length(payload.size(), 0xC0, out);
        out.insert(out.end(), payload.begin(), payload.end());
    }
    return out;
}

std::optional<RlpItem> RlpCodec::decode(std::span<const uint8_t> input) {
    if (input.empty()) return std::nullopt;
    std::size_t offset = 0;
    auto res = decode_stream(input, offset);
    if (!res.has_value() || offset != input.size()) {
        return std::nullopt;
    }
    return res;
}

std::optional<RlpItem> RlpCodec::decode_stream(std::span<const uint8_t> input, std::size_t& offset) {
    if (offset >= input.size()) return std::nullopt;

    uint8_t prefix = input[offset++];

    // Case 1: Single byte [0x00, 0x7F]
    if (prefix <= 0x7F) {
        RlpItem item;
        item.is_list = false;
        item.bytes.push_back(prefix);
        return item;
    }

    // Case 2: Short byte string [0x80, 0xB7] (0..55 bytes)
    if (prefix <= 0xB7) {
        std::size_t len = prefix - 0x80;
        if (offset + len > input.size()) return std::nullopt;
        // Reject non-canonical single byte < 0x80 encoded with 0x81 prefix
        if (len == 1 && input[offset] < 0x80) return std::nullopt;

        RlpItem item;
        item.is_list = false;
        item.bytes.assign(input.begin() + static_cast<std::ptrdiff_t>(offset),
                          input.begin() + static_cast<std::ptrdiff_t>(offset + len));
        offset += len;
        return item;
    }

    // Case 3: Long byte string [0xB8, 0xBF]
    if (prefix <= 0xBF) {
        std::size_t len_of_len = prefix - 0xB7;
        if (offset + len_of_len > input.size()) return std::nullopt;
        if (input[offset] == 0) return std::nullopt; // Reject leading zeros in length

        std::size_t len = 0;
        for (std::size_t i = 0; i < len_of_len; ++i) {
            len = (len << 8) | input[offset++];
        }
        if (len < 56 || offset + len > input.size()) return std::nullopt;

        RlpItem item;
        item.is_list = false;
        item.bytes.assign(input.begin() + static_cast<std::ptrdiff_t>(offset),
                          input.begin() + static_cast<std::ptrdiff_t>(offset + len));
        offset += len;
        return item;
    }

    // Case 4: Short list [0xC0, 0xF7] (0..55 bytes payload)
    if (prefix <= 0xF7) {
        std::size_t len = prefix - 0xC0;
        if (offset + len > input.size()) return std::nullopt;

        std::size_t end = offset + len;
        RlpItem list_item;
        list_item.is_list = true;
        while (offset < end) {
            auto child = decode_stream(input, offset);
            if (!child.has_value()) return std::nullopt;
            list_item.items.push_back(std::move(*child));
        }
        if (offset != end) return std::nullopt;
        return list_item;
    }

    // Case 5: Long list [0xF8, 0xFF]
    std::size_t len_of_len = prefix - 0xF7;
    if (offset + len_of_len > input.size()) return std::nullopt;
    if (input[offset] == 0) return std::nullopt;

    std::size_t len = 0;
    for (std::size_t i = 0; i < len_of_len; ++i) {
        len = (len << 8) | input[offset++];
    }
    if (len < 56 || offset + len > input.size()) return std::nullopt;

    std::size_t end = offset + len;
    RlpItem list_item;
    list_item.is_list = true;
    while (offset < end) {
        auto child = decode_stream(input, offset);
        if (!child.has_value()) return std::nullopt;
        list_item.items.push_back(std::move(*child));
    }
    if (offset != end) return std::nullopt;
    return list_item;
}

std::optional<EthTransaction> RlpCodec::decode_transaction(std::span<const uint8_t> raw_tx) {
    auto root = decode(raw_tx);
    if (!root.has_value() || !root->is_list || root->items.size() != 9) {
        return std::nullopt;
    }
    for (const auto& field : root->items) {
        if (field.is_list) return std::nullopt;
    }

    EthTransaction tx{};
    tx.nonce = root->items[0].to_uint64();
    tx.gas_price = root->items[1].to_uint64();
    tx.gas_limit = root->items[2].to_uint64();
    tx.to = root->items[3].bytes;
    tx.value = root->items[4].bytes;
    tx.data = root->items[5].bytes;
    tx.v = root->items[6].to_uint64();
    tx.r = root->items[7].bytes;
    tx.s = root->items[8].bytes;
    tx.tx_hash = Keccak256::hash(raw_tx);
    return tx;
}

} // namespace tyr

