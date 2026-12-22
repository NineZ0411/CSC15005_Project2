#pragma once

#include "common/types.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace server {

// Base64 chuẩn (RFC 4648, có padding) để chuyển dữ liệu nhị phân qua JSON.

inline std::string base64_encode(const common::Bytes& data) {
    static const char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);

    std::size_t i = 0;
    for (; i + 2 < data.size(); i += 3) {
        const std::uint32_t n = (std::uint32_t{data[i]} << 16) |
                                (std::uint32_t{data[i + 1]} << 8) |
                                std::uint32_t{data[i + 2]};
        out += kTable[(n >> 18) & 63];
        out += kTable[(n >> 12) & 63];
        out += kTable[(n >> 6) & 63];
        out += kTable[n & 63];
    }

    if (i + 1 == data.size()) {
        const std::uint32_t n = std::uint32_t{data[i]} << 16;
        out += kTable[(n >> 18) & 63];
        out += kTable[(n >> 12) & 63];
        out += "==";
    } else if (i + 2 == data.size()) {
        const std::uint32_t n = (std::uint32_t{data[i]} << 16) |
                                (std::uint32_t{data[i + 1]} << 8);
        out += kTable[(n >> 18) & 63];
        out += kTable[(n >> 12) & 63];
        out += kTable[(n >> 6) & 63];
        out += '=';
    }

    return out;
}

// Trả về nullopt nếu chuỗi không phải Base64 hợp lệ.
inline std::optional<common::Bytes> base64_decode(const std::string& text) {
    if (text.size() % 4 != 0) {
        return std::nullopt;
    }

    auto value_of = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    common::Bytes out;
    out.reserve(text.size() / 4 * 3);

    for (std::size_t i = 0; i < text.size(); i += 4) {
        const bool last = (i + 4 == text.size());
        int vals[4];
        int padding = 0;

        for (int j = 0; j < 4; ++j) {
            const char c = text[i + static_cast<std::size_t>(j)];
            if (c == '=') {
                // Padding chỉ hợp lệ ở 1-2 ký tự cuối của khối cuối.
                if (!last || j < 2) {
                    return std::nullopt;
                }
                vals[j] = 0;
                ++padding;
            } else {
                if (padding > 0) {
                    return std::nullopt;
                }
                vals[j] = value_of(c);
                if (vals[j] < 0) {
                    return std::nullopt;
                }
            }
        }

        const std::uint32_t n = (std::uint32_t(vals[0]) << 18) |
                                (std::uint32_t(vals[1]) << 12) |
                                (std::uint32_t(vals[2]) << 6) |
                                std::uint32_t(vals[3]);

        out.push_back(static_cast<std::uint8_t>((n >> 16) & 0xFF));
        if (padding < 2) {
            out.push_back(static_cast<std::uint8_t>((n >> 8) & 0xFF));
        }
        if (padding < 1) {
            out.push_back(static_cast<std::uint8_t>(n & 0xFF));
        }
    }

    return out;
}

} // namespace server
