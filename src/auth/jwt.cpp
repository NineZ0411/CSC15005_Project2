#include "auth/jwt.h"

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace auth {
namespace {

constexpr std::string_view kAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::uint32_t to_byte(char value) {
    return static_cast<unsigned char>(value);
}

std::string base64url_encode(std::string_view bytes) {
    std::string encoded;
    encoded.reserve((bytes.size() + 2) / 3 * 4);

    std::size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        const std::uint32_t block = (to_byte(bytes[i]) << 16) |
                                    (to_byte(bytes[i + 1]) << 8) |
                                    to_byte(bytes[i + 2]);
        encoded += kAlphabet[(block >> 18) & 63];
        encoded += kAlphabet[(block >> 12) & 63];
        encoded += kAlphabet[(block >> 6) & 63];
        encoded += kAlphabet[block & 63];
    }

    const std::size_t remaining = bytes.size() - i;
    if (remaining > 0) {
        std::uint32_t block = to_byte(bytes[i]) << 16;
        if (remaining == 2) {
            block |= to_byte(bytes[i + 1]) << 8;
        }
        encoded += kAlphabet[(block >> 18) & 63];
        encoded += kAlphabet[(block >> 12) & 63];
        if (remaining == 2) {
            encoded += kAlphabet[(block >> 6) & 63];
        }
    }

    return encoded;
}

std::optional<std::string> base64url_decode(const std::string& text) {
    std::string decoded;
    std::uint32_t buffer = 0;
    int bits = 0;

    for (const char character : text) {
        const std::size_t value = kAlphabet.find(character);
        if (value == std::string_view::npos) {
            return std::nullopt;
        }

        buffer = (buffer << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            decoded += static_cast<char>((buffer >> bits) & 0xFF);
        }
    }

    return decoded;
}

const std::string& header_segment() {
    static const std::string segment =
        base64url_encode(R"({"alg":"HS256","typ":"JWT"})");
    return segment;
}

void require_secret(const std::string& secret) {
    if (secret.empty()) {
        throw std::invalid_argument("JWT secret must not be empty");
    }
}

std::string sign(const std::string& secret, const std::string& signing_input) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    if (HMAC(
            EVP_sha256(),
            secret.data(),
            static_cast<int>(secret.size()),
            reinterpret_cast<const unsigned char*>(signing_input.data()),
            signing_input.size(),
            digest,
            &length
        ) == nullptr) {
        throw std::runtime_error("Failed to sign the JWT");
    }

    return base64url_encode(
        std::string_view(reinterpret_cast<const char*>(digest), length)
    );
}

std::int64_t seconds_since_epoch(std::chrono::system_clock::time_point time) {
    return std::chrono::time_point_cast<std::chrono::seconds>(time)
        .time_since_epoch()
        .count();
}

} 

std::string Jwt::generate(
    const common::UserId& user_id,
    const std::string& secret,
    std::chrono::seconds expiration
) {
    require_secret(secret);

    const std::int64_t issued_at =
        seconds_since_epoch(std::chrono::system_clock::now());

    const nlohmann::json payload = {
        {"sub", user_id},
        {"iat", issued_at},
        {"exp", issued_at + expiration.count()}
    };

    const std::string signing_input =
        header_segment() + '.' + base64url_encode(payload.dump());

    return signing_input + '.' + sign(secret, signing_input);
}

std::optional<JwtPayload> Jwt::verify(
    const std::string& token,
    const std::string& secret
) {
    require_secret(secret);

    const std::size_t first_dot = token.find('.');
    if (first_dot == std::string::npos) {
        return std::nullopt;
    }
    const std::size_t second_dot = token.find('.', first_dot + 1);
    if (second_dot == std::string::npos ||
        token.find('.', second_dot + 1) != std::string::npos) {
        return std::nullopt;
    }

    const std::string header = token.substr(0, first_dot);
    const std::string signing_input = token.substr(0, second_dot);
    const std::string payload_text =
        token.substr(first_dot + 1, second_dot - first_dot - 1);
    const std::string signature = token.substr(second_dot + 1);

    if (header != header_segment()) {
        return std::nullopt;
    }

    const std::string expected_signature = sign(secret, signing_input);
    if (signature.size() != expected_signature.size() ||
        CRYPTO_memcmp(
            signature.data(),
            expected_signature.data(),
            signature.size()
        ) != 0) {
        return std::nullopt;
    }

    const auto decoded = base64url_decode(payload_text);
    if (!decoded) {
        return std::nullopt;
    }

    const nlohmann::json payload =
        nlohmann::json::parse(*decoded, nullptr, false);
    if (!payload.is_object()) {
        return std::nullopt;
    }

    const auto subject = payload.find("sub");
    const auto issued_at = payload.find("iat");
    const auto expires_at = payload.find("exp");
    if (subject == payload.end() || !subject->is_string() ||
        issued_at == payload.end() || !issued_at->is_number_integer() ||
        expires_at == payload.end() || !expires_at->is_number_integer()) {
        return std::nullopt;
    }

    const std::int64_t expires = expires_at->get<std::int64_t>();
    if (seconds_since_epoch(std::chrono::system_clock::now()) >= expires) {
        return std::nullopt;
    }

    return JwtPayload{
        subject->get<std::string>(),
        std::chrono::system_clock::time_point{
            std::chrono::seconds{issued_at->get<std::int64_t>()}
        },
        std::chrono::system_clock::time_point{std::chrono::seconds{expires}}
    };
}

} 