#include "auth/jwt.h"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void require_throws(Function&& function, const std::string& message) {
    try {
        function();
    } catch (const Exception&) {
        return;
    } catch (...) {
    }
    throw std::runtime_error(message);
}

const std::string kSecret = "jwt-test-secret-0123456789abcdef0123456789";

// {"alg":"HS256","typ":"JWT"} và {"alg":"none","typ":"JWT"} theo base64url.
const std::string kHeader = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const std::string kNoneHeader = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";

// Các token dưới đây được tạo bằng Python (hmac, hashlib, base64), không dùng
// code C++, với kSecret. Payload của chúng:
//   kValidToken     {"exp":4102444800,"iat":1700000000,"sub":"user-42"}
//   kExpiredToken   {"exp":1700000100,"iat":1700000000,"sub":"user-42"}
//   kSubNotString   {"exp":4102444800,"iat":1700000000,"sub":42}
//   kMissingExp     {"iat":1700000000,"sub":"user-42"}
//   kPayloadNotJson not json
const std::string kValidToken =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMCwic3ViIjoidXNlci00MiJ9.py2d2YcEqL7yEEsHDE--l0yBGhMg6M3hlD-sAA9cAJE";
const std::string kExpiredToken =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3MDAwMDAxMDAsImlhdCI6MTcwMDAwMDAwMCwic3ViIjoidXNlci00MiJ9.Ml825BnTZJTfAgFmt9Rhv4EOBesdLoSvl5yQwBh_WHA";
const std::string kSubNotString =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMCwic3ViIjo0Mn0.6hpemeY48WOLRm9mSq8Po5YPoyVntfAbPEgvjUASfvE";
const std::string kMissingExp =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MDAwMDAwMDAsInN1YiI6InVzZXItNDIifQ.dPrLRJGCXPa_ll2Qx3jXi6RArEX5yHDYwPB65nF2Rsc";
const std::string kPayloadNotJson =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.bm90IGpzb24.dE2tEF7oaDftVK7ZOvcD2KyOVgMpbgI8uwqjZX2bzjA";

// Token có chữ ký HMAC đúng với kSecret nhưng header khác header của server:
//   kNoneHeaderSigned  header {"alg":"none","typ":"JWT"}
//   kReorderedHeader   header {"typ":"JWT","alg":"HS256"}
const std::string kNoneHeaderSigned =
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMCwic3ViIjoidXNlci00MiJ9.kUA1mxmH_yIRiSOnjSx-PQzx-tWHmJG2xVHR23vpkWQ";
const std::string kReorderedHeader =
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDAsImlhdCI6MTcwMDAwMDAwMCwic3ViIjoidXNlci00MiJ9.CQUQY7EiTiYG2HcERf8vWlYgFUkNPED4gr6braFbVE4";

// Lấy phần thứ index (0 = header, 1 = payload, 2 = chữ ký) của token hợp lệ.
std::string part(const std::string& token, std::size_t index) {
    std::size_t start = 0;
    for (std::size_t i = 0; i < index; ++i) {
        start = token.find('.', start) + 1;
    }
    const std::size_t end = token.find('.', start);
    return token.substr(
        start,
        end == std::string::npos ? std::string::npos : end - start
    );
}

std::string flip_last_character(std::string text) {
    text.back() = text.back() == 'A' ? 'B' : 'A';
    return text;
}

bool is_rejected(const std::string& token) {
    return !auth::Jwt::verify(token, kSecret).has_value();
}

void test_round_trip() {
    const auto before = std::chrono::system_clock::now();
    const std::string token =
        auth::Jwt::generate("user-42", kSecret, std::chrono::seconds(60));
    const auto after = std::chrono::system_clock::now();

    require(part(token, 0) == kHeader, "Header is not the fixed HS256 header");
    require(
        token.find_first_of("=+/") == std::string::npos,
        "Token is not plain base64url without padding"
    );

    const auto payload = auth::Jwt::verify(token, kSecret);
    require(payload.has_value(), "Valid token was rejected");
    require(payload->user_id == "user-42", "Token returned the wrong user id");
    require(
        payload->expires_at - payload->issued_at == std::chrono::seconds(60),
        "Token lifetime is not the requested 60 seconds"
    );
    require(
        payload->issued_at <= after &&
            payload->issued_at > before - std::chrono::seconds(1),
        "Token issue time is not the current time"
    );
}

void test_known_answer_from_independent_implementation() {
    const auto payload = auth::Jwt::verify(kValidToken, kSecret);
    require(
        payload.has_value(),
        "Token made by an independent implementation was rejected"
    );
    require(payload->user_id == "user-42", "Known token has the wrong user id");
    require(
        payload->issued_at ==
            std::chrono::system_clock::time_point{std::chrono::seconds{1700000000}},
        "Known token has the wrong issue time"
    );
    require(
        payload->expires_at ==
            std::chrono::system_clock::time_point{std::chrono::seconds{4102444800}},
        "Known token has the wrong expiry time"
    );
}

void test_wrong_secret() {
    const std::string token =
        auth::Jwt::generate("user-42", kSecret, std::chrono::seconds(60));

    require(
        !auth::Jwt::verify(token, kSecret + "x").has_value(),
        "Token was accepted with a different secret"
    );
    require(
        !auth::Jwt::verify(kValidToken, "another-secret").has_value(),
        "Known token was accepted with a different secret"
    );
}

void test_expired_tokens() {
    require(
        is_rejected(auth::Jwt::generate("user-42", kSecret, std::chrono::seconds(-1))),
        "Token that expired 1 second ago was accepted"
    );
    require(
        is_rejected(auth::Jwt::generate("user-42", kSecret, std::chrono::seconds(0))),
        "Token that expires right now was accepted"
    );
    require(is_rejected(kExpiredToken), "Known expired token was accepted");

    const std::string short_lived =
        auth::Jwt::generate("user-42", kSecret, std::chrono::seconds(1));
    std::this_thread::sleep_for(std::chrono::milliseconds(2100));
    require(is_rejected(short_lived), "Token was accepted after its lifetime passed");
}

void test_tampering() {
    const std::string alice =
        auth::Jwt::generate("alice", kSecret, std::chrono::seconds(60));
    const std::string bob =
        auth::Jwt::generate("bob", kSecret, std::chrono::seconds(60));

    require(
        is_rejected(part(alice, 0) + "." + part(bob, 1) + "." + part(alice, 2)),
        "Payload of another user was accepted with the original signature"
    );
    require(
        is_rejected(part(alice, 0) + "." + flip_last_character(part(alice, 1)) +
                    "." + part(alice, 2)),
        "Modified payload was accepted"
    );
    require(
        is_rejected(flip_last_character(alice)),
        "Modified signature was accepted"
    );
    require(
        is_rejected(alice.substr(0, alice.size() - 1)),
        "Truncated signature was accepted"
    );
    require(is_rejected(alice + "A"), "Extended signature was accepted");
}

void test_algorithm_none_is_rejected() {
    const std::string payload = part(kValidToken, 1);

    require(
        is_rejected(kNoneHeader + "." + payload + "."),
        "alg none token with an empty signature was accepted"
    );
    require(
        is_rejected(kNoneHeader + "." + payload),
        "alg none token without a signature part was accepted"
    );
    require(
        is_rejected(kNoneHeader + "." + payload + "." + part(kValidToken, 2)),
        "Token with an altered header was accepted"
    );
}

void test_header_must_be_the_one_issued_by_the_server() {
    // Chữ ký đúng, nên chỉ phép so sánh header mới chặn được hai token này.
    require(
        is_rejected(kNoneHeaderSigned),
        "Correctly signed token with alg none was accepted"
    );
    require(
        is_rejected(kReorderedHeader),
        "Correctly signed token with a header the server did not issue was accepted"
    );
}

void test_malformed_tokens() {
    const std::string malformed[] = {
        "",
        ".",
        "..",
        "not a token",
        "a.b",
        "a.b.c",
        "a.b.c.d",
        kValidToken + ".extra",
        kValidToken + "\n",
        " " + kValidToken,
        part(kValidToken, 0) + "." + part(kValidToken, 1) + "=." + part(kValidToken, 2),
    };

    for (const std::string& token : malformed) {
        require(is_rejected(token), "Malformed token was accepted: " + token);
    }
}

void test_signed_token_with_bad_payload() {
    require(is_rejected(kSubNotString), "Token with a numeric sub was accepted");
    require(is_rejected(kMissingExp), "Token without exp was accepted");
    require(is_rejected(kPayloadNotJson), "Token with a non-JSON payload was accepted");
}

void test_empty_secret_is_an_error() {
    require_throws<std::invalid_argument>(
        [] { auth::Jwt::generate("user-42", "", std::chrono::seconds(60)); },
        "generate accepted an empty secret"
    );
    require_throws<std::invalid_argument>(
        [] { auth::Jwt::verify(kValidToken, ""); },
        "verify accepted an empty secret"
    );
}

} // namespace

int main() {
    try {
        test_round_trip();
        test_known_answer_from_independent_implementation();
        test_wrong_secret();
        test_expired_tokens();
        test_tampering();
        test_algorithm_none_is_rejected();
        test_header_must_be_the_one_issued_by_the_server();
        test_malformed_tokens();
        test_signed_token_with_bad_payload();
        test_empty_secret_is_an_error();
        std::cout << "All JWT tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "JWT test failure: " << error.what() << '\n';
        return 1;
    }
}