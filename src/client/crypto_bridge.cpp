
#include "crypto/dh.h"
#include "crypto/aes.h"
#include "crypto/key_derivation.h"
#include "common/types.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using json = nlohmann::json;

namespace {

constexpr int kBridgePort = 8765;
constexpr char kDhInfo[] = "Project02 DH note-key wrapping v1";
constexpr std::size_t kSaltSize = 32;

const std::filesystem::path kKeyDirectory =
    std::filesystem::current_path() / "data" / "dh_keys";

// --------------------------------------------------
// BASE64
// --------------------------------------------------

std::string base64_encode(const common::Bytes& input) {
    if (input.empty()) {
        return "";
    }

    std::string output(4 * ((input.size() + 2) / 3), '\0');

    const int length = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(output.data()),
        input.data(),
        static_cast<int>(input.size())
    );

    if (length < 0) {
        throw std::runtime_error("Base64 encoding failed.");
    }

    output.resize(static_cast<std::size_t>(length));
    return output;
}

common::Bytes base64_decode(const std::string& input) {
    if (input.empty() || input.size() % 4 != 0) {
        throw std::invalid_argument("Invalid Base64 input.");
    }

    if (input.size() > 1024 * 1024) {
        throw std::invalid_argument("Base64 input is too large.");
    }

    for (unsigned char c : input) {
        if (!(std::isalnum(c) || c == '+' || c == '/' || c == '=')) {
            throw std::invalid_argument("Invalid Base64 character.");
        }
    }

    common::Bytes output(3 * (input.size() / 4));

    const int decoded_length = EVP_DecodeBlock(
        output.data(),
        reinterpret_cast<const unsigned char*>(input.data()),
        static_cast<int>(input.size())
    );

    if (decoded_length < 0) {
        throw std::invalid_argument("Base64 decoding failed.");
    }

    std::size_t padding = 0;

    if (!input.empty() && input.back() == '=') {
        ++padding;
    }

    if (input.size() >= 2 && input[input.size() - 2] == '=') {
        ++padding;
    }

    if (static_cast<std::size_t>(decoded_length) < padding) {
        throw std::invalid_argument("Invalid Base64 padding.");
    }

    output.resize(
        static_cast<std::size_t>(decoded_length) - padding
    );

    return output;
}

// --------------------------------------------------
// LOCAL PRIVATE KEY PATH
// --------------------------------------------------

std::string account_key_name(const std::string& account_id) {
    if (account_id.empty() || account_id.size() > 256) {
        throw std::invalid_argument("Invalid account ID.");
    }

    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int digest_length = 0;

    if (EVP_Digest(
            account_id.data(),
            account_id.size(),
            digest,
            &digest_length,
            EVP_sha256(),
            nullptr
        ) != 1) {
        throw std::runtime_error("Failed to hash account ID.");
    }

    static constexpr char hex[] = "0123456789abcdef";

    std::string result;
    result.reserve(digest_length * 2);

    for (unsigned int i = 0; i < digest_length; ++i) {
        result.push_back(hex[digest[i] >> 4]);
        result.push_back(hex[digest[i] & 0x0F]);
    }

    return result + ".pem";
}

std::filesystem::path private_key_path(
    const std::string& account_id
) {
    return kKeyDirectory / account_key_name(account_id);
}

// --------------------------------------------------
// JSON RESPONSE
// --------------------------------------------------

void send_json(
    httplib::Response& response,
    int status,
    const json& body
) {
    response.status = status;
    response.set_content(body.dump(), "application/json; charset=utf-8");
}

bool is_local_origin(const std::string& origin) {
    if (origin.empty() || origin == "null") {
        return true;
    }

    return origin.rfind("http://localhost:", 0) == 0 ||
           origin.rfind("http://127.0.0.1:", 0) == 0 ||
           origin == "http://localhost" ||
           origin == "http://127.0.0.1";
}

void configure_cors(
    const httplib::Request& request,
    httplib::Response& response
) {
    const std::string origin = request.get_header_value("Origin");

    if (!origin.empty() && is_local_origin(origin)) {
        response.set_header("Access-Control-Allow-Origin", origin);
        response.set_header("Vary", "Origin");
    }

    response.set_header(
        "Access-Control-Allow-Methods",
        "GET, POST, OPTIONS"
    );

    response.set_header(
        "Access-Control-Allow-Headers",
        "Content-Type"
    );

    response.set_header("Cache-Control", "no-store");
}

// --------------------------------------------------
// VALIDATION
// --------------------------------------------------

std::string required_string(
    const json& body,
    const char* field
) {
    if (!body.contains(field) ||
        !body[field].is_string()) {
        throw std::invalid_argument(
            std::string("Missing or invalid field: ") + field
        );
    }

    const std::string value = body[field].get<std::string>();

    if (value.empty()) {
        throw std::invalid_argument(
            std::string("Empty field: ") + field
        );
    }

    return value;
}

common::Bytes random_bytes(std::size_t length) {
    common::Bytes result(length);

    if (RAND_bytes(
            result.data(),
            static_cast<int>(result.size())
        ) != 1) {
        throw std::runtime_error("OpenSSL random generation failed.");
    }

    return result;
}

common::Bytes dh_info() {
    return common::Bytes(
        kDhInfo,
        kDhInfo + sizeof(kDhInfo) - 1
    );
}

// --------------------------------------------------
// IDENTITY INITIALIZATION
// --------------------------------------------------

void initialize_identity(
    const httplib::Request& request,
    httplib::Response& response
) {
    const json body = json::parse(request.body);

    const std::string account_id =
        required_string(body, "account_id");

    const std::string passphrase =
        required_string(body, "passphrase");

    if (passphrase.size() < 8 || passphrase.size() > 1024) {
        throw std::invalid_argument(
            "Passphrase must contain 8 to 1024 characters."
        );
    }

    std::filesystem::create_directories(kKeyDirectory);

    const auto key_path = private_key_path(account_id);

    crypto::DiffieHellman dh;

    const bool existed = std::filesystem::exists(key_path);

    if (existed) {
        // Không tự động thay thế danh tính DH cũ.
        dh.load_private_key(key_path, passphrase);
    } else {
        dh.generate_key_pair();
        dh.save_private_key(key_path, passphrase);
    }

    const common::Bytes public_key = dh.get_public_key();

    if (public_key.empty()) {
        throw std::runtime_error("Generated public key is empty.");
    }

    send_json(response, 200, {
        {"success", true},
        {"created", !existed},
        {"public_key", base64_encode(public_key)},
        {"message", existed
            ? "Existing DH identity loaded."
            : "New DH identity created."}
    });
}

// --------------------------------------------------
// CLIENT A: WRAP NOTE KEY
// --------------------------------------------------

void wrap_note_key(
    const httplib::Request& request,
    httplib::Response& response
) {
    const json body = json::parse(request.body);

    const std::string recipient_public_key_base64 =
        required_string(body, "recipient_public_key");

    const std::string note_key_base64 =
        required_string(body, "note_key");

    const common::Bytes recipient_public_key =
        base64_decode(recipient_public_key_base64);

    const common::Bytes note_key_bytes =
        base64_decode(note_key_base64);

    if (recipient_public_key.empty()) {
        throw std::invalid_argument("Recipient public key is empty.");
    }

    if (note_key_bytes.size() != 32) {
        throw std::invalid_argument(
            "Note key must contain exactly 32 bytes."
        );
    }

    common::Aes256Key note_key{};

    std::copy(
        note_key_bytes.begin(),
        note_key_bytes.end(),
        note_key.begin()
    );

    // Tạo ephemeral FFDHE2048 key pair.
    crypto::DiffieHellman ephemeral_dh;
    ephemeral_dh.generate_key_pair();

    const common::Bytes ephemeral_public_key =
        ephemeral_dh.get_public_key();

    // Tạo shared secret với public key của Client B.
    const common::Bytes shared_secret =
        ephemeral_dh.derive_shared_secret(
            recipient_public_key
        );

    if (shared_secret.empty()) {
        throw std::runtime_error(
            "Failed to derive Diffie-Hellman shared secret."
        );
    }

    const common::Bytes salt = random_bytes(kSaltSize);

    const common::Aes256Key wrapping_key =
        crypto::derive_aes256_key(
            shared_secret,
            salt,
            dh_info()
        );

    // AES-256-GCM bảo vệ note key.
    const crypto::AesGcmCiphertext encrypted =
        crypto::aes_encrypt(note_key_bytes, wrapping_key);

    send_json(response, 200, {
        {"success", true},
        {"key_envelope", {
            {"ephemeral_public_key",
                base64_encode(ephemeral_public_key)},
            {"salt", base64_encode(salt)},
            {"wrapped_note_key",
                base64_encode(encrypted.ciphertext)},
            {"nonce", base64_encode(common::Bytes(
                encrypted.nonce.begin(),
                encrypted.nonce.end()
            ))},
            {"tag", base64_encode(common::Bytes(
                encrypted.tag.begin(),
                encrypted.tag.end()
            ))}
        }}
    });
}

// --------------------------------------------------
// CLIENT B: UNWRAP NOTE KEY
// --------------------------------------------------

void unwrap_note_key(
    const httplib::Request& request,
    httplib::Response& response
) {
    const json body = json::parse(request.body);

    const std::string account_id =
        required_string(body, "account_id");

    const std::string passphrase =
        required_string(body, "passphrase");

    if (!body.contains("key_envelope") ||
        !body["key_envelope"].is_object()) {
        throw std::invalid_argument("Missing key_envelope.");
    }

    const json envelope = body["key_envelope"];

    const common::Bytes ephemeral_public_key =
        base64_decode(required_string(
            envelope, "ephemeral_public_key"
        ));

    const common::Bytes salt =
        base64_decode(required_string(envelope, "salt"));

    const common::Bytes wrapped_note_key =
        base64_decode(required_string(
            envelope, "wrapped_note_key"
        ));

    const common::Bytes nonce_bytes =
        base64_decode(required_string(envelope, "nonce"));

    const common::Bytes tag_bytes =
        base64_decode(required_string(envelope, "tag"));

    if (salt.size() != kSaltSize ||
        nonce_bytes.size() != 12 ||
        tag_bytes.size() != 16 ||
        wrapped_note_key.size() != 32) {
        throw std::invalid_argument(
            "Invalid Diffie-Hellman key envelope lengths."
        );
    }

    crypto::DiffieHellman recipient_dh;

    recipient_dh.load_private_key(
        private_key_path(account_id),
        passphrase
    );

    const common::Bytes shared_secret =
        recipient_dh.derive_shared_secret(ephemeral_public_key);

    if (shared_secret.empty()) {
        throw std::runtime_error(
            "Failed to derive Diffie-Hellman shared secret."
        );
    }

    const common::Aes256Key wrapping_key =
        crypto::derive_aes256_key(
            shared_secret,
            salt,
            dh_info()
        );

    crypto::AesGcmCiphertext encrypted;

    encrypted.ciphertext = wrapped_note_key;

    std::copy(
        nonce_bytes.begin(),
        nonce_bytes.end(),
        encrypted.nonce.begin()
    );

    std::copy(
        tag_bytes.begin(),
        tag_bytes.end(),
        encrypted.tag.begin()
    );

    // AES-GCM xác thực tag trước khi trả note key.
    const common::Bytes note_key =
        crypto::aes_decrypt(encrypted, wrapping_key);

    if (note_key.size() != 32) {
        throw std::runtime_error("Recovered note key has invalid length.");
    }

    send_json(response, 200, {
        {"success", true},
        {"note_key", base64_encode(note_key)}
    });
}

} // namespace

// --------------------------------------------------
// MAIN
// --------------------------------------------------

int main() {
    try {
        httplib::Server server;

        server.set_payload_max_length(1024 * 1024);

        server.set_pre_routing_handler(
            [](const httplib::Request& request,
               httplib::Response& response) {

                const std::string origin =
                    request.get_header_value("Origin");

                if (!is_local_origin(origin)) {
                    send_json(response, 403, {
                        {"success", false},
                        {"error", "Origin not allowed."}
                    });

                    return httplib::Server::HandlerResponse::Handled;
                }

                configure_cors(request, response);

                if (request.method == "OPTIONS") {
                    response.status = 204;
                    return httplib::Server::HandlerResponse::Handled;
                }

                return httplib::Server::HandlerResponse::Unhandled;
            }
        );

        server.Get("/health",
            [](const httplib::Request&,
               httplib::Response& response) {
                send_json(response, 200, {
                    {"success", true},
                    {"service", "SecureNoteCryptoBridge"},
                    {"algorithm", "FFDHE2048"}
                });
            }
        );

        server.Post("/identity/initialize",
            [](const httplib::Request& request,
               httplib::Response& response) {
                try {
                    initialize_identity(request, response);
                } catch (const std::exception& e) {
                    send_json(response, 400, {
                        {"success", false},
                        {"error", e.what()}
                    });
                }
            }
        );

        server.Post("/dh/wrap",
            [](const httplib::Request& request,
               httplib::Response& response) {
                try {
                    wrap_note_key(request, response);
                } catch (const std::exception& e) {
                    send_json(response, 400, {
                        {"success", false},
                        {"error", e.what()}
                    });
                }
            }
        );

        server.Post("/dh/unwrap",
            [](const httplib::Request& request,
               httplib::Response& response) {
                try {
                    unwrap_note_key(request, response);
                } catch (const std::exception& e) {
                    send_json(response, 400, {
                        {"success", false},
                        {"error", e.what()}
                    });
                }
            }
        );

        std::cout
            << "========================================\n"
            << " SecureNote Crypto Bridge\n"
            << " FFDHE2048 / HKDF-SHA256 / AES-256-GCM\n"
            << " http://127.0.0.1:" << kBridgePort << "\n"
            << " Private keys: " << kKeyDirectory.string() << "\n"
            << "========================================\n";

        if (!server.listen("127.0.0.1", kBridgePort)) {
            std::cerr << "Failed to start Crypto Bridge.\n";
            return 1;
        }

    } catch (const std::exception& e) {
        std::cerr << "Crypto Bridge error: "
                  << e.what() << '\n';
        return 1;
    }

    return 0;
}
