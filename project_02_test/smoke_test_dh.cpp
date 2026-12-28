#include "client/client.h"
#include "crypto/aes.h"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

using json = nlohmann::json;

const std::string SERVER = "http://127.0.0.1:8080";
const std::string PASSWORD = "TestPassword123!";

void check(bool condition, const std::string& message) {
    std::cout << message << ": "
              << (condition ? "true" : "false") << '\n';

    if (!condition) {
        throw std::runtime_error("Failed: " + message);
    }
}

// Đăng ký qua API trực tiếp để lấy user_id.
// Client::register_user() không cung cấp user_id ra ngoài.
std::string register_and_get_id(const std::string& username) {
    httplib::Client http(SERVER);

    json body = {
        {"username", username},
        {"password", PASSWORD}
    };

    auto response = http.Post(
        "/api/register",
        body.dump(),
        "application/json"
    );

    if (!response || response->status != 201) {
        throw std::runtime_error("Registration failed: " + username);
    }

    const auto result = json::parse(response->body);

    if (!result.contains("user_id") ||
        !result["user_id"].is_string()) {
        throw std::runtime_error("Registration response has no user_id");
    }

    return result["user_id"].get<std::string>();
}

int main() {
    try {
        const auto timestamp =
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const std::string sender_name =
            "dh_sender_" + std::to_string(timestamp);

        const std::string recipient_name =
            "dh_recipient_" + std::to_string(timestamp);

        // 1. Tạo hai tài khoản và lấy user_id.
        const std::string sender_id =
            register_and_get_id(sender_name);

        const std::string recipient_id =
            register_and_get_id(recipient_name);

        check(!sender_id.empty() && !recipient_id.empty(),
              "Register two users");

        // 2. Khởi tạo hai Client độc lập.
        client::Client sender(SERVER);
        client::Client recipient(SERVER);

        check(sender.login(sender_name, PASSWORD),
              "Sender login");

        check(recipient.login(recipient_name, PASSWORD),
              "Recipient login");

        // 3. Mỗi người tạo một DH identity riêng.
        const std::string suffix = std::to_string(timestamp);

        sender.initialize_dh_identity(
            "dh_sender_" + suffix + ".pem",
            "SenderPrivateKeyPassphrase"
        );

        recipient.initialize_dh_identity(
            "dh_recipient_" + suffix + ".pem",
            "RecipientPrivateKeyPassphrase"
        );

        // 4. Đăng public key của cả hai lên server.
        check(sender.publish_dh_public_key(),
              "Sender publish DH public key");

        check(recipient.publish_dh_public_key(),
              "Recipient publish DH public key");

        // 5. Người gửi mã hóa ghi chú bằng AES-256-GCM.
        const std::string plaintext =
            "Smoke test: Diffie-Hellman secure note sharing.";

        const common::Bytes plaintext_bytes(
            plaintext.begin(),
            plaintext.end()
        );

        common::Aes256Key note_key{};

        if (RAND_bytes(
                note_key.data(),
                static_cast<int>(note_key.size())
            ) != 1) {
            throw std::runtime_error("Cannot generate note key");
        }

        const auto encrypted =
            crypto::aes_encrypt(plaintext_bytes, note_key);

        // Định dạng lưu trữ: nonce || tag || ciphertext.
        common::Bytes encrypted_data;

        encrypted_data.insert(
            encrypted_data.end(),
            encrypted.nonce.begin(),
            encrypted.nonce.end()
        );

        encrypted_data.insert(
            encrypted_data.end(),
            encrypted.tag.begin(),
            encrypted.tag.end()
        );

        encrypted_data.insert(
            encrypted_data.end(),
            encrypted.ciphertext.begin(),
            encrypted.ciphertext.end()
        );

        auto note_id = sender.upload_note(
            "dh_smoke_test.txt",
            "text/plain",
            encrypted_data
        );

        check(note_id.has_value(), "Upload encrypted note");

        // 6. Người gửi tạo chia sẻ DH dành riêng cho người nhận.
        sharing::ShareOptions options;

        options.expires_at =
            std::chrono::system_clock::now() +
            std::chrono::hours(1);

        options.key_mode =
            sharing::ShareKeyMode::DiffieHellman;

        options.recipient_id = recipient_id;

        auto share_url = sender.create_share(
            *note_id,
            note_key,
            options
        );

        check(share_url.has_value(), "Create DH share");

        // 7. Người nhận truy cập liên kết bằng tài khoản của mình.
        auto shared = recipient.access_shared_note(*share_url);

        check(shared.has_value(), "Recipient access shared note");

        if (!shared || !shared->note_key) {
            throw std::runtime_error(
                "Recipient did not obtain the note key"
            );
        }

        // 8. Kiểm tra đúng chế độ DH và đúng người nhận.
        check(
            shared->share.key_mode ==
                sharing::ShareKeyMode::DiffieHellman,
            "Share mode is DiffieHellman"
        );

        check(
            shared->share.recipient_id == recipient_id,
            "Share recipient matches"
        );

        // 9. Người nhận giải mã nội dung bằng note key đã mở bọc.
        if (shared->encrypted_data.size() < 28) {
            throw std::runtime_error("Encrypted note is too short");
        }

        crypto::AesGcmCiphertext downloaded;

        std::copy_n(
            shared->encrypted_data.begin(),
            downloaded.nonce.size(),
            downloaded.nonce.begin()
        );

        std::copy_n(
            shared->encrypted_data.begin() + 12,
            downloaded.tag.size(),
            downloaded.tag.begin()
        );

        downloaded.ciphertext.assign(
            shared->encrypted_data.begin() + 28,
            shared->encrypted_data.end()
        );

        const common::Bytes decrypted =
            crypto::aes_decrypt(downloaded, *shared->note_key);

        check(decrypted == plaintext_bytes,
              "AES-GCM decrypt matches");

        std::cout << "\nDH smoke test completed successfully.\n";
        return 0;
    }
    catch (const std::exception& e) {
        std::cerr << "\nDH smoke test failed: "
                  << e.what() << '\n';
        return 1;
    }
}
