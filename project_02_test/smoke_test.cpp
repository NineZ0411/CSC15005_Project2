#include "client/client.h"
#include "crypto/aes.h"

#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

int main() {
    try {
        client::Client c("http://127.0.0.1:8080");

        const auto stamp =
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const std::string username = "smoke" + std::to_string(stamp);
        const std::string password = "SmokeTest@2026";

        const bool registered = c.register_user(username, password);
        const bool logged_in = registered && c.login(username, password);

        const std::string plaintext =
            "Project02 AES-256-GCM and LinkSecret end-to-end test.";

        common::Aes256Key key{};
        if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
            throw std::runtime_error("Cannot generate AES key");
        }

        common::Bytes plain_bytes(plaintext.begin(), plaintext.end());
        const auto encrypted = crypto::aes_encrypt(plain_bytes, key);

        // ??ng g?i nonce || tag || ciphertext ?? l?u tr?n server.
        common::Bytes packed;
        packed.insert(packed.end(), encrypted.nonce.begin(), encrypted.nonce.end());
        packed.insert(packed.end(), encrypted.tag.begin(), encrypted.tag.end());
        packed.insert(
            packed.end(),
            encrypted.ciphertext.begin(),
            encrypted.ciphertext.end()
        );

        const auto note_id = logged_in
            ? c.upload_note("smoke-test.txt", "text/plain", packed)
            : std::nullopt;

        const auto downloaded = note_id
            ? c.download_note(*note_id)
            : std::nullopt;

        const bool upload_download_ok =
            downloaded.has_value() && *downloaded == packed;

        sharing::ShareOptions options;
        options.expires_at =
            std::chrono::system_clock::now() + std::chrono::hours(1);
        options.key_mode = sharing::ShareKeyMode::LinkSecret;
        options.max_access_count = 2;

        const auto share_url = note_id && upload_download_ok
            ? c.create_share(*note_id, key, options)
            : std::nullopt;

        const auto shared = share_url
            ? c.access_shared_note(*share_url)
            : std::nullopt;

        bool decrypt_ok = false;

        if (shared && shared->note_key &&
            shared->encrypted_data.size() >= 28) {

            crypto::AesGcmCiphertext downloaded_cipher;

            std::copy_n(
                shared->encrypted_data.begin(), 12,
                downloaded_cipher.nonce.begin()
            );

            std::copy_n(
                shared->encrypted_data.begin() + 12, 16,
                downloaded_cipher.tag.begin()
            );

            downloaded_cipher.ciphertext.assign(
                shared->encrypted_data.begin() + 28,
                shared->encrypted_data.end()
            );

            const auto recovered = crypto::aes_decrypt(
                downloaded_cipher, *shared->note_key
            );

            decrypt_ok = recovered == plain_bytes;
        }

        // Kiem tra gioi han truy cap:
        // shared da la luot 1, tiep theo la luot 2 va luot 3.
        const auto second_access = share_url
            ? c.access_shared_note(*share_url)
            : std::nullopt;

        const auto third_access = share_url
            ? c.access_shared_note(*share_url)
            : std::nullopt;

        const bool access_limit_ok =
            shared.has_value() &&
            second_access.has_value() &&
            !third_access.has_value();

        // Kiem tra thoi gian het han bang mot share moi.
        sharing::ShareOptions expiry_options;
        expiry_options.expires_at =
            std::chrono::system_clock::now() +
            std::chrono::seconds(5);
        expiry_options.key_mode =
            sharing::ShareKeyMode::LinkSecret;

        const auto expiry_share = note_id && upload_download_ok
            ? c.create_share(*note_id, key, expiry_options)
            : std::nullopt;

        std::this_thread::sleep_for(std::chrono::seconds(7));

        const auto expired_access = expiry_share
            ? c.access_shared_note(*expiry_share)
            : std::nullopt;

        const bool expiry_check_ok =
            expiry_share.has_value() &&
            !expired_access.has_value();
        std::cout << std::boolalpha;
        std::cout << "Register:              " << registered << '\n';
        std::cout << "Login:                 " << logged_in << '\n';
        std::cout << "Upload note:           " << note_id.has_value() << '\n';
        std::cout << "Download matches:      " << upload_download_ok << '\n';
        std::cout << "Create LinkSecret:     " << share_url.has_value() << '\n';
        std::cout << "Access shared note:    " << shared.has_value() << '\n';
        std::cout << "AES-GCM decrypt match: " << decrypt_ok << '\n';
        std::cout << "Access limit (2 attempts): " << access_limit_ok << '\n';
        std::cout << "Expired share rejected:   " << expiry_check_ok << '\n';

        OPENSSL_cleanse(key.data(), key.size());

        return (
            registered && logged_in && note_id &&
            upload_download_ok && share_url && shared && decrypt_ok &&
            access_limit_ok && expiry_check_ok
        ) ? 0 : 1;

    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << '\n';
        return 1;
    }
}
