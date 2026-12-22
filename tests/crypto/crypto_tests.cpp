#include "crypto/aes.h"
#include "crypto/dh.h"
#include "crypto/key_derivation.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Function>
void require_failure(Function&& function, const std::string& message) {
    try {
        function();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

std::filesystem::path make_temporary_key_path() {
    std::random_device random;
    const auto timestamp = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("project02_crypto_" + std::to_string(timestamp) + "_" +
            std::to_string(random()) + ".pem");
}

struct TemporaryFile {
    std::filesystem::path path;

    ~TemporaryFile() {
        std::error_code error;
        std::filesystem::remove(path, error);
    }
};

void test_aes_gcm() {
    const common::Aes256Key zero_key{};
    const common::GcmNonce zero_nonce{};
    const common::GcmTag empty_message_tag{
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
        0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b
    };
    const crypto::AesGcmCiphertext known_vector{{}, zero_nonce, empty_message_tag};
    require(
        crypto::aes_decrypt(known_vector, zero_key).empty(),
        "AES-256-GCM failed the zero-key empty-message test vector"
    );

    common::Aes256Key key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i + 1);
    }

    const common::Bytes plaintext{'s', 'e', 'c', 'r', 'e', 't', 0, 'd', 'a', 't', 'a'};
    const common::Bytes aad{'n', 'o', 't', 'e', '-', '1'};
    const auto encrypted = crypto::aes_encrypt(plaintext, key, aad);
    require(
        crypto::aes_decrypt(encrypted, key, aad) == plaintext,
        "AES-GCM round-trip did not preserve plaintext"
    );

    common::Aes256Key wrong_key = key;
    wrong_key[0] ^= 0x80;
    require_failure(
        [&] { crypto::aes_decrypt(encrypted, wrong_key, aad); },
        "AES-GCM accepted an incorrect key"
    );

    auto modified_ciphertext = encrypted;
    modified_ciphertext.ciphertext[0] ^= 0x01;
    require_failure(
        [&] { crypto::aes_decrypt(modified_ciphertext, key, aad); },
        "AES-GCM accepted modified ciphertext"
    );

    auto modified_tag = encrypted;
    modified_tag.tag[0] ^= 0x01;
    require_failure(
        [&] { crypto::aes_decrypt(modified_tag, key, aad); },
        "AES-GCM accepted a modified authentication tag"
    );

    require_failure(
        [&] { crypto::aes_decrypt(encrypted, key, common::Bytes{'x'}); },
        "AES-GCM accepted incorrect associated data"
    );

    const auto encrypted_empty = crypto::aes_encrypt({}, key);
    require(
        crypto::aes_decrypt(encrypted_empty, key).empty(),
        "AES-GCM failed to round-trip an empty plaintext"
    );
}

void test_hkdf() {
    const common::Bytes rfc_ikm(22, 0x0b);
    common::Bytes rfc_salt(13);
    for (std::size_t i = 0; i < rfc_salt.size(); ++i) {
        rfc_salt[i] = static_cast<std::uint8_t>(i);
    }
    common::Bytes rfc_info(10);
    for (std::size_t i = 0; i < rfc_info.size(); ++i) {
        rfc_info[i] = static_cast<std::uint8_t>(0xf0 + i);
    }
    const common::Aes256Key rfc_expected{
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf
    };
    require(
        crypto::derive_aes256_key(rfc_ikm, rfc_salt, rfc_info) == rfc_expected,
        "HKDF-SHA256 failed RFC 5869 test case 1"
    );

    const common::Bytes shared_secret(32, 0x5a);
    const common::Bytes salt(32, 0xa5);
    const common::Bytes info{'s', 'h', 'a', 'r', 'e', '-', 'v', '1'};

    const auto key = crypto::derive_aes256_key(shared_secret, salt, info);
    require(
        key == crypto::derive_aes256_key(shared_secret, salt, info),
        "HKDF returned different keys for identical input"
    );

    auto changed_info = info;
    changed_info.back() ^= 0x01;
    require(
        key != crypto::derive_aes256_key(shared_secret, salt, changed_info),
        "HKDF did not separate keys when info changed"
    );
}

void test_diffie_hellman_and_pkcs8() {
    crypto::DiffieHellman alice;
    crypto::DiffieHellman bob;
    alice.generate_key_pair();
    bob.generate_key_pair();

    const auto alice_public_key = alice.get_public_key();
    const auto bob_public_key = bob.get_public_key();
    const auto alice_secret = alice.derive_shared_secret(bob_public_key);
    const auto bob_secret = bob.derive_shared_secret(alice_public_key);
    require(
        alice_secret == bob_secret,
        "Alice and Bob derived different DH shared secrets"
    );

    TemporaryFile key_file{make_temporary_key_path()};
    alice.save_private_key(key_file.path, "correct horse battery staple");

    std::ifstream saved_key(key_file.path);
    std::string header;
    std::getline(saved_key, header);
    require(
        header == "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "Private key was not saved as encrypted PKCS#8 PEM"
    );

    crypto::DiffieHellman restored_alice;
    restored_alice.load_private_key(key_file.path, "correct horse battery staple");
    require(
        restored_alice.get_public_key() == alice_public_key,
        "Reloaded private key did not reproduce the original public key"
    );
    require(
        restored_alice.derive_shared_secret(bob_public_key) == bob_secret,
        "Reloaded private key derived a different shared secret"
    );

    crypto::DiffieHellman wrong_passphrase;
    require_failure(
        [&] {
            wrong_passphrase.load_private_key(
                key_file.path,
                "incorrect passphrase"
            );
        },
        "PKCS#8 accepted an incorrect passphrase"
    );

    require_failure(
        [&] { alice.derive_shared_secret(common::Bytes{0x01, 0x02}); },
        "DH accepted a malformed peer public key"
    );
}

} // namespace

int main() {
    try {
        test_aes_gcm();
        test_hkdf();
        test_diffie_hellman_and_pkcs8();
        std::cout << "All crypto tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Crypto test failure: " << error.what() << '\n';
        return 1;
    }
}
