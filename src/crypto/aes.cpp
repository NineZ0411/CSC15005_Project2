
#include "crypto/aes.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <climits>
#include <memory>
#include <stdexcept>
#include <string>

namespace crypto {
namespace {

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

int checked_length(std::size_t length, const char* field_name) {
    if (length > static_cast<std::size_t>(INT_MAX)) {
        throw std::length_error(std::string(field_name) + " is too large");
    }

    return static_cast<int>(length);
}

} // namespace

AesGcmCiphertext aes_encrypt(
    const common::Bytes& plaintext,
    const common::Aes256Key& key,
    const common::Bytes& associated_data
) {
    const int plaintext_length = checked_length(plaintext.size(), "Plaintext");
    const int aad_length = checked_length(associated_data.size(), "Associated data");

    AesGcmCiphertext result;
    if (RAND_priv_bytes(result.nonce.data(), static_cast<int>(result.nonce.size())) != 1) {
        throw std::runtime_error("Failed to generate AES-GCM nonce");
    }

    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(result.nonce.size()),
            nullptr
        ) != 1 ||
        EVP_EncryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            key.data(),
            result.nonce.data()
        ) != 1) {
        throw std::runtime_error("Failed to initialize AES-256-GCM encryption");
    }

    int output_length = 0;
    if (aad_length > 0 &&
        EVP_EncryptUpdate(
            context.get(),
            nullptr,
            &output_length,
            associated_data.data(),
            aad_length
        ) != 1) {
        throw std::runtime_error("Failed to process AES-GCM associated data");
    }

    result.ciphertext.resize(plaintext.size());
    int ciphertext_length = 0;
    if (plaintext_length > 0 &&
        EVP_EncryptUpdate(
            context.get(),
            result.ciphertext.data(),
            &ciphertext_length,
            plaintext.data(),
            plaintext_length
        ) != 1) {
        throw std::runtime_error("Failed to encrypt AES-GCM plaintext");
    }

    unsigned char final_output[EVP_MAX_BLOCK_LENGTH];
    int final_length = 0;
    if (EVP_EncryptFinal_ex(context.get(), final_output, &final_length) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_GET_TAG,
            static_cast<int>(result.tag.size()),
            result.tag.data()
        ) != 1) {
        throw std::runtime_error("Failed to finalize AES-256-GCM encryption");
    }

    result.ciphertext.resize(
        static_cast<std::size_t>(ciphertext_length + final_length)
    );
    return result;
}

common::Bytes aes_decrypt(
    const AesGcmCiphertext& encrypted,
    const common::Aes256Key& key,
    const common::Bytes& associated_data
) {
    const int ciphertext_length = checked_length(encrypted.ciphertext.size(), "Ciphertext");
    const int aad_length = checked_length(associated_data.size(), "Associated data");

    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(encrypted.nonce.size()),
            nullptr
        ) != 1 ||
        EVP_DecryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            key.data(),
            encrypted.nonce.data()
        ) != 1) {
        throw std::runtime_error("Failed to initialize AES-256-GCM decryption");
    }

    int output_length = 0;
    if (aad_length > 0 &&
        EVP_DecryptUpdate(
            context.get(),
            nullptr,
            &output_length,
            associated_data.data(),
            aad_length
        ) != 1) {
        throw std::runtime_error("Failed to process AES-GCM associated data");
    }

    common::Bytes plaintext(encrypted.ciphertext.size());
    int plaintext_length = 0;
    if (ciphertext_length > 0 &&
        EVP_DecryptUpdate(
            context.get(),
            plaintext.data(),
            &plaintext_length,
            encrypted.ciphertext.data(),
            ciphertext_length
        ) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error("Failed to decrypt AES-GCM ciphertext");
    }

    auto tag = encrypted.tag;
    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_TAG,
            static_cast<int>(tag.size()),
            tag.data()
        ) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error("Failed to set AES-GCM authentication tag");
    }

    unsigned char final_output[EVP_MAX_BLOCK_LENGTH];
    int final_length = 0;
    if (EVP_DecryptFinal_ex(context.get(), final_output, &final_length) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error("AES-GCM authentication failed");
    }

    plaintext.resize(static_cast<std::size_t>(plaintext_length + final_length));
    return plaintext;
}

} // namespace crypto
