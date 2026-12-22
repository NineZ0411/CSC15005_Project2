#include "auth/password.h"

#include <argon2.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace auth {
namespace {

constexpr std::uint32_t kTimeCost = 3;
constexpr std::uint32_t kMemoryCostKiB = 64 * 1024;
constexpr std::uint32_t kParallelism = 1;
constexpr std::size_t kSaltLength = 16;
constexpr std::size_t kHashLength = 32;

constexpr std::size_t kDigestLength = 32; // HMAC-SHA256

using Digest = std::array<unsigned char, kDigestLength>;

Digest apply_pepper(const std::string& password, const std::string& pepper) {
    if (pepper.empty()) {
        throw std::invalid_argument("Password pepper must not be empty");
    }

    Digest digest{};
    unsigned int length = 0;
    if (HMAC(
            EVP_sha256(),
            pepper.data(),
            static_cast<int>(pepper.size()),
            reinterpret_cast<const unsigned char*>(password.data()),
            password.size(),
            digest.data(),
            &length
        ) == nullptr ||
        length != kDigestLength) {
        throw std::runtime_error("Failed to apply the password pepper");
    }

    return digest;
}

}

std::string hash_password(
    const std::string& password,
    const std::string& pepper
) {
    Digest peppered = apply_pepper(password, pepper);

    std::array<unsigned char, kSaltLength> salt{};
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
        OPENSSL_cleanse(peppered.data(), peppered.size());
        throw std::runtime_error("Failed to generate a password salt");
    }

    std::string encoded(
        argon2_encodedlen(
            kTimeCost, kMemoryCostKiB, kParallelism,
            static_cast<std::uint32_t>(kSaltLength),
            static_cast<std::uint32_t>(kHashLength),
            Argon2_id
        ),
        '\0'
    );

    const int result = argon2id_hash_encoded(
        kTimeCost, kMemoryCostKiB, kParallelism,
        peppered.data(), peppered.size(),
        salt.data(), salt.size(),
        kHashLength,
        &encoded[0], encoded.size()
    );
    OPENSSL_cleanse(peppered.data(), peppered.size());

    if (result != ARGON2_OK) {
        throw std::runtime_error(
            std::string("Argon2id hashing failed: ") +
            argon2_error_message(result)
        );
    }

    encoded.resize(std::strlen(encoded.c_str()));
    return encoded;
}

bool verify_password(
    const std::string& password,
    const std::string& password_hash,
    const std::string& pepper
) {
    Digest peppered = apply_pepper(password, pepper);

    const int result = argon2id_verify(
        password_hash.c_str(),
        peppered.data(),
        peppered.size()
    );
    OPENSSL_cleanse(peppered.data(), peppered.size());

    return result == ARGON2_OK;
}

}