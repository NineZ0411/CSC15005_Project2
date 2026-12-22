
#include "crypto/key_derivation.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <memory>
#include <stdexcept>

namespace crypto {

common::Aes256Key derive_aes256_key(
    const common::Bytes& shared_secret,
    const common::Bytes& salt,
    const common::Bytes& info
) {
    if (shared_secret.empty()) {
        throw std::invalid_argument("HKDF shared secret must not be empty");
    }

    using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
    using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

    Kdf hkdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    if (!hkdf) {
        throw std::runtime_error("Failed to load OpenSSL HKDF implementation");
    }

    KdfContext context(EVP_KDF_CTX_new(hkdf.get()), EVP_KDF_CTX_free);
    if (!context) {
        throw std::runtime_error("Failed to create OpenSSL HKDF context");
    }

    char digest[] = "SHA256";
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    OSSL_PARAM parameters[6];
    std::size_t parameter_count = 0;
    parameters[parameter_count++] =
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    parameters[parameter_count++] =
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    parameters[parameter_count++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY,
        const_cast<std::uint8_t*>(shared_secret.data()),
        shared_secret.size()
    );
    if (!salt.empty()) {
        parameters[parameter_count++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT,
            const_cast<std::uint8_t*>(salt.data()),
            salt.size()
        );
    }
    if (!info.empty()) {
        parameters[parameter_count++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO,
            const_cast<std::uint8_t*>(info.data()),
            info.size()
        );
    }
    parameters[parameter_count] = OSSL_PARAM_construct_end();

    common::Aes256Key key{};
    if (EVP_KDF_derive(context.get(), key.data(), key.size(), parameters) != 1) {
        OPENSSL_cleanse(key.data(), key.size());
        throw std::runtime_error("HKDF-SHA256 key derivation failed");
    }
    return key;
}

} // namespace crypto
