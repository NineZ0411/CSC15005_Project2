
#include "crypto/dh.h"

#include <memory>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/err.h>

#include <climits>
#include <memory>
#include <stdexcept>
#include <string>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace crypto {
namespace {

using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Pkcs8Info = std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)>;
using EncryptedPkcs8 = std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)>;

constexpr char kFfdhe2048Group[] = "ffdhe2048";
constexpr int kPkcs8Pbkdf2Iterations = 300000;

bool is_ffdhe2048_key(const EVP_PKEY* key) {
    if (key == nullptr || EVP_PKEY_is_a(key, "DH") != 1) {
        return false;
    }

    char group_name[64] = {};
    std::size_t group_name_length = 0;
    return EVP_PKEY_get_utf8_string_param(
               key,
               OSSL_PKEY_PARAM_GROUP_NAME,
               group_name,
               sizeof(group_name),
               &group_name_length
           ) == 1 &&
           std::string(group_name, group_name_length) == kFfdhe2048Group;
}

Bio open_private_key_file(const std::filesystem::path& file_path) {
    const std::string path = file_path.string();
#ifdef _WIN32
    BIO* bio = BIO_new_file(path.c_str(), "w");
    if (bio == nullptr) {
        throw std::runtime_error("Failed to open private-key file for writing");
    }
    return Bio(bio, BIO_free);
#else
    const int file_descriptor = ::open(
        path.c_str(),
        O_WRONLY | O_CREAT | O_TRUNC,
        S_IRUSR | S_IWUSR
    );
    if (file_descriptor < 0) {
        throw std::runtime_error("Failed to open private-key file for writing");
    }

    if (::fchmod(file_descriptor, S_IRUSR | S_IWUSR) != 0) {
        ::close(file_descriptor);
        throw std::runtime_error("Failed to restrict private-key file permissions");
    }

    BIO* bio = BIO_new_fd(file_descriptor, BIO_CLOSE);
    if (bio == nullptr) {
        ::close(file_descriptor);
        throw std::runtime_error("Failed to create private-key file writer");
    }
    return Bio(bio, BIO_free);
#endif
}

} // namespace

// Phần triển khai nội bộ của DiffieHellman.
struct DiffieHellman::Impl {
    Pkey keypair{nullptr, EVP_PKEY_free};
};

DiffieHellman::DiffieHellman()
    : impl_(std::make_unique<Impl>()) {
}

DiffieHellman::~DiffieHellman() = default;

DiffieHellman::DiffieHellman(DiffieHellman&&) noexcept = default;

DiffieHellman& DiffieHellman::operator=(DiffieHellman&&) noexcept = default;

void DiffieHellman::generate_key_pair() {
    if (!impl_) {
        impl_ = std::make_unique<Impl>();
    }

    PkeyContext context(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr), EVP_PKEY_CTX_free);
    if (!context ||
        EVP_PKEY_keygen_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_group_name(context.get(), kFfdhe2048Group) <= 0) {
        throw std::runtime_error("Failed to initialize FFDHE2048 key generation");
    }

    EVP_PKEY* generated_key = nullptr;
    if (EVP_PKEY_generate(context.get(), &generated_key) <= 0) {
        throw std::runtime_error("Failed to generate FFDHE2048 key pair");
    }

    Pkey keypair(generated_key, EVP_PKEY_free);
    impl_->keypair = std::move(keypair);
}

common::Bytes DiffieHellman::get_public_key() const {
    if (!impl_ || !impl_->keypair) {
        throw std::logic_error("DH key pair has not been initialized");
    }

    const int encoded_length = i2d_PUBKEY(impl_->keypair.get(), nullptr);
    if (encoded_length <= 0) {
        throw std::runtime_error("Failed to encode DH public key");
    }

    common::Bytes encoded(static_cast<std::size_t>(encoded_length));
    unsigned char* output = encoded.data();
    if (i2d_PUBKEY(impl_->keypair.get(), &output) != encoded_length) {
        throw std::runtime_error("Failed to encode DH public key");
    }
    return encoded;
}

void DiffieHellman::save_private_key(
    const std::filesystem::path& file_path,
    const std::string& passphrase
) const {
    if (!impl_ || !impl_->keypair) {
        throw std::logic_error("DH key pair has not been initialized");
    }
    if (passphrase.empty()) {
        throw std::invalid_argument("Private-key passphrase must not be empty");
    }
    if (passphrase.size() > static_cast<std::size_t>(INT_MAX)) {
        throw std::length_error("Private-key passphrase is too large");
    }

    Pkcs8Info private_key_info(EVP_PKEY2PKCS8(impl_->keypair.get()), PKCS8_PRIV_KEY_INFO_free);
    if (!private_key_info) {
        throw std::runtime_error("Failed to encode PKCS#8 private key");
    }

    EncryptedPkcs8 encrypted_key(
        PKCS8_encrypt(
            -1,
            EVP_aes_256_cbc(),
            passphrase.c_str(),
            static_cast<int>(passphrase.size()),
            nullptr,
            0,
            kPkcs8Pbkdf2Iterations,
            private_key_info.get()
        ),
        X509_SIG_free
    );
    if (!encrypted_key) {
        throw std::runtime_error("Failed to encrypt PKCS#8 private key");
    }

    Bio output = open_private_key_file(file_path);
    if (PEM_write_bio_PKCS8(output.get(), encrypted_key.get()) != 1 ||
        BIO_flush(output.get()) != 1) {
        throw std::runtime_error("Failed to write encrypted PKCS#8 private key");
    }
}

void DiffieHellman::load_private_key(
    const std::filesystem::path& file_path,
    const std::string& passphrase
) {
    if (passphrase.empty()) {
        throw std::invalid_argument("Private-key passphrase must not be empty");
    }
    if (passphrase.size() > static_cast<std::size_t>(INT_MAX)) {
        throw std::length_error("Private-key passphrase is too large");
    }

    Bio input(BIO_new_file(file_path.string().c_str(), "r"), BIO_free);
    if (!input) {
        throw std::runtime_error("Failed to open encrypted private-key file");
    }

    EncryptedPkcs8 encrypted_key(PEM_read_bio_PKCS8(input.get(), nullptr, nullptr, nullptr), X509_SIG_free);
    if (!encrypted_key) {
        throw std::runtime_error("Failed to read encrypted PKCS#8 private key");
    }

    Pkcs8Info private_key_info(
        PKCS8_decrypt(
            encrypted_key.get(),
            passphrase.c_str(),
            static_cast<int>(passphrase.size())
        ),
        PKCS8_PRIV_KEY_INFO_free
    );
    if (!private_key_info) {
        throw std::runtime_error("Failed to decrypt PKCS#8 private key");
    }

    Pkey keypair(EVP_PKCS82PKEY(private_key_info.get()), EVP_PKEY_free);
    if (!keypair || !is_ffdhe2048_key(keypair.get())) {
        throw std::runtime_error("Private key is not an FFDHE2048 key");
    }

    if (!impl_) {
        impl_ = std::make_unique<Impl>();
    }
    impl_->keypair = std::move(keypair);
}

common::Bytes DiffieHellman::derive_shared_secret(
    const common::Bytes& peer_public_key
) {
    if (!impl_ || !impl_->keypair) {
        throw std::logic_error("DH key pair has not been initialized");
    }
    if (peer_public_key.empty() ||
        peer_public_key.size() > static_cast<std::size_t>(LONG_MAX)) {
        throw std::invalid_argument("Peer public key has an invalid length");
    }

    const unsigned char* input = peer_public_key.data();
    Pkey peer_key(
        d2i_PUBKEY(nullptr, &input, static_cast<long>(peer_public_key.size())),
        EVP_PKEY_free
    );
    if (!peer_key || input != peer_public_key.data() + peer_public_key.size() ||
        !is_ffdhe2048_key(peer_key.get())) {
        throw std::invalid_argument("Peer public key is not valid FFDHE2048 DER");
    }

    PkeyContext peer_context(EVP_PKEY_CTX_new_from_pkey(nullptr, peer_key.get(), nullptr), EVP_PKEY_CTX_free);
    if (!peer_context || EVP_PKEY_public_check(peer_context.get()) != 1) {
        throw std::invalid_argument("Peer public key failed validation");
    }

    PkeyContext context(
        EVP_PKEY_CTX_new_from_pkey(nullptr, impl_->keypair.get(), nullptr),
        EVP_PKEY_CTX_free
    );
    if (!context ||
        EVP_PKEY_derive_init(context.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(context.get(), peer_key.get()) <= 0) {
        throw std::runtime_error("Failed to initialize DH shared-secret derivation");
    }

    std::size_t secret_length = 0;
    if (EVP_PKEY_derive(context.get(), nullptr, &secret_length) <= 0 || secret_length == 0) {
        throw std::runtime_error("Failed to determine DH shared-secret length");
    }

    common::Bytes shared_secret(secret_length);
    if (EVP_PKEY_derive(context.get(), shared_secret.data(), &secret_length) <= 0) {
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        throw std::runtime_error("Failed to derive DH shared secret");
    }
    shared_secret.resize(secret_length);
    return shared_secret;
}

} // namespace crypto
