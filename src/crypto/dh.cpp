
#include "crypto/dh.h"

#include <memory>
#include <stdexcept>

namespace crypto {

// Phần triển khai nội bộ của DiffieHellman.
// Sẽ được bổ sung khi triển khai thuật toán DH bằng OpenSSL.
struct DiffieHellman::Impl {
};

DiffieHellman::DiffieHellman()
    : impl_(std::make_unique<Impl>()) {
}

DiffieHellman::~DiffieHellman() = default;

DiffieHellman::DiffieHellman(DiffieHellman&&) noexcept = default;

DiffieHellman& DiffieHellman::operator=(DiffieHellman&&) noexcept = default;

void DiffieHellman::generate_key_pair() {
    // TODO: Generate DH key pair using OpenSSL FFDHE2048.
    throw std::logic_error("generate_key_pair() is not implemented yet");
}

common::Bytes DiffieHellman::get_public_key() const {
    // TODO: Export public key in DER SubjectPublicKeyInfo format.
    throw std::logic_error("get_public_key() is not implemented yet");
}

void DiffieHellman::save_private_key(
    const std::filesystem::path&,
    const std::string&
) const {
    // TODO: Export and securely save encrypted PKCS#8 private key.
    throw std::logic_error(
        "save_private_key() is not implemented yet"
    );
}

void DiffieHellman::load_private_key(
    const std::filesystem::path&,
    const std::string&
) {
    // TODO: Load and decrypt PKCS#8 private key.
    throw std::logic_error(
        "load_private_key() is not implemented yet"
    );
}

common::Bytes DiffieHellman::derive_shared_secret(
    const common::Bytes& peer_public_key
) {
    // TODO: Derive shared secret using peer's public key.
    throw std::logic_error("derive_shared_secret() is not implemented yet");
}

} // namespace crypto
