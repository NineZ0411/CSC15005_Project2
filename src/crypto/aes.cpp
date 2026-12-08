
#include "crypto/aes.h"

#include <stdexcept>

namespace crypto {

AesGcmCiphertext aes_encrypt(
    const common::Bytes& plaintext,
    const common::Aes256Key& key,
    const common::Bytes& associated_data
) {
    // TODO: Implement AES-256-GCM encryption.
    throw std::logic_error("aes_encrypt() is not implemented yet");
}

common::Bytes aes_decrypt(
    const AesGcmCiphertext& encrypted,
    const common::Aes256Key& key,
    const common::Bytes& associated_data
) {
    // TODO: Implement AES-256-GCM decryption.
    throw std::logic_error("aes_decrypt() is not implemented yet");
}

} // namespace crypto
