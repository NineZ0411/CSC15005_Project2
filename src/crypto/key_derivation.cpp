
#include "crypto/key_derivation.h"

#include <stdexcept>

namespace crypto {

common::Aes256Key derive_aes256_key(
    const common::Bytes& shared_secret,
    const common::Bytes& salt,
    const common::Bytes& info
) {
    // TODO: Implement HKDF-SHA256 using OpenSSL.
    throw std::logic_error("derive_aes256_key() is not implemented yet");
}

} // namespace crypto
