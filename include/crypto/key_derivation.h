
#pragma once

#include "common/types.h"

namespace crypto {

// Dẫn xuất khóa AES-256 từ shared secret bằng HKDF-SHA256
common::Aes256Key derive_aes256_key(
    const common::Bytes& shared_secret,
    const common::Bytes& salt,
    const common::Bytes& info
);

} // namespace crypto
