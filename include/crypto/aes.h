
#pragma once

#include "common/types.h"

namespace crypto {

// Kết quả mã hóa AES-256-GCM
struct AesGcmCiphertext {
    common::Bytes ciphertext;
    common::GcmNonce nonce;
    common::GcmTag tag;
};

// Mã hóa dữ liệu bằng AES-256-GCM
AesGcmCiphertext aes_encrypt(
    const common::Bytes& plaintext,
    const common::Aes256Key& key,
    const common::Bytes& associated_data = {}
);

// Giải mã và xác thực dữ liệu AES-256-GCM
common::Bytes aes_decrypt(
    const AesGcmCiphertext& encrypted,
    const common::Aes256Key& key,
    const common::Bytes& associated_data = {}
);

} // namespace crypto
