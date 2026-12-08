
#pragma once

#include "common/types.h"

#include <filesystem>
#include <string>
#include <memory>

namespace crypto {

class DiffieHellman {
public:
    DiffieHellman();
    ~DiffieHellman();

    // Không cho phép sao chép private key
    DiffieHellman(const DiffieHellman&) = delete;
    DiffieHellman& operator=(const DiffieHellman&) = delete;

    // Cho phép di chuyển đối tượng
    DiffieHellman(DiffieHellman&& other) noexcept;
    DiffieHellman& operator=(DiffieHellman&& other) noexcept;

    // Sinh cặp khóa Diffie-Hellman
    void generate_key_pair();

    // Lấy public key ở định dạng DER SubjectPublicKeyInfo
    common::Bytes get_public_key() const;

    // Lưu private key vào file dưới dạng PKCS#8 được mã hóa.
    void save_private_key(
        const std::filesystem::path& file_path,
        const std::string& passphrase
    ) const;

    // Nạp private key từ file PKCS#8 được mã hóa.
    void load_private_key(
        const std::filesystem::path& file_path,
        const std::string& passphrase
    );

    // Tạo shared secret từ public key của đối phương
    common::Bytes derive_shared_secret(
        const common::Bytes& peer_public_key
    );

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace crypto
