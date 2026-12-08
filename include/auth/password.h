
#pragma once

#include <string>

namespace auth {

// Tạo password hash bằng Argon2id
std::string hash_password(
    const std::string& password,
    const std::string& pepper
);

// Kiểm tra mật khẩu với password hash đã lưu
bool verify_password(
    const std::string& password,
    const std::string& password_hash,
    const std::string& pepper
);

} // namespace auth
