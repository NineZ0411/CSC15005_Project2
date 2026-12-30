
#pragma once

#include "common/types.h"

#include <optional>
#include <string>

namespace storage {
    class Database;
}

namespace auth {

struct AuthResult {
    bool success = false;
    common::UserId user_id;
    std::string display_name;
    std::string token;
    std::string message;
};

class Auth {
public:
    explicit Auth(
        storage::Database& database,
        const std::string& jwt_secret,
        const std::string& password_pepper
    );

    // Đăng ký tài khoản
    AuthResult register_user(
        const std::string& username,
        const std::string& password
    );

    // Đăng nhập
    AuthResult login(
        const std::string& username,
        const std::string& password
    );

    // Xác thực access token
    std::optional<common::UserId> authenticate(
        const std::string& token
    ) const;

    bool initialize();  

    // Đăng ký hoặc cập nhật public key DH của người dùng.
    bool set_dh_public_key(
        const common::UserId& user_id,
        const common::Bytes& public_key
    );

    // Lấy public key DH của một người dùng.
    std::optional<common::Bytes> get_dh_public_key(
        const common::UserId& user_id
    ) const;
private:
    storage::Database& database_;

    std::string jwt_secret_;
    std::string password_pepper_;
};

} // namespace auth
