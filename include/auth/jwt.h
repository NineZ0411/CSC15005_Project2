
#pragma once

#include "common/types.h"

#include <chrono>
#include <optional>
#include <string>

namespace auth {

struct JwtPayload {
    common::UserId user_id;
    std::chrono::system_clock::time_point issued_at;
    std::chrono::system_clock::time_point expires_at;
};

class Jwt {
public:
    // Tạo JWT cho người dùng
    static std::string generate(
        const common::UserId& user_id,
        const std::string& secret,
        std::chrono::seconds expiration
    );

    // Xác minh JWT và lấy thông tin payload
    static std::optional<JwtPayload> verify(
        const std::string& token,
        const std::string& secret
    );
};

} // namespace auth
