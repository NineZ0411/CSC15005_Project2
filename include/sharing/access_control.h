
#pragma once

#include "sharing/share.h"
#include <optional>

namespace storage {
    class Database;
}

namespace sharing {

class AccessControl {
public:
    explicit AccessControl(storage::Database& database);

    // Kiểm tra liên kết có còn hiệu lực và người dùng có quyền truy cập.
    bool is_accessible(
        const Share& share,
        const std::optional<common::UserId>& requester_id
    ) const;

    // Kiểm tra và ghi nhận một lượt truy cập.
    bool record_access(
        Share& share,
        const std::optional<common::UserId>& requester_id
    );

    // Thu hồi liên kết chia sẻ.
    bool revoke(Share& share);
private: 
    storage::Database& database_;
};

} // namespace sharing
