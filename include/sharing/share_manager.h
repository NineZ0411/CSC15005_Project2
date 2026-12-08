
#pragma once

#include "sharing/share.h"

#include <optional>

namespace auth {
    class Auth;
}

namespace storage {
    class Database;
}

namespace notes {
    class NoteManager;
}

namespace sharing {

class AccessControl;

class ShareManager {
public:
    ShareManager(
        storage::Database& database,
        notes::NoteManager& note_manager,
        AccessControl& access_control,
        auth::Auth& auth_service
    );

    // Khởi tạo bảng lưu trữ liên kết chia sẻ.
    bool initialize();

    // Tạo liên kết chia sẻ cho một ghi chú.
    std::optional<Share> create_share(
        const common::NoteId& note_id,
        const common::UserId& owner_id,
        const ShareOptions& options
    );

    // Lấy thông tin liên kết theo ID.
    std::optional<Share> get_share(
        const common::ShareId& share_id
    ) const;

    // Truy cập ghi chú thông qua liên kết chia sẻ.
    std::optional<SharedNote> access_share(
        const common::ShareId& share_id,
        const std::optional<common::UserId>& requester_id
    );

    // Thu hồi liên kết chia sẻ.
    bool revoke_share(
        const common::ShareId& share_id,
        const common::UserId& owner_id
    );

private:
    storage::Database& database_;
    notes::NoteManager& note_manager_;
    AccessControl& access_control_;
    auth::Auth& auth_service_;
};

} // namespace sharing
