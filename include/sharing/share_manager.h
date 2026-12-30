
#pragma once

#include "sharing/share.h"
#include "notes/note.h"

#include <cstdint>
#include <optional>
#include <vector>
#include <string>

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

struct ReceivedNoteInfo {
    common::NoteId note_id;
    std::string filename;
    std::string content_type;
    std::int64_t first_received_at;
};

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

    std::vector<Share> list_shares(
        const common::UserId& owner_id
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

    bool record_received(
        const std::string& share_id,
        const std::string& recipient_id
    );

    int count_received_notes(
        const std::string& recipient_id
    );

    std::vector<ReceivedNoteInfo> list_received_notes(
        const std::string& recipient_id
    );

    std::optional<notes::Note> get_received_note(
        const common::NoteId& note_id,
        const std::string& recipient_id
    );
private:
    storage::Database& database_;
    notes::NoteManager& note_manager_;
    AccessControl& access_control_;
    auth::Auth& auth_service_;
};

} // namespace sharing
