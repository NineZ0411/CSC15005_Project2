#pragma once

#include <httplib.h>

namespace auth {
    class Auth;
}

namespace notes {
    class NoteManager;
}

namespace sharing {
    class ShareManager;
}

namespace server {

// Đăng ký các API xác thực.
void register_auth_routes(
    httplib::Server& server,
    auth::Auth& auth_service
);

// Đăng ký các API quản lý ghi chú.
void register_note_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    notes::NoteManager& note_manager
);

// API chia sẻ sẽ được hoàn thiện ở bước tiếp theo.
void register_sharing_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    sharing::ShareManager& share_manager
);

} // namespace server