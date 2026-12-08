#pragma once

#include <httplib.h>

#include <string>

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

class Server {
public:
    Server(
        auth::Auth& auth_service,
        notes::NoteManager& note_manager,
        sharing::ShareManager& share_manager
    );

    // Khởi tạo và đăng ký các API endpoint.
    void setup_routes();

    // Khởi chạy server.
    bool start(
        const std::string& host,
        int port
    );

    // Dừng server.
    void stop();

private:
    httplib::Server server_;

    auth::Auth& auth_service_;
    notes::NoteManager& note_manager_;
    sharing::ShareManager& share_manager_;
};

} // namespace server