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

    // Khởi chạy server (chặn cho tới khi stop() được gọi).
    // Trả về false nếu không mở được cổng.
    bool start(
        const std::string& host,
        int port
    );

    // Dừng server. Gọi an toàn từ luồng khác, kể cả khi server chưa chạy.
    void stop();

    // Dùng cho kiểm thử: mở cổng ngẫu nhiên rồi chạy bằng serve().
    // Trả về số cổng, hoặc -1 nếu thất bại.
    int bind_to_any_port(const std::string& host);

    // Chạy vòng lặp phục vụ sau bind_to_any_port().
    bool serve();

    bool is_running() const;

    // Chờ đến khi server sẵn sàng nhận kết nối.
    void wait_until_ready() const;

private:
    httplib::Server server_;

    auth::Auth& auth_service_;
    notes::NoteManager& note_manager_;
    sharing::ShareManager& share_manager_;
};

} // namespace server
