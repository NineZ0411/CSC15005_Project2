#include "server/server.h"
#include "server/routes.h"

#include <nlohmann/json.hpp>

namespace server {

namespace {

// Tổng kích thước một request, kể cả khi mã hóa Base64 (tăng ~33%).
constexpr std::size_t kMaxRequestBytes = 16 * 1024 * 1024;

void write_error(httplib::Response& res, int status, const char* message) {
    res.status = status;
    res.set_header("Access-Control-Allow-Origin", "*");
    res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_content(
        nlohmann::json{{"error", message}}.dump(),
        "application/json"
    );
}

} // namespace

Server::Server(
    auth::Auth& auth_service,
    notes::NoteManager& note_manager,
    sharing::ShareManager& share_manager
)
    : auth_service_(auth_service),
      note_manager_(note_manager),
      share_manager_(share_manager) {
}

void Server::setup_routes() {
    server_.set_payload_max_length(kMaxRequestBytes);
    server_.set_read_timeout(10, 0);
    server_.set_write_timeout(10, 0);
    server_.set_idle_interval(0, 100000);

    auto set_cors = [](httplib::Response& res) {
        res.set_header("Access-Control-Allow-Origin", "*");
        res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization");
    };

    server_.Options(R"(.*)", [set_cors](const httplib::Request&, httplib::Response& res) {
        set_cors(res);
        res.status = 204;
    });

    server_.Get("/health", [set_cors](const httplib::Request&, httplib::Response& res) {
        set_cors(res);
        res.set_header("Cache-Control", "no-store");
        res.set_content(R"({"status":"ok"})", "application/json");
    });

    register_auth_routes(
        server_,
        auth_service_
    );

    register_note_routes(
        server_,
        auth_service_,
        note_manager_
    );

    register_sharing_routes(
        server_,
        auth_service_,
        share_manager_
    );

    // Lỗi không lường trước: không bao giờ trả chi tiết nội bộ cho client.
    server_.set_exception_handler(
        [](const httplib::Request&, httplib::Response& res, std::exception_ptr) {
            write_error(res, 500, "internal server error");
        }
    );

    // Các lỗi 404/405/413... do thư viện sinh ra cũng trả về JSON.
    server_.set_error_handler(
        [](const httplib::Request&, httplib::Response& res) {
            if (res.body.empty()) {
                const char* message = "request failed";
                switch (res.status) {
                    case 404: message = "not found"; break;
                    case 405: message = "method not allowed"; break;
                    case 413: message = "request too large"; break;
                    case 400: message = "bad request"; break;
                    case 500: message = "internal server error"; break;
                    default: break;
                }
                write_error(res, res.status, message);
            }
        }
    );
}

bool Server::start(
    const std::string& host,
    int port
) {
    return server_.listen(host, port);
}

void Server::stop() {
    server_.stop();
}

int Server::bind_to_any_port(const std::string& host) {
    return server_.bind_to_any_port(host);
}

bool Server::serve() {
    return server_.listen_after_bind();
}

bool Server::is_running() const {
    return server_.is_running();
}

void Server::wait_until_ready() const {
    server_.wait_until_ready();
}

} // namespace server
