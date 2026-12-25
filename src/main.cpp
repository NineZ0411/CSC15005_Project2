#include "auth/auth.h"
#include "notes/note_manager.h"
#include "server/server.h"
#include "sharing/access_control.h"
#include "sharing/share_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_stop_requested{false};

void on_signal(int) {
    g_stop_requested = true;
}

std::string env_or(const char* name, const std::string& fallback) {
    const char* value = std::getenv(name);
    return (value != nullptr && *value != '\0') ? value : fallback;
}

constexpr std::size_t kMinSecretLength = 32;

} // namespace

int main() {
    // Bí mật bắt buộc lấy từ biến môi trường, không ghi cứng trong mã nguồn.
    const std::string jwt_secret = env_or("JWT_SECRET", "");
    const std::string pepper = env_or("PASSWORD_PEPPER", "");
    if (jwt_secret.size() < kMinSecretLength ||
        pepper.size() < kMinSecretLength) {
        std::cerr << "Hay dat JWT_SECRET va PASSWORD_PEPPER "
                     "(moi bien it nhat 32 ky tu) truoc khi chay.\n";
        return 1;
    }

    const std::string db_path = env_or("NOTES_DB_PATH", "notes.db");
    const std::string storage_dir = env_or("NOTES_STORAGE_DIR", "data/notes");
    const std::string host = env_or("SERVER_HOST", "127.0.0.1");
    const int port = std::atoi(env_or("SERVER_PORT", "8080").c_str());
    if (port <= 0 || port > 65535) {
        std::cerr << "SERVER_PORT khong hop le\n";
        return 1;
    }

    try {
        storage::Database database(db_path);
        if (!database.open()) {
            std::cerr << "Khong mo duoc database: " << db_path << '\n';
            return 1;
        }

        storage::FileStorage file_storage(storage_dir);

        auth::Auth auth_service(database, jwt_secret, pepper);
        notes::NoteManager note_manager(database, file_storage);
        sharing::AccessControl access_control(database);
        sharing::ShareManager share_manager(
            database, note_manager, access_control, auth_service
        );

        // Thứ tự quan trọng: notes tham chiếu users, shares tham chiếu notes.
        if (!auth_service.initialize() || !note_manager.initialize() ||
            !share_manager.initialize()) {
            std::cerr << "Khong khoi tao duoc cac bang du lieu\n";
            return 1;
        }

        server::Server http_server(auth_service, note_manager, share_manager);
        http_server.setup_routes();

        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);

        // Luong phu theo doi tin hieu de dung server an toan (Ctrl+C).
        std::atomic<bool> finished{false};
        std::thread watcher([&] {
            while (!finished && !g_stop_requested) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (g_stop_requested) {
                http_server.stop();
            }
        });

        std::cout << "Server dang chay tai http://" << host << ':' << port
                  << "  (Ctrl+C de dung)\n";

        const bool ok = http_server.start(host, port);

        finished = true;
        watcher.join();

        if (!ok && !g_stop_requested) {
            std::cerr << "Khong mo duoc cong " << port << '\n';
            return 1;
        }

        std::cout << "Server da dung.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Loi: " << e.what() << '\n';
        return 1;
    }
}
