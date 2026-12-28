
#pragma once

#include "common/types.h"
#include "sharing/share.h"
#include "crypto/dh.h"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace client {

class Client {
public:
    explicit Client(const std::string& server_url);

    // Khởi tạo danh tính DH:
    // Nạp khóa hiện có hoặc sinh và lưu khóa mới.
    void initialize_dh_identity(
        const std::filesystem::path& private_key_path,
        const std::string& key_passphrase
    );

    // Lấy public key DH của tài khoản hiện tại.
    common::Bytes get_dh_public_key() const;

    // Đăng ký public key DH của tài khoản hiện tại lên Server.
    bool publish_dh_public_key();

    // Lấy public key DH của một người dùng khác.
    std::optional<common::Bytes> get_user_dh_public_key(
        const common::UserId& user_id
    );

    // Đăng ký tài khoản
    bool register_user(
        const std::string& username,
        const std::string& password
    );

    // Đăng nhập và nhận JWT
    bool login(
        const std::string& username,
        const std::string& password
    );

    // Tải ghi chú đã mã hóa lên Server
    std::optional<common::NoteId> upload_note(
        const std::string& filename,
        const std::string& content_type,
        const common::Bytes& encrypted_data
    );

    // Tải ghi chú đã mã hóa từ Server
    std::optional<common::Bytes> download_note(
        const common::NoteId& note_id
    );

    // Xóa ghi chú
    bool delete_note(
        const common::NoteId& note_id
    );

    // Liệt kê danh sách ghi chú
    std::vector<common::NoteId> list_notes();

    // Tạo liên kết chia sẻ ghi chú
    std::optional<std::string> create_share(
        const common::NoteId& note_id,
        const common::Aes256Key& note_key,
        const sharing::ShareOptions& options
    );

    std::optional<sharing::SharedNote> access_shared_note(
        const std::string& share_url
    );

    // Thu hồi liên kết chia sẻ
    bool revoke_share(
        const common::ShareId& share_id
    );
private:
    std::string server_url_;
    std::string access_token_;
    crypto::DiffieHellman dh_identity_;
    bool dh_identity_initialized_ = false;
};

} // namespace client
