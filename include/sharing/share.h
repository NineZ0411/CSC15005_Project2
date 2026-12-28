
#pragma once

#include "common/types.h"

#include <chrono>
#include <optional>
#include <string>
#include <cstddef>

namespace sharing {

enum class ShareKeyMode {
    LinkSecret,    // Chia sẻ qua URL bằng bí mật trong link.
    DiffieHellman  // Chia sẻ bằng trao đổi khóa Diffie-Hellman.
};

struct ShareKeyEnvelope {
    // Public key tạm thời của người gửi trong chế độ DH.
    // Để trống trong chế độ LinkSecret.
    common::Bytes ephemeral_public_key;

    // Salt dùng cho HKDF-SHA256.
    common::Bytes salt;

    // Khóa AES của ghi chú đã được mã hóa.
    common::Bytes wrapped_note_key;

    // Nonce và authentication tag.
    common::GcmNonce nonce{};
    common::GcmTag tag{};
};

struct ShareOptions {
    std::chrono::system_clock::time_point expires_at;
    std::size_t max_access_count = 0;
    bool requires_authentication = false;
    ShareKeyMode key_mode = ShareKeyMode::LinkSecret;
    common::UserId recipient_id;
    common::Bytes recipient_public_key;
    ShareKeyEnvelope key_envelope;
};

struct Share {
    common::ShareId id;
    common::NoteId note_id;
    common::UserId owner_id;

    // Thời điểm hết hạn
    std::chrono::system_clock::time_point expires_at;

    // Số lượt truy cập tối đa
    std::size_t max_access_count = 0;

    // Số lượt đã sử dụng
    std::size_t access_count = 0;

    // Có yêu cầu xác thực người truy cập hay không
    bool requires_authentication = false;

    // Có thể thu hồi liên kết
    bool revoked = false;
    // Phương thức bảo vệ khóa khi chia sẻ.
    ShareKeyMode key_mode = ShareKeyMode::LinkSecret;

    // Người nhận, nếu liên kết được giới hạn cho một tài khoản.
    common::UserId recipient_id;

    ShareKeyEnvelope key_envelope;
};

// Dữ liệu ghi chú được trả về khi truy cập liên kết chia sẻ.
struct SharedNote {
    // Thông tin liên kết chia sẻ.
    Share share;

    // Metadata của ghi chú.
    std::string filename;
    std::string content_type;

    // Nội dung ghi chú đã được mã hóa.
    common::Bytes encrypted_data;

    // Khóa ghi chú được Client mở bọc cục bộ.
    // Server không được lưu hoặc truyền trường này.
    std::optional<common::Aes256Key> note_key;
};

} // namespace sharing