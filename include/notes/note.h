
#pragma once

#include "common/types.h"

#include <chrono>
#include <string>

namespace notes {

struct Note {
    common::NoteId id;
    common::UserId owner_id;

    std::string filename;
    std::string content_type;

    // Nội dung đã mã hóa
    common::Bytes encrypted_data;

    // Thời điểm tạo và cập nhật
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point updated_at;
};

} // namespace notes
