
#pragma once

#include "common/types.h"

#include <filesystem>
#include <optional>

namespace storage {

class FileStorage {
public:
    explicit FileStorage(const std::filesystem::path& storage_directory);

    // Lưu dữ liệu đã mã hóa theo ID
    bool save(
        const common::NoteId& note_id,
        const common::Bytes& encrypted_data
    );

    // Đọc dữ liệu đã mã hóa theo ID
    std::optional<common::Bytes> load(
        const common::NoteId& note_id
    ) const;

    // Xóa dữ liệu theo ID
    bool remove(
        const common::NoteId& note_id
    );

    // Kiểm tra dữ liệu có tồn tại hay không
    bool exists(
        const common::NoteId& note_id
    ) const;

private:
    std::filesystem::path storage_directory_;
};

} // namespace storage
