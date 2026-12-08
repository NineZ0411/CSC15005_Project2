
#pragma once

#include "notes/note.h"

#include <optional>
#include <vector>
#include <string>

namespace storage {
    class Database;
    class FileStorage;
}

namespace notes {

class NoteManager {
public:
    explicit NoteManager(
        storage::Database& database,
        storage::FileStorage& file_storage
    );

    ~NoteManager() = default;

    // Tạo ghi chú mới
    Note create_note(
        const common::UserId& owner_id,
        const std::string& filename,
        const std::string& content_type,
        const common::Bytes& encrypted_data
    );

    // Lấy một ghi chú theo ID
    std::optional<Note> get_note(
        const common::NoteId& note_id,
        const common::UserId& owner_id
    ) const;

    // Liệt kê ghi chú của người dùng
    std::vector<Note> list_notes(
        const common::UserId& owner_id
    ) const;

    // Xóa ghi chú
    bool delete_note(
        const common::NoteId& note_id,
        const common::UserId& owner_id
    );

    bool initialize();
private:
    storage::Database& database_;
    storage::FileStorage& file_storage_;
};

} // namespace notes
