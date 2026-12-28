#include "notes/note_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"
#include "storage/transaction.h"

#include <openssl/rand.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <optional>
#include <variant>

namespace notes {

NoteManager::NoteManager(
    storage::Database& database,
    storage::FileStorage& file_storage
)
    : database_(database),
      file_storage_(file_storage) {
}

bool NoteManager::initialize() {
    const char* create_table_sql =
        "CREATE TABLE IF NOT EXISTS notes ("
        "id TEXT NOT NULL PRIMARY KEY, "
        "owner_id TEXT NOT NULL, "
        "filename TEXT NOT NULL, "
        "content_type TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, "
        "updated_at INTEGER NOT NULL, "
        "FOREIGN KEY (owner_id) REFERENCES users(id) "
        "ON DELETE CASCADE"
        ")";

    if (!database_.execute(create_table_sql)) {
        return false;
    }

    const char* create_index_sql =
        "CREATE INDEX IF NOT EXISTS idx_notes_owner_id "
        "ON notes(owner_id)";

    return database_.execute(create_index_sql);
}

Note NoteManager::create_note(
    const common::UserId& owner_id,
    const std::string& filename,
    const std::string& content_type,
    const common::Bytes& encrypted_data
) {
    if (owner_id.empty()) {
        throw std::invalid_argument("Owner ID must not be empty");
    }

    if (filename.empty()) {
        throw std::invalid_argument("Filename must not be empty");
    }

    if (content_type.empty()) {
        throw std::invalid_argument("Content type must not be empty");
    }

    std::array<unsigned char, 16> random_bytes{};

    if (RAND_bytes(
            random_bytes.data(),
            static_cast<int>(random_bytes.size())
        ) != 1) {
        throw std::runtime_error("Failed to generate note ID");
    }

    std::ostringstream id_stream;
    id_stream << std::hex << std::setfill('0');

    for (unsigned char byte : random_bytes) {
        id_stream << std::setw(2)
                  << static_cast<unsigned int>(byte);
    }

    const common::NoteId note_id = id_stream.str();

    if (!file_storage_.save(note_id, encrypted_data)) {
        throw std::runtime_error("Failed to save encrypted note data");
    }

    // Get the current timestamp.
    const auto now = std::chrono::system_clock::now();

    const auto timestamp =
        std::chrono::duration_cast<std::chrono::seconds>(
            now.time_since_epoch()
        ).count();

    const auto timestamp_value =
        static_cast<std::int64_t>(timestamp);

    storage::Transaction transaction(database_);

    if (!transaction.active()) {
        file_storage_.remove(note_id);
        throw std::runtime_error("Failed to start database transaction");
    }

    const int rows_affected = database_.execute_update(
        "INSERT INTO notes "
        "(id, owner_id, filename, content_type, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        {
            note_id,
            owner_id,
            filename,
            content_type,
            timestamp_value,
            timestamp_value
        }
    );

    if (rows_affected != 1) {
        transaction.rollback();
        file_storage_.remove(note_id);
        throw std::runtime_error("Failed to insert note metadata");
    }

    if (!transaction.commit()) {
        file_storage_.remove(note_id);
        throw std::runtime_error("Failed to commit note creation");
    }

    Note note;
    note.id = note_id;
    note.owner_id = owner_id;
    note.filename = filename;
    note.content_type = content_type;
    note.encrypted_data = encrypted_data;
    note.created_at = now;
    note.updated_at = now;

    return note;
}

std::optional<Note> NoteManager::get_note(
    const common::NoteId& note_id,
    const common::UserId& owner_id
) const {
    if (note_id.empty() || owner_id.empty()) {
        return std::nullopt;
    }

    const auto rows = database_.query(
        "SELECT id, owner_id, filename, content_type, "
        "created_at, updated_at "
        "FROM notes WHERE id = ? AND owner_id = ?",
        {
            note_id,
            owner_id
        }
    );

    if (rows.empty()) {
        return std::nullopt;
    }

    const auto& row = rows.front();

    if (row.size() != 6) {
        throw std::runtime_error("Invalid note metadata");
    }

    const auto* id = std::get_if<std::string>(&row[0]);
    const auto* stored_owner_id = std::get_if<std::string>(&row[1]);
    const auto* filename = std::get_if<std::string>(&row[2]);
    const auto* content_type = std::get_if<std::string>(&row[3]);
    const auto* created_at = std::get_if<std::int64_t>(&row[4]);
    const auto* updated_at = std::get_if<std::int64_t>(&row[5]);

    if (!id || !stored_owner_id || !filename ||
        !content_type || !created_at || !updated_at) {
        throw std::runtime_error("Invalid note metadata types");
    }

    const auto encrypted_data = file_storage_.load(*id);

    if (!encrypted_data.has_value()) {
        throw std::runtime_error("Encrypted note data is missing");
    }

    Note note;

    note.id = *id;
    note.owner_id = *stored_owner_id;
    note.filename = *filename;
    note.content_type = *content_type;
    note.encrypted_data = *encrypted_data;

    note.created_at =
        std::chrono::system_clock::time_point{
            std::chrono::seconds{*created_at}
        };

    note.updated_at =
        std::chrono::system_clock::time_point{
            std::chrono::seconds{*updated_at}
        };

    return note;
}

std::vector<Note> NoteManager::list_notes(
    const common::UserId& owner_id
) const {
    if (owner_id.empty()) {
        return {};
    }

    const auto rows = database_.query(
        "SELECT id, owner_id, filename, content_type, "
        "created_at, updated_at "
        "FROM notes WHERE owner_id = ? "
        "ORDER BY created_at DESC, id ASC",
        {
            owner_id
        }
    );

    std::vector<Note> notes;
    notes.reserve(rows.size());

    for (const auto& row : rows) {
        if (row.size() != 6) {
            throw std::runtime_error("Invalid note metadata");
        }

        const auto* id = std::get_if<std::string>(&row[0]);
        const auto* stored_owner_id =
            std::get_if<std::string>(&row[1]);
        const auto* filename =
            std::get_if<std::string>(&row[2]);
        const auto* content_type =
            std::get_if<std::string>(&row[3]);
        const auto* created_at =
            std::get_if<std::int64_t>(&row[4]);
        const auto* updated_at =
            std::get_if<std::int64_t>(&row[5]);

        if (!id || !stored_owner_id || !filename ||
            !content_type || !created_at || !updated_at) {
            throw std::runtime_error("Invalid note metadata types");
        }

        const auto encrypted_data = file_storage_.load(*id);

        if (!encrypted_data.has_value()) {
            throw std::runtime_error("Encrypted note data is missing");
        }

        Note note;

        note.id = *id;
        note.owner_id = *stored_owner_id;
        note.filename = *filename;
        note.content_type = *content_type;
        note.encrypted_data = *encrypted_data;

        note.created_at =
            std::chrono::system_clock::time_point{
                std::chrono::seconds{*created_at}
            };

        note.updated_at =
            std::chrono::system_clock::time_point{
                std::chrono::seconds{*updated_at}
            };

        notes.push_back(std::move(note));
    }

    return notes;
}

bool NoteManager::delete_note(
    const common::NoteId& note_id,
    const common::UserId& owner_id
) {
    if (note_id.empty() || owner_id.empty()) {
        return false;
    }

    const auto rows = database_.query(
        "SELECT id FROM notes WHERE id = ? AND owner_id = ?",
        {
            note_id,
            owner_id
        }
    );

    if (rows.empty()) {
        return false;
    }

    storage::Transaction transaction(database_);

    if (!transaction.active()) {
        return false;
    }

    const int rows_affected = database_.execute_update(
        "DELETE FROM notes WHERE id = ? AND owner_id = ?",
        {
            note_id,
            owner_id
        }
    );

    if (rows_affected != 1) {
        transaction.rollback();
        return false;
    }

    if (!transaction.commit()) {
        return false;
    }

    if (!file_storage_.remove(note_id)) {
        throw std::runtime_error(
            "Note metadata was deleted but encrypted file removal failed"
        );
    }

    return true;
}

} // namespace notes
