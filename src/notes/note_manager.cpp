
#include "notes/note_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"

#include <stdexcept>

namespace notes {

NoteManager::NoteManager(
    storage::Database& database,
    storage::FileStorage& file_storage
)
    : database_(database),
      file_storage_(file_storage) {
}

bool NoteManager::initialize() {
    // TODO: Initialize notes metadata table in SQLite.
    throw std::logic_error(
        "NoteManager::initialize() is not implemented yet"
    );
}

Note NoteManager::create_note(
    const common::UserId&,
    const std::string&,
    const std::string&,
    const common::Bytes&
) {
    // TODO: Implement note creation.
    throw std::logic_error("create_note() is not implemented yet");
}

std::optional<Note> NoteManager::get_note(
    const common::NoteId&,
    const common::UserId&
) const {
    // TODO: Implement retrieving a note.
    throw std::logic_error("get_note() is not implemented yet");
}

std::vector<Note> NoteManager::list_notes(
    const common::UserId&
) const {
    // TODO: Implement listing user notes.
    throw std::logic_error("list_notes() is not implemented yet");
}

bool NoteManager::delete_note(
    const common::NoteId&,
    const common::UserId&
) {
    // TODO: Implement deleting a note.
    throw std::logic_error("delete_note() is not implemented yet");
}

} // namespace notes
