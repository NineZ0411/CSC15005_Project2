
#include "storage/file_storage.h"

#include <stdexcept>
#include <utility>

namespace storage {

FileStorage::FileStorage(
    const std::filesystem::path& storage_directory
)
    : storage_directory_(storage_directory) {
}

bool FileStorage::save(
    const common::NoteId&,
    const common::Bytes&
) {
    // TODO: Implement encrypted file storage.
    throw std::logic_error("FileStorage::save() is not implemented yet");
}

std::optional<common::Bytes> FileStorage::load(
    const common::NoteId&
) const {
    // TODO: Implement encrypted file loading.
    throw std::logic_error("FileStorage::load() is not implemented yet");
}

bool FileStorage::remove(
    const common::NoteId&
) {
    // TODO: Implement encrypted file removal.
    throw std::logic_error("FileStorage::remove() is not implemented yet");
}

bool FileStorage::exists(
    const common::NoteId&
) const {
    // TODO: Implement file existence check.
    throw std::logic_error("FileStorage::exists() is not implemented yet");
}

} // namespace storage
