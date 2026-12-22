
#include "storage/file_storage.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <system_error>

namespace storage {

namespace {

// Chỉ cho phép chữ, số, '-' và '_' để chặn path traversal ("../", "/", "\").
bool is_valid_id(const common::NoteId& id) {
    if (id.empty() || id.size() > 128) {
        return false;
    }
    return std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '-' || c == '_';
    });
}

} // namespace

FileStorage::FileStorage(
    const std::filesystem::path& storage_directory
)
    : storage_directory_(storage_directory) {
}

bool FileStorage::save(
    const common::NoteId& note_id,
    const common::Bytes& encrypted_data
) {
    if (!is_valid_id(note_id)) {
        return false;
    }

    std::error_code ec;
    std::filesystem::create_directories(storage_directory_, ec);
    if (ec) {
        return false;
    }

    const auto final_path = storage_directory_ / (note_id + ".bin");
    const auto temp_path = storage_directory_ / (note_id + ".tmp");

    // Ghi ra file tạm rồi đổi tên, để không bao giờ có file ghi dở.
    {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        out.write(
            reinterpret_cast<const char*>(encrypted_data.data()),
            static_cast<std::streamsize>(encrypted_data.size())
        );
        out.flush();
        if (!out) {
            out.close();
            std::filesystem::remove(temp_path, ec);
            return false;
        }
    }

    std::filesystem::rename(temp_path, final_path, ec);
    if (ec) {
        std::filesystem::remove(temp_path, ec);
        return false;
    }

    return true;
}

std::optional<common::Bytes> FileStorage::load(
    const common::NoteId& note_id
) const {
    if (!is_valid_id(note_id)) {
        return std::nullopt;
    }

    std::ifstream in(
        storage_directory_ / (note_id + ".bin"),
        std::ios::binary | std::ios::ate
    );
    if (!in) {
        return std::nullopt;
    }

    const std::streamsize size = in.tellg();
    if (size < 0) {
        return std::nullopt;
    }
    in.seekg(0, std::ios::beg);

    common::Bytes data(static_cast<std::size_t>(size));
    if (size > 0 &&
        !in.read(reinterpret_cast<char*>(data.data()), size)) {
        return std::nullopt;
    }

    return data;
}

bool FileStorage::remove(
    const common::NoteId& note_id
) {
    if (!is_valid_id(note_id)) {
        return false;
    }

    std::error_code ec;
    const bool removed = std::filesystem::remove(
        storage_directory_ / (note_id + ".bin"), ec
    );
    return !ec && removed;
}

bool FileStorage::exists(
    const common::NoteId& note_id
) const {
    if (!is_valid_id(note_id)) {
        return false;
    }

    std::error_code ec;
    return std::filesystem::is_regular_file(
        storage_directory_ / (note_id + ".bin"), ec
    );
}

} // namespace storage
