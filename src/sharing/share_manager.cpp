
#include "sharing/share_manager.h"

#include "sharing/access_control.h"
#include "storage/database.h"
#include "notes/note_manager.h"
#include "auth/auth.h"

#include <stdexcept>

namespace sharing {

ShareManager::ShareManager(
    storage::Database& database,
    notes::NoteManager& note_manager,
    AccessControl& access_control,
    auth::Auth& auth_service
)
    : database_(database),
      note_manager_(note_manager),
      access_control_(access_control),
      auth_service_(auth_service) {
}

bool ShareManager::initialize() {
    // TODO: Initialize shares table in SQLite.
    throw std::logic_error(
        "ShareManager::initialize() is not implemented yet"
    );
}

std::optional<Share> ShareManager::create_share(
    const common::NoteId&,
    const common::UserId&,
    const ShareOptions&
) {
    // TODO:
    // 1. Verify note ownership.
    // 2. Validate sharing options.
    // 3. Verify recipient public key when using DH.
    // 4. Generate a unique share ID.
    // 5. Persist share metadata in SQLite.
    throw std::logic_error(
        "ShareManager::create_share() is not implemented yet"
    );
}

std::optional<Share> ShareManager::get_share(
    const common::ShareId&
) const {
    // TODO: Retrieve share metadata from SQLite.
    throw std::logic_error(
        "ShareManager::get_share() is not implemented yet"
    );
}

std::optional<SharedNote> ShareManager::access_share(
    const common::ShareId&,
    const std::optional<common::UserId>&
) {
    // TODO:
    // 1. Retrieve share metadata.
    // 2. Check access permissions.
    // 3. Atomically record the access.
    // 4. Retrieve encrypted note data.
    // 5. Return SharedNote.
    throw std::logic_error(
        "ShareManager::access_share() is not implemented yet"
    );
}

bool ShareManager::revoke_share(
    const common::ShareId&,
    const common::UserId&
) {
    // TODO:
    // 1. Verify share ownership.
    // 2. Revoke the share.
    // 3. Update SQLite.
    throw std::logic_error(
        "ShareManager::revoke_share() is not implemented yet"
    );
}

} // namespace sharing
