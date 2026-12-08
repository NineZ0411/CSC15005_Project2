#include "sharing/access_control.h"
#include "storage/database.h"

#include <stdexcept>

namespace sharing {

AccessControl::AccessControl(
    storage::Database& database
)
    : database_(database) {
}

bool AccessControl::is_accessible(
    const Share&,
    const std::optional<common::UserId>&
) const {
    // TODO: Check expiration, access limit,
    // authentication requirement and recipient permission.
    throw std::logic_error(
        "AccessControl::is_accessible() is not implemented yet"
    );
}

bool AccessControl::record_access(
    Share&,
    const std::optional<common::UserId>&
) {
    // TODO: Atomically validate and record access in SQLite.
    throw std::logic_error(
        "AccessControl::record_access() is not implemented yet"
    );
}

bool AccessControl::revoke(Share&) {
    // TODO: Revoke share link and update SQLite.
    throw std::logic_error(
        "AccessControl::revoke() is not implemented yet"
    );
}

} // namespace sharing