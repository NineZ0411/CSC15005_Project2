#include "sharing/access_control.h"
#include "storage/database.h"
#include "storage/transaction.h"

#include <chrono>
#include <cstdint>
#include <variant>
#include <stdexcept>

namespace sharing {

AccessControl::AccessControl(
    storage::Database& database
)
    : database_(database) {
}

bool AccessControl::is_accessible(
    const Share& share,
    const std::optional<common::UserId>& requester
) const {
    if (share.revoked) {
        return false;
    }

    if (share.expires_at <= std::chrono::system_clock::now()) {
        return false;
    }

    if (share.max_access_count > 0 &&
        share.access_count >= share.max_access_count) {
        return false;
    }

    const bool has_requester =
        requester.has_value() && !requester->empty();

    if ((share.requires_authentication ||
         !share.recipient_id.empty()) &&
        !has_requester) {
        return false;
    }

    if (!share.recipient_id.empty() &&
        *requester != share.recipient_id) {
        return false;
    }

    return true;
}

bool AccessControl::record_access(
    Share& share,
    const std::optional<common::UserId>& requester
) {
    if (!is_accessible(share, requester)) {
        return false;
    }

    storage::Transaction transaction(database_);

    if (!transaction.active()) {
        return false;
    }

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    const std::string requester_id = requester.value_or("");

    const int affected = database_.execute_update(
        "UPDATE shares "
        "SET access_count = access_count + 1 "
        "WHERE id = ? "
        "AND revoked = 0 "
        "AND expires_at > ? "
        "AND (max_access_count = 0 "
        "     OR access_count < max_access_count) "
        "AND (requires_authentication = 0 OR ? <> '') "
        "AND (recipient_id = '' OR recipient_id = ?)",
        {
            share.id,
            static_cast<std::int64_t>(now),
            requester_id,
            requester_id
        }
    );

    if (affected != 1) {
        return false;
    }

    const auto rows = database_.query(
        "SELECT access_count FROM shares WHERE id = ?",
        {share.id}
    );

    if (rows.size() != 1 || rows[0].empty()) {
        return false;
    }

    const auto* count =
        std::get_if<std::int64_t>(&rows[0][0]);

    if (count == nullptr || *count < 0) {
        return false;
    }

    if (!transaction.commit()) {
        return false;
    }

    share.access_count = static_cast<std::size_t>(*count);

    return true;
}

bool AccessControl::revoke(Share& share) {
    if (share.id.empty() || share.revoked) {
        return false;
    }

    storage::Transaction transaction(database_);

    if (!transaction.active()) {
        return false;
    }

    const int affected = database_.execute_update(
        "UPDATE shares "
        "SET revoked = 1 "
        "WHERE id = ? AND revoked = 0",
        {share.id}
    );

    if (affected != 1) {
        return false;
    }

    if (!transaction.commit()) {
        return false;
    }

    share.revoked = true;

    return true;
}

} // namespace sharing