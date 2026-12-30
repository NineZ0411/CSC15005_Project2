#include "sharing/share_manager.h"

#include "sharing/access_control.h"
#include "storage/database.h"
#include "notes/note_manager.h"
#include "auth/auth.h"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <variant>
#include <vector>
#include <limits>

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

namespace {

std::optional<common::ShareId> generate_share_id() {
    std::array<unsigned char, 16> random_bytes{};

    if (RAND_bytes(
            random_bytes.data(),
            static_cast<int>(random_bytes.size())
        ) != 1) {
        return std::nullopt;
    }

    std::ostringstream stream;
    stream << std::hex << std::setfill('0');

    for (const auto byte : random_bytes) {
        stream << std::setw(2)
               << static_cast<unsigned int>(byte);
    }

    return stream.str();
}

bool is_valid_key_mode(ShareKeyMode mode) {
    return mode == ShareKeyMode::LinkSecret ||
           mode == ShareKeyMode::DiffieHellman;
}

} // namespace

bool ShareManager::initialize() {
    const char* create_table_sql =
        "CREATE TABLE IF NOT EXISTS shares ("
        "id TEXT NOT NULL PRIMARY KEY, "
        "note_id TEXT NOT NULL, "
        "owner_id TEXT NOT NULL, "
        "expires_at INTEGER NOT NULL, "
        "max_access_count INTEGER NOT NULL DEFAULT 0 "
        "CHECK(max_access_count >= 0), "
        "access_count INTEGER NOT NULL DEFAULT 0 "
        "CHECK(access_count >= 0), "
        "requires_authentication INTEGER NOT NULL DEFAULT 0 "
        "CHECK(requires_authentication IN (0, 1)), "
        "revoked INTEGER NOT NULL DEFAULT 0 "
        "CHECK(revoked IN (0, 1)), "
        "key_mode INTEGER NOT NULL DEFAULT 0 "
        "CHECK(key_mode IN (0, 1)), "
        "recipient_id TEXT NOT NULL DEFAULT '', "
        "ephemeral_public_key BLOB NOT NULL, "
        "salt BLOB NOT NULL, "
        "wrapped_note_key BLOB NOT NULL, "
        "nonce BLOB NOT NULL, "
        "tag BLOB NOT NULL, "
        "FOREIGN KEY (note_id) REFERENCES notes(id) "
        "ON DELETE CASCADE, "
        "FOREIGN KEY (owner_id) REFERENCES users(id) "
        "ON DELETE CASCADE"
        ")";

    const char* create_received_notes_sql =
        "CREATE TABLE IF NOT EXISTS received_notes ("
        "recipient_id TEXT NOT NULL, "
        "note_id TEXT NOT NULL, "
        "first_received_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), "
        "PRIMARY KEY (recipient_id, note_id), "
        "FOREIGN KEY (recipient_id) REFERENCES users(id) "
        "ON DELETE CASCADE, "
        "FOREIGN KEY (note_id) REFERENCES notes(id) "
        "ON DELETE CASCADE"
        ")";

    if (!database_.execute(create_received_notes_sql)) {
        return false;
    }

    if (!database_.execute(create_table_sql)) {
        return false;
    }

    const char* create_note_index_sql =
        "CREATE INDEX IF NOT EXISTS idx_shares_note_id "
        "ON shares(note_id)";

    if (!database_.execute(create_note_index_sql)) {
        return false;
    }

    const char* create_owner_index_sql =
        "CREATE INDEX IF NOT EXISTS idx_shares_owner_id "
        "ON shares(owner_id)";

    return database_.execute(create_owner_index_sql);
}

std::optional<Share> ShareManager::create_share(
    const common::NoteId& note_id,
    const common::UserId& owner_id,
    const ShareOptions& options
) {
    if (note_id.empty() || owner_id.empty()) {
        return std::nullopt;
    }

    const auto now = std::chrono::system_clock::now();
    const auto max_expiry = now + std::chrono::hours(24 * 30);

    if (options.expires_at <= now ||
        options.expires_at > max_expiry) {
        return std::nullopt;
    }

    if (options.max_access_count > 1000000) {
        return std::nullopt;
    }

    if (!is_valid_key_mode(options.key_mode)) {
        return std::nullopt;
    }

    if (options.recipient_id.size() > 128) {
        return std::nullopt;
    }

    const bool has_recipient = !options.recipient_id.empty();

    if (has_recipient && !options.requires_authentication) {
        return std::nullopt;
    }

    const auto note = note_manager_.get_note(note_id, owner_id);

    if (!note.has_value()) {
        return std::nullopt;
    }

    if (options.key_mode == ShareKeyMode::DiffieHellman) {
        if (options.recipient_id.empty() ||
            options.recipient_public_key.empty() ||
            options.key_envelope.ephemeral_public_key.empty() ||
            options.key_envelope.salt.empty() ||
            options.key_envelope.wrapped_note_key.empty()) {
            return std::nullopt;
        }

        const auto registered_public_key =
            auth_service_.get_dh_public_key(options.recipient_id);

        if (!registered_public_key.has_value() ||
            *registered_public_key != options.recipient_public_key) {
            return std::nullopt;
        }
    }

    const auto generated_id = generate_share_id();

    if (!generated_id.has_value()) {
        return std::nullopt;
    }

    const auto expires_at = std::chrono::ceil<std::chrono::seconds>(
        options.expires_at.time_since_epoch()
    ).count();

    const std::int64_t key_mode =
        options.key_mode == ShareKeyMode::LinkSecret ? 0 : 1;

    const common::Bytes nonce(
        options.key_envelope.nonce.begin(),
        options.key_envelope.nonce.end()
    );

    const common::Bytes tag(
        options.key_envelope.tag.begin(),
        options.key_envelope.tag.end()
    );

    const bool inserted = database_.execute(
        "INSERT INTO shares ("
        "id, note_id, owner_id, expires_at, "
        "max_access_count, access_count, "
        "requires_authentication, revoked, key_mode, "
        "recipient_id, ephemeral_public_key, salt, "
        "wrapped_note_key, nonce, tag"
        ") VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
        {
            *generated_id,
            note_id,
            owner_id,
            static_cast<std::int64_t>(expires_at),
            static_cast<std::int64_t>(options.max_access_count),
            static_cast<std::int64_t>(
                options.requires_authentication ? 1 : 0
            ),
            key_mode,
            options.recipient_id,
            options.key_envelope.ephemeral_public_key,
            options.key_envelope.salt,
            options.key_envelope.wrapped_note_key,
            nonce,
            tag
        }
    );

    if (!inserted) {
        return std::nullopt;
    }

    Share share;

    share.id = *generated_id;
    share.note_id = note_id;
    share.owner_id = owner_id;
    share.expires_at =
        std::chrono::system_clock::time_point(
            std::chrono::seconds(expires_at)
        );

    share.max_access_count = options.max_access_count;
    share.access_count = 0;
    share.requires_authentication = options.requires_authentication;
    share.revoked = false;
    share.key_mode = options.key_mode;
    share.recipient_id = options.recipient_id;
    share.key_envelope = options.key_envelope;

    return share;
}

std::optional<Share> ShareManager::get_share(
    const common::ShareId& share_id
) const {
    if (share_id.empty()) {
        return std::nullopt;
    }

    const auto rows = database_.query(
        "SELECT "
        "id, note_id, owner_id, expires_at, "
        "max_access_count, access_count, "
        "requires_authentication, revoked, key_mode, "
        "recipient_id, ephemeral_public_key, salt, "
        "wrapped_note_key, nonce, tag "
        "FROM shares WHERE id = ?",
        {share_id}
    );

    if (rows.empty()) {
        return std::nullopt;
    }

    if (rows.size() != 1 || rows[0].size() != 15) {
        return std::nullopt;
    }

    const auto& row = rows[0];

    const auto* id = std::get_if<std::string>(&row[0]);
    const auto* note_id = std::get_if<std::string>(&row[1]);
    const auto* owner_id = std::get_if<std::string>(&row[2]);
    const auto* expires_at = std::get_if<std::int64_t>(&row[3]);
    const auto* max_access_count = std::get_if<std::int64_t>(&row[4]);
    const auto* access_count = std::get_if<std::int64_t>(&row[5]);
    const auto* requires_authentication =
        std::get_if<std::int64_t>(&row[6]);
    const auto* revoked = std::get_if<std::int64_t>(&row[7]);
    const auto* key_mode = std::get_if<std::int64_t>(&row[8]);
    const auto* recipient_id = std::get_if<std::string>(&row[9]);

    const auto* ephemeral_public_key =
        std::get_if<common::Bytes>(&row[10]);
    const auto* salt =
        std::get_if<common::Bytes>(&row[11]);
    const auto* wrapped_note_key =
        std::get_if<common::Bytes>(&row[12]);
    const auto* nonce =
        std::get_if<common::Bytes>(&row[13]);
    const auto* tag =
        std::get_if<common::Bytes>(&row[14]);

    if (!id || !note_id || !owner_id || !expires_at ||
        !max_access_count || !access_count ||
        !requires_authentication || !revoked ||
        !key_mode || !recipient_id ||
        !ephemeral_public_key || !salt ||
        !wrapped_note_key || !nonce || !tag) {
        return std::nullopt;
    }

    // Kiểm tra dữ liệu metadata.
    if (id->empty() || note_id->empty() || owner_id->empty() ||
        *expires_at <= 0 ||
        *max_access_count < 0 ||
        *access_count < 0 ||
        *requires_authentication < 0 ||
        *requires_authentication > 1 ||
        *revoked < 0 || *revoked > 1 ||
        (*key_mode != 0 && *key_mode != 1)) {
        return std::nullopt;
    }

    if (*max_access_count > 1000000 ||
        (*max_access_count != 0 &&
        *access_count > *max_access_count)) {
        return std::nullopt;
    }

    // Nonce và tag phải có đúng kích thước AES-GCM.
    if (nonce->size() != common::GcmNonce{}.size() ||
        tag->size() != common::GcmTag{}.size()) {
        return std::nullopt;
    }

    Share share;

    share.id = *id;
    share.note_id = *note_id;
    share.owner_id = *owner_id;

    share.expires_at =
        std::chrono::system_clock::time_point(
            std::chrono::seconds(*expires_at)
        );

    share.max_access_count =
        static_cast<std::size_t>(*max_access_count);

    share.access_count =
        static_cast<std::size_t>(*access_count);

    share.requires_authentication =
        (*requires_authentication != 0);

    share.revoked = (*revoked != 0);

    share.key_mode = (*key_mode == 0)
        ? ShareKeyMode::LinkSecret
        : ShareKeyMode::DiffieHellman;

    share.recipient_id = *recipient_id;

    share.key_envelope.ephemeral_public_key =
        *ephemeral_public_key;

    share.key_envelope.salt = *salt;

    share.key_envelope.wrapped_note_key =
        *wrapped_note_key;

    std::copy(
        nonce->begin(),
        nonce->end(),
        share.key_envelope.nonce.begin()
    );

    std::copy(
        tag->begin(),
        tag->end(),
        share.key_envelope.tag.begin()
    );

    return share;
}

std::vector<Share> ShareManager::list_shares(
    const common::UserId& owner_id
) const {
    std::vector<Share> result;

    if (owner_id.empty()) {
        return result;
    }

    const auto rows = database_.query(
        "SELECT id FROM shares "
        "WHERE owner_id = ? "
        "ORDER BY expires_at DESC",
        {owner_id}
    );

    for (const auto& row : rows) {
        if (row.empty()) {
            continue;
        }

        const auto* id = std::get_if<std::string>(&row[0]);

        if (id == nullptr || id->empty()) {
            continue;
        }

        auto share = get_share(*id);

        if (share.has_value() && share->owner_id == owner_id) {
            result.push_back(std::move(*share));
        }
    }

    return result;
}


std::optional<SharedNote> ShareManager::access_share(
    const common::ShareId& share_id,
    const std::optional<common::UserId>& requester
) {
    if (share_id.empty()) {
        return std::nullopt;
    }

    auto share = get_share(share_id);

    if (!share.has_value()) {
        return std::nullopt;
    }

    if (!access_control_.is_accessible(*share, requester)) {
        return std::nullopt;
    }

    auto note = note_manager_.get_note(
        share->note_id,
        share->owner_id
    );

    if (!note.has_value()) {
        return std::nullopt;
    }

    if (!access_control_.record_access(*share, requester)) {
        return std::nullopt;
    }

    SharedNote result;

    result.share = *share;
    result.filename = note->filename;
    result.content_type = note->content_type;
    result.encrypted_data = note->encrypted_data;

    return result;
}

bool ShareManager::revoke_share(
    const common::ShareId& share_id,
    const common::UserId& owner_id
) {
    if (share_id.empty() || owner_id.empty()) {
        return false;
    }

    auto share = get_share(share_id);

    if (!share.has_value()) {
        return false;
    }

    if (share->owner_id != owner_id) {
        return false;
    }

    return access_control_.revoke(*share);
}

bool ShareManager::record_received(
    const std::string& share_id,
    const std::string& recipient_id
) {
    if (share_id.empty() || recipient_id.empty()) {
        return false;
    }

    const std::string sql =
        "INSERT OR IGNORE INTO received_notes "
        "(recipient_id, note_id) "
        "SELECT ?, note_id "
        "FROM shares "
        "WHERE id = ?";

    return database_.execute(
        sql,
        {
            recipient_id,
            share_id
        }
    );
}

int ShareManager::count_received_notes(
    const std::string& recipient_id
) {
    if (recipient_id.empty()) {
        return 0;
    }

    const std::string sql =
        "SELECT COUNT(*) "
        "FROM received_notes "
        "WHERE recipient_id = ?";

    const auto rows = database_.query(
        sql,
        {
            recipient_id
        }
    );

    if (rows.empty() || rows[0].empty()) {
        return 0;
    }

    const auto* count = std::get_if<std::int64_t>(&rows[0][0]);

    if (count == nullptr) {
        return 0;
    }

    return static_cast<int>(*count);
}

std::vector<ReceivedNoteInfo> ShareManager::list_received_notes(
    const std::string& recipient_id
) {
    std::vector<ReceivedNoteInfo> result;

    if (recipient_id.empty()) {
        return result;
    }

    const std::string sql =
        "SELECT n.id, n.filename, n.content_type, rn.first_received_at "
        "FROM received_notes rn "
        "JOIN notes n ON n.id = rn.note_id "
        "WHERE rn.recipient_id = ? "
        "ORDER BY rn.first_received_at DESC, rn.note_id ASC";

    const auto rows = database_.query(sql, {recipient_id});

    for (const auto& row : rows) {
        if (row.size() != 4) {
            continue;
        }

        const auto* note_id = std::get_if<std::string>(&row[0]);
        const auto* filename = std::get_if<std::string>(&row[1]);
        const auto* content_type = std::get_if<std::string>(&row[2]);
        const auto* first_received_at =
            std::get_if<std::int64_t>(&row[3]);

        if (!note_id || !filename || !content_type ||
            !first_received_at) {
            continue;
        }

        result.push_back(ReceivedNoteInfo{
            *note_id,
            *filename,
            *content_type,
            *first_received_at
        });
    }

    return result;
}

std::optional<notes::Note> ShareManager::get_received_note(
    const common::NoteId& note_id,
    const std::string& recipient_id
) {
    if (note_id.empty() || recipient_id.empty()) {
        return std::nullopt;
    }

    const std::string sql =
        "SELECT n.owner_id "
        "FROM received_notes rn "
        "JOIN notes n ON n.id = rn.note_id "
        "WHERE rn.recipient_id = ? AND rn.note_id = ?";

    const auto rows = database_.query(
        sql,
        {
            recipient_id,
            note_id
        }
    );

    if (rows.empty() || rows.front().size() != 1) {
        return std::nullopt;
    }

    const auto* owner_id =
        std::get_if<std::string>(&rows.front()[0]);

    if (!owner_id || owner_id->empty()) {
        return std::nullopt;
    }

    return note_manager_.get_note(note_id, *owner_id);
}

} // namespace sharing
