// Ban gia (in-memory) cua Auth, NoteManager, ShareManager, AccessControl.
// Chi dung de kiem thu tang HTTP khi cac module that cua nhom chua xong.
// Khi module that hoan thien, viet them test tich hop dung ban that.

#include "auth/auth.h"
#include "notes/note_manager.h"
#include "sharing/access_control.h"
#include "sharing/share_manager.h"

#include <map>
#include <mutex>
#include <stdexcept>

namespace {

std::mutex g_mutex;
int g_counter = 0;

struct FakeUser {
    std::string id;
    std::string password;
    common::Bytes dh_key;
};

std::map<std::string, FakeUser> g_users;           // theo username
std::map<common::NoteId, notes::Note> g_notes;
std::map<common::ShareId, sharing::Share> g_shares;

} // namespace

// ------------------------------------------------------------------ Auth
namespace auth {

Auth::Auth(storage::Database& db, const std::string& s, const std::string& p)
    : database_(db), jwt_secret_(s), password_pepper_(p) {}

bool Auth::initialize() { return true; }

AuthResult Auth::register_user(const std::string& u, const std::string& p) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_users.count(u) != 0) {
        return {false, "", "", "", "exists"};
    }

    const std::string id = "user-" + std::to_string(++g_counter);
    g_users[u] = {id, p, {}};

    return {true, id, u, "tok-" + id, ""};
}

AuthResult Auth::login(const std::string& u, const std::string& p) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_users.find(u);

    if (it == g_users.end() || it->second.password != p) {
        return {false, "", "", "", "bad credentials"};
    }

    return {true, it->second.id, u, "tok-" + it->second.id, ""};
}

std::optional<common::UserId> Auth::authenticate(const std::string& t) const {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (t.rfind("tok-", 0) != 0) return std::nullopt;
    const std::string id = t.substr(4);
    for (const auto& [name, user] : g_users) {
        if (user.id == id) return id;
    }
    return std::nullopt;
}

bool Auth::set_dh_public_key(const common::UserId& id, const common::Bytes& k) {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (auto& [name, user] : g_users) {
        if (user.id == id) { user.dh_key = k; return true; }
    }
    return false;
}

std::optional<common::Bytes> Auth::get_dh_public_key(const common::UserId& id) const {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (const auto& [name, user] : g_users) {
        if (user.id == id && !user.dh_key.empty()) return user.dh_key;
    }
    return std::nullopt;
}

} // namespace auth

// ------------------------------------------------------------ NoteManager
namespace notes {

NoteManager::NoteManager(storage::Database& db, storage::FileStorage& fs)
    : database_(db), file_storage_(fs) {}

bool NoteManager::initialize() { return true; }

Note NoteManager::create_note(
    const common::UserId& owner, const std::string& filename,
    const std::string& content_type, const common::Bytes& data
) {
    if (filename == "boom") {
        throw std::runtime_error("secret database details");
    }
    std::lock_guard<std::mutex> lock(g_mutex);
    Note n;
    n.id = "note-" + std::to_string(++g_counter);
    n.owner_id = owner;
    n.filename = filename;
    n.content_type = content_type;
    n.encrypted_data = data;
    n.created_at = n.updated_at = std::chrono::system_clock::now();
    g_notes[n.id] = n;
    return n;
}

std::optional<Note> NoteManager::get_note(
    const common::NoteId& id, const common::UserId& owner
) const {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_notes.find(id);
    if (it == g_notes.end() || it->second.owner_id != owner) return std::nullopt;
    return it->second;
}

std::vector<Note> NoteManager::list_notes(const common::UserId& owner) const {
    std::lock_guard<std::mutex> lock(g_mutex);
    std::vector<Note> out;
    for (const auto& [id, n] : g_notes) {
        if (n.owner_id == owner) out.push_back(n);
    }
    return out;
}

bool NoteManager::delete_note(const common::NoteId& id, const common::UserId& owner) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_notes.find(id);
    if (it == g_notes.end() || it->second.owner_id != owner) return false;
    g_notes.erase(it);
    return true;
}

} // namespace notes

// ---------------------------------------------------------- AccessControl
namespace sharing {

AccessControl::AccessControl(storage::Database& db) : database_(db) {}

// ----------------------------------------------------------- ShareManager
ShareManager::ShareManager(
    storage::Database& db, notes::NoteManager& nm,
    AccessControl& ac, auth::Auth& au
) : database_(db), note_manager_(nm), access_control_(ac), auth_service_(au) {}

bool ShareManager::initialize() { return true; }

std::optional<Share> ShareManager::create_share(
    const common::NoteId& note_id, const common::UserId& owner,
    const ShareOptions& o
) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_notes.find(note_id);
    if (it == g_notes.end() || it->second.owner_id != owner) return std::nullopt;

    Share s;
    s.id = "share-" + std::to_string(++g_counter);
    s.note_id = note_id;
    s.owner_id = owner;
    s.expires_at = o.expires_at;
    s.max_access_count = o.max_access_count;
    s.requires_authentication = o.requires_authentication;
    s.key_mode = o.key_mode;
    s.recipient_id = o.recipient_id;
    s.key_envelope = o.key_envelope;
    g_shares[s.id] = s;
    return s;
}

std::optional<Share> ShareManager::get_share(const common::ShareId& id) const {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_shares.find(id);
    if (it == g_shares.end()) return std::nullopt;
    return it->second;
}

std::vector<Share> ShareManager::list_shares(
    const common::UserId& owner_id
) const {
    std::lock_guard<std::mutex> lock(g_mutex);

    std::vector<Share> result;

    for (const auto& [id, share] : g_shares) {
        if (share.owner_id == owner_id) {
            result.push_back(share);
        }
    }

    return result;
}

std::optional<SharedNote> ShareManager::access_share(
    const common::ShareId& id, const std::optional<common::UserId>& requester
) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_shares.find(id);
    if (it == g_shares.end()) return std::nullopt;
    Share& s = it->second;

    if (s.revoked || s.expires_at <= std::chrono::system_clock::now()) return std::nullopt;
    if (s.max_access_count > 0 && s.access_count >= s.max_access_count) return std::nullopt;
    if (s.requires_authentication && !requester) return std::nullopt;
    if (!s.recipient_id.empty() && requester != s.recipient_id) return std::nullopt;

    const auto note = g_notes.find(s.note_id);
    if (note == g_notes.end()) return std::nullopt;

    ++s.access_count;
    SharedNote out;
    out.share = s;
    out.filename = note->second.filename;
    out.content_type = note->second.content_type;
    out.encrypted_data = note->second.encrypted_data;
    return out;
}

bool ShareManager::revoke_share(const common::ShareId& id, const common::UserId& owner) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_shares.find(id);
    if (it == g_shares.end() || it->second.owner_id != owner) return false;
    it->second.revoked = true;
    return true;
}

bool ShareManager::record_received(
    const std::string& share_id,
    const std::string& recipient_id
) {
    std::lock_guard<std::mutex> lock(g_mutex);

    const auto it = g_shares.find(share_id);

    if (it == g_shares.end()) {
        return false;
    }

    if (it->second.revoked ||
        it->second.expires_at <= std::chrono::system_clock::now()) {
        return false;
    }


    (void)recipient_id;

    return true;
}

int ShareManager::count_received_notes(
    const std::string& recipient_id
) {
    (void)recipient_id;

    return 0;
}

std::vector<ReceivedNoteInfo> ShareManager::list_received_notes(
    const std::string& recipient_id
) {
    (void)recipient_id;
    return {};
}

std::optional<notes::Note> ShareManager::get_received_note(
    const common::NoteId& note_id,
    const std::string& recipient_id
) {
    (void)note_id;
    (void)recipient_id;
    return std::nullopt;
}

} // namespace sharing
