#include "server/routes.h"

#include "auth/auth.h"
#include "notes/note_manager.h"
#include "server/base64.h"
#include "sharing/share_manager.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace server {

namespace {

using json = nlohmann::json;
using Clock = std::chrono::system_clock;

// ---------------------------------------------------------------- giới hạn
constexpr std::size_t kMinUsername = 3;
constexpr std::size_t kMaxUsername = 64;
constexpr std::size_t kMinPassword = 8;
constexpr std::size_t kMaxPassword = 256;
constexpr std::size_t kMaxFilename = 255;
constexpr std::size_t kMaxContentType = 127;
constexpr std::size_t kMaxTokenLength = 4096;
constexpr std::size_t kMaxPublicKeyBytes = 4096;
constexpr std::size_t kMaxEnvelopeFieldBytes = 4096;
constexpr std::size_t kMaxAccessCount = 1000000;
constexpr auto kMaxShareLifetime = std::chrono::hours(24 * 30);

// Id trong URL chỉ gồm các ký tự an toàn (chặn ký tự đặc biệt từ sớm).
constexpr const char* kNotePattern = R"(/api/notes/([A-Za-z0-9_-]{1,128}))";
constexpr const char* kNoteSharesPattern =
    R"(/api/notes/([A-Za-z0-9_-]{1,128})/shares)";
constexpr const char* kSharePattern = R"(/api/shares/([A-Za-z0-9_-]{1,128}))";
constexpr const char* kUserKeyPattern =
    R"(/api/users/([A-Za-z0-9._@-]{1,128})/dh-key)";

// ------------------------------------------------------------ trả lời JSON
void send_json(httplib::Response& res, int status, const json& body) {
    res.status = status;
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, const std::string& message) {
    send_json(res, status, json{{"error", message}});
}

void send_no_content(httplib::Response& res) {
    res.status = 204;
    res.set_header("Cache-Control", "no-store");
}

void send_unauthorized(httplib::Response& res) {
    res.set_header("WWW-Authenticate", "Bearer");
    send_error(res, 401, "authentication required");
}

// Bọc handler: mọi ngoại lệ (lỗi database, lỗi lưu trữ...) thành 500 chung,
// không để lộ chi tiết nội bộ ra ngoài.
using Handler = std::function<void(const httplib::Request&, httplib::Response&)>;

Handler guarded(Handler handler) {
    return [handler = std::move(handler)](
               const httplib::Request& req, httplib::Response& res) {
        try {
            handler(req, res);
        } catch (...) {
            send_error(res, 500, "internal server error");
        }
    };
}

// ------------------------------------------------------------------ đầu vào
std::optional<json> parse_object(
    const httplib::Request& req, httplib::Response& res
) {
    json body = json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()) {
        send_error(res, 400, "request body must be a JSON object");
        return std::nullopt;
    }
    return body;
}

std::optional<std::string> string_field(const json& object, const char* key) {
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string()) {
        return std::nullopt;
    }
    return it->get<std::string>();
}

enum class Field { Missing, Invalid, Ok };

Field bytes_field(
    const json& object, const char* key, std::size_t max_size,
    common::Bytes& out
) {
    const auto it = object.find(key);
    if (it == object.end() || it->is_null()) {
        return Field::Missing;
    }
    if (!it->is_string()) {
        return Field::Invalid;
    }
    auto decoded = base64_decode(it->get<std::string>());
    if (!decoded || decoded->size() > max_size) {
        return Field::Invalid;
    }
    out = std::move(*decoded);
    return Field::Ok;
}

bool valid_username(const std::string& name) {
    if (name.size() < kMinUsername || name.size() > kMaxUsername) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '@';
    });
}

std::int64_t to_unix(Clock::time_point tp) {
    return std::chrono::duration_cast<std::chrono::seconds>(
               tp.time_since_epoch()).count();
}

Clock::time_point from_unix(std::int64_t seconds) {
    return Clock::time_point(std::chrono::seconds(seconds));
}

// ----------------------------------------------------------------- xác thực
std::optional<std::string> bearer_token(const httplib::Request& req) {
    const std::string header = req.get_header_value("Authorization");
    const std::string prefix = "Bearer ";
    if (header.size() <= prefix.size() || header.size() > kMaxTokenLength ||
        header.compare(0, prefix.size(), prefix) != 0) {
        return std::nullopt;
    }
    return header.substr(prefix.size());
}

// API bắt buộc đăng nhập: trả về user_id hoặc gửi 401.
std::optional<common::UserId> require_user(
    const httplib::Request& req, httplib::Response& res, auth::Auth& auth
) {
    const auto token = bearer_token(req);
    if (token) {
        auto user = auth.authenticate(*token);
        if (user) {
            return user;
        }
    }
    send_unauthorized(res);
    return std::nullopt;
}

// ----------------------------------------------------------------- chuyển đổi
json note_to_json(const notes::Note& note) {
    return json{
        {"id", note.id},
        {"filename", note.filename},
        {"content_type", note.content_type},
        {"created_at", to_unix(note.created_at)},
        {"updated_at", to_unix(note.updated_at)},
    };
}

const char* key_mode_name(sharing::ShareKeyMode mode) {
    return mode == sharing::ShareKeyMode::DiffieHellman
        ? "diffie_hellman" : "link_secret";
}

json envelope_to_json(const sharing::ShareKeyEnvelope& e) {
    return json{
        {"ephemeral_public_key", base64_encode(e.ephemeral_public_key)},
        {"salt", base64_encode(e.salt)},
        {"wrapped_note_key", base64_encode(e.wrapped_note_key)},
        {"nonce", base64_encode(common::Bytes(e.nonce.begin(), e.nonce.end()))},
        {"tag", base64_encode(common::Bytes(e.tag.begin(), e.tag.end()))},
    };
}

json share_to_json(const sharing::Share& share) {
    json out{
        {"id", share.id},
        {"note_id", share.note_id},
        {"expires_at", to_unix(share.expires_at)},
        {"max_access_count", share.max_access_count},
        {"access_count", share.access_count},
        {"requires_authentication", share.requires_authentication},
        {"revoked", share.revoked},
        {"key_mode", key_mode_name(share.key_mode)},
    };
    if (!share.recipient_id.empty()) {
        out["recipient_id"] = share.recipient_id;
    }
    if (share.key_mode == sharing::ShareKeyMode::DiffieHellman) {
        out["key_envelope"] = envelope_to_json(share.key_envelope);
    }
    return out;
}

// Đọc key_envelope từ JSON. Trả về false nếu dữ liệu sai định dạng.
bool parse_envelope(
    const json& body, bool required, sharing::ShareKeyEnvelope& out
) {
    const auto it = body.find("key_envelope");
    if (it == body.end() || it->is_null()) {
        return !required;
    }
    if (!it->is_object()) {
        return false;
    }

    common::Bytes nonce;
    common::Bytes tag;

    const Field fields[] = {
        bytes_field(*it, "ephemeral_public_key", kMaxEnvelopeFieldBytes,
                    out.ephemeral_public_key),
        bytes_field(*it, "salt", kMaxEnvelopeFieldBytes, out.salt),
        bytes_field(*it, "wrapped_note_key", kMaxEnvelopeFieldBytes,
                    out.wrapped_note_key),
        bytes_field(*it, "nonce", out.nonce.size(), nonce),
        bytes_field(*it, "tag", out.tag.size(), tag),
    };

    for (const Field f : fields) {
        if (f == Field::Invalid || (required && f == Field::Missing)) {
            return false;
        }
    }

    if (required && (out.salt.empty() || out.wrapped_note_key.empty() ||
                     out.ephemeral_public_key.empty())) {
        return false;
    }
    if (!nonce.empty()) {
        if (nonce.size() != out.nonce.size()) return false;
        std::copy(nonce.begin(), nonce.end(), out.nonce.begin());
    } else if (required) {
        return false;
    }
    if (!tag.empty()) {
        if (tag.size() != out.tag.size()) return false;
        std::copy(tag.begin(), tag.end(), out.tag.begin());
    } else if (required) {
        return false;
    }
    return true;
}

// ------------------------------------------------------------------ Auth
void handle_register(
    const httplib::Request& req, httplib::Response& res, auth::Auth& auth
) {
    const auto body = parse_object(req, res);
    if (!body) return;

    const auto username = string_field(*body, "username");
    const auto password = string_field(*body, "password");

    if (!username || !valid_username(*username)) {
        send_error(res, 400,
                   "username must be 3-64 characters: letters, digits, . _ - @");
        return;
    }
    if (!password || password->size() < kMinPassword ||
        password->size() > kMaxPassword) {
        send_error(res, 400, "password must be 8-256 characters");
        return;
    }

    const auto result = auth.register_user(*username, *password);
    if (!result.success) {
        send_error(res, 409, "registration failed (username may be taken)");
        return;
    }

    send_json(res, 201, json{
        {"user_id", result.user_id},
        {"display_name", result.display_name},
        {"token", result.token},
    });
}

void handle_login(
    const httplib::Request& req, httplib::Response& res, auth::Auth& auth
) {
    const auto body = parse_object(req, res);
    if (!body) return;

    const auto username = string_field(*body, "username");
    const auto password = string_field(*body, "password");
    if (!username || !password || username->size() > kMaxUsername ||
        password->size() > kMaxPassword) {
        send_error(res, 400, "username and password are required");
        return;
    }

    const auto result = auth.login(*username, *password);
    if (!result.success) {
        // Một thông báo chung, không tiết lộ tài khoản có tồn tại hay không.
        send_error(res, 401, "invalid username or password");
        return;
    }

    send_json(res, 200, json{
        {"user_id", result.user_id},
        {"display_name", result.display_name},
        {"token", result.token},
    });
}

void handle_put_dh_key(
    const httplib::Request& req, httplib::Response& res, auth::Auth& auth
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const auto body = parse_object(req, res);
    if (!body) return;

    common::Bytes key;
    if (bytes_field(*body, "public_key", kMaxPublicKeyBytes, key) != Field::Ok ||
        key.empty()) {
        send_error(res, 400, "public_key must be non-empty base64");
        return;
    }

    // user_id luôn lấy từ JWT, không bao giờ từ nội dung request.
    if (!auth.set_dh_public_key(*user, key)) {
        send_error(res, 400, "invalid public key");
        return;
    }
    send_no_content(res);
}

void handle_get_dh_key(
    const httplib::Request& req, httplib::Response& res, auth::Auth& auth
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    std::string target = req.matches[1];
    if (target == "me") {
        target = *user;
    }

    const auto key = auth.get_dh_public_key(target);
    if (!key) {
        send_error(res, 404, "public key not found");
        return;
    }
    send_json(res, 200, json{
        {"user_id", target},
        {"public_key", base64_encode(*key)},
    });
}

// ------------------------------------------------------------------ Notes
void handle_upload_note(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, notes::NoteManager& notes
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const auto body = parse_object(req, res);
    if (!body) return;

    const auto filename = string_field(*body, "filename");
    if (!filename || filename->empty() || filename->size() > kMaxFilename) {
        send_error(res, 400, "filename must be 1-255 characters");
        return;
    }

    const std::string content_type =
        string_field(*body, "content_type").value_or("application/octet-stream");
    if (content_type.empty() || content_type.size() > kMaxContentType) {
        send_error(res, 400, "invalid content_type");
        return;
    }

    common::Bytes data;
    if (bytes_field(*body, "encrypted_data", SIZE_MAX, data) != Field::Ok ||
        data.empty()) {
        send_error(res, 400, "encrypted_data must be non-empty base64");
        return;
    }

    // ID do server sinh (NoteManager), không dùng ID do client gửi.
    const auto note = notes.create_note(*user, *filename, content_type, data);
    send_json(res, 201, note_to_json(note));
}

void handle_list_notes(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, notes::NoteManager& notes
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    json items = json::array();
    for (const auto& note : notes.list_notes(*user)) {
        items.push_back(note_to_json(note));
    }
    send_json(res, 200, json{{"notes", items}});
}

void handle_get_note(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, notes::NoteManager& notes
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    // Không phải chủ sở hữu cũng trả 404, không cho biết ghi chú có tồn tại.
    const auto note = notes.get_note(req.matches[1], *user);
    if (!note) {
        send_error(res, 404, "note not found");
        return;
    }

    json out = note_to_json(*note);
    out["encrypted_data"] = base64_encode(note->encrypted_data);
    send_json(res, 200, out);
}

void handle_delete_note(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, notes::NoteManager& notes
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    if (!notes.delete_note(req.matches[1], *user)) {
        send_error(res, 404, "note not found");
        return;
    }
    send_no_content(res);
}

// ---------------------------------------------------------------- Sharing
void handle_create_share(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const common::NoteId note_id = req.matches[1];

    const auto body = parse_object(req, res);
    if (!body) return;

    sharing::ShareOptions options;

    // Thời điểm hết hạn bắt buộc, nằm trong tương lai và không quá xa.
    const auto expires = body->find("expires_at");
    if (expires == body->end() || !expires->is_number_integer()) {
        send_error(res, 400, "expires_at (unix seconds) is required");
        return;
    }
    const auto now = Clock::now();
    options.expires_at = from_unix(expires->get<std::int64_t>());
    if (options.expires_at <= now ||
        options.expires_at > now + kMaxShareLifetime) {
        send_error(res, 400, "expires_at must be within the next 30 days");
        return;
    }

    if (const auto it = body->find("max_access_count"); it != body->end()) {
        if (!it->is_number_integer() || it->get<std::int64_t>() < 0 ||
            it->get<std::int64_t>() > static_cast<std::int64_t>(kMaxAccessCount)) {
            send_error(res, 400, "max_access_count must be 0-1000000");
            return;
        }
        options.max_access_count = it->get<std::size_t>();
    }

    if (const auto it = body->find("requires_authentication"); it != body->end()) {
        if (!it->is_boolean()) {
            send_error(res, 400, "requires_authentication must be a boolean");
            return;
        }
        options.requires_authentication = it->get<bool>();
    }

    const std::string mode =
        string_field(*body, "key_mode").value_or("link_secret");
    if (mode == "diffie_hellman") {
        options.key_mode = sharing::ShareKeyMode::DiffieHellman;
    } else if (mode == "link_secret") {
        options.key_mode = sharing::ShareKeyMode::LinkSecret;
    } else {
        send_error(res, 400, "key_mode must be link_secret or diffie_hellman");
        return;
    }

    options.recipient_id = string_field(*body, "recipient_id").value_or("");
    if (options.recipient_id.size() > 128) {
        send_error(res, 400, "recipient_id too long");
        return;
    }
    if (!options.recipient_id.empty()) {
        // Link dành riêng cho một tài khoản thì người đó phải đăng nhập.
        options.requires_authentication = true;
    }

    const bool dh = options.key_mode == sharing::ShareKeyMode::DiffieHellman;

    if (bytes_field(*body, "recipient_public_key", kMaxPublicKeyBytes,
                    options.recipient_public_key) == Field::Invalid) {
        send_error(res, 400, "invalid recipient_public_key");
        return;
    }
    if (dh && (options.recipient_id.empty() ||
               options.recipient_public_key.empty())) {
        send_error(res, 400,
                   "diffie_hellman needs recipient_id and recipient_public_key");
        return;
    }
    if (!parse_envelope(*body, dh, options.key_envelope)) {
        send_error(res, 400, "invalid key_envelope");
        return;
    }

    // ShareManager kiểm tra quyền sở hữu ghi chú; owner luôn lấy từ JWT.
    const auto share = shares.create_share(note_id, *user, options);
    if (!share) {
        send_error(res, 404, "note not found or share options rejected");
        return;
    }
    send_json(res, 201, share_to_json(*share));
}

void handle_list_shares(
    const httplib::Request& req,
    httplib::Response& res,
    auth::Auth& auth,
    sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const auto owned_shares = shares.list_shares(*user);

    json result = json::array();

    for (const auto& share : owned_shares) {
        result.push_back(share_to_json(share));
    }

    send_json(res, 200, result);
}


void handle_access_share(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, sharing::ShareManager& shares
) {
    // Đăng nhập là tùy chọn: không có header thì coi là người ẩn danh,
    // có header mà sai thì từ chối ngay.
    std::optional<common::UserId> requester;
    if (req.has_header("Authorization")) {
        const auto token = bearer_token(req);
        if (token) {
            requester = auth.authenticate(*token);
        }
        if (!requester) {
            send_unauthorized(res);
            return;
        }
    }

    const common::ShareId share_id = req.matches[1];

    // Bước kiểm tra này chỉ để chọn mã lỗi phù hợp. Việc ghi nhận lượt truy cập
    // và kiểm tra giới hạn thật sự do access_share() làm một cách nguyên tử.
    const auto share = shares.get_share(share_id);
    if (!share) {
        send_error(res, 404, "share not found");
        return;
    }
    if (share->revoked) {
        send_error(res, 410, "share has been revoked");
        return;
    }
    if (share->expires_at <= Clock::now()) {
        send_error(res, 410, "share has expired");
        return;
    }
    if (share->max_access_count > 0 &&
        share->access_count >= share->max_access_count) {
        send_error(res, 410, "access limit reached");
        return;
    }
    if ((share->requires_authentication || !share->recipient_id.empty()) &&
        !requester) {
        send_unauthorized(res);
        return;
    }
    if (!share->recipient_id.empty() && requester != share->recipient_id) {
        send_error(res, 403, "this share is not addressed to you");
        return;
    }

    const auto shared = shares.access_share(share_id, requester);
    if (!shared) {
        send_error(res, 403, "access denied");
        return;
    }

    json out;
    out["share"] = share_to_json(shared->share);
    out["filename"] = shared->filename;
    out["content_type"] = shared->content_type;
    out["encrypted_data"] = base64_encode(shared->encrypted_data);
    send_json(res, 200, out);
}

void handle_revoke_share(
    const httplib::Request& req, httplib::Response& res,
    auth::Auth& auth, sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    if (!shares.revoke_share(req.matches[1], *user)) {
        send_error(res, 404, "share not found");
        return;
    }
    send_no_content(res);
}

void handle_record_received(
    const httplib::Request& req,
    httplib::Response& res,
    auth::Auth& auth,
    sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const common::ShareId share_id = req.matches[1];

    if (!shares.record_received(share_id, *user)) {
        send_error(res, 404, "share not found or unavailable");
        return;
    }

    send_no_content(res);
}

void handle_count_received_notes(
    const httplib::Request& req,
    httplib::Response& res,
    auth::Auth& auth,
    sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const int count = shares.count_received_notes(*user);

    send_json(res, 200, json{
        {"count", count}
    });
}

void handle_list_received_notes(
    const httplib::Request& req,
    httplib::Response& res,
    auth::Auth& auth,
    sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    json items = json::array();

    const auto received_notes = shares.list_received_notes(*user);

    for (const auto& note : received_notes) {
        items.push_back({
            {"id", note.note_id},
            {"filename", note.filename},
            {"content_type", note.content_type},
            {"first_received_at", note.first_received_at}
        });
    }

    send_json(res, 200, json{
        {"notes", items}
    });
}

void handle_get_received_note(
    const httplib::Request& req,
    httplib::Response& res,
    auth::Auth& auth,
    sharing::ShareManager& shares
) {
    const auto user = require_user(req, res, auth);
    if (!user) return;

    const common::NoteId note_id = req.matches[1];

    const auto note = shares.get_received_note(note_id, *user);

    if (!note) {
        send_error(res, 404, "received note not found");
        return;
    }

    json out = note_to_json(*note);
    out["encrypted_data"] = base64_encode(note->encrypted_data);

    send_json(res, 200, out);
}

} // namespace

// ======================================================================
// Đăng ký route
// ======================================================================

void register_auth_routes(
    httplib::Server& server,
    auth::Auth& auth_service
) {
    auth::Auth* auth = &auth_service;

    server.Post("/api/register", guarded(
        [auth](const httplib::Request& req, httplib::Response& res) {
            handle_register(req, res, *auth);
        }));

    server.Post("/api/login", guarded(
        [auth](const httplib::Request& req, httplib::Response& res) {
            handle_login(req, res, *auth);
        }));

    server.Put("/api/users/me/dh-key", guarded(
        [auth](const httplib::Request& req, httplib::Response& res) {
            handle_put_dh_key(req, res, *auth);
        }));

    server.Get(kUserKeyPattern, guarded(
        [auth](const httplib::Request& req, httplib::Response& res) {
            handle_get_dh_key(req, res, *auth);
        }));
}

void register_note_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    notes::NoteManager& note_manager
) {
    auth::Auth* auth = &auth_service;
    notes::NoteManager* notes = &note_manager;

    server.Post("/api/notes", guarded(
        [auth, notes](const httplib::Request& req, httplib::Response& res) {
            handle_upload_note(req, res, *auth, *notes);
        }));

    server.Get("/api/notes", guarded(
        [auth, notes](const httplib::Request& req, httplib::Response& res) {
            handle_list_notes(req, res, *auth, *notes);
        }));

    server.Get(kNotePattern, guarded(
        [auth, notes](const httplib::Request& req, httplib::Response& res) {
            handle_get_note(req, res, *auth, *notes);
        }));

    server.Delete(kNotePattern, guarded(
        [auth, notes](const httplib::Request& req, httplib::Response& res) {
            handle_delete_note(req, res, *auth, *notes);
        }));
}

void register_sharing_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    sharing::ShareManager& share_manager
) {
    auth::Auth* auth = &auth_service;
    sharing::ShareManager* shares = &share_manager;

    server.Post(kNoteSharesPattern, guarded(
        [auth, shares](const httplib::Request& req, httplib::Response& res) {
            handle_create_share(req, res, *auth, *shares);
        }));

    server.Get("/api/shares", guarded(
        [auth, shares](const httplib::Request& req, httplib::Response& res) {
            handle_list_shares(req, res, *auth, *shares);
        }));

    server.Get(kSharePattern, guarded(
        [auth, shares](const httplib::Request& req, httplib::Response& res) {
            handle_access_share(req, res, *auth, *shares);
        }));

    server.Delete(kSharePattern, guarded(
        [auth, shares](const httplib::Request& req, httplib::Response& res) {
            handle_revoke_share(req, res, *auth, *shares);
        }));

    server.Post(R"(/api/shares/([^/]+)/received)", guarded(
        [auth, shares](const httplib::Request& req,
                       httplib::Response& res) {
            handle_record_received(req, res, *auth, *shares);
        }));

    server.Get("/api/received-notes", guarded(
        [auth, shares](const httplib::Request& req,
                       httplib::Response& res) {
            handle_count_received_notes(req, res, *auth, *shares);
        }));

    server.Get("/api/received-notes/list", guarded(
        [auth, shares](const httplib::Request& req,
                    httplib::Response& res) {
            handle_list_received_notes(req, res, *auth, *shares);
        }));

    server.Get(
        R"(/api/received-notes/([A-Za-z0-9_-]{1,128}))",
        guarded(
            [auth, shares](const httplib::Request& req,
                        httplib::Response& res) {
                handle_get_received_note(req, res, *auth, *shares);
            }
        )
    );
    }

} // namespace server
