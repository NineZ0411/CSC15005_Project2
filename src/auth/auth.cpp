#include "auth/auth.h"

#include "auth/jwt.h"
#include "auth/password.h"
#include "storage/database.h"
#include "storage/transaction.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <variant>

namespace auth {
namespace {

constexpr std::chrono::seconds kTokenLifetime{3600};

constexpr std::size_t kMinUsernameLength = 3;
constexpr std::size_t kMaxUsernameLength = 64;
constexpr std::size_t kMinPasswordLength = 8;
constexpr std::size_t kMaxPasswordLength = 256;
constexpr std::size_t kMaxPublicKeyBytes = 4096;

constexpr char kFfdhe2048Group[] = "ffdhe2048";
constexpr char kInvalidCredentials[] = "invalid username or password";

bool is_username_character(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
           c == '@';
}

bool is_valid_username(const std::string& username) {
    return username.size() >= kMinUsernameLength &&
           username.size() <= kMaxUsernameLength &&
           std::all_of(username.begin(), username.end(), is_username_character);
}

common::UserId to_user_id(std::string username) {
    for (char& c : username) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return username;
}

AuthResult failure(const std::string& message) {
    AuthResult result;
    result.message = message;
    return result;
}

AuthResult success(
    const common::UserId& user_id,
    const std::string& display_name,
    const std::string& token
) {
    AuthResult result;
    result.success = true;
    result.user_id = user_id;
    result.display_name = display_name;
    result.token = token;
    return result;
}

std::int64_t unix_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch()
           ).count();
}

const std::string& dummy_hash(const std::string& pepper) {
    static const std::string hash =
        hash_password("password used for unknown accounts", pepper);
    return hash;
}

using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

bool check_dh_public_key(const common::Bytes& der) {
    if (der.empty() || der.size() > kMaxPublicKeyBytes) {
        return false;
    }

    const unsigned char* input = der.data();
    Pkey key(
        d2i_PUBKEY(nullptr, &input, static_cast<long>(der.size())),
        EVP_PKEY_free
    );
    if (!key || input != der.data() + der.size() ||
        EVP_PKEY_is_a(key.get(), "DH") != 1) {
        return false;
    }

    char group[64] = {};
    std::size_t group_length = 0;
    if (EVP_PKEY_get_utf8_string_param(
            key.get(), OSSL_PKEY_PARAM_GROUP_NAME,
            group, sizeof(group), &group_length
        ) != 1 ||
        std::string(group, group_length) != kFfdhe2048Group) {
        return false;
    }

    PkeyContext context(
        EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
        EVP_PKEY_CTX_free
    );
    return context && EVP_PKEY_public_check(context.get()) == 1;
}

bool is_valid_dh_public_key(const common::Bytes& der) {
    const bool valid = check_dh_public_key(der);
    ERR_clear_error();
    return valid;
}

} 

Auth::Auth(
    storage::Database& database,
    const std::string& jwt_secret,
    const std::string& password_pepper
)
    : database_(database),
      jwt_secret_(jwt_secret),
      password_pepper_(password_pepper) {
    if (jwt_secret_.empty() || password_pepper_.empty()) {
        throw std::invalid_argument(
            "JWT secret and password pepper must not be empty"
        );
    }

    dummy_hash(password_pepper_);
}

bool Auth::initialize() {
    if (!database_.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id TEXT NOT NULL PRIMARY KEY, "
            "username TEXT NOT NULL UNIQUE COLLATE NOCASE, "
            "password_hash TEXT NOT NULL, "
            "dh_public_key BLOB, "
            "created_at INTEGER NOT NULL)"
        )) {
        return false;
    }

    // Kiểm tra display_name đã tồn tại chưa.
    const auto columns = database_.query("PRAGMA table_info(users)");

    bool has_display_name = false;

    for (const auto& column : columns) {
        if (column.size() > 1) {
            const auto* name = std::get_if<std::string>(&column[1]);

            if (name && *name == "display_name") {
                has_display_name = true;
                break;
            }
        }
    }

    // Migration cho database cũ.
    if (!has_display_name) {
        if (!database_.execute(
                "ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''"
            )) {
            return false;
        }
    }

    // Tài khoản cũ chưa có tên hiển thị:
    // dùng username hiện có làm giá trị mặc định.
    return database_.execute(
        "UPDATE users SET display_name = username "
        "WHERE display_name = ''"
    );
}

AuthResult Auth::register_user(
    const std::string& username,
    const std::string& password
) {
    if (!is_valid_username(username)) {
        return failure("invalid username");
    }
    if (password.size() < kMinPasswordLength ||
        password.size() > kMaxPasswordLength) {
        return failure("invalid password");
    }

    const common::UserId user_id = to_user_id(username);

    const std::string password_hash = hash_password(password, password_pepper_);

    storage::Transaction transaction(database_);
    if (!transaction.active()) {
        throw std::runtime_error("Could not start a database transaction");
    }

    if (!database_.query(
            "SELECT 1 FROM users WHERE username = ?", {user_id}
        ).empty()) {
        return failure("username already taken");
    }

    if (!database_.execute(
            "INSERT INTO users "
            "(id, username, display_name, password_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            {user_id, user_id, username, password_hash, unix_now()}
        ) ||
        !transaction.commit()) {
        throw std::runtime_error(
            "Could not store the new user: " + database_.last_error()
        );
    }

        return success(
        user_id, username,
        Jwt::generate(user_id, jwt_secret_, kTokenLifetime)
    );
}

AuthResult Auth::login(
    const std::string& username,
    const std::string& password
) {
    if (!is_valid_username(username) || password.size() > kMaxPasswordLength) {
        return failure(kInvalidCredentials);
    }

    const auto rows = database_.query(
        "SELECT id, password_hash, display_name "
        "FROM users WHERE username = ?",
        {to_user_id(username)}
    );
    const bool found = !rows.empty();

    const std::string& stored_hash =
        found ? std::get<std::string>(rows[0][1]) : dummy_hash(password_pepper_);
    const bool password_matches =
        verify_password(password, stored_hash, password_pepper_);

    if (!found || !password_matches) {
        return failure(kInvalidCredentials);
    }

    const common::UserId user_id = std::get<std::string>(rows[0][0]);
    const std::string display_name =
        std::get<std::string>(rows[0][2]);

    return success(
        user_id, display_name,
        Jwt::generate(user_id, jwt_secret_, kTokenLifetime)
    );
}

std::optional<common::UserId> Auth::authenticate(
    const std::string& token
) const {
    const auto payload = Jwt::verify(token, jwt_secret_);
    if (!payload) {
        return std::nullopt;
    }
    return payload->user_id;
}

bool Auth::set_dh_public_key(
    const common::UserId& user_id,
    const common::Bytes& public_key
) {
    if (!is_valid_dh_public_key(public_key)) {
        return false;
    }

    const int updated = database_.execute_update(
        "UPDATE users SET dh_public_key = ? WHERE id = ?",
        {public_key, user_id}
    );
    if (updated < 0) {
        throw std::runtime_error(
            "Could not store the DH public key: " + database_.last_error()
        );
    }
    return updated == 1;
}

std::optional<common::Bytes> Auth::get_dh_public_key(
    const common::UserId& user_id
) const {
    const auto rows = database_.query(
        "SELECT dh_public_key FROM users WHERE id = ?", {user_id}
    );
    if (rows.empty()) {
        return std::nullopt;
    }

    if (const auto* key = std::get_if<common::Bytes>(&rows[0][0])) {
        return *key;
    }
    return std::nullopt;
}

}