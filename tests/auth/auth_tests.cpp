#include "auth/auth.h"
#include "auth/jwt.h"
#include "crypto/dh.h"
#include "storage/database.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <variant>
#include <vector>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void require_throws(Function&& function, const std::string& message) {
    try {
        function();
    } catch (const Exception&) {
        return;
    } catch (...) {
    }
    throw std::runtime_error(message);
}

const std::string kSecret = "auth-test-jwt-secret-0123456789abcdef";
const std::string kPepper = "auth-test-pepper-0123456789abcdef01234";
const std::string kPassword = "correct horse battery staple";

// Mỗi test dùng một Database trong bộ nhớ và một Auth riêng.
struct Fixture {
    storage::Database database;
    auth::Auth auth;

    Fixture() : database(":memory:"), auth(database, kSecret, kPepper) {
        require(database.open(), "Could not open the in-memory database");
        require(auth.initialize(), "Auth::initialize failed");
    }
};

std::int64_t count_users(storage::Database& database) {
    return std::get<std::int64_t>(
        database.query("SELECT COUNT(*) FROM users").at(0).at(0)
    );
}

// ----------------------------------------------------- tạo khóa DH để thử

using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

common::Bytes to_der(const Pkey& key) {
    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(key.get(), &der);
    require(length > 0, "i2d_PUBKEY failed");
    common::Bytes bytes(der, der + length);
    OPENSSL_free(der);
    return bytes;
}

// Khóa công khai hợp lệ do module crypto của thành viên 1 sinh ra.
common::Bytes valid_dh_key() {
    crypto::DiffieHellman dh;
    dh.generate_key_pair();
    return dh.get_public_key();
}

common::Bytes dh_key_in_group(const char* group) {
    PkeyContext context(
        EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr),
        EVP_PKEY_CTX_free
    );
    EVP_PKEY* raw = nullptr;
    require(
        context && EVP_PKEY_keygen_init(context.get()) > 0 &&
            EVP_PKEY_CTX_set_group_name(context.get(), group) > 0 &&
            EVP_PKEY_keygen(context.get(), &raw) > 0,
        "Could not generate a DH key"
    );
    return to_der(Pkey(raw, EVP_PKEY_free));
}

common::Bytes x25519_key() {
    Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    require(key != nullptr, "Could not generate an X25519 key");
    return to_der(key);
}

// Khóa ffdhe2048 có giá trị công khai y = 1: đúng định dạng nhưng suy biến.
common::Bytes dh_key_with_public_value_one() {
    BIGNUM* one = BN_new();
    BN_set_word(one, 1);
    OSSL_PARAM_BLD* builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(
        builder, OSSL_PKEY_PARAM_GROUP_NAME, "ffdhe2048", 0
    );
    OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PUB_KEY, one);
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(builder);

    PkeyContext context(
        EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr),
        EVP_PKEY_CTX_free
    );
    EVP_PKEY* raw = nullptr;
    const bool ok = context && EVP_PKEY_fromdata_init(context.get()) > 0 &&
                    EVP_PKEY_fromdata(
                        context.get(), &raw, EVP_PKEY_PUBLIC_KEY, params
                    ) > 0;

    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_free(one);
    require(ok, "Could not build the degenerate DH key");
    return to_der(Pkey(raw, EVP_PKEY_free));
}

// ------------------------------------------------------------------ test

void test_constructor_rejects_empty_secrets() {
    storage::Database database(":memory:");
    require_throws<std::invalid_argument>(
        [&] { auth::Auth auth(database, "", kPepper); },
        "Auth accepted an empty JWT secret"
    );
    require_throws<std::invalid_argument>(
        [&] { auth::Auth auth(database, kSecret, ""); },
        "Auth accepted an empty pepper"
    );
}

void test_initialize_is_repeatable() {
    Fixture f;
    require(f.auth.initialize(), "Second initialize() failed");
    require(f.auth.register_user("alice", kPassword).success,
            "Register failed after a repeated initialize()");
}

void test_register_success() {
    Fixture f;
    const auto result = f.auth.register_user("alice", kPassword);

    require(result.success, "Registration failed: " + result.message);
    require(result.user_id == "alice", "Wrong user id after registration");
    require(!result.token.empty(), "Registration returned no token");
    require(
        f.auth.authenticate(result.token) == std::optional<common::UserId>("alice"),
        "Registration token does not authenticate the new user"
    );

    const auto payload = auth::Jwt::verify(result.token, kSecret);
    require(payload.has_value(), "Registration token is not a valid JWT");
    require(
        payload->expires_at - payload->issued_at == std::chrono::hours(1),
        "Token lifetime is not 1 hour"
    );

    const auto rows =
        f.database.query("SELECT password_hash FROM users WHERE id = ?",
                         {std::string("alice")});
    require(rows.size() == 1, "User row was not stored");
    const std::string& stored = std::get<std::string>(rows[0][0]);
    require(stored.rfind("$argon2id$", 0) == 0, "Stored hash is not Argon2id");
    require(stored.find(kPassword) == std::string::npos,
            "Password is stored in clear");
}

void test_username_is_case_insensitive() {
    Fixture f;
    const auto first = f.auth.register_user("Alice.Smith@Example", kPassword);
    require(first.success, "Registration with capital letters failed");
    require(first.user_id == "alice.smith@example",
            "user_id is not the lowercase username");

    require(!f.auth.register_user("ALICE.SMITH@EXAMPLE", kPassword).success,
            "Same username in another case was accepted");
    require(count_users(f.database) == 1, "Duplicate user row was created");

    const auto login = f.auth.login("aLiCe.sMiTh@eXaMpLe", kPassword);
    require(login.success && login.user_id == "alice.smith@example",
            "Login is not case-insensitive");
}

void test_duplicate_username() {
    Fixture f;
    require(f.auth.register_user("alice", kPassword).success, "First register failed");

    const auto second = f.auth.register_user("alice", "another password 1");
    require(!second.success, "Duplicate username was accepted");
    require(second.token.empty() && second.user_id.empty(),
            "Failed registration returned a token or user id");
    require(count_users(f.database) == 1, "Duplicate user row was created");
    require(!f.auth.login("alice", "another password 1").success,
            "Duplicate registration replaced the original password");
    require(f.auth.login("alice", kPassword).success,
            "Original password stopped working");
}

void test_invalid_registration_input() {
    Fixture f;
    const std::string bad_usernames[] = {
        "", "ab", std::string(65, 'a'), "has space", "slash/name", "semi;colon",
        "quote'name", "alice'; DROP TABLE users;--", "tab\tname",
        std::string("nul\0name", 8), "m\xE1\xBA\xADt-kh\xE1\xBA\xA9u",
    };
    for (const std::string& username : bad_usernames) {
        require(!f.auth.register_user(username, kPassword).success,
                "Invalid username was accepted: " + username);
    }

    require(!f.auth.register_user("alice", "").success, "Empty password accepted");
    require(!f.auth.register_user("alice", "1234567").success,
            "7-character password accepted");
    require(!f.auth.register_user("alice", std::string(257, 'x')).success,
            "257-character password accepted");
    require(f.auth.register_user("alice", "12345678").success,
            "8-character password rejected");
    require(f.auth.register_user("bob", std::string(256, 'x')).success,
            "256-character password rejected");

    // Bảng vẫn còn nguyên và chỉ có 2 tài khoản hợp lệ.
    require(count_users(f.database) == 2, "Invalid input created user rows");
}

void test_login() {
    Fixture f;
    const auto registered = f.auth.register_user("alice", kPassword);
    require(registered.success, "Register failed");

    const auto good = f.auth.login("alice", kPassword);
    require(good.success, "Correct credentials were rejected");
    require(good.user_id == "alice", "Login returned the wrong user id");
    require(f.auth.authenticate(good.token) == std::optional<common::UserId>("alice"),
            "Login token does not authenticate");

    const auto wrong_password = f.auth.login("alice", "wrong password");
    const auto unknown_user = f.auth.login("nobody", kPassword);
    require(!wrong_password.success && wrong_password.token.empty() &&
                wrong_password.user_id.empty(),
            "Wrong password was accepted or returned data");
    require(!unknown_user.success && unknown_user.token.empty() &&
                unknown_user.user_id.empty(),
            "Unknown user was accepted or returned data");
    require(wrong_password.message == unknown_user.message,
            "Error message reveals whether the account exists");

    require(!f.auth.login("", "").success, "Empty credentials accepted");
    require(!f.auth.login("alice", "").success, "Empty password accepted");
    require(!f.auth.login("alice", kPassword + "x").success,
            "Password with an extra character accepted");
    require(!f.auth.login("alice' OR '1'='1", kPassword).success,
            "SQL injection in username succeeded");
    require(!f.auth.login("alice", std::string(1000000, 'x')).success,
            "Oversized password accepted");
}

void test_login_depends_on_pepper() {
    Fixture f;
    require(f.auth.register_user("alice", kPassword).success, "Register failed");

    auth::Auth other(f.database, kSecret, kPepper + "-changed");
    require(!other.login("alice", kPassword).success,
            "Login succeeded with a different pepper");
}

void test_authenticate() {
    Fixture f;
    const auto token = f.auth.register_user("alice", kPassword).token;

    require(f.auth.authenticate(token).has_value(), "Valid token rejected");
    require(!f.auth.authenticate("").has_value(), "Empty token accepted");
    require(!f.auth.authenticate("not.a.token").has_value(), "Garbage token accepted");
    require(!f.auth.authenticate(token + "x").has_value(), "Modified token accepted");

    const std::string expired =
        auth::Jwt::generate("alice", kSecret, std::chrono::seconds(-1));
    require(!f.auth.authenticate(expired).has_value(), "Expired token accepted");

    const std::string foreign =
        auth::Jwt::generate("alice", "another-secret-0123456789abcdef0123", std::chrono::hours(1));
    require(!f.auth.authenticate(foreign).has_value(),
            "Token signed with another secret accepted");

    auth::Auth other(f.database, "another-secret-0123456789abcdef0123", kPepper);
    require(!other.authenticate(token).has_value(),
            "Token accepted by a server with a different secret");
}

void test_dh_key_storage() {
    Fixture f;
    require(f.auth.register_user("alice", kPassword).success, "Register alice failed");
    require(f.auth.register_user("bob", kPassword).success, "Register bob failed");

    require(!f.auth.get_dh_public_key("alice").has_value(),
            "Key returned before any key was registered");

    const common::Bytes alice_key = valid_dh_key();
    const common::Bytes bob_key = valid_dh_key();
    require(alice_key != bob_key, "Test keys are identical");

    require(f.auth.set_dh_public_key("alice", alice_key), "Valid key rejected");
    require(f.auth.set_dh_public_key("bob", bob_key), "Valid key rejected for bob");
    require(f.auth.get_dh_public_key("alice") == std::optional<common::Bytes>(alice_key),
            "Wrong key returned for alice");
    require(f.auth.get_dh_public_key("bob") == std::optional<common::Bytes>(bob_key),
            "Wrong key returned for bob");

    const common::Bytes new_key = valid_dh_key();
    require(f.auth.set_dh_public_key("alice", new_key), "Key update rejected");
    require(f.auth.get_dh_public_key("alice") == std::optional<common::Bytes>(new_key),
            "Key was not replaced");
    require(f.auth.get_dh_public_key("bob") == std::optional<common::Bytes>(bob_key),
            "Updating alice changed bob's key");

    require(!f.auth.set_dh_public_key("nobody", alice_key),
            "Key stored for an unknown user");
    require(!f.auth.get_dh_public_key("nobody").has_value(),
            "Key returned for an unknown user");
    require(!f.auth.set_dh_public_key("' OR 1=1 --", alice_key),
            "SQL injection in user id succeeded");
    require(!f.auth.get_dh_public_key("alice' OR '1'='1").has_value(),
            "SQL injection in key lookup succeeded");
}

void test_invalid_dh_keys_are_rejected() {
    Fixture f;
    require(f.auth.register_user("alice", kPassword).success, "Register failed");

    const common::Bytes good = valid_dh_key();
    require(f.auth.set_dh_public_key("alice", good), "Valid key rejected");

    common::Bytes truncated(good.begin(), good.end() - 1);
    common::Bytes trailing = good;
    trailing.push_back(0);

    const std::vector<std::pair<std::string, common::Bytes>> bad_keys = {
        {"empty", {}},
        {"random bytes", common::Bytes(300, 0xAB)},
        {"truncated key", truncated},
        {"key with trailing byte", trailing},
        {"X25519 key", x25519_key()},
        {"ffdhe3072 key", dh_key_in_group("ffdhe3072")},
        {"public value 1", dh_key_with_public_value_one()},
    };

    for (const auto& [name, key] : bad_keys) {
        require(!f.auth.set_dh_public_key("alice", key),
                "Invalid key accepted: " + name);
    }

    require(f.auth.get_dh_public_key("alice") == std::optional<common::Bytes>(good),
            "A rejected key replaced the stored key");
}

void test_concurrent_registration() {
    Fixture f;
    constexpr int kRounds = 3;
    constexpr int kThreads = 4;
    std::atomic<int> errors{0};

    // Mỗi vòng, nhiều luồng cùng đăng ký một username: đúng một luồng thắng.
    for (int round = 0; round < kRounds; ++round) {
        const std::string username = "racer" + std::to_string(round);
        std::atomic<int> successes{0};

        std::vector<std::thread> threads;
        for (int i = 0; i < kThreads; ++i) {
            threads.emplace_back([&] {
                try {
                    if (f.auth.register_user(username, kPassword).success) {
                        ++successes;
                    }
                } catch (...) {
                    ++errors;
                }
            });
        }
        for (std::thread& thread : threads) {
            thread.join();
        }

        require(successes == 1,
                "Exactly one concurrent registration must succeed");
    }

    require(errors == 0, "A concurrent registration threw an exception");
    require(count_users(f.database) == kRounds,
            "Concurrent registration created duplicates");
}

void test_database_errors_are_not_login_failures() {
    Fixture f;
    require(f.auth.register_user("alice", kPassword).success, "Register failed");
    f.database.close();

    require_throws<std::runtime_error>(
        [&] { f.auth.login("alice", kPassword); },
        "A database failure during login was reported as a bad password"
    );
    require_throws<std::runtime_error>(
        [&] { f.auth.register_user("bob", kPassword); },
        "A database failure during registration was reported as a taken username"
    );
    require_throws<std::runtime_error>(
        [&] { f.auth.set_dh_public_key("alice", valid_dh_key()); },
        "A database failure while storing a key was reported as a bad key"
    );
    require_throws<std::runtime_error>(
        [&] { f.auth.get_dh_public_key("alice"); },
        "A database failure while reading a key was reported as a missing key"
    );
}

} // namespace

int main() {
    try {
        test_constructor_rejects_empty_secrets();
        test_initialize_is_repeatable();
        test_register_success();
        test_username_is_case_insensitive();
        test_duplicate_username();
        test_invalid_registration_input();
        test_login();
        test_login_depends_on_pepper();
        test_authenticate();
        test_dh_key_storage();
        test_invalid_dh_keys_are_rejected();
        test_concurrent_registration();
        test_database_errors_are_not_login_failures();
        std::cout << "All auth tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Auth test failure: " << error.what() << '\n';
        return 1;
    }
}