#include "auth/password.h"

#include <argon2.h>

#include <iostream>
#include <stdexcept>
#include <string>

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

const std::string kPepper = "test-pepper-0123456789abcdef0123456789abcdef";
const std::string kPassword = "correct horse battery staple";

void test_hash_format_and_round_trip() {
    const std::string hash = auth::hash_password(kPassword, kPepper);

    require(
        hash.rfind("$argon2id$v=19$m=65536,t=3,p=1$", 0) == 0,
        "Hash is not an Argon2id string with the expected parameters"
    );
    require(
        hash.find(kPassword) == std::string::npos &&
            hash.find(kPepper) == std::string::npos,
        "Hash contains the password or the pepper in clear"
    );
    require(
        auth::verify_password(kPassword, hash, kPepper),
        "Correct password was rejected"
    );
}

void test_wrong_inputs_are_rejected() {
    const std::string hash = auth::hash_password(kPassword, kPepper);

    require(
        !auth::verify_password("wrong password", hash, kPepper),
        "Wrong password was accepted"
    );
    require(
        !auth::verify_password(kPassword + "x", hash, kPepper),
        "Password with an extra character was accepted"
    );
    require(
        !auth::verify_password("", hash, kPepper),
        "Empty password was accepted"
    );
    require(
        !auth::verify_password(kPassword, hash, kPepper + "x"),
        "Wrong pepper was accepted"
    );

    std::string tampered = hash;
    tampered.back() = tampered.back() == 'A' ? 'B' : 'A';
    require(
        !auth::verify_password(kPassword, tampered, kPepper),
        "Tampered hash was accepted"
    );
}

void test_salt_is_random() {
    const std::string first = auth::hash_password(kPassword, kPepper);
    const std::string second = auth::hash_password(kPassword, kPepper);

    require(first != second, "Two hashes of the same password are identical");
    require(
        auth::verify_password(kPassword, first, kPepper) &&
            auth::verify_password(kPassword, second, kPepper),
        "A hash with a random salt failed to verify"
    );
}

void test_binary_and_unicode_passwords() {
    const std::string first("pass\0A", 6);
    const std::string second("pass\0B", 6);
    const std::string first_hash = auth::hash_password(first, kPepper);

    require(
        auth::verify_password(first, first_hash, kPepper),
        "Password with an embedded NUL byte failed to verify"
    );
    require(
        !auth::verify_password(second, first_hash, kPepper),
        "Passwords that differ only after a NUL byte were treated as equal"
    );

    const std::string unicode = "m\xE1\xBA\xADt kh\xE1\xBA\xA9u b\xC3\xAD m\xE1\xBA\xADt";
    require(
        auth::verify_password(
            unicode,
            auth::hash_password(unicode, kPepper),
            kPepper
        ),
        "UTF-8 password failed to verify"
    );
}

void test_malformed_hash_is_rejected() {
    require(
        !auth::verify_password(kPassword, "", kPepper),
        "Empty hash was accepted"
    );
    require(
        !auth::verify_password(kPassword, "not a hash", kPepper),
        "Garbage hash was accepted"
    );
    require(
        !auth::verify_password(kPassword, "$argon2id$v=19$m=65536", kPepper),
        "Truncated hash was accepted"
    );

    // Hash Argon2i đúng định dạng nhưng sai loại phải bị từ chối.
    char argon2i_hash[256] = {};
    const std::string salt = "0123456789abcdef";
    require(
        argon2i_hash_encoded(
            2, 1 << 12, 1,
            kPassword.data(), kPassword.size(),
            salt.data(), salt.size(),
            32, argon2i_hash, sizeof(argon2i_hash)
        ) == ARGON2_OK,
        "Could not create the Argon2i test hash"
    );
    require(
        !auth::verify_password(kPassword, argon2i_hash, kPepper),
        "Argon2i hash was accepted"
    );
}

void test_empty_pepper_is_an_error() {
    require_throws<std::invalid_argument>(
        [] { auth::hash_password(kPassword, ""); },
        "hash_password accepted an empty pepper"
    );
    require_throws<std::invalid_argument>(
        [] { auth::verify_password(kPassword, "$argon2id$", ""); },
        "verify_password accepted an empty pepper"
    );
}

} // namespace

int main() {
    try {
        test_hash_format_and_round_trip();
        test_wrong_inputs_are_rejected();
        test_salt_is_random();
        test_binary_and_unicode_passwords();
        test_malformed_hash_is_rejected();
        test_empty_pepper_is_an_error();
        std::cout << "All password tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Password test failure: " << error.what() << '\n';
        return 1;
    }
}