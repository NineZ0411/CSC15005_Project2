
#include "auth/auth.h"

#include <stdexcept>

namespace auth {

Auth::Auth(
    storage::Database& database,
    const std::string& jwt_secret,
    const std::string& password_pepper
)
    : database_(database),
      jwt_secret_(jwt_secret),
      password_pepper_(password_pepper) {
}

bool Auth::initialize() {
    // TODO: Initialize users table in SQLite.
    throw std::logic_error(
        "Auth::initialize() is not implemented yet"
    );
}

bool Auth::set_dh_public_key(
    const common::UserId&,
    const common::Bytes&
) {
    // TODO: Validate and store the user's DH public key in SQLite.
    // The user_id must come from the authenticated session.
    throw std::logic_error(
        "Auth::set_dh_public_key() is not implemented yet"
    );
}

std::optional<common::Bytes> Auth::get_dh_public_key(
    const common::UserId&
) const {
    // TODO: Retrieve the user's verified DH public key from SQLite.
    throw std::logic_error(
        "Auth::get_dh_public_key() is not implemented yet"
    );
}

AuthResult Auth::register_user(
    const std::string&,
    const std::string&
) {
    // TODO: Implement user registration.
    throw std::logic_error("Auth::register_user() is not implemented yet");
}

AuthResult Auth::login(
    const std::string&,
    const std::string&
) {
    // TODO: Implement user login.
    throw std::logic_error("Auth::login() is not implemented yet");
}

std::optional<common::UserId> Auth::authenticate(
    const std::string&
) const {
    // TODO: Implement access token authentication.
    throw std::logic_error("Auth::authenticate() is not implemented yet");
}

} // namespace auth
