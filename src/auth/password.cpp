
#include "auth/password.h"

#include <stdexcept>

namespace auth {

std::string hash_password(
    const std::string&,
    const std::string&
) {
    // TODO: Implement password hashing using Argon2id and pepper.
    throw std::logic_error(
        "hash_password() is not implemented yet"
    );
}

bool verify_password(
    const std::string&,
    const std::string&,
    const std::string&
) {
    // TODO: Implement password verification using Argon2id and pepper.
    throw std::logic_error(
        "verify_password() is not implemented yet"
    );
}

} // namespace auth
