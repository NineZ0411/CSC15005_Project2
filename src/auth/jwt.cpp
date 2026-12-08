
#include "auth/jwt.h"

#include <stdexcept>

namespace auth {

std::string Jwt::generate(
    const common::UserId&,
    const std::string&,
    std::chrono::seconds
) {
    // TODO: Implement JWT generation.
    throw std::logic_error("Jwt::generate() is not implemented yet");
}

std::optional<JwtPayload> Jwt::verify(
    const std::string&,
    const std::string&
) {
    // TODO: Implement JWT verification.
    throw std::logic_error("Jwt::verify() is not implemented yet");
}

} // namespace auth
