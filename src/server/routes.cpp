#include "server/routes.h"

namespace server {

void register_auth_routes(
    httplib::Server& server,
    auth::Auth& auth_service
) {
    // TODO: Register authentication API routes.
    // TODO: Register DH public key API routes.
}

void register_note_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    notes::NoteManager& note_manager
) {
    // TODO: Implement note management API routes.
}

void register_sharing_routes(
    httplib::Server& server,
    auth::Auth& auth_service,
    sharing::ShareManager& share_manager
) {
    // TODO:
    // 1. Register share creation API.
    // 2. Register shared note access API.
    // 3. Register share revocation API.
    // 4. Validate JWT when required.
    // 5. Handle public links without requiring authentication.
}

} // namespace server