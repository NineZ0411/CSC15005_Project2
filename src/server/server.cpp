#include "server/server.h"
#include "server/routes.h"

namespace server {

Server::Server(
    auth::Auth& auth_service,
    notes::NoteManager& note_manager,
    sharing::ShareManager& share_manager
)
    : auth_service_(auth_service),
      note_manager_(note_manager),
      share_manager_(share_manager) {
}

void Server::setup_routes() {
    register_auth_routes(
        server_,
        auth_service_
    );

    register_note_routes(
        server_,
        auth_service_,
        note_manager_
    );

    register_sharing_routes(
        server_,
        auth_service_,
        share_manager_
    );
}

bool Server::start(
    const std::string& host,
    int port
) {
    return server_.listen(host, port);
}

void Server::stop() {
    server_.stop();
}

} // namespace server