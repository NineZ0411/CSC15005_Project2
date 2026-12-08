#include "client/client.h"

#include <stdexcept>

namespace client {

Client::Client(const std::string& server_url)
    : server_url_(server_url) {
}

void Client::initialize_dh_identity(
    const std::filesystem::path& private_key_path,
    const std::string& key_passphrase
) {
    // TODO:
    // 1. Check whether the private key file exists.
    // 2. Load the existing key if available.
    // 3. Otherwise generate a new DH key pair.
    // 4. Save the private key using encrypted PKCS#8.
    throw std::logic_error(
        "Client::initialize_dh_identity() is not implemented yet"
    );
}

common::Bytes Client::get_dh_public_key() const {
    // TODO: Check initialization and return the public key.
    throw std::logic_error(
        "Client::get_dh_public_key() is not implemented yet"
    );
}

bool Client::publish_dh_public_key() {
    // TODO: Publish the authenticated user's DH public key via HTTP.
    throw std::logic_error(
        "Client::publish_dh_public_key() is not implemented yet"
    );
}

std::optional<common::Bytes> Client::get_user_dh_public_key(
    const common::UserId&
) {
    // TODO: Retrieve and validate the recipient's DH public key via HTTP.
    throw std::logic_error(
        "Client::get_user_dh_public_key() is not implemented yet"
    );
}

bool Client::register_user(
    const std::string&,
    const std::string&
) {
    throw std::logic_error(
        "Client::register_user() is not implemented yet"
    );
}

bool Client::login(
    const std::string&,
    const std::string&
) {
    throw std::logic_error(
        "Client::login() is not implemented yet"
    );
}

bool Client::upload_note(
    const common::NoteId&,
    const std::string&,
    const std::string&,
    const common::Bytes&
) {
    // TODO: Implement note upload via HTTP.
    throw std::logic_error(
        "Client::upload_note() is not implemented yet"
    );
}

std::optional<common::Bytes> Client::download_note(
    const common::NoteId&
) {
    throw std::logic_error(
        "Client::download_note() is not implemented yet"
    );
}

bool Client::delete_note(
    const common::NoteId&
) {
    throw std::logic_error(
        "Client::delete_note() is not implemented yet"
    );
}

std::vector<common::NoteId> Client::list_notes() {
    throw std::logic_error(
        "Client::list_notes() is not implemented yet"
    );
}

std::optional<std::string> Client::create_share(
    const common::NoteId&,
    const sharing::ShareOptions&
) {
    throw std::logic_error(
        "Client::create_share() is not implemented yet"
    );
}

bool Client::revoke_share(
    const common::ShareId&
) {
    throw std::logic_error(
        "Client::revoke_share() is not implemented yet"
    );
}

std::optional<sharing::SharedNote> Client::access_shared_note(
    const std::string&
) {
    // TODO: Parse share URL, retrieve share metadata,
    // key envelope and encrypted note from the server.
    // Keep URL fragment secret on the client.
    // Decryption will be handled by the local crypto workflow.
    throw std::logic_error(
        "Client::access_shared_note() is not implemented yet"
    );
}
} // namespace client