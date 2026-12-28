
#include "auth/auth.h"
#include "crypto/dh.h"
#include "notes/note_manager.h"
#include "sharing/access_control.h"
#include "sharing/share_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

const std::string kJwtSecret =
    "sharing-test-jwt-secret-0123456789abcdef";

const std::string kPepper =
    "sharing-test-pepper-0123456789abcdef";

const std::string kPassword = "correct-horse-battery";

struct Fixture {
    storage::Database database;
    std::filesystem::path storage_dir;
    storage::FileStorage file_storage;
    auth::Auth auth_service;
    notes::NoteManager note_manager;
    sharing::AccessControl access_control;
    sharing::ShareManager share_manager;

    common::NoteId note_id;

    Fixture()
        : database(":memory:"),
          storage_dir(
              std::filesystem::temp_directory_path() /
              "project02_sharing_tests"
          ),
          file_storage(storage_dir),
          auth_service(database, kJwtSecret, kPepper),
          note_manager(database, file_storage),
          access_control(database),
          share_manager(
              database,
              note_manager,
              access_control,
              auth_service
          ) {

        std::filesystem::remove_all(storage_dir);

        require(database.open(), "Could not open database");

        require(auth_service.initialize(),
                "Auth initialization failed");

        require(note_manager.initialize(),
                "NoteManager initialization failed");

        require(share_manager.initialize(),
                "ShareManager initialization failed");

        require(
            auth_service.register_user("alice", kPassword).success,
            "Could not register alice"
        );

        require(
            auth_service.register_user("bob", kPassword).success,
            "Could not register bob"
        );

        const common::Bytes encrypted_data{10, 20, 30, 40, 255};

        const notes::Note note = note_manager.create_note(
            "alice",
            "secret.txt",
            "text/plain",
            encrypted_data
        );

        note_id = note.id;
    }

    ~Fixture() {
        std::filesystem::remove_all(storage_dir);
    }

    sharing::ShareOptions default_options() const {
        sharing::ShareOptions options;
        options.expires_at =
            std::chrono::system_clock::now() +
            std::chrono::hours(1);

        return options;
    }
};

void test_create_and_get_share() {
    Fixture f;

    const auto options = f.default_options();

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create share");
    require(!created->id.empty(), "Share ID is empty");
    require(created->note_id == f.note_id, "Wrong note ID");
    require(created->owner_id == "alice", "Wrong share owner");
    require(created->access_count == 0, "Initial access count is not zero");
    require(!created->revoked, "New share is already revoked");
    require(
        created->key_mode == sharing::ShareKeyMode::LinkSecret,
        "Default key mode should be LinkSecret"
    );

    const auto loaded = f.share_manager.get_share(created->id);

    require(loaded.has_value(), "Could not load created share");
    require(loaded->id == created->id, "Loaded share ID mismatch");
    require(loaded->note_id == f.note_id, "Loaded note ID mismatch");
    require(loaded->owner_id == "alice", "Loaded owner mismatch");
    require(loaded->max_access_count == 0,
            "Default access limit should be unlimited");
}

void test_anonymous_share_access() {
    Fixture f;

    auto options = f.default_options();
    options.max_access_count = 2;

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create anonymous share");

    const auto first = f.share_manager.access_share(
        created->id, std::nullopt
    );

    require(first.has_value(), "First anonymous access failed");
    require(first->filename == "secret.txt", "Wrong shared filename");
    require(first->content_type == "text/plain",
            "Wrong shared content type");

    const common::Bytes expected_data{10, 20, 30, 40, 255};

    require(first->encrypted_data == expected_data,
            "Shared encrypted data mismatch");
    require(first->share.access_count == 1,
            "First access count was not incremented");

    const auto second = f.share_manager.access_share(
        created->id, std::nullopt
    );

    require(second.has_value(), "Second anonymous access failed");
    require(second->share.access_count == 2,
            "Second access count was not incremented");

    require(
        !f.share_manager.access_share(created->id, std::nullopt).has_value(),
        "Share allowed access beyond its limit"
    );

    const auto loaded = f.share_manager.get_share(created->id);

    require(loaded.has_value(), "Could not reload share");
    require(loaded->access_count == 2,
            "Persisted access count is incorrect");
}

void test_authentication_required() {
    Fixture f;

    auto options = f.default_options();
    options.requires_authentication = true;

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create authenticated share");

    require(
        !f.share_manager.access_share(created->id, std::nullopt).has_value(),
        "Anonymous user accessed an authenticated share"
    );

    const auto result = f.share_manager.access_share(
        created->id,
        std::optional<common::UserId>("bob")
    );

    require(result.has_value(),
            "Authenticated user could not access the share");
}

void test_recipient_restriction() {
    Fixture f;

    auto options = f.default_options();
    options.requires_authentication = true;
    options.recipient_id = "bob";

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create recipient share");

    require(
        !f.share_manager.access_share(
            created->id,
            std::optional<common::UserId>("alice")
        ).has_value(),
        "Wrong recipient accessed the share"
    );

    const auto result = f.share_manager.access_share(
        created->id,
        std::optional<common::UserId>("bob")
    );

    require(result.has_value(), "Intended recipient could not access share");
}

void test_expired_share() {
    Fixture f;

    const auto options = f.default_options();

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create share");

    const auto expired_at =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count() - 1;

    require(
        f.database.execute(
            "UPDATE shares SET expires_at = ? WHERE id = ?",
            {
                static_cast<std::int64_t>(expired_at),
                created->id
            }
        ),
        "Could not update share expiry"
    );

    require(
        !f.share_manager.access_share(created->id, std::nullopt).has_value(),
        "Expired share was accessible"
    );

    const auto invalid_options = [&] {
        auto value = f.default_options();
        value.expires_at = std::chrono::system_clock::now() -
                           std::chrono::seconds(1);
        return value;
    }();

    require(
        !f.share_manager.create_share(
            f.note_id, "alice", invalid_options
        ).has_value(),
        "Creation accepted an already expired share"
    );
}

void test_revoke_share() {
    Fixture f;

    const auto options = f.default_options();

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create share");

    require(
        !f.share_manager.revoke_share(created->id, "bob"),
        "Another user revoked Alice's share"
    );

    require(
        f.share_manager.access_share(created->id, std::nullopt).has_value(),
        "Share became inaccessible after unauthorized revocation"
    );

    require(
        f.share_manager.revoke_share(created->id, "alice"),
        "Owner could not revoke share"
    );

    const auto loaded = f.share_manager.get_share(created->id);

    require(loaded.has_value(), "Could not load revoked share");
    require(loaded->revoked, "Revoked status was not persisted");

    require(
        !f.share_manager.access_share(created->id, std::nullopt).has_value(),
        "Revoked share was still accessible"
    );

    require(
        !f.share_manager.revoke_share(created->id, "alice"),
        "Already revoked share was revoked again"
    );
}

void test_invalid_share_creation() {
    Fixture f;

    auto options = f.default_options();

    require(
        !f.share_manager.create_share(
            f.note_id, "bob", options
        ).has_value(),
        "User created a share for another user's note"
    );

    options.max_access_count = 1000001;

    require(
        !f.share_manager.create_share(
            f.note_id, "alice", options
        ).has_value(),
        "Share accepted an excessive access limit"
    );

    options = f.default_options();
    options.expires_at =
        std::chrono::system_clock::now() +
        std::chrono::hours(24 * 31);

    require(
        !f.share_manager.create_share(
            f.note_id, "alice", options
        ).has_value(),
        "Share accepted an expiry beyond 30 days"
    );

    options = f.default_options();
    options.recipient_id = "bob";

    require(
        !f.share_manager.create_share(
            f.note_id, "alice", options
        ).has_value(),
        "Recipient share was created without authentication"
    );
}

void test_diffie_hellman_share() {
    Fixture f;

    crypto::DiffieHellman dh;
    dh.generate_key_pair();

    const common::Bytes recipient_public_key = dh.get_public_key();

    require(
        f.auth_service.set_dh_public_key("bob", recipient_public_key),
        "Could not register Bob's DH public key"
    );

    auto options = f.default_options();
    options.key_mode = sharing::ShareKeyMode::DiffieHellman;
    options.requires_authentication = true;
    options.recipient_id = "bob";
    options.recipient_public_key = recipient_public_key;

    options.key_envelope.ephemeral_public_key = {1, 2, 3};
    options.key_envelope.salt = {4, 5, 6, 7};
    options.key_envelope.wrapped_note_key = {8, 9, 10};

    const auto created = f.share_manager.create_share(
        f.note_id, "alice", options
    );

    require(created.has_value(), "Could not create DH share");
    require(
        created->key_mode == sharing::ShareKeyMode::DiffieHellman,
        "Wrong DH key mode"
    );

    const auto loaded = f.share_manager.get_share(created->id);

    require(loaded.has_value(), "Could not load DH share");
    require(
        loaded->key_envelope.ephemeral_public_key ==
            options.key_envelope.ephemeral_public_key,
        "Ephemeral public key mismatch"
    );
    require(
        loaded->key_envelope.salt == options.key_envelope.salt,
        "Envelope salt mismatch"
    );
    require(
        loaded->key_envelope.wrapped_note_key ==
            options.key_envelope.wrapped_note_key,
        "Wrapped note key mismatch"
    );

    options.recipient_public_key = {1, 2, 3, 4};

    require(
        !f.share_manager.create_share(
            f.note_id, "alice", options
        ).has_value(),
        "DH share accepted an unregistered public key"
    );
}

} // namespace

int main() {
    try {
        test_create_and_get_share();
        test_anonymous_share_access();
        test_authentication_required();
        test_recipient_restriction();
        test_expired_share();
        test_revoke_share();
        test_invalid_share_creation();
        test_diffie_hellman_share();

        std::cout << "All Sharing tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Sharing test failure: "
                  << error.what() << '\n';
        return 1;
    }
}
