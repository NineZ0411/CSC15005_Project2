
#include "notes/note_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <variant>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct Fixture {
    storage::Database database;
    std::filesystem::path storage_dir;
    storage::FileStorage file_storage;
    notes::NoteManager note_manager;

    Fixture()
        : database(":memory:"),
          storage_dir(
              std::filesystem::temp_directory_path() /
              "project02_note_manager_tests"
          ),
          file_storage(storage_dir),
          note_manager(database, file_storage) {

        std::filesystem::remove_all(storage_dir);

        require(database.open(), "Could not open database");

        require(
            database.execute(
                "CREATE TABLE users ("
                "id TEXT PRIMARY KEY"
                ")"
            ),
            "Could not create users table"
        );

        require(
            database.execute(
                "INSERT INTO users (id) VALUES (?), (?)",
                {std::string("alice"), std::string("bob")}
            ),
            "Could not insert test users"
        );

        require(note_manager.initialize(),
                "NoteManager::initialize failed");
    }

    ~Fixture() {
        std::filesystem::remove_all(storage_dir);
    }
};

void test_create_note() {
    Fixture f;

    const common::Bytes encrypted_data{0, 1, 2, 255, 10, 20};

    const notes::Note note = f.note_manager.create_note(
        "alice",
        "secret.txt",
        "text/plain",
        encrypted_data
    );

    require(!note.id.empty(), "Created note has an empty ID");
    require(note.owner_id == "alice", "Wrong note owner");
    require(note.filename == "secret.txt", "Wrong filename");
    require(note.content_type == "text/plain", "Wrong content type");
    require(note.encrypted_data == encrypted_data,
            "Wrong encrypted data");

    require(note.created_at.time_since_epoch().count() > 0,
            "Invalid creation timestamp");

    require(note.updated_at == note.created_at,
            "Creation and update timestamps should match");

    require(f.file_storage.exists(note.id),
            "Encrypted note file was not saved");
}

void test_get_note_and_ownership() {
    Fixture f;

    const common::Bytes data{1, 2, 3, 4};

    const notes::Note created = f.note_manager.create_note(
        "alice", "note.txt", "text/plain", data
    );

    const auto found = f.note_manager.get_note(created.id, "alice");

    require(found.has_value(), "Could not get existing note");
    require(found->id == created.id, "Wrong note ID");
    require(found->owner_id == "alice", "Wrong owner ID");
    require(found->encrypted_data == data, "Wrong loaded data");

    require(!f.note_manager.get_note(created.id, "bob").has_value(),
            "Another user accessed a private note");

    require(!f.note_manager.get_note("missing-note", "alice").has_value(),
            "Nonexistent note was returned");
}

void test_list_notes() {
    Fixture f;

    const common::Bytes data1{1, 2, 3};
    const common::Bytes data2{4, 5, 6};

    const notes::Note first = f.note_manager.create_note(
        "alice", "first.txt", "text/plain", data1
    );

    const notes::Note second = f.note_manager.create_note(
        "alice", "second.txt", "text/plain", data2
    );

    f.note_manager.create_note(
        "bob", "bob.txt", "text/plain", {7, 8, 9}
    );

    const auto alice_notes = f.note_manager.list_notes("alice");
    const auto bob_notes = f.note_manager.list_notes("bob");

    require(alice_notes.size() == 2,
            "Alice should have exactly two notes");

    require(bob_notes.size() == 1,
            "Bob should have exactly one note");

    for (const auto& note : alice_notes) {
        require(note.owner_id == "alice",
                "Alice's list contains another user's note");
    }

    for (const auto& note : bob_notes) {
        require(note.owner_id == "bob",
                "Bob's list contains another user's note");
    }

    require(
        alice_notes[0].created_at >= alice_notes[1].created_at,
        "Notes are not ordered by creation time"
    );

    require(
        alice_notes[0].id == first.id ||
        alice_notes[0].id == second.id,
        "Unexpected note in Alice's list"
    );
}

void test_delete_note() {
    Fixture f;

    const common::Bytes data{10, 20, 30};

    const notes::Note note = f.note_manager.create_note(
        "alice", "delete.txt", "text/plain", data
    );

    require(f.file_storage.exists(note.id),
            "Note file does not exist before deletion");

    require(!f.note_manager.delete_note(note.id, "bob"),
            "Another user deleted Alice's note");

    require(f.note_manager.get_note(note.id, "alice").has_value(),
            "Note disappeared after unauthorized deletion");

    require(f.note_manager.delete_note(note.id, "alice"),
            "Owner could not delete the note");

    require(!f.note_manager.get_note(note.id, "alice").has_value(),
            "Deleted note still exists in database");

    require(!f.file_storage.exists(note.id),
            "Encrypted file was not removed");

    require(!f.note_manager.delete_note(note.id, "alice"),
            "Deleting the same note twice should fail");
}

void test_empty_list() {
    Fixture f;

    require(f.note_manager.list_notes("alice").empty(),
            "New user should have an empty note list");
}

} // namespace

int main() {
    try {
        test_create_note();
        test_get_note_and_ownership();
        test_list_notes();
        test_delete_note();
        test_empty_list();

        std::cout << "All NoteManager tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "NoteManager test failure: "
                  << error.what() << '\n';
        return 1;
    }
}
