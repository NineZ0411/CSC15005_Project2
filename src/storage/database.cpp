
#include "storage/database.h"

#include <stdexcept>
#include <utility>

namespace storage {

Database::Database(const std::string& database_path)
    : database_path_(database_path) {
}

Database::~Database() {
    close();
}

Database::Database(Database&& other) noexcept
    : database_path_(std::move(other.database_path_)),
      db_(other.db_) {
    other.db_ = nullptr;
}

Database& Database::operator=(Database&& other) noexcept {
    if (this != &other) {
        close();

        database_path_ = std::move(other.database_path_);
        db_ = other.db_;

        other.db_ = nullptr;
    }

    return *this;
}

bool Database::open() {
    // TODO: Implement SQLite database connection.
    throw std::logic_error("Database::open() is not implemented yet");
}

void Database::close() {
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool Database::execute(
    const std::string&,
    const std::vector<SqlValue>&
) {
    // TODO: Implement parameterized SQL execution.
    throw std::logic_error(
        "Database::execute() is not implemented yet"
    );
}

std::vector<SqlRow> Database::query(
    const std::string&,
    const std::vector<SqlValue>&
) {
    // TODO: Implement parameterized SQL query.
    throw std::logic_error(
        "Database::query() is not implemented yet"
    );
}

std::int64_t Database::last_insert_row_id() const {
    // TODO: Implement last inserted row ID retrieval.
    throw std::logic_error(
        "Database::last_insert_row_id() is not implemented yet"
    );
}

int Database::changes() const {
    // TODO: Implement affected rows retrieval.
    throw std::logic_error(
        "Database::changes() is not implemented yet"
    );
}

std::string Database::last_error() const {
    // TODO: Implement SQLite error retrieval.
    throw std::logic_error(
        "Database::last_error() is not implemented yet"
    );
}

bool Database::is_open() const {
    return db_ != nullptr;
}

} // namespace storage
