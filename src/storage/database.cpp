
#include "storage/database.h"

#include <memory>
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
      db_(other.db_),
      mutex_(std::move(other.mutex_)) {
    other.db_ = nullptr;
    other.mutex_ = std::make_unique<std::recursive_mutex>();
}

Database& Database::operator=(Database&& other) noexcept {
    if (this != &other) {
        close();

        database_path_ = std::move(other.database_path_);
        db_ = other.db_;
        std::swap(mutex_, other.mutex_);

        other.db_ = nullptr;
    }

    return *this;
}

bool Database::open() {
    if (db_ != nullptr) {
        return true;
    }

    // FULLMUTEX: cpp-httplib xử lý request trên nhiều luồng.
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                      SQLITE_OPEN_FULLMUTEX;

    if (sqlite3_open_v2(database_path_.c_str(), &db_, flags, nullptr)
            != SQLITE_OK) {
        close();
        return false;
    }

    sqlite3_busy_timeout(db_, 5000);

    if (!execute("PRAGMA foreign_keys = ON;")) {
        close();
        return false;
    }

    return true;
}

void Database::close() {
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

namespace {

using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

// Gắn tham số vào câu lệnh. SQLite đánh số tham số từ 1.
int bind_value(sqlite3_stmt* stmt, int index, const SqlValue& value) {
    if (const auto* i = std::get_if<std::int64_t>(&value)) {
        return sqlite3_bind_int64(stmt, index, *i);
    }
    if (const auto* d = std::get_if<double>(&value)) {
        return sqlite3_bind_double(stmt, index, *d);
    }
    if (const auto* text = std::get_if<std::string>(&value)) {
        return sqlite3_bind_text(stmt, index, text->data(),
            static_cast<int>(text->size()), SQLITE_TRANSIENT);
    }
    if (const auto* blob = std::get_if<common::Bytes>(&value)) {
        if (blob->empty()) {
            return sqlite3_bind_zeroblob(stmt, index, 0);
        }
        return sqlite3_bind_blob(stmt, index, blob->data(),
            static_cast<int>(blob->size()), SQLITE_TRANSIENT);
    }
    return sqlite3_bind_null(stmt, index);
}

// Trả về con trỏ rỗng nếu SQL sai hoặc số tham số không khớp.
Statement prepare(sqlite3* db, const std::string& sql,
                  const std::vector<SqlValue>& parameters) {
    sqlite3_stmt* raw = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, nullptr);
    Statement stmt(raw, &sqlite3_finalize);

    if (rc != SQLITE_OK || raw == nullptr ||
        sqlite3_bind_parameter_count(raw) !=
            static_cast<int>(parameters.size())) {
        return Statement(nullptr, &sqlite3_finalize);
    }

    for (std::size_t i = 0; i < parameters.size(); ++i) {
        if (bind_value(raw, static_cast<int>(i) + 1, parameters[i])
                != SQLITE_OK) {
            return Statement(nullptr, &sqlite3_finalize);
        }
    }

    return stmt;
}

SqlValue read_column(sqlite3_stmt* stmt, int column) {
    switch (sqlite3_column_type(stmt, column)) {
        case SQLITE_INTEGER:
            return static_cast<std::int64_t>(
                sqlite3_column_int64(stmt, column));
        case SQLITE_FLOAT:
            return sqlite3_column_double(stmt, column);
        case SQLITE_TEXT: {
            const auto* text = reinterpret_cast<const char*>(
                sqlite3_column_text(stmt, column));
            return std::string(text, sqlite3_column_bytes(stmt, column));
        }
        case SQLITE_BLOB: {
            const auto* data = static_cast<const std::uint8_t*>(
                sqlite3_column_blob(stmt, column));
            return common::Bytes(
                data, data + sqlite3_column_bytes(stmt, column));
        }
        default:
            return std::monostate{};
    }
}

} // namespace

int Database::execute_update(
    const std::string& sql,
    const std::vector<SqlValue>& parameters
) {
    const std::lock_guard<std::recursive_mutex> lock(*mutex_);

    if (db_ == nullptr) {
        return -1;
    }

    // Mỗi lần gọi chỉ chạy MỘT câu lệnh SQL.
    const Statement stmt = prepare(db_, sql, parameters);
    if (!stmt) {
        return -1;
    }

    int rc = SQLITE_ROW;
    while (rc == SQLITE_ROW) {
        rc = sqlite3_step(stmt.get());
    }

    return rc == SQLITE_DONE ? sqlite3_changes(db_) : -1;
}

bool Database::execute(
    const std::string& sql,
    const std::vector<SqlValue>& parameters
) {
    return execute_update(sql, parameters) >= 0;
}

std::vector<SqlRow> Database::query(
    const std::string& sql,
    const std::vector<SqlValue>& parameters
) {
    const std::lock_guard<std::recursive_mutex> lock(*mutex_);

    if (db_ == nullptr) {
        throw std::runtime_error("Database is not open");
    }

    const Statement stmt = prepare(db_, sql, parameters);
    if (!stmt) {
        throw std::runtime_error("Invalid query: " + last_error());
    }

    std::vector<SqlRow> rows;
    int rc;

    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        SqlRow row;
        const int columns = sqlite3_column_count(stmt.get());
        for (int i = 0; i < columns; ++i) {
            row.push_back(read_column(stmt.get(), i));
        }
        rows.push_back(std::move(row));
    }

    if (rc != SQLITE_DONE) {
        throw std::runtime_error("Query failed: " + last_error());
    }

    return rows;
}

std::int64_t Database::last_insert_row_id() const {
    const std::lock_guard<std::recursive_mutex> lock(*mutex_);
    return db_ ? sqlite3_last_insert_rowid(db_) : 0;
}

int Database::changes() const {
    const std::lock_guard<std::recursive_mutex> lock(*mutex_);
    return db_ ? sqlite3_changes(db_) : 0;
}

std::string Database::last_error() const {
    const std::lock_guard<std::recursive_mutex> lock(*mutex_);
    return db_ ? sqlite3_errmsg(db_) : "Database is not open";
}

bool Database::is_open() const {
    return db_ != nullptr;
}

} // namespace storage
