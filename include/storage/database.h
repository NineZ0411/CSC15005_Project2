
#pragma once

#include "common/types.h"
#include <sqlite3.h>

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace storage {

// Các kiểu dữ liệu có thể truyền vào câu lệnh SQL.
using SqlValue = std::variant<
    std::monostate,
    std::int64_t,
    double,
    std::string,
    common::Bytes
>;

// Một dòng kết quả truy vấn SQL.
using SqlRow = std::vector<SqlValue>;

class Database {
public:
    explicit Database(const std::string& database_path);
    ~Database();

    // Không cho phép sao chép kết nối cơ sở dữ liệu
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    // Cho phép di chuyển kết nối
    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;

    // Mở kết nối cơ sở dữ liệu
    bool open();

    // Đóng kết nối
    void close();

    // Thực thi SQL có hỗ trợ tham số.
    bool execute(
        const std::string& sql,
        const std::vector<SqlValue>& parameters = {}
    );

    // Truy vấn dữ liệu từ SQLite.
    std::vector<SqlRow> query(
        const std::string& sql,
        const std::vector<SqlValue>& parameters = {}
    );

    // Lấy ID của bản ghi vừa được thêm.
    std::int64_t last_insert_row_id() const;

    // Lấy số dòng bị ảnh hưởng bởi câu SQL gần nhất.
    int changes() const;

    // Lấy thông báo lỗi SQLite gần nhất.
    std::string last_error() const;

    // Kiểm tra trạng thái kết nối
    bool is_open() const;

private:
    std::string database_path_;
    sqlite3* db_ = nullptr;
};

} // namespace storage
