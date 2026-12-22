
#pragma once

#include "common/types.h"
#include <sqlite3.h>

#include <cstdint>
#include <memory>
#include <mutex>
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

    // Thực thi SQL có tham số và trả về số dòng bị ảnh hưởng (-1 nếu lỗi).
    // Dùng cho các cập nhật cần biết kết quả một cách nguyên tử,
    // ví dụ tăng số lượt truy cập có điều kiện.
    int execute_update(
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

    // Khóa dùng chung cho kết nối này. Mọi execute/query đều tự khóa,
    // còn storage::Transaction giữ khóa suốt giao dịch để các request
    // chạy song song không chen câu lệnh vào giao dịch của nhau.
    std::recursive_mutex& mutex() const { return *mutex_; }

private:
    std::string database_path_;
    sqlite3* db_ = nullptr;
    std::unique_ptr<std::recursive_mutex> mutex_ =
        std::make_unique<std::recursive_mutex>();
};

} // namespace storage
