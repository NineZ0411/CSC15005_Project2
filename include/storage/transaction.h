#pragma once

#include "storage/database.h"

#include <mutex>

namespace storage {

// Giao dịch RAII: BEGIN IMMEDIATE khi tạo, tự ROLLBACK nếu hủy mà chưa commit().
//
//   storage::Transaction tx(db);
//   if (!tx.active()) { /* không bắt đầu được */ }
//   db.execute(...);
//   tx.commit();
//
// Giao dịch giữ khóa của Database suốt thời gian sống, nên các luồng khác
// (request HTTP chạy song song) phải chờ chứ không chen câu lệnh vào giữa.
// Không lồng được giao dịch trong cùng một luồng.
class Transaction {
public:
    explicit Transaction(Database& database)
        : database_(database),
          lock_(database.mutex()),
          active_(database.execute("BEGIN IMMEDIATE")) {
    }

    ~Transaction() {
        if (active_) {
            database_.execute("ROLLBACK");
        }
    }

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    // Giao dịch có bắt đầu thành công và chưa kết thúc hay không.
    bool active() const { return active_; }

    bool commit() {
        if (!active_) {
            return false;
        }
        active_ = false;
        if (database_.execute("COMMIT")) {
            return true;
        }
        database_.execute("ROLLBACK");
        return false;
    }

    void rollback() {
        if (active_) {
            active_ = false;
            database_.execute("ROLLBACK");
        }
    }

private:
    Database& database_;
    std::unique_lock<std::recursive_mutex> lock_;
    bool active_;
};

} // namespace storage
