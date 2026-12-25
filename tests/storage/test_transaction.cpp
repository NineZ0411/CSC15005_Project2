#include "storage/database.h"
#include "storage/transaction.h"

#include <iostream>
#include <thread>
#include <vector>

#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL: " #x "\n"; return 1; } } while (0)

static std::int64_t value(storage::Database& db) {
    return std::get<std::int64_t>(db.query("SELECT v FROM counter")[0][0]);
}

int main() {
    storage::Database db(":memory:");
    CHECK(db.open());
    CHECK(db.execute("CREATE TABLE counter(v INTEGER)"));
    CHECK(db.execute("INSERT INTO counter VALUES(0)"));

    // commit giu lai thay doi
    {
        storage::Transaction tx(db);
        CHECK(tx.active());
        CHECK(db.execute("UPDATE counter SET v = 5"));
        CHECK(tx.commit());
        CHECK(!tx.active());
    }
    CHECK(value(db) == 5);

    // huy giua chung thi tu rollback
    {
        storage::Transaction tx(db);
        CHECK(db.execute("UPDATE counter SET v = 99"));
    }
    CHECK(value(db) == 5);

    // rollback tuong minh
    {
        storage::Transaction tx(db);
        CHECK(db.execute("UPDATE counter SET v = 77"));
        tx.rollback();
        CHECK(!tx.commit());
    }
    CHECK(value(db) == 5);

    // execute_update tra ve so dong bi anh huong, -1 khi loi
    CHECK(db.execute_update("UPDATE counter SET v = v + 1") == 1);
    CHECK(db.execute_update("UPDATE counter SET v = v WHERE v = -1") == 0);
    CHECK(db.execute_update("NOT SQL") == -1);

    // Nhieu luong cung doc-roi-ghi: giao dich phai tuan tu hoa chung
    CHECK(db.execute("UPDATE counter SET v = 0"));
    constexpr int kThreads = 8;
    constexpr int kIncrements = 200;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&db] {
            for (int i = 0; i < kIncrements; ++i) {
                storage::Transaction tx(db);
                const auto current = value(db);
                db.execute("UPDATE counter SET v = ?", {current + 1});
                tx.commit();
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    CHECK(value(db) == kThreads * kIncrements);

    std::cout << "PASS\n";
}
