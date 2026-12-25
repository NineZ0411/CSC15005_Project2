#include "storage/database.h"
#include <iostream>

#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL: " #x "\n"; return 1; } } while (0)

int main() {
    storage::Database db(":memory:");
    CHECK(db.open());
    CHECK(db.execute("CREATE TABLE t(name TEXT UNIQUE, data BLOB)"));

    const std::string evil = "a'); DROP TABLE t;--";
    const common::Bytes data{0, 1, 2, 255};
    CHECK(db.execute("INSERT INTO t VALUES(?, ?)", {evil, data}));
    CHECK(db.changes() == 1);

    const auto rows = db.query("SELECT name, data FROM t WHERE name = ?", {evil});
    CHECK(rows.size() == 1);
    CHECK(std::get<std::string>(rows[0][0]) == evil);
    CHECK(std::get<common::Bytes>(rows[0][1]) == data);

    CHECK(!db.execute("INSERT INTO t VALUES(?, ?)", {evil, data}));  // trung khoa
    CHECK(!db.execute("SELEC 1"));                                   // sai cu phap
    CHECK(!db.execute("INSERT INTO t VALUES(?, ?)", {evil}));        // thieu tham so

    CHECK(db.execute("BEGIN"));
    CHECK(db.execute("DELETE FROM t"));
    CHECK(db.execute("ROLLBACK"));
    CHECK(db.query("SELECT * FROM t").size() == 1);

    std::cout << "PASS\n";
}
