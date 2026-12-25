#include "storage/file_storage.h"

#include <filesystem>
#include <iostream>

#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL: " #x "\n"; return 1; } } while (0)

int main() {
    const auto dir = std::filesystem::temp_directory_path() / "notes_fs_test";
    std::filesystem::remove_all(dir);

    storage::FileStorage fs(dir);
    const common::Bytes data{0, 1, 2, 255, 0, 42};

    // Luu, doc, kiem tra ton tai
    CHECK(!fs.exists("note-1"));
    CHECK(fs.save("note-1", data));
    CHECK(fs.exists("note-1"));
    CHECK(fs.load("note-1").value() == data);

    // Ghi de noi dung moi
    const common::Bytes data2{9, 9};
    CHECK(fs.save("note-1", data2));
    CHECK(fs.load("note-1").value() == data2);

    // Du lieu rong van hop le
    CHECK(fs.save("empty", {}));
    CHECK(fs.load("empty").value().empty());

    // Doc file khong ton tai
    CHECK(!fs.load("missing").has_value());

    // Chan path traversal va ID khong hop le
    CHECK(!fs.save("../evil", data));
    CHECK(!fs.save("a/b", data));
    CHECK(!fs.save("a\\b", data));
    CHECK(!fs.save("", data));
    CHECK(!fs.load("../note-1").has_value());
    CHECK(!fs.exists("../note-1"));
    CHECK(!std::filesystem::exists(dir.parent_path() / "evil.bin"));

    // Xoa
    CHECK(fs.remove("note-1"));
    CHECK(!fs.exists("note-1"));
    CHECK(!fs.load("note-1").has_value());
    CHECK(!fs.remove("note-1"));  // xoa lan hai that bai

    // Khong de lai file tam
    for (const auto& e : std::filesystem::directory_iterator(dir)) {
        CHECK(e.path().extension() != ".tmp");
    }

    std::filesystem::remove_all(dir);
    std::cout << "PASS\n";
}
