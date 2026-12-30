// Kiem thu tang HTTP: khoi dong/dung server, API Auth/Notes/Sharing,
// request khong hop le, JWT, loi noi bo. Dung ban gia trong fake_services.cpp.

#include "auth/auth.h"
#include "notes/note_manager.h"
#include "server/base64.h"
#include "server/server.h"
#include "sharing/access_control.h"
#include "sharing/share_manager.h"
#include "storage/database.h"
#include "storage/file_storage.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <thread>

using json = nlohmann::json;

static int g_failures = 0;

#define CHECK(x) do { if (!(x)) { \
    std::cerr << "FAIL line " << __LINE__ << ": " #x "\n"; ++g_failures; } } while (0)

struct Reply {
    int status = -1;   // -1: khong ket noi duoc
    json body;
    httplib::Headers headers;
};

class Api {
public:
    explicit Api(int port) : port_(port) {}

    Reply call(const std::string& method, const std::string& path,
               const std::string& body = "", const std::string& token = "",
               const std::string& raw_auth = "") const {
        httplib::Client cli("127.0.0.1", port_);
        httplib::Headers h;
        if (!token.empty()) h.emplace("Authorization", "Bearer " + token);
        if (!raw_auth.empty()) h.emplace("Authorization", raw_auth);

        httplib::Result r(nullptr, httplib::Error::Unknown);
        if (method == "GET") r = cli.Get(path, h);
        else if (method == "POST") r = cli.Post(path, h, body, "application/json");
        else if (method == "PUT") r = cli.Put(path, h, body, "application/json");
        else r = cli.Delete(path, h);

        Reply out;
        if (!r) return out;
        out.status = r->status;
        out.headers = r->headers;
        out.body = json::parse(r->body, nullptr, false);
        return out;
    }

private:
    int port_;
};

static std::string b64(const std::string& s) {
    return server::base64_encode(common::Bytes(s.begin(), s.end()));
}

static std::int64_t now_plus(int seconds) {
    return std::chrono::duration_cast<std::chrono::seconds>(
        (std::chrono::system_clock::now() + std::chrono::seconds(seconds))
            .time_since_epoch()).count();
}

static std::string creds(const std::string& u, const std::string& p) {
    return json{{"username", u}, {"password", p}}.dump();
}

int main() {
    // ---------- base64
    {
        for (const std::string s : {"", "a", "ab", "abc", "abcd"}) {
            common::Bytes in(s.begin(), s.end());
            const auto out = server::base64_decode(server::base64_encode(in));
            CHECK(out && *out == in);
        }
        CHECK(!server::base64_decode("abc"));        // sai do dai
        CHECK(!server::base64_decode("ab!d"));       // ky tu la
        CHECK(!server::base64_decode("=abc"));       // padding sai cho
        CHECK(!server::base64_decode("ab=c"));
    }

    // ---------- dung server
    storage::Database db(":memory:");
    const auto dir = std::filesystem::temp_directory_path() / "notes_api_test";
    storage::FileStorage fs(dir);
    auth::Auth auth_service(db, "secret", "pepper");
    notes::NoteManager note_manager(db, fs);
    sharing::AccessControl access_control(db);
    sharing::ShareManager share_manager(db, note_manager, access_control, auth_service);

    // Khởi tạo schema theo đúng thứ tự như src/main.cpp.
    CHECK(auth_service.initialize());
    CHECK(note_manager.initialize());
    CHECK(share_manager.initialize());

    server::Server srv(auth_service, note_manager, share_manager);
    srv.setup_routes();

    const int port = srv.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    std::thread server_thread([&] { srv.serve(); });
    srv.wait_until_ready();
    CHECK(srv.is_running());

    const Api api(port);

    // ---------- health
    {
        const auto r = api.call("GET", "/health");
        CHECK(r.status == 200 && r.body["status"] == "ok");
        const auto missing = api.call("GET", "/nope");
        CHECK(missing.status == 404 && missing.body.contains("error"));
        const auto wrong_method = api.call("DELETE", "/api/login");
        CHECK(wrong_method.status == 404 || wrong_method.status == 405);
    }

    // ---------- dang ky / dang nhap
    std::string alice_token, bob_token, alice_id, bob_id;
    {
        auto r = api.call("POST", "/api/register", creds("alice", "password-1"));

        std::cerr << "\nREGISTER ALICE DEBUG"
                << "\nHTTP status: " << r.status
                << "\nResponse body: " << r.body.dump(2)
                << "\nToken field exists: " << r.body.contains("token")
                << "\nToken is string: "
                << (r.body.contains("token") && r.body["token"].is_string())
                << "\n";

        CHECK(r.status == 201 && r.body["token"].is_string());

        if (r.body.contains("token") && r.body["token"].is_string()) {
            alice_token = r.body["token"].get<std::string>();
        }
        if (r.body.contains("user_id") && r.body["user_id"].is_string()) {
            alice_id = r.body["user_id"].get<std::string>();
        }

        r = api.call("POST", "/api/register", creds("bob", "password-2"));
        CHECK(r.status == 201);
        bob_token = r.body["token"];
        bob_id = r.body["user_id"];

        CHECK(api.call("POST", "/api/register", creds("alice", "password-1")).status == 409);
        CHECK(api.call("POST", "/api/register", creds("ab", "password-1")).status == 400);
        CHECK(api.call("POST", "/api/register", creds("bad name!", "password-1")).status == 400);
        CHECK(api.call("POST", "/api/register", creds("carol", "short")).status == 400);
        CHECK(api.call("POST", "/api/register", "{not json").status == 400);
        CHECK(api.call("POST", "/api/register", "[1,2]").status == 400);
        CHECK(api.call("POST", "/api/register", "{}").status == 400);
        CHECK(api.call("POST", "/api/register", R"({"username":5,"password":true})").status == 400);

        r = api.call("POST", "/api/login", creds("alice", "password-1"));
        CHECK(r.status == 200 && r.body["token"] == alice_token);

        const auto wrong = api.call("POST", "/api/login", creds("alice", "wrong-pass"));
        const auto unknown = api.call("POST", "/api/login", creds("nobody", "password-1"));
        CHECK(wrong.status == 401 && unknown.status == 401);
        CHECK(wrong.body == unknown.body);   // khong lo tai khoan co ton tai hay khong
        CHECK(api.call("POST", "/api/login", "{}").status == 400);
    }

    {
        const auto local_user = auth_service.authenticate(alice_token);

        std::cerr << "\nJWT LOCAL DEBUG"
                << "\ntoken length: " << alice_token.size()
                << "\nvalid: " << (local_user ? "YES" : "NO")
                << "\nuser matches: "
                << (local_user && *local_user == alice_id ? "YES" : "NO")
                << "\n";
    }
    std::cerr << "\n[CHECKPOINT] JWT tests completed\n";
    // ---------- JWT bat buoc
    {
        const char* protected_paths[][2] = {
            {"GET", "/api/notes"}, {"POST", "/api/notes"},
            {"GET", "/api/notes/abc"}, {"DELETE", "/api/notes/abc"},
            {"POST", "/api/notes/abc/shares"}, {"DELETE", "/api/shares/abc"},
            {"PUT", "/api/users/me/dh-key"}, {"GET", "/api/users/me/dh-key"},
        };
        for (const auto& p : protected_paths) {
            CHECK(api.call(p[0], p[1], "{}").status == 401);                      // khong co token
            CHECK(api.call(p[0], p[1], "{}", "tok-user-9999").status == 401);     // token sai
            CHECK(api.call(p[0], p[1], "{}", "", "Basic abc").status == 401);     // sai scheme
            CHECK(api.call(p[0], p[1], "{}", "", "Bearer ").status == 401);       // rong
        }
        const auto r = api.call("GET", "/api/notes");
        CHECK(r.headers.count("WWW-Authenticate") == 1);
    }
    std::cerr << "\n[CHECKPOINT] Before DH tests\n";
    // ---------- khoa DH
    {
        CHECK(api.call("PUT", "/api/users/me/dh-key",
                       json{{"public_key", b64("alice-public-key")}}.dump(), alice_token).status == 204);
        auto r = api.call("GET", "/api/users/" + alice_id + "/dh-key", "", bob_token);
        CHECK(r.status == 200 && r.body["public_key"] == b64("alice-public-key"));
        CHECK(api.call("GET", "/api/users/me/dh-key", "", alice_token).status == 200);
        CHECK(api.call("GET", "/api/users/" + bob_id + "/dh-key", "", alice_token).status == 404);
        CHECK(api.call("PUT", "/api/users/me/dh-key", "{}", alice_token).status == 400);
        CHECK(api.call("PUT", "/api/users/me/dh-key",
                       json{{"public_key", "###"}}.dump(), alice_token).status == 400);
    }
    std::cerr << "\n[CHECKPOINT] DH tests completed\n";
    std::cerr << "\n[CHECKPOINT] Before note tests\n";
    // ---------- ghi chu
    std::string note_id;
    {
        const auto upload = json{
            {"filename", "secret.txt"}, {"content_type", "text/plain"},
            {"encrypted_data", b64("ciphertext-bytes")}}.dump();

        auto r = api.call("POST", "/api/notes", upload, alice_token);

        if (r.status != 201 || !r.body.contains("id") ||
            !r.body["id"].is_string()) {
            std::cerr << "UPLOAD NOTE DEBUG"
                    << "\nHTTP status: " << r.status
                    << "\nResponse body: " << r.body.dump(2)
                    << "\n";
        }

        CHECK(r.status == 201 && r.body.contains("id") &&
            r.body["id"].is_string());

        if (r.body.contains("id") && r.body["id"].is_string()) {
            note_id = r.body["id"].get<std::string>();
        }
        CHECK(!r.body.contains("encrypted_data"));

        r = api.call("GET", "/api/notes", "", alice_token);
        CHECK(r.status == 200 && r.body["notes"].size() == 1);
        CHECK(r.body["notes"][0]["id"] == note_id);
        CHECK(api.call("GET", "/api/notes", "", bob_token).body["notes"].empty());

        r = api.call("GET", "/api/notes/" + note_id, "", alice_token);
        CHECK(r.status == 200 && r.body["encrypted_data"] == b64("ciphertext-bytes"));
        CHECK(r.body["filename"] == "secret.txt");

        // nguoi khac khong doc/xoa duoc, khong biet ghi chu co ton tai
        CHECK(api.call("GET", "/api/notes/" + note_id, "", bob_token).status == 404);
        CHECK(api.call("DELETE", "/api/notes/" + note_id, "", bob_token).status == 404);
        CHECK(api.call("GET", "/api/notes/khong-co", "", alice_token).status == 404);

        // request sai
        CHECK(api.call("POST", "/api/notes", "oops", alice_token).status == 400);
        CHECK(api.call("POST", "/api/notes", "{}", alice_token).status == 400);
        CHECK(api.call("POST", "/api/notes",
              json{{"filename", "a"}, {"encrypted_data", "!!!"}}.dump(), alice_token).status == 400);
        CHECK(api.call("POST", "/api/notes",
              json{{"filename", "a"}, {"encrypted_data", ""}}.dump(), alice_token).status == 400);
        CHECK(api.call("POST", "/api/notes",
              json{{"filename", std::string(300, 'x')}, {"encrypted_data", b64("x")}}.dump(),
              alice_token).status == 400);
        CHECK(api.call("GET", "/api/notes/..%2F..%2Fetc", "", alice_token).status == 404);
        CHECK(api.call("GET", "/api/notes/a%20b", "", alice_token).status == 404);

        // body qua lon bi tu choi
        const std::string huge(17 * 1024 * 1024, 'a');
        const auto big = api.call("POST", "/api/notes", huge, alice_token);
        CHECK(big.status == 413 || big.status == -1);

        // loi noi bo khong lo chi tiet
        const auto boom = api.call("POST", "/api/notes",
              json{{"filename", "boom"}, {"encrypted_data", b64("x")}}.dump(), alice_token);
        CHECK(boom.status == 500);
        CHECK(boom.body.dump().find("secret") == std::string::npos);
    }
    std::cerr << "\n[CHECKPOINT] Note tests completed\n";
    std::cerr << "\n[CHECKPOINT] Before sharing tests\n";
    // ---------- chia se
    {
        const auto base = [&](json extra) {
            json j = {{"expires_at", now_plus(3600)}};
            if (!extra.is_null()) j.update(extra);
            return j.dump();
        };
        const std::string path = "/api/notes/" + note_id + "/shares";

        // tao link
        auto r = api.call("POST", path, base({}), alice_token);
        CHECK(r.status == 201 && r.body["id"].is_string());
        const std::string share_id = r.body["id"];
        CHECK(r.body["key_mode"] == "link_secret");

        // tham so khong hop le
        CHECK(api.call("POST", path, "{}", alice_token).status == 400);
        CHECK(api.call("POST", path, json{{"expires_at", now_plus(-10)}}.dump(), alice_token).status == 400);
        CHECK(api.call("POST", path, json{{"expires_at", now_plus(90 * 86400)}}.dump(), alice_token).status == 400);
        CHECK(api.call("POST", path, base({{"max_access_count", -1}}), alice_token).status == 400);
        CHECK(api.call("POST", path, base({{"key_mode", "xyz"}}), alice_token).status == 400);
        CHECK(api.call("POST", path, base({{"key_mode", "diffie_hellman"}}), alice_token).status == 400);
        CHECK(api.call("POST", path, base({{"requires_authentication", "yes"}}), alice_token).status == 400);

        // chi chu so huu moi tao duoc link
        CHECK(api.call("POST", path, base({}), bob_token).status == 404);
        CHECK(api.call("POST", "/api/notes/khong-co/shares", base({}), alice_token).status == 404);

        // truy cap cong khai, khong can JWT
        r = api.call("GET", "/api/shares/" + share_id);
        CHECK(r.status == 200 && r.body["encrypted_data"] == b64("ciphertext-bytes"));
        CHECK(r.body["filename"] == "secret.txt");
        CHECK(!r.body["share"].contains("owner_id"));
        CHECK(api.call("GET", "/api/shares/" + share_id, "", "tok-user-9999").status == 401);
        CHECK(api.call("GET", "/api/shares/khong-co").status == 404);

        // gioi han so luot
        r = api.call("POST", path, base({{"max_access_count", 2}}), alice_token);
        const std::string limited = r.body["id"];
        CHECK(api.call("GET", "/api/shares/" + limited).status == 200);
        CHECK(api.call("GET", "/api/shares/" + limited).status == 200);
        CHECK(api.call("GET", "/api/shares/" + limited).status == 410);

        // yeu cau dang nhap
        r = api.call("POST", path, base({{"requires_authentication", true}}), alice_token);
        const std::string need_auth = r.body["id"];
        CHECK(api.call("GET", "/api/shares/" + need_auth).status == 401);
        CHECK(api.call("GET", "/api/shares/" + need_auth, "", bob_token).status == 200);

        // chi danh cho mot nguoi nhan
        r = api.call("POST", path, base({{"recipient_id", bob_id}}), alice_token);
        CHECK(r.status == 201);
        const std::string for_bob = r.body["id"];
        CHECK(api.call("GET", "/api/shares/" + for_bob).status == 401);
        CHECK(api.call("GET", "/api/shares/" + for_bob, "", alice_token).status == 403);
        CHECK(api.call("GET", "/api/shares/" + for_bob, "", bob_token).status == 200);

        // che do Diffie-Hellman: bao gom phong bi khoa
        const json envelope = {
            {"ephemeral_public_key", b64("eph")}, {"salt", b64("salt")},
            {"wrapped_note_key", b64("wrapped")},
            {"nonce", server::base64_encode(common::Bytes(12, 1))},
            {"tag", server::base64_encode(common::Bytes(16, 2))}};
        r = api.call("POST", path, base({{"key_mode", "diffie_hellman"},
            {"recipient_id", bob_id}, {"recipient_public_key", b64("bob-pub")},
            {"key_envelope", envelope}}), alice_token);
        CHECK(r.status == 201 && r.body["key_mode"] == "diffie_hellman");
        const std::string dh_share = r.body["id"];
        r = api.call("GET", "/api/shares/" + dh_share, "", bob_token);
        CHECK(r.status == 200);
        CHECK(r.body["share"]["key_envelope"]["wrapped_note_key"] == b64("wrapped"));

        json bad_envelope = envelope;
        bad_envelope["nonce"] = b64("short");
        CHECK(api.call("POST", path, base({{"key_mode", "diffie_hellman"},
            {"recipient_id", bob_id}, {"recipient_public_key", b64("bob-pub")},
            {"key_envelope", bad_envelope}}), alice_token).status == 400);

        // thu hoi
        r = api.call("POST", path, base({}), alice_token);
        const std::string to_revoke = r.body["id"];
        CHECK(api.call("DELETE", "/api/shares/" + to_revoke, "", bob_token).status == 404);
        CHECK(api.call("GET", "/api/shares/" + to_revoke).status == 200);
        CHECK(api.call("DELETE", "/api/shares/" + to_revoke, "", alice_token).status == 204);
        CHECK(api.call("GET", "/api/shares/" + to_revoke).status == 410);

        // het han
        r = api.call("POST", path, json{{"expires_at", now_plus(1)}}.dump(), alice_token);
        const std::string short_lived = r.body["id"];
        CHECK(api.call("GET", "/api/shares/" + short_lived).status == 200);
        std::this_thread::sleep_for(std::chrono::milliseconds(2200));
        CHECK(api.call("GET", "/api/shares/" + short_lived).status == 410);
    }

    // ---------- xoa ghi chu
    {
        CHECK(api.call("DELETE", "/api/notes/" + note_id, "", alice_token).status == 204);
        CHECK(api.call("GET", "/api/notes/" + note_id, "", alice_token).status == 404);
        CHECK(api.call("DELETE", "/api/notes/" + note_id, "", alice_token).status == 404);
    }

    // ---------- dung server
    srv.stop();
    server_thread.join();
    CHECK(!srv.is_running());
    CHECK(api.call("GET", "/health").status == -1);
    srv.stop();   // goi lai khi da dung phai an toan

    std::filesystem::remove_all(dir);

    if (g_failures == 0) {
        std::cout << "PASS\n";
        return 0;
    }
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
}
