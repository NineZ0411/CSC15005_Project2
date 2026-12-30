#include <httplib.h>

#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

namespace {

std::string encode_query_value(const std::string& value) {
    std::ostringstream encoded;
    encoded << std::uppercase << std::hex;

    for (unsigned char ch : value) {
        const bool is_unreserved =
            (ch >= 'a' && ch <= 'z') ||
            (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~';

        if (is_unreserved) {
            encoded << static_cast<char>(ch);
        } else {
            encoded << '%'
                    << std::setw(2)
                    << std::setfill('0')
                    << static_cast<unsigned int>(ch);
        }
    }

    return encoded.str();
}

std::string make_target(const httplib::Request& req) {
    std::string target = req.path;
    bool first = true;

    for (const auto& param : req.params) {
        target += first ? '?' : '&';
        first = false;

        target += encode_query_value(param.first);
        target += '=';
        target += encode_query_value(param.second);
    }

    return target;
}

} // namespace

int main() {
    httplib::Server app;

    if (!app.set_mount_point("/", "frontend")) {
        std::cerr << "Cannot find frontend directory.\n";
        std::cerr << "Please run SecureNoteClient from the project root.\n";
        return 1;
    }

    auto forward = [](const httplib::Request& req,
                      httplib::Response& res) {
        const std::string target = make_target(req);

        httplib::Client backend("http://127.0.0.1:8080");

        backend.set_connection_timeout(5, 0);
        backend.set_read_timeout(10, 0);
        backend.set_write_timeout(10, 0);

        httplib::Headers headers;

        if (req.has_header("Authorization")) {
            headers.emplace(
                "Authorization",
                req.get_header_value("Authorization")
            );
        }

        if (req.has_header("Accept")) {
            headers.emplace(
                "Accept",
                req.get_header_value("Accept")
            );
        }

        std::string content_type =
            req.get_header_value("Content-Type");

        if (content_type.empty()) {
            content_type = "application/json";
        }

        httplib::Result result;

        if (req.method == "GET") {
            result = backend.Get(target, headers);
        } else if (req.method == "POST") {
            result = backend.Post(
                target, headers, req.body, content_type
            );
        } else if (req.method == "PUT") {
            result = backend.Put(
                target, headers, req.body, content_type
            );
        } else if (req.method == "DELETE") {
            result = backend.Delete(target, headers);
        } else {
            res.status = 405;
            res.set_content(
                R"({"error":"Method not allowed"})",
                "application/json"
            );
            return;
        }

        if (!result) {
            std::cerr
                << "Backend request failed: "
                << req.method << " " << target << '\n';

            res.status = 502;
            res.set_content(
                R"({"error":"Cannot reach backend server"})",
                "application/json"
            );
            return;
        }

        res.status = result->status;
        res.body = result->body;

        const char* headers_to_copy[] = {
            "Content-Type",
            "Cache-Control",
            "WWW-Authenticate",
            "Location",
            "ETag"
        };

        for (const char* name : headers_to_copy) {
            if (result->has_header(name)) {
                res.set_header(
                    name,
                    result->get_header_value(name)
                );
            }
        }
    };

    app.Get(R"(/api/.*)", forward);
    app.Post(R"(/api/.*)", forward);
    app.Put(R"(/api/.*)", forward);
    app.Delete(R"(/api/.*)", forward);

    app.Get("/health", forward);

    std::cout << "====================================\n";
    std::cout << " SecureNote Frontend Proxy\n";
    std::cout << " Frontend: http://127.0.0.1:8081\n";
    std::cout << " Backend : http://127.0.0.1:8080\n";
    std::cout << "====================================\n";

    if (!app.listen("127.0.0.1", 8081)) {
        std::cerr << "Cannot start frontend proxy on port 8081.\n";
        return 1;
    }

    return 0;
}