#include "client/client.h"

#include "server/base64.h"
#include "crypto/aes.h"
#include "crypto/key_derivation.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>

namespace client {

Client::Client(const std::string& server_url)
    : server_url_(server_url) {
}

void Client::initialize_dh_identity(
    const std::filesystem::path& private_key_path,
    const std::string& key_passphrase
) {
    if (private_key_path.empty()) {
        throw std::invalid_argument(
            "Private key path must not be empty"
        );
    }

    if (key_passphrase.empty()) {
        throw std::invalid_argument(
            "Key passphrase must not be empty"
        );
    }

    if (dh_identity_initialized_) {
        throw std::logic_error(
            "DH identity has already been initialized"
        );
    }

    std::error_code error;

    const bool key_exists =
        std::filesystem::exists(private_key_path, error);

    if (error) {
        throw std::runtime_error(
            "Failed to check private key file: " + error.message()
        );
    }

    if (key_exists) {
        dh_identity_.load_private_key(
            private_key_path,
            key_passphrase
        );
    } else {
        dh_identity_.generate_key_pair();

        const auto parent = private_key_path.parent_path();

        if (!parent.empty()) {
            std::filesystem::create_directories(parent);
        }

        dh_identity_.save_private_key(
            private_key_path,
            key_passphrase
        );
    }

    dh_identity_initialized_ = true;
}

common::Bytes Client::get_dh_public_key() const {
    if (!dh_identity_initialized_) {
        throw std::logic_error(
            "DH identity has not been initialized"
        );
    }

    return dh_identity_.get_public_key();
}

bool Client::publish_dh_public_key() {
    if (access_token_.empty() || !dh_identity_initialized_) {
        return false;
    }

    try {
        const common::Bytes public_key = get_dh_public_key();

        if (public_key.empty()) {
            return false;
        }

        httplib::Client http(server_url_);

        nlohmann::json body = {
            {"public_key", server::base64_encode(public_key)}
        };

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Put(
            "/api/users/me/dh-key",
            headers,
            body.dump(),
            "application/json"
        );

        return response && response->status == 204;
    } catch (const std::exception&) {
        return false;
    }
}

std::optional<common::Bytes> Client::get_user_dh_public_key(
    const common::UserId& user_id
) {
    if (access_token_.empty() || user_id.empty()) {
        return std::nullopt;
    }

    try {
        std::string encoded_user_id;

        static const char hex[] = "0123456789ABCDEF";

        for (unsigned char c : user_id) {
            if ((c >= 'a' && c <= 'z') ||
                (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') ||
                c == '-' || c == '_' || c == '.' || c == '~') {
                encoded_user_id += static_cast<char>(c);
            } else {
                encoded_user_id += '%';
                encoded_user_id += hex[(c >> 4) & 0x0F];
                encoded_user_id += hex[c & 0x0F];
            }
        }

        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Get(
            "/api/users/" + encoded_user_id + "/dh-key",
            headers
        );

        if (!response || response->status != 200) {
            return std::nullopt;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("user_id") ||
            !json["user_id"].is_string() ||
            json["user_id"].get<std::string>() != user_id ||
            !json.contains("public_key") ||
            !json["public_key"].is_string()) {
            return std::nullopt;
        }

        auto public_key = server::base64_decode(
            json["public_key"].get<std::string>()
        );

        if (!public_key || public_key->empty()) {
            return std::nullopt;
        }

        return public_key;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool Client::register_user(
    const std::string& username,
    const std::string& password
) {
    if (username.empty() || password.empty()) {
        return false;
    }

    try {
        httplib::Client http(server_url_);

        nlohmann::json body = {
            {"username", username},
            {"password", password}
        };

        auto response = http.Post(
            "/api/register",
            body.dump(),
            "application/json"
        );

        if (!response || response->status != 201) {
            return false;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("token") ||
            !json["token"].is_string() ||
            json["token"].get<std::string>().empty()) {
            return false;
        }

        access_token_ = json["token"].get<std::string>();
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool Client::login(
    const std::string& username,
    const std::string& password
) {
    // Xóa token cũ trước khi thử đăng nhập.
    access_token_.clear();

    if (username.empty() || password.empty()) {
        return false;
    }

    try {
        httplib::Client http(server_url_);

        nlohmann::json body = {
            {"username", username},
            {"password", password}
        };

        auto response = http.Post(
            "/api/login",
            body.dump(),
            "application/json"
        );

        if (!response || response->status != 200) {
            return false;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("token") ||
            !json["token"].is_string() ||
            json["token"].get<std::string>().empty()) {
            return false;
        }

        access_token_ = json["token"].get<std::string>();
        return true;
    } catch (const std::exception&) {
        access_token_.clear();
        return false;
    }
}

std::optional<common::NoteId> Client::upload_note(
    const std::string& filename,
    const std::string& content_type,
    const common::Bytes& encrypted_data
) {
    if (access_token_.empty() ||
        filename.empty() ||
        content_type.empty() ||
        encrypted_data.empty()) {
        return std::nullopt;
    }

    try {
        httplib::Client http(server_url_);

        nlohmann::json body = {
            {"filename", filename},
            {"content_type", content_type},
            {"encrypted_data", server::base64_encode(encrypted_data)}
        };

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Post(
            "/api/notes",
            headers,
            body.dump(),
            "application/json"
        );

        if (!response || response->status != 201) {
            return std::nullopt;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("id") ||
            !json["id"].is_string()) {
            return std::nullopt;
        }

        const auto note_id = json["id"].get<std::string>();

        if (note_id.empty()) {
            return std::nullopt;
        }

        return note_id;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<common::Bytes> Client::download_note(
    const common::NoteId& note_id
) {
    if (access_token_.empty() || note_id.empty()) {
        return std::nullopt;
    }

    try {
        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Get(
            "/api/notes/" + note_id,
            headers
        );

        if (!response || response->status != 200) {
            return std::nullopt;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("encrypted_data") ||
            !json["encrypted_data"].is_string()) {
            return std::nullopt;
        }

        auto encrypted_data = server::base64_decode(
            json["encrypted_data"].get<std::string>()
        );

        if (!encrypted_data) {
            return std::nullopt;
        }

        return encrypted_data;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool Client::delete_note(
    const common::NoteId& note_id
) {
    if (access_token_.empty() || note_id.empty()) {
        return false;
    }

    try {
        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Delete(
            "/api/notes/" + note_id,
            headers
        );

        return response && response->status == 204;
    } catch (const std::exception&) {
        return false;
    }
}

std::vector<common::NoteId> Client::list_notes() {
    std::vector<common::NoteId> result;

    if (access_token_.empty()) {
        return result;
    }

    try {
        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Get(
            "/api/notes",
            headers
        );

        if (!response || response->status != 200) {
            return result;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("notes") ||
            !json["notes"].is_array()) {
            return result;
        }

        for (const auto& note : json["notes"]) {
            if (!note.is_object() ||
                !note.contains("id") ||
                !note["id"].is_string()) {
                continue;
            }

            const auto id = note["id"].get<std::string>();

            if (!id.empty()) {
                result.push_back(id);
            }
        }
    } catch (const std::exception&) {
        result.clear();
    }

    return result;
}

std::optional<std::string> Client::create_share(
    const common::NoteId& note_id,
    const common::Aes256Key& note_key,
    const sharing::ShareOptions& options
) {
    if (access_token_.empty() || note_id.empty()) {
        return std::nullopt;
    }

    const auto now = std::chrono::system_clock::now();

    if (options.expires_at <= now ||
        options.expires_at > now + std::chrono::hours(24 * 30)) {
        return std::nullopt;
    }

    if (options.max_access_count > 1000000) {
        return std::nullopt;
    }

    try {
        const common::Bytes note_key_bytes(
            note_key.begin(),
            note_key.end()
        );

        common::Bytes salt(32);

        if (RAND_bytes(
                salt.data(),
                static_cast<int>(salt.size())
            ) != 1) {
            return std::nullopt;
        }

        common::Aes256Key wrapping_key{};

        sharing::ShareKeyEnvelope envelope;

        common::Bytes link_secret;

        common::Bytes dh_recipient_public_key;

        if (options.key_mode == sharing::ShareKeyMode::LinkSecret) {

            link_secret.resize(32);

            if (RAND_bytes(
                    link_secret.data(),
                    static_cast<int>(link_secret.size())
                ) != 1) {
                return std::nullopt;
            }

            const std::string info_text =
                "Project02 LinkSecret note-key wrapping v1";

            const common::Bytes info(
                info_text.begin(),
                info_text.end()
            );

            wrapping_key = crypto::derive_aes256_key(
                link_secret,
                salt,
                info
            );

        } else if (
            options.key_mode == sharing::ShareKeyMode::DiffieHellman
        ) {

            if (options.recipient_id.empty()) {
                return std::nullopt;
            }

            auto recipient_public_key =
                get_user_dh_public_key(options.recipient_id);

            if (!recipient_public_key ||
                recipient_public_key->empty()) {
                return std::nullopt;
            }

            dh_recipient_public_key = *recipient_public_key;

            if (!options.recipient_public_key.empty() &&
                options.recipient_public_key != dh_recipient_public_key) {
                return std::nullopt;
            }

            crypto::DiffieHellman ephemeral_dh;
            ephemeral_dh.generate_key_pair();

            envelope.ephemeral_public_key =
                ephemeral_dh.get_public_key();

            if (envelope.ephemeral_public_key.empty()) {
                return std::nullopt;
            }

            const common::Bytes shared_secret =
                ephemeral_dh.derive_shared_secret(
                    dh_recipient_public_key
                );

            if (shared_secret.empty()) {
                return std::nullopt;
            }

            const std::string info_text =
                "Project02 DH note-key wrapping v1";

            const common::Bytes info(
                info_text.begin(),
                info_text.end()
            );

            wrapping_key = crypto::derive_aes256_key(
                shared_secret,
                salt,
                info
            );

        } else {
            return std::nullopt;
        }

        const crypto::AesGcmCiphertext encrypted_key =
            crypto::aes_encrypt(
                note_key_bytes,
                wrapping_key
            );

        envelope.salt = salt;
        envelope.wrapped_note_key = encrypted_key.ciphertext;
        envelope.nonce = encrypted_key.nonce;
        envelope.tag = encrypted_key.tag;

        const auto expires_at_seconds =
            std::chrono::floor<std::chrono::seconds>(
                options.expires_at.time_since_epoch()
            ).count();

        const bool has_recipient =
            !options.recipient_id.empty();

        const bool requires_authentication =
            options.requires_authentication || has_recipient;

        nlohmann::json body = {
            {"expires_at", expires_at_seconds},
            {"max_access_count", options.max_access_count},
            {"requires_authentication", requires_authentication},
            {
                "key_mode",
                options.key_mode == sharing::ShareKeyMode::LinkSecret
                    ? "link_secret"
                    : "diffie_hellman"
            }
        };

        if (has_recipient) {
            body["recipient_id"] = options.recipient_id;
        }

        if (options.key_mode == sharing::ShareKeyMode::DiffieHellman) {

            body["recipient_public_key"] =
                server::base64_encode(dh_recipient_public_key);

            body["key_envelope"] = {
                {
                    "ephemeral_public_key",
                    server::base64_encode(
                        envelope.ephemeral_public_key
                    )
                },
                {
                    "salt",
                    server::base64_encode(
                        envelope.salt
                    )
                },
                {
                    "wrapped_note_key",
                    server::base64_encode(
                        envelope.wrapped_note_key
                    )
                },
                {
                    "nonce",
                    server::base64_encode(
                        common::Bytes(
                            envelope.nonce.begin(),
                            envelope.nonce.end()
                        )
                    )
                },
                {
                    "tag",
                    server::base64_encode(
                        common::Bytes(
                            envelope.tag.begin(),
                            envelope.tag.end()
                        )
                    )
                }
            };
        }

        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Post(
            "/api/notes/" + note_id + "/shares",
            headers,
            body.dump(),
            "application/json"
        );

        if (!response || response->status != 201) {
            return std::nullopt;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("id") ||
            !json["id"].is_string()) {
            return std::nullopt;
        }

        const std::string share_id =
            json["id"].get<std::string>();

        if (share_id.empty()) {
            return std::nullopt;
        }

        std::string base_url = server_url_;

        while (!base_url.empty() && base_url.back() == '/') {
            base_url.pop_back();
        }

        std::string share_url =
            base_url + "/api/shares/" + share_id;

        if (options.key_mode == sharing::ShareKeyMode::LinkSecret) {
            share_url += "#v1.";

            share_url += server::base64_encode(link_secret);
            share_url += ".";

            share_url += server::base64_encode(envelope.salt);
            share_url += ".";

            share_url += server::base64_encode(
                envelope.wrapped_note_key
            );
            share_url += ".";

            share_url += server::base64_encode(
                common::Bytes(
                    envelope.nonce.begin(),
                    envelope.nonce.end()
                )
            );
            share_url += ".";

            share_url += server::base64_encode(
                common::Bytes(
                    envelope.tag.begin(),
                    envelope.tag.end()
                )
            );
        }

        return share_url;

    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool Client::revoke_share(
    const common::ShareId& share_id
) {
    if (access_token_.empty() || share_id.empty()) {
        return false;
    }

    try {
        httplib::Client http(server_url_);

        httplib::Headers headers = {
            {"Authorization", "Bearer " + access_token_}
        };

        auto response = http.Delete(
            "/api/shares/" + share_id,
            headers
        );

        return response && response->status == 204;
    } catch (const std::exception&) {
        return false;
    }
}

std::optional<sharing::SharedNote> Client::access_shared_note(
    const std::string& share_url
) {
    if (share_url.empty()) {
        return std::nullopt;
    }

    try {
        const std::string route_marker = "/api/shares/";

        const std::size_t fragment_pos = share_url.find('#');

        const std::string request_url =
            share_url.substr(0, fragment_pos);

        const std::size_t route_pos =
            request_url.rfind(route_marker);

        if (route_pos == std::string::npos) {
            return std::nullopt;
        }

        const std::size_t id_start =
            route_pos + route_marker.size();

        const std::string share_id =
            request_url.substr(id_start);

        if (share_id.empty() || share_id.size() > 128) {
            return std::nullopt;
        }

        for (unsigned char c : share_id) {
            if (!((c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '-' || c == '_')) {
                return std::nullopt;
            }
        }

        if (request_url.find('?', id_start) != std::string::npos) {
            return std::nullopt;
        }

        httplib::Client http(server_url_);

        httplib::Headers headers;

        if (!access_token_.empty()) {
            headers.emplace(
                "Authorization",
                "Bearer " + access_token_
            );
        }

        auto response = http.Get(
            route_marker + share_id,
            headers
        );

        if (!response || response->status != 200) {
            return std::nullopt;
        }

        const auto json = nlohmann::json::parse(response->body);

        if (!json.is_object() ||
            !json.contains("share") ||
            !json["share"].is_object() ||
            !json.contains("filename") ||
            !json["filename"].is_string() ||
            !json.contains("content_type") ||
            !json["content_type"].is_string() ||
            !json.contains("encrypted_data") ||
            !json["encrypted_data"].is_string()) {
            return std::nullopt;
        }

        const auto& share_json = json["share"];

        if (!share_json.contains("id") ||
            !share_json["id"].is_string() ||
            share_json["id"].get<std::string>() != share_id ||
            !share_json.contains("note_id") ||
            !share_json["note_id"].is_string() ||
            !share_json.contains("expires_at") ||
            !share_json["expires_at"].is_number_integer() ||
            !share_json.contains("max_access_count") ||
            !share_json["max_access_count"].is_number_integer() ||
            !share_json.contains("access_count") ||
            !share_json["access_count"].is_number_integer() ||
            !share_json.contains("requires_authentication") ||
            !share_json["requires_authentication"].is_boolean() ||
            !share_json.contains("revoked") ||
            !share_json["revoked"].is_boolean() ||
            !share_json.contains("key_mode") ||
            !share_json["key_mode"].is_string()) {
            return std::nullopt;
        }

        const auto expires_at =
            share_json["expires_at"].get<std::int64_t>();

        const auto max_access_count =
            share_json["max_access_count"].get<std::int64_t>();

        const auto access_count =
            share_json["access_count"].get<std::int64_t>();

        if (expires_at <= 0 ||
            max_access_count < 0 ||
            access_count < 0 ||
            max_access_count > 1000000 ||
            (max_access_count > 0 &&
             access_count > max_access_count)) {
            return std::nullopt;
        }

        const std::string key_mode =
            share_json["key_mode"].get<std::string>();

        sharing::Share share;

        share.id = share_id;
        share.note_id =
            share_json["note_id"].get<std::string>();

        if (share.note_id.empty()) {
            return std::nullopt;
        }

        share.expires_at =
            std::chrono::system_clock::time_point(
                std::chrono::seconds(expires_at)
            );

        share.max_access_count =
            static_cast<std::size_t>(max_access_count);

        share.access_count =
            static_cast<std::size_t>(access_count);

        share.requires_authentication =
            share_json["requires_authentication"].get<bool>();

        share.revoked =
            share_json["revoked"].get<bool>();

        if (share_json.contains("recipient_id")) {
            if (!share_json["recipient_id"].is_string()) {
                return std::nullopt;
            }

            share.recipient_id =
                share_json["recipient_id"].get<std::string>();
        }

        if (key_mode == "link_secret") {
            share.key_mode = sharing::ShareKeyMode::LinkSecret;
        } else if (key_mode == "diffie_hellman") {
            share.key_mode = sharing::ShareKeyMode::DiffieHellman;
        } else {
            return std::nullopt;
        }

        if (share.revoked ||
            share.expires_at <= std::chrono::system_clock::now() ||
            (share.max_access_count > 0 &&
             share.access_count > share.max_access_count)) {
            return std::nullopt;
        }

        common::Aes256Key wrapping_key{};

        common::Bytes shared_secret;
        common::Bytes link_secret;

        if (share.key_mode == sharing::ShareKeyMode::LinkSecret) {

            if (fragment_pos == std::string::npos) {
                return std::nullopt;
            }

            const std::string fragment =
                share_url.substr(fragment_pos + 1);

            std::vector<std::string> fields;

            std::size_t start = 0;

            while (start <= fragment.size()) {
                const std::size_t end =
                    fragment.find('.', start);

                fields.push_back(
                    fragment.substr(
                        start,
                        end == std::string::npos
                            ? std::string::npos
                            : end - start
                    )
                );

                if (end == std::string::npos) {
                    break;
                }

                start = end + 1;
            }

            if (fields.size() != 6 || fields[0] != "v1") {
                return std::nullopt;
            }

            auto secret = server::base64_decode(fields[1]);
            auto salt = server::base64_decode(fields[2]);
            auto wrapped_key = server::base64_decode(fields[3]);
            auto nonce = server::base64_decode(fields[4]);
            auto tag = server::base64_decode(fields[5]);

            if (!secret || !salt || !wrapped_key ||
                !nonce || !tag ||
                secret->size() != 32 ||
                salt->size() != 32 ||
                wrapped_key->size() != 32 ||
                nonce->size() != common::GcmNonce{}.size() ||
                tag->size() != common::GcmTag{}.size()) {
                return std::nullopt;
            }

            link_secret = std::move(*secret);

            const std::string info_text =
                "Project02 LinkSecret note-key wrapping v1";

            const common::Bytes info(
                info_text.begin(),
                info_text.end()
            );

            wrapping_key = crypto::derive_aes256_key(
                link_secret,
                *salt,
                info
            );

            crypto::AesGcmCiphertext encrypted_key;

            encrypted_key.ciphertext = std::move(*wrapped_key);

            std::copy(
                nonce->begin(),
                nonce->end(),
                encrypted_key.nonce.begin()
            );

            std::copy(
                tag->begin(),
                tag->end(),
                encrypted_key.tag.begin()
            );

            const common::Bytes decrypted_key =
                crypto::aes_decrypt(
                    encrypted_key,
                    wrapping_key
                );

            if (decrypted_key.size() != common::Aes256Key{}.size()) {
                return std::nullopt;
            }

            common::Aes256Key note_key{};

            std::copy(
                decrypted_key.begin(),
                decrypted_key.end(),
                note_key.begin()
            );

            OPENSSL_cleanse(
                wrapping_key.data(),
                wrapping_key.size()
            );

            OPENSSL_cleanse(
                link_secret.data(),
                link_secret.size()
            );

            auto encrypted_data = server::base64_decode(
                json["encrypted_data"].get<std::string>()
            );

            if (!encrypted_data || encrypted_data->empty()) {
                OPENSSL_cleanse(note_key.data(), note_key.size());
                return std::nullopt;
            }

            sharing::SharedNote result;

            result.share = std::move(share);
            result.filename = json["filename"].get<std::string>();
            result.content_type = json["content_type"].get<std::string>();
            result.encrypted_data = std::move(*encrypted_data);
            result.note_key = note_key;

            OPENSSL_cleanse(note_key.data(), note_key.size());

            return result;

        } else if (
            share.key_mode == sharing::ShareKeyMode::DiffieHellman
        ) {
            if (!dh_identity_initialized_) {
                return std::nullopt;
            }

            if (!share_json.contains("key_envelope") ||
                !share_json["key_envelope"].is_object()) {
                return std::nullopt;
            }

            const auto& envelope_json =
                share_json["key_envelope"];

            if (!envelope_json.contains("ephemeral_public_key") ||
                !envelope_json["ephemeral_public_key"].is_string() ||
                !envelope_json.contains("salt") ||
                !envelope_json["salt"].is_string() ||
                !envelope_json.contains("wrapped_note_key") ||
                !envelope_json["wrapped_note_key"].is_string() ||
                !envelope_json.contains("nonce") ||
                !envelope_json["nonce"].is_string() ||
                !envelope_json.contains("tag") ||
                !envelope_json["tag"].is_string()) {
                return std::nullopt;
            }

            auto ephemeral_public_key = server::base64_decode(
                envelope_json["ephemeral_public_key"].get<std::string>()
            );

            auto salt = server::base64_decode(
                envelope_json["salt"].get<std::string>()
            );

            auto wrapped_key = server::base64_decode(
                envelope_json["wrapped_note_key"].get<std::string>()
            );

            auto nonce = server::base64_decode(
                envelope_json["nonce"].get<std::string>()
            );

            auto tag = server::base64_decode(
                envelope_json["tag"].get<std::string>()
            );

            if (!ephemeral_public_key || ephemeral_public_key->empty() ||
                !salt || salt->size() != 32 ||
                !wrapped_key || wrapped_key->size() != 32 ||
                !nonce || nonce->size() != common::GcmNonce{}.size() ||
                !tag || tag->size() != common::GcmTag{}.size()) {
                return std::nullopt;
            }

            shared_secret = dh_identity_.derive_shared_secret(
                *ephemeral_public_key
            );

            if (shared_secret.empty()) {
                return std::nullopt;
            }

            const std::string info_text =
                "Project02 DH note-key wrapping v1";

            const common::Bytes info(
                info_text.begin(),
                info_text.end()
            );

            wrapping_key = crypto::derive_aes256_key(
                shared_secret,
                *salt,
                info
            );

            crypto::AesGcmCiphertext encrypted_key;

            encrypted_key.ciphertext = std::move(*wrapped_key);

            std::copy(
                nonce->begin(),
                nonce->end(),
                encrypted_key.nonce.begin()
            );

            std::copy(
                tag->begin(),
                tag->end(),
                encrypted_key.tag.begin()
            );

            const common::Bytes decrypted_key =
                crypto::aes_decrypt(
                    encrypted_key,
                    wrapping_key
                );

            if (decrypted_key.size() != common::Aes256Key{}.size()) {
                OPENSSL_cleanse(
                    wrapping_key.data(),
                    wrapping_key.size()
                );

                OPENSSL_cleanse(
                    shared_secret.data(),
                    shared_secret.size()
                );

                return std::nullopt;
            }

            common::Aes256Key note_key{};

            std::copy(
                decrypted_key.begin(),
                decrypted_key.end(),
                note_key.begin()
            );

            OPENSSL_cleanse(
                wrapping_key.data(),
                wrapping_key.size()
            );

            OPENSSL_cleanse(
                shared_secret.data(),
                shared_secret.size()
            );

            auto encrypted_data = server::base64_decode(
                json["encrypted_data"].get<std::string>()
            );

            if (!encrypted_data || encrypted_data->empty()) {
                OPENSSL_cleanse(note_key.data(), note_key.size());
                return std::nullopt;
            }

            sharing::SharedNote result;

            result.share = std::move(share);
            result.filename = json["filename"].get<std::string>();
            result.content_type = json["content_type"].get<std::string>();
            result.encrypted_data = std::move(*encrypted_data);
            result.note_key = note_key;

            OPENSSL_cleanse(note_key.data(), note_key.size());

            return result;
        }

        return std::nullopt;

    } catch (const std::exception&) {
        return std::nullopt;
    }
}
} // namespace client