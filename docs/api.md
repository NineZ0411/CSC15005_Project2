# API Server (JSON qua HTTP)

Dữ liệu nhị phân (ciphertext, khóa công khai, nonce, tag...) mã hóa **Base64 chuẩn**.
Thời gian là **Unix giây**. Lỗi luôn có dạng `{"error": "..."}`.
API cần JWT gửi bằng header `Authorization: Bearer <token>`.

| Method & đường dẫn | JWT | Body / ghi chú | Thành công | Lỗi |
|---|---|---|---|---|
| `POST /api/register` | Không | `{username, password}` | 201 `{user_id, token}` | 400 sai định dạng, 409 không đăng ký được |
| `POST /api/login` | Không | `{username, password}` | 200 `{user_id, token}` | 400, 401 |
| `PUT /api/users/me/dh-key` | Có | `{public_key}` | 204 | 400, 401 |
| `GET /api/users/{user_id}/dh-key` | Có | `me` = chính mình | 200 `{user_id, public_key}` | 401, 404 |
| `POST /api/notes` | Có | `{filename, content_type?, encrypted_data}` | 201 `{id, filename, content_type, created_at, updated_at}` | 400, 401, 413 |
| `GET /api/notes` | Có | | 200 `{notes: [...]}` | 401 |
| `GET /api/notes/{id}` | Có | chỉ chủ sở hữu | 200 `{..., encrypted_data}` | 401, 404 |
| `DELETE /api/notes/{id}` | Có | chỉ chủ sở hữu | 204 | 401, 404 |
| `POST /api/notes/{id}/shares` | Có | xem bên dưới | 201 `{id, ...}` | 400, 401, 404 |
| `GET /api/shares/{id}` | Tùy link | không header = ẩn danh | 200 `{share, filename, content_type, encrypted_data}` | 401, 403, 404, 410 |
| `DELETE /api/shares/{id}` | Có | chỉ chủ sở hữu | 204 | 401, 404 |
| `GET /health` | Không | | 200 | |

Lưu ý:
- ID ghi chú do **server sinh**; client dùng `id` trong phản hồi của `POST /api/notes`.
- `POST /api/notes/{id}/shares`: `expires_at` (bắt buộc, trong 30 ngày tới),
  `max_access_count` (0 = không giới hạn), `requires_authentication`,
  `key_mode` (`link_secret` | `diffie_hellman`), `recipient_id`,
  `recipient_public_key`, `key_envelope {ephemeral_public_key, salt, wrapped_note_key, nonce(12 byte), tag(16 byte)}`.
  Chế độ `diffie_hellman` bắt buộc có `recipient_id`, `recipient_public_key` và `key_envelope`.
  Link có `recipient_id` tự động yêu cầu đăng nhập.
- Khóa của link (chế độ `link_secret`) đặt sau dấu `#` trong URL và **không bao giờ gửi lên server**.
- `GET /api/shares/{id}` mỗi lần thành công là một lượt truy cập.
- 410 = link đã thu hồi, hết hạn hoặc hết lượt.
