# Project 02 - Chia sẻ ghi chú an toàn

Ứng dụng chia sẻ ghi chú an toàn được xây dựng bằng C++17.

## 1. Chức năng chính

- Đăng ký và đăng nhập người dùng.
- Xác thực người dùng bằng JWT.
- Xử lý mật khẩu bằng Argon2id (kết hợp salt và pepper).
- Mã hóa nội dung ghi chú bằng AES-256-GCM.
- Lưu metadata bằng SQLite và dữ liệu ghi chú bằng file storage.
- Chia sẻ ghi chú theo hai chế độ:
  - **LinkSecret:** chia sẻ thông qua bí mật liên kết.
  - **Diffie-Hellman:** trao đổi khóa bằng FFDHE2048 và dẫn xuất khóa bằng HKDF-SHA256.
- Hỗ trợ thời hạn chia sẻ và giới hạn số lượt truy cập.
- Cung cấp API HTTP REST cho client và server.

## 2. Công nghệ sử dụng

- C++17
- CMake
- OpenSSL
- SQLite3
- Argon2
- nlohmann/json
- cpp-httplib
- GoogleTest

## 3. Cấu trúc thư mục

```text
Project02/
├── config/
│   └── .env.example
├── frontend/
├── include/
│   ├── auth/
│   ├── client/
│   ├── common/
│   ├── crypto/
│   ├── notes/
│   ├── server/
│   ├── sharing/
│   └── storage/
├── src/
│   ├── auth/
│   ├── client/
│   ├── crypto/
│   ├── notes/
│   ├── server/
│   ├── sharing/
│   ├── storage/
│   └── main.cpp
├── tests/
├── CMakeLists.txt
└── README.md
```

## 4. Yêu cầu môi trường

- Trình biên dịch hỗ trợ C++17.
- CMake.
- OpenSSL 3.0 trở lên.
- SQLite3.
- Argon2.
- nlohmann/json.
- GoogleTest để chạy các bài kiểm thử tương ứng.
- Kết nối Internet trong lần cấu hình đầu tiên nếu CMake cần tải dependency qua FetchContent.

### Windows với MSYS2 UCRT64

Thêm các thư mục MSYS2 vào PATH trong PowerShell:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;C:\msys64\usr\bin;" + $env:Path
```

Kiểm tra công cụ:

```powershell
g++ --version
cmake --version
ninja --version
openssl version
```

## 5. Cấu hình môi trường

Tạo file `.env` từ file mẫu:

```powershell
Copy-Item config/.env.example .env
```

Ứng dụng đọc cấu hình từ biến môi trường của hệ điều hành. File `.env` là file mẫu tham khảo; không mặc định được tự động nạp bởi chương trình.

### Biến bắt buộc

- `JWT_SECRET`: khóa bí mật dùng để ký JWT, tối thiểu 32 ký tự.
- `PASSWORD_PEPPER`: pepper dùng trong xử lý mật khẩu, tối thiểu 32 ký tự.

Có thể tạo giá trị ngẫu nhiên bằng OpenSSL:

```powershell
$env:JWT_SECRET = (openssl rand -hex 32).Trim()
$env:PASSWORD_PEPPER = (openssl rand -hex 32).Trim()
```

### Biến tùy chọn

| Biến | Ý nghĩa | Giá trị mặc định |
|---|---|---|
| `NOTES_DB_PATH` | Đường dẫn SQLite database | `notes.db` |
| `NOTES_STORAGE_DIR` | Thư mục lưu dữ liệu ghi chú | `data/notes` |
| `SERVER_HOST` | Địa chỉ bind server | `127.0.0.1` |
| `SERVER_PORT` | Cổng server | `8080` |

Ví dụ:

```powershell
$env:NOTES_DB_PATH = "notes.db"
$env:NOTES_STORAGE_DIR = "data/notes"
$env:SERVER_HOST = "127.0.0.1"
$env:SERVER_PORT = "8080"
```

Không đưa `.env`, JWT secret, password pepper, token hoặc private key lên Git.

## 6. Build project

Thực hiện tại thư mục gốc của project:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

Sau khi build thành công, 3 file thực thi được tạo tại:

```text
build/Project02.exe               # Backend server
build/SecureNoteCryptoBridge.exe  # Bridge OpenSSL cho thao tác DH trên web
build/SecureNoteClient.exe        # Proxy phục vụ giao diện web
```

## 7. Chạy chương trình

Mở 3 cửa sổ PowerShell tại thư mục gốc của project:

1. **Terminal 1 — Chạy Server** (đảm bảo đã đặt `JWT_SECRET` và `PASSWORD_PEPPER`):

```powershell
.\build\Project02.exe
```

Server chạy mặc định tại `http://127.0.0.1:8080`. Kiểm tra nhanh bằng:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health
```

2. **Terminal 2 — Chạy CryptoBridge** (phục vụ trao đổi khóa DH từ trình duyệt):

```powershell
.\build\SecureNoteCryptoBridge.exe
```

3. **Terminal 3 — Chạy Web Client**:

```powershell
.\build\SecureNoteClient.exe
```

Mở trình duyệt và truy cập `http://127.0.0.1:8081`. Dừng các tiến trình bằng `Ctrl+C`.

## 8. Chạy kiểm thử

Sau khi cấu hình và build project:

```powershell
ctest --test-dir build --output-on-failure
```

Các nhóm kiểm thử của project bao gồm:

- Crypto
- Database
- Transaction
- File storage
- API
- Password
- JWT
- Authentication
- Note manager
- Sharing

## 9. Các luồng đã kiểm thử thực tế

### LinkSecret

- Đăng ký và đăng nhập.
- Mã hóa ghi chú bằng AES-256-GCM.
- Upload và download ghi chú.
- Tạo liên kết chia sẻ LinkSecret.
- Truy cập liên kết và giải mã đúng nội dung ban đầu.

### Diffie-Hellman

- Sử dụng hai tài khoản người dùng riêng biệt.
- Mỗi người tạo và công khai DH public key.
- Người gửi tạo chia sẻ dành riêng cho người nhận.
- Người nhận truy cập và giải mã đúng nội dung ghi chú.

### Kiểm soát truy cập

- Kiểm tra giới hạn số lượt truy cập.
- Từ chối truy cập khi vượt quá giới hạn.
- Từ chối truy cập khi liên kết hết hạn.

## 10. Lưu ý bảo mật

- Không lưu khóa AES của ghi chú dưới dạng plaintext trên server.
- Không chia sẻ private key hoặc các giá trị bí mật.
- Không commit file `.env` hoặc dữ liệu nhạy cảm.
- Chỉ sử dụng HTTP localhost cho môi trường phát triển và kiểm thử. Khi triển khai qua mạng, cần cấu hình HTTPS và bảo vệ các bí mật môi trường.
- Public key của người nhận cần được xác thực để giảm nguy cơ giả mạo khóa trong quá trình trao đổi khóa.
