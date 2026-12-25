# Project 02 - Chia sẻ ghi chú an toàn

## Module mật mã

Module crypto viết bằng C++17 và OpenSSL 3, gồm:

- `include/crypto/aes.h`: AES-256-GCM. `AesGcmCiphertext` chứa riêng
  ciphertext, nonce 12 byte và authentication tag 16 byte. Associated data
  được xác thực nhưng không được mã hóa. `aes_decrypt()` ném exception nếu
  xác thực thất bại; chỉ sử dụng plaintext khi hàm trả về thành công.
- `include/crypto/dh.h`: Diffie–Hellman FFDHE2048. Public key dùng DER
  SubjectPublicKeyInfo. Private key được lưu dạng PEM encrypted PKCS#8
  (`ENCRYPTED PRIVATE KEY`), AES-256-CBC và PBKDF2 300.000 vòng lặp. Trên
  POSIX, file private key được tạo với quyền chỉ chủ sở hữu đọc/ghi.
- `include/crypto/key_derivation.h`: HKDF-SHA256, dẫn xuất khóa AES 32 byte
  từ shared secret khác rỗng, salt và info do phía gọi cung cấp.

## Quy ước tích hợp chia sẻ bằng DH

Luồng gọi hàm và cách đóng gói dữ liệu được mô tả trong
[workflow.md](./workflow.md). Các quy ước chính:

- Mỗi ghi chú dùng một khóa AES-256 ngẫu nhiên; không gửi khóa này lên server.
- Mỗi lần chia sẻ dùng salt ngẫu nhiên mới 32 byte.
- HKDF `info` là chính xác các byte UTF-8 của
  `CSC15005_Project2/share-key/v1`.
- Associated data khi bọc khóa ghi chú là chính xác các byte UTF-8 của
  `CSC15005_Project2/wrapped-note-key/v1`. Không dùng share ID làm AAD vì ID
  có thể chỉ được server tạo sau khi nhận yêu cầu tạo share.
- AES-GCM nonce, tag và ciphertext là các trường riêng; giữ nguyên từng byte.
  Không bao giờ tái sử dụng nonce với cùng một khóa.
- Public key lấy từ server phải được xác minh thuộc đúng người nhận. DH tự nó
  không ngăn được tấn công giả mạo ở giữa.
- `LinkSecret` là chế độ chia sẻ khác, không nằm trong các primitive crypto.
  Nếu đặt bí mật trong URL fragment, chỉ client được đọc bí mật đó.

`ShareKeyEnvelope` hiện có trường public key tạm thời của người gửi. Trong
luồng DH đề xuất, người gửi tạo cặp DH tạm thời cho mỗi share, còn người nhận
dùng private key DH của tài khoản để tạo lại shared secret.

## Build và kiểm thử crypto

Module crypto có bộ kiểm thử riêng (`CryptoTests`), không yêu cầu GoogleTest.

## Build và kiểm thử toàn bộ project trên Windows (MSYS2 UCRT64)

Mở PowerShell tại thư mục gốc của project và chạy:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

Các module Server và Storage đã có phần triển khai và bộ kiểm thử riêng. Client, Notes và Sharing vẫn cần được triển khai và tích hợp để hoàn thiện ứng dụng chia sẻ ghi chú.