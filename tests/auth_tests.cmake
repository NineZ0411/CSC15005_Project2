# Test cho phan Authentication. Duoc nap tu CMakeLists.txt:
#     include(tests/auth_tests.cmake)

find_package(Threads REQUIRED)

# --- Password (Argon2id + pepper) ---
add_executable(test_password
    tests/auth/password_tests.cpp
    src/auth/password.cpp
)
target_include_directories(test_password PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${ARGON2_INCLUDE_DIR}
)
target_link_libraries(test_password PRIVATE
    ${ARGON2_LIBRARY}
    OpenSSL::Crypto
)
add_test(NAME password COMMAND test_password)

# --- JWT (HS256) ---
add_executable(test_jwt
    tests/auth/jwt_tests.cpp
    src/auth/jwt.cpp
)
target_include_directories(test_jwt PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_jwt PRIVATE
    OpenSSL::Crypto
    nlohmann_json::nlohmann_json
)
add_test(NAME jwt COMMAND test_jwt)

# --- Auth (dung Database that, khong dung ban gia) ---
add_executable(test_auth
    tests/auth/auth_tests.cpp
    src/auth/auth.cpp
    src/auth/jwt.cpp
    src/auth/password.cpp
    src/crypto/dh.cpp
    src/storage/database.cpp
)
target_include_directories(test_auth PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${ARGON2_INCLUDE_DIR}
)
target_link_libraries(test_auth PRIVATE
    ${ARGON2_LIBRARY}
    OpenSSL::Crypto
    nlohmann_json::nlohmann_json
    SQLite3::SQLite3
    Threads::Threads
)
add_test(NAME auth COMMAND test_auth)