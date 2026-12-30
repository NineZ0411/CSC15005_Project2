
cmake_minimum_required(VERSION 3.20)

project(Project02
    VERSION 1.0.0
    DESCRIPTION "Secure Note Sharing Application"
    LANGUAGES C CXX
)

# ==================================================
# 1. C++ Configuration
# ==================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ==================================================
# 2. Find Required Libraries
# ==================================================

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json 3.11 REQUIRED)

find_path(ARGON2_INCLUDE_DIR
    NAMES argon2.h
    REQUIRED
)

find_library(ARGON2_LIBRARY
    NAMES argon2
    REQUIRED
)

# ==================================================
# 3. Fetch cpp-httplib
# ==================================================

include(FetchContent)

set(HTTPLIB_REQUIRE_OPENSSL ON)
set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE ON)

FetchContent_Declare(
    httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG v0.18.3
)

FetchContent_MakeAvailable(httplib)

# ==================================================
# 4. Project Source Files
# ==================================================

set(PROJECT_SOURCES
    src/main.cpp

    src/auth/auth.cpp
    src/auth/jwt.cpp
    src/auth/password.cpp

    src/client/client.cpp

    src/crypto/aes.cpp
    src/crypto/dh.cpp
    src/crypto/key_derivation.cpp

    src/notes/note.cpp
    src/notes/note_manager.cpp

    src/server/routes.cpp
    src/server/server.cpp

    src/sharing/access_control.cpp
    src/sharing/share.cpp
    src/sharing/share_manager.cpp

    src/storage/database.cpp
    src/storage/file_storage.cpp
)

# ==================================================
# 5. Main Executable
# ==================================================

add_executable(Project02 ${PROJECT_SOURCES})

target_include_directories(Project02 PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${ARGON2_INCLUDE_DIR}
)

target_link_libraries(Project02 PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite3::SQLite3
    ${ARGON2_LIBRARY}
    httplib::httplib
    nlohmann_json::nlohmann_json
)

# ==================================================
# 6. Compiler Warnings
# ==================================================

if(MSVC)
    target_compile_options(Project02 PRIVATE /W4)
else()
    target_compile_options(Project02 PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )
endif()

# ==================================================
# 7. Testing
# ==================================================

include(CTest)

if(BUILD_TESTING)
    find_package(GTest QUIET)

    if(GTest_FOUND)
        message(STATUS "GoogleTest found: testing is available.")
    else()
        message(STATUS "GoogleTest not found; built-in crypto tests remain available.")
    endif()

    add_executable(CryptoTests
        tests/crypto/crypto_tests.cpp
        src/crypto/aes.cpp
        src/crypto/dh.cpp
        src/crypto/key_derivation.cpp
    )

    target_include_directories(CryptoTests PRIVATE
        ${PROJECT_SOURCE_DIR}/include
    )

    target_link_libraries(CryptoTests PRIVATE
        OpenSSL::Crypto
    )

    add_test(NAME CryptoTests COMMAND CryptoTests)

    include(tests/server_storage_tests.cmake)
    include(tests/auth_tests.cmake)
    include(tests/notes_sharing_tests.cmake)
endif()

# ==================================================
# 8. Build Information
# ==================================================

message(STATUS "Project: ${PROJECT_NAME}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "OpenSSL: ${OPENSSL_VERSION}")
message(STATUS "SQLite3: ${SQLite3_VERSION}")
message(STATUS "Argon2 include: ${ARGON2_INCLUDE_DIR}")

add_executable(SecureNoteClient src/client/local_app.cpp)
target_link_libraries(SecureNoteClient PRIVATE httplib::httplib)


# ==================================================
# 9. Local OpenSSL Crypto Bridge
# ==================================================

add_executable(SecureNoteCryptoBridge
    src/client/crypto_bridge.cpp

    src/crypto/aes.cpp
    src/crypto/dh.cpp
    src/crypto/key_derivation.cpp
)

target_include_directories(SecureNoteCryptoBridge PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(SecureNoteCryptoBridge PRIVATE
    OpenSSL::Crypto
    httplib::httplib
    nlohmann_json::nlohmann_json
)

if(MSVC)
    target_compile_options(SecureNoteCryptoBridge PRIVATE /W4)
else()
    target_compile_options(SecureNoteCryptoBridge PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )
endif()