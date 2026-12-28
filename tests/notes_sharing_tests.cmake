find_package(Threads REQUIRED)

add_executable(test_note_manager
    tests/notes/note_manager_tests.cpp
    src/notes/note_manager.cpp
    src/storage/database.cpp
    src/storage/file_storage.cpp
)

target_include_directories(test_note_manager PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(test_note_manager PRIVATE
    SQLite3::SQLite3
    OpenSSL::Crypto
    Threads::Threads
)

add_test(NAME note_manager COMMAND test_note_manager)

add_executable(test_sharing
    tests/sharing/sharing_tests.cpp

    src/sharing/share.cpp
    src/sharing/share_manager.cpp
    src/sharing/access_control.cpp

    src/notes/note_manager.cpp

    src/auth/auth.cpp
    src/auth/jwt.cpp
    src/auth/password.cpp

    src/crypto/dh.cpp

    src/storage/database.cpp
    src/storage/file_storage.cpp
)

target_include_directories(test_sharing PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${ARGON2_INCLUDE_DIR}
)

target_link_libraries(test_sharing PRIVATE
    OpenSSL::Crypto
    SQLite3::SQLite3
    ${ARGON2_LIBRARY}
    nlohmann_json::nlohmann_json
    Threads::Threads
)

add_test(NAME sharing COMMAND test_sharing)
