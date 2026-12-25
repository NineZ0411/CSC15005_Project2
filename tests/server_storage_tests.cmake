# Test cho phan Server & Storage. Duoc nap tu CMakeLists.txt:
#     include(tests/server_storage_tests.cmake)

find_package(Threads REQUIRED)

# --- Storage ---
add_executable(test_database
    tests/storage/test_database.cpp
    src/storage/database.cpp
)
target_include_directories(test_database PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_database PRIVATE SQLite3::SQLite3 Threads::Threads)
add_test(NAME database COMMAND test_database)

add_executable(test_transaction
    tests/storage/test_transaction.cpp
    src/storage/database.cpp
)
target_include_directories(test_transaction PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_transaction PRIVATE SQLite3::SQLite3 Threads::Threads)
add_test(NAME transaction COMMAND test_transaction)

add_executable(test_file_storage
    tests/storage/test_file_storage.cpp
    src/storage/file_storage.cpp
)
target_include_directories(test_file_storage PRIVATE ${PROJECT_SOURCE_DIR}/include)
add_test(NAME file_storage COMMAND test_file_storage)

# --- Server (dung ban gia cua Auth/Notes/Sharing) ---
add_executable(test_api
    tests/server/test_api.cpp
    tests/server/fake_services.cpp
    src/server/routes.cpp
    src/server/server.cpp
    src/storage/database.cpp
    src/storage/file_storage.cpp
)
target_include_directories(test_api PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_api PRIVATE
    httplib::httplib
    nlohmann_json::nlohmann_json
    SQLite3::SQLite3
    Threads::Threads
)
add_test(NAME api COMMAND test_api)
