cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

project(probe-writer-core-tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PROBE_WRITER_SANITIZE "Build the writer core tests with ASan+UBSan" OFF)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

set(CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../writer-plugin/src")

add_library(probe_writer_core STATIC
    "${CORE_DIR}/writer/Config.cc"
    "${CORE_DIR}/writer/PayloadQueue.cc"
    "${CORE_DIR}/writer/Protocol.cc"
    "${CORE_DIR}/writer/UdsClient.cc"
    "${CORE_DIR}/cache/CacheStore.cc"
    "${CORE_DIR}/cache/Crypto.cc")
target_include_directories(probe_writer_core PUBLIC "${CORE_DIR}")
target_link_libraries(probe_writer_core PUBLIC OpenSSL::Crypto)
target_compile_options(probe_writer_core PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_executable(probe-writer-core-tests
    test_main.cc
    protocol_test.cc
    uds_client_test.cc
    cache_store_test.cc
    crypto_test.cc)
target_link_libraries(probe-writer-core-tests PRIVATE probe_writer_core Threads::Threads)
# Test code compares sizes/counters with literals; the core library above keeps
# sign-compare enabled and -Werror.
target_compile_options(probe-writer-core-tests PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wno-sign-compare)

if(PROBE_WRITER_SANITIZE)
    target_compile_options(probe_writer_core PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all
        -fno-omit-frame-pointer -g)
    target_compile_options(probe-writer-core-tests PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all
        -fno-omit-frame-pointer -g)
    target_link_options(probe-writer-core-tests PRIVATE -fsanitize=address,undefined)
endif()

enable_testing()
add_test(NAME probe-writer-core COMMAND probe-writer-core-tests)
