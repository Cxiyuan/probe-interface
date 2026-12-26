cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
    "Write compile_commands.json for static analysis" FORCE)

find_program(ZEEK_CONFIG zeek-config REQUIRED)
execute_process(
    COMMAND ${ZEEK_CONFIG} --cmake_dir
    OUTPUT_STRIP_TRAILING_WHITESPACE
    OUTPUT_VARIABLE zeek_cmake_dir
    COMMAND_ERROR_IS_FATAL ANY)
list(PREPEND CMAKE_MODULE_PATH "${zeek_cmake_dir}")

project(probe-zeek-writer-plugin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(ZeekPlugin)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# Builds lib/PROBE-UDSWriter.<arch>.so plus the __zeek_plugin__ marker that
# contains "PROBE::UDSWriter". The runtime image loads the nDPI plugin and
# this writer from two separate plugin directories.
zeek_add_plugin(
    PROBE
    UDSWriter
    SOURCES
        src/Plugin.cc
        src/ProbeUdsWriter.cc
        src/writer/Config.cc
        src/writer/PayloadQueue.cc
        src/writer/Protocol.cc
        src/writer/UdsClient.cc
        src/cache/CacheStore.cc
        src/cache/Crypto.cc)

target_include_directories(PROBE_UDSWriter PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_link_libraries(PROBE_UDSWriter PRIVATE Threads::Threads OpenSSL::Crypto)
target_compile_options(PROBE_UDSWriter PRIVATE -Wall -Wextra -Wpedantic)
