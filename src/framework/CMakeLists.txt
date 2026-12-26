add_library(probe_framework STATIC
    src/app.cpp
    src/business.cpp
    src/config.cpp
    src/connector_state.cpp
    src/logger.cpp
    src/ndpi_health.cpp
    src/network_system.cpp
    src/packet.cpp
    src/rule_service.cpp
    src/text.cpp
    src/veth_mtu.cpp
)

target_include_directories(probe_framework
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# 第三方单头文件库按 SYSTEM 处理，避免其内部代码触发项目警告。
target_include_directories(probe_framework
    SYSTEM PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

target_link_libraries(probe_framework
    PUBLIC probe_warnings SQLite::SQLite3 Threads::Threads
)

target_compile_definitions(probe_framework
    PUBLIC PROBE_VERSION="${PROBE_VERSION}"
)

if(PROBE_BUILD_TESTS)
    add_subdirectory(tests)
endif()
