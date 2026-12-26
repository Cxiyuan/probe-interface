#pragma once

// 控制/健康状态文件共享只读工具（framework 内部实现细节）。
//
// connector_state.cpp（connector A/C 观测）与 ndpi_health.cpp（nDPI 插件健康观测）
// 共用同一套安全边界：只接受普通文件（O_NONBLOCK，避免 FIFO 阻塞 API 线程）、
// 上限 8 KiB、parse 前拒绝 raw NUL、嵌套深度护栏、boot_id/单调时钟判定。
// 本头文件不进入 probe/include 的对外契约，只在 src/framework/src 内部使用。

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "nlohmann/json.hpp"

namespace probe::detail {

inline std::string trim_whitespace(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

inline std::string read_boot_id_file() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return {};
    }
    std::string line;
    std::getline(input, line);
    return trim_whitespace(line);
}

inline std::int64_t clock_ms(clockid_t clock_id) {
    struct timespec now {};
    if (::clock_gettime(clock_id, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

enum class FileReadStatus {
    kOk,
    kMissing,
    kReadError,
    kNotRegular,
    kTooLarge,
};

// 有界读取：只接受普通文件，大小上限 max_bytes，O_NONBLOCK 避免路径被换成 FIFO
// 时阻塞调用线程。文件在 fstat 后仍可能增长，read 循环继续按上限截断。
inline FileReadStatus read_bounded_regular_file(const std::string& path, std::size_t max_bytes,
                                                std::string& content, std::string& error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        const int saved = errno;
        if (saved == ENOENT) {
            return FileReadStatus::kMissing;
        }
        error = std::string("open: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
        const int saved = errno;
        (void)::close(fd);
        error = std::string("fstat: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    if (!S_ISREG(info.st_mode)) {
        (void)::close(fd);
        return FileReadStatus::kNotRegular;
    }
    if (info.st_size < 0 || static_cast<std::uint64_t>(info.st_size) > max_bytes) {
        (void)::close(fd);
        return FileReadStatus::kTooLarge;
    }
    std::string data;
    data.reserve(static_cast<std::size_t>(info.st_size));
    char buffer[4096];
    while (true) {
        const ssize_t read_bytes = ::read(fd, buffer, sizeof(buffer));
        if (read_bytes > 0) {
            data.append(buffer, static_cast<std::size_t>(read_bytes));
            if (data.size() > max_bytes) {
                (void)::close(fd);
                return FileReadStatus::kTooLarge;
            }
            continue;
        }
        if (read_bytes == 0) {
            break;
        }
        const int saved = errno;
        if (saved == EINTR) {
            continue;
        }
        (void)::close(fd);
        error = std::string("read: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    if (::close(fd) != 0) {
        error = std::string("close: ") + std::strerror(errno);
        return FileReadStatus::kReadError;
    }
    content = std::move(data);
    return FileReadStatus::kOk;
}

// 解析前的低成本护栏：nlohmann 没有嵌套深度上限，8 KiB 的深嵌套数组可能耗尽栈。
inline bool json_nesting_within_limit(const std::string& text, std::size_t limit) {
    std::size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (const char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            if (depth >= limit) {
                return false;
            }
            ++depth;
        } else if (character == '}' || character == ']') {
            if (depth > 0) {
                --depth;
            }
        }
    }
    return true;
}

inline bool json_u64_field(const nlohmann::json& object, const char* key, std::uint64_t& out) {
    if (!object.contains(key)) {
        return false;
    }
    const nlohmann::json& value = object.at(key);
    if (value.is_number_unsigned()) {
        out = value.get<std::uint64_t>();
        return true;
    }
    if (value.is_number_integer()) {
        const std::int64_t signed_value = value.get<std::int64_t>();
        if (signed_value < 0) {
            return false;
        }
        out = static_cast<std::uint64_t>(signed_value);
        return true;
    }
    return false;
}

inline bool json_string_field(const nlohmann::json& object, const char* key, std::string& out) {
    if (!object.contains(key)) {
        return false;
    }
    const nlohmann::json& value = object.at(key);
    if (!value.is_string()) {
        return false;
    }
    out = value.get<std::string>();
    return true;
}

inline bool json_bool_field(const nlohmann::json& object, const char* key, bool& out) {
    if (!object.contains(key)) {
        return false;
    }
    const nlohmann::json& value = object.at(key);
    if (!value.is_boolean()) {
        return false;
    }
    out = value.get<bool>();
    return true;
}

}  // namespace probe::detail
