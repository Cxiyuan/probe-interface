#pragma once

// NDPI::Zeek 运行时健康文件（M2b）。
//
// 插件在 InitPostScript() 成功后立即写一次，并在 HookUpdateNetworkTime() 中按
// 约 1 s 节流刷新。写入是原子的：同目录临时文件（0600）-> fsync -> rename ->
// fsync(dir)。任何失败只返回错误给调用方告警，绝不影响 Zeek 启动/收包。
//
// 路径解析：PROBE_NDPI_HEALTH_FILE 非空时覆盖默认路径；显式设为空字符串表示
// 关闭写出（测试/禁用场景）。父目录不存在时尽力创建（与 entrypoint 的
// /run/probe/egress 行为一致）。
//
// 输出字段（probe 只读，最小集）：
//   schema, loaded, plugin, plugin_version, ndpi_api_version, ndpi_revision,
//   license_tier, pid, boot_id, updated_monotonic_ms

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace ndpi_zeek {

inline constexpr const char* kDefaultHealthFile = "/run/probe/egress/ndpi-health.json";
inline constexpr const char* kHealthFileEnv = "PROBE_NDPI_HEALTH_FILE";
// 与 Configure() 的 config.version = {0, 2, 0} 保持一致。
inline constexpr const char* kPluginVersionString = "0.2.0";
inline constexpr std::int64_t kHealthHeartbeatMs = 1000;

struct HealthRecord {
    std::string plugin;
    std::string plugin_version;
    std::string ndpi_revision;
    std::string license_tier;
    std::string boot_id;
    std::uint32_t ndpi_api_version = 0;
    std::int64_t pid = 0;
    std::int64_t updated_monotonic_ms = 0;
    bool loaded = false;
};

inline std::int64_t MonotonicMs() {
    struct timespec now {};
    if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

inline std::string TrimWhitespace(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

inline std::string ReadBootId() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return {};
    }
    std::string line;
    std::getline(input, line);
    return TrimWhitespace(line);
}

// 只输出 ASCII 可打印字符：nDPI revision 等外部字符串即使含非 ASCII/控制字节，
// 也保证健康文件本身是合法 JSON（probe 的 strict 解析不会被一张坏文件卡住）。
inline std::string JsonEscape(const std::string& text) {
    constexpr char kHexDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(text.size());
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        switch (character) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (byte < 0x20 || byte >= 0x7f) {
                    out += "\\u00";
                    out += kHexDigits[(byte >> 4) & 0x0f];
                    out += kHexDigits[byte & 0x0f];
                } else {
                    out += character;
                }
                break;
        }
    }
    return out;
}

inline std::string BuildHealthPayload(const HealthRecord& record) {
    std::string payload;
    payload.reserve(512);
    payload += "{\"schema\":1,\"loaded\":";
    payload += record.loaded ? "true" : "false";
    payload += ",\"plugin\":\"";
    payload += JsonEscape(record.plugin);
    payload += "\",\"plugin_version\":\"";
    payload += JsonEscape(record.plugin_version);
    payload += "\",\"ndpi_api_version\":";
    payload += std::to_string(record.ndpi_api_version);
    payload += ",\"ndpi_revision\":\"";
    payload += JsonEscape(record.ndpi_revision);
    payload += "\",\"license_tier\":\"";
    payload += JsonEscape(record.license_tier);
    payload += "\",\"pid\":";
    payload += std::to_string(record.pid);
    payload += ",\"boot_id\":\"";
    payload += JsonEscape(record.boot_id);
    payload += "\",\"updated_monotonic_ms\":";
    payload += std::to_string(record.updated_monotonic_ms);
    payload += "}\n";
    return payload;
}

inline bool EnsureParentDirectory(const std::string& path) {
    if (path.empty() || path.front() != '/') {
        return true;  // 非绝对路径：不做隐式建目录，写入失败由调用方告警。
    }
    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos) {
        return true;
    }
    for (std::size_t index = 1; index <= slash; ++index) {
        if (index != slash && path[index] != '/') {
            continue;
        }
        const std::string directory = path.substr(0, index);
        if (directory.empty()) {
            continue;
        }
        if (::mkdir(directory.c_str(), 0755) != 0 && errno != EEXIST) {
            return false;
        }
    }
    return true;
}

inline bool WriteAll(int fd, const std::string& data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t written = ::write(fd, data.data() + offset, data.size() - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (written == 0) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

inline bool WriteHealthFile(const std::string& path, const HealthRecord& record,
                            std::string& error) {
    if (!EnsureParentDirectory(path)) {
        error = "cannot create parent directory for " + path;
        return false;
    }
    const std::string payload = BuildHealthPayload(record);
    const std::string temporary =
        path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0 && errno == EEXIST) {
        (void)::unlink(temporary.c_str());
        fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    }
    if (fd < 0) {
        error = "open " + temporary + ": " + std::strerror(errno);
        return false;
    }
    if (!WriteAll(fd, payload)) {
        const int saved = errno;
        (void)::close(fd);
        (void)::unlink(temporary.c_str());
        error = "write " + temporary + ": " + std::strerror(saved);
        return false;
    }
    if (::fsync(fd) != 0) {
        const int saved = errno;
        (void)::close(fd);
        (void)::unlink(temporary.c_str());
        error = "fsync " + temporary + ": " + std::strerror(saved);
        return false;
    }
    if (::close(fd) != 0) {
        const int saved = errno;
        (void)::unlink(temporary.c_str());
        error = "close " + temporary + ": " + std::strerror(saved);
        return false;
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        const int saved = errno;
        (void)::unlink(temporary.c_str());
        error = "rename " + temporary + " -> " + path + ": " + std::strerror(saved);
        return false;
    }
    const auto slash = path.find_last_of('/');
    const std::string directory = slash == std::string::npos
                                      ? std::string(".")
                                      : (slash == 0 ? std::string("/") : path.substr(0, slash));
    const int directory_fd = ::open(directory.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (directory_fd >= 0) {
        (void)::fsync(directory_fd);  // 尽力而为：目录项持久化失败不改变 rename 结果。
        (void)::close(directory_fd);
    }
    return true;
}

class HealthFileWriter {
public:
    // 解析 PROBE_NDPI_HEALTH_FILE；未设置时使用 /run/probe/egress/ndpi-health.json。
    void Configure() {
        const char* value = std::getenv(kHealthFileEnv);
        path_ = value != nullptr ? std::string(value) : std::string(kDefaultHealthFile);
        enabled_ = !path_.empty();
    }

    bool Enabled() const { return enabled_; }

    const std::string& Path() const { return path_; }

    bool Write(const HealthRecord& record, std::string& error) {
        if (!enabled_) {
            return true;
        }
        return WriteHealthFile(path_, record, error);
    }

private:
    std::string path_;
    bool enabled_ = false;
};

}  // namespace ndpi_zeek
