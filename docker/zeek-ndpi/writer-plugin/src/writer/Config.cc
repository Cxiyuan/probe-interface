#include "Config.h"

#include <cerrno>
#include <cstdlib>
#include <limits>

#include "Protocol.h"

namespace probe {
namespace writer {
namespace {

constexpr std::size_t kMaxPathBytes = 100;  // sockaddr_un.sun_path is 108 incl. NUL
constexpr std::uint64_t kMaxQueueCount = 1000000;
constexpr std::uint64_t kMaxQueueBytes = 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMaxInflightFrames = 4096;
constexpr std::uint64_t kMaxInflightBytes = 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMaxCacheBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMaxCacheSegmentBytes = 16ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMaxCacheEvents = 1000000;
constexpr std::uint64_t kMaxFreeBytes = 1024ULL * 1024ULL * 1024ULL * 1024ULL;

bool parse_bool(const std::string& text, bool& out) {
    if (text == "1" || text == "T" || text == "t" || text == "true" || text == "TRUE") {
        out = true;
        return true;
    }
    if (text == "0" || text == "F" || text == "f" || text == "false" || text == "FALSE") {
        out = false;
        return true;
    }
    return false;
}

bool valid_cache_path(const std::string& path) noexcept {
    return !path.empty() && path.front() == '/' && path.size() <= 4096;
}

bool parse_u64(const std::string& text, std::uint64_t min_value, std::uint64_t max_value,
               std::uint64_t& out) {
    if (text.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != '\0') {
        return false;
    }
    if (value < min_value || value > max_value) {
        return false;
    }
    out = static_cast<std::uint64_t>(value);
    return true;
}

bool get_int(const std::map<std::string, std::string>& values, const char* key, int min_value,
             int max_value, int& out, std::string& error) {
    const auto it = values.find(key);
    if (it == values.end()) {
        return true;
    }
    std::uint64_t parsed = 0;
    if (!parse_u64(it->second, static_cast<std::uint64_t>(min_value),
                   static_cast<std::uint64_t>(max_value), parsed)) {
        error = std::string("writer option ") + key + " must be an integer in [" +
                std::to_string(min_value) + ", " + std::to_string(max_value) + "]";
        return false;
    }
    out = static_cast<int>(parsed);
    return true;
}

bool get_string(const std::map<std::string, std::string>& values, const char* key,
                std::string& out) {
    const auto it = values.find(key);
    if (it == values.end()) {
        return false;
    }
    out = it->second;
    return true;
}

}  // namespace

bool valid_stream_name(const std::string& name) noexcept {
    if (name.empty() || name.size() > 255) {
        return false;
    }
    for (const char value : name) {
        const bool allowed = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                             (value >= '0' && value <= '9') || value == '.' || value == '_' ||
                             value == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

bool valid_absolute_path(const std::string& path) noexcept {
    return !path.empty() && path.front() == '/' && path.size() <= kMaxPathBytes;
}

bool parse_client_config(const std::map<std::string, std::string>& values,
                         const std::string& stream, UdsClientConfig& out, std::string& error) {
    out = UdsClientConfig{};
    out.stream = stream;
    if (!valid_stream_name(out.stream)) {
        error = "invalid log stream name";
        return false;
    }

    if (get_string(values, "socket", out.socket_path) && out.socket_path.empty()) {
        error = "writer option socket must not be empty";
        return false;
    }
    if (!valid_absolute_path(out.socket_path)) {
        error = "writer option socket must be an absolute path (<= 100 bytes)";
        return false;
    }

    if (get_string(values, "state_file", out.state_file) && !out.state_file.empty() &&
        !valid_absolute_path(out.state_file)) {
        error = "writer option state_file must be empty or an absolute path (<= 100 bytes)";
        return false;
    }

    const auto apply_uint = [&](const char* key, std::size_t& field, std::uint64_t min_value,
                                std::uint64_t max_value) {
        const auto it = values.find(key);
        if (it == values.end()) {
            return true;
        }
        std::uint64_t number = 0;
        if (!parse_u64(it->second, min_value, max_value, number)) {
            error = std::string("writer option ") + key + " must be an integer in [" +
                    std::to_string(min_value) + ", " + std::to_string(max_value) + "]";
            return false;
        }
        field = static_cast<std::size_t>(number);
        return true;
    };

    if (!apply_uint("queue_capacity", out.queue_capacity, 1, kMaxQueueCount) ||
        !apply_uint("queue_bytes", out.queue_bytes, 1024, kMaxQueueBytes) ||
        !apply_uint("max_inflight_frames", out.max_inflight_frames, 1, kMaxInflightFrames) ||
        // A single request body can be up to kMaxRequestFrameBytes. A limit
        // below that can never admit one frame: the sender would requeue it
        // forever. Keep the configured byte window at least one max frame.
        !apply_uint("max_inflight_bytes", out.max_inflight_bytes, kMaxRequestFrameBytes,
                    kMaxInflightBytes)) {
        return false;
    }

    if (!get_int(values, "reconnect_initial_ms", 1, 60000, out.reconnect_initial_ms, error)) {
        return false;
    }
    if (!get_int(values, "reconnect_max_ms", 1, 600000, out.reconnect_max_ms, error)) {
        return false;
    }
    if (out.reconnect_max_ms < out.reconnect_initial_ms) {
        error = "reconnect_max_ms must be >= reconnect_initial_ms";
        return false;
    }
    if (!get_int(values, "connect_timeout_ms", 1, 60000, out.connect_timeout_ms, error)) {
        return false;
    }
    if (!get_int(values, "write_stall_timeout_ms", 1, 600000, out.write_stall_timeout_ms,
                 error)) {
        return false;
    }
    if (!get_int(values, "state_poll_ms", 10, 60000, out.state_poll_ms, error)) {
        return false;
    }
    if (!get_int(values, "flush_timeout_ms", 0, 600000, out.flush_timeout_ms, error)) {
        return false;
    }
    if (!get_int(values, "audit_interval_ms", 0, 3600000, out.audit_interval_ms, error)) {
        return false;
    }

    // SPK-04 cache options. Optional so the current script keeps working;
    // the defaults live in UdsClientConfig.
    const auto enabled_it = values.find("cache_enabled");
    if (enabled_it != values.end() && !parse_bool(enabled_it->second, out.cache_enabled)) {
        error = "writer option cache_enabled must be 0/1/T/F/true/false";
        return false;
    }
    if (get_string(values, "cache_root", out.cache_root)) {
        if (!valid_cache_path(out.cache_root)) {
            error = "writer option cache_root must be an absolute path";
            return false;
        }
        // Normalize trailing slashes; "/" itself would normalize to an empty
        // string and silently put the cache in /zeek/<stream>, so reject it.
        while (out.cache_root.size() > 1 && out.cache_root.back() == '/') {
            out.cache_root.pop_back();
        }
        if (out.cache_root == "/") {
            error = "writer option cache_root must not be /";
            return false;
        }
    }
    if (get_string(values, "cache_key_file", out.cache_key_file) &&
        !valid_cache_path(out.cache_key_file)) {
        error = "writer option cache_key_file must be an absolute path";
        return false;
    }
    if (!apply_uint("cache_max_bytes", out.cache_max_bytes, 1024U * 1024U,
                    kMaxCacheBytes) ||
        !apply_uint("cache_segment_bytes", out.cache_segment_bytes, 4096,
                    kMaxCacheSegmentBytes) ||
        !apply_uint("cache_segment_events", out.cache_segment_events, 1, kMaxCacheEvents) ||
        !apply_uint("cache_min_free_bytes", out.cache_min_free_bytes, 0, kMaxFreeBytes)) {
        return false;
    }
    if (!get_int(values, "state_max_age_ms", 1, 600000, out.state_max_age_ms, error)) {
        return false;
    }
    if (!get_int(values, "cache_state_check_ms", 10, 60000, out.cache_state_check_ms,
                 error)) {
        return false;
    }
    if (out.cache_segment_bytes > out.cache_max_bytes) {
        // A segment larger than the whole budget could never be committed
        // without immediately evicting itself; reject the configuration.
        error = "cache_segment_bytes must be <= cache_max_bytes";
        return false;
    }

    if (out.queue_bytes < 1024) {
        error = "queue_bytes is too small";
        return false;
    }
    return true;
}

}  // namespace writer
}  // namespace probe
