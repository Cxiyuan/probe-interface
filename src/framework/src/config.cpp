#include "probe/config.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <system_error>
#include <vector>

#include <unistd.h>

#include <nlohmann/json.hpp>

#include "logger.hpp"

namespace probe {
namespace {

using nlohmann::json;

bool ensure_directory(const std::filesystem::path& directory, std::string& error) {
    if (directory.empty()) {
        return true;
    }
    std::error_code ec;
    if (!std::filesystem::exists(directory, ec)) {
        if (!std::filesystem::create_directories(directory, ec) || ec) {
            error = "cannot create directory " + directory.string() + ": " + ec.message();
            return false;
        }
        std::filesystem::permissions(
            directory,
            std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                std::filesystem::perms::group_exec | std::filesystem::perms::others_read |
                std::filesystem::perms::others_exec,
            std::filesystem::perm_options::replace, ec);
        if (ec) {
            error = "cannot set permissions on " + directory.string() + ": " + ec.message();
            return false;
        }
    }
    if (!std::filesystem::is_directory(directory, ec)) {
        error = "path is not a directory: " + directory.string();
        return false;
    }
    if (::access(directory.c_str(), W_OK | X_OK) != 0) {
        error = "directory is not writable: " + directory.string();
        return false;
    }
    return true;
}

bool write_text_file(const std::filesystem::path& path, const std::string& content,
                     std::string& error) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        error = "cannot write file: " + path.string();
        return false;
    }
    output.write(content.data(), static_cast<std::streamsize>(content.size()));
    output.close();
    if (!output) {
        error = "failed writing file: " + path.string();
        return false;
    }
    return true;
}

bool parse_u64(const std::string& text, std::uint64_t& out) {
    if (text.empty()) {
        return false;
    }
    std::uint64_t value = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    if (result.ec != std::errc() || result.ptr != end) {
        return false;
    }
    out = value;
    return true;
}

bool only_keys(const json& object, std::initializer_list<const char*> allowed,
               const std::string& context, std::string& error) {
    for (auto it = object.begin(); it != object.end(); ++it) {
        bool found = false;
        for (const char* key : allowed) {
            if (it.key() == key) {
                found = true;
                break;
            }
        }
        if (!found) {
            error = context + ": unknown key \"" + it.key() + "\"";
            return false;
        }
    }
    return true;
}

bool get_string(const json& object, const char* key, std::string& out,
                const std::string& context, std::string& error) {
    if (!object.contains(key)) {
        return true;
    }
    const auto& value = object.at(key);
    if (!value.is_string()) {
        error = context + "." + key + " must be a string";
        return false;
    }
    out = value.get<std::string>();
    return true;
}

bool get_bool(const json& object, const char* key, bool& out, const std::string& context,
              std::string& error) {
    if (!object.contains(key)) {
        return true;
    }
    const auto& value = object.at(key);
    if (!value.is_boolean()) {
        error = context + "." + key + " must be a boolean";
        return false;
    }
    out = value.get<bool>();
    return true;
}

bool get_uint(const json& object, const char* key, std::uint64_t min_value,
              std::uint64_t max_value, std::uint64_t& out, const std::string& context,
              std::string& error) {
    if (!object.contains(key)) {
        return true;
    }
    const auto& value = object.at(key);
    std::uint64_t parsed = 0;
    if (value.is_number_unsigned()) {
        parsed = value.get<std::uint64_t>();
    } else if (value.is_number_integer()) {
        const auto signed_value = value.get<std::int64_t>();
        if (signed_value < 0) {
            error = context + "." + key + " must be a non-negative integer";
            return false;
        }
        parsed = static_cast<std::uint64_t>(signed_value);
    } else {
        error = context + "." + key + " must be an integer";
        return false;
    }
    if (parsed < min_value || parsed > max_value) {
        error = context + "." + key + " is out of range [" + std::to_string(min_value) + ", " +
                std::to_string(max_value) + "]";
        return false;
    }
    out = parsed;
    return true;
}

bool apply_engine_endpoints(const json& engines, DispatchConfig& dispatch, std::string& error) {
    if (!engines.is_object()) {
        error = "config.dispatch.engines must be an object";
        return false;
    }
    if (!only_keys(engines, {"zeek"}, "config.dispatch.engines", error)) {
        return false;
    }
    for (auto it = engines.begin(); it != engines.end(); ++it) {
        Engine engine = Engine::kZeek;
        if (!engine_from_name(it.key(), engine)) {
            error = "config.dispatch.engines: unknown engine \"" + it.key() + "\"";
            return false;
        }
        if (!it.value().is_object()) {
            error = "config.dispatch.engines." + it.key() + " must be an object";
            return false;
        }
        const std::string context = "config.dispatch.engines." + it.key();
        if (!only_keys(it.value(), {"veth", "peer", "netns", "netns_pidfile"}, context,
                       error)) {
            return false;
        }
        auto& endpoint = dispatch.endpoints[engine_index(engine)];
        if (!get_string(it.value(), "veth", endpoint.veth, context, error)) {
            return false;
        }
        if (!get_string(it.value(), "peer", endpoint.peer, context, error)) {
            return false;
        }
        if (!get_string(it.value(), "netns", endpoint.netns, context, error)) {
            return false;
        }
        if (!get_string(it.value(), "netns_pidfile", endpoint.netns_pidfile, context, error)) {
            return false;
        }
        if (!endpoint.netns.empty() && !endpoint.netns_pidfile.empty()) {
            error = context + ": netns and netns_pidfile are mutually exclusive";
            return false;
        }
    }
    return true;
}

bool has_control_character(const std::string& text) {
    for (const char value : text) {
        const auto byte = static_cast<unsigned char>(value);
        if (byte < 0x20 || byte == 0x7f) {
            return true;
        }
    }
    return false;
}

bool valid_netns_target(const std::string& target) {
    if (target.empty() || target == "." || target == ".." || target.size() > 64 ||
        target.find('/') != std::string::npos || has_control_character(target)) {
        return false;
    }
    std::uint64_t pid = 0;
    if (parse_u64(target, pid)) {
        return pid > 0 && pid <= static_cast<std::uint64_t>(2147483647);
    }
    return true;  // 命名 netns
}

bool apply_json(const json& root, AppConfig& config, std::string& error) {
    if (!root.is_object()) {
        error = "config root must be a JSON object";
        return false;
    }
    if (!only_keys(root,
                   {"capture", "filter", "flow", "store", "dispatch", "spool",
                    "connector_state", "ndpi", "suricata", "api", "platform", "log"},
                   "config", error)) {
        return false;
    }

    if (root.contains("capture")) {
        const auto& section = root.at("capture");
        if (!section.is_object()) {
            error = "config.capture must be an object";
            return false;
        }
        if (!only_keys(section, {"interface", "snaplen", "promiscuous"}, "config.capture",
                       error)) {
            return false;
        }
        if (!get_string(section, "interface", config.capture.interface_name, "config.capture",
                        error)) {
            return false;
        }
        std::uint64_t snaplen = config.capture.snaplen;
        if (!get_uint(section, "snaplen", 64, 262144, snaplen, "config.capture", error)) {
            return false;
        }
        config.capture.snaplen = static_cast<std::uint32_t>(snaplen);
        if (!get_bool(section, "promiscuous", config.capture.promiscuous, "config.capture",
                      error)) {
            return false;
        }
    }

    if (root.contains("filter")) {
        const auto& section = root.at("filter");
        if (!section.is_object()) {
            error = "config.filter must be an object";
            return false;
        }
        if (!only_keys(section, {"default_allow_when_empty", "max_rules"}, "config.filter",
                       error)) {
            return false;
        }
        if (!get_bool(section, "default_allow_when_empty",
                      config.filter.default_allow_when_empty, "config.filter", error)) {
            return false;
        }
        std::uint64_t max_rules = config.filter.max_rules;
        if (!get_uint(section, "max_rules", 1, 1000000, max_rules, "config.filter", error)) {
            return false;
        }
        config.filter.max_rules = static_cast<std::size_t>(max_rules);
    }

    if (root.contains("flow")) {
        const auto& section = root.at("flow");
        if (!section.is_object()) {
            error = "config.flow must be an object";
            return false;
        }
        if (!only_keys(section,
                       {"max_flows", "tcp_idle_timeout_ms", "udp_idle_timeout_ms",
                        "deny_cache_ttl_ms", "deny_cache_max_entries", "capacity_policy",
                        "internal_error_policy", "fragment_window_ms", "fragment_max_entries",
                        "fragment_max_bytes"},
                       "config.flow", error)) {
            return false;
        }
        std::uint64_t max_flows = config.flow.max_flows;
        if (!get_uint(section, "max_flows", 1, 1000000, max_flows, "config.flow", error)) {
            return false;
        }
        config.flow.max_flows = static_cast<std::size_t>(max_flows);
        std::uint64_t tcp_timeout = config.flow.tcp_idle_timeout_ms;
        if (!get_uint(section, "tcp_idle_timeout_ms", 1, 86400000, tcp_timeout, "config.flow",
                      error)) {
            return false;
        }
        config.flow.tcp_idle_timeout_ms = static_cast<std::uint32_t>(tcp_timeout);
        std::uint64_t udp_timeout = config.flow.udp_idle_timeout_ms;
        if (!get_uint(section, "udp_idle_timeout_ms", 1, 86400000, udp_timeout, "config.flow",
                      error)) {
            return false;
        }
        config.flow.udp_idle_timeout_ms = static_cast<std::uint32_t>(udp_timeout);
        std::uint64_t deny_ttl = config.flow.deny_cache_ttl_ms;
        if (!get_uint(section, "deny_cache_ttl_ms", 1, 3600000, deny_ttl, "config.flow",
                      error)) {
            return false;
        }
        config.flow.deny_cache_ttl_ms = static_cast<std::uint32_t>(deny_ttl);
        std::uint64_t deny_entries = config.flow.deny_cache_max_entries;
        if (!get_uint(section, "deny_cache_max_entries", 1, 1000000, deny_entries, "config.flow",
                      error)) {
            return false;
        }
        config.flow.deny_cache_max_entries = static_cast<std::size_t>(deny_entries);
        std::string capacity_policy = flow_policy_name(config.flow.capacity_policy);
        if (!get_string(section, "capacity_policy", capacity_policy, "config.flow", error)) {
            return false;
        }
        if (!flow_policy_from_name(capacity_policy, config.flow.capacity_policy)) {
            error = "config.flow.capacity_policy must be fail_closed or fail_open";
            return false;
        }
        std::string internal_policy = flow_policy_name(config.flow.internal_error_policy);
        if (!get_string(section, "internal_error_policy", internal_policy, "config.flow",
                        error)) {
            return false;
        }
        if (!flow_policy_from_name(internal_policy, config.flow.internal_error_policy)) {
            error = "config.flow.internal_error_policy must be fail_closed or fail_open";
            return false;
        }
        std::uint64_t fragment_window = config.flow.fragment_window_ms;
        if (!get_uint(section, "fragment_window_ms", 1, 60000, fragment_window, "config.flow",
                      error)) {
            return false;
        }
        config.flow.fragment_window_ms = static_cast<std::uint32_t>(fragment_window);
        std::uint64_t fragment_entries = config.flow.fragment_max_entries;
        if (!get_uint(section, "fragment_max_entries", 1, 1000000, fragment_entries,
                      "config.flow", error)) {
            return false;
        }
        config.flow.fragment_max_entries = static_cast<std::size_t>(fragment_entries);
        std::uint64_t fragment_bytes = config.flow.fragment_max_bytes;
        if (!get_uint(section, "fragment_max_bytes", 1024, 268435456, fragment_bytes,
                      "config.flow", error)) {
            return false;
        }
        config.flow.fragment_max_bytes = static_cast<std::size_t>(fragment_bytes);
    }

    if (root.contains("store")) {
        const auto& section = root.at("store");
        if (!section.is_object()) {
            error = "config.store must be an object";
            return false;
        }
        if (!only_keys(section, {"path"}, "config.store", error)) {
            return false;
        }
        if (!get_string(section, "path", config.store.path, "config.store", error)) {
            return false;
        }
    }

    if (root.contains("dispatch")) {
        const auto& section = root.at("dispatch");
        if (!section.is_object()) {
            error = "config.dispatch must be an object";
            return false;
        }
        if (!only_keys(section,
                       {"engines", "queue_capacity", "health_interval_ms",
                        "send_error_degrade_threshold", "veth_mtu", "create_veth"},
                       "config.dispatch", error)) {
            return false;
        }
        if (section.contains("engines")) {
            if (!apply_engine_endpoints(section.at("engines"), config.dispatch, error)) {
                return false;
            }
        }
        std::uint64_t queue_capacity = config.dispatch.queue_capacity;
        if (!get_uint(section, "queue_capacity", 1, 1000000, queue_capacity, "config.dispatch",
                      error)) {
            return false;
        }
        config.dispatch.queue_capacity = static_cast<std::size_t>(queue_capacity);
        std::uint64_t health_interval = static_cast<std::uint64_t>(config.dispatch.health_interval_ms);
        if (!get_uint(section, "health_interval_ms", 100, 60000, health_interval,
                      "config.dispatch", error)) {
            return false;
        }
        config.dispatch.health_interval_ms = static_cast<std::int32_t>(health_interval);
        std::uint64_t degrade_threshold =
            static_cast<std::uint64_t>(config.dispatch.send_error_degrade_threshold);
        if (!get_uint(section, "send_error_degrade_threshold", 1, 1000, degrade_threshold,
                      "config.dispatch", error)) {
            return false;
        }
        config.dispatch.send_error_degrade_threshold = static_cast<std::int32_t>(degrade_threshold);
        std::uint64_t veth_mtu = config.dispatch.veth_mtu;
        if (!get_uint(section, "veth_mtu", 0, 65535, veth_mtu, "config.dispatch", error)) {
            return false;
        }
        config.dispatch.veth_mtu = static_cast<std::uint32_t>(veth_mtu);
        if (!get_bool(section, "create_veth", config.dispatch.create_veth, "config.dispatch",
                      error)) {
            return false;
        }
    }

    if (root.contains("spool")) {
        const auto& section = root.at("spool");
        if (!section.is_object()) {
            error = "config.spool must be an object";
            return false;
        }
        if (!only_keys(section,
                       {"enabled", "path", "handoff_enabled", "handoff_dir", "handoff_gid",
                        "max_bytes", "segment_bytes", "segment_interval_ms", "retention_ms",
                        "min_free_bytes", "queue_capacity", "queue_bytes",
                        "recovery_interval_ms"},
                       "config.spool", error)) {
            return false;
        }
        if (!get_bool(section, "enabled", config.spool.enabled, "config.spool", error)) {
            return false;
        }
        if (!get_string(section, "path", config.spool.path, "config.spool", error)) {
            return false;
        }
        if (!get_bool(section, "handoff_enabled", config.spool.handoff_enabled, "config.spool",
                      error)) {
            return false;
        }
        if (!get_string(section, "handoff_dir", config.spool.handoff_dir, "config.spool",
                        error)) {
            return false;
        }
        std::uint64_t handoff_gid = config.spool.handoff_gid;
        if (!get_uint(section, "handoff_gid", 0, 2147483647, handoff_gid, "config.spool",
                      error)) {
            return false;
        }
        config.spool.handoff_gid = static_cast<std::uint32_t>(handoff_gid);
        std::uint64_t max_bytes = config.spool.max_bytes;
        if (!get_uint(section, "max_bytes", 1048576, 1099511627776ULL, max_bytes, "config.spool",
                      error)) {
            return false;
        }
        config.spool.max_bytes = max_bytes;
        std::uint64_t segment_bytes = config.spool.segment_bytes;
        if (!get_uint(section, "segment_bytes", 65536, 1099511627776ULL, segment_bytes,
                      "config.spool", error)) {
            return false;
        }
        config.spool.segment_bytes = segment_bytes;
        std::uint64_t segment_interval = config.spool.segment_interval_ms;
        if (!get_uint(section, "segment_interval_ms", 100, 3600000, segment_interval,
                      "config.spool", error)) {
            return false;
        }
        config.spool.segment_interval_ms = static_cast<std::uint32_t>(segment_interval);
        std::uint64_t retention = config.spool.retention_ms;
        if (!get_uint(section, "retention_ms", 1000, 86400000, retention, "config.spool",
                      error)) {
            return false;
        }
        config.spool.retention_ms = static_cast<std::uint32_t>(retention);
        std::uint64_t min_free = config.spool.min_free_bytes;
        if (!get_uint(section, "min_free_bytes", 0, 1099511627776ULL, min_free, "config.spool",
                      error)) {
            return false;
        }
        config.spool.min_free_bytes = min_free;
        std::uint64_t queue_capacity = config.spool.queue_capacity;
        if (!get_uint(section, "queue_capacity", 1, 1000000, queue_capacity, "config.spool",
                      error)) {
            return false;
        }
        config.spool.queue_capacity = static_cast<std::size_t>(queue_capacity);
        std::uint64_t queue_bytes = config.spool.queue_bytes;
        if (!get_uint(section, "queue_bytes", 1024, 1073741824, queue_bytes, "config.spool",
                      error)) {
            return false;
        }
        config.spool.queue_bytes = static_cast<std::size_t>(queue_bytes);
        std::uint64_t recovery_interval = config.spool.recovery_interval_ms;
        if (!get_uint(section, "recovery_interval_ms", 50, 60000, recovery_interval,
                      "config.spool", error)) {
            return false;
        }
        config.spool.recovery_interval_ms = static_cast<std::uint32_t>(recovery_interval);
    }

    if (root.contains("connector_state")) {
        const auto& section = root.at("connector_state");
        if (!section.is_object()) {
            error = "config.connector_state must be an object";
            return false;
        }
        if (!only_keys(section, {"enabled", "state_file", "stale_ms", "control_business"},
                       "config.connector_state", error)) {
            return false;
        }
        auto& connector_state = config.api.connector_state;
        if (!get_bool(section, "enabled", connector_state.enabled, "config.connector_state",
                      error)) {
            return false;
        }
        if (!get_string(section, "state_file", connector_state.state_file,
                        "config.connector_state", error)) {
            return false;
        }
        std::uint64_t stale_ms = connector_state.stale_ms;
        if (!get_uint(section, "stale_ms", kMinConnectorStateStaleMs,
                      kMaxConnectorStateStaleMs, stale_ms, "config.connector_state", error)) {
            return false;
        }
        connector_state.stale_ms = static_cast<std::uint32_t>(stale_ms);
        if (!get_bool(section, "control_business", connector_state.control_business,
                      "config.connector_state", error)) {
            return false;
        }
    }

    if (root.contains("ndpi")) {
        const auto& section = root.at("ndpi");
        if (!section.is_object()) {
            error = "config.ndpi must be an object";
            return false;
        }
        if (!only_keys(section, {"enabled", "health_file", "stale_ms"}, "config.ndpi",
                       error)) {
            return false;
        }
        auto& ndpi = config.api.ndpi;
        if (!get_bool(section, "enabled", ndpi.enabled, "config.ndpi", error)) {
            return false;
        }
        if (!get_string(section, "health_file", ndpi.health_file, "config.ndpi", error)) {
            return false;
        }
        std::uint64_t stale_ms = ndpi.stale_ms;
        if (!get_uint(section, "stale_ms", kMinNdpiHealthStaleMs, kMaxNdpiHealthStaleMs,
                      stale_ms, "config.ndpi", error)) {
            return false;
        }
        ndpi.stale_ms = static_cast<std::uint32_t>(stale_ms);
    }

    if (root.contains("suricata")) {
        const auto& section = root.at("suricata");
        if (!section.is_object()) {
            error = "config.suricata must be an object";
            return false;
        }
        if (!only_keys(section, {"enabled"}, "config.suricata", error)) {
            return false;
        }
        if (!get_bool(section, "enabled", config.api.suricata.enabled, "config.suricata",
                      error)) {
            return false;
        }
    }

    if (root.contains("api")) {
        const auto& section = root.at("api");
        if (!section.is_object()) {
            error = "config.api must be an object";
            return false;
        }
        if (!only_keys(section, {"host", "port", "max_body_bytes", "token"}, "config.api",
                       error)) {
            return false;
        }
        if (!get_string(section, "host", config.api.host, "config.api", error)) {
            return false;
        }
        if (!get_string(section, "token", config.api.token, "config.api", error)) {
            return false;
        }
        std::uint64_t port = config.api.port;
        if (!get_uint(section, "port", 1, 65535, port, "config.api", error)) {
            return false;
        }
        config.api.port = static_cast<std::uint16_t>(port);
        std::uint64_t max_body = config.api.max_body_bytes;
        if (!get_uint(section, "max_body_bytes", 1024, std::uint64_t{16} * 1024 * 1024, max_body,
                      "config.api", error)) {
            return false;
        }
        config.api.max_body_bytes = static_cast<std::size_t>(max_body);
    }

    if (root.contains("platform")) {
        const auto& section = root.at("platform");
        if (!section.is_object()) {
            error = "config.platform must be an object";
            return false;
        }
        if (!only_keys(section, {"sysfs_root"}, "config.platform", error)) {
            return false;
        }
        if (!get_string(section, "sysfs_root", config.platform.sysfs_root, "config.platform",
                        error)) {
            return false;
        }
    }

    if (root.contains("log")) {
        const auto& section = root.at("log");
        if (!section.is_object()) {
            error = "config.log must be an object";
            return false;
        }
        if (!only_keys(section, {"level"}, "config.log", error)) {
            return false;
        }
        std::string level;
        if (section.contains("level")) {
            if (!get_string(section, "level", level, "config.log", error)) {
                return false;
            }
            LogLevel parsed = LogLevel::kInfo;
            if (!parse_log_level(level, parsed)) {
                error = "config.log.level: unknown level \"" + level + "\"";
                return false;
            }
            config.log_level = parsed;
        }
    }

    return true;
}

bool validate_config(const AppConfig& config, std::string& error) {
    const auto valid_veth_name = [](const std::string& name) {
        if (name.empty() || name.size() > 15 || name == "." || name == "..") {
            return false;
        }
        for (const char c : name) {
            if (c == '/' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0') {
                return false;
            }
        }
        return true;
    };

    if (config.capture.interface_name.empty()) {
        error =
            "capture interface is required: use --iface <name|any> or set capture.interface in "
            "the config file";
        return false;
    }
    if (config.capture.snaplen < 64 || config.capture.snaplen > 262144) {
        error = "capture.snaplen is out of range [64, 262144]";
        return false;
    }
    if (config.filter.max_rules == 0 || config.filter.max_rules > 1000000) {
        error = "filter.max_rules is out of range [1, 1000000]";
        return false;
    }
    if (config.flow.max_flows == 0 || config.flow.max_flows > 1000000) {
        error = "flow.max_flows is out of range [1, 1000000]";
        return false;
    }
    if (config.flow.tcp_idle_timeout_ms == 0 || config.flow.tcp_idle_timeout_ms > 86400000 ||
        config.flow.udp_idle_timeout_ms == 0 || config.flow.udp_idle_timeout_ms > 86400000) {
        error = "flow idle timeouts are out of range [1, 86400000] ms";
        return false;
    }
    if (config.flow.deny_cache_ttl_ms == 0 || config.flow.deny_cache_ttl_ms > 3600000 ||
        config.flow.deny_cache_max_entries == 0 ||
        config.flow.deny_cache_max_entries > 1000000) {
        error = "flow deny cache settings are out of range";
        return false;
    }
    if (config.flow.fragment_window_ms == 0 || config.flow.fragment_window_ms > 60000 ||
        config.flow.fragment_max_entries == 0 || config.flow.fragment_max_entries > 1000000 ||
        config.flow.fragment_max_bytes < 1024 ||
        config.flow.fragment_max_bytes > 268435456) {
        error = "flow fragment buffer settings are out of range";
        return false;
    }
    if (config.store.path.empty()) {
        error = "store.path must not be empty";
        return false;
    }
    if (config.spool.enabled) {
        if (config.spool.path.empty()) {
            error = "spool.path must not be empty";
            return false;
        }
        if (has_control_character(config.spool.path)) {
            error = "spool.path must not contain control characters";
            return false;
        }
    }
    if (config.spool.handoff_enabled) {
        if (!config.spool.enabled) {
            error = "spool.handoff_enabled requires spool.enabled (handoff mirrors spool segments)";
            return false;
        }
        if (config.spool.handoff_dir.empty()) {
            error = "spool.handoff_dir must not be empty when spool.handoff_enabled is true";
            return false;
        }
        if (has_control_character(config.spool.handoff_dir)) {
            error = "spool.handoff_dir must not contain control characters";
            return false;
        }
        if (std::filesystem::path(config.spool.handoff_dir).lexically_normal() ==
            std::filesystem::path(config.spool.path).lexically_normal()) {
            error = "spool.handoff_dir must differ from spool.path";
            return false;
        }
    }
    if (config.spool.handoff_gid > 2147483647U) {
        error = "spool.handoff_gid is out of range [0, 2147483647]";
        return false;
    }
    if (config.spool.max_bytes < 1048576 || config.spool.max_bytes > 1099511627776ULL) {
        error = "spool.max_bytes is out of range [1048576, 1099511627776]";
        return false;
    }
    if (config.spool.segment_bytes < 65536 ||
        config.spool.segment_bytes > 1099511627776ULL) {
        error = "spool.segment_bytes is out of range [65536, 1099511627776]";
        return false;
    }
    if (config.spool.segment_bytes > config.spool.max_bytes) {
        error = "spool.segment_bytes must not exceed spool.max_bytes";
        return false;
    }
    if (config.spool.segment_interval_ms < 100 || config.spool.segment_interval_ms > 3600000) {
        error = "spool.segment_interval_ms is out of range [100, 3600000]";
        return false;
    }
    if (config.spool.retention_ms < 1000 || config.spool.retention_ms > 86400000) {
        error = "spool.retention_ms is out of range [1000, 86400000]";
        return false;
    }
    if (config.spool.min_free_bytes > 1099511627776ULL) {
        error = "spool.min_free_bytes is out of range [0, 1099511627776]";
        return false;
    }
    if (config.spool.queue_capacity == 0 || config.spool.queue_capacity > 1000000) {
        error = "spool.queue_capacity is out of range [1, 1000000]";
        return false;
    }
    if (config.spool.queue_bytes < 1024 || config.spool.queue_bytes > 1073741824) {
        error = "spool.queue_bytes is out of range [1024, 1073741824]";
        return false;
    }
    if (config.spool.recovery_interval_ms < 50 || config.spool.recovery_interval_ms > 60000) {
        error = "spool.recovery_interval_ms is out of range [50, 60000]";
        return false;
    }
    if (config.dispatch.queue_capacity == 0 || config.dispatch.queue_capacity > 1000000) {
        error = "dispatch.queue_capacity is out of range [1, 1000000]";
        return false;
    }
    if (config.dispatch.health_interval_ms < 100 || config.dispatch.health_interval_ms > 60000) {
        error = "dispatch.health_interval_ms is out of range [100, 60000]";
        return false;
    }
    if (config.dispatch.send_error_degrade_threshold < 1 ||
        config.dispatch.send_error_degrade_threshold > 1000) {
        error = "dispatch.send_error_degrade_threshold is out of range [1, 1000]";
        return false;
    }
    if (config.dispatch.veth_mtu > 65535) {
        error = "dispatch.veth_mtu is out of range [0, 65535]";
        return false;
    }
    for (std::size_t i = 0; i < kEngineCount; ++i) {
        const auto& endpoint = config.dispatch.endpoints[i];
        if (endpoint.veth.empty()) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": veth name must not be empty";
            return false;
        }
        if (endpoint.peer.empty()) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": peer name must not be empty";
            return false;
        }
        if (!valid_veth_name(endpoint.veth) || !valid_veth_name(endpoint.peer)) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": veth/peer name must be 1..15 chars, no '/' or whitespace";
            return false;
        }
        for (std::size_t j = 0; j < i; ++j) {
            const auto& other = config.dispatch.endpoints[j];
            if (endpoint.veth == other.veth || endpoint.veth == other.peer ||
                endpoint.peer == other.veth || endpoint.peer == other.peer) {
                error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                        ": veth names duplicate another engine";
                return false;
            }
        }
        if (endpoint.veth == endpoint.peer) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": veth and peer names must differ";
            return false;
        }
        if (!endpoint.netns.empty() && !endpoint.netns_pidfile.empty()) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": netns and netns_pidfile are mutually exclusive";
            return false;
        }
        if (!endpoint.netns.empty() && !valid_netns_target(endpoint.netns)) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": netns must be a PID or a netns name (1..64 chars, no '/')";
            return false;
        }
        if (!endpoint.netns_pidfile.empty() &&
            (endpoint.netns_pidfile.front() != '/' ||
             has_control_character(endpoint.netns_pidfile))) {
            error = std::string("dispatch engine ") + engine_name(static_cast<Engine>(i)) +
                    ": netns_pidfile must be an absolute path without control characters";
            return false;
        }
    }
    const auto& connector_state = config.api.connector_state;
    if (connector_state.enabled && connector_state.state_file.empty()) {
        error = "connector_state.state_file must not be empty when enabled";
        return false;
    }
    if (!connector_state.state_file.empty()) {
        if (connector_state.state_file.size() > 4096) {
            error = "connector_state.state_file is too long (max 4096 bytes)";
            return false;
        }
        if (connector_state.state_file.front() != '/') {
            error = "connector_state.state_file must be an absolute path";
            return false;
        }
        if (has_control_character(connector_state.state_file)) {
            error = "connector_state.state_file must not contain control characters";
            return false;
        }
        if (connector_state.state_file.back() == '/') {
            error = "connector_state.state_file must name a file, not a directory";
            return false;
        }
    }
    if (connector_state.stale_ms < kMinConnectorStateStaleMs ||
        connector_state.stale_ms > kMaxConnectorStateStaleMs) {
        error = "connector_state.stale_ms is out of range [" +
                std::to_string(kMinConnectorStateStaleMs) + ", " +
                std::to_string(kMaxConnectorStateStaleMs) + "]";
        return false;
    }
    // M2b：nDPI 插件健康文件只读观测；路径校验与 connector_state.state_file 一致。
    const auto& ndpi = config.api.ndpi;
    if (ndpi.enabled && ndpi.health_file.empty()) {
        error = "ndpi.health_file must not be empty when enabled";
        return false;
    }
    if (!ndpi.health_file.empty()) {
        if (ndpi.health_file.size() > 4096) {
            error = "ndpi.health_file is too long (max 4096 bytes)";
            return false;
        }
        if (ndpi.health_file.front() != '/') {
            error = "ndpi.health_file must be an absolute path";
            return false;
        }
        if (has_control_character(ndpi.health_file)) {
            error = "ndpi.health_file must not contain control characters";
            return false;
        }
        if (ndpi.health_file.back() == '/') {
            error = "ndpi.health_file must name a file, not a directory";
            return false;
        }
    }
    if (ndpi.stale_ms < kMinNdpiHealthStaleMs || ndpi.stale_ms > kMaxNdpiHealthStaleMs) {
        error = "ndpi.stale_ms is out of range [" + std::to_string(kMinNdpiHealthStaleMs) +
                ", " + std::to_string(kMaxNdpiHealthStaleMs) + "]";
        return false;
    }
    // suricata.enabled=true 但 spool.handoff_enabled=false 是允许的配置组合：
    // 健康接口报 modules.suricata.state=misconfigured，进程照常启动（不崩）。
    // probe 不管理/监控外部 Suricata 容器，因此这里没有更多可校验项。
    if (config.api.host != "127.0.0.1") {
        error = "api.host must be 127.0.0.1: v1 API only listens on loopback";
        return false;
    }
    if (config.api.port == 0) {
        error = "api.port must be in range [1, 65535]";
        return false;
    }
    if (config.api.max_body_bytes < 1024 ||
        config.api.max_body_bytes > std::size_t{16} * 1024 * 1024) {
        error = "api.max_body_bytes is out of range [1024, 16777216]";
        return false;
    }
    if (!config.api.token.empty()) {
        if (config.api.token.size() < 16 || config.api.token.size() > 512) {
            error = "api.token must be 16..512 bytes when set";
            return false;
        }
        for (const char value : config.api.token) {
            const auto byte = static_cast<unsigned char>(value);
            if (byte < 0x21 || byte > 0x7e) {
                error = "api.token must contain printable non-space ASCII characters only";
                return false;
            }
        }
    }
    if (config.platform.sysfs_root.empty()) {
        error = "platform.sysfs_root must not be empty";
        return false;
    }
    return true;
}

}  // namespace

std::string root_privilege_error(std::uint64_t euid) {
    if (euid == 0) {
        return {};
    }
    return "probe must run as root (euid=0); current euid=" + std::to_string(euid);
}

bool parse_cli(int argc, char** argv, CliOptions& options, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::string option = argv[i];
        std::string inline_value;
        bool has_inline_value = false;
        if (option.rfind("--", 0) == 0) {
            const auto equals = option.find('=');
            if (equals != std::string::npos) {
                inline_value = option.substr(equals + 1);
                option.resize(equals);
                has_inline_value = true;
            }
        }

        auto take_value = [&](std::string& out) -> bool {
            if (has_inline_value) {
                out = inline_value;
            } else {
                if (i + 1 >= argc) {
                    error = "option " + option + " requires a value";
                    return false;
                }
                out = argv[++i];
            }
            if (out.empty()) {
                error = "option " + option + " requires a non-empty value";
                return false;
            }
            return true;
        };

        auto reject_value = [&]() -> bool {
            if (has_inline_value) {
                error = "option " + option + " does not take a value";
                return false;
            }
            return true;
        };

        if (option == "--help" || option == "-h") {
            if (!reject_value()) {
                return false;
            }
            options.help = true;
        } else if (option == "--version") {
            if (!reject_value()) {
                return false;
            }
            options.version = true;
        } else if (option == "--print-config") {
            if (!reject_value()) {
                return false;
            }
            options.print_config = true;
        } else if (option == "--check-config") {
            if (!take_value(options.check_config_path)) {
                return false;
            }
        } else if (option == "--config") {
            if (!take_value(options.config_path)) {
                return false;
            }
        } else if (option == "--iface" || option == "--interface") {
            if (!take_value(options.iface)) {
                return false;
            }
        } else if (option == "--db") {
            if (!take_value(options.db_path)) {
                return false;
            }
        } else if (option == "--api") {
            std::string endpoint;
            if (!take_value(endpoint)) {
                return false;
            }
            const auto colon = endpoint.rfind(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= endpoint.size()) {
                error = "--api expects <host>:<port>, e.g. 127.0.0.1:8787";
                return false;
            }
            std::uint64_t port = 0;
            if (!parse_u64(endpoint.substr(colon + 1), port) || port < 1 || port > 65535) {
                error = "--api port must be in range [1, 65535]";
                return false;
            }
            options.api_host = endpoint.substr(0, colon);
            options.api_port = static_cast<std::uint16_t>(port);
        } else if (option == "--sysfs-root") {
            if (!take_value(options.sysfs_root)) {
                return false;
            }
        } else if (option == "--log-level") {
            if (!take_value(options.log_level)) {
                return false;
            }
            LogLevel level = LogLevel::kInfo;
            if (!parse_log_level(options.log_level, level)) {
                error = "--log-level: unknown level \"" + options.log_level + "\"";
                return false;
            }
        } else {
            error = "unknown option: " + option;
            return false;
        }
    }
    return true;
}

bool load_config(const CliOptions& options, AppConfig& config, std::string& error) {
    config = AppConfig{};

    const bool explicit_config = !uses_default_config_file(options);
    const std::string config_path_text =
        explicit_config ? options.config_path : std::string(kDefaultConfigPath);
    const std::filesystem::path config_path(config_path_text);

    if (!ensure_directory(config_path.parent_path(), error)) {
        return false;
    }

    std::error_code ec;
    const bool config_exists = std::filesystem::exists(config_path, ec);
    if (ec) {
        error = "cannot stat config file " + config_path_text + ": " + ec.message();
        return false;
    }

    if (config_exists) {
        std::ifstream input(config_path);
        if (!input) {
            error = "cannot open config file: " + config_path_text;
            return false;
        }
        json root;
        try {
            input >> root;
        } catch (const std::exception& ex) {
            error = "config parse error: " + std::string(ex.what());
            return false;
        }
        if (!apply_json(root, config, error)) {
            return false;
        }
    } else if (explicit_config) {
        error = "config file not found: " + config_path_text;
        return false;
    } else {
        // 默认配置不存在：生成一份完整默认 JSON（内容 = 内置默认值），不覆盖已存在文件。
        std::string generated;
        if (!config_to_json(config, generated, error)) {
            return false;
        }
        if (!write_text_file(config_path, generated, error)) {
            return false;
        }
        std::filesystem::permissions(
            config_path,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                std::filesystem::perms::group_read | std::filesystem::perms::others_read,
            std::filesystem::perm_options::replace, ec);  // 权限失败不阻塞启动
    }

    if (!options.iface.empty()) {
        config.capture.interface_name = options.iface;
    }
    if (!options.db_path.empty()) {
        config.store.path = options.db_path;
    }
    if (!options.api_host.empty()) {
        config.api.host = options.api_host;
    }
    if (options.api_port != 0) {
        config.api.port = options.api_port;
    }
    if (!options.sysfs_root.empty()) {
        config.platform.sysfs_root = options.sysfs_root;
    }
    if (!options.log_level.empty()) {
        LogLevel level = LogLevel::kInfo;
        if (!parse_log_level(options.log_level, level)) {
            error = "invalid log level: " + options.log_level;
            return false;
        }
        config.log_level = level;
    }

    // 部署侧通常无法安全读取 root 的配置文件，因此允许用环境变量注入 token。
    // 空值不覆盖，避免空字符串意外关闭/清空已配置的 token。
    const char* env_token = std::getenv("PROBE_API_TOKEN");
    if (env_token != nullptr && env_token[0] != '\0') {
        config.api.token = env_token;
    }

    if (!config.store.path.empty()) {
        if (!ensure_directory(std::filesystem::path(config.store.path).parent_path(), error)) {
            return false;
        }
    }

    return validate_config(config, error);
}

bool check_config_file(const std::string& path, std::string& error) {
    if (path.empty()) {
        error = "config path must not be empty";
        return false;
    }
    std::ifstream input(path);
    if (!input) {
        error = "cannot open config file: " + path;
        return false;
    }
    json root;
    try {
        input >> root;
    } catch (const std::exception& ex) {
        error = "config parse error in " + path + ": " + std::string(ex.what());
        return false;
    }

    AppConfig config;
    std::string detail;
    if (!apply_json(root, config, detail)) {
        error = path + ": " + detail;
        return false;
    }
    // 与 load_config 保持一致：非空 PROBE_API_TOKEN 覆盖文件中的 token，
    // 让部署前预检覆盖环境变量注入场景。
    const char* env_token = std::getenv("PROBE_API_TOKEN");
    if (env_token != nullptr && env_token[0] != '\0') {
        config.api.token = env_token;
    }
    if (!validate_config(config, detail)) {
        error = path + ": " + detail;
        return false;
    }
    return true;
}

std::string usage_text() {
    return
        "Usage: probe [options]\n"
        "\n"
        "Options:\n"
        "  --config <path>        JSON config file (default: /xbits/etc/probe.json)\n"
        "  --iface <name|any>     Capture interface (default: any = all interfaces)\n"
        "  --db <path>            SQLite path (default: /xbits/data/filters.db)\n"
        "  --api <host:port>      API endpoint (default: 127.0.0.1:8787; host must be 127.0.0.1)\n"
        "  --sysfs-root <path>    sysfs root used by interface probes (default: /sys)\n"
        "  --log-level <level>    trace|debug|info|warn|error (default: info)\n"
        "  --print-config         Print effective configuration as JSON and exit (token redacted)\n"
        "  --check-config <path>  Validate a config file (incl. PROBE_API_TOKEN) and exit\n"
        "                         (no dirs/db, no root required)\n"
        "  --version              Print version and exit\n"
        "  -h, --help             Show this help and exit\n"
        "\n"
        "Environment:\n"
        "  PROBE_API_TOKEN        Bearer token for the local API (overrides api.token)\n"
        "\n"
        "Must run as root (euid=0), except for --help, --version and --check-config;\n"
        "/xbits/etc and /xbits/data are created as needed.\n";
}

bool config_to_json(const AppConfig& config, std::string& out, std::string& error) {
    try {
        json root;
        root["capture"]["interface"] = config.capture.interface_name;
        root["capture"]["snaplen"] = config.capture.snaplen;
        root["capture"]["promiscuous"] = config.capture.promiscuous;
        root["filter"]["default_allow_when_empty"] = config.filter.default_allow_when_empty;
        root["filter"]["max_rules"] = config.filter.max_rules;
        root["flow"]["max_flows"] = config.flow.max_flows;
        root["flow"]["tcp_idle_timeout_ms"] = config.flow.tcp_idle_timeout_ms;
        root["flow"]["udp_idle_timeout_ms"] = config.flow.udp_idle_timeout_ms;
        root["flow"]["deny_cache_ttl_ms"] = config.flow.deny_cache_ttl_ms;
        root["flow"]["deny_cache_max_entries"] = config.flow.deny_cache_max_entries;
        root["flow"]["capacity_policy"] = flow_policy_name(config.flow.capacity_policy);
        root["flow"]["internal_error_policy"] = flow_policy_name(config.flow.internal_error_policy);
        root["flow"]["fragment_window_ms"] = config.flow.fragment_window_ms;
        root["flow"]["fragment_max_entries"] = config.flow.fragment_max_entries;
        root["flow"]["fragment_max_bytes"] = config.flow.fragment_max_bytes;
        root["store"]["path"] = config.store.path;
        root["spool"]["enabled"] = config.spool.enabled;
        root["spool"]["path"] = config.spool.path;
        root["spool"]["handoff_enabled"] = config.spool.handoff_enabled;
        root["spool"]["handoff_dir"] = config.spool.handoff_dir;
        root["spool"]["handoff_gid"] = config.spool.handoff_gid;
        root["spool"]["max_bytes"] = config.spool.max_bytes;
        root["spool"]["segment_bytes"] = config.spool.segment_bytes;
        root["spool"]["segment_interval_ms"] = config.spool.segment_interval_ms;
        root["spool"]["retention_ms"] = config.spool.retention_ms;
        root["spool"]["min_free_bytes"] = config.spool.min_free_bytes;
        root["spool"]["queue_capacity"] = config.spool.queue_capacity;
        root["spool"]["queue_bytes"] = config.spool.queue_bytes;
        root["spool"]["recovery_interval_ms"] = config.spool.recovery_interval_ms;
        root["connector_state"]["enabled"] = config.api.connector_state.enabled;
        root["connector_state"]["state_file"] = config.api.connector_state.state_file;
        root["connector_state"]["stale_ms"] = config.api.connector_state.stale_ms;
        root["connector_state"]["control_business"] = config.api.connector_state.control_business;
        root["ndpi"]["enabled"] = config.api.ndpi.enabled;
        root["ndpi"]["health_file"] = config.api.ndpi.health_file;
        root["ndpi"]["stale_ms"] = config.api.ndpi.stale_ms;
        root["suricata"]["enabled"] = config.api.suricata.enabled;
        for (std::size_t i = 0; i < kEngineCount; ++i) {
            const auto engine = static_cast<Engine>(i);
            const auto& endpoint = config.dispatch.endpoints[i];
            root["dispatch"]["engines"][engine_name(engine)]["veth"] = endpoint.veth;
            root["dispatch"]["engines"][engine_name(engine)]["peer"] = endpoint.peer;
            if (!endpoint.netns.empty()) {
                root["dispatch"]["engines"][engine_name(engine)]["netns"] = endpoint.netns;
            }
            if (!endpoint.netns_pidfile.empty()) {
                root["dispatch"]["engines"][engine_name(engine)]["netns_pidfile"] =
                    endpoint.netns_pidfile;
            }
        }
        root["dispatch"]["queue_capacity"] = config.dispatch.queue_capacity;
        root["dispatch"]["health_interval_ms"] = config.dispatch.health_interval_ms;
        root["dispatch"]["send_error_degrade_threshold"] =
            config.dispatch.send_error_degrade_threshold;
        root["dispatch"]["veth_mtu"] = config.dispatch.veth_mtu;
        root["dispatch"]["create_veth"] = config.dispatch.create_veth;
        root["api"]["host"] = config.api.host;
        root["api"]["port"] = config.api.port;
        root["api"]["max_body_bytes"] = config.api.max_body_bytes;
        // 永不输出真实 token。仅在实际启用时输出不可加载的占位符，避免误当作配置复用；
        // 未启用时保持默认 JSON 不变（兼容既有全量默认配置断言）。
        if (!config.api.token.empty()) {
            root["api"]["token"] = "<redacted>";
        }
        root["platform"]["sysfs_root"] = config.platform.sysfs_root;
        root["log"]["level"] = log_level_name(config.log_level);
        out = root.dump(2);
        out.push_back('\n');
        return true;
    } catch (const std::exception& ex) {
        error = std::string("failed to serialize config: ") + ex.what();
        return false;
    }
}

}  // namespace probe
