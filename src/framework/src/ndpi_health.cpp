// nDPI Zeek 插件健康观测实现（M2b，contract-v1.5.0 纯加法）。
//
// 只读 Zeek 容器内 NDPI::Zeek 插件原子写的健康文件；每个降级分支都返回可展示
// 的 detail，且绝不抛异常。读取/JSON 护栏与 connector_state 共用 state_file.hpp，
// 避免两套安全边界漂移。probe 不探活 Zeek 进程/容器，只报告最后一次心跳。

#include "probe/ndpi_health.hpp"

#include <cstdint>
#include <exception>
#include <limits>
#include <string>
#include <utility>

#include "nlohmann/json.hpp"
#include "probe/text.hpp"
#include "state_file.hpp"

namespace probe {
namespace {

using Json = nlohmann::json;
using detail::FileReadStatus;

constexpr std::size_t kMaxNdpiHealthBytes = 8192;
constexpr std::size_t kMaxNdpiHealthNesting = 32;
constexpr std::size_t kMaxVersionBytes = 128;
constexpr std::size_t kMaxRevisionBytes = 200;
constexpr std::size_t kMaxLicenseTierBytes = 64;
constexpr const char* kExpectedPlugin = "NDPI::Zeek";

}  // namespace

NdpiHealthObservation observe_ndpi_health(const NdpiHealthConfig& config) {
    NdpiHealthObservation observation;
    observation.enabled = config.enabled;
    observation.checked_at_ms = detail::clock_ms(CLOCK_REALTIME);
    if (!config.enabled) {
        observation.state = "disabled";
        observation.detail = "ndpi health observation is disabled (ndpi.enabled=false)";
        return observation;
    }

    auto degrade = [&observation](std::string next_state, std::string why, bool warn) {
        observation.state = std::move(next_state);
        observation.detail = std::move(why);
        if (warn) {
            observation.audit_level = LogLevel::kWarn;
            observation.audit = observation.detail;
        }
        return observation;
    };

    std::string text;
    std::string read_error;
    const FileReadStatus read_status = detail::read_bounded_regular_file(
        config.health_file, kMaxNdpiHealthBytes, text, read_error);
    switch (read_status) {
        case FileReadStatus::kMissing:
            return degrade("unavailable",
                           "ndpi health file not found: " + config.health_file, false);
        case FileReadStatus::kReadError:
            return degrade("unavailable", "cannot read ndpi health file: " + read_error, true);
        case FileReadStatus::kNotRegular:
            return degrade("unavailable",
                           "ndpi health path is not a regular file: " + config.health_file,
                           true);
        case FileReadStatus::kTooLarge:
            return degrade("unknown",
                           "ndpi health file exceeds 8192 bytes: " + config.health_file, true);
        case FileReadStatus::kOk:
            break;
    }

    // vendored nlohmann 把 raw NUL 当作 end_of_input：必须在 parse 前拒绝，
    // 否则“合法 JSON + NUL + 垃圾字节”会被当作完整文档接受。
    if (text.find('\0') != std::string::npos) {
        return degrade("unknown", "ndpi health file contains NUL bytes", true);
    }
    if (!detail::json_nesting_within_limit(text, kMaxNdpiHealthNesting)) {
        return degrade("unknown", "ndpi health file nesting exceeds 32 levels", true);
    }
    Json document;
    try {
        document = Json::parse(text, nullptr, false);
    } catch (const std::exception&) {
        return degrade("unknown", "ndpi health file could not be parsed", true);
    }
    if (document.is_discarded() || !document.is_object()) {
        return degrade("unknown", "ndpi health file is not a valid JSON object", true);
    }

    std::string plugin;
    std::string plugin_version;
    std::string ndpi_revision;
    std::string license_tier;
    std::string boot_id;
    bool loaded = false;
    std::uint64_t ndpi_api_version = 0;
    std::uint64_t pid = 0;
    std::uint64_t updated_monotonic_ms = 0;
    if (!detail::json_string_field(document, "plugin", plugin) || plugin != kExpectedPlugin) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid plugin (expected NDPI::Zeek)",
                       true);
    }
    if (!detail::json_bool_field(document, "loaded", loaded)) {
        return degrade("unknown", "ndpi health file has a missing or invalid loaded flag", true);
    }
    if (!detail::json_string_field(document, "plugin_version", plugin_version) ||
        plugin_version.empty()) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid plugin_version", true);
    }
    if (!detail::json_u64_field(document, "ndpi_api_version", ndpi_api_version) ||
        ndpi_api_version == 0 ||
        ndpi_api_version > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid ndpi_api_version", true);
    }
    if (!detail::json_string_field(document, "ndpi_revision", ndpi_revision) ||
        ndpi_revision.empty()) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid ndpi_revision", true);
    }
    if (!detail::json_string_field(document, "license_tier", license_tier) ||
        license_tier.empty()) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid license_tier", true);
    }
    if (!detail::json_u64_field(document, "pid", pid) || pid == 0 ||
        pid > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return degrade("unknown", "ndpi health file has a missing or invalid pid", true);
    }
    if (!detail::json_string_field(document, "boot_id", boot_id) || boot_id.empty()) {
        return degrade("unknown", "ndpi health file has a missing or invalid boot_id", true);
    }
    if (!detail::json_u64_field(document, "updated_monotonic_ms", updated_monotonic_ms) ||
        updated_monotonic_ms == 0 ||
        updated_monotonic_ms >
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return degrade("unknown",
                       "ndpi health file has a missing or invalid updated_monotonic_ms", true);
    }

    observation.has_ndpi_api_version = true;
    observation.ndpi_api_version = static_cast<std::uint32_t>(ndpi_api_version);
    observation.plugin_version = sanitize_utf8(plugin_version, kMaxVersionBytes);
    observation.ndpi_revision = sanitize_utf8(ndpi_revision, kMaxRevisionBytes);
    observation.license_tier = sanitize_utf8(license_tier, kMaxLicenseTierBytes);

    const std::string local_boot = detail::read_boot_id_file();
    if (local_boot.empty()) {
        return degrade("unknown",
                       "cannot read local boot id; ndpi health freshness is unverifiable", true);
    }
    if (boot_id != local_boot) {
        return degrade("unknown",
                       "ndpi health boot_id does not match the running kernel; "
                       "stale health ignored",
                       true);
    }
    const std::int64_t now_monotonic = detail::clock_ms(CLOCK_MONOTONIC);
    if (now_monotonic <= 0) {
        return degrade("unknown",
                       "monotonic clock is unavailable; ndpi health freshness is "
                       "unverifiable",
                       true);
    }
    const std::int64_t updated_monotonic = static_cast<std::int64_t>(updated_monotonic_ms);
    if (updated_monotonic > now_monotonic) {
        return degrade("unknown",
                       "ndpi health updated_monotonic_ms is in the future; health ignored", true);
    }
    const std::int64_t age_ms = now_monotonic - updated_monotonic;
    observation.has_age = true;
    observation.age_ms = age_ms;
    if (age_ms > static_cast<std::int64_t>(config.stale_ms)) {
        return degrade("stale",
                       "ndpi health file is stale: age_ms=" + std::to_string(age_ms) +
                           ", stale_ms=" + std::to_string(config.stale_ms),
                       true);
    }
    // 只有新鲜且来源可信的记录才能报 unloaded；过期文件一律先降级为 stale。
    if (!loaded) {
        observation.state = "unloaded";
        observation.stale = false;
        observation.detail = "ndpi health file reports the plugin is not loaded";
        return observation;
    }
    observation.state = "loaded";
    observation.loaded = true;
    observation.stale = false;
    observation.detail = "ndpi plugin health file is fresh";
    return observation;
}

}  // namespace probe
