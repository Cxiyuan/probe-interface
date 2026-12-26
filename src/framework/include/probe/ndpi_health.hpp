#pragma once

// nDPI Zeek 插件健康观测（M2b，contract-v1.5.0 纯加法）。
//
// Zeek 容器内的 NDPI::Zeek 插件在 InitPostScript() 成功后原子写一个 JSON 健康
// 文件，并在运行期按心跳刷新：
//   {"schema":1,"loaded":true,"plugin":"NDPI::Zeek","plugin_version":"0.2.0",
//    "ndpi_api_version":3,"ndpi_revision":"...","license_tier":"not_for_profit_lgpl",
//    "pid":123,"boot_id":"...","updated_monotonic_ms":123456}
// ndpi_api_version 为 ndpi_get_api_version() 原值（随 nDPI 构建方式而定），probe
// 只要求 >0 并原样透出，不做具体值假设。
//
// probe 只读该文件，用于 /api/v1/health 的 modules.zeek.ndpi（/api/v1/stats.ndpi
// 与 /api/v1/engines[].ndpi 同源同形状）。读不到/过期/非法一律降级为可展示状态，
// 绝不让健康端点失败；缺失场景不得被表述为“插件健康”。

#include <cstdint>
#include <string>

#include "probe/types.hpp"

namespace probe {

// 顶层配置段 ndpi（probe 侧只读观测，不管理 Zeek 容器/插件）。
struct NdpiHealthConfig {
    // false 时不读取健康文件；健康报 disabled。
    bool enabled = true;
    // 与 Zeek 容器共享运行时目录中的插件健康文件（单行 JSON）。
    std::string health_file = "/run/probe/egress/ndpi-health.json";
    // 超过该时长未刷新即判定 stale（插件心跳约 1s 一次）。
    std::uint32_t stale_ms = 5000;
};

inline constexpr std::uint32_t kMinNdpiHealthStaleMs = 100;
inline constexpr std::uint32_t kMaxNdpiHealthStaleMs = 3600000;

struct NdpiHealthObservation {
    // 8 字节字段在前、字符串次之、bool/enum 聚在尾部，减少结构体填充。
    std::int64_t age_ms = 0;
    std::int64_t checked_at_ms = 0;
    // disabled / unavailable / unknown / stale / loaded / unloaded
    std::string state = "unknown";
    std::string plugin_version;
    std::string ndpi_revision;
    std::string license_tier;
    std::string detail;
    std::string audit;
    std::uint32_t ndpi_api_version = 0;
    bool enabled = false;
    bool loaded = false;
    bool stale = true;
    bool has_ndpi_api_version = false;
    bool has_age = false;
    LogLevel audit_level = LogLevel::kDebug;
};

// 只读观测一次；文件缺失/非法/过期/禁用一律降级，不抛异常、不阻塞调用方。
NdpiHealthObservation observe_ndpi_health(const NdpiHealthConfig& config);

}  // namespace probe
