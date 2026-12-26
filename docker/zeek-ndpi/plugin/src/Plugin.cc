#include "Plugin.h"

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>

#include <unistd.h>

#include <ndpi_api.h>

#include "NdpiTap.h"
#include "zeek/Conn.h"
#include "zeek/Reporter.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

namespace {

// 与 InitPostScript() 传入 ndpi_init_detection_module() 的 license 参数保持一致。
constexpr const char* kLicenseTier = "not_for_profit_lgpl";
constexpr const char* kHealthPluginName = "NDPI::Zeek";
constexpr std::int64_t kHealthWarnIntervalMs = 60000;

}  // namespace

Plugin plugin;

zeek::plugin::Configuration Plugin::Configure() {
    EnableHook(zeek::plugin::HOOK_SETUP_ANALYZER_TREE);
    EnableHook(zeek::plugin::HOOK_UPDATE_NETWORK_TIME);

    zeek::plugin::Configuration config;
    config.name = "NDPI::Zeek";
    config.description = "nDPI per-connection classification";
    // 修改版本号时同步 HealthFile.h 的 kPluginVersionString。
    config.version = {0, 2, 0};
    return config;
}

void Plugin::InitPostScript() {
    zeek::plugin::Plugin::InitPostScript();

    // The probe is deployed for self-use / non-commercial use. nDPI 6.0 only
    // loads the dual-licensed TLS, DNS and QUIC dissectors with this license
    // tier; the LGPL-only tier reduces those flows to port guessing.
    ndpi_module_ = ndpi_init_detection_module(nullptr, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
    if ( ndpi_module_ == nullptr )
        zeek::reporter->FatalError("NDPI::Zeek: nDPI detection module initialization failed");

    if ( ndpi_finalize_initialization(ndpi_module_) != 0 ) {
        ndpi_exit_detection_module(ndpi_module_);
        ndpi_module_ = nullptr;
        zeek::reporter->FatalError("NDPI::Zeek: nDPI finalization failed");
    }

    std::fprintf(stderr, "NDPI::Zeek plugin loaded (nDPI API %u, revision %s)\n",
                 static_cast<unsigned>(ndpi_get_api_version()), ndpi_revision());

    // M2b：初始化成功后写出第一份健康记录；运行期在 HookUpdateNetworkTime()
    // 中按心跳刷新。写失败只告警，绝不影响 Zeek 启动。
    health_writer_.Configure();
    health_record_.loaded = true;
    health_record_.plugin = kHealthPluginName;
    health_record_.plugin_version = kPluginVersionString;
    health_record_.ndpi_api_version = static_cast<std::uint32_t>(ndpi_get_api_version());
    const char* revision = ndpi_revision();
    health_record_.ndpi_revision = revision != nullptr ? revision : "";
    health_record_.license_tier = kLicenseTier;
    health_record_.pid = static_cast<std::int64_t>(::getpid());
    health_record_.boot_id = ReadBootId();
    if ( health_writer_.Enabled() && health_record_.boot_id.empty() )
        zeek::reporter->Warning(
            "NDPI::Zeek: cannot read /proc/sys/kernel/random/boot_id; "
            "probe will treat the health file as unverifiable");
    WriteHealthFile();
}

void Plugin::Done() {
    if ( ndpi_module_ != nullptr ) {
        ndpi_exit_detection_module(ndpi_module_);
        ndpi_module_ = nullptr;
    }

    zeek::plugin::Plugin::Done();
}

void Plugin::HookSetupAnalyzerTree(zeek::Connection* conn) {
    (void)conn->GetVal();

    auto* adapter = conn->GetSessionAdapter();
    if ( adapter == nullptr || ndpi_module_ == nullptr )
        return;

    adapter->AddTapAnalyzer(std::make_unique<NdpiTap>(ndpi_module_));
}

// Zeek 在收包/空闲推进网络时间时都会触发该 hook；这里只做节流后的文件刷新，
// 不依赖 network_time（健康文件用 CLOCK_MONOTONIC，容器内外同内核可比）。
void Plugin::HookUpdateNetworkTime(double network_time) {
    (void)network_time;
    if ( health_record_.updated_monotonic_ms <= 0 )
        return;  // InitPostScript 尚未完成或单调时钟不可用
    const std::int64_t now = MonotonicMs();
    if ( now <= 0 )
        return;
    if ( now - health_record_.updated_monotonic_ms < kHealthHeartbeatMs )
        return;
    WriteHealthFile();
}

void Plugin::WriteHealthFile() {
    if ( ! health_writer_.Enabled() )
        return;
    health_record_.updated_monotonic_ms = MonotonicMs();
    std::string error;
    if ( health_writer_.Write(health_record_, error) )
        return;
    WarnHealthWriteFailure(error);
}

void Plugin::WarnHealthWriteFailure(const std::string& error) {
    const std::int64_t now = MonotonicMs();
    if ( health_last_warn_ms_ != 0 && now >= health_last_warn_ms_ &&
         now - health_last_warn_ms_ < kHealthWarnIntervalMs )
        return;
    health_last_warn_ms_ = now;
    zeek::reporter->Warning("NDPI::Zeek: cannot write health file %s: %s",
                            health_writer_.Path().c_str(), error.c_str());
}

}  // namespace ndpi_zeek
