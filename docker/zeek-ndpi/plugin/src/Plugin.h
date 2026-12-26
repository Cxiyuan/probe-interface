#pragma once

#include <cstdint>
#include <string>

#include "HealthFile.h"
#include "zeek/plugin/Plugin.h"

struct ndpi_detection_module_struct;

namespace ndpi_zeek {

class Plugin final : public zeek::plugin::Plugin {
protected:
    void InitPostScript() override;
    void Done() override;
    void HookSetupAnalyzerTree(zeek::Connection* conn) override;
    void HookUpdateNetworkTime(double network_time) override;
    zeek::plugin::Configuration Configure() override;

private:
    void WriteHealthFile();
    void WarnHealthWriteFailure(const std::string& error);

    ndpi_detection_module_struct* ndpi_module_ = nullptr;
    // M2b：运行时健康文件（~1s 心跳；写失败只告警）。禁用/初始化前不写出。
    HealthFileWriter health_writer_;
    HealthRecord health_record_;
    std::int64_t health_last_warn_ms_ = 0;
};

extern Plugin plugin;

}  // namespace ndpi_zeek
