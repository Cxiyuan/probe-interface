#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/ioctl.h>

#include <nlohmann/json.hpp>

#include "logger.hpp"
#include "probe/config.hpp"
#include "shutdown_summary.hpp"
#include "probe/network.hpp"
#include "probe/types.hpp"
#include "probe/wire.hpp"
#include "rule_service.hpp"
#include "veth_mtu.hpp"

namespace probe {
using IoctlFn = int (*)(int, unsigned long, void*);
void set_ioctl_hook_for_tests(IoctlFn fn);
}  // namespace probe

namespace {

int g_failures = 0;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,        \
                         __LINE__, #condition);                                \
            ++g_failures;                                                      \
        }                                                                      \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

class CapturingLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string& message) override {
        messages.push_back(message);
    }

    bool has(const std::string& needle) const {
        for (const auto& message : messages) {
            if (message.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    std::vector<std::string> messages;
};

enum class IoctlTestMode {
    kNormal,
    kGfeaturesUnsupported,
    kGflagsUnsupported,
    kSfeaturesUnsupported,
    kEperm,
};

IoctlTestMode g_ioctl_mode = IoctlTestMode::kNormal;

int test_ioctl(int, unsigned long request, void* argument) {
    if (request != SIOCETHTOOL) {
        errno = ENOTTY;
        return -1;
    }
    auto* request_data = static_cast<ifreq*>(argument);
    auto* value = reinterpret_cast<ethtool_value*>(request_data->ifr_data);
    switch (value->cmd) {
        case ETHTOOL_GSSET_INFO: {
            auto* info = reinterpret_cast<ethtool_sset_info*>(request_data->ifr_data);
            info->sset_mask = 1ULL << ETH_SS_FEATURES;
            auto* data = reinterpret_cast<std::uint32_t*>(
                reinterpret_cast<std::uint8_t*>(info) + offsetof(ethtool_sset_info, data));
            data[0] = 64;
            return 0;
        }
        case ETHTOOL_GSTRINGS: {
            auto* strings = reinterpret_cast<ethtool_gstrings*>(request_data->ifr_data);
            strings->len = 64;
            auto* data = reinterpret_cast<char*>(
                reinterpret_cast<std::uint8_t*>(strings) + offsetof(ethtool_gstrings, data));
            std::memset(data, 0, 64 * ETH_GSTRING_LEN);
            const std::pair<std::uint32_t, const char*> features[] = {
                {11, "tx-generic-segmentation"},
                {14, "rx-gro"},
                {16, "tx-tcp-segmentation"},
                {20, "tx-tcp6-segmentation"},
            };
            for (const auto& feature : features) {
                std::strncpy(data + static_cast<std::size_t>(feature.first) * ETH_GSTRING_LEN,
                             feature.second, ETH_GSTRING_LEN - 1);
            }
            return 0;
        }
        case ETHTOOL_GFEATURES: {
            if (g_ioctl_mode == IoctlTestMode::kGfeaturesUnsupported) {
                errno = EOPNOTSUPP;
                return -1;
            }
            auto* features = reinterpret_cast<ethtool_gfeatures*>(request_data->ifr_data);
            auto* blocks = reinterpret_cast<ethtool_get_features_block*>(
                reinterpret_cast<std::uint8_t*>(features) +
                offsetof(ethtool_gfeatures, features));
            for (std::uint32_t i = 0; i < features->size; ++i) {
                blocks[i].available = 0xFFFFFFFFu;
                blocks[i].requested = 0xFFFFFFFFu;
                blocks[i].active = 0xFFFFFFFFu;
                blocks[i].never_changed = 0;
            }
            return 0;
        }
        case ETHTOOL_GFLAGS:
            if (g_ioctl_mode == IoctlTestMode::kGflagsUnsupported) {
                errno = EOPNOTSUPP;
                return -1;
            }
            value->data = g_ioctl_mode == IoctlTestMode::kNormal ? ETH_FLAG_LRO : 0;
            return 0;
        case ETHTOOL_SFEATURES:
            if (g_ioctl_mode == IoctlTestMode::kSfeaturesUnsupported) {
                errno = EOPNOTSUPP;
                return -1;
            }
            if (g_ioctl_mode == IoctlTestMode::kEperm) {
                errno = EPERM;
                return -1;
            }
            return 0;
        case ETHTOOL_SFLAGS:
            return 0;
        default:
            value->data = 0;
            return 0;
    }
}

class FakeSnapshot final : public probe::FilterSnapshot {
public:
    FakeSnapshot(std::size_t count, bool allow)
        : count_(count), default_allow_(allow) {}

    bool matches(probe::FrameView) const noexcept override { return false; }
    std::size_t rule_count() const noexcept override { return count_; }
    bool default_allow() const noexcept override { return default_allow_; }

private:
    std::size_t count_;
    bool default_allow_;
};

class FakeFilter final : public probe::IFilter {
public:
    probe::OpResult normalize(const probe::RuleInput& input, probe::Rule& output) override {
        if (input.proto == "bad") {
            return probe::OpResult::failure(probe::OpStatus::kInvalidArgument, "bad proto");
        }
        output = probe::Rule{};
        output.src_cidr = input.src_ip.empty() ? "any" : input.src_ip;
        output.dst_cidr = input.dst_ip.empty() ? "any" : input.dst_ip;
        output.dst_port = (input.dst_port.empty() || input.dst_port == "any")
                              ? 0
                              : static_cast<std::uint16_t>(std::stoi(input.dst_port));
        if (input.proto == "tcp") {
            output.proto = probe::kTcpProto;
        } else if (input.proto == "udp") {
            output.proto = probe::kUdpProto;
        } else {
            output.proto = probe::kAnyProto;
        }
        return probe::OpResult::success();
    }

    std::shared_ptr<const probe::FilterSnapshot> build(const std::vector<probe::Rule>& rules,
                                                       probe::OpResult& result) override {
        ++build_calls;
        last_built_rule_count = rules.size();
        if (fail_build) {
            result = probe::OpResult::failure(probe::OpStatus::kInternal, "build failed");
            return nullptr;
        }
        result = probe::OpResult::success();
        return std::make_shared<FakeSnapshot>(rules.size(), default_allow);
    }

    std::shared_ptr<const probe::FilterSnapshot> current() const override {
        std::lock_guard<std::mutex> lock(mutex_);
        return snapshot_;
    }

    void replace(std::shared_ptr<const probe::FilterSnapshot> snapshot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        ++replace_calls;
        last_replaced_rule_count = snapshot ? snapshot->rule_count() : 0;
        snapshot_ = std::move(snapshot);
    }

    bool fail_build = false;
    bool default_allow = true;
    int build_calls = 0;
    int replace_calls = 0;
    std::size_t last_built_rule_count = 0;
    std::size_t last_replaced_rule_count = 0;

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const probe::FilterSnapshot> snapshot_;
};

class FakeStore final : public probe::IStore {
public:
    probe::OpResult open() override { return probe::OpResult::success(); }
    void close() override {}

    probe::OpResult list_rules(std::vector<probe::Rule>& out) override {
        ++list_calls;
        if (!list_result.ok()) {
            return list_result;
        }
        out = rules;
        return probe::OpResult::success();
    }

    probe::OpResult insert_rule(probe::Rule& rule) override {
        ++insert_calls;
        if (!insert_result.ok()) {
            return insert_result;
        }
        rule.id = next_id++;
        rule.created_at = "2026-12-21T00:00:00.000Z";
        rule.updated_at = rule.created_at;
        rules.push_back(rule);
        return probe::OpResult::success();
    }

    probe::OpResult update_rule(probe::Rule& rule) override {
        ++update_calls;
        if (!update_result.ok()) {
            return update_result;
        }
        for (auto& existing : rules) {
            if (existing.id == rule.id) {
                rule.updated_at = "2026-12-21T00:00:01.000Z";
                existing = rule;
                return probe::OpResult::success();
            }
        }
        return probe::OpResult::failure(probe::OpStatus::kNotFound, "not found");
    }

    probe::OpResult delete_rules(const std::vector<std::int64_t>& ids,
                                 std::size_t& deleted) override {
        ++delete_calls;
        if (!delete_result.ok()) {
            return delete_result;
        }
        deleted = 0;
        std::vector<probe::Rule> remaining;
        for (const auto& rule : rules) {
            bool matched = false;
            for (const std::int64_t id : ids) {
                if (rule.id == id) {
                    matched = true;
                    break;
                }
            }
            if (matched) {
                ++deleted;
            } else {
                remaining.push_back(rule);
            }
        }
        rules = std::move(remaining);
        return probe::OpResult::success();
    }

    std::vector<probe::Rule> rules;
    std::int64_t next_id = 1;
    int list_calls = 0;
    int insert_calls = 0;
    int update_calls = 0;
    int delete_calls = 0;
    probe::OpResult list_result;
    probe::OpResult insert_result;
    probe::OpResult update_result;
    probe::OpResult delete_result;
};

class FakeNetworkSystem final : public probe::INetworkSystem {
public:
    std::uint32_t interface_index(const std::string& ifname) override {
        const auto found = links.find(ifname);
        return (found != links.end() && found->second.exists) ? 1 : 0;
    }

    probe::InterfaceLink query_link(const std::string& ifname) override {
        const auto found = links.find(ifname);
        return found == links.end() ? probe::InterfaceLink{} : found->second;
    }

    std::uint32_t interface_mtu(const std::string& ifname) override {
        return query_link(ifname).mtu;
    }

    std::vector<std::string> list_interfaces() override { return interfaces; }

    std::unique_ptr<probe::IPacketSocket> open_packet_socket(std::string& error) override {
        error = "not supported by fake network system";
        return nullptr;
    }

    probe::VethOpResult create_veth_pair(const std::string&, const std::string&,
                                         const std::string&) override {
        return probe::VethOpResult::success();
    }

    probe::VethOpResult set_mtu(const std::string&, std::uint32_t, const std::string&) override {
        return probe::VethOpResult::success();
    }

    probe::VethOpResult set_up(const std::string&, const std::string&) override {
        return probe::VethOpResult::success();
    }

    std::vector<std::string> interfaces;
    std::map<std::string, probe::InterfaceLink> links;
};

bool run_parse(const std::vector<std::string>& args, probe::CliOptions& options,
               std::string& error) {
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (const auto& arg : args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    return probe::parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

void test_log_levels() {
    probe::LogLevel level = probe::LogLevel::kInfo;
    CHECK(probe::parse_log_level("INFO", level));
    CHECK(level == probe::LogLevel::kInfo);
    CHECK(probe::parse_log_level("Warning", level));
    CHECK(level == probe::LogLevel::kWarn);
    CHECK(probe::parse_log_level("error", level));
    CHECK(level == probe::LogLevel::kError);
    CHECK(!probe::parse_log_level("nope", level));
}

void test_cli() {
    probe::CliOptions options;
    std::string error;
    CHECK(run_parse({"probe", "--iface", "eth0", "--db=/tmp/probe.db", "--api",
                     "127.0.0.1:9000", "--sysfs-root", "/tmp/fake-sys", "--log-level", "debug"},
                    options, error));
    CHECK(options.iface == "eth0");
    CHECK(options.db_path == "/tmp/probe.db");
    CHECK(options.api_host == "127.0.0.1");
    CHECK(options.api_port == 9000);
    CHECK(options.sysfs_root == "/tmp/fake-sys");
    CHECK(options.log_level == "debug");

    probe::CliOptions help_options;
    CHECK(run_parse({"probe", "--help"}, help_options, error));
    CHECK(help_options.help);

    probe::CliOptions check_options;
    CHECK(run_parse({"probe", "--check-config", "/tmp/probe-check.json"}, check_options, error));
    CHECK(check_options.check_config_path == "/tmp/probe-check.json");

    probe::CliOptions bad_options;
    error.clear();
    CHECK(!run_parse({"probe", "--bogus"}, bad_options, error));
    CHECK(!error.empty());

    probe::CliOptions bad_check;
    error.clear();
    CHECK(!run_parse({"probe", "--check-config"}, bad_check, error));
    CHECK(!error.empty());

    probe::CliOptions bad_api;
    error.clear();
    CHECK(!run_parse({"probe", "--api", "127.0.0.1"}, bad_api, error));
    CHECK(!run_parse({"probe", "--api", "127.0.0.1:70000"}, bad_api, error));
}

std::filesystem::path write_temp_config(const std::string& name, const std::string& content) {
    const auto path = std::filesystem::current_path() / name;
    std::ofstream output(path);
    output << content;
    return path;
}

void write_text_file(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path);
    output << text;
}

void test_config_file() {
    const auto path = write_temp_config("probe-framework-test.json", R"json({
  "capture": {"interface": "any"},
  "dispatch": {
    "engines": {"zeek": {"veth": "vzek0", "peer": "vzek1"}},
    "health_interval_ms": 250,
    "veth_mtu": 9000,
    "create_veth": false
  },
  "api": {"port": 9001},
  "flow": {"max_flows": 128, "capacity_policy": "fail_open"},
  "platform": {"sysfs_root": "/tmp/fake-sys"},
  "log": {"level": "debug"}
})json");

    std::error_code ec;
    const auto data_dir = std::filesystem::current_path() / "probe-framework-test-data";
    std::filesystem::remove_all(data_dir, ec);

    probe::CliOptions options;
    options.config_path = path.string();
    options.db_path = (data_dir / "filters.db").string();
    probe::AppConfig config;
    std::string error;
    CHECK(probe::load_config(options, config, error));
    CHECK(config.capture.interface_name == "any");
    CHECK(config.store.path == options.db_path);
    CHECK(std::filesystem::is_directory(data_dir));
    CHECK(config.dispatch.endpoints[probe::engine_index(probe::Engine::kZeek)].veth == "vzek0");
    CHECK(config.dispatch.health_interval_ms == 250);
    CHECK(config.dispatch.veth_mtu == 9000);
    CHECK(!config.dispatch.create_veth);
    CHECK(config.api.port == 9001);
    CHECK(config.flow.max_flows == 128);
    CHECK(config.flow.capacity_policy == probe::FlowPolicy::kFailOpen);
    CHECK(config.flow.internal_error_policy == probe::FlowPolicy::kFailOpen);
    CHECK(config.flow.tcp_idle_timeout_ms == 300000);
    CHECK(config.platform.sysfs_root == "/tmp/fake-sys");
    CHECK(config.log_level == probe::LogLevel::kDebug);

    std::filesystem::remove(path);
    std::filesystem::remove_all(data_dir, ec);

    const auto missing_iface = write_temp_config(
        "probe-framework-test-missing.json", R"json({"capture": {"interface": ""}})json");
    probe::CliOptions without_iface;
    without_iface.config_path = missing_iface.string();
    without_iface.db_path = (data_dir / "filters.db").string();
    probe::AppConfig invalid;
    error.clear();
    CHECK(!probe::load_config(without_iface, invalid, error));
    CHECK(!error.empty());
    std::filesystem::remove(missing_iface);

    const auto bad_key = write_temp_config(
        "probe-framework-test-bad-key.json",
        R"json({"capture": {"interface": "any", "bogus": 1}})json");
    probe::CliOptions with_bad_key;
    with_bad_key.config_path = bad_key.string();
    with_bad_key.db_path = (data_dir / "filters.db").string();
    error.clear();
    CHECK(!probe::load_config(with_bad_key, invalid, error));
    std::filesystem::remove(bad_key);

    const auto bad_flow = write_temp_config(
        "probe-framework-test-bad-flow.json",
        R"json({"capture": {"interface": "any"}, "flow": {"capacity_policy": "deny"}})json");
    probe::CliOptions with_bad_flow;
    with_bad_flow.config_path = bad_flow.string();
    with_bad_flow.db_path = (data_dir / "filters.db").string();
    error.clear();
    CHECK(!probe::load_config(with_bad_flow, invalid, error));
    std::filesystem::remove(bad_flow);

    const auto missing_dir = std::filesystem::current_path() / "probe-framework-missing-config";
    const auto missing_config_path = missing_dir / "probe.json";
    std::filesystem::remove_all(missing_dir, ec);
    probe::CliOptions missing_config;
    missing_config.config_path = missing_config_path.string();
    missing_config.db_path = (data_dir / "filters.db").string();
    error.clear();
    CHECK(!probe::load_config(missing_config, invalid, error));
    CHECK(std::filesystem::is_directory(missing_dir));  // 显式路径的父目录按需创建
    std::filesystem::remove_all(missing_dir, ec);
    std::filesystem::remove_all(data_dir, ec);
}

void test_default_paths_and_root() {
    CHECK(std::string(probe::kDefaultConfigPath) == "/xbits/etc/probe.json");
    CHECK(std::string(probe::kDefaultDbPath) == "/xbits/data/filters.db");
    CHECK(probe::root_privilege_error(0).empty());
    CHECK(!probe::root_privilege_error(1000).empty());

    // 仅 --db 不能改变配置文件路径/生成行为：仍走默认配置文件。
    probe::CliOptions db_only;
    db_only.db_path = "/tmp/probe-db-only.db";
    CHECK(probe::uses_default_config_file(db_only));

    // 只有显式 --config 才关闭默认配置文件的生成。
    probe::CliOptions explicit_config;
    explicit_config.config_path = "/tmp/probe-explicit-config.json";
    CHECK(!probe::uses_default_config_file(explicit_config));

    probe::AppConfig defaults;
    CHECK(defaults.capture.interface_name == "any");
    CHECK(defaults.store.path == "/xbits/data/filters.db");
    CHECK(defaults.flow.max_flows == 65536);
    CHECK(defaults.flow.capacity_policy == probe::FlowPolicy::kFailClosed);
    CHECK(defaults.flow.internal_error_policy == probe::FlowPolicy::kFailOpen);
    CHECK(defaults.spool.enabled);
    CHECK(defaults.spool.path == "/xbits/data/spool");
    CHECK(!defaults.spool.handoff_enabled);
    CHECK(defaults.spool.handoff_dir == "/xbits/data/spool-ready");
    CHECK(defaults.spool.handoff_gid == 10001);
    CHECK(defaults.spool.max_bytes == 120000000000ULL);
    CHECK(defaults.spool.segment_bytes == 1073741824ULL);
    CHECK(defaults.spool.segment_interval_ms == 60000);
    CHECK(defaults.spool.retention_ms == 900000);
    CHECK(defaults.spool.min_free_bytes == 10737418240ULL);
    CHECK(defaults.spool.queue_capacity == 8192);
    CHECK(defaults.spool.queue_bytes == 8388608);
    CHECK(defaults.spool.recovery_interval_ms == 1000);
    CHECK(defaults.api.connector_state.enabled);
    CHECK(defaults.api.connector_state.state_file == "/run/probe/egress/connector-state.json");
    CHECK(defaults.api.connector_state.stale_ms == 5000);
    CHECK(defaults.api.connector_state.control_business);
    CHECK(defaults.api.ndpi.enabled);
    CHECK(defaults.api.ndpi.health_file == "/run/probe/egress/ndpi-health.json");
    CHECK(defaults.api.ndpi.stale_ms == 5000);
    CHECK(!defaults.api.suricata.enabled);

    std::string output;
    std::string error;
    CHECK(probe::config_to_json(defaults, output, error));
    const auto parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("capture").at("interface") == "any");
    CHECK(parsed.at("store").at("path") == "/xbits/data/filters.db");
    CHECK(parsed.at("flow").at("max_flows") == 65536);
    CHECK(parsed.at("flow").at("capacity_policy") == "fail_closed");
    CHECK(parsed.at("flow").at("internal_error_policy") == "fail_open");
    CHECK(parsed.at("spool").at("enabled") == true);
    CHECK(parsed.at("spool").at("path") == "/xbits/data/spool");
    CHECK(parsed.at("spool").at("handoff_enabled") == false);
    CHECK(parsed.at("spool").at("handoff_dir") == "/xbits/data/spool-ready");
    CHECK(parsed.at("spool").at("handoff_gid") == 10001);
    CHECK(parsed.at("spool").at("max_bytes") == 120000000000ULL);
    CHECK(parsed.at("spool").at("segment_bytes") == 1073741824ULL);
    CHECK(parsed.at("spool").at("retention_ms") == 900000);
    CHECK(parsed.at("connector_state").at("enabled") == true);
    CHECK(parsed.at("connector_state").at("state_file") ==
          "/run/probe/egress/connector-state.json");
    CHECK(parsed.at("connector_state").at("stale_ms") == 5000);
    CHECK(parsed.at("connector_state").at("control_business") == true);
    CHECK(parsed.at("ndpi").at("enabled") == true);
    CHECK(parsed.at("ndpi").at("health_file") == "/run/probe/egress/ndpi-health.json");
    CHECK(parsed.at("ndpi").at("stale_ms") == 5000);
    CHECK(parsed.at("suricata").at("enabled") == false);
    // 默认 JSON 不能多出 token 字段：runtime-verification 做全量默认配置相等断言。
    CHECK(!parsed.at("api").contains("token"));
}

void test_usage_text() {
    const std::string usage = probe::usage_text();
    CHECK(usage.rfind("Usage: probe [options]\n", 0) == 0);
    CHECK(usage.find("default: /xbits/etc/probe.json") != std::string::npos);
    CHECK(usage.find("default: /xbits/data/filters.db") != std::string::npos);
    CHECK(usage.find("--check-config") != std::string::npos);
    CHECK(usage.find("PROBE_API_TOKEN") != std::string::npos);
    CHECK(usage.find("--version") != std::string::npos);
}

void test_config_json_output() {
    probe::AppConfig config;
    config.capture.interface_name = "eth0";
    config.api.port = 8790;
    // 低熵占位值：满足 16..512 校验，同时避免 secret-scan 把测试值误判为真实密钥。
    config.api.token = "testtesttesttest";
    std::string output;
    std::string error;
    CHECK(probe::config_to_json(config, output, error));
    const auto parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("capture").at("interface") == "eth0");
    CHECK(parsed.at("api").at("port") == 8790);
    CHECK(parsed.at("api").at("token") == "<redacted>");
    CHECK(output.find("testtesttesttest") == std::string::npos);
    CHECK(parsed.at("dispatch").at("engines").at("zeek").at("veth") == "zeek-out");
    CHECK(parsed.at("dispatch").at("veth_mtu") == 0);
    CHECK(parsed.at("dispatch").at("create_veth") == true);
    CHECK(parsed.at("platform").at("sysfs_root") == "/sys");
}

// 测试结束时恢复调用者的 PROBE_API_TOKEN，避免污染同进程后续用例/外部环境。
class ScopedEnv {
public:
    explicit ScopedEnv(const char* name) : name_(name) {
        const char* value = std::getenv(name);
        if (value != nullptr) {
            had_value_ = true;
            value_ = value;
        }
    }
    ~ScopedEnv() {
        if (had_value_) {
            setenv(name_.c_str(), value_.c_str(), 1);
        } else {
            unsetenv(name_.c_str());
        }
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
    std::string value_;
    bool had_value_ = false;
};

void test_check_config_file() {
    ScopedEnv env_guard("PROBE_API_TOKEN");
    unsetenv("PROBE_API_TOKEN");
    std::error_code ec;
    const auto should_not_exist =
        std::filesystem::current_path() / "probe-check-config-should-not-exist";
    std::filesystem::remove_all(should_not_exist, ec);

    // 合法文件：只校验，不创建 store.path 的父目录。
    const auto valid = write_temp_config(
        "probe-check-config-valid.json",
        R"json({"capture":{"interface":"any"},"store":{"path":"probe-check-config-should-not-exist/filters.db"},"api":{"token":"testtesttesttest"}})json");
    std::string error;
    CHECK(probe::check_config_file(valid.string(), error));
    CHECK(error.empty());
    CHECK(!std::filesystem::exists(should_not_exist));
    std::filesystem::remove(valid);

    // 非法 token 长度。
    const auto short_token = write_temp_config(
        "probe-check-config-short-token.json", R"json({"api":{"token":"short"}})json");
    error.clear();
    CHECK(!probe::check_config_file(short_token.string(), error));
    CHECK(error.find("api.token") != std::string::npos);
    std::filesystem::remove(short_token);

    // 未知键必须被拒绝。
    const auto unknown_key = write_temp_config(
        "probe-check-config-unknown.json", R"json({"capture":{"bogus":1}})json");
    error.clear();
    CHECK(!probe::check_config_file(unknown_key.string(), error));
    CHECK(!error.empty());
    std::filesystem::remove(unknown_key);

    // 非法 JSON。
    const auto malformed = write_temp_config(
        "probe-check-config-malformed.json", R"json({"capture":)json");
    error.clear();
    CHECK(!probe::check_config_file(malformed.string(), error));
    CHECK(error.find("config parse error") != std::string::npos);
    std::filesystem::remove(malformed);

    // 非空 env 覆盖文件 token：短 env 即使文件合法也必须失败。
    const auto env_file = write_temp_config(
        "probe-check-config-env.json",
        R"json({"capture":{"interface":"any"},"api":{"token":"testtesttesttest"}})json");
    setenv("PROBE_API_TOKEN", "short", 1);
    error.clear();
    CHECK(!probe::check_config_file(env_file.string(), error));
    CHECK(error.find("api.token") != std::string::npos);

    // 非空 env 可覆盖文件中的非法 token（与 load_config 一致）。
    const auto file_short = write_temp_config(
        "probe-check-config-env-override.json", R"json({"api":{"token":"short"}})json");
    setenv("PROBE_API_TOKEN", "envtestenvtesten", 1);
    error.clear();
    CHECK(probe::check_config_file(file_short.string(), error));
    CHECK(error.empty());
    unsetenv("PROBE_API_TOKEN");
    std::filesystem::remove(env_file);
    std::filesystem::remove(file_short);

    // 文件不存在。
    error.clear();
    CHECK(!probe::check_config_file("/nonexistent/probe-config.json", error));
    CHECK(!error.empty());

    CHECK(!std::filesystem::exists(should_not_exist));
}

void test_api_token_env_override() {
    ScopedEnv env_guard("PROBE_API_TOKEN");
    unsetenv("PROBE_API_TOKEN");
    const auto data_dir = std::filesystem::current_path() / "probe-framework-token-data";
    std::error_code ec;
    std::filesystem::remove_all(data_dir, ec);
    const auto path = write_temp_config(
        "probe-token-env.json",
        R"json({"capture":{"interface":"any"},"api":{"token":"testtesttesttest"}})json");

    probe::CliOptions options;
    options.config_path = path.string();
    options.db_path = (data_dir / "filters.db").string();
    probe::AppConfig config;
    std::string error;
    setenv("PROBE_API_TOKEN", "envtestenvtesten", 1);
    CHECK(probe::load_config(options, config, error));
    CHECK(config.api.token == "envtestenvtesten");
    unsetenv("PROBE_API_TOKEN");

    // 空环境变量不覆盖配置文件中的 token。
    setenv("PROBE_API_TOKEN", "", 1);
    error.clear();
    CHECK(probe::load_config(options, config, error));
    CHECK(config.api.token == "testtesttesttest");
    unsetenv("PROBE_API_TOKEN");

    // 非法 env 必须被拒绝：长度、空白、非 ASCII、超长。
    setenv("PROBE_API_TOKEN", "short", 1);
    error.clear();
    CHECK(!probe::load_config(options, config, error));
    CHECK(error.find("api.token") != std::string::npos);

    setenv("PROBE_API_TOKEN", "envtest envtesten", 1);
    error.clear();
    CHECK(!probe::load_config(options, config, error));
    CHECK(error.find("api.token") != std::string::npos);

    setenv("PROBE_API_TOKEN", "envtest\xC3\xA9testenv", 1);
    error.clear();
    CHECK(!probe::load_config(options, config, error));
    CHECK(error.find("api.token") != std::string::npos);

    const std::string long_token(513, 'a');
    setenv("PROBE_API_TOKEN", long_token.c_str(), 1);
    error.clear();
    CHECK(!probe::load_config(options, config, error));
    CHECK(error.find("api.token") != std::string::npos);
    unsetenv("PROBE_API_TOKEN");

    std::filesystem::remove(path);
    std::filesystem::remove_all(data_dir, ec);
}

void test_engine_netns_config() {
    const auto data_dir = std::filesystem::current_path() / "probe-framework-netns-data";
    std::error_code ec;
    std::filesystem::remove_all(data_dir, ec);
    const auto zeek_index = probe::engine_index(probe::Engine::kZeek);

    const auto load = [&](const std::string& name, const std::string& json_text,
                          probe::AppConfig& loaded, std::string& load_error) {
        const auto path = write_temp_config(name, json_text);
        probe::CliOptions options;
        options.config_path = path.string();
        options.db_path = (data_dir / "filters.db").string();
        load_error.clear();
        const bool ok = probe::load_config(options, loaded, load_error);
        std::filesystem::remove(path);
        return ok;
    };

    probe::AppConfig config;
    std::string error;
    CHECK(load("probe-netns-named.json",
               R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"zeek-netns"}}}})json",
               config, error));
    CHECK(config.dispatch.endpoints[zeek_index].netns == "zeek-netns");
    CHECK(config.dispatch.endpoints[zeek_index].netns_pidfile.empty());

    CHECK(load("probe-netns-pidfile.json",
               R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns_pidfile":"/run/probe/zeek.pid"}}}})json",
               config, error));
    CHECK(config.dispatch.endpoints[zeek_index].netns.empty());
    CHECK(config.dispatch.endpoints[zeek_index].netns_pidfile ==
          "/run/probe/zeek.pid");

    // v1.4.0 只保留 zeek，已移除的引擎必须被配置层拒绝。
    CHECK(!load("probe-engine-dpi.json",
                R"json({"dispatch":{"engines":{"dpi":{"veth":"dpi-out","peer":"dpi-in"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-engine-suricata.json",
                R"json({"dispatch":{"engines":{"suricata":{"veth":"suricata-out","peer":"suricata-in"}}}})json",
                config, error));
    CHECK(!error.empty());

    // netns 与 netns_pidfile 互斥。
    CHECK(!load("probe-netns-both.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"12","netns_pidfile":"/run/zeek.pid"}}}})json",
                config, error));
    CHECK(error.find("mutually exclusive") != std::string::npos);

    // netns 只接受 PID 或 1..64 字符、不含 '/' 的名称。
    CHECK(!load("probe-netns-bad-name.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"bad/name"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-zero-pid.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"0"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-pid-too-large.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"2147483648"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-control-char.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns":"zeek\nnetns"}}}})json",
                config, error));
    CHECK(!error.empty());

    // netns_pidfile 必须是绝对路径且不含换行/回车/NUL。
    CHECK(!load("probe-netns-relative-pidfile.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns_pidfile":"relative/zeek.pid"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-newline-pidfile.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns_pidfile":"/run/zeek\n.pid"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-carriage-return-pidfile.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns_pidfile":"/run/zeek\r.pid"}}}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-netns-nul-pidfile.json",
                R"json({"dispatch":{"engines":{"zeek":{"veth":"zeek-out","peer":"zeek-in","netns_pidfile":"/run/zeek\u0000.pid"}}}})json",
                config, error));
    CHECK(!error.empty());

    // 序列化只在配置了 netns/netns_pidfile 时输出对应字段，默认 JSON 保持不变。
    probe::AppConfig serialized;
    std::string output;
    CHECK(probe::config_to_json(serialized, output, error));
    auto parsed = nlohmann::json::parse(output);
    CHECK(!parsed.at("dispatch").at("engines").at("zeek").contains("netns"));
    CHECK(!parsed.at("dispatch").at("engines").at("zeek").contains("netns_pidfile"));

    serialized.dispatch.endpoints[zeek_index].netns_pidfile = "/run/zeek.pid";
    CHECK(probe::config_to_json(serialized, output, error));
    parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("dispatch").at("engines").at("zeek").at("netns_pidfile") == "/run/zeek.pid");
    CHECK(!parsed.at("dispatch").at("engines").at("zeek").contains("netns"));

    std::filesystem::remove_all(data_dir, ec);
}

void test_network_system_sysfs() {
    NullLogger logger;
    const auto root = std::filesystem::current_path() / "probe-framework-sysfs-test";
    std::error_code error_code;
    std::filesystem::remove_all(root, error_code);
    const auto interface_dir = root / "class" / "net" / "veth-test";
    std::filesystem::create_directories(interface_dir);

    write_text_file(interface_dir / "flags", "0x1003\n");
    write_text_file(interface_dir / "carrier", "1\n");
    write_text_file(interface_dir / "mtu", "9000\n");
    write_text_file(interface_dir / "iflink", "0\n");

    std::string error;
    const auto network = probe::create_network_system(root.string(), logger, error);
    CHECK(network != nullptr);
    if (network) {
        const auto link = network->query_link("veth-test");
        CHECK(link.exists);
        CHECK(link.admin_up);
        CHECK(link.carrier);
        CHECK(link.mtu == 9000);
        CHECK(!link.peer_resolved);
        CHECK(network->interface_mtu("veth-test") == 9000);
        CHECK(network->interface_index("veth-test") == 0);
        CHECK(network->interface_index("lo") != 0);

        const auto names = network->list_interfaces();
        CHECK(std::find(names.begin(), names.end(), "veth-test") != names.end());

        write_text_file(interface_dir / "flags", "0x1002\n");
        write_text_file(interface_dir / "carrier", "0\n");
        write_text_file(interface_dir / "mtu", "1500\n");
        const auto down = network->query_link("veth-test");
        CHECK(down.exists);
        CHECK(!down.admin_up);
        CHECK(!down.carrier);
        CHECK(down.mtu == 1500);

        const auto missing = network->query_link("no-such-interface");
        CHECK(!missing.exists);
    }

    std::filesystem::remove_all(root, error_code);
}

void test_veth_mtu_resolution() {
    FakeNetworkSystem network;
    network.interfaces = {"lo", "eth0", "eth1", "zeek-out", "zeek-in"};
    const auto set_link = [&network](const std::string& name, std::uint32_t mtu) {
        probe::InterfaceLink link;
        link.exists = true;
        link.admin_up = true;
        link.carrier = true;
        link.mtu = mtu;
        network.links[name] = link;
    };
    set_link("lo", 65536);
    set_link("eth0", 1500);
    set_link("eth1", 9000);
    set_link("zeek-out", 1500);
    set_link("zeek-in", 1500);

    probe::CaptureConfig capture;
    capture.interface_name = "any";
    capture.snaplen = 65536;
    capture.exclude_interfaces = {"zeek-out", "zeek-in"};

    std::string error;
    CHECK(probe::resolve_capture_mtu(capture, network, error) == 9000);

    probe::VethMtuResolution resolution;
    CHECK(probe::resolve_veth_mtu(capture, network, 0, resolution).ok());
    CHECK(resolution.capture_mtu == 9000);
    CHECK(resolution.veth_mtu == 9000);
    CHECK(resolution.inherit);
    CHECK(probe::resolve_veth_mtu(capture, network, 9000, resolution).ok());
    CHECK(!resolution.inherit);
    CHECK(!probe::resolve_veth_mtu(capture, network, 1500, resolution).ok());

    capture.interface_name = "eth0";
    CHECK(probe::resolve_capture_mtu(capture, network, error) == 1500);
    capture.snaplen = 1000;
    CHECK(!probe::resolve_veth_mtu(capture, network, 0, resolution).ok());

    capture.interface_name = "any";
    capture.snaplen = 65536;
    network.interfaces = {"lo", "zeek-out"};
    error.clear();
    CHECK(probe::resolve_capture_mtu(capture, network, error) == 0);
    CHECK(!error.empty());
}

void test_rule_service() {
    NullLogger logger;
    FakeStore store;
    FakeFilter filter;
    probe::RuleService service(store, filter, logger, 3);

    probe::OpResult result = service.load_initial();
    CHECK(result.ok());
    CHECK(filter.replace_calls == 1);
    CHECK(filter.last_replaced_rule_count == 0);
    CHECK(store.list_calls == 1);

    probe::Rule normalized;
    CHECK(service.normalize({"any", "any", "any", "udp"}, normalized).ok());
    CHECK(normalized.proto == probe::kUdpProto);

    probe::RuleInput input{"10.0.0.0/8", "any", "443", "tcp"};
    probe::Rule created;
    result = service.add(input, created);
    CHECK(result.ok());
    CHECK(created.id == 1);
    CHECK(created.src_cidr == "10.0.0.0/8");
    CHECK(created.dst_port == 443);
    CHECK(created.proto == probe::kTcpProto);
    CHECK(store.insert_calls == 1);
    CHECK(filter.last_replaced_rule_count == 1);

    probe::RuleInput bad_proto{"any", "any", "any", "bad"};
    result = service.add(bad_proto, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kInvalidArgument);
    CHECK(filter.last_replaced_rule_count == 1);

    probe::RuleInput updated_input{"192.168.0.0/16", "any", "53", "udp"};
    probe::Rule updated;
    result = service.update(1, updated_input, updated);
    CHECK(result.ok());
    CHECK(updated.id == 1);
    CHECK(updated.src_cidr == "192.168.0.0/16");
    CHECK(updated.proto == probe::kUdpProto);
    CHECK(store.update_calls == 1);

    result = service.update(999, updated_input, updated);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kNotFound);

    std::vector<probe::Rule> listed;
    CHECK(service.list(listed).ok());
    CHECK(listed.size() == 1);

    store.insert_result =
        probe::OpResult::failure(probe::OpStatus::kStorageError, "insert failed");
    const int replace_before_failed_add = filter.replace_calls;
    result = service.add(input, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kStorageError);
    CHECK(filter.replace_calls == replace_before_failed_add);

    store.insert_result = probe::OpResult::success();
    CHECK(service.add(input, created).ok());
    CHECK(service.add(input, created).ok());
    result = service.add(input, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kLimitExceeded);

    std::size_t deleted = 0;
    result = service.remove({1, 2}, deleted);
    CHECK(result.ok());
    CHECK(deleted == 2);
    CHECK(store.delete_calls == 1);

    result = service.remove({}, deleted);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kInvalidArgument);

    CHECK(service.list(listed).ok());
    CHECK(listed.size() == 1);
}

void test_wire_helpers() {
    const std::uint8_t bytes16[] = {0x12, 0x34, 0x56, 0x78};
    CHECK(probe::wire::be16(bytes16) == 0x1234);
    CHECK(probe::wire::be16(bytes16 + 1) == 0x3456);  // 非对齐偏移

    const std::uint8_t bytes32[] = {0xde, 0xad, 0xbe, 0xef, 0x01};
    CHECK(probe::wire::be32(bytes32) == 0xDEADBEEFu);
    CHECK(probe::wire::be32(bytes32 + 1) == 0xADBEEF01u);  // 非对齐偏移
    CHECK(probe::wire::u8(bytes32) == 0xde);
}

void test_shutdown_summary_fields() {
    probe::StatsSnapshot snapshot;
    auto& zeek = snapshot.engines[probe::engine_index(probe::Engine::kZeek)];
    zeek.sent.packets = 2507120;
    zeek.sent.bytes = 2298664496;
    zeek.send_errors.packets = 19580;
    zeek.mtu_errors.packets = 147816;
    zeek.unavailable_drops.packets = 1257;
    snapshot.flow.new_flows = 12;
    snapshot.flow.hits = 34;
    snapshot.flow.denied = 5;
    snapshot.flow.active_flows = 7;

    const std::string summary = probe::format_shutdown_summary(snapshot);
    const std::string expected =
        "zeek sent 2507120/2298664496 B, send_errors 19580, mtu_errors 147816, "
        "unavailable_drops 1257";
    CHECK(summary.find(expected) != std::string::npos);
    CHECK(summary.find("mtu_errors 147816") != std::string::npos);
    CHECK(summary.find("send_errors 19580") != std::string::npos);
    CHECK(summary.find("flow new 12, hits 34, denied 5") != std::string::npos);
    CHECK(summary.find("active 7") != std::string::npos);
}

void test_offload_ioctl_unsupported() {
    CapturingLogger logger;
    std::string error;
    probe::set_ioctl_hook_for_tests(&test_ioctl);
    auto network = probe::create_network_system("/sys", logger, error);
    CHECK(network != nullptr);
    if (!network) {
        probe::set_ioctl_hook_for_tests(nullptr);
        return;
    }
    probe::OffloadState state;

    g_ioctl_mode = IoctlTestMode::kGfeaturesUnsupported;
    auto result = network->query_offload("probe-ioctl", state);
    CHECK(result.ok());
    CHECK(!state.gro);
    CHECK(!state.tso);
    CHECK(!state.gso);
    CHECK(logger.has("feature=gro"));
    CHECK(logger.has("unsupported by kernel/driver; skip"));

    logger.messages.clear();
    g_ioctl_mode = IoctlTestMode::kGflagsUnsupported;
    result = network->query_offload("probe-ioctl", state);
    CHECK(result.ok());
    CHECK(!state.lro);
    CHECK(state.gro);
    CHECK(state.tso);
    CHECK(state.gso);
    CHECK(logger.has("feature=lro"));
    CHECK(logger.has("unsupported by kernel/driver; skip"));

    logger.messages.clear();
    g_ioctl_mode = IoctlTestMode::kSfeaturesUnsupported;
    result = network->disable_offload("probe-ioctl", probe::OffloadFeature::kGro);
    CHECK(result.ok());
    CHECK(logger.has("feature=gro"));
    CHECK(logger.has("unsupported by kernel/driver; skip"));

    logger.messages.clear();
    g_ioctl_mode = IoctlTestMode::kEperm;
    result = network->disable_offload("probe-ioctl", probe::OffloadFeature::kGro);
    CHECK(!result.ok());
    CHECK(result.message.find("Operation not permitted") != std::string::npos);
    CHECK(!logger.has("unsupported by kernel/driver; skip"));

    probe::set_ioctl_hook_for_tests(nullptr);
}

void test_spool_config() {
    std::error_code ec;
    const auto data_dir = std::filesystem::current_path() / "probe-framework-spool-data";
    std::filesystem::remove_all(data_dir, ec);

    const auto load = [&](const std::string& name, const std::string& json_text,
                          probe::AppConfig& loaded, std::string& load_error) {
        const auto path = write_temp_config(name, json_text);
        probe::CliOptions options;
        options.config_path = path.string();
        options.db_path = (data_dir / "filters.db").string();
        load_error.clear();
        const bool ok = probe::load_config(options, loaded, load_error);
        std::filesystem::remove(path);
        return ok;
    };

    probe::AppConfig config;
    std::string error;
    CHECK(load("probe-spool-ok.json",
               R"json({"spool":{"enabled":true,"path":"/tmp/probe-spool","handoff_enabled":true,"handoff_dir":"/tmp/probe-spool-ready","handoff_gid":12345,"max_bytes":2097152,"segment_bytes":1048576,"segment_interval_ms":500,"retention_ms":60000,"min_free_bytes":0,"queue_capacity":16,"queue_bytes":4096,"recovery_interval_ms":100}})json",
               config, error));
    CHECK(config.spool.enabled);
    CHECK(config.spool.path == "/tmp/probe-spool");
    CHECK(config.spool.handoff_enabled);
    CHECK(config.spool.handoff_dir == "/tmp/probe-spool-ready");
    CHECK(config.spool.handoff_gid == 12345);
    CHECK(config.spool.max_bytes == 2097152ULL);
    CHECK(config.spool.segment_bytes == 1048576ULL);
    CHECK(config.spool.segment_interval_ms == 500);
    CHECK(config.spool.retention_ms == 60000);
    CHECK(config.spool.queue_capacity == 16);
    CHECK(config.spool.queue_bytes == 4096);
    CHECK(config.spool.recovery_interval_ms == 100);

    // 未配置 spool 段时使用内置默认值。
    CHECK(load("probe-spool-defaults.json",
               R"json({"capture":{"interface":"any"}})json", config, error));
    CHECK(config.spool.enabled);
    CHECK(config.spool.path == "/xbits/data/spool");
    CHECK(config.spool.max_bytes == 120000000000ULL);

    // 关闭 spool 时不要求 path。
    CHECK(load("probe-spool-disabled.json",
               R"json({"spool":{"enabled":false,"path":""}})json", config, error));
    CHECK(!config.spool.enabled);

    // segment_bytes > max_bytes 非法（否则轮转无法完成任务）。
    CHECK(!load("probe-spool-segment-too-large.json",
                R"json({"spool":{"max_bytes":1048576,"segment_bytes":2097152}})json", config,
                error));
    CHECK(!error.empty());

    // 范围校验。
    CHECK(!load("probe-spool-bad-retention.json",
                R"json({"spool":{"retention_ms":1}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-spool-bad-queue.json",
                R"json({"spool":{"queue_bytes":1}})json", config, error));
    CHECK(!error.empty());

    // 未知键必须被拒绝，避免拼写错误静默失效。
    CHECK(!load("probe-spool-unknown-key.json",
                R"json({"spool":{"max_byte":1048576}})json", config, error));
    CHECK(!error.empty());

    // FEAT-03 handoff 校验：启用时目录非空、不得与 spool.path 相同，gid 有范围。
    CHECK(!load("probe-spool-handoff-empty.json",
                R"json({"spool":{"handoff_enabled":true,"handoff_dir":""}})json", config,
                error));
    CHECK(!error.empty());
    CHECK(!load("probe-spool-handoff-same-dir.json",
                R"json({"spool":{"path":"/tmp/probe-spool","handoff_enabled":true,"handoff_dir":"/tmp/probe-spool/../probe-spool"}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-spool-handoff-gid.json",
                R"json({"spool":{"handoff_gid":2147483648}})json", config, error));
    CHECK(!error.empty());
    // handoff 只是 spool 段的镜像：spool 关闭时不允许开启，避免配置静默失效。
    CHECK(!load("probe-spool-handoff-without-spool.json",
                R"json({"spool":{"enabled":false,"handoff_enabled":true,"handoff_dir":"/tmp/probe-spool-ready"}})json",
                config, error));
    CHECK(!error.empty());

    std::filesystem::remove_all(data_dir, ec);
}

void test_connector_state_config() {
    std::error_code ec;
    const auto data_dir = std::filesystem::current_path() / "probe-framework-connector-state-data";
    std::filesystem::remove_all(data_dir, ec);

    const auto load = [&](const std::string& name, const std::string& json_text,
                          probe::AppConfig& loaded, std::string& load_error) {
        const auto path = write_temp_config(name, json_text);
        probe::CliOptions options;
        options.config_path = path.string();
        options.db_path = (data_dir / "filters.db").string();
        load_error.clear();
        const bool ok = probe::load_config(options, loaded, load_error);
        std::filesystem::remove(path);
        return ok;
    };

    probe::AppConfig config;
    std::string error;

    // --check-config 无副作用：不会创建/读取 state_file，也不会创建 store 目录。
    const auto check_path = write_temp_config(
        "probe-connector-state-check.json",
        R"json({"capture":{"interface":"any"},"connector_state":{"state_file":"/nonexistent/probe-state.json"}})json");
    error.clear();
    CHECK(probe::check_config_file(check_path.string(), error));
    CHECK(error.empty());
    CHECK(!std::filesystem::exists("/nonexistent/probe-state.json"));
    CHECK(!std::filesystem::exists(data_dir));
    std::filesystem::remove(check_path);

    // 旧配置（没有 connector_state 段）必须能启动并使用默认值。
    CHECK(load("probe-connector-state-defaults.json",
               R"json({"capture":{"interface":"any"}})json", config, error));
    CHECK(config.api.connector_state.enabled);
    CHECK(config.api.connector_state.state_file == "/run/probe/egress/connector-state.json");
    CHECK(config.api.connector_state.stale_ms == 5000);
    CHECK(config.api.connector_state.control_business);
    CHECK(!config.api.suricata.enabled);

    CHECK(load("probe-connector-state-ok.json",
               R"json({"capture":{"interface":"any"},"connector_state":{"enabled":true,"state_file":"/tmp/probe-state.json","stale_ms":1500}})json",
               config, error));
    CHECK(config.api.connector_state.enabled);
    CHECK(config.api.connector_state.state_file == "/tmp/probe-state.json");
    CHECK(config.api.connector_state.stale_ms == 1500);
    CHECK(config.api.connector_state.control_business);  // 缺省 true

    // FEAT-06b：control_business 可关闭；类型必须为 bool。
    CHECK(load("probe-connector-state-control-business.json",
               R"json({"capture":{"interface":"any"},"connector_state":{"enabled":true,"control_business":false}})json",
               config, error));
    CHECK(!config.api.connector_state.control_business);
    CHECK(!load("probe-connector-state-control-business-bad.json",
                R"json({"connector_state":{"control_business":"no"}})json", config, error));
    CHECK(!error.empty());

    // 顶层 suricata 段（FEAT-06b）：只允许 enabled；默认 false；坏类型/未知键拒绝。
    CHECK(load("probe-suricata-defaults.json",
               R"json({"capture":{"interface":"any"}})json", config, error));
    CHECK(!config.api.suricata.enabled);
    CHECK(load("probe-suricata-on.json",
               R"json({"capture":{"interface":"any"},"spool":{"handoff_enabled":true},"suricata":{"enabled":true}})json",
               config, error));
    CHECK(config.api.suricata.enabled);
    CHECK(config.spool.handoff_enabled);
    CHECK(!load("probe-suricata-unknown-key.json",
                R"json({"suricata":{"enabled":true,"container":"suricata"}})json", config,
                error));
    CHECK(!error.empty());
    CHECK(!load("probe-suricata-bad-type.json",
                R"json({"suricata":{"enabled":"yes"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-suricata-not-object.json", R"json({"suricata":true})json", config,
                error));
    CHECK(!error.empty());

    // suricata.enabled=true + handoff 关闭是允许的：/api/v1/health 报
    // modules.suricata.state=misconfigured，--check-config 不得因组合而失败。
    const auto suricata_misconfigured = write_temp_config(
        "probe-suricata-misconfigured.json",
        R"json({"capture":{"interface":"any"},"suricata":{"enabled":true}})json");
    error.clear();
    CHECK(probe::check_config_file(suricata_misconfigured.string(), error));
    CHECK(error.empty());
    std::filesystem::remove(suricata_misconfigured);

    // 关闭观测时不要求 state_file（空字符串允许）。
    CHECK(load("probe-connector-state-disabled.json",
               R"json({"capture":{"interface":"any"},"connector_state":{"enabled":false,"state_file":""}})json",
               config, error));
    CHECK(!config.api.connector_state.enabled);
    CHECK(config.api.connector_state.state_file.empty());

    // 范围：stale_ms 必须在 [100, 3600000]。
    CHECK(load("probe-connector-state-min.json",
               R"json({"capture":{"interface":"any"},"connector_state":{"stale_ms":100}})json",
               config, error));
    CHECK(config.api.connector_state.stale_ms == 100);
    CHECK(load("probe-connector-state-max.json",
               R"json({"capture":{"interface":"any"},"connector_state":{"stale_ms":3600000}})json",
               config, error));
    CHECK(config.api.connector_state.stale_ms == 3600000);
    CHECK(!load("probe-connector-state-too-small.json",
                R"json({"capture":{"interface":"any"},"connector_state":{"stale_ms":99}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-connector-state-too-large.json",
                R"json({"capture":{"interface":"any"},"connector_state":{"stale_ms":3600001}})json",
                config, error));
    CHECK(!error.empty());

    // 未知键必须被拒绝。
    CHECK(!load("probe-connector-state-unknown-key.json",
                R"json({"connector_state":{"state":"/tmp/state.json"}})json", config, error));
    CHECK(!error.empty());

    // state_file 必须是绝对路径、不能是控制字符/目录。
    CHECK(!load("probe-connector-state-relative.json",
                R"json({"connector_state":{"state_file":"relative/state.json"}})json", config,
                error));
    CHECK(!error.empty());
    CHECK(!load("probe-connector-state-directory.json",
                R"json({"connector_state":{"state_file":"/tmp/state/"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-connector-state-control.json",
                R"json({"connector_state":{"state_file":"/tmp/state\n.json"}})json", config,
                error));
    CHECK(!error.empty());
    // enabled=true 且 state_file 为空必须拒绝。
    CHECK(!load("probe-connector-state-empty.json",
                R"json({"connector_state":{"enabled":true,"state_file":""}})json", config,
                error));
    CHECK(!error.empty());

    // 未知顶层键仍被拒绝（新段不能放松根对象校验）。
    CHECK(!load("probe-connector-state-bad-root.json",
                R"json({"connector":{"enabled":true}})json", config, error));
    CHECK(!error.empty());

    // 序列化包含新段（默认值与覆盖值都要出现）。
    probe::AppConfig serialized;
    serialized.api.connector_state.enabled = false;
    serialized.api.connector_state.state_file = "/tmp/serialized-state.json";
    serialized.api.connector_state.stale_ms = 2500;
    serialized.api.connector_state.control_business = false;
    serialized.api.suricata.enabled = true;
    std::string output;
    CHECK(probe::config_to_json(serialized, output, error));
    const auto parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("connector_state").at("enabled") == false);
    CHECK(parsed.at("connector_state").at("state_file") == "/tmp/serialized-state.json");
    CHECK(parsed.at("connector_state").at("stale_ms") == 2500);
    CHECK(parsed.at("connector_state").at("control_business") == false);
    CHECK(parsed.at("suricata").at("enabled") == true);

    std::filesystem::remove_all(data_dir, ec);
}

void test_ndpi_health_config() {
    std::error_code ec;
    const auto data_dir = std::filesystem::current_path() / "probe-framework-ndpi-data";
    std::filesystem::remove_all(data_dir, ec);

    const auto load = [&](const std::string& name, const std::string& json_text,
                          probe::AppConfig& loaded, std::string& load_error) {
        const auto path = write_temp_config(name, json_text);
        probe::CliOptions options;
        options.config_path = path.string();
        options.db_path = (data_dir / "filters.db").string();
        load_error.clear();
        const bool ok = probe::load_config(options, loaded, load_error);
        std::filesystem::remove(path);
        return ok;
    };

    probe::AppConfig config;
    std::string error;

    // --check-config 不读取健康文件、不创建 store 目录（无副作用）。
    // 必须在任何 load() 之前断言：load_config 会创建 db_path 所在目录。
    const auto check_path = write_temp_config(
        "probe-ndpi-check.json",
        R"json({"capture":{"interface":"any"},"ndpi":{"health_file":"/nonexistent/ndpi-health.json"}})json");
    error.clear();
    CHECK(probe::check_config_file(check_path.string(), error));
    CHECK(error.empty());
    CHECK(!std::filesystem::exists("/nonexistent/ndpi-health.json"));
    CHECK(!std::filesystem::exists(data_dir));
    std::filesystem::remove(check_path);

    // 旧配置（没有 ndpi 段）必须能启动：默认开启观测，缺失文件只让健康降级。
    CHECK(load("probe-ndpi-defaults.json",
               R"json({"capture":{"interface":"any"}})json", config, error));
    CHECK(config.api.ndpi.enabled);
    CHECK(config.api.ndpi.health_file == "/run/probe/egress/ndpi-health.json");
    CHECK(config.api.ndpi.stale_ms == 5000);

    // 覆盖值。
    CHECK(load("probe-ndpi-ok.json",
               R"json({"capture":{"interface":"any"},"ndpi":{"enabled":true,"health_file":"/tmp/ndpi-health.json","stale_ms":1500}})json",
               config, error));
    CHECK(config.api.ndpi.enabled);
    CHECK(config.api.ndpi.health_file == "/tmp/ndpi-health.json");
    CHECK(config.api.ndpi.stale_ms == 1500);

    // 关闭观测时不要求 health_file（空字符串允许）。
    CHECK(load("probe-ndpi-disabled.json",
               R"json({"capture":{"interface":"any"},"ndpi":{"enabled":false,"health_file":""}})json",
               config, error));
    CHECK(!config.api.ndpi.enabled);
    CHECK(config.api.ndpi.health_file.empty());

    // 范围：stale_ms 必须在 [100, 3600000]。
    CHECK(load("probe-ndpi-min.json",
               R"json({"capture":{"interface":"any"},"ndpi":{"stale_ms":100}})json", config,
               error));
    CHECK(config.api.ndpi.stale_ms == 100);
    CHECK(load("probe-ndpi-max.json",
               R"json({"capture":{"interface":"any"},"ndpi":{"stale_ms":3600000}})json", config,
               error));
    CHECK(config.api.ndpi.stale_ms == 3600000);
    CHECK(!load("probe-ndpi-too-small.json",
                R"json({"capture":{"interface":"any"},"ndpi":{"stale_ms":99}})json", config,
                error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-too-large.json",
                R"json({"capture":{"interface":"any"},"ndpi":{"stale_ms":3600001}})json", config,
                error));
    CHECK(!error.empty());

    // 未知键/坏类型/非对象必须被拒绝。
    CHECK(!load("probe-ndpi-unknown-key.json",
                R"json({"ndpi":{"file":"/tmp/x.json"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-bad-enabled.json", R"json({"ndpi":{"enabled":"yes"}})json",
                config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-bad-stale.json", R"json({"ndpi":{"stale_ms":true}})json", config,
                error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-not-object.json", R"json({"ndpi":true})json", config, error));
    CHECK(!error.empty());

    // health_file 必须是绝对路径、不能是控制字符/目录。
    CHECK(!load("probe-ndpi-relative.json",
                R"json({"ndpi":{"health_file":"relative/health.json"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-directory.json",
                R"json({"ndpi":{"health_file":"/tmp/health/"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-control.json",
                R"json({"ndpi":{"health_file":"/tmp/health\n.json"}})json", config, error));
    CHECK(!error.empty());
    CHECK(!load("probe-ndpi-empty.json",
                R"json({"ndpi":{"enabled":true,"health_file":""}})json", config, error));
    CHECK(!error.empty());

    // 序列化包含新段（默认值与覆盖值都要出现）。
    probe::AppConfig serialized;
    serialized.api.ndpi.enabled = false;
    serialized.api.ndpi.health_file = "/tmp/serialized-ndpi-health.json";
    serialized.api.ndpi.stale_ms = 2500;
    std::string output;
    CHECK(probe::config_to_json(serialized, output, error));
    const auto parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("ndpi").at("enabled") == false);
    CHECK(parsed.at("ndpi").at("health_file") == "/tmp/serialized-ndpi-health.json");
    CHECK(parsed.at("ndpi").at("stale_ms") == 2500);

    std::filesystem::remove_all(data_dir, ec);
}

void test_engine_names() {
    CHECK(probe::kEngineCount == static_cast<std::size_t>(1));
    CHECK(std::string(probe::engine_name(probe::Engine::kZeek)) == "zeek");
    probe::Engine engine = probe::Engine::kZeek;
    CHECK(probe::engine_from_name("zeek", engine));
    CHECK(engine == probe::Engine::kZeek);
    CHECK(!probe::engine_from_name("dpi", engine));
    CHECK(!probe::engine_from_name("suricata", engine));
    CHECK(!probe::engine_from_name("nope", engine));
    CHECK(std::string(probe::engine_state_name(probe::EngineState::kPeerWaitUp)) ==
          "peer_wait_up");
    CHECK(std::string(probe::engine_state_name(probe::EngineState::kMtuMismatch)) ==
          "mtu_mismatch");
}

}  // namespace

int main() {
    test_log_levels();
    test_cli();
    test_config_file();
    test_default_paths_and_root();
    test_usage_text();
    test_config_json_output();
    test_check_config_file();
    test_api_token_env_override();
    test_engine_netns_config();
    test_spool_config();
    test_connector_state_config();
    test_ndpi_health_config();
    test_network_system_sysfs();
    test_veth_mtu_resolution();
    test_rule_service();
    test_wire_helpers();
    test_shutdown_summary_fields();
    test_offload_ioctl_unsupported();
    test_engine_names();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("framework tests passed\n");
    return 0;
}
