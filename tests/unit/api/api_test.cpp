// api 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.6）。
// 伪造 IRuleAdmin/IDispatch/IStats + 本机回环端口，不需要 root、不需要真实数据面。

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "httplib.h"
#include "nlohmann/json.hpp"
#include "probe/api.hpp"
#include "probe/dispatch.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"
#include "probe/version.hpp"

namespace {

using Json = nlohmann::json;

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                        \
    do {                                                                        \
        if (!(expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);        \
        }                                                                       \
    } while (false)

#define CHECK_FALSE(expr)                                                       \
    do {                                                                        \
        if ((expr)) {                                                           \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(actual, expected)                                              \
    do {                                                                        \
        const auto actual_value = (actual);                                     \
        const auto expected_value = (expected);                                 \
        if (!(actual_value == expected_value)) {                                \
            report_failure(__FILE__, __LINE__,                                  \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                       \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

class FakeRuleAdmin final : public probe::IRuleAdmin {
public:
    std::vector<probe::Rule> rules;
    std::int64_t next_id = 1;
    bool override_next_mutation = false;
    probe::OpResult override_result;

    probe::OpResult normalize(const probe::RuleInput& input, probe::Rule& out) override {
        const std::string fields[4] = {input.src_ip, input.dst_ip, input.dst_port, input.proto};
        for (const std::string& field : fields) {
            if (field.empty()) {
                return probe::OpResult::failure(probe::OpStatus::kInvalidArgument,
                                                "field is required");
            }
        }
        out = probe::Rule{};
        out.src_cidr = input.src_ip == "any" ? "any" : input.src_ip;
        out.dst_cidr = input.dst_ip == "any" ? "any" : input.dst_ip;
        if (input.dst_port == "any") {
            out.dst_port = probe::kAnyPort;
        } else {
            if (input.dst_port.find_first_not_of("0123456789") != std::string::npos) {
                return probe::OpResult::failure(probe::OpStatus::kInvalidArgument,
                                                "dst_port must be any or 1..65535");
            }
            out.dst_port = static_cast<std::uint16_t>(std::stoi(input.dst_port));
        }
        if (input.proto == "any") {
            out.proto = probe::kAnyProto;
        } else if (input.proto == "tcp" || input.proto == "TCP") {
            out.proto = probe::kTcpProto;
        } else if (input.proto == "udp" || input.proto == "UDP") {
            out.proto = probe::kUdpProto;
        } else {
            return probe::OpResult::failure(probe::OpStatus::kInvalidArgument,
                                            "proto must be any, tcp or udp");
        }
        return probe::OpResult::success();
    }

    probe::OpResult list(std::vector<probe::Rule>& out) override {
        out = rules;
        return probe::OpResult::success();
    }

    probe::OpResult add(const probe::RuleInput& input, probe::Rule& created) override {
        if (override_next_mutation) {
            return override_result;
        }
        probe::Rule rule;
        const probe::OpResult normalized = normalize(input, rule);
        if (!normalized.ok()) {
            return normalized;
        }
        rule.id = next_id++;
        rule.created_at = "2026-12-21T02:11:22.123Z";
        rule.updated_at = rule.created_at;
        rules.push_back(rule);
        created = rule;
        return probe::OpResult::success();
    }

    probe::OpResult update(std::int64_t id, const probe::RuleInput& input,
                           probe::Rule& updated) override {
        if (override_next_mutation) {
            return override_result;
        }
        for (probe::Rule& rule : rules) {
            if (rule.id != id) {
                continue;
            }
            probe::Rule next;
            const probe::OpResult normalized = normalize(input, next);
            if (!normalized.ok()) {
                return normalized;
            }
            next.id = rule.id;
            next.created_at = rule.created_at;
            next.updated_at = "2026-12-21T02:11:33.000Z";
            rule = next;
            updated = next;
            return probe::OpResult::success();
        }
        return probe::OpResult::failure(probe::OpStatus::kNotFound, "rule does not exist");
    }

    probe::OpResult remove(const std::vector<std::int64_t>& ids, std::size_t& deleted) override {
        deleted = 0;
        if (override_next_mutation) {
            return override_result;
        }
        for (const std::int64_t id : ids) {
            for (std::size_t index = 0; index < rules.size(); ++index) {
                if (rules[index].id == id) {
                    rules.erase(rules.begin() + static_cast<std::ptrdiff_t>(index));
                    ++deleted;
                    break;
                }
            }
        }
        return probe::OpResult::success();
    }
};

class FakeDispatch final : public probe::IDispatch {
public:
    std::array<probe::EngineStatus, probe::kEngineCount> statuses{};
    int check_calls = 0;
    bool fail_check_once = false;

    probe::OpResult start() override { return probe::OpResult::success(); }
    void stop() override {}
    void submit(probe::FrameView) override {}
    probe::EngineStatus status(probe::Engine engine) const override {
        const std::size_t index = probe::engine_index(engine);
        return index < probe::kEngineCount ? statuses[index] : probe::EngineStatus{};
    }
    void check_once() override {
        ++check_calls;
        if (fail_check_once) {
            throw std::runtime_error("check_once failed");
        }
    }
    bool any_available() const noexcept override { return true; }
};

class FakeStats final : public probe::IStats {
public:
    probe::StatsSnapshot snapshot_data;
    void on_captured(std::size_t) noexcept override {}
    void on_matched(std::size_t) noexcept override {}
    void on_filtered_out(std::size_t) noexcept override {}
    void on_accepted(std::size_t) noexcept override {}
    void on_queue_drop(std::size_t) noexcept override {}
    void on_all_down_drop(std::size_t) noexcept override {}
    void on_sent(probe::Engine, std::size_t) noexcept override {}
    void on_send_error(probe::Engine, std::size_t) noexcept override {}
    void on_mtu_error(probe::Engine, std::size_t) noexcept override {}
    void on_unavailable_drop(probe::Engine, std::size_t) noexcept override {}
    probe::StatsSnapshot snapshot() const override { return snapshot_data; }
    probe::OpResult start_sampling() override { return probe::OpResult::success(); }
    void stop_sampling() override {}
};

std::string temp_connector_state_path() {
    const auto path = std::filesystem::temp_directory_path() /
                      ("probe-api-connector-state-" + std::to_string(::getpid()) + ".json");
    std::error_code ec;
    std::filesystem::remove(path, ec);
    return path.string();
}

std::string temp_ndpi_health_path() {
    const auto path = std::filesystem::temp_directory_path() /
                      ("probe-api-ndpi-health-" + std::to_string(::getpid()) + ".json");
    std::error_code ec;
    std::filesystem::remove(path, ec);
    return path.string();
}

std::int64_t monotonic_ms() {
    struct timespec now {};
    if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

std::string current_boot_id() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return {};
    }
    std::string line;
    std::getline(input, line);
    return line;
}

void write_text_file(const std::string& path, const std::string& content) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << content;
}

std::string connector_state_json(const std::string& state,
                                 std::int64_t updated_monotonic_ms,
                                 const std::string& boot_id, const std::string& reason) {
    Json document;
    document["state"] = state;
    document["epoch"] = 7;
    document["pid"] = 12345;
    document["boot_id"] = boot_id;
    document["updated_monotonic_ms"] = updated_monotonic_ms;
    document["reason"] = reason;
    return document.dump();
}

std::string ndpi_health_json(const std::string& boot_id,
                             std::int64_t updated_monotonic_ms, bool loaded = true,
                             const std::string& plugin = "NDPI::Zeek") {
    Json document;
    document["schema"] = 1;
    document["loaded"] = loaded;
    document["plugin"] = plugin;
    document["plugin_version"] = "0.2.0";
    document["ndpi_api_version"] = 600;
    document["ndpi_revision"] = "6.0-1a52933";
    document["license_tier"] = "not_for_profit_lgpl";
    document["pid"] = 12345;
    document["boot_id"] = boot_id;
    document["updated_monotonic_ms"] = updated_monotonic_ms;
    return document.dump();
}

// 测试侧独立的 UTF-8 校验（Unicode 表 3-7），用于确认脱敏输出不会被 strict dump 拒绝。
bool is_valid_utf8(const std::string& text) {
    std::size_t index = 0;
    while (index < text.size()) {
        const unsigned char byte = static_cast<unsigned char>(text[index]);
        std::size_t length = 0;
        if (byte < 0x80) {
            length = 1;
        } else if (byte >= 0xc2 && byte <= 0xdf) {
            length = 2;
        } else if (byte >= 0xe0 && byte <= 0xef) {
            length = 3;
        } else if (byte >= 0xf0 && byte <= 0xf4) {
            length = 4;
        } else {
            return false;
        }
        if (index + length > text.size()) {
            return false;
        }
        for (std::size_t offset = 1; offset < length; ++offset) {
            if ((static_cast<unsigned char>(text[index + offset]) & 0xc0) != 0x80) {
                return false;
            }
        }
        if (length == 3) {
            const unsigned char second = static_cast<unsigned char>(text[index + 1]);
            if ((byte == 0xe0 && second < 0xa0) || (byte == 0xed && second > 0x9f)) {
                return false;
            }
        } else if (length == 4) {
            const unsigned char second = static_cast<unsigned char>(text[index + 1]);
            if ((byte == 0xf0 && second < 0x90) || (byte == 0xf4 && second > 0x8f)) {
                return false;
            }
        }
        index += length;
    }
    return true;
}

struct Fixture {
    NullLogger logger;
    FakeRuleAdmin admin;
    FakeDispatch dispatch;
    FakeStats stats;
    std::unique_ptr<probe::IApiServer> api;
    int port = 0;
    std::string connector_state_path;
    std::string ndpi_health_path;

    bool start_api(std::size_t max_body_bytes = 4096, std::string token = {},
                   std::string effective_config = {},
                   probe::ConnectorStateConfig connector_state = {},
                   bool suricata_enabled = false,
                   probe::NdpiHealthConfig ndpi = {}) {
        // 测试默认使用 /tmp 下的独立状态文件，避免依赖宿主机的 /run/probe。
        if (connector_state.state_file == probe::ConnectorStateConfig{}.state_file) {
            connector_state.state_file = temp_connector_state_path();
        }
        connector_state_path = connector_state.state_file;
        if (ndpi.health_file == probe::NdpiHealthConfig{}.health_file) {
            ndpi.health_file = temp_ndpi_health_path();
        }
        ndpi_health_path = ndpi.health_file;
        std::string error;
        probe::ApiConfig config;
        config.max_body_bytes = max_body_bytes;
        config.token = std::move(token);
        config.effective_config_json = std::move(effective_config);
        config.capture_interface = "any";
        config.connector_state = std::move(connector_state);
        config.suricata.enabled = suricata_enabled;
        config.ndpi = std::move(ndpi);
        for (int candidate = 18200; candidate < 18400; ++candidate) {
            config.port = static_cast<std::uint16_t>(candidate);
            std::unique_ptr<probe::IApiServer> server =
                probe::create_api_server(config, logger, admin, dispatch, stats, error);
            if (!server) {
                report_failure(__FILE__, __LINE__, "create_api_server failed");
                return false;
            }
            if (server->start().ok()) {
                api = std::move(server);
                port = candidate;
                return true;
            }
        }
        report_failure(__FILE__, __LINE__, "could not bind any test port");
        return false;
    }
};

struct Response {
    int status = 0;
    std::string body;
    std::string allow_header;
    std::string www_authenticate;
};

Response request(Fixture& fixture, const char* method, const std::string& path,
                 const std::string& body = std::string(),
                 const char* content_type = "application/json",
                 const char* authorization = nullptr) {
    httplib::Client client("127.0.0.1", fixture.port);
    client.set_read_timeout(5, 0);
    client.set_write_timeout(5, 0);
    httplib::Headers headers;
    if (authorization != nullptr) {
        headers.emplace("Authorization", authorization);
    }
    httplib::Result result;
    const std::string http_method(method);
    if (http_method == "GET") {
        result = client.Get(path, headers);
    } else if (http_method == "POST") {
        result = client.Post(path, headers, body, content_type);
    } else if (http_method == "PUT") {
        result = client.Put(path, headers, body, content_type);
    } else {
        result = client.Delete(path, headers);
    }
    Response out;
    if (!result) {
        report_failure(__FILE__, __LINE__,
                       std::string("request failed: ") + method + " " + path);
        return out;
    }
    out.status = result->status;
    out.body = result->body;
    out.allow_header = result->get_header_value("Allow");
    out.www_authenticate = result->get_header_value("WWW-Authenticate");
    return out;
}

Json parse_body(const Response& response) {
    try {
        return Json::parse(response.body);
    } catch (const std::exception&) {
        report_failure(__FILE__, __LINE__, "response body is not JSON: " + response.body);
        return Json::object();
    }
}

void test_health_and_unknown_routes(Fixture& fixture) {
    const Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    const Json body = parse_body(health);
    CHECK_EQ(body["status"].get<std::string>(), std::string("ok"));
    // 版本号单一来源（item 223）：health.version 必须等于构建注入的 PROBE_VERSION，
    // 与 --version 同源同值；若有人再在模块里加 #ifndef 兜底，这里会立刻暴露。
    CHECK_EQ(body["version"].get<std::string>(), std::string(PROBE_VERSION));
    CHECK_TRUE(body.contains("contract"));
    CHECK_EQ(body["contract"].get<std::string>(), std::string(probe::kContractVersion));
    CHECK_TRUE(body.contains("uptime_ms"));
    // v1.5.0 加法：modules 覆盖各模块；suricata 由 06b 接入，只报告 probe 可观测事实。
    CHECK_TRUE(body.contains("modules"));
    CHECK_TRUE(body["modules"].contains("capture"));
    CHECK_TRUE(body["modules"].contains("flow"));
    CHECK_TRUE(body["modules"].contains("spool"));
    CHECK_TRUE(body["modules"].contains("zeek"));
    CHECK_TRUE(body["modules"].contains("connector"));
    CHECK_TRUE(body["modules"].contains("kafka"));
    CHECK_TRUE(body["modules"].contains("suricata"));
    CHECK_FALSE(body["modules"]["suricata"]["enabled"].get<bool>());
    CHECK_EQ(body["modules"]["suricata"]["state"].get<std::string>(),
             std::string("disabled"));
    CHECK_EQ(body["modules"]["suricata"]["container"].get<std::string>(),
             std::string("not_observed"));
    CHECK_FALSE(body["modules"]["suricata"]["handoff"]["enabled"].get<bool>());
    // M2b：nDPI 插件健康子对象始终存在；没有健康文件时降级为 unavailable，
    // 不得把缺失文件说成“插件健康”，也不得改变既有 modules.zeek 字段。
    CHECK_TRUE(body["modules"]["zeek"].contains("ndpi"));
    CHECK_TRUE(body["modules"]["zeek"].contains("state"));
    CHECK_TRUE(body["modules"]["zeek"].contains("local_veth"));
    CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["enabled"].get<bool>());
    CHECK_EQ(body["modules"]["zeek"]["ndpi"]["state"].get<std::string>(),
             std::string("unavailable"));
    CHECK_FALSE(body["modules"]["zeek"]["ndpi"]["loaded"].get<bool>());
    CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["stale"].get<bool>());
    CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["plugin_version"].is_null());
    // FEAT-06b：顶层 business 与 stats 同形状；默认快照（测试未发布）为 stopped。
    CHECK_TRUE(body.contains("business"));
    CHECK_EQ(body["business"]["state"].get<std::string>(), std::string("stopped"));
    CHECK_TRUE(body["business"]["reason"].is_null());
    CHECK_TRUE(body["business"]["last_error"].is_null());
    CHECK_FALSE(body["business"]["control_enabled"].get<bool>());
    // spool 降级不改变 capture 可用性，但必须能从健康接口解释。
    CHECK_TRUE(body.contains("spool"));
    CHECK_EQ(body["spool"]["state"].get<std::string>(), std::string("disabled"));
    CHECK_FALSE(body["spool"]["degraded"].get<bool>());

    const Response unknown = request(fixture, "GET", "/api/v1/nope");
    CHECK_EQ(unknown.status, 404);

    // 已知路由、方法不支持 → 405 + Allow。
    const Response wrong_method = request(fixture, "GET", "/api/v1/filters/delete");
    CHECK_EQ(wrong_method.status, 405);
    CHECK_TRUE(wrong_method.allow_header.find("POST") != std::string::npos);
    const Json error = parse_body(wrong_method);
    CHECK_EQ(error["error"]["code"].get<std::string>(), std::string("method_not_allowed"));
}

void test_health_modules_and_connector_state(Fixture& fixture) {
    probe::EngineStatus zeek;
    zeek.engine = probe::Engine::kZeek;
    zeek.state = probe::EngineState::kAvailable;
    zeek.local_veth = "zeek-out";
    zeek.peer_veth = "zeek-in";
    zeek.detail = "link up";
    zeek.checked_at_ms = 42;
    fixture.dispatch.statuses[0] = zeek;

    probe::StatsSnapshot snapshot;
    snapshot.uptime_ms = 777;
    snapshot.captured = probe::Counter{7, 700};
    snapshot.matched = probe::Counter{5, 500};
    snapshot.filtered_out = probe::Counter{2, 200};
    snapshot.accepted = probe::Counter{5, 500};
    snapshot.queue_drops = probe::Counter{1, 10};
    snapshot.all_down_drops = probe::Counter{2, 20};
    snapshot.engines[0].sent = probe::Counter{5, 500};
    snapshot.engines[0].send_errors = probe::Counter{1, 10};
    snapshot.engines[0].unavailable_drops = probe::Counter{3, 30};
    snapshot.engines[0].mtu_errors = probe::Counter{4, 40};
    snapshot.flow.new_flows = 6;
    snapshot.flow.deny_cache_hits = 5;
    snapshot.flow.active_flows = 2;
    snapshot.flow.deny_cache_entries = 3;
    snapshot.flow.buffered_fragments = 4;
    snapshot.flow.buffered_fragment_bytes = 256;
    snapshot.spool.enabled = true;
    snapshot.spool.running = true;
    snapshot.spool.state = probe::SpoolState::kNormal;
    snapshot.spool.used_bytes = 1024;
    snapshot.spool.max_bytes = 2048;
    snapshot.spool.segment_bytes = 512;
    snapshot.spool.queue_depth = 1;
    snapshot.spool.queue_bytes = 64;
    snapshot.spool.queue_drops = 2;
    snapshot.spool.degraded_drops = 3;
    snapshot.spool.handoff_enabled = true;
    snapshot.spool.handoff_dir = "/xbits/data/spool-ready";
    snapshot.spool.handoff_linked_segments = 3;
    snapshot.spool.handoff_pending_links = 1;
    snapshot.spool.handoff_errors = 2;
    snapshot.spool.handoff_last_error = "handoff link failed: EACCES";
    snapshot.business.state = probe::BusinessState::kRunning;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kRunning;
    snapshot.business.since_ms = 1700000000123;
    snapshot.business.control_enabled = true;
    fixture.stats.snapshot_data = snapshot;

    std::error_code ec;
    std::filesystem::remove(fixture.connector_state_path, ec);

    // 无状态文件：端点仍 200，connector=unavailable，kafka=unknown。
    Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    Json body = parse_body(health);
    CHECK_EQ(body["contract"].get<std::string>(), std::string(probe::kContractVersion));
    CHECK_TRUE(body.contains("modules"));
    CHECK_EQ(body["modules"]["capture"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["capture"]["runtime_state"].get<std::string>(),
             std::string("running"));
    CHECK_EQ(body["modules"]["capture"]["interface"].get<std::string>(), std::string("any"));
    CHECK_EQ(body["modules"]["capture"]["captured"]["packets"].get<int>(), 7);
    CHECK_EQ(body["modules"]["flow"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["flow"]["runtime_state"].get<std::string>(),
             std::string("running"));
    CHECK_EQ(body["business"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["business"]["since_ms"].get<std::int64_t>(),
             static_cast<std::int64_t>(1700000000123));
    CHECK_TRUE(body["business"]["control_enabled"].get<bool>());
    CHECK_TRUE(body["business"]["reason"].is_null());
    CHECK_TRUE(body["business"]["last_error"].is_null());
    CHECK_EQ(body["modules"]["flow"]["new_flows"].get<int>(), 6);
    CHECK_EQ(body["modules"]["flow"]["active_flows"].get<int>(), 2);
    CHECK_EQ(body["modules"]["flow"]["deny_cache_entries"].get<int>(), 3);
    CHECK_EQ(body["modules"]["flow"]["buffered_fragments"].get<int>(), 4);
    CHECK_EQ(body["modules"]["spool"]["state"].get<std::string>(), std::string("normal"));
    CHECK_EQ(body["modules"]["spool"]["used_bytes"].get<int>(), 1024);
    CHECK_EQ(body["modules"]["spool"]["max_bytes"].get<int>(), 2048);
    CHECK_EQ(body["modules"]["spool"]["queue_drops"].get<int>(), 2);
    CHECK_EQ(body["modules"]["spool"]["degraded_drops"].get<int>(), 3);
    CHECK_TRUE(body["modules"]["spool"]["handoff"]["enabled"].get<bool>());
    CHECK_EQ(body["modules"]["spool"]["handoff"]["dir"].get<std::string>(),
             std::string("/xbits/data/spool-ready"));
    CHECK_EQ(body["modules"]["spool"]["handoff"]["linked_segments"].get<int>(), 3);
    CHECK_EQ(body["modules"]["spool"]["handoff"]["pending_links"].get<int>(), 1);
    CHECK_EQ(body["modules"]["spool"]["handoff"]["errors"].get<int>(), 2);
    CHECK_EQ(body["modules"]["spool"]["handoff"]["last_error"].get<std::string>(),
             std::string("handoff link failed: EACCES"));
    // suricata.enabled=false（本 fixture）：disabled，但 handoff 计数照常可见。
    CHECK_EQ(body["modules"]["suricata"]["state"].get<std::string>(),
             std::string("disabled"));
    CHECK_EQ(body["modules"]["suricata"]["handoff"]["linked_segments"].get<int>(), 3);
    CHECK_EQ(body["modules"]["suricata"]["container"].get<std::string>(),
             std::string("not_observed"));
    CHECK_EQ(body["modules"]["zeek"]["state"].get<std::string>(), std::string("available"));
    CHECK_EQ(body["modules"]["zeek"]["local_veth"].get<std::string>(), std::string("zeek-out"));
    CHECK_EQ(body["modules"]["zeek"]["peer_veth"].get<std::string>(), std::string("zeek-in"));
    CHECK_TRUE(body["modules"]["zeek"]["available"].get<bool>());
    CHECK_EQ(body["modules"]["zeek"]["sent"]["packets"].get<int>(), 5);
    CHECK_EQ(body["modules"]["zeek"]["send_errors"]["packets"].get<int>(), 1);
    CHECK_EQ(body["modules"]["zeek"]["unavailable_drops"]["packets"].get<int>(), 3);
    CHECK_EQ(body["modules"]["zeek"]["mtu_errors"]["packets"].get<int>(), 4);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
             std::string("unavailable"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_TRUE(body["modules"]["connector"]["last_state"].is_null());
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(body["modules"]["kafka"]["derived"].get<bool>());
    CHECK_EQ(body["modules"]["kafka"]["source"].get<std::string>(),
             std::string("connector_control_state"));

    const std::string boot_id = current_boot_id();
    CHECK_TRUE(!boot_id.empty());

    // 直接把 raw 字节塞进合法 JSON 的 reason 字符串（nlohmann 的 parse 不校验
    // UTF-8，dump 才校验；用于验证 sanitizer 与响应序列化兜底）。
    const auto write_state_with_raw_reason = [&](const std::string& raw_reason) {
        Json document;
        document["state"] = "A";
        document["epoch"] = 7;
        document["pid"] = 12345;
        document["boot_id"] = boot_id;
        document["updated_monotonic_ms"] = monotonic_ms();
        document["reason"] = "ok";
        std::string payload = document.dump();
        const auto position = payload.find("\"ok\"");
        if (position == std::string::npos) {
            return false;
        }
        payload.replace(position, 4, "\"" + raw_reason + "\"");
        write_text_file(fixture.connector_state_path, payload);
        return true;
    };

    // 合法 A：fresh、epoch/updated_at/age 可解析，kafka=available/running。
    write_text_file(fixture.connector_state_path,
                    connector_state_json("A", monotonic_ms(), boot_id, "ci ok"));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("A"));
    CHECK_FALSE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_EQ(body["modules"]["connector"]["last_state"].get<std::string>(), std::string("A"));
    CHECK_EQ(body["modules"]["connector"]["epoch"].get<int>(), 7);
    CHECK_EQ(body["modules"]["connector"]["pid"].get<int>(), 12345);
    CHECK_EQ(body["modules"]["connector"]["reason"].get<std::string>(), std::string("ci ok"));
    CHECK_TRUE(body["modules"]["connector"]["updated_at_ms"].get<std::int64_t>() > 0);
    CHECK_TRUE(body["modules"]["connector"]["age_ms"].get<std::int64_t>() >= 0);
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("available"));
    CHECK_EQ(body["modules"]["kafka"]["business"].get<std::string>(), std::string("running"));
    // P3：detail 明确 business 是 connector 的期望态，避免与顶层实际业务态混淆。
    CHECK_TRUE(body["modules"]["kafka"]["detail"].get<std::string>().find(
                   "expected business state") != std::string::npos);

    // 合法 C：kafka=unavailable/stopped（控制状态派生，不是 broker 探活）。
    write_text_file(fixture.connector_state_path,
                    connector_state_json("C", monotonic_ms(), boot_id, "kafka down"));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("C"));
    CHECK_FALSE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unavailable"));
    CHECK_EQ(body["modules"]["kafka"]["business"].get<std::string>(), std::string("stopped"));

    // 过期：不得继续采信旧 A；状态降级 unknown 且 stale=true。
    write_text_file(fixture.connector_state_path,
                    connector_state_json("A", monotonic_ms() - 60000, boot_id, "old"));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_EQ(body["modules"]["connector"]["last_state"].get<std::string>(), std::string("A"));
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));

    // 非法 JSON：unknown + detail；端点不失败。
    write_text_file(fixture.connector_state_path, "not-json\n");
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_TRUE(!body["modules"]["connector"]["detail"].get<std::string>().empty());
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));

    // 超大文件（>8192 B）：unknown + 边界说明。
    write_text_file(fixture.connector_state_path, std::string(9000, 'x'));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("8192") !=
               std::string::npos);

    // 8192/8193 字节边界：恰好 8192 的合法 JSON 可接受；8193 必须降级。
    {
        std::string payload =
            connector_state_json("A", monotonic_ms(), boot_id, "boundary");
        CHECK_TRUE(payload.size() < 8192);
        payload.resize(8192, ' ');
        write_text_file(fixture.connector_state_path, payload);
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("A"));
        CHECK_FALSE(body["modules"]["connector"]["stale"].get<bool>());

        payload.resize(8193, ' ');
        write_text_file(fixture.connector_state_path, payload);
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("8192") !=
                   std::string::npos);
    }

    // NUL 后缀：合法 A JSON + NUL + 垃圾不得被当成完整文档（vendored nlohmann
    // 把 raw NUL 视为 end_of_input，strict 尾随检查会直接通过）。
    {
        std::string payload = connector_state_json("A", monotonic_ms(), boot_id, "nul");
        payload.push_back('\0');
        payload += "garbage";
        write_text_file(fixture.connector_state_path, payload);
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
        CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("NUL") !=
                   std::string::npos);
        CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    }

    // 合法 JSON 后接截断的 UTF-8 多字节序列：尾随字节不得被忽略。
    {
        std::string payload = connector_state_json("A", monotonic_ms(), boot_id, "trail");
        payload.push_back(static_cast<char>(0xe4));
        payload.push_back(static_cast<char>(0xb8));
        write_text_file(fixture.connector_state_path, payload);
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    }

    // 深嵌套（>32 层）：解析前护栏直接降级 unknown。
    {
        std::string payload;
        payload.append(40, '[');
        payload.append(40, ']');
        write_text_file(fixture.connector_state_path, payload);
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("nesting") !=
                   std::string::npos);
        CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    }

    // raw 非法 UTF-8 落在 JSON 字符串内：vendored lexer 在 parse 阶段即拒绝
    // （ill-formed UTF-8），整份文档无效 -> state=unknown、reason=null，
    // 不得把非法字节带进响应。
    {
        std::string invalid_reason = "bad";
        const unsigned char invalid_bytes[] = {0xff, 0xfe, 0xe4, 0xb8};
        for (const unsigned char byte : invalid_bytes) {
            invalid_reason.push_back(static_cast<char>(byte));
        }
        CHECK_TRUE(write_state_with_raw_reason(invalid_reason));
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
        CHECK_TRUE(body["modules"]["connector"]["reason"].is_null());
        CHECK_TRUE(body["modules"]["connector"]["last_state"].is_null());
        CHECK_TRUE(!body["modules"]["connector"]["detail"].get<std::string>().empty());
        CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    }

    // overlong(C0 AF) / surrogate(ED A0 80) / >U+10FFFF(F4 90 80 80)：同样整份无效。
    {
        std::string invalid_reason = "x";
        const unsigned char invalid_bytes[] = {0xc0, 0xaf, 0xed, 0xa0, 0x80,
                                               0xf4, 0x90, 0x80, 0x80};
        for (const unsigned char byte : invalid_bytes) {
            invalid_reason.push_back(static_cast<char>(byte));
        }
        CHECK_TRUE(write_state_with_raw_reason(invalid_reason));
        health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        body = parse_body(health);
        CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
                 std::string("unknown"));
        CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
        CHECK_TRUE(body["modules"]["connector"]["reason"].is_null());
        CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    }

    // boot_id 不匹配（重启后的旧文件）：unknown，不采信 monotonic 时间。
    write_text_file(fixture.connector_state_path,
                    connector_state_json("A", monotonic_ms(), "different-boot", "old boot"));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_EQ(body["modules"]["connector"]["last_state"].get<std::string>(), std::string("A"));
    CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("boot_id") !=
               std::string::npos);
    CHECK_TRUE(body["modules"]["connector"]["updated_at_ms"].is_null());
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));

    // reason 脱敏：控制字符不得原样进入 JSON（换行替换为空格）。
    write_text_file(fixture.connector_state_path,
                    connector_state_json("A", monotonic_ms(), boot_id, "line1\nline2"));
    health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    body = parse_body(health);
    const std::string reason = body["modules"]["connector"]["reason"].get<std::string>();
    CHECK_TRUE(reason.find('\n') == std::string::npos);
    CHECK_TRUE(reason.find("line1 line2") != std::string::npos);

    // 状态文件缺失：stats 也必须带 connector/kafka 摘要且不回归旧字段。
    std::filesystem::remove(fixture.connector_state_path, ec);
    const Response stats = request(fixture, "GET", "/api/v1/stats");
    CHECK_EQ(stats.status, 200);
    const Json stats_body = parse_body(stats);
    CHECK_EQ(stats_body["captured"]["packets"].get<int>(), 7);
    CHECK_EQ(stats_body["engines"].size(), static_cast<std::size_t>(1));
    CHECK_EQ(stats_body["flow"]["new_flows"].get<int>(), 6);
    CHECK_EQ(stats_body["spool"]["state"].get<std::string>(), std::string("normal"));
    CHECK_EQ(stats_body["connector"]["state"].get<std::string>(), std::string("unavailable"));
    CHECK_TRUE(stats_body["connector"]["stale"].get<bool>());
    CHECK_EQ(stats_body["kafka"]["state"].get<std::string>(), std::string("unknown"));
}

// FEAT-06b：modules.suricata 只由 config.suricata.enabled + spool handoff 统计 +
// 业务状态派生；container 固定 not_observed（probe 不管容器/EVE）。
void test_suricata_health_states() {
    Fixture fixture;
    if (!fixture.start_api(4096, "", "", {}, true)) {
        return;
    }
    const auto suricata_state = [&fixture](const probe::StatsSnapshot& snapshot) {
        fixture.stats.snapshot_data = snapshot;
        const Response health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        const Json body = parse_body(health);
        return body["modules"]["suricata"];
    };

    // 启用但 handoff 关闭：misconfigured（可见、不崩），handoff.enabled=false。
    probe::StatsSnapshot snapshot;
    Json suricata = suricata_state(snapshot);
    CHECK_TRUE(suricata["enabled"].get<bool>());
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("misconfigured"));
    CHECK_FALSE(suricata["handoff"]["enabled"].get<bool>());
    CHECK_TRUE(suricata["detail"].get<std::string>().find("handoff") != std::string::npos);
    CHECK_EQ(suricata["container"].get<std::string>(), std::string("not_observed"));

    // handoff 开启 + 业务 stopped（Kafka C）：stopped，detail 指明 Kafka 原因。
    snapshot.spool.enabled = true;
    snapshot.spool.state = probe::SpoolState::kStopped;
    snapshot.spool.handoff_enabled = true;
    snapshot.spool.handoff_dir = "/xbits/data/spool-ready";
    snapshot.business.state = probe::BusinessState::kStopped;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kStopped;
    snapshot.business.reason = "kafka_unavailable";
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("stopped"));
    CHECK_TRUE(suricata["detail"].get<std::string>().find("Kafka") != std::string::npos);

    // 恢复中：starting。
    snapshot.business.state = probe::BusinessState::kStarting;
    snapshot.business.reason.clear();
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("starting"));

    // 正常运行：active。
    snapshot.business.state = probe::BusinessState::kRunning;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kRunning;
    snapshot.spool.running = true;
    snapshot.spool.state = probe::SpoolState::kNormal;
    snapshot.spool.handoff_linked_segments = 2;
    snapshot.spool.handoff_pending_links = 1;
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("active"));
    CHECK_EQ(suricata["handoff"]["linked_segments"].get<int>(), 2);
    CHECK_EQ(suricata["handoff"]["pending_links"].get<int>(), 1);

    // spool disk_low → degraded。
    snapshot.spool.state = probe::SpoolState::kDiskLow;
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("degraded"));

    // handoff 链接错误 → degraded，并回显 last_error。
    snapshot.spool.state = probe::SpoolState::kNormal;
    snapshot.spool.handoff_errors = 3;
    snapshot.spool.handoff_last_error = "handoff link failed: EACCES";
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("degraded"));
    CHECK_EQ(suricata["handoff"]["errors"].get<int>(), 3);
    CHECK_EQ(suricata["handoff"]["last_error"].get<std::string>(),
             std::string("handoff link failed: EACCES"));

    // 业务 running 但 spool 意外停住 → degraded（feed 不可用）。
    snapshot.spool.handoff_errors = 0;
    snapshot.spool.handoff_last_error.clear();
    snapshot.spool.running = false;
    snapshot.spool.state = probe::SpoolState::kStopped;
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("degraded"));

    // spool unavailable → degraded。
    snapshot.spool.state = probe::SpoolState::kUnavailable;
    suricata = suricata_state(snapshot);
    CHECK_EQ(suricata["state"].get<std::string>(), std::string("degraded"));
}

// P1-1 兼容性：legacy `modules.capture.state` / `modules.flow.state` 在进程存活
// 期间固定 `running`（contract-v1.5.0 base 语义）；真实线程/业务状态只放在新增的
// `runtime_state`。只读旧字段并断言 state=="running" 的客户端在 Kafka C 态仍成立。
void test_legacy_state_fields_stay_running_when_business_stopped() {
    Fixture fixture;
    if (!fixture.start_api()) {
        return;
    }
    probe::StatsSnapshot snapshot;
    snapshot.spool.enabled = true;
    snapshot.business.state = probe::BusinessState::kStopped;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kStopped;
    snapshot.business.reason = "kafka_unavailable";
    snapshot.business.control_enabled = true;
    fixture.stats.snapshot_data = snapshot;

    Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    Json body = parse_body(health);
    CHECK_EQ(body["modules"]["capture"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["capture"]["runtime_state"].get<std::string>(),
             std::string("stopped"));
    CHECK_EQ(body["modules"]["flow"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["flow"]["runtime_state"].get<std::string>(),
             std::string("stopped"));
    CHECK_EQ(body["business"]["state"].get<std::string>(), std::string("stopped"));

    // starting / stopping 也只改变 runtime_state。
    snapshot.business.state = probe::BusinessState::kStarting;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kStarting;
    fixture.stats.snapshot_data = snapshot;
    body = parse_body(request(fixture, "GET", "/api/v1/health"));
    CHECK_EQ(body["modules"]["capture"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["capture"]["runtime_state"].get<std::string>(),
             std::string("starting"));
    CHECK_EQ(body["modules"]["flow"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["flow"]["runtime_state"].get<std::string>(),
             std::string("starting"));

    snapshot.business.state = probe::BusinessState::kStopping;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kStopping;
    fixture.stats.snapshot_data = snapshot;
    body = parse_body(request(fixture, "GET", "/api/v1/health"));
    CHECK_EQ(body["modules"]["capture"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(body["modules"]["capture"]["runtime_state"].get<std::string>(),
             std::string("stopping"));
    CHECK_EQ(body["modules"]["flow"]["runtime_state"].get<std::string>(),
             std::string("stopping"));
}

void test_connector_state_disabled() {
    Fixture fixture;
    probe::ConnectorStateConfig connector_state;
    connector_state.enabled = false;
    if (!fixture.start_api(4096, "", "", connector_state)) {
        return;
    }
    const Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    const Json body = parse_body(health);
    CHECK_FALSE(body["modules"]["connector"]["enabled"].get<bool>());
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("disabled") !=
               std::string::npos);
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
}

void test_connector_state_read_failure() {
    const auto state_dir = std::filesystem::temp_directory_path() /
                           ("probe-api-connector-state-dir-" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(state_dir, ec);
    std::filesystem::create_directories(state_dir);
    Fixture fixture;
    probe::ConnectorStateConfig connector_state;
    connector_state.state_file = state_dir.string();
    if (!fixture.start_api(4096, "", "", connector_state)) {
        std::filesystem::remove_all(state_dir, ec);
        return;
    }
    const Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    const Json body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
             std::string("unavailable"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_TRUE(!body["modules"]["connector"]["detail"].get<std::string>().empty());
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    std::filesystem::remove_all(state_dir, ec);
}

void test_connector_state_fifo() {
    const auto fifo_path = std::filesystem::temp_directory_path() /
                           ("probe-api-connector-state-fifo-" + std::to_string(::getpid()));
    const std::string fifo = fifo_path.string();
    std::error_code ec;
    std::filesystem::remove(fifo, ec);
    const int created = ::mkfifo(fifo.c_str(), 0600);
    CHECK_EQ(created, 0);
    if (created != 0) {
        return;
    }
    Fixture fixture;
    probe::ConnectorStateConfig connector_state;
    connector_state.state_file = fifo;
    if (!fixture.start_api(4096, "", "", connector_state)) {
        std::filesystem::remove(fifo, ec);
        return;
    }
    // O_NONBLOCK 打开 FIFO 不阻塞；非普通文件必须降级而不是让端点点挂起。
    const Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    const Json body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
             std::string("unavailable"));
    CHECK_TRUE(body["modules"]["connector"]["stale"].get<bool>());
    CHECK_TRUE(body["modules"]["connector"]["detail"].get<std::string>().find("regular") !=
               std::string::npos);
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    std::filesystem::remove(fifo, ec);
}

void test_connector_state_invalid_utf8_path() {
    // probe 自己生成/回显的 detail（这里是配置路径）可能带非法 UTF-8：
    // 覆盖 overlong(C0 AF)/surrogate(ED A0 80)/>U+10FFFF(F4 90 80 80)/
    // 截断(E4 B8)/ill-formed(FF FE)，必须脱敏为 '?'，不得让 dump 抛 500。
    std::string name = "probe-api-connector-state-bad-" + std::to_string(::getpid());
    const unsigned char invalid_bytes[] = {0xc0, 0xaf, 0xed, 0xa0, 0x80, 0xf4, 0x90,
                                           0x80, 0x80, 0xe4, 0xb8, 0xff, 0xfe};
    for (const unsigned char byte : invalid_bytes) {
        name.push_back(static_cast<char>(byte));
    }
    const auto dir = std::filesystem::temp_directory_path() / name;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    CHECK_FALSE(static_cast<bool>(ec));
    Fixture fixture;
    probe::ConnectorStateConfig connector_state;
    connector_state.state_file = dir.string();
    if (!fixture.start_api(4096, "", "", connector_state)) {
        std::filesystem::remove_all(dir, ec);
        return;
    }
    const Response health = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(health.status, 200);
    const Json body = parse_body(health);
    CHECK_EQ(body["modules"]["connector"]["state"].get<std::string>(),
             std::string("unavailable"));
    const std::string detail = body["modules"]["connector"]["detail"].get<std::string>();
    CHECK_TRUE(is_valid_utf8(detail));
    CHECK_TRUE(detail.find('?') != std::string::npos);
    CHECK_EQ(body["modules"]["kafka"]["state"].get<std::string>(), std::string("unknown"));
    std::filesystem::remove_all(dir, ec);
}

// M2b：nDPI 插件健康文件全状态矩阵。任何情况下健康端点都 200；缺失/非法/过期
// 只降级，绝不把缺失文件说成“插件健康”。stats/engines 与 health 同源同形状。
void test_ndpi_health_file_states() {
    Fixture fixture;
    if (!fixture.start_api()) {
        return;
    }
    const std::string boot_id = current_boot_id();
    CHECK_TRUE(!boot_id.empty());
    std::error_code ec;

    const auto observe_health = [&fixture]() {
        const Response health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        return parse_body(health);
    };
    const auto observe_ndpi = [&observe_health]() {
        const Json body = observe_health();
        return body["modules"]["zeek"]["ndpi"];
    };

    // 1) 文件缺失：unavailable（插件未部署/未启动），不是“插件健康”。
    Json ndpi = observe_ndpi();
    CHECK_TRUE(ndpi["enabled"].get<bool>());
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unavailable"));
    CHECK_FALSE(ndpi["loaded"].get<bool>());
    CHECK_TRUE(ndpi["stale"].get<bool>());
    CHECK_TRUE(ndpi["plugin_version"].is_null());
    CHECK_TRUE(ndpi["ndpi_api_version"].is_null());
    CHECK_TRUE(ndpi["ndpi_revision"].is_null());
    CHECK_TRUE(ndpi["license_tier"].is_null());
    CHECK_TRUE(ndpi["age_ms"].is_null());
    CHECK_TRUE(ndpi["checked_at_ms"].get<std::int64_t>() > 0);
    CHECK_TRUE(!ndpi["detail"].get<std::string>().empty());

    // 2) 合法且新鲜：loaded=true，字段透出。
    write_text_file(fixture.ndpi_health_path, ndpi_health_json(boot_id, monotonic_ms()));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("loaded"));
    CHECK_TRUE(ndpi["loaded"].get<bool>());
    CHECK_FALSE(ndpi["stale"].get<bool>());
    CHECK_EQ(ndpi["plugin_version"].get<std::string>(), std::string("0.2.0"));
    CHECK_EQ(ndpi["ndpi_api_version"].get<int>(), 600);
    CHECK_EQ(ndpi["ndpi_revision"].get<std::string>(), std::string("6.0-1a52933"));
    CHECK_EQ(ndpi["license_tier"].get<std::string>(), std::string("not_for_profit_lgpl"));
    CHECK_TRUE(ndpi["age_ms"].get<std::int64_t>() >= 0);
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("fresh") != std::string::npos);

    // stats.ndpi 与 engines[].ndpi 必须与 health 同源。
    const Json stats_body = parse_body(request(fixture, "GET", "/api/v1/stats"));
    CHECK_TRUE(stats_body.contains("ndpi"));
    CHECK_EQ(stats_body["ndpi"]["state"].get<std::string>(), std::string("loaded"));
    CHECK_TRUE(stats_body["ndpi"]["loaded"].get<bool>());
    CHECK_EQ(stats_body["ndpi"]["ndpi_api_version"].get<int>(), 600);
    const Json engines_body = parse_body(request(fixture, "GET", "/api/v1/engines"));
    CHECK_EQ(engines_body["engines"].size(), static_cast<std::size_t>(1));
    CHECK_EQ(engines_body["engines"][0]["engine"].get<std::string>(), std::string("zeek"));
    CHECK_TRUE(engines_body["engines"][0].contains("veth"));
    CHECK_TRUE(engines_body["engines"][0].contains("ndpi"));
    CHECK_EQ(engines_body["engines"][0]["ndpi"]["state"].get<std::string>(),
             std::string("loaded"));
    CHECK_TRUE(engines_body["engines"][0]["ndpi"]["loaded"].get<bool>());

    // 3) 过期：stale（loaded 必须为 false，避免把旧心跳当作健康）。
    const std::int64_t old_ms =
        monotonic_ms() > 60000 ? monotonic_ms() - 60000 : 1;
    write_text_file(fixture.ndpi_health_path, ndpi_health_json(boot_id, old_ms));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("stale"));
    CHECK_FALSE(ndpi["loaded"].get<bool>());
    CHECK_TRUE(ndpi["stale"].get<bool>());
    CHECK_TRUE(ndpi["age_ms"].get<std::int64_t>() >= 59000);
    CHECK_EQ(ndpi["plugin_version"].get<std::string>(), std::string("0.2.0"));
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("stale") != std::string::npos);

    // 4) 未来时间：unknown。
    write_text_file(fixture.ndpi_health_path,
                    ndpi_health_json(boot_id, monotonic_ms() + 60000));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("future") != std::string::npos);
    CHECK_TRUE(ndpi["age_ms"].is_null());

    // 5) boot_id 不匹配（重启后的旧文件）：unknown，不采信 monotonic 时间。
    write_text_file(fixture.ndpi_health_path,
                    ndpi_health_json("different-boot", monotonic_ms()));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("boot_id") != std::string::npos);
    CHECK_TRUE(ndpi["age_ms"].is_null());
    CHECK_EQ(ndpi["plugin_version"].get<std::string>(), std::string("0.2.0"));

    // 6) 非法 JSON。
    write_text_file(fixture.ndpi_health_path, "not-json\n");
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
    CHECK_FALSE(ndpi["loaded"].get<bool>());
    CHECK_TRUE(ndpi["stale"].get<bool>());
    CHECK_TRUE(ndpi["plugin_version"].is_null());
    CHECK_TRUE(!ndpi["detail"].get<std::string>().empty());

    // 7) raw NUL 后缀：合法 JSON + NUL + 垃圾必须整份拒绝。
    {
        std::string payload = ndpi_health_json(boot_id, monotonic_ms());
        payload.push_back('\0');
        payload += "garbage";
        write_text_file(fixture.ndpi_health_path, payload);
        ndpi = observe_ndpi();
        CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
        CHECK_TRUE(ndpi["detail"].get<std::string>().find("NUL") != std::string::npos);
    }

    // 8) raw 非法 UTF-8（revision 内)：lexer 在 parse 阶段拒绝整份文档。
    {
        std::string payload = ndpi_health_json(boot_id, monotonic_ms());
        const std::string marker = "6.0-1a52933";
        const auto position = payload.find(marker);
        CHECK_TRUE(position != std::string::npos);
        if (position != std::string::npos) {
            std::string invalid = "bad";
            invalid.push_back(static_cast<char>(0xff));
            invalid.push_back(static_cast<char>(0xfe));
            payload.replace(position, marker.size(), invalid);
            write_text_file(fixture.ndpi_health_path, payload);
            ndpi = observe_ndpi();
            CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
            CHECK_TRUE(ndpi["plugin_version"].is_null());
            CHECK_TRUE(ndpi["ndpi_revision"].is_null());
            CHECK_TRUE(!ndpi["detail"].get<std::string>().empty());
        }
    }

    // 9) 深嵌套（>32 层）。
    {
        std::string payload;
        payload.append(40, '[');
        payload.append(40, ']');
        write_text_file(fixture.ndpi_health_path, payload);
        ndpi = observe_ndpi();
        CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
        CHECK_TRUE(ndpi["detail"].get<std::string>().find("nesting") != std::string::npos);
    }

    // 10) 8192/8193 字节边界：恰好 8192 可接受，8193 起降级。
    {
        std::string payload = ndpi_health_json(boot_id, monotonic_ms());
        CHECK_TRUE(payload.size() < 8192);
        payload.resize(8192, ' ');
        write_text_file(fixture.ndpi_health_path, payload);
        ndpi = observe_ndpi();
        CHECK_EQ(ndpi["state"].get<std::string>(), std::string("loaded"));

        payload.resize(8193, ' ');
        write_text_file(fixture.ndpi_health_path, payload);
        ndpi = observe_ndpi();
        CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
        CHECK_TRUE(ndpi["detail"].get<std::string>().find("8192") != std::string::npos);
    }

    // 11) 插件名不匹配：拒绝，避免误读其它插件的健康文件。
    write_text_file(fixture.ndpi_health_path,
                    ndpi_health_json(boot_id, monotonic_ms(), true, "PROBE::UDSWriter"));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("plugin") != std::string::npos);

    // 12) 缺字段：unknown。
    {
        Json document = Json::parse(ndpi_health_json(boot_id, monotonic_ms()));
        document.erase("license_tier");
        write_text_file(fixture.ndpi_health_path, document.dump());
        ndpi = observe_ndpi();
        CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unknown"));
        CHECK_TRUE(ndpi["detail"].get<std::string>().find("license_tier") !=
                   std::string::npos);
    }

    // 13) 文件声明 loaded=false 且新鲜：unloaded（可信但未加载）。
    write_text_file(fixture.ndpi_health_path,
                    ndpi_health_json(boot_id, monotonic_ms(), false));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unloaded"));
    CHECK_FALSE(ndpi["loaded"].get<bool>());
    CHECK_FALSE(ndpi["stale"].get<bool>());
    CHECK_EQ(ndpi["plugin_version"].get<std::string>(), std::string("0.2.0"));
    CHECK_TRUE(ndpi["detail"].get<std::string>().find("not loaded") != std::string::npos);

    // 13b) loaded=false 但文件过期：先按心跳新鲜度降级为 stale，不把旧记录
    // 说成“插件明确未加载”。
    write_text_file(fixture.ndpi_health_path,
                    ndpi_health_json(boot_id, old_ms, false));
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("stale"));
    CHECK_FALSE(ndpi["loaded"].get<bool>());
    CHECK_TRUE(ndpi["stale"].get<bool>());

    // 14) 文件再次缺失：回到 unavailable。
    std::filesystem::remove(fixture.ndpi_health_path, ec);
    ndpi = observe_ndpi();
    CHECK_EQ(ndpi["state"].get<std::string>(), std::string("unavailable"));
    CHECK_TRUE(ndpi["stale"].get<bool>());
}

void test_ndpi_health_disabled_and_path_errors() {
    // 显式关闭观测：disabled，不读取任何文件。
    {
        Fixture fixture;
        probe::NdpiHealthConfig ndpi;
        ndpi.enabled = false;
        ndpi.health_file.clear();
        if (!fixture.start_api(4096, "", "", {}, false, ndpi)) {
            return;
        }
        const Response health = request(fixture, "GET", "/api/v1/health");
        CHECK_EQ(health.status, 200);
        const Json body = parse_body(health);
        CHECK_FALSE(body["modules"]["zeek"]["ndpi"]["enabled"].get<bool>());
        CHECK_EQ(body["modules"]["zeek"]["ndpi"]["state"].get<std::string>(),
                 std::string("disabled"));
        CHECK_FALSE(body["modules"]["zeek"]["ndpi"]["loaded"].get<bool>());
        CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["stale"].get<bool>());
        CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["detail"].get<std::string>().find(
                       "disabled") != std::string::npos);
    }

    // 路径是目录：unavailable（非普通文件），端点不失败。
    {
        const auto dir = std::filesystem::temp_directory_path() /
                         ("probe-api-ndpi-dir-" + std::to_string(::getpid()));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        Fixture fixture;
        probe::NdpiHealthConfig ndpi;
        ndpi.health_file = dir.string();
        if (fixture.start_api(4096, "", "", {}, false, ndpi)) {
            const Response health = request(fixture, "GET", "/api/v1/health");
            CHECK_EQ(health.status, 200);
            const Json body = parse_body(health);
            CHECK_EQ(body["modules"]["zeek"]["ndpi"]["state"].get<std::string>(),
                     std::string("unavailable"));
            CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["detail"].get<std::string>().find(
                           "regular") != std::string::npos);
        }
        std::filesystem::remove_all(dir, ec);
    }

    // FIFO：O_NONBLOCK 打开，不得阻塞 API 线程。
    {
        const auto fifo_path = std::filesystem::temp_directory_path() /
                               ("probe-api-ndpi-fifo-" + std::to_string(::getpid()));
        const std::string fifo = fifo_path.string();
        std::error_code ec;
        std::filesystem::remove(fifo, ec);
        const int created = ::mkfifo(fifo.c_str(), 0600);
        CHECK_EQ(created, 0);
        if (created == 0) {
            Fixture fixture;
            probe::NdpiHealthConfig ndpi;
            ndpi.health_file = fifo;
            if (fixture.start_api(4096, "", "", {}, false, ndpi)) {
                const Response health = request(fixture, "GET", "/api/v1/health");
                CHECK_EQ(health.status, 200);
                const Json body = parse_body(health);
                CHECK_EQ(body["modules"]["zeek"]["ndpi"]["state"].get<std::string>(),
                         std::string("unavailable"));
                CHECK_TRUE(body["modules"]["zeek"]["ndpi"]["detail"].get<std::string>().find(
                               "regular") != std::string::npos);
            }
            std::filesystem::remove(fifo, ec);
        }
    }
}

void test_rule_crud(Fixture& fixture) {
    const Response empty = request(fixture, "GET", "/api/v1/filters");
    CHECK_EQ(empty.status, 200);
    CHECK_EQ(parse_body(empty)["count"].get<int>(), 0);

    const std::string valid =
        R"({"src_ip":"10.0.0.0/8","dst_ip":"any","dst_port":443,"proto":"tcp"})";
    const Response created = request(fixture, "POST", "/api/v1/filters", valid);
    CHECK_EQ(created.status, 201);
    Json body = parse_body(created);
    CHECK_EQ(body["rule"]["src_ip"].get<std::string>(), std::string("10.0.0.0/8"));
    CHECK_EQ(body["rule"]["dst_port"].get<int>(), 443);
    CHECK_EQ(body["rule"]["proto"].get<std::string>(), std::string("tcp"));
    const std::int64_t id = body["rule"]["id"].get<std::int64_t>();
    CHECK_TRUE(id > 0);

    const Response listed = request(fixture, "GET", "/api/v1/filters");
    CHECK_EQ(parse_body(listed)["count"].get<int>(), 1);

    // 条件查询：proto=tcp 命中，proto=udp 不命中。
    const Response by_proto = request(fixture, "GET", "/api/v1/filters?proto=tcp");
    CHECK_EQ(parse_body(by_proto)["count"].get<int>(), 1);
    const Response by_udp = request(fixture, "GET", "/api/v1/filters?proto=udp");
    CHECK_EQ(parse_body(by_udp)["count"].get<int>(), 0);
    const Response by_id = request(fixture, "GET", "/api/v1/filters?id=" + std::to_string(id));
    CHECK_EQ(parse_body(by_id)["count"].get<int>(), 1);
    const Response bad_param = request(fixture, "GET", "/api/v1/filters?id=abc");
    CHECK_EQ(bad_param.status, 400);

    const Response one =
        request(fixture, "GET", "/api/v1/filters/" + std::to_string(id));
    CHECK_EQ(one.status, 200);
    CHECK_EQ(parse_body(one)["rule"]["dst_port"].get<int>(), 443);
    const Response missing_one = request(fixture, "GET", "/api/v1/filters/999999");
    CHECK_EQ(missing_one.status, 404);

    const std::string update_body =
        R"({"src_ip":"any","dst_ip":"10.0.0.0/8","dst_port":"any","proto":"udp"})";
    const Response updated =
        request(fixture, "PUT", "/api/v1/filters/" + std::to_string(id), update_body);
    CHECK_EQ(updated.status, 200);
    body = parse_body(updated);
    CHECK_EQ(body["rule"]["dst_ip"].get<std::string>(), std::string("10.0.0.0/8"));
    CHECK_EQ(body["rule"]["dst_port"].get<std::string>(), std::string("any"));

    const Response updated_missing = request(fixture, "PUT", "/api/v1/filters/999999",
                                             update_body);
    CHECK_EQ(updated_missing.status, 404);

    const Response deleted =
        request(fixture, "DELETE", "/api/v1/filters/" + std::to_string(id));
    CHECK_EQ(deleted.status, 200);
    CHECK_EQ(parse_body(deleted)["deleted"].get<int>(), 1);
    const Response deleted_again =
        request(fixture, "DELETE", "/api/v1/filters/" + std::to_string(id));
    CHECK_EQ(deleted_again.status, 404);
}

void test_validation_and_limits(Fixture& fixture) {
    struct Case {
        const char* body;
        int status;
        const char* what;
    };
    const Case cases[] = {
        {R"({"unknown":"x"})", 400, "missing fields"},
        {R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp","extra":1})", 400,
         "unknown field"},
        {R"({"src_ip":1,"dst_ip":"any","dst_port":1,"proto":"tcp"})", 400, "wrong type"},
        {R"({"src_ip":"any","dst_ip":"any","dst_port":true,"proto":"tcp"})", 400,
         "dst_port type"},
        {R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"icmp"})", 400,
         "invalid proto"},
        {"not json", 400, "invalid json"},
    };
    for (const Case& item : cases) {
        const Response response = request(fixture, "POST", "/api/v1/filters", item.body);
        if (response.status != item.status) {
            report_failure(__FILE__, __LINE__,
                           std::string("wrong status for ") + item.what + ": " +
                               std::to_string(response.status));
        }
    }

    // 非 JSON Content-Type → 415。
    const Response wrong_type = request(
        fixture, "POST", "/api/v1/filters",
        R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp"})", "text/plain");
    CHECK_EQ(wrong_type.status, 415);

    // A67：只有精确的 application/json（可带参数）才算 JSON。
    const Response suffix_type = request(
        fixture, "POST", "/api/v1/filters",
        R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp"})", "application/jsonx");
    CHECK_EQ(suffix_type.status, 415);
    const Response charset_type = request(
        fixture, "POST", "/api/v1/filters",
        R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp"})",
        "Application/JSON; charset=utf-8");
    CHECK_EQ(charset_type.status, 201);

    // 批量删除参数校验。
    const Response empty_ids = request(fixture, "POST", "/api/v1/filters/delete",
                                       R"({"ids":[]})");
    CHECK_EQ(empty_ids.status, 400);
    const Response bad_ids = request(fixture, "POST", "/api/v1/filters/delete",
                                     R"({"ids":["x"]})");
    CHECK_EQ(bad_ids.status, 400);
}

void test_payload_too_large() {
    Fixture fixture;
    if (!fixture.start_api(128)) {
        return;
    }
    std::string big = R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp","pad":")";
    big += std::string(400, 'a');
    big += R"("})";
    const Response response = request(fixture, "POST", "/api/v1/filters", big);
    CHECK_EQ(response.status, 413);
    const Json body = parse_body(response);
    CHECK_EQ(body["error"]["code"].get<std::string>(), std::string("payload_too_large"));
}

void test_storage_failure_mapping(Fixture& fixture) {
    fixture.admin.override_next_mutation = true;
    fixture.admin.override_result = probe::OpResult::failure(
        probe::OpStatus::kStorageError, "disk is full");
    const Response response = request(
        fixture, "POST", "/api/v1/filters",
        R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp"})");
    CHECK_EQ(response.status, 500);
    CHECK_EQ(parse_body(response)["error"]["code"].get<std::string>(),
             std::string("storage_error"));

    fixture.admin.override_result = probe::OpResult::failure(
        probe::OpStatus::kLimitExceeded, "too many rules");
    const Response limited = request(
        fixture, "POST", "/api/v1/filters",
        R"({"src_ip":"any","dst_ip":"any","dst_port":1,"proto":"tcp"})");
    CHECK_EQ(limited.status, 409);
    CHECK_EQ(parse_body(limited)["error"]["code"].get<std::string>(),
             std::string("limit_exceeded"));
    fixture.admin.override_next_mutation = false;
}

void test_engines_and_stats(Fixture& fixture) {
    CHECK_EQ(probe::kEngineCount, static_cast<std::size_t>(1));
    probe::EngineStatus status;
    status.engine = probe::Engine::kZeek;
    status.state = probe::EngineState::kAvailable;
    status.local_veth = "zeek-out";
    status.peer_veth = "zeek-in";
    status.created_by_program = true;
    status.peer_up_seen = true;
    status.peer_in_netns = true;
    status.effective_mtu = 9000;
    status.mtu_errors = 2;
    status.veth_status = probe::VethOpStatus::kOk;
    status.checked_at_ms = 1000;
    fixture.dispatch.statuses[0] = status;

    const Response engines = request(fixture, "GET", "/api/v1/engines");
    CHECK_EQ(engines.status, 200);
    const Json body = parse_body(engines);
    CHECK_EQ(body["engines"].size(), static_cast<std::size_t>(1));
    CHECK_EQ(body["checked_at_ms"].get<std::int64_t>(), static_cast<std::int64_t>(1000));
    CHECK_EQ(body["engines"][0]["engine"].get<std::string>(), std::string("zeek"));
    CHECK_EQ(body["engines"][0]["state"].get<std::string>(), std::string("available"));
    CHECK_TRUE(body["engines"][0]["created_by_program"].get<bool>());
    CHECK_TRUE(body["engines"][0]["peer_in_netns"].get<bool>());
    CHECK_EQ(body["engines"][0]["effective_mtu"].get<int>(), 9000);
    CHECK_EQ(body["engines"][0]["veth_status"].get<std::string>(), std::string("ok"));

    probe::StatsSnapshot snapshot;
    snapshot.uptime_ms = 4242;
    snapshot.captured = probe::Counter{10, 1000};
    snapshot.matched = probe::Counter{6, 600};
    snapshot.filtered_out = probe::Counter{4, 400};
    snapshot.engines[0].sent = probe::Counter{6, 600};
    snapshot.engines[0].sent_rates.last_1s = probe::Counter{1, 100};
    snapshot.flow.new_flows = 3;
    snapshot.flow.hits = 9;
    snapshot.flow.denied = 1;
    snapshot.flow.fragments_buffered = 2;
    snapshot.flow.active_flows = 2;
    snapshot.spool.enabled = true;
    snapshot.spool.running = true;
    snapshot.spool.state = probe::SpoolState::kNormal;
    snapshot.spool.frames_written = 11;
    snapshot.spool.bytes_written = 12345;
    snapshot.spool.queue_drops = 2;
    snapshot.spool.degraded_drops = 3;
    snapshot.spool.write_errors = 1;
    snapshot.spool.segments_completed = 4;
    snapshot.spool.segments_evicted_budget = 1;
    snapshot.spool.segments_evicted_retention = 5;
    snapshot.spool.bytes_evicted_retention = 4096;
    snapshot.spool.segment_count = 4;
    snapshot.spool.used_bytes = 8192;
    snapshot.spool.max_bytes = 1048576;
    snapshot.spool.watermark_bytes = 2097152;
    snapshot.spool.oldest_segment_started_ms = 1700000000000;
    snapshot.spool.current_segment_started_ms = 1700000300000;
    snapshot.spool.handoff_enabled = true;
    snapshot.spool.handoff_dir = "/xbits/data/spool-ready";
    snapshot.spool.handoff_linked_segments = 4;
    snapshot.spool.handoff_pending_links = 0;
    snapshot.spool.handoff_errors = 1;
    snapshot.spool.handoff_last_error = "cannot remove handoff link: ENOENT";
    snapshot.business.state = probe::BusinessState::kRunning;
    snapshot.business.capture_state = probe::CaptureRuntimeState::kRunning;
    snapshot.business.since_ms = 1700000000999;
    snapshot.business.control_enabled = true;
    fixture.stats.snapshot_data = snapshot;

    const Response stats = request(fixture, "GET", "/api/v1/stats");
    CHECK_EQ(stats.status, 200);
    const Json stats_body = parse_body(stats);
    CHECK_EQ(stats_body["captured"]["packets"].get<int>(), 10);
    CHECK_EQ(stats_body["captured"]["bytes"].get<int>(), 1000);
    CHECK_EQ(stats_body["engines"].size(), static_cast<std::size_t>(1));
    CHECK_EQ(stats_body["engines"][0]["engine"].get<std::string>(), std::string("zeek"));
    CHECK_EQ(stats_body["engines"][0]["sent"]["packets"].get<int>(), 6);
    CHECK_EQ(stats_body["rates"]["captured"]["last_1s"]["packets"].get<int>(), 0);
    CHECK_EQ(stats_body["engines"][0]["rates"]["last_1s"]["bytes"].get<int>(), 100);
    CHECK_EQ(stats_body["flow"]["new_flows"].get<int>(), 3);
    CHECK_EQ(stats_body["flow"]["hits"].get<int>(), 9);
    CHECK_EQ(stats_body["flow"]["denied"].get<int>(), 1);
    CHECK_EQ(stats_body["flow"]["fragments"]["buffered"].get<int>(), 2);
    CHECK_EQ(stats_body["flow"]["active_flows"].get<int>(), 2);
    CHECK_EQ(stats_body["spool"]["state"].get<std::string>(), std::string("normal"));
    CHECK_TRUE(stats_body["spool"]["enabled"].get<bool>());
    CHECK_FALSE(stats_body["spool"]["degraded"].get<bool>());
    CHECK_EQ(stats_body["spool"]["frames_written"].get<int>(), 11);
    CHECK_EQ(stats_body["spool"]["queue_drops"].get<int>(), 2);
    CHECK_EQ(stats_body["spool"]["degraded_drops"].get<int>(), 3);
    CHECK_EQ(stats_body["spool"]["write_errors"].get<int>(), 1);
    CHECK_EQ(stats_body["spool"]["evicted"]["budget_segments"].get<int>(), 1);
    CHECK_EQ(stats_body["spool"]["evicted"]["retention_segments"].get<int>(), 5);
    CHECK_EQ(stats_body["spool"]["used_bytes"].get<int>(), 8192);
    CHECK_EQ(stats_body["spool"]["max_bytes"].get<int>(), 1048576);
    CHECK_EQ(stats_body["spool"]["watermark_bytes"].get<int>(), 2097152);
    CHECK_EQ(stats_body["spool"]["oldest_segment_started_ms"].get<std::int64_t>(),
             static_cast<std::int64_t>(1700000000000));
    CHECK_EQ(stats_body["business"]["state"].get<std::string>(), std::string("running"));
    CHECK_EQ(stats_body["business"]["since_ms"].get<std::int64_t>(),
             static_cast<std::int64_t>(1700000000999));
    CHECK_TRUE(stats_body["business"]["control_enabled"].get<bool>());
    CHECK_TRUE(stats_body["spool"]["handoff"]["enabled"].get<bool>());
    CHECK_EQ(stats_body["spool"]["handoff"]["linked_segments"].get<int>(), 4);
    CHECK_EQ(stats_body["spool"]["handoff"]["pending_links"].get<int>(), 0);
    CHECK_EQ(stats_body["spool"]["handoff"]["errors"].get<int>(), 1);
    CHECK_EQ(stats_body["spool"]["handoff"]["last_error"].get<std::string>(),
             std::string("cannot remove handoff link: ENOENT"));
}

void test_config_effective() {
    Fixture fixture;
    const std::string effective =
        R"({"capture":{"interface":"any"},"api":{"host":"127.0.0.1","port":8787,"max_body_bytes":1048576}})";
    if (!fixture.start_api(4096, "", effective)) {
        return;
    }
    const Response response = request(fixture, "GET", "/api/v1/config/effective");
    CHECK_EQ(response.status, 200);
    const Json body = parse_body(response);
    CHECK_TRUE(body["redacted"].get<bool>());
    CHECK_FALSE(body["auth_enabled"].get<bool>());
    CHECK_EQ(body["config"]["api"]["port"].get<int>(), 8787);
    CHECK_EQ(body["config"]["capture"]["interface"].get<std::string>(), std::string("any"));

    const Response wrong_method = request(fixture, "POST", "/api/v1/config/effective");
    CHECK_EQ(wrong_method.status, 405);
    CHECK_TRUE(wrong_method.allow_header.find("GET") != std::string::npos);
}

void test_engine_check(Fixture& fixture) {
    probe::EngineStatus status;
    status.engine = probe::Engine::kZeek;
    status.state = probe::EngineState::kPeerWaitUp;
    status.local_veth = "zeek-out";
    status.peer_veth = "zeek-in";
    status.checked_at_ms = 1234;
    fixture.dispatch.statuses[0] = status;

    const Response response = request(fixture, "POST", "/api/v1/engines/zeek/check");
    CHECK_EQ(response.status, 200);
    CHECK_EQ(fixture.dispatch.check_calls, 1);
    const Json body = parse_body(response);
    CHECK_EQ(body["checked_at_ms"].get<std::int64_t>(), static_cast<std::int64_t>(1234));
    CHECK_EQ(body["engines"].size(), static_cast<std::size_t>(1));
    CHECK_EQ(body["engines"][0]["engine"].get<std::string>(), std::string("zeek"));
    CHECK_EQ(body["engines"][0]["state"].get<std::string>(), std::string("peer_wait_up"));

    const Response wrong_method = request(fixture, "GET", "/api/v1/engines/zeek/check");
    CHECK_EQ(wrong_method.status, 405);
    CHECK_TRUE(wrong_method.allow_header.find("POST") != std::string::npos);

    // check_once 抛异常必须映射为 500 internal_error。
    fixture.dispatch.fail_check_once = true;
    const Response failed = request(fixture, "POST", "/api/v1/engines/zeek/check");
    CHECK_EQ(failed.status, 500);
    const Json failed_body = parse_body(failed);
    CHECK_EQ(failed_body["error"]["code"].get<std::string>(),
             std::string("internal_error"));
    fixture.dispatch.fail_check_once = false;
}

void test_bearer_auth() {
    // 低熵占位值：避免 secret-scan（gitleaks generic-api-key）误报测试 token。
    const std::string token = "testtesttesttest";
    const std::string effective = R"({"api":{"token":"<redacted>"},"capture":{"interface":"any"}})";
    Fixture fixture;
    if (!fixture.start_api(4096, token, effective)) {
        return;
    }

    const Response missing = request(fixture, "GET", "/api/v1/health");
    CHECK_EQ(missing.status, 401);
    CHECK_EQ(parse_body(missing)["error"]["code"].get<std::string>(),
             std::string("unauthorized"));
    CHECK_TRUE(missing.www_authenticate.find("Bearer") != std::string::npos);

    const Response wrong = request(fixture, "GET", "/api/v1/health", "", "application/json",
                                   "Bearer wrong-token-1234");
    CHECK_EQ(wrong.status, 401);

    const Response wrong_scheme = request(fixture, "GET", "/api/v1/health", "",
                                          "application/json", "Basic testtesttesttest");
    CHECK_EQ(wrong_scheme.status, 401);

    const Response duplicate_space =
        request(fixture, "GET", "/api/v1/health", "", "application/json",
                "Bearer  testtesttesttest");
    CHECK_EQ(duplicate_space.status, 401);

    const Response accepted = request(fixture, "GET", "/api/v1/health", "",
                                      "application/json", "Bearer testtesttesttest");
    CHECK_EQ(accepted.status, 200);

    // scheme 大小写不敏感。
    const Response lowercase = request(fixture, "GET", "/api/v1/health", "",
                                       "application/json", "bearer testtesttesttest");
    CHECK_EQ(lowercase.status, 200);

    // 写请求同样受保护。
    const std::string rule =
        R"({"src_ip":"any","dst_ip":"any","dst_port":443,"proto":"tcp"})";
    const Response add_without = request(fixture, "POST", "/api/v1/filters", rule);
    CHECK_EQ(add_without.status, 401);
    const Response add_with = request(fixture, "POST", "/api/v1/filters", rule,
                                      "application/json", "Bearer testtesttesttest");
    CHECK_EQ(add_with.status, 201);

    // 引擎检查端点也受保护。
    const Response check_without = request(fixture, "POST", "/api/v1/engines/zeek/check");
    CHECK_EQ(check_without.status, 401);
    const Response check_with =
        request(fixture, "POST", "/api/v1/engines/zeek/check", "", "application/json",
                "Bearer testtesttesttest");
    CHECK_EQ(check_with.status, 200);

    // 有效配置端点也要求鉴权，并报告 auth_enabled。
    const Response config_without = request(fixture, "GET", "/api/v1/config/effective");
    CHECK_EQ(config_without.status, 401);
    const Response config_with =
        request(fixture, "GET", "/api/v1/config/effective", "", "application/json",
                "Bearer testtesttesttest");
    CHECK_EQ(config_with.status, 200);
    const Json config_body = parse_body(config_with);
    CHECK_TRUE(config_body["auth_enabled"].get<bool>());
    CHECK_EQ(config_body["config"]["api"]["token"].get<std::string>(), std::string("<redacted>"));
}

void test_lifecycle() {
    Fixture fixture;
    NullLogger logger;
    std::string error;
    probe::ApiConfig config;
    config.host = "0.0.0.0";  // 非回环必须拒绝
    config.port = 18299;
    std::unique_ptr<probe::IApiServer> server =
        probe::create_api_server(config, logger, fixture.admin, fixture.dispatch, fixture.stats,
                                 error);
    CHECK_TRUE(server != nullptr);
    if (server != nullptr) {
        CHECK_FALSE(server->start().ok());
    }

    config.host = "127.0.0.1";
    config.port = 0;
    std::unique_ptr<probe::IApiServer> zero_port =
        probe::create_api_server(config, logger, fixture.admin, fixture.dispatch, fixture.stats,
                                 error);
    CHECK_FALSE(zero_port->start().ok());

    if (!fixture.start_api()) {
        return;
    }
    // start 幂等、stop 幂等。
    CHECK_TRUE(fixture.api->start().ok());
    const int port = fixture.port;
    fixture.api->stop();
    fixture.api->stop();
    // 停止后端口不再接受连接（这里预期失败，不算用例失败）。
    httplib::Client client("127.0.0.1", port);
    client.set_connection_timeout(0, 200000);
    const httplib::Result after_stop = client.Get("/api/v1/health");
    CHECK_FALSE(static_cast<bool>(after_stop));
}

}  // namespace

int main() {
    {
        Fixture fixture;
        if (fixture.start_api()) {
            test_health_and_unknown_routes(fixture);
            test_health_modules_and_connector_state(fixture);
            test_rule_crud(fixture);
            test_validation_and_limits(fixture);
            test_storage_failure_mapping(fixture);
        }
    }
    test_payload_too_large();
    test_suricata_health_states();
    test_legacy_state_fields_stay_running_when_business_stopped();
    {
        Fixture fixture;
        if (fixture.start_api()) {
            test_engines_and_stats(fixture);
            test_engine_check(fixture);
        }
    }
    test_config_effective();
    test_bearer_auth();
    test_connector_state_disabled();
    test_connector_state_read_failure();
    test_connector_state_fifo();
    test_connector_state_invalid_utf8_path();
    test_ndpi_health_file_states();
    test_ndpi_health_disabled_and_path_errors();
    test_lifecycle();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("api: all checks passed\n");
    return 0;
}
