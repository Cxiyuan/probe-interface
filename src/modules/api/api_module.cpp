// api 模块：HTTP/JSON 接口（契约 probe/api.hpp，端点见 docs/interfaces/03-http-api.md）。
//
// 路由自己分派：每个 HTTP 方法注册一条 ".*" 兜底路由，再在 route() 里按路径判定，
// 这样"未知路由 404 / 已知路由方法不支持 405 + Allow"由我们给出确定性行为。

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <time.h>

#include "httplib.h"
#include "nlohmann/json.hpp"
#include "probe/api.hpp"
#include "probe/connector_state.hpp"
#include "probe/dispatch.hpp"
#include "probe/ndpi_health.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/text.hpp"
#include "probe/types.hpp"
#include "probe/version.hpp"

namespace probe {
namespace {

using Json = nlohmann::json;

constexpr const char* kJsonContentType = "application/json";
constexpr const char* kLoopbackHost = "127.0.0.1";
constexpr std::size_t kMaxReasonBytes = 200;
constexpr std::size_t kMaxDetailBytes = 512;

int http_status_for(OpStatus status) {
    switch (status) {
        case OpStatus::kOk:
            return 200;
        case OpStatus::kInvalidArgument:
            return 400;
        case OpStatus::kNotFound:
            return 404;
        case OpStatus::kConflict:
            return 409;
        case OpStatus::kLimitExceeded:
            return 409;
        case OpStatus::kStorageError:
            return 500;
        case OpStatus::kInternal:
            return 500;
    }
    return 500;
}

Json counter_to_json(const Counter& counter) {
    Json out;
    out["packets"] = counter.packets;
    out["bytes"] = counter.bytes;
    return out;
}

Json rates_to_json(const Rates& rates) {
    Json out;
    out["last_1s"] = counter_to_json(rates.last_1s);
    out["last_5s"] = counter_to_json(rates.last_5s);
    out["last_60s"] = counter_to_json(rates.last_60s);
    return out;
}

Json rule_to_json(const Rule& rule) {
    Json out;
    out["id"] = rule.id;
    out["src_ip"] = rule.src_cidr;
    out["dst_ip"] = rule.dst_cidr;
    out["dst_port"] = rule.dst_port == kAnyPort ? Json("any") : Json(rule.dst_port);
    out["proto"] = proto_name(rule.proto);
    out["created_at"] = rule.created_at;
    out["updated_at"] = rule.updated_at;
    return out;
}

Json engine_status_to_json(Engine engine, const EngineStatus& status) {
    Json item;
    item["engine"] = engine_name(engine);
    item["veth"] = status.local_veth;
    item["peer"] = status.peer_veth;
    item["state"] = engine_state_name(status.state);
    item["available"] = status.available();
    item["detail"] = status.detail;
    item["checked_at_ms"] = status.checked_at_ms;
    item["created_by_program"] = status.created_by_program;
    item["peer_up_seen"] = status.peer_up_seen;
    item["peer_in_netns"] = status.peer_in_netns;
    item["effective_mtu"] = status.effective_mtu;
    item["mtu_errors"] = status.mtu_errors;
    item["veth_status"] = veth_op_status_name(status.veth_status);
    return item;
}

// spool.handoff（FEAT-03 侧车交接）计数：/api/v1/stats.spool.handoff 与
// /api/v1/health.modules.spool.handoff 使用同一形状，只报告 probe 侧可见的
// 硬链接结果，不代表 Suricata 容器/EVE 状态。
Json handoff_to_json(const SpoolGauges& spool) {
    Json out;
    out["enabled"] = spool.handoff_enabled;
    out["dir"] = spool.handoff_dir;
    out["linked_segments"] = spool.handoff_linked_segments;
    out["pending_links"] = spool.handoff_pending_links;
    out["errors"] = spool.handoff_errors;
    out["last_error"] = spool.handoff_last_error.empty()
                            ? Json(nullptr)
                            : Json(sanitize_utf8(spool.handoff_last_error, kMaxDetailBytes));
    return out;
}

// spool 指标（FEAT-02）。淘汰/丢弃按原因分开命名，不与 egress cache 的审计混用。
Json spool_to_json(const SpoolGauges& spool) {
    Json out;
    out["enabled"] = spool.enabled;
    out["running"] = spool.running;
    out["state"] = spool_state_name(spool.state);
    out["degraded"] = spool.enabled && spool_state_degraded(spool.state);
    out["frames_written"] = spool.frames_written;
    out["bytes_written"] = spool.bytes_written;
    out["queue_drops"] = spool.queue_drops;
    out["queue_drop_bytes"] = spool.queue_drop_bytes;
    out["degraded_drops"] = spool.degraded_drops;
    out["degraded_drop_bytes"] = spool.degraded_drop_bytes;
    out["write_errors"] = spool.write_errors;
    out["short_writes"] = spool.short_writes;
    out["fsync_errors"] = spool.fsync_errors;
    out["segments_completed"] = spool.segments_completed;
    out["evicted"] = Json{{"budget_segments", spool.segments_evicted_budget},
                          {"budget_bytes", spool.bytes_evicted_budget},
                          {"retention_segments", spool.segments_evicted_retention},
                          {"retention_bytes", spool.bytes_evicted_retention}};
    out["disk_low_events"] = spool.disk_low_events;
    out["disk_recovered_events"] = spool.disk_recovered_events;
    out["budget_warnings"] = spool.budget_warnings;
    out["startup"] = Json{{"partials_removed", spool.startup_partials_removed},
                          {"files_skipped", spool.startup_files_skipped}};
    out["handoff"] = handoff_to_json(spool);
    out["used_bytes"] = spool.used_bytes;
    out["max_bytes"] = spool.max_bytes;
    out["watermark_bytes"] = spool.watermark_bytes;
    out["segment_bytes"] = spool.segment_bytes;
    out["retention_ms"] = spool.retention_ms;
    out["segment_count"] = spool.segment_count;
    out["current_segment_bytes"] = spool.current_segment_bytes;
    out["current_segment_started_ms"] = spool.current_segment_started_ms;
    out["oldest_segment_started_ms"] = spool.oldest_segment_started_ms;
    out["queue_depth"] = spool.queue_depth;
    out["queue_bytes"] = spool.queue_bytes;
    out["free_bytes"] = spool.free_bytes;
    out["min_free_bytes"] = spool.min_free_bytes;
    return out;
}

// ---- connector 控制状态观测（FEAT-06a / 06b） ----
//
// 观测实现已抽到 framework 的 probe/connector_state.{hpp,cpp}，business 控制器
// 与 API 共用同一份“NUL/非法 UTF-8/8192/嵌套深度/FIFO/过期”判定，避免两套口径。
// API 侧只保留审计节流所需的最小工具；任何读取错误都不得让 API 失败。Kafka 状态
// 只从 connector 控制状态派生，不代表真实 broker 探活（真实探活不在 v1）。
constexpr std::int64_t kConnectorAuditIntervalMs = 30000;

std::int64_t clock_ms(clockid_t clock_id) {
    struct timespec now {};
    if (::clock_gettime(clock_id, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

Json connector_to_json(const ConnectorObservation& observation) {
    Json out;
    out["enabled"] = observation.enabled;
    out["state"] = observation.state;
    out["stale"] = observation.stale;
    out["last_state"] =
        observation.last_state.empty() ? Json(nullptr) : Json(observation.last_state);
    out["epoch"] = observation.has_epoch ? Json(observation.epoch) : Json(nullptr);
    out["pid"] = observation.has_pid ? Json(observation.pid) : Json(nullptr);
    out["updated_at_ms"] =
        observation.has_updated_at ? Json(observation.updated_at_ms) : Json(nullptr);
    out["age_ms"] = observation.has_age ? Json(observation.age_ms) : Json(nullptr);
    out["reason"] = observation.has_reason ? Json(observation.reason) : Json(nullptr);
    out["detail"] = sanitize_utf8(observation.detail, kMaxDetailBytes);
    return out;
}

// modules.zeek.ndpi（M2b）：Zeek 容器内 NDPI::Zeek 插件写的健康文件观测。
// 与 stats.ndpi、engines[].ndpi 同源同形状；`loaded` 只在文件新鲜且插件声明
// loaded=true 时为 true，stale/unknown/unavailable 一律 false（避免把过期心跳
// 当作“插件健康”）。probe 不探活 Zeek 进程/容器。
Json ndpi_to_json(const NdpiHealthObservation& observation) {
    Json out;
    out["enabled"] = observation.enabled;
    out["state"] = observation.state;
    out["loaded"] = observation.loaded;
    out["stale"] = observation.stale;
    out["plugin_version"] = observation.plugin_version.empty()
                                ? Json(nullptr)
                                : Json(observation.plugin_version);
    out["ndpi_api_version"] = observation.has_ndpi_api_version
                                  ? Json(observation.ndpi_api_version)
                                  : Json(nullptr);
    out["ndpi_revision"] =
        observation.ndpi_revision.empty() ? Json(nullptr) : Json(observation.ndpi_revision);
    out["license_tier"] =
        observation.license_tier.empty() ? Json(nullptr) : Json(observation.license_tier);
    out["age_ms"] = observation.has_age ? Json(observation.age_ms) : Json(nullptr);
    out["detail"] = sanitize_utf8(observation.detail, kMaxDetailBytes);
    out["checked_at_ms"] = observation.checked_at_ms;
    return out;
}

// Kafka 状态是“控制状态派生”，不是 broker 探活：A=可用/业务运行，C=不可达/
// 业务停止；无法判断（缺失/非法/过期/禁用）一律 unknown，不得猜。
Json kafka_to_json(const ConnectorObservation& observation) {
    Json out;
    if (observation.state == "A") {
        out["state"] = "available";
        out["business"] = "running";
    } else if (observation.state == "C") {
        out["state"] = "unavailable";
        out["business"] = "stopped";
    } else {
        out["state"] = "unknown";
        out["business"] = "unknown";
    }
    out["derived"] = true;
    out["source"] = "connector_control_state";
    out["detail"] =
        "derived from connector control state (A=available/C=unavailable); "
        "kafka.business is connector's expected business state and may differ from "
        "top-level business when connector_state.control_business=false; "
        "not a live Kafka broker probe";
    return out;
}

// 业务控制状态（FEAT-06b）：health 与 stats 顶层使用同一形状。state 是 probe
// 自身的业务状态机；reason 只在因 connector fresh C 停业务时为 kafka_unavailable。
Json business_to_json(const BusinessStatus& status) {
    Json out;
    out["state"] = business_state_name(status.state);
    out["reason"] = status.reason.empty() ? Json(nullptr)
                                          : Json(sanitize_utf8(status.reason, kMaxReasonBytes));
    out["since_ms"] = status.since_ms;
    out["control_enabled"] = status.control_enabled;
    out["last_error"] = status.last_error.empty()
                            ? Json(nullptr)
                            : Json(sanitize_utf8(status.last_error, kMaxDetailBytes));
    return out;
}

// modules.suricata（FEAT-06b）：只报告 probe 可观测事实（配置开关、spool
// handoff 统计、业务启停）。probe 不管理容器、不读 EVE，container 固定
// not_observed；state 是“喂给侧车的数据通路”状态，不是进程存活探针。
Json suricata_to_json(const StatsSnapshot& snapshot, bool enabled) {
    const BusinessStatus& business = snapshot.business;
    const SpoolGauges& spool = snapshot.spool;
    Json handoff = handoff_to_json(spool);
    std::string state;
    std::string detail;
    if (!enabled) {
        state = "disabled";
        detail = "suricata.enabled=false; sidecar not declared";
    } else if (!spool.handoff_enabled) {
        state = "misconfigured";
        detail = "suricata.enabled=true but spool.handoff_enabled=false; no pcap feed";
    } else if (business.state == BusinessState::kStopped ||
               business.state == BusinessState::kStopping) {
        state = "stopped";
        detail = business.reason == "kafka_unavailable"
                     ? "business stopped because Kafka is unavailable (connector state C); "
                       "feed paused, container is not managed by probe"
                     : "business stopped; feed paused, container is not managed by probe";
    } else if (business.state == BusinessState::kStarting) {
        state = "starting";
        detail = "business is starting; handoff feed not flowing yet";
    } else if (spool.state == SpoolState::kStarting) {
        state = "starting";
        detail = "spool is starting; handoff feed not flowing yet";
    } else if (!spool.enabled || !spool.running || spool.state == SpoolState::kUnavailable) {
        state = "degraded";
        detail = "spool is not running; handoff feed unavailable";
    } else if (spool_state_degraded(spool.state)) {
        state = "degraded";
        detail = std::string("spool is degraded (") + spool_state_name(spool.state) +
                 "); handoff feed may lag";
    } else if (spool.handoff_errors > 0) {
        state = "degraded";
        detail = "handoff link errors observed; see handoff.last_error";
    } else {
        state = "active";
        detail = "handoff feed running; container health is not observed by probe";
    }
    Json out;
    out["enabled"] = enabled;
    out["state"] = state;
    out["handoff"] = std::move(handoff);
    out["container"] = "not_observed";
    out["detail"] = detail;
    return out;
}

Json flow_to_json(const FlowCounters& flow) {
    Json out;
    out["new_flows"] = flow.new_flows;
    out["hits"] = flow.hits;
    out["denied"] = flow.denied;
    out["deny_cache_hits"] = flow.deny_cache_hits;
    out["deny_cache_evictions"] = flow.deny_cache_evictions;
    out["timeouts"] = flow.timeouts;
    out["evictions"] = flow.evictions;
    out["capacity_drops"] = flow.capacity_drops;
    out["internal_errors"] = flow.internal_errors;
    out["no_snapshot"] = flow.no_snapshot;
    out["dispatch_errors"] = flow.dispatch_errors;
    out["malformed_frames"] = flow.malformed_frames;
    out["fragments"] = Json{{"buffered", flow.fragments_buffered},
                            {"released", flow.fragments_released},
                            {"dropped", flow.fragments_dropped},
                            {"overflows", flow.fragment_overflows},
                            {"timeouts", flow.fragment_timeouts}};
    out["active_flows"] = flow.active_flows;
    out["deny_cache_entries"] = flow.deny_cache_entries;
    out["buffered_fragments"] = flow.buffered_fragments;
    out["buffered_fragment_bytes"] = flow.buffered_fragment_bytes;
    return out;
}

class ApiServer final : public IApiServer {
public:
    ApiServer(ApiConfig config, ILogger& logger, IRuleAdmin& rule_admin, IDispatch& dispatch,
              IStats& stats)
        : config_(std::move(config)),
          logger_(logger),
          rule_admin_(rule_admin),
          dispatch_(dispatch),
          stats_(stats) {}

    ~ApiServer() override {
        stop();
    }

    OpResult start() override {
        std::lock_guard<std::mutex> guard(lifecycle_mutex_);
        if (server_) {
            return OpResult::success();  // 幂等
        }
        if (config_.port == 0) {
            return OpResult::failure(OpStatus::kInvalidArgument, "api: port must not be 0");
        }
        if (config_.host != kLoopbackHost) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "api: host must be " + std::string(kLoopbackHost) +
                                         " (loopback only)");
        }
        if (config_.max_body_bytes == 0) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "api: max_body_bytes must be greater than 0");
        }

        server_ = std::make_unique<httplib::Server>();
        server_->set_payload_max_length(config_.max_body_bytes);
        install_error_handler(*server_);
        install_routes(*server_);

        const std::string host = config_.host;
        const int port = static_cast<int>(config_.port);
        listen_failed_.store(false);
        thread_ = std::thread([this, host, port] {
            if (!server_->listen(host, port)) {
                listen_failed_.store(true);
            }
        });

        // 等待监听就绪（或明确失败）。
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (std::chrono::steady_clock::now() < deadline) {
            if (server_->is_running()) {
                logger_.log(LogLevel::kInfo,
                            "api: listening on " + host + ":" + std::to_string(port));
                return OpResult::success();
            }
            if (listen_failed_.load()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        server_->stop();
        if (thread_.joinable()) {
            thread_.join();
        }
        server_.reset();
        const std::string message = "api: cannot listen on " + host + ":" + std::to_string(port);
        logger_.log(LogLevel::kError, message);
        return OpResult::failure(OpStatus::kInternal, message);
    }

    void stop() override {
        {
            std::lock_guard<std::mutex> guard(lifecycle_mutex_);
            if (!server_) {
                return;  // 幂等
            }
            server_->stop();
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        std::lock_guard<std::mutex> guard(lifecycle_mutex_);
        server_.reset();
        logger_.log(LogLevel::kDebug, "api: stopped");
    }

private:
    using Request = httplib::Request;
    using Response = httplib::Response;

    void install_error_handler(httplib::Server& server) {
        server.set_error_handler([this](const Request&, Response& res) {
            if (!res.body.empty()) {
                return httplib::Server::HandlerResponse::Handled;
            }
            const char* code = "internal_error";
            switch (res.status) {
                case 400:
                    code = "invalid_argument";
                    break;
                case 404:
                    code = "not_found";
                    break;
                case 405:
                    code = "method_not_allowed";
                    break;
                case 413:
                    code = "payload_too_large";
                    break;
                case 415:
                    code = "unsupported_media_type";
                    break;
                case 500:
                    code = "internal_error";
                    break;
                default:
                    break;
            }
            if (res.status == 413) {
                write_error(res, 413, "payload_too_large",
                            "request body exceeds the configured limit");
            } else {
                write_error(res, res.status < 400 ? 500 : res.status, code, "request failed");
            }
            return httplib::Server::HandlerResponse::Handled;
        });
    }

    void install_routes(httplib::Server& server) {
        server.Get(".*", [this](const Request& request, Response& response) {
            route("GET", request, response);
        });
        server.Post(".*", [this](const Request& request, Response& response) {
            route("POST", request, response);
        });
        server.Put(".*", [this](const Request& request, Response& response) {
            route("PUT", request, response);
        });
        server.Delete(".*", [this](const Request& request, Response& response) {
            route("DELETE", request, response);
        });
        server.Options(".*", [this](const Request& request, Response& response) {
            route("OPTIONS", request, response);
        });
        server.Patch(".*", [this](const Request& request, Response& response) {
            route("PATCH", request, response);
        });
    }

    void write_json(Response& response, int status, const Json& body) {
        response.status = status;
        // 兜底：任何未预期进入 JSON 的非法 UTF-8 都以 U+FFFD 替换而不是让
        // strict dump 抛 type_error.316（那会把健康端点变成 500）。
        std::string payload;
        try {
            payload = body.dump(-1, ' ', false, Json::error_handler_t::replace);
        } catch (const std::exception&) {
            payload = R"({"error":{"code":"internal","message":"response serialization failed"}})";
        }
        response.set_content(std::move(payload), kJsonContentType);
    }

    void write_error(Response& response, int status, const char* code, const std::string& message) {
        Json body;
        body["error"] = Json{{"code", code}, {"message", message}};
        write_json(response, status, body);
    }

    void method_not_allowed(Response& response, const char* allow) {
        response.set_header("Allow", allow);
        write_error(response, 405, "method_not_allowed",
                    std::string("method not allowed; allowed: ") + allow);
    }

    // 定长比较：不按长度提前返回，避免用响应时间探测 token 长度/前缀。
    static bool constant_time_equal(const std::string& left, const std::string& right) {
        constexpr std::size_t kMaxTokenLength = 512;  // validate_config 的上限
        unsigned char difference =
            static_cast<unsigned char>(left.size() == right.size() ? 0 : 1);
        for (std::size_t i = 0; i < kMaxTokenLength; ++i) {
            const unsigned char left_byte =
                i < left.size() ? static_cast<unsigned char>(left[i])
                                : static_cast<unsigned char>(0);
            const unsigned char right_byte =
                i < right.size() ? static_cast<unsigned char>(right[i])
                                 : static_cast<unsigned char>(0);
            difference |= static_cast<unsigned char>(left_byte ^ right_byte);
        }
        return difference == 0;
    }

    bool authorized(const Request& request) const {
        const std::string header = request.get_header_value("Authorization");
        constexpr std::size_t kSchemeLength = 7;  // "Bearer "
        if (header.size() <= kSchemeLength) {
            return false;
        }
        constexpr const char* kScheme = "bearer ";  // 比较时 scheme 统一小写
        for (std::size_t i = 0; i < kSchemeLength - 1; ++i) {
            char actual = header[i];
            if (actual >= 'A' && actual <= 'Z') {
                actual = static_cast<char>(actual - 'A' + 'a');
            }
            if (actual != kScheme[i]) {
                return false;
            }
        }
        if (header[kSchemeLength - 1] != ' ') {
            return false;
        }
        return constant_time_equal(header.substr(kSchemeLength), config_.token);
    }

    void route(const char* method, const Request& request, Response& response) {
        const std::string& path = request.path;
        const std::string http_method(method);

        if (!config_.token.empty() && !authorized(request)) {
            response.set_header("WWW-Authenticate", "Bearer");
            write_error(response, 401, "unauthorized", "missing or invalid bearer token");
            return;
        }

        if (path == "/api/v1/health") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_health(response);
            return;
        }
        if (path == "/api/v1/config/effective") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_effective_config(response);
            return;
        }
        if (path == "/api/v1/engines/zeek/check") {
            if (http_method != "POST") {
                method_not_allowed(response, "POST");
                return;
            }
            handle_engine_check(response);
            return;
        }
        if (path == "/api/v1/filters") {
            if (http_method == "GET") {
                handle_list(request, response);
            } else if (http_method == "POST") {
                handle_add(request, response);
            } else {
                method_not_allowed(response, "GET, POST");
            }
            return;
        }
        if (path == "/api/v1/filters/delete") {
            if (http_method != "POST") {
                method_not_allowed(response, "POST");
                return;
            }
            handle_delete_batch(request, response);
            return;
        }
        if (path == "/api/v1/engines") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_engines(response);
            return;
        }
        if (path == "/api/v1/stats") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_stats(response);
            return;
        }
        std::int64_t id = 0;
        if (match_rule_path(path, id)) {
            if (http_method == "GET") {
                handle_get_one(id, response);
            } else if (http_method == "PUT") {
                handle_update(id, request, response);
            } else if (http_method == "DELETE") {
                handle_delete_one(id, response);
            } else {
                method_not_allowed(response, "GET, PUT, DELETE");
            }
            return;
        }
        write_error(response, 404, "not_found", "unknown route: " + path);
    }

    static bool match_rule_path(const std::string& path, std::int64_t& id) {
        const std::string prefix = "/api/v1/filters/";
        if (path.size() <= prefix.size() || path.compare(0, prefix.size(), prefix) != 0) {
            return false;
        }
        const std::string tail = path.substr(prefix.size());
        if (tail.empty() || tail.size() > 18) {
            return false;
        }
        for (char ch : tail) {
            if (ch < '0' || ch > '9') {
                return false;
            }
        }
        id = std::stoll(tail);
        return true;
    }

    // A67：媒体类型必须精确匹配，`application/jsonx` 不是 JSON。
    // 允许大小写差异、首尾空白与 `;` 之后的参数（charset 等）。
    static bool content_type_is_json(const Request& request) {
        std::string type = request.get_header_value("Content-Type");
        std::size_t begin = 0;
        std::size_t end = type.size();
        while (begin < end && (type[begin] == ' ' || type[begin] == '\t')) {
            ++begin;
        }
        while (end > begin && (type[end - 1] == ' ' || type[end - 1] == '\t')) {
            --end;
        }
        type = type.substr(begin, end - begin);
        for (char& ch : type) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        if (type == kJsonContentType) {
            return true;
        }
        const std::string with_parameters = std::string(kJsonContentType) + ";";
        return type.compare(0, with_parameters.size(), with_parameters) == 0;
    }

    bool require_json_body(const Request& request, Response& response) {
        if (!content_type_is_json(request)) {
            write_error(response, 415, "unsupported_media_type",
                        "Content-Type must be application/json");
            return false;
        }
        if (request.body.size() > config_.max_body_bytes) {
            write_error(response, 413, "payload_too_large", "request body too large");
            return false;
        }
        return true;
    }

    static bool parse_rule_input(const std::string& body, RuleInput& out, std::string& error) {
        Json document;
        try {
            document = Json::parse(body);
        } catch (const std::exception&) {
            error = "request body is not valid JSON";
            return false;
        }
        if (!document.is_object()) {
            error = "request body must be a JSON object";
            return false;
        }
        const char* allowed[] = {"src_ip", "dst_ip", "dst_port", "proto"};
        for (auto iterator = document.begin(); iterator != document.end(); ++iterator) {
            bool known = false;
            for (const char* key : allowed) {
                if (iterator.key() == key) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                error = "unknown field: " + iterator.key();
                return false;
            }
        }
        for (const char* key : allowed) {
            if (!document.contains(key)) {
                error = std::string("missing field: ") + key;
                return false;
            }
        }
        if (!document["src_ip"].is_string() || !document["dst_ip"].is_string() ||
            !document["proto"].is_string()) {
            error = "src_ip, dst_ip and proto must be strings";
            return false;
        }
        const Json& port = document["dst_port"];
        if (port.is_number_integer()) {
            out.dst_port = std::to_string(port.get<long long>());
        } else if (port.is_string()) {
            out.dst_port = port.get<std::string>();
        } else {
            error = "dst_port must be an integer or \"any\"";
            return false;
        }
        out.src_ip = document["src_ip"].get<std::string>();
        out.dst_ip = document["dst_ip"].get<std::string>();
        out.proto = document["proto"].get<std::string>();
        return true;
    }

    void failure_response(Response& response, const OpResult& result) {
        Json body;
        body["error"] = Json{{"code", op_status_name(result.status)}, {"message", result.message}};
        write_json(response, http_status_for(result.status), body);
    }

    void handle_health(Response& response) {
        const StatsSnapshot snapshot = stats_.snapshot();
        Json body;
        body["status"] = "ok";
        body["version"] = PROBE_VERSION;
        body["contract"] = kContractVersion;
        body["uptime_ms"] = snapshot.uptime_ms;
        // FEAT-06b：业务状态机（与 /api/v1/stats 同形状）。Kafka C 期间 API
        // 仍 200，仅把状态标为 stopped。
        body["business"] = business_to_json(snapshot.business);
        // spool 降级不影响 capture 可用性，单独暴露状态供运维/健康聚合使用。
        body["spool"] = Json{
            {"state", spool_state_name(snapshot.spool.state)},
            {"degraded", snapshot.spool.enabled && spool_state_degraded(snapshot.spool.state)}};
        // v1.5.0 加法：各模块状态/计数；suricata 只含 probe 可观测事实。
        body["modules"] = modules_to_json(snapshot);
        write_json(response, 200, body);
    }

    void audit_connector_observation(const ConnectorObservation& observation) {
        if (observation.audit.empty()) {
            return;
        }
        const std::int64_t now = clock_ms(CLOCK_MONOTONIC);
        std::int64_t previous = last_connector_audit_ms_.load(std::memory_order_relaxed);
        if (previous != 0 && now >= previous && now - previous < kConnectorAuditIntervalMs) {
            return;
        }
        if (!last_connector_audit_ms_.compare_exchange_strong(previous, now)) {
            return;
        }
        logger_.log(observation.audit_level,
                    "api: " + sanitize_utf8(observation.audit, kMaxDetailBytes));
    }

    void audit_ndpi_observation(const NdpiHealthObservation& observation) {
        if (observation.audit.empty()) {
            return;
        }
        const std::int64_t now = clock_ms(CLOCK_MONOTONIC);
        std::int64_t previous = last_ndpi_audit_ms_.load(std::memory_order_relaxed);
        if (previous != 0 && now >= previous && now - previous < kConnectorAuditIntervalMs) {
            return;
        }
        if (!last_ndpi_audit_ms_.compare_exchange_strong(previous, now)) {
            return;
        }
        logger_.log(observation.audit_level,
                    "api: " + sanitize_utf8(observation.audit, kMaxDetailBytes));
    }

    Json modules_to_json(const StatsSnapshot& snapshot) {
        const EngineStatus zeek_status = dispatch_.status(Engine::kZeek);
        const EngineCounters& zeek_counters = snapshot.engines[engine_index(Engine::kZeek)];
        const ConnectorObservation connector =
            observe_connector_state(config_.connector_state);
        audit_connector_observation(connector);
        const NdpiHealthObservation ndpi = observe_ndpi_health(config_.ndpi);
        audit_ndpi_observation(ndpi);

        Json capture;
        // 兼容性（contract-v1.5.0 纯加法）：`state` 保持 base 语义——进程存活期间
        // 固定 `running`（端点只在进程存活时提供）；真实业务/线程状态放进新增的
        // `runtime_state`，旧客户端按 state=="running" 的断言在 Kafka C 态仍成立。
        capture["state"] = "running";
        capture["runtime_state"] = capture_runtime_state_name(snapshot.business.capture_state);
        capture["interface"] = config_.capture_interface;
        capture["captured"] = counter_to_json(snapshot.captured);
        capture["matched"] = counter_to_json(snapshot.matched);
        capture["filtered_out"] = counter_to_json(snapshot.filtered_out);
        capture["accepted"] = counter_to_json(snapshot.accepted);
        capture["queue_drops"] = counter_to_json(snapshot.queue_drops);
        capture["all_down_drops"] = counter_to_json(snapshot.all_down_drops);

        Json flow = flow_to_json(snapshot.flow);
        // 同上：legacy `state` 固定 running；`runtime_state` 跟随业务状态机
        // （flow 只在 capture 交付帧时工作，业务停止后没有输入）。
        flow["state"] = "running";
        flow["runtime_state"] = business_state_name(snapshot.business.state);

        Json zeek;
        zeek["state"] = engine_state_name(zeek_status.state);
        zeek["local_veth"] = zeek_status.local_veth;
        zeek["peer_veth"] = zeek_status.peer_veth;
        zeek["available"] = zeek_status.available();
        zeek["detail"] = zeek_status.detail;
        zeek["checked_at_ms"] = zeek_status.checked_at_ms;
        zeek["sent"] = counter_to_json(zeek_counters.sent);
        zeek["send_errors"] = counter_to_json(zeek_counters.send_errors);
        zeek["unavailable_drops"] = counter_to_json(zeek_counters.unavailable_drops);
        zeek["mtu_errors"] = counter_to_json(zeek_counters.mtu_errors);
        // M2b 加法：插件健康是独立子对象，不改变既有 `state`（veth 链路）语义。
        zeek["ndpi"] = ndpi_to_json(ndpi);

        Json modules;
        modules["capture"] = std::move(capture);
        modules["flow"] = std::move(flow);
        // 模块 spool 是完整快照（与 /api/v1/stats 的 spool 字段一致）。
        modules["spool"] = spool_to_json(snapshot.spool);
        modules["zeek"] = std::move(zeek);
        modules["suricata"] = suricata_to_json(snapshot, config_.suricata.enabled);
        modules["connector"] = connector_to_json(connector);
        modules["kafka"] = kafka_to_json(connector);
        return modules;
    }

    // 单字段规范化：其它元素填 any，只取该字段的规范值用于比较。
    bool canonical_field(Response& response, const char* field, const std::string& value,
                         Rule& out) {
        RuleInput input;
        input.src_ip = "any";
        input.dst_ip = "any";
        input.dst_port = "any";
        input.proto = "any";
        if (std::string(field) == "src_ip") {
            input.src_ip = value;
        } else if (std::string(field) == "dst_ip") {
            input.dst_ip = value;
        } else if (std::string(field) == "dst_port") {
            input.dst_port = value;
        } else {
            input.proto = value;
        }
        const OpResult result = rule_admin_.normalize(input, out);
        if (!result.ok()) {
            failure_response(response, result);
            return false;
        }
        return true;
    }

    void handle_list(const Request& request, Response& response) {
        std::vector<Rule> rules;
        const OpResult listed = rule_admin_.list(rules);
        if (!listed.ok()) {
            failure_response(response, listed);
            return;
        }

        bool filter_by_id = false;
        std::int64_t wanted_id = 0;
        if (request.has_param("id")) {
            const std::string text = request.get_param_value("id");
            if (text.empty() || text.size() > 18) {
                write_error(response, 400, "invalid_argument", "id must be an integer");
                return;
            }
            for (char ch : text) {
                if (ch < '0' || ch > '9') {
                    write_error(response, 400, "invalid_argument", "id must be an integer");
                    return;
                }
            }
            wanted_id = std::stoll(text);
            filter_by_id = true;
        }

        struct ExtraFilter {
            const char* field;
            Rule canonical;
            bool active;
        };
        const char* extra_fields[] = {"src_ip", "dst_ip", "dst_port", "proto"};
        std::vector<ExtraFilter> extras;
        for (const char* field : extra_fields) {
            if (!request.has_param(field)) {
                continue;
            }
            Rule canonical;
            if (!canonical_field(response, field, request.get_param_value(field), canonical)) {
                return;
            }
            extras.push_back(ExtraFilter{field, canonical, true});
        }

        Json array = Json::array();
        std::size_t count = 0;
        for (const Rule& rule : rules) {
            if (filter_by_id && rule.id != wanted_id) {
                continue;
            }
            bool matches = true;
            for (const ExtraFilter& extra : extras) {
                const std::string field(extra.field);
                if (field == "src_ip" && rule.src_cidr != extra.canonical.src_cidr) {
                    matches = false;
                } else if (field == "dst_ip" && rule.dst_cidr != extra.canonical.dst_cidr) {
                    matches = false;
                } else if (field == "dst_port" && rule.dst_port != extra.canonical.dst_port) {
                    matches = false;
                } else if (field == "proto" && rule.proto != extra.canonical.proto) {
                    matches = false;
                }
                if (!matches) {
                    break;
                }
            }
            if (!matches) {
                continue;
            }
            array.push_back(rule_to_json(rule));
            ++count;
        }
        Json body;
        body["rules"] = array;
        body["count"] = count;
        write_json(response, 200, body);
    }

    void handle_get_one(std::int64_t id, Response& response) {
        std::vector<Rule> rules;
        const OpResult listed = rule_admin_.list(rules);
        if (!listed.ok()) {
            failure_response(response, listed);
            return;
        }
        for (const Rule& rule : rules) {
            if (rule.id == id) {
                Json body;
                body["rule"] = rule_to_json(rule);
                write_json(response, 200, body);
                return;
            }
        }
        write_error(response, 404, "not_found",
                    "rule id " + std::to_string(id) + " does not exist");
    }

    void handle_add(const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        RuleInput input;
        std::string error;
        if (!parse_rule_input(request.body, input, error)) {
            write_error(response, 400, "invalid_argument", error);
            return;
        }
        Rule created;
        const OpResult result = rule_admin_.add(input, created);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["rule"] = rule_to_json(created);
        write_json(response, 201, body);
    }

    void handle_update(std::int64_t id, const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        RuleInput input;
        std::string error;
        if (!parse_rule_input(request.body, input, error)) {
            write_error(response, 400, "invalid_argument", error);
            return;
        }
        Rule updated;
        const OpResult result = rule_admin_.update(id, input, updated);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["rule"] = rule_to_json(updated);
        write_json(response, 200, body);
    }

    void handle_delete_one(std::int64_t id, Response& response) {
        std::size_t deleted = 0;
        const OpResult result = rule_admin_.remove({id}, deleted);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        if (deleted == 0) {
            write_error(response, 404, "not_found",
                        "rule id " + std::to_string(id) + " does not exist");
            return;
        }
        Json body;
        body["deleted"] = deleted;
        write_json(response, 200, body);
    }

    void handle_delete_batch(const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        Json document;
        try {
            document = Json::parse(request.body);
        } catch (const std::exception&) {
            write_error(response, 400, "invalid_argument", "request body is not valid JSON");
            return;
        }
        if (!document.is_object() || !document.contains("ids") || !document["ids"].is_array()) {
            write_error(response, 400, "invalid_argument", "ids must be a non-empty array of integers");
            return;
        }
        std::vector<std::int64_t> ids;
        for (const Json& item : document["ids"]) {
            if (!item.is_number_integer()) {
                write_error(response, 400, "invalid_argument", "ids must contain integers only");
                return;
            }
            ids.push_back(item.get<long long>());
        }
        if (ids.empty()) {
            write_error(response, 400, "invalid_argument", "ids must not be empty");
            return;
        }
        std::size_t deleted = 0;
        const OpResult result = rule_admin_.remove(ids, deleted);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["deleted"] = deleted;
        write_json(response, 200, body);
    }

    void handle_effective_config(Response& response) {
        if (config_.effective_config_json.empty()) {
            write_error(response, 503, "not_ready", "effective config is not available");
            return;
        }
        Json document;
        try {
            document = Json::parse(config_.effective_config_json);
        } catch (const std::exception&) {
            write_error(response, 500, "internal_error", "effective config is not valid JSON");
            return;
        }
        Json body;
        body["config"] = std::move(document);
        body["redacted"] = true;
        body["auth_enabled"] = !config_.token.empty();
        write_json(response, 200, body);
    }

    void handle_engine_check(Response& response) {
        try {
            dispatch_.check_once();
        } catch (const std::exception& ex) {
            write_error(response, 500, "internal_error",
                        std::string("engine check failed: ") + ex.what());
            return;
        }
        const EngineStatus status = dispatch_.status(Engine::kZeek);
        Json body;
        body["checked_at_ms"] = status.checked_at_ms;
        body["engines"] = Json::array({engine_status_to_json(Engine::kZeek, status)});
        write_json(response, 200, body);
    }

    void handle_engines(Response& response) {
        Json engines = Json::array();
        std::int64_t earliest = 0;
        const NdpiHealthObservation ndpi = observe_ndpi_health(config_.ndpi);
        audit_ndpi_observation(ndpi);
        const Engine order[] = {Engine::kZeek};
        for (const Engine engine : order) {
            const EngineStatus status = dispatch_.status(engine);
            Json item = engine_status_to_json(engine, status);
            // M2b 加法：zeek 条目附带插件健康子对象（既有字段不变）。
            if (engine == Engine::kZeek) {
                item["ndpi"] = ndpi_to_json(ndpi);
            }
            engines.push_back(std::move(item));
            if (status.checked_at_ms != 0 &&
                (earliest == 0 || status.checked_at_ms < earliest)) {
                earliest = status.checked_at_ms;
            }
        }
        Json body;
        body["checked_at_ms"] = earliest;
        body["engines"] = engines;
        write_json(response, 200, body);
    }

    void handle_stats(Response& response) {
        const StatsSnapshot snapshot = stats_.snapshot();
        Json body;
        body["uptime_ms"] = snapshot.uptime_ms;
        body["business"] = business_to_json(snapshot.business);
        body["captured"] = counter_to_json(snapshot.captured);
        body["matched"] = counter_to_json(snapshot.matched);
        body["filtered_out"] = counter_to_json(snapshot.filtered_out);
        body["accepted"] = counter_to_json(snapshot.accepted);
        body["queue_drops"] = counter_to_json(snapshot.queue_drops);
        body["all_down_drops"] = counter_to_json(snapshot.all_down_drops);
        body["rates"] = Json{{"captured", rates_to_json(snapshot.captured_rates)}};
        Json engines = Json::array();
        const Engine order[] = {Engine::kZeek};
        for (const Engine engine : order) {
            const EngineCounters& counters = snapshot.engines[engine_index(engine)];
            Json item;
            item["engine"] = engine_name(engine);
            item["sent"] = counter_to_json(counters.sent);
            item["send_errors"] = counter_to_json(counters.send_errors);
            item["mtu_errors"] = counter_to_json(counters.mtu_errors);
            item["unavailable_drops"] = counter_to_json(counters.unavailable_drops);
            item["rates"] = rates_to_json(counters.sent_rates);
            engines.push_back(item);
        }
        body["engines"] = engines;
        body["flow"] = flow_to_json(snapshot.flow);
        body["spool"] = spool_to_json(snapshot.spool);
        // v1.5.0 加法：connector/kafka 控制态摘要（与 health modules 同源）。
        // 不把 connector 内部计数器伪造成 probe 计数；这里只有 state/staleness。
        const ConnectorObservation connector =
            observe_connector_state(config_.connector_state);
        audit_connector_observation(connector);
        body["connector"] = connector_to_json(connector);
        body["kafka"] = kafka_to_json(connector);
        // M2b 加法：nDPI 插件健康（与 health.modules.zeek.ndpi 同源同形状）。
        const NdpiHealthObservation ndpi = observe_ndpi_health(config_.ndpi);
        audit_ndpi_observation(ndpi);
        body["ndpi"] = ndpi_to_json(ndpi);
        write_json(response, 200, body);
    }

    ApiConfig config_;
    ILogger& logger_;
    IRuleAdmin& rule_admin_;
    IDispatch& dispatch_;
    IStats& stats_;
    std::atomic<std::int64_t> last_connector_audit_ms_{0};
    std::atomic<std::int64_t> last_ndpi_audit_ms_{0};

    std::mutex lifecycle_mutex_;
    std::unique_ptr<httplib::Server> server_;
    std::thread thread_;
    std::atomic<bool> listen_failed_{false};
};

}  // namespace

std::unique_ptr<IApiServer> create_api_server(const ApiConfig& config, ILogger& logger,
                                              IRuleAdmin& rule_admin, IDispatch& dispatch,
                                              IStats& stats, std::string& error) {
    (void)error;  // 构造不会失败；校验在 start() 完成。
    return std::make_unique<ApiServer>(config, logger, rule_admin, dispatch, stats);
}

}  // namespace probe
