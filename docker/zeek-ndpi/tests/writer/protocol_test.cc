#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "test_support.h"
#include "writer/Config.h"
#include "writer/PayloadQueue.h"
#include "writer/Protocol.h"

namespace {

using probe::writer::ErrorCode;
using probe::writer::PayloadQueue;
using probe::writer::ResponseFrame;
using probe::writer::ResponseParser;

std::map<std::string, std::string> valid_config() {
    return {{"socket", "/run/probe/zeek-log.sock"}};
}

TEST_CASE(config_defaults) {
    probe::writer::UdsClientConfig config;
    std::string error;
    test::require(probe::writer::parse_client_config(valid_config(), "conn", config, error),
                  "default config must parse: " + error);
    test::require_eq(config.stream, std::string("conn"), "stream mismatch");
    test::require_eq(config.queue_capacity, std::size_t{8192}, "queue_capacity default");
    test::require_eq(config.queue_bytes, std::size_t{16U * 1024U * 1024U},
                     "queue_bytes default");
    test::require_eq(config.max_inflight_frames, std::size_t{64}, "inflight frames default");
    test::require_eq(config.reconnect_initial_ms, 100, "reconnect initial default");
    test::require_eq(config.reconnect_max_ms, 5000, "reconnect max default");
    test::require_eq(config.state_poll_ms, 500, "state poll default");
    test::require_eq(config.flush_timeout_ms, 2000, "flush default");
    test::require_eq(config.audit_interval_ms, 5000, "audit default");
    test::require(config.state_file.empty(), "state file default must be empty");
}

TEST_CASE(config_overrides_and_validation) {
    auto values = valid_config();
    values["queue_capacity"] = "4";
    values["queue_bytes"] = "4096";
    values["max_inflight_frames"] = "2";
    values["max_inflight_bytes"] = "1048576";
    values["reconnect_initial_ms"] = "10";
    values["reconnect_max_ms"] = "20";
    values["connect_timeout_ms"] = "100";
    values["write_stall_timeout_ms"] = "200";
    values["state_file"] = "/run/probe/egress/connector-state.json";
    values["state_poll_ms"] = "10";
    values["flush_timeout_ms"] = "50";
    values["audit_interval_ms"] = "0";
    values["some_future_option"] = "ignored";

    probe::writer::UdsClientConfig config;
    std::string error;
    test::require(probe::writer::parse_client_config(values, "http", config, error),
                  "overrides must parse: " + error);
    test::require_eq(config.queue_capacity, std::size_t{4}, "queue_capacity override");
    test::require_eq(config.queue_bytes, std::size_t{4096}, "queue_bytes override");
    test::require_eq(config.max_inflight_frames, std::size_t{2}, "inflight override");
    test::require_eq(config.max_inflight_bytes, std::size_t{1048576},
                     "inflight bytes override");
    test::require_eq(config.reconnect_initial_ms, 10, "initial override");
    test::require_eq(config.reconnect_max_ms, 20, "max override");
    test::require_eq(config.audit_interval_ms, 0, "audit override");
    test::require_eq(config.state_file,
                     std::string("/run/probe/egress/connector-state.json"),
                     "state file override");

    auto expect_failure = [](std::map<std::string, std::string> bad, const std::string& stream,
                             const std::string& what) {
        probe::writer::UdsClientConfig parsed;
        std::string message;
        test::require(!probe::writer::parse_client_config(bad, stream, parsed, message), what);
        test::require(!message.empty(), what + " (missing error text)");
    };

    auto missing_socket = valid_config();
    missing_socket.erase("socket");
    expect_failure(missing_socket, "conn", "missing socket must fail");

    auto relative_socket = valid_config();
    relative_socket["socket"] = "relative.sock";
    expect_failure(relative_socket, "conn", "relative socket must fail");

    auto long_socket = valid_config();
    long_socket["socket"] = "/" + std::string(120, 'a');
    expect_failure(long_socket, "conn", "oversized socket must fail");

    expect_failure(valid_config(), "bad stream", "invalid stream must fail");
    expect_failure(valid_config(), std::string(256, 'a'), "oversized stream must fail");

    auto zero_queue = valid_config();
    zero_queue["queue_capacity"] = "0";
    expect_failure(zero_queue, "conn", "zero queue capacity must fail");

    // A byte window smaller than one maximum request body can never admit a
    // frame; the sender would requeue it forever. Reject it at parse time.
    auto small_inflight = valid_config();
    small_inflight["max_inflight_bytes"] = "4096";
    expect_failure(small_inflight, "conn",
                   "max_inflight_bytes below one max frame must fail");
    auto just_below_inflight = valid_config();
    just_below_inflight["max_inflight_bytes"] = "1048575";
    expect_failure(just_below_inflight, "conn",
                   "max_inflight_bytes just below one max frame must fail");
    auto min_inflight = valid_config();
    min_inflight["max_inflight_bytes"] = "1048576";
    probe::writer::UdsClientConfig min_parsed;
    std::string min_error;
    test::require(probe::writer::parse_client_config(min_inflight, "conn", min_parsed,
                                                     min_error),
                  "max_inflight_bytes == one max frame must parse: " + min_error);
    test::require_eq(min_parsed.max_inflight_bytes, std::size_t{1048576},
                     "minimum inflight bytes");

    auto bad_backoff = valid_config();
    bad_backoff["reconnect_initial_ms"] = "100";
    bad_backoff["reconnect_max_ms"] = "50";
    expect_failure(bad_backoff, "conn", "max < initial backoff must fail");

    auto relative_state = valid_config();
    relative_state["state_file"] = "state.json";
    expect_failure(relative_state, "conn", "relative state file must fail");

    auto negative = valid_config();
    negative["queue_capacity"] = "-1";
    expect_failure(negative, "conn", "negative queue capacity must fail");

    auto empty_state = valid_config();
    empty_state["state_file"] = "";
    probe::writer::UdsClientConfig parsed;
    std::string error_message;
    test::require(
        probe::writer::parse_client_config(empty_state, "conn", parsed, error_message),
        "empty state file disables recovery and must parse");
    test::require(parsed.state_file.empty(), "empty state file must stay empty");
}

TEST_CASE(config_cache_defaults) {
    probe::writer::UdsClientConfig config;
    std::string error;
    test::require(probe::writer::parse_client_config(valid_config(), "conn", config, error),
                  "default config must parse: " + error);
    test::require_eq(config.cache_enabled, true, "cache_enabled default");
    test::require_eq(config.cache_root,
                     std::string("/xbits/data/cache/kafka-logs-push"),
                     "cache_root default");
    test::require_eq(config.cache_key_file, std::string("/xbits/etc/probe/cache-key"),
                     "cache_key_file default");
    test::require_eq(config.cache_max_bytes, std::size_t{64U * 1024U * 1024U},
                     "cache_max_bytes default");
    test::require_eq(config.cache_segment_bytes, std::size_t{1024U * 1024U},
                     "cache_segment_bytes default");
    test::require_eq(config.cache_segment_events, std::size_t{4096},
                     "cache_segment_events default");
    test::require_eq(config.cache_min_free_bytes, std::size_t{64U * 1024U * 1024U},
                     "cache_min_free_bytes default");
    test::require_eq(config.state_max_age_ms, 3000, "state_max_age_ms default");
    test::require_eq(config.cache_state_check_ms, 500, "cache_state_check_ms default");
    test::require(config.cache_kek.empty(),
                  "the test KEK seam must never be set from the filter config");
}

TEST_CASE(config_cache_overrides_and_validation) {
    auto values = valid_config();
    values["cache_enabled"] = "false";
    values["cache_root"] = "/tmp/probe-cache/";
    values["cache_key_file"] = "/tmp/probe-cache-key";
    values["cache_max_bytes"] = "1048576";
    values["cache_segment_bytes"] = "65536";
    values["cache_segment_events"] = "16";
    values["cache_min_free_bytes"] = "0";
    values["state_max_age_ms"] = "50";
    values["cache_state_check_ms"] = "10";

    probe::writer::UdsClientConfig config;
    std::string error;
    test::require(probe::writer::parse_client_config(values, "conn", config, error),
                  "cache overrides must parse: " + error);
    test::require_eq(config.cache_enabled, false, "cache_enabled override");
    test::require_eq(config.cache_root, std::string("/tmp/probe-cache"),
                     "trailing slash must be stripped from cache_root");
    test::require_eq(config.cache_key_file, std::string("/tmp/probe-cache-key"),
                     "cache_key_file override");
    test::require_eq(config.cache_max_bytes, std::size_t{1048576},
                     "cache_max_bytes override");
    test::require_eq(config.cache_segment_bytes, std::size_t{65536},
                     "cache_segment_bytes override");
    test::require_eq(config.cache_segment_events, std::size_t{16},
                     "cache_segment_events override");
    test::require_eq(config.cache_min_free_bytes, std::size_t{0},
                     "cache_min_free_bytes override");
    test::require_eq(config.state_max_age_ms, 50, "state_max_age_ms override");
    test::require_eq(config.cache_state_check_ms, 10, "cache_state_check_ms override");

    auto expect_failure = [](std::map<std::string, std::string> bad,
                             const std::string& what) {
        probe::writer::UdsClientConfig parsed;
        std::string message;
        test::require(!probe::writer::parse_client_config(bad, "conn", parsed, message),
                      what);
        test::require(!message.empty(), what + " (missing error text)");
    };

    auto bad_bool = valid_config();
    bad_bool["cache_enabled"] = "maybe";
    expect_failure(bad_bool, "invalid cache_enabled must fail");

    auto relative_root = valid_config();
    relative_root["cache_root"] = "cache";
    expect_failure(relative_root, "relative cache_root must fail");

    auto root_slash = valid_config();
    root_slash["cache_root"] = "/";
    expect_failure(root_slash, "cache_root=/ must fail instead of becoming empty");

    auto relative_key = valid_config();
    relative_key["cache_key_file"] = "cache-key";
    expect_failure(relative_key, "relative cache_key_file must fail");

    auto tiny_segment = valid_config();
    tiny_segment["cache_segment_bytes"] = "1024";
    expect_failure(tiny_segment, "cache_segment_bytes below 4096 must fail");

    auto segment_over_budget = valid_config();
    segment_over_budget["cache_max_bytes"] = "1048576";
    segment_over_budget["cache_segment_bytes"] = "2097152";
    expect_failure(segment_over_budget, "cache_segment_bytes > cache_max_bytes must fail");

    auto zero_segment_events = valid_config();
    zero_segment_events["cache_segment_events"] = "0";
    expect_failure(zero_segment_events, "zero cache_segment_events must fail");

    auto zero_state_age = valid_config();
    zero_state_age["state_max_age_ms"] = "0";
    expect_failure(zero_state_age, "zero state_max_age_ms must fail");

    auto fast_state_check = valid_config();
    fast_state_check["cache_state_check_ms"] = "9";
    expect_failure(fast_state_check, "cache_state_check_ms below 10 must fail");
}

TEST_CASE(queue_limits) {
    PayloadQueue queue(3, 10);
    test::require(queue.push("aa") == PayloadQueue::PushResult::kOk, "push aa");
    test::require(queue.push("bb") == PayloadQueue::PushResult::kOk, "push bb");
    test::require(queue.push("cc") == PayloadQueue::PushResult::kOk, "push cc");
    test::require_eq(queue.enqueued(), std::uint64_t{3}, "enqueued count");
    test::require_eq(queue.bytes(), std::size_t{6}, "queued bytes");

    test::require(queue.push("dd") == PayloadQueue::PushResult::kFull,
                  "count limit must drop the new record");
    test::require_eq(queue.dropped_count(), std::uint64_t{1}, "dropped count");
    test::require_eq(queue.dropped_bytes(), std::uint64_t{2}, "dropped bytes");
    test::require_eq(queue.count(), std::size_t{3}, "existing records must stay");

    std::string out;
    test::require(queue.pop(out) && out == "aa", "FIFO order 1");
    test::require(queue.pop(out) && out == "bb", "FIFO order 2");
    test::require(queue.pop(out) && out == "cc", "FIFO order 3");
    test::require(!queue.pop(out), "queue must be empty");
    test::require_eq(queue.bytes(), std::size_t{0}, "bytes after drain");
    test::require_eq(queue.high_water_count(), std::size_t{3}, "high water count");

    PayloadQueue bytes_queue(100, 5);
    test::require(bytes_queue.push("abc") == PayloadQueue::PushResult::kOk, "byte push 1");
    test::require(bytes_queue.push("def") == PayloadQueue::PushResult::kFull,
                  "byte limit must drop the new record");
    test::require(bytes_queue.push("de") == PayloadQueue::PushResult::kOk, "byte push 2");
    test::require(bytes_queue.push("x") == PayloadQueue::PushResult::kFull,
                  "byte limit must keep the existing records");
    test::require_eq(bytes_queue.dropped_count(), std::uint64_t{2}, "byte drops");
    test::require_eq(bytes_queue.dropped_bytes(), std::uint64_t{4}, "byte dropped bytes");
    test::require_eq(bytes_queue.high_water_bytes(), std::size_t{5}, "high water bytes");

    PayloadQueue tiny(10, 2);
    test::require(tiny.push("abc") == PayloadQueue::PushResult::kFull,
                  "single record larger than byte limit must be dropped");
    test::require_eq(tiny.dropped_bytes(), std::uint64_t{3}, "oversized record bytes");

    (void)tiny.push("ok");
    tiny.clear();
    test::require_eq(tiny.count(), std::size_t{0}, "clear count");
    test::require_eq(tiny.bytes(), std::size_t{0}, "clear bytes");
    test::require_eq(tiny.dropped_count(), std::uint64_t{1}, "clear keeps cumulative counters");
}

TEST_CASE(encode_roundtrip) {
    std::string frame;
    std::string error;
    test::require(probe::writer::encode_request_frame(7, "conn", "{\"ts\":1.5}", frame, error),
                  "encode failed: " + error);
    test::require_eq(test::read_be32(frame.data()),
                     static_cast<std::uint32_t>(frame.size() - 4), "length prefix");
    const std::string body = frame.substr(4);
    test::require_eq(static_cast<int>(static_cast<std::uint8_t>(body[0])), 1, "version");
    test::require_eq(static_cast<int>(static_cast<std::uint8_t>(body[1])), 1, "type");
    test::require_eq(test::read_be64(body.data() + 2), std::uint64_t{7}, "seq");
    test::require_eq(test::read_be16(body.data() + 10), std::uint16_t{4}, "stream length");
    test::require_eq(body.substr(12, 4), std::string("conn"), "stream");
    test::require_eq(test::read_be32(body.data() + 16), std::uint32_t{10}, "payload length");
    test::require_eq(body.substr(20), std::string("{\"ts\":1.5}"), "payload");

    frame.clear();
    error.clear();
    test::require(probe::writer::encode_request_frame(0xFFFFFFFFFFFFFFFFULL, "dns", "{}", frame,
                                                      error),
                  "max seq encode failed");
    test::require_eq(test::read_be64(frame.data() + 6), 0xFFFFFFFFFFFFFFFFULL, "max seq");
}

TEST_CASE(encode_boundaries) {
    const std::string stream = "conn";
    // The 1 MiB limit applies to the frame body (the connector's length field,
    // which excludes the 4-byte prefix), matching src/connector frames.cpp.
    const std::size_t max_payload =
        probe::writer::kMaxRequestFrameBytes - 16U - stream.size();
    std::string payload(max_payload, 'a');
    std::string frame;
    std::string error;
    test::require(probe::writer::encode_request_frame(1, stream, payload, frame, error),
                  "exact 1 MiB body must encode: " + error);
    test::require_eq(frame.size(), probe::writer::kMaxRequestFrameBytes + 4U,
                     "exact 1 MiB body frame size");
    test::require_eq(test::read_be32(frame.data()),
                     static_cast<std::uint32_t>(probe::writer::kMaxRequestFrameBytes),
                     "exact 1 MiB body prefix");

    payload.push_back('a');
    frame.clear();
    error.clear();
    test::require(!probe::writer::encode_request_frame(1, stream, payload, frame, error),
                  "1 MiB + 1 frame must fail");
    test::require(error.find("1 MiB") != std::string::npos, "oversize error text: " + error);

    const std::string long_stream(255, 'a');
    frame.clear();
    error.clear();
    test::require(probe::writer::encode_request_frame(1, long_stream, "{}", frame, error),
                  "255-byte stream must encode");
    frame.clear();
    error.clear();
    test::require(!probe::writer::encode_request_frame(1, std::string(256, 'a'), "{}", frame,
                                                       error),
                  "256-byte stream must fail");

    frame.clear();
    error.clear();
    test::require(!probe::writer::encode_request_frame(1, "conn", "", frame, error),
                  "empty payload must fail");
    frame.clear();
    error.clear();
    test::require(!probe::writer::encode_request_frame(1, "bad stream", "{}", frame, error),
                  "invalid stream characters must fail");
    frame.clear();
    error.clear();
    test::require(!probe::writer::encode_request_frame(1, "", "{}", frame, error),
                  "empty stream must fail");
}

TEST_CASE(response_parse_basic) {
    const std::string frame = test::make_response(test::kTypeAck, 42, 99, test::kOk, "hello");
    ResponseParser parser;
    parser.append(std::string_view(frame.data(), 4));
    ResponseFrame response;
    std::string error;
    test::require(parser.next(response, error) == ResponseParser::Status::kNeedMore,
                  "length prefix alone must need more");

    parser.append(std::string_view(frame.data() + 4, 11));
    test::require(parser.next(response, error) == ResponseParser::Status::kNeedMore,
                  "partial body must need more");

    parser.append(std::string_view(frame.data() + 15, frame.size() - 15));
    test::require(parser.next(response, error) == ResponseParser::Status::kFrame,
                  "complete frame must parse: " + error);
    test::require_eq(static_cast<int>(response.type), 2, "ack type");
    test::require_eq(response.seq, std::uint64_t{42}, "ack seq");
    test::require_eq(response.epoch, std::uint64_t{99}, "ack epoch");
    test::require_eq(static_cast<int>(response.code), 0, "ack code");
    test::require_eq(response.message, std::string("hello"), "ack message");
    test::require_eq(parser.buffered_bytes(), std::size_t{0}, "buffer consumed");
    test::require(parser.next(response, error) == ResponseParser::Status::kNeedMore,
                  "empty buffer needs more");
}

TEST_CASE(response_parse_8k_boundary) {
    // The 8 KiB limit applies to the response body (the length field), so a
    // 22-byte header plus 8170 message bytes is the largest accepted frame.
    const std::size_t message_len = probe::writer::kMaxResponseFrameBytes - 22U;
    std::string body;
    body.push_back(static_cast<char>(1));
    body.push_back(static_cast<char>(test::kTypeError));
    test::write_be64(body, 5);
    test::write_be64(body, 3);
    test::write_be16(body, test::kInternal);
    test::write_be16(body, static_cast<std::uint16_t>(message_len));
    body.append(message_len, 'm');
    test::require_eq(body.size(), probe::writer::kMaxResponseFrameBytes,
                     "8 KiB body size");
    std::string frame;
    test::write_be32(frame, static_cast<std::uint32_t>(body.size()));
    frame += body;

    ResponseParser parser;
    parser.append(frame);
    ResponseFrame response;
    std::string error;
    test::require(parser.next(response, error) == ResponseParser::Status::kFrame,
                  "exactly 8 KiB response must parse: " + error);
    test::require_eq(response.message.size(), message_len, "8 KiB message length");

    body.push_back('m');
    frame.clear();
    test::write_be32(frame, static_cast<std::uint32_t>(body.size()));
    frame += body;
    ResponseParser oversized;
    oversized.append(frame);
    test::require(oversized.next(response, error) == ResponseParser::Status::kError,
                  "8 KiB + 1 response must be rejected");
}

TEST_CASE(response_parse_violations) {
    auto expect_error = [](const std::string& frame, const std::string& what) {
        ResponseParser parser;
        parser.append(frame);
        ResponseFrame response;
        std::string error;
        test::require(parser.next(response, error) == ResponseParser::Status::kError, what);
        test::require(!error.empty(), what + " (missing error text)");
    };

    std::string frame;
    test::write_be32(frame, 21);
    frame.append(21, '\0');
    expect_error(frame, "length below header must fail");

    frame.clear();
    test::write_be32(frame, 8193);
    frame.append(8193, '\0');
    expect_error(frame, "length above 8 KiB must fail");

    auto with_version = [](std::uint8_t version) {
        std::string body;
        body.push_back(static_cast<char>(version));
        body.push_back(static_cast<char>(test::kTypeAck));
        test::write_be64(body, 1);
        test::write_be64(body, 1);
        test::write_be16(body, test::kOk);
        test::write_be16(body, 0);
        std::string out;
        test::write_be32(out, static_cast<std::uint32_t>(body.size()));
        out += body;
        return out;
    };
    expect_error(with_version(2), "unsupported version must fail");

    auto with_type = [](std::uint8_t type, std::uint16_t code) {
        std::string body;
        body.push_back(static_cast<char>(1));
        body.push_back(static_cast<char>(type));
        test::write_be64(body, 1);
        test::write_be64(body, 1);
        test::write_be16(body, code);
        test::write_be16(body, 0);
        std::string out;
        test::write_be32(out, static_cast<std::uint32_t>(body.size()));
        out += body;
        return out;
    };
    expect_error(with_type(0x09, test::kOk), "unknown response type must fail");
    expect_error(with_type(test::kTypeAck, test::kBackpressure),
                 "ACK with non-OK code must fail");
    expect_error(with_type(test::kTypeError, test::kOk), "ERROR with OK code must fail");
    expect_error(with_type(test::kTypeError, 6), "unknown error code must fail");

    std::string mismatch;
    std::string body;
    body.push_back(static_cast<char>(1));
    body.push_back(static_cast<char>(test::kTypeAck));
    test::write_be64(body, 1);
    test::write_be64(body, 1);
    test::write_be16(body, test::kOk);
    test::write_be16(body, 0);
    body.push_back('x');
    test::write_be32(mismatch, static_cast<std::uint32_t>(body.size()));
    mismatch += body;
    expect_error(mismatch, "message length mismatch must fail");

    const std::string good = test::make_response(test::kTypeAck, 1, 1, test::kOk);
    ResponseParser truncated;
    truncated.append(std::string_view(good.data(), good.size() - 1));
    ResponseFrame response;
    std::string error;
    test::require(truncated.next(response, error) == ResponseParser::Status::kNeedMore,
                  "truncated frame must need more");
    truncated.append(std::string_view(good.data() + good.size() - 1, 1));
    test::require(truncated.next(response, error) == ResponseParser::Status::kFrame,
                  "completed frame must parse");
}

TEST_CASE(response_parse_multiple_frames) {
    const std::string first = test::make_response(test::kTypeAck, 1, 7, test::kOk);
    const std::string second =
        test::make_response(test::kTypeError, 2, 7, test::kBackpressure, "retry");
    ResponseParser parser;
    parser.append(first + second);
    ResponseFrame response;
    std::string error;
    test::require(parser.next(response, error) == ResponseParser::Status::kFrame, "first frame");
    test::require_eq(response.seq, std::uint64_t{1}, "first seq");
    test::require(parser.next(response, error) == ResponseParser::Status::kFrame, "second frame");
    test::require_eq(static_cast<int>(response.code), 2, "second code");
    test::require_eq(response.message, std::string("retry"), "second message");
    test::require(parser.next(response, error) == ResponseParser::Status::kNeedMore,
                  "no third frame");
}

TEST_CASE(error_code_names) {
    test::require_eq(std::string(probe::writer::error_code_name(ErrorCode::kOk)), "OK",
                     "OK name");
    test::require_eq(
        std::string(probe::writer::error_code_name(ErrorCode::kKafkaUnavailable)),
        "KAFKA_UNAVAILABLE", "C name");
    test::require_eq(
        std::string(probe::writer::error_code_name(ErrorCode::kBackpressure)), "BACKPRESSURE",
        "BP name");
    test::require_eq(
        std::string(probe::writer::error_code_name(ErrorCode::kConnectorStopping)),
        "CONNECTOR_STOPPING", "stopping name");
}

}  // namespace
