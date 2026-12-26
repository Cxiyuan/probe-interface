#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>

#include "test_support.h"
#include "writer/UdsClient.h"

namespace {

using probe::writer::ClientStats;
using probe::writer::UdsClient;
using probe::writer::UdsClientConfig;

std::string payload(int value) {
    return "{\"n\":" + std::to_string(value) + "}";
}

// Lists the segment files (seg-*.open / seg-*.seg) of a cache stream dir.
std::vector<std::string> cache_segments(const std::string& directory,
                                        bool open_only = false) {
    std::vector<std::string> names;
    std::error_code error;
    std::filesystem::directory_iterator it(directory, error);
    if (error) {
        return names;
    }
    const std::filesystem::directory_iterator end;
    while (it != end) {
        const std::string name = it->path().filename().string();
        if (name.rfind("seg-", 0) == 0) {
            const bool is_open =
                name.size() >= 5 &&
                name.compare(name.size() - 5, 5, ".open") == 0;
            if (!open_only || is_open) {
                names.push_back(name);
            }
        }
        it.increment(error);
        if (error) {
            break;
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

class DeliveryLog {
public:
    void add(const std::string& payload) {
        std::lock_guard<std::mutex> lock(mu_);
        payloads_.push_back(payload);
    }

    std::vector<std::string> snapshot() const {
        std::lock_guard<std::mutex> lock(mu_);
        return payloads_;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::string> payloads_;
};

void write_state_file(const std::string& path, const std::string& state) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    test::require(out.good(), "cannot create state file " + path);
    out << "{\"state\":\"" << state << "\",\"epoch\":1}\n";
    out.close();
    test::require(out.good(), "cannot write state file " + path);
}

class Harness {
public:
    explicit Harness(std::string socket_path) : socket_path_(std::move(socket_path)) {
        config_.socket_path = socket_path_;
        config_.stream = "conn";
        config_.queue_capacity = 64;
        config_.queue_bytes = 64U * 1024U;
        config_.max_inflight_frames = 8;
        config_.max_inflight_bytes = 64U * 1024U;
        config_.reconnect_initial_ms = 10;
        config_.reconnect_max_ms = 50;
        config_.connect_timeout_ms = 200;
        config_.write_stall_timeout_ms = 200;
        config_.state_poll_ms = 20;
        config_.flush_timeout_ms = 300;
        config_.audit_interval_ms = 0;
        // SPK-04: keep the memory-only behavior (the pre-cache contract) for
        // the existing tests; cache scenarios call enable_cache() explicitly.
        config_.cache_enabled = false;
    }

    ~Harness() {
        if (client_) {
            client_->finish();
        }
    }

    Harness(const Harness&) = delete;
    Harness& operator=(const Harness&) = delete;

    // Enables the SPK-04 disk cache under a per-test directory with an
    // injected 32-byte KEK. Must be called before start().
    static constexpr const char* kTestKek =
        "0123456789abcdef0123456789abcdef";

    void enable_cache(const std::string& root, const std::string& kek = kTestKek) {
        config_.cache_enabled = true;
        config_.cache_root = root;
        config_.cache_key_file = root + "/does-not-exist.key";
        config_.cache_kek = kek;
        config_.cache_max_bytes = 4U * 1024U * 1024U;
        config_.cache_segment_bytes = 64U * 1024U;
        config_.cache_segment_events = 1000;
        config_.cache_min_free_bytes = 0;
        config_.cache_state_check_ms = 20;
        config_.state_max_age_ms = 3000;
    }

    std::string cache_stream_dir() const {
        return config_.cache_root + "/zeek/" + config_.stream;
    }

    void start() {
        std::string error;
        client_ = std::make_unique<UdsClient>(config_, audit_.sink());
        test::require(client_->start(error), "client start failed: " + error);
    }

    ClientStats stats() const { return client_->stats(); }
    bool enqueue(const std::string& body) { return client_->enqueue(body); }
    void finish() { client_->finish(); }
    bool audit_contains(const std::string& needle) const { return audit_.contains(needle); }
    std::string audit_text() const { return audit_.joined(); }

    UdsClientConfig config_;
    test::AuditCapture audit_;
    std::unique_ptr<UdsClient> client_;

private:
    std::string socket_path_;
};

TEST_CASE(client_delivers_and_reconnects_with_seq_reset) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1, p2, p3](int fd, std::size_t index) {
        if (index == 0) {
            const test::Request first = test::read_request(fd);
            test::require_eq(first.seq, std::uint64_t{1}, "conn1 first seq");
            test::require_eq(first.stream, std::string("conn"), "conn1 first stream");
            test::require_eq(first.payload, p1, "conn1 first payload");
            // ACK p1 before the test enqueues p2; the test waits for this ACK
            // before producing the second record.
            test::send_ack(fd, 1, 77);
            const test::Request second = test::read_request(fd);
            test::require_eq(second.seq, std::uint64_t{2}, "conn1 second seq");
            test::require_eq(second.payload, p2, "conn1 second payload");
            test::send_ack(fd, 2, 77);
            test::sleep_ms(200);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "conn2 seq must reset");
            test::require_eq(request.payload, p3, "conn2 payload");
            test::send_ack(fd, 1, 77);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection " + std::to_string(index));
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000, "ack p1");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::wait_for([&] { return harness.stats().acked_frames >= 2; }, 3000, "ack p2");
    test::wait_for([&] { return harness.stats().connects >= 2; }, 3000, "reconnect");
    test::require(harness.enqueue(p3), "enqueue p3");
    test::wait_for([&] { return harness.stats().acked_frames >= 3; }, 3000, "ack p3");

    const ClientStats stats = harness.stats();
    test::require_eq(stats.kafka_unavailable, false, "must stay out of C");
    test::require_eq(stats.protocol_errors, std::uint64_t{0}, "no protocol errors");
    test::require_eq(stats.sent_frames, std::uint64_t{3}, "each payload sent once");
    test::require_eq(stats.connects, std::uint64_t{2}, "two connections");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("event=connect"), "connect audit missing");
    test::require(harness.audit_contains("event=final"), "final audit missing");
}

TEST_CASE(client_backpressure_retries_same_seq) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1, p2](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request first = test::read_request(fd);
        test::require_eq(first.seq, std::uint64_t{1}, "initial seq");
        test::require_eq(first.payload, p1, "initial payload");
        test::send_error(fd, 1, 5, test::kBackpressure, "retry later");
        const test::Request retry = test::read_request(fd);
        test::require_eq(retry.seq, std::uint64_t{1}, "backpressure retry must reuse seq");
        test::require_eq(retry.payload, p1, "backpressure retry must reuse payload");
        test::send_ack(fd, 1, 5);
        const test::Request second = test::read_request(fd);
        test::require_eq(second.seq, std::uint64_t{2}, "seq after retry");
        test::require_eq(second.payload, p2, "payload after retry");
        test::send_ack(fd, 2, 5);
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().backpressure_retries >= 1; }, 3000,
                   "backpressure retry");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::wait_for([&] { return harness.stats().acked_frames >= 2; }, 3000, "acks after retry");

    const ClientStats stats = harness.stats();
    test::require_eq(stats.protocol_errors, std::uint64_t{0}, "same-seq retry is not a violation");
    test::require(stats.sent_frames >= 3, "initial frame, retry and second frame");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("event=backpressure"), "backpressure audit missing");
}

TEST_CASE(client_backpressure_with_later_frames_reconnects) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1, p2, p3](int fd, std::size_t index) {
        if (index == 0) {
            test::require_eq(test::read_request(fd).seq, std::uint64_t{1}, "conn1 seq 1");
            test::require_eq(test::read_request(fd).seq, std::uint64_t{2}, "conn1 seq 2");
            test::require_eq(test::read_request(fd).seq, std::uint64_t{3}, "conn1 seq 3");
            test::send_error(fd, 1, 5, test::kBackpressure, "retry later");
            test::sleep_ms(50);
            return;
        }
        if (index == 1) {
            const test::Request a = test::read_request(fd);
            const test::Request b = test::read_request(fd);
            const test::Request c = test::read_request(fd);
            test::require_eq(a.seq, std::uint64_t{1}, "conn2 seq resets");
            test::require_eq(b.seq, std::uint64_t{2}, "conn2 seq 2");
            test::require_eq(c.seq, std::uint64_t{3}, "conn2 seq 3");
            test::require_eq(a.payload, p1, "conn2 payload 1");
            test::require_eq(b.payload, p2, "conn2 payload 2");
            test::require_eq(c.payload, p3, "conn2 payload 3");
            test::send_ack(fd, 1, 6);
            test::send_ack(fd, 2, 6);
            test::send_ack(fd, 3, 6);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::require(harness.enqueue(p3), "enqueue p3");
    test::wait_for([&] { return harness.stats().acked_frames >= 3; }, 4000, "requeued acks");
    test::require(harness.stats().connects >= 2, "connection must be replaced");

    const ClientStats stats = harness.stats();
    test::require_eq(stats.protocol_errors, std::uint64_t{0},
                     "writer must close instead of sending a non-monotonic seq");
    test::require_eq(stats.kafka_unavailable, false, "must not enter C");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("backpressure_inflight"),
                  "backpressure reconnect audit missing");
}

TEST_CASE(client_epoch_mismatch_reconnects) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1, p2](int fd, std::size_t index) {
        if (index == 0) {
            const test::Request first = test::read_request(fd);
            test::require_eq(first.payload, p1, "conn1 payload 1");
            test::send_ack(fd, 1, 10);
            const test::Request second = test::read_request(fd);
            test::require_eq(second.payload, p2, "conn1 payload 2");
            test::send_ack(fd, 2, 11);
            test::sleep_ms(50);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "requeued seq resets");
            test::require_eq(request.payload, p2, "only the unacked payload is requeued");
            test::send_ack(fd, 1, 12);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000, "ack p1");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::wait_for([&] { return harness.stats().protocol_errors >= 1; }, 3000,
                   "epoch mismatch detection");
    test::wait_for([&] { return harness.stats().acked_frames >= 2; }, 4000,
                   "ack after epoch reconnect");

    test::require(harness.stats().connects >= 2, "epoch mismatch must reconnect");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("epoch_mismatch"), "epoch audit missing");
}

TEST_CASE(client_kafka_unavailable_drops_and_recovers_via_state_file) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string state_path = dir.path() + "/connector-state.json";

    test::FakeServer server(path, [p1, p3](int fd, std::size_t index) {
        if (index == 0) {
            const test::Request first = test::read_request(fd);
            test::require_eq(first.seq, std::uint64_t{1}, "pre-C seq");
            test::require_eq(first.payload, p1, "pre-C payload");
            test::send_error(fd, 1, 3, test::kKafkaUnavailable, "kafka unavailable");
            test::sleep_ms(50);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "post-recovery seq resets");
            test::require_eq(request.payload, p3,
                             "records enqueued in C must be dropped, not cached");
            test::send_ack(fd, 1, 4);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.config_.state_file = state_path;
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().kafka_unavailable; }, 3000, "C state");
    test::require(!harness.enqueue(p2), "C must drop new records");
    test::wait_for([&] { return harness.stats().dropped_c_state >= 1; }, 1000,
                   "C drop counter");
    // p1 was in flight when C arrived, so the entry itself counted a drop:
    // the first drop of a *new* record must still be audited.
    test::wait_for([&] { return harness.audit_contains("event=c_state_drop_new"); }, 2000,
                   "C drop audit after entering C with a discarded frame");
    test::sleep_ms(100);
    test::require_eq(harness.stats().connects, std::uint64_t{1},
                     "writer must not reconnect while in C");

    write_state_file(state_path, "A");
    test::wait_for(
        [&] {
            const ClientStats stats = harness.stats();
            return !stats.kafka_unavailable && stats.recovery_events >= 1;
        },
        3000, "recovery from C");
    test::wait_for([&] { return harness.stats().connects >= 2; }, 3000,
                   "reconnect after recovery");
    test::require(harness.enqueue(p3), "enqueue p3 after recovery");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                   "ack after recovery");

    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("event=kafka_unavailable"), "C audit missing");
    test::require(harness.audit_contains("event=kafka_recovered"), "recovery audit missing");
}

TEST_CASE(client_stays_in_c_without_state_file) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        test::require_eq(test::read_request(fd).payload, p1, "pre-C payload");
        test::send_error(fd, 1, 3, test::kKafkaUnavailable, "kafka unavailable");
        test::sleep_ms(50);
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().kafka_unavailable; }, 3000, "C state");
    // No state file configured: the writer has no way back to A without a
    // restart and must keep dropping (no cache).
    test::sleep_ms(150);
    test::require(!harness.enqueue(payload(2)), "C must drop new records");
    test::require_eq(harness.stats().connects, std::uint64_t{1}, "no reconnect in C");
    test::require_eq(harness.stats().kafka_unavailable_events, std::uint64_t{1},
                     "one C transition");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
}

TEST_CASE(client_connector_stopping_is_connector_unavailable) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        if (index == 0) {
            test::require_eq(test::read_request(fd).payload, p1, "pre-stop payload");
            test::send_error(fd, 1, 2, test::kConnectorStopping, "stopping");
            test::sleep_ms(50);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "unacked payload must be requeued");
            test::require_eq(request.payload, p1, "requeued payload");
            test::send_ack(fd, 1, 3);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 4000,
                   "ack after connector restart");
    const ClientStats stats = harness.stats();
    test::require(stats.connector_stopping_events >= 1, "stopping event not counted");
    test::require_eq(stats.kafka_unavailable, false,
                     "CONNECTOR_STOPPING must not be classified as Kafka C");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("connector_stopping"), "stopping audit missing");
}

TEST_CASE(client_partial_response_counts_half_frame) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string full_ack = test::make_response(test::kTypeAck, 1, 9, test::kOk, "ok");

    test::FakeServer server(path, [p1, full_ack](int fd, std::size_t index) {
        if (index == 0) {
            test::require_eq(test::read_request(fd).payload, p1, "pre-close payload");
            test::send_all(fd, full_ack.substr(0, 3));
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "requeued after half frame");
            test::require_eq(request.payload, p1, "requeued payload");
            test::send_ack(fd, 1, 9);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 4000,
                   "ack after half-frame reconnect");
    test::require(harness.stats().half_frames >= 1, "half frame not counted");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
}

TEST_CASE(client_invalid_response_length_disconnects) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        if (index == 0) {
            test::require_eq(test::read_request(fd).payload, p1, "pre-close payload");
            std::string bogus;
            test::write_be32(bogus, 5);
            test::send_all(fd, bogus);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "requeued after bad length");
            test::require_eq(request.payload, p1, "requeued payload");
            test::send_ack(fd, 1, 9);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().protocol_errors >= 1; }, 3000,
                   "protocol error detection");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 4000,
                   "ack after invalid response");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("response_protocol_error"),
                  "protocol error audit missing");
}

TEST_CASE(client_queue_drop_new_does_not_block_enqueue) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    test::FakeServer server(path, [](int, std::size_t) { test::sleep_ms(400); });
    server.start();

    Harness harness(path);
    harness.config_.queue_capacity = 8;
    harness.config_.queue_bytes = 64U * 1024U;
    harness.config_.max_inflight_frames = 1;
    harness.config_.max_inflight_bytes = 64U * 1024U;
    harness.config_.flush_timeout_ms = 100;
    harness.start();

    const std::string body = payload(1) + std::string(180, 'x');
    const auto started = std::chrono::steady_clock::now();
    for (int i = 0; i < 500; ++i) {
        (void)harness.enqueue(body);
    }
    const auto elapsed = std::chrono::steady_clock::now() - started;
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    test::require(elapsed_ms < 2000, "enqueue must never block on the connector");
    test::require(harness.stats().dropped_queue_full >= 400,
                  "expected drop-new when the sender is stalled");
    test::wait_for([&] { return harness.audit_contains("event=queue_drop_new"); }, 2000,
                   "queue drop audit");

    harness.finish();
    test::require(harness.stats().dropped_finish >= 1,
                  "queued records must be counted as dropped at shutdown");
    test::require(harness.audit_contains("event=final"), "final audit missing");
}

TEST_CASE(client_finish_drains_acked_records) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    test::FakeServer server(path, [](int fd, std::size_t) {
        for (std::uint64_t seq = 1; seq <= 5; ++seq) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, seq, "finish drain seq");
            test::require_eq(request.payload, payload(static_cast<int>(seq)),
                             "finish drain payload");
            test::send_ack(fd, seq, 1);
        }
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.config_.flush_timeout_ms = 2000;
    harness.start();
    for (int i = 1; i <= 5; ++i) {
        test::require(harness.enqueue(payload(i)), "enqueue for drain");
    }
    harness.finish();

    const ClientStats stats = harness.stats();
    test::require_eq(stats.acked_frames, std::uint64_t{5}, "all records acked before exit");
    test::require_eq(stats.dropped_finish, std::uint64_t{0}, "no drops during a clean drain");
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("event=final"), "final audit missing");
}

TEST_CASE(client_finish_without_connector_drops_and_audits) {
    test::TempDir dir;
    const std::string path = dir.path() + "/missing.sock";

    Harness harness(path);
    harness.config_.flush_timeout_ms = 100;
    harness.start();
    for (int i = 1; i <= 3; ++i) {
        test::require(harness.enqueue(payload(i)), "enqueue without connector");
    }
    harness.finish();

    const ClientStats stats = harness.stats();
    test::require_eq(stats.dropped_finish, std::uint64_t{3},
                     "shutdown must count in-memory records as dropped");
    test::require_eq(stats.kafka_unavailable, false, "missing connector is B, not C");
    test::require(harness.audit_contains("event=final"), "final audit missing");
}

TEST_CASE(client_rejects_empty_payload) {
    test::TempDir dir;
    const std::string path = dir.path() + "/missing.sock";
    Harness harness(path);
    harness.start();
    test::require(!harness.enqueue(""), "empty payload must be dropped");
    harness.finish();
    test::require_eq(harness.stats().dropped_invalid, std::uint64_t{1},
                     "empty payload counter");
    test::require(harness.audit_contains("empty_payload"), "empty payload audit missing");
}

// At-least-once: the connector published the record but the ACK was lost, so
// the writer resends the same payload on a new connection (seq resets to 1).
// The connector generates a new event_id for the second delivery; no writer
// record ID exists, so probe_id:event_id cannot dedupe this. Tests must assert
// delivery, not uniqueness.
TEST_CASE(client_ack_loss_redelivers_same_payload) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    std::mutex deliveries_mu;
    std::vector<std::string> deliveries;

    test::FakeServer server(path, [&](int fd, std::size_t index) {
        if (index == 0) {
            const test::Request first = test::read_request(fd);
            test::require_eq(first.seq, std::uint64_t{1}, "first delivery seq");
            {
                std::lock_guard<std::mutex> lock(deliveries_mu);
                deliveries.push_back(first.payload);
            }
            // Close without ACK: the writer must treat the frame as unacked.
            return;
        }
        if (index == 1) {
            const test::Request second = test::read_request(fd);
            test::require_eq(second.seq, std::uint64_t{1}, "redelivery seq resets");
            {
                std::lock_guard<std::mutex> lock(deliveries_mu);
                deliveries.push_back(second.payload);
            }
            test::send_ack(fd, 1, 5);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 4000,
                   "ack after ack-loss redelivery");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.stats().requeued_frames >= 1, "requeue must be counted");
    test::require(harness.audit_contains("event=disconnect"), "disconnect audit missing");

    std::lock_guard<std::mutex> lock(deliveries_mu);
    test::require_eq(deliveries.size(), std::size_t{2},
                     "ack loss must redeliver the payload once");
    test::require_eq(deliveries[0], p1, "first delivery payload");
    test::require_eq(deliveries[1], p1, "redelivered payload must be identical");
}

TEST_CASE(client_oversize_payload_is_dropped_not_requeued) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request first = test::read_request(fd);
        test::require_eq(first.seq, std::uint64_t{1}, "first small payload seq");
        test::require_eq(first.payload, payload(1), "first small payload");
        test::send_ack(fd, 1, 2);
        // The oversize record must be dropped before it consumes a seq.
        const test::Request second = test::read_request(fd);
        test::require_eq(second.seq, std::uint64_t{2}, "second small payload seq");
        test::require_eq(second.payload, payload(2), "second small payload");
        test::send_ack(fd, 2, 2);
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.config_.max_inflight_bytes = 16;
    harness.start();
    test::require(harness.enqueue(payload(1)), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000, "ack p1");
    test::require(harness.enqueue(std::string(64, 'x')), "enqueue oversize record");
    test::require(harness.enqueue(payload(2)), "enqueue p2");
    test::wait_for([&] { return harness.stats().acked_frames >= 2; }, 3000,
                   "ack after the oversize record was dropped");

    const ClientStats stats = harness.stats();
    test::require_eq(stats.dropped_oversize, std::uint64_t{1},
                     "oversize record must be dropped and counted");
    test::require_eq(stats.sent_frames, std::uint64_t{2}, "only small frames are sent");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("frame_too_large"), "oversize audit missing");
}

TEST_CASE(client_request_partial_write_counts_half_frame) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string big = payload(7) + std::string(900U * 1024U, 'x');

    test::FakeServer server(path, [&big](int fd, std::size_t index) {
        if (index == 0) {
            // Do not read: the writer fills the socket buffer (900 KiB does
            // not fit), then this close makes the pending send fail with a
            // partially written request frame.
            test::sleep_ms(500);
            return;
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            test::require_eq(request.seq, std::uint64_t{1}, "resend seq after half frame");
            test::require_eq(request.payload.size(), big.size(), "resend payload size");
            test::require_eq(request.payload, big, "resend payload content");
            test::send_ack(fd, 1, 3);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.config_.queue_bytes = 2U * 1024U * 1024U;
    harness.config_.max_inflight_bytes = 2U * 1024U * 1024U;
    // Longer than the server's 500 ms pause: the failure must come from the
    // peer closing with a partly written frame, not from a send timeout that
    // could reconnect while the single-threaded FakeServer is still busy.
    harness.config_.write_stall_timeout_ms = 1500;
    harness.config_.flush_timeout_ms = 1000;
    harness.start();
    test::require(harness.enqueue(big), "enqueue big record");
    test::wait_for([&] { return harness.stats().half_frames >= 1; }, 5000,
                   "request partial write counted");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 8000,
                   "ack after half frame resend");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("half_frame"), "half frame audit missing");
    test::require(harness.audit_contains("request bytes="),
                  "request half frame audit must carry the partial byte count");
}

TEST_CASE(client_enqueue_not_blocked_by_state_stat) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";

    test::FakeServer server(path, [](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        test::send_error(fd, 0, 1, test::kKafkaUnavailable, "down");
        test::sleep_ms(200);
    });
    server.start();

    std::mutex hook_mu;
    std::condition_variable hook_cv;
    bool hook_entered = false;
    bool hook_release = false;

    Harness harness(path);
    harness.config_.state_file = path + ".state";
    harness.config_.state_poll_ms = 20;
    harness.config_.state_stat_hook =
        [&](const std::string&, std::int64_t& mtime_ns) {
            std::unique_lock<std::mutex> lock(hook_mu);
            hook_entered = true;
            hook_cv.notify_all();
            // Bounded on purpose: an unbounded wait here turns a regression
            // into a hung test process instead of a reported failure.
            hook_cv.wait_for(lock, std::chrono::seconds(10),
                             [&] { return hook_release; });
            mtime_ns = 1;
            return true;
        };
    harness.start();
    test::wait_for([&] { return harness.stats().kafka_unavailable; }, 3000,
                   "enter C after KAFKA_UNAVAILABLE");
    {
        std::unique_lock<std::mutex> lock(hook_mu);
        test::require(hook_cv.wait_for(lock, std::chrono::seconds(2),
                                       [&] { return hook_entered; }),
                      "state file stat hook was not called");
    }

    const auto started = std::chrono::steady_clock::now();
    const bool accepted = harness.enqueue(payload(9));
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - started)
                             .count();
    test::require(!accepted, "C state must drop new records");
    test::require(elapsed < 300,
                  "enqueue must not wait for a blocked state-file stat");

    {
        std::lock_guard<std::mutex> lock(hook_mu);
        hook_release = true;
    }
    hook_cv.notify_all();
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.audit_contains("kafka_unavailable"),
                  "KAFKA_UNAVAILABLE audit missing");
}

TEST_CASE(client_healthy_connection_does_not_write_the_cache) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request request = test::read_request(fd);
        test::require_eq(request.payload, p1, "healthy payload");
        test::send_ack(fd, request.seq, 1);
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.start();
    test::require(harness.stats().cache_available, "cache must be available");
    test::wait_for([&] { return harness.audit_contains("event=CACHE_OPENED"); }, 3000,
                   "cache open audit in A");
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                   "healthy ack");
    test::sleep_ms(100);
    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{0},
                     "A must never append to the cache");
    test::require_eq(harness.stats().classified_b_events, std::uint64_t{0},
                     "A must not be classified as B");
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "A must not create cache segments");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(harness.stats().cache_appended_events == 0,
                  "shutdown in A must not flush to the cache");
}

TEST_CASE(client_b_connect_failure_caches_and_drains_in_order) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    const std::string p4 = payload(4);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.reconnect_initial_ms = 20;
    harness.config_.reconnect_max_ms = 40;
    harness.start();

    test::require(harness.enqueue(p1), "enqueue p1");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::require(harness.enqueue(p3), "enqueue p3");
    // No listener yet: every connect fails, so B must move the frames to disk.
    test::wait_for(
        [&] {
            const ClientStats stats = harness.stats();
            return stats.cache_undelivered_events >= 3 && !stats.connected;
        },
        8000, "B frames committed to the cache");
    test::require(harness.stats().classified_b_events >= 1,
                  "CLASSIFIED_B was not counted");
    test::require(!cache_segments(harness.cache_stream_dir()).empty(),
                  "no cache segment file was created");
    // Audits are flushed when the sender loop regains control (after the
    // reconnect backoff), so wait instead of asserting immediately.
    test::wait_for([&] { return harness.audit_contains("event=CLASSIFIED_B"); },
                   3000, "CLASSIFIED_B audit missing");
    test::wait_for([&] { return harness.audit_contains("event=CACHE_STORED"); }, 3000,
                   "CACHE_STORED audit missing");
    const std::uint64_t appended_before_connect =
        harness.stats().cache_appended_events;

    DeliveryLog deliveries;
    test::FakeServer server(path, [&](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        for (int i = 0; i < 3; ++i) {
            const test::Request request = test::read_request(fd);
            deliveries.add(request.payload);
            test::send_ack(fd, request.seq, 7);
        }
        const test::Request last = test::read_request(fd);
        deliveries.add(last.payload);
        test::send_ack(fd, last.seq, 7);
        test::drain_connection(fd);
    });
    server.start();

    test::wait_for(
        [&] { return harness.audit_contains("event=CACHE_DRAIN_COMPLETE"); }, 8000,
        "cache drain completion");
    test::require(harness.stats().cache_drain_records >= 3,
                  "drained record counter");
    test::require(harness.stats().cache_appended_events == appended_before_connect,
                  "drained records must not be appended to the cache again");
    test::require(harness.audit_contains("event=CACHE_DRAIN_START"),
                  "CACHE_DRAIN_START audit missing");

    // New frames enqueued after the drain must still reach the connector.
    test::require(harness.enqueue(p4), "enqueue p4 after the drain");
    test::wait_for([&] { return harness.stats().acked_frames >= 4; }, 5000,
                   "ack after drain");
    harness.finish();
    test::require(!server.has_error(), server.error_text());

    const std::vector<std::string> seen = deliveries.snapshot();
    test::require_eq(seen.size(), std::size_t{4}, "delivered payload count");
    test::require_eq(seen[0], p1, "delivery order p1");
    test::require_eq(seen[1], p2, "delivery order p2");
    test::require_eq(seen[2], p3, "delivery order p3");
    test::require_eq(seen[3], p4, "delivery order p4");
    test::wait_for([&] { return cache_segments(harness.cache_stream_dir()).empty(); },
                   3000, "delivered segments removed");
}

TEST_CASE(client_disconnect_caches_unacked_and_restart_drains) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    DeliveryLog deliveries;
    test::FakeServer server(path, [&](int fd, std::size_t index) {
        if (index != 0) {
            // A reconnect from the first writer (slow CI) must neither error
            // nor consume the restart's drain: close it without reading.
            return;
        }
        const test::Request first = test::read_request(fd);
        test::require_eq(first.payload, p1, "first payload");
        test::send_ack(fd, first.seq, 1);
        const test::Request second = test::read_request(fd);
        test::require_eq(second.payload, p2, "second payload");
        // Close without ACK: the connector crashed, the writer is in B.
    });
    server.start();

    {
        Harness harness(path);
        harness.enable_cache(cache_root);
        // Keep the first writer in B for the whole test: the restart below
        // owns the drain.
        harness.config_.reconnect_initial_ms = 5000;
        harness.config_.reconnect_max_ms = 5000;
        harness.start();
        test::require(harness.enqueue(p1), "enqueue p1");
        test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                       "first ack");
        test::require(harness.enqueue(p2), "enqueue p2");
        test::require(harness.enqueue(p3), "enqueue p3");
        test::wait_for(
            [&] { return harness.stats().cache_undelivered_events >= 2; }, 8000,
            "unacked frames committed to the cache");
        test::wait_for(
            [&] { return harness.stats().classified_b_events >= 1; }, 3000,
            "B classification");
        test::require(harness.stats().cache_appended_events >= 2,
                      "the unacked frames were not cached");
        // The reconnect backoff is 5s, so buffered audits only reach the sink
        // at shutdown; finish() flushes them.
        harness.finish();
        test::require(harness.audit_contains("event=CLASSIFIED_B"),
                      "CLASSIFIED_B audit missing");
        test::require(harness.audit_contains("event=CACHE_STORED"),
                      "CACHE_STORED audit missing");
    }
    test::require(!server.has_error(), server.error_text());
    // Stop the first listener before the restart so a late reconnect attempt
    // from the first writer cannot race with the drain connection.
    server.stop();
    test::require(!cache_segments(cache_root + "/zeek/conn").empty(),
                  "committed cache must survive the writer restart");

    test::FakeServer restart_server(path, [&](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        for (int i = 0; i < 2; ++i) {
            const test::Request request = test::read_request(fd);
            deliveries.add(request.payload);
            test::send_ack(fd, request.seq, 2);
        }
        test::drain_connection(fd);
    });
    restart_server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.reconnect_initial_ms = 10;
    harness.config_.reconnect_max_ms = 20;
    harness.start();
    test::wait_for([&] { return harness.audit_contains("event=CACHE_RECOVERED"); }, 3000,
                   "CACHE_RECOVERED audit");
    test::wait_for(
        [&] { return harness.audit_contains("event=CACHE_DRAIN_COMPLETE"); }, 8000,
        "restart drain completion");
    test::require(harness.stats().cache_drain_records >= 2,
                  "drained records after restart");
    harness.finish();
    test::require(!restart_server.has_error(), restart_server.error_text());

    const std::vector<std::string> seen = deliveries.snapshot();
    test::require_eq(seen.size(), std::size_t{2}, "recovered payload count");
    test::require_eq(seen[0], p2, "recovered payload order p2");
    test::require_eq(seen[1], p3, "recovered payload order p3");
    test::wait_for([&] { return cache_segments(cache_root + "/zeek/conn").empty(); },
                   3000, "recovered segments removed after delivery");
}

TEST_CASE(client_c_state_never_writes_the_cache) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    const std::string p3 = payload(3);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    test::FakeServer server(path, [p1, p2](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request first = test::read_request(fd);
        test::require_eq(first.payload, p1, "first payload");
        test::send_ack(fd, first.seq, 1);
        const test::Request second = test::read_request(fd);
        test::require_eq(second.payload, p2, "second payload");
        test::send_error(fd, second.seq, 1, test::kKafkaUnavailable, "kafka down");
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                   "first ack");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::wait_for([&] { return harness.stats().kafka_unavailable; }, 3000,
                   "C state");
    test::require(!harness.enqueue(p3), "C must drop new records");
    test::wait_for([&] { return harness.stats().dropped_c_state >= 2; }, 2000,
                   "C drop counter");
    test::sleep_ms(100);

    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{0},
                     "C must never append to the cache");
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "C must not create cache segments");
    test::require(!harness.audit_contains("event=CACHE_STORED"),
                  "C must not audit CACHE_STORED");
    test::require(!harness.audit_contains("event=CACHE_DRAIN_START"),
                  "C must not drain the cache");

    harness.finish();
    test::require(!server.has_error(), server.error_text());
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "flushing at shutdown must not write the cache in C");
    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{0},
                     "no cache append during shutdown in C");
}

TEST_CASE(client_connector_stopping_caches_the_unacked_frame) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request request = test::read_request(fd);
        test::require_eq(request.payload, p1, "stopping payload");
        test::send_error(fd, request.seq, 1, test::kConnectorStopping, "stopping");
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.reconnect_initial_ms = 5000;
    harness.config_.reconnect_max_ms = 5000;
    harness.start();
    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for(
        [&] { return harness.stats().cache_undelivered_events >= 1; }, 8000,
        "CONNECTOR_STOPPING frame committed to the cache");
    const ClientStats stats = harness.stats();
    test::require_eq(stats.kafka_unavailable, false,
                     "CONNECTOR_STOPPING is B, not C");
    test::require(stats.connector_stopping_events >= 1, "stopping event not counted");
    test::require(stats.classified_b_events >= 1, "B classification not counted");
    // Reconnect backoff is 5s; finish() flushes the buffered audits.
    harness.finish();
    test::require(harness.audit_contains("event=CLASSIFIED_B"),
                  "CLASSIFIED_B audit missing");
    test::require(!server.has_error(), server.error_text());
    test::require_eq(cache_segments(harness.cache_stream_dir()).size(), std::size_t{1},
                     "the unacked frame must stay in the cache for the next start");
    test::require(harness.stats().cache_delivered_events == 0,
                  "nothing was delivered, so nothing may be marked delivered");
}

TEST_CASE(client_cache_unavailable_degrades_to_the_memory_queue) {
    const std::string p1 = payload(1);
    const std::string p2 = payload(2);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    DeliveryLog deliveries;
    test::FakeServer server(path, [&](int fd, std::size_t index) {
        if (index == 0) {
            const test::Request first = test::read_request(fd);
            test::require_eq(first.payload, p1, "first payload");
            test::send_ack(fd, first.seq, 1);
            const test::Request second = test::read_request(fd);
            test::require_eq(second.payload, p2, "second payload");
            return;  // close without ACK: B, but the cache is unavailable
        }
        if (index == 1) {
            const test::Request request = test::read_request(fd);
            deliveries.add(request.payload);
            test::send_ack(fd, request.seq, 2);
            test::drain_connection(fd);
            return;
        }
        test::require(false, "unexpected connection");
    });
    server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.cache_kek.clear();
    harness.config_.cache_key_file = dir.path() + "/missing.key";
    harness.config_.reconnect_initial_ms = 10;
    harness.config_.reconnect_max_ms = 20;
    harness.start();
    test::require(!harness.stats().cache_available,
                  "missing KEK must disable the cache");
    test::wait_for([&] { return harness.audit_contains("event=CACHE_DEGRADED"); }, 3000,
                   "CACHE_DEGRADED audit");

    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                   "first ack");
    test::require(harness.enqueue(p2), "enqueue p2");
    test::wait_for([&] { return harness.stats().acked_frames >= 2; }, 5000,
                   "B fallback delivery from memory");
    test::require(!harness.stats().cache_available,
                  "cache must stay unavailable");
    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{0},
                     "degraded cache must not append");
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "degraded cache must not create segments");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
    const std::vector<std::string> seen = deliveries.snapshot();
    test::require_eq(seen.size(), std::size_t{1}, "fallback resend count");
    test::require_eq(seen[0], p2, "fallback resend payload");
}

TEST_CASE(client_cache_unavailable_bounded_queue_drops_new) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.cache_kek.clear();
    harness.config_.cache_key_file = dir.path() + "/missing.key";
    harness.config_.queue_capacity = 4;
    harness.config_.reconnect_initial_ms = 5000;
    harness.config_.reconnect_max_ms = 5000;
    harness.start();

    int accepted = 0;
    for (int index = 0; index < 10; ++index) {
        if (harness.enqueue(payload(index))) {
            ++accepted;
        }
    }
    test::require_eq(accepted, 4, "the memory queue must stay bounded");
    test::wait_for([&] { return harness.stats().dropped_queue_full >= 6; }, 2000,
                   "drop-new counter");
    test::require(!harness.stats().cache_available, "cache must be unavailable");
    harness.finish();
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "a degraded cache must never write plaintext or segments");
}

TEST_CASE(client_fresh_control_c_suppresses_cache_until_it_clears) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";
    const std::string state_path = dir.path() + "/connector-state.json";

    write_state_file(state_path, "C");
    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.state_file = state_path;
    harness.config_.state_max_age_ms = 60000;
    harness.config_.reconnect_initial_ms = 10;
    harness.config_.reconnect_max_ms = 20;
    harness.start();

    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().classified_b_events >= 1; }, 3000,
                   "B classification");
    test::wait_for(
        [&] { return harness.audit_contains("event=CACHE_SUPPRESSED_CONTROL_C"); },
        3000, "control-C suppression");
    test::sleep_ms(100);
    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{0},
                     "fresh control C must suppress cache writes");
    test::require(cache_segments(harness.cache_stream_dir()).empty(),
                  "fresh control C must not create segments");
    test::require(!harness.audit_contains("event=CACHE_STORED"),
                  "fresh control C must not audit CACHE_STORED");

    write_state_file(state_path, "A");
    test::wait_for(
        [&] { return harness.audit_contains("event=CACHE_CONTROL_C_CLEARED"); }, 5000,
        "control-C suppression cleared");
    test::wait_for([&] { return harness.stats().cache_appended_events >= 1; }, 5000,
                   "cache allowed after control A");
    test::require(!cache_segments(harness.cache_stream_dir()).empty(),
                  "cache segment missing after suppression cleared");
    harness.finish();
}

TEST_CASE(client_stale_control_c_does_not_suppress_cache) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";
    const std::string state_path = dir.path() + "/connector-state.json";

    write_state_file(state_path, "C");
    test::sleep_ms(50);
    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.config_.state_file = state_path;
    harness.config_.state_max_age_ms = 10;
    harness.config_.reconnect_initial_ms = 10;
    harness.config_.reconnect_max_ms = 20;
    harness.start();

    test::require(harness.enqueue(p1), "enqueue p1");
    test::wait_for([&] { return harness.stats().cache_appended_events >= 1; }, 5000,
                   "stale control C must fall back to B and cache");
    test::wait_for([&] { return harness.audit_contains("control=unknown"); }, 3000,
                   "stale control C must be reported as unknown");
    test::require(!harness.audit_contains("event=CACHE_SUPPRESSED_CONTROL_C"),
                  "a stale control C must not suppress the cache");
    harness.finish();
}

TEST_CASE(client_second_start_is_rejected_without_touching_the_cache) {
    const std::string p1 = payload(1);
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";

    test::FakeServer server(path, [p1](int fd, std::size_t index) {
        test::require_eq(index, std::size_t{0}, "unexpected connection");
        const test::Request request = test::read_request(fd);
        test::require_eq(request.payload, p1, "payload after the rejected second start");
        test::send_ack(fd, request.seq, 1);
        test::drain_connection(fd);
    });
    server.start();

    Harness harness(path);
    harness.enable_cache(cache_root);
    harness.start();
    test::require(harness.stats().cache_available, "cache must be available");
    test::wait_for([&] { return harness.audit_contains("event=CACHE_OPENED"); }, 3000,
                   "cache open audit");

    std::string error;
    test::require(!harness.client_->start(error), "a second start must fail");
    test::require(error.find("already started") != std::string::npos,
                  "second start error must say already started: " + error);
    test::require(harness.stats().cache_available,
                  "a rejected start must not replace the cache");

    // The sender must still be alive and the cache must have been opened
    // exactly once (no replacement + reopen by the rejected start).
    test::require(harness.enqueue(p1), "enqueue after the rejected second start");
    test::wait_for([&] { return harness.stats().acked_frames >= 1; }, 3000,
                   "ack after the rejected second start");
    test::sleep_ms(100);
    const std::string text = harness.audit_text();
    std::size_t opened = 0;
    for (std::size_t pos = text.find("event=CACHE_OPENED"); pos != std::string::npos;
         pos = text.find("event=CACHE_OPENED", pos + 1)) {
        ++opened;
    }
    test::require_eq(opened, std::size_t{1},
                     "the cache must be opened exactly once");
    harness.finish();
    test::require(!server.has_error(), server.error_text());
}

TEST_CASE(client_fresh_control_c_stops_the_cache_between_batches) {
    test::TempDir dir;
    const std::string path = dir.path() + "/writer.sock";
    const std::string cache_root = dir.path() + "/cache";
    const std::string state_path = dir.path() + "/connector-state.json";
    write_state_file(state_path, "C");

    std::mutex hook_mu;
    std::condition_variable hook_cv;
    bool batch_hook_entered = false;
    bool release_batch = false;
    int hook_calls = 0;
    const auto wall_ns = [] {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    };

    Harness harness(path);  // no listener: connect failures put the writer in B
    harness.enable_cache(cache_root);
    harness.config_.state_file = state_path;
    harness.config_.state_max_age_ms = 60000;
    // Only the cache pump should read the control state after the initial
    // classification, so the batch boundary is deterministic.
    harness.config_.cache_state_check_ms = 60000;
    harness.config_.queue_capacity = 256;
    harness.config_.queue_bytes = 256U * 1024U;
    // A short reconnect backoff keeps the sender looping (and flushing audits)
    // without any chance of a successful connection: no listener exists.
    harness.config_.reconnect_initial_ms = 200;
    harness.config_.reconnect_max_ms = 200;
    harness.config_.state_stat_hook =
        [&](const std::string&, std::int64_t& mtime_ns) {
            std::unique_lock<std::mutex> lock(hook_mu);
            ++hook_calls;
            if (hook_calls == 1) {
                return false;  // classification: unknown, so B caches
            }
            if (hook_calls == 2) {
                // First cache batch: hold the pump until the whole backlog is
                // queued so the next batch is a full 64-event batch.
                batch_hook_entered = true;
                hook_cv.notify_all();
                hook_cv.wait_for(lock, std::chrono::seconds(10),
                                 [&] { return release_batch; });
                return false;  // this batch may still be written
            }
            mtime_ns = wall_ns();
            return true;  // fresh control C from the second batch on
        };

    harness.start();
    // One record is enough to bring the pump to its first batch boundary; the
    // control-state hook then blocks inside refresh_control_for_pump_locked
    // before the batch is popped, so the rest can be queued deterministically.
    test::require(harness.enqueue(payload(1)), "sentinel enqueue");
    {
        std::unique_lock<std::mutex> lock(hook_mu);
        test::require(hook_cv.wait_for(lock, std::chrono::seconds(10),
                                       [&] { return batch_hook_entered; }),
                      "the cache pump never reached its first batch");
    }
    for (int i = 2; i <= 130; ++i) {
        test::require(harness.enqueue(payload(i)), "enqueue " + std::to_string(i));
    }
    {
        std::lock_guard<std::mutex> lock(hook_mu);
        release_batch = true;
    }
    hook_cv.notify_all();

    test::wait_for([&] { return harness.stats().cache_appended_events >= 64; }, 5000,
                   "first cache batch");
    test::wait_for(
        [&] { return harness.audit_contains("event=CACHE_SUPPRESSED_CONTROL_C"); }, 5000,
        "control-C suppression audit");
    test::sleep_ms(200);
    test::require_eq(harness.stats().cache_appended_events, std::uint64_t{64},
                     "later batches must not be appended after a fresh control C");
    harness.finish();
}

}  // namespace
