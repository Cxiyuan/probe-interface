// Asynchronous SPK-01 UDS client owned by one Zeek writer backend
// (one instance per log stream/connection).
//
// Threading model:
//   - enqueue() runs on Zeek's logging backend thread and only touches a
//     mutex-protected in-memory queue. It never connects, reads files or
//     performs blocking I/O.
//   - one sender thread owns connect/send/backoff/cache/recovery.
//   - one reader thread per connection validates response len/ver/type/seq/
//     epoch and updates the shared error state.
//
// Failure semantics implemented here (see DESIGN.md):
//   KAFKA_UNAVAILABLE  -> C: drop queue/inflight, stop writing, audit, no cache;
//                         recovery is detected from the SPK-04 control state
//                         file (state == "A" with a newer mtime).
//   CONNECTOR_STOPPING -> connector unavailable (B-like): close, cache the
//                         unacked frames, reconnect with backoff.
//   Disconnect/connect failure without KAFKA_UNAVAILABLE -> B: the sender
//                         moves pending frames into the SPK-04 disk cache
//                         (bounded) and audits CLASSIFIED_B. Reconnect drains
//                         committed segments in sequence order before new
//                         frames; duplicates are allowed, committed segments
//                         are never dropped by the drain path.
//   BACKPRESSURE       -> retain the frame and retry the same seq after a
//                         backoff (only safe when no later frame was sent;
//                         otherwise close and requeue with a new seq).
//   INTERNAL/PROTOCOL  -> close the connection, audit, reconnect.
//   Disconnect         -> discard any partial frame, requeue full payloads of
//                         unacked frames; seq restarts at 1. Delivery is
//                         at-least-once: a frame the connector already
//                         published but did not ACK is sent again, so one
//                         writer payload can produce several envelopes. The
//                         writer has no stable record ID and the connector
//                         assigns a new event_id per frame, so probe_id:
//                         event_id only collapses duplicate deliveries of the
//                         same envelope, never cross-connection resends.
//
// A fresh control-plane C ("state":"C", mtime within state_max_age_ms) while
// the data connection is down suppresses cache writes entirely: the client
// keeps the bounded in-memory queue and audits CACHE_SUPPRESSED_CONTROL_C.
// A stale or missing state file is unknown and defaults to B (cache on).
//
// Cache failure (KEK/disk/permission) disables the cache: no plaintext
// fallback, CACHE_UNAVAILABLE/CACHE_DEGRADED are audited, and B degrades to
// the bounded in-memory queue with drop-new accounting.

#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "Config.h"
#include "PayloadQueue.h"
#include "Protocol.h"
#include "cache/CacheStore.h"

namespace probe {
namespace writer {

struct ClientStats {
    bool kafka_unavailable = false;
    bool connected = false;
    std::uint64_t enqueued = 0;
    std::uint64_t sent_frames = 0;
    std::uint64_t acked_frames = 0;
    // Frames put back on the queue after a disconnect/retry (at-least-once:
    // the same payload may be delivered again with a new event_id).
    std::uint64_t requeued_frames = 0;
    std::uint64_t connects = 0;
    std::uint64_t connect_failures = 0;
    std::uint64_t dropped_queue_full = 0;
    std::uint64_t dropped_queue_bytes = 0;
    std::uint64_t dropped_c_state = 0;
    std::uint64_t dropped_finish = 0;
    std::uint64_t dropped_invalid = 0;
    std::uint64_t dropped_oversize = 0;
    std::uint64_t backpressure_retries = 0;
    std::uint64_t protocol_errors = 0;
    std::uint64_t kafka_unavailable_events = 0;
    std::uint64_t connector_stopping_events = 0;
    std::uint64_t recovery_events = 0;
    std::uint64_t half_frames = 0;
    std::size_t queue_frames = 0;
    std::size_t queue_bytes = 0;
    std::size_t queue_capacity = 0;
    std::size_t queue_byte_limit = 0;
    std::size_t inflight_frames = 0;
    std::size_t inflight_bytes = 0;

    // SPK-04 disk cache.
    bool cache_enabled = false;
    bool cache_available = false;
    std::uint64_t classified_b_events = 0;
    std::uint64_t cache_appended_events = 0;
    std::uint64_t cache_appended_bytes = 0;
    std::uint64_t cache_undelivered_segments = 0;
    std::uint64_t cache_undelivered_bytes = 0;
    std::uint64_t cache_undelivered_events = 0;
    std::uint64_t cache_open_bytes = 0;
    std::uint64_t cache_oldest_undelivered_ms = 0;
    std::uint64_t cache_dropped_new_events = 0;
    std::uint64_t cache_evicted_undelivered_segments = 0;
    std::uint64_t cache_evicted_undelivered_events = 0;
    std::uint64_t cache_unavailable_events = 0;
    std::uint64_t cache_delivered_segments = 0;
    std::uint64_t cache_delivered_events = 0;
    std::uint64_t cache_corrupt_segments = 0;
    std::uint64_t cache_drain_segments = 0;
    std::uint64_t cache_drain_records = 0;
};

class UdsClient {
public:
    using AuditSink = std::function<void(const std::string&)>;

    UdsClient(UdsClientConfig config, AuditSink audit_sink);
    ~UdsClient();

    UdsClient(const UdsClient&) = delete;
    UdsClient& operator=(const UdsClient&) = delete;

    // Starts the sender thread. Returns false only if the thread cannot be
    // created; connection failures are handled asynchronously. The SPK-04
    // cache is opened here (bounded setup I/O, never on enqueue()).
    bool start(std::string& error);

    // Non-blocking. Returns false when the record was dropped (queue full,
    // C state or writer shutting down); the reason is reflected in stats and
    // audit counters.
    bool enqueue(std::string payload);

    // Emits a stats audit line when the configured interval elapsed. Called
    // from DoHeartbeat() so audit traffic does not depend on log traffic.
    void emit_periodic_audit();

    // Stops accepting records, waits up to flush_timeout_ms for the queue and
    // unacked frames to drain, then stops the threads and audits the final
    // counters (including anything dropped at shutdown). Frames still in
    // memory are persisted to the cache when B is active and the cache is
    // available; C never writes the cache.
    void finish();

    ClientStats stats() const;

private:
    struct PendingFrame {
        std::uint64_t seq = 0;
        std::string payload;
        bool from_cache = false;
        std::chrono::steady_clock::time_point due;
    };

    struct InflightFrame {
        std::string payload;
        bool from_cache = false;
    };

    struct ReplayState {
        bool active = false;
        std::uint64_t segment_id = 0;
        std::vector<std::string> payloads;
        std::size_t next_index = 0;
        // Per-connection seq of replay index 0 (0 until the first record of
        // this segment is sent on the current connection).
        std::uint64_t first_seq = 0;
        std::uint64_t last_sent_seq = 0;
    };

    enum class ControlView { kFreshA, kFreshC, kUnknown };

    struct FileStamp {
        bool valid = false;
        std::int64_t mtime_ns = 0;
    };

    void sender_loop();
    void reader_loop(int fd, std::uint64_t generation);
    int connect_once(std::string& error);
    bool write_all(int fd, const std::string& bytes, std::string& error,
                   std::size_t& partial_bytes);
    void teardown_connection(bool requeue_unacked);
    void requeue_unacked_locked();
    void handle_response_locked(const ResponseFrame& frame);
    void mark_connection_failed_locked(const std::string& event, const std::string& detail);
    void enter_kafka_unavailable_locked(std::uint64_t seq, const std::string& message);
    void capture_c_entry_stamp();
    bool check_state_recovery();
    FileStamp stat_state_file() const;
    bool read_state_file(std::string& out) const;

    // SPK-04 cache integration (sender thread unless noted).
    void open_cache();
    void close_cache();
    void refresh_cache_stats_locked();
    ControlView read_control_state() const;
    static const char* control_view_name(ControlView view);
    void classify_b_locked(std::unique_lock<std::mutex>& lock, const std::string& trigger);
    // Unthrottled control-state read used between cache_batches: a fresh
    // control C must stop disk writes within one batch, not after the
    // 500 ms classification interval.
    void refresh_control_for_pump_locked(std::unique_lock<std::mutex>& lock);
    void cache_pump(std::unique_lock<std::mutex>& lock);
    void wait_for_backoff(std::unique_lock<std::mutex>& lock, std::uint64_t backoff_ms);
    void load_replay_segment(std::unique_lock<std::mutex>& lock);
    void abort_replay_locked(const std::string& stage, const std::string& detail);
    void take_shutdown_payloads_locked(std::vector<std::string>& out);
    std::string cache_detail_locked() const;

    void queue_audit_locked(const std::string& event, const std::string& detail);
    void flush_audits();
    std::string stats_detail_locked() const;

    UdsClientConfig config_;
    AuditSink audit_sink_;
    PayloadQueue queue_;

    mutable std::mutex mu_;
    std::condition_variable cv_;

    std::deque<std::string> resend_;
    std::map<std::uint64_t, InflightFrame> inflight_;
    std::size_t inflight_bytes_ = 0;
    // True while the sender has popped a payload but not yet registered it in
    // inflight_. Keeps finish() from treating the queue as drained during the
    // short frame-encoding window.
    bool preparing_ = false;
    std::optional<PendingFrame> backpressure_;
    int backpressure_delay_ms_ = 100;

    std::uint64_t next_seq_ = 1;
    std::uint64_t last_sent_seq_ = 0;
    std::uint64_t highest_acked_ = 0;
    bool epoch_set_ = false;
    std::uint64_t epoch_ = 0;

    int fd_ = -1;
    bool connected_ = false;
    bool connection_failed_ = false;
    bool kafka_unavailable_ = false;
    bool stopping_ = false;
    bool finishing_ = false;
    bool started_ = false;
    bool starting_ = false;
    bool finish_started_ = false;
    bool final_audited_ = false;

    std::uint64_t connection_generation_ = 0;

    std::uint64_t sent_frames_ = 0;
    std::uint64_t acked_frames_ = 0;
    std::uint64_t connects_ = 0;
    std::uint64_t connect_failures_ = 0;
    std::uint64_t dropped_c_state_ = 0;
    // First-drop-of-the-episode audit flag. Entering C can already discard
    // queued/in-flight frames (reported by the kafka_unavailable audit), so
    // dropped_c_state_ does not necessarily start at 1 for new drops.
    bool c_drop_new_audited_ = false;
    std::uint64_t dropped_finish_ = 0;
    std::uint64_t dropped_invalid_ = 0;
    std::uint64_t dropped_oversize_ = 0;
    std::uint64_t backpressure_retries_ = 0;
    std::uint64_t protocol_errors_ = 0;
    std::uint64_t kafka_unavailable_events_ = 0;
    std::uint64_t connector_stopping_events_ = 0;
    std::uint64_t recovery_events_ = 0;
    std::uint64_t half_frames_ = 0;
    std::uint64_t requeued_frames_ = 0;

    // SPK-04 cache state (guarded by mu_).
    std::unique_ptr<probe::egress::cache::CacheStore> cache_;
    bool cache_enabled_ = false;
    bool cache_available_ = false;
    bool cache_closed_ = false;
    probe::egress::cache::CacheStats cache_stats_{};
    bool b_classified_ = false;
    bool cache_control_c_ = false;
    std::string b_trigger_;
    std::chrono::steady_clock::time_point last_control_check_{};
    std::chrono::steady_clock::time_point cache_retry_after_{};
    std::chrono::steady_clock::time_point cache_degrade_audit_at_{};
    std::chrono::steady_clock::time_point last_cache_store_audit_{};
    std::chrono::steady_clock::time_point drain_retry_after_{};
    std::chrono::steady_clock::time_point replay_failure_audit_at_{};
    std::uint64_t classified_b_events_ = 0;
    std::uint64_t cache_unavailable_events_ = 0;
    std::uint64_t cache_drop_audit_events_ = 0;
    std::uint64_t cache_drain_delivered_segments_ = 0;
    std::uint64_t cache_drain_delivered_records_ = 0;
    bool cache_drain_episode_ = false;
    // Payloads currently held outside mu_ by cache_pump().
    std::size_t pump_payloads_ = 0;
    ReplayState replay_;
    bool replay_loading_ = false;

    FileStamp c_entry_stamp_;
    std::int64_t c_entry_wall_ns_ = 0;
    // Set when entering C and cleared after the sender thread stats the state
    // file outside mu_ (the filesystem must never block enqueue()).
    bool c_entry_stamp_pending_ = false;

    std::deque<std::string> audit_outbox_;
    std::size_t audit_outbox_limit_ = 256;
    std::uint64_t audit_dropped_ = 0;
    std::mutex audit_mu_;
    std::chrono::steady_clock::time_point last_audit_{};
    std::chrono::steady_clock::time_point last_connect_audit_{};

    std::thread sender_;
    std::thread reader_;
};

}  // namespace writer
}  // namespace probe
