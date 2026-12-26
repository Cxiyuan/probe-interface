#include "UdsClient.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace probe {
namespace writer {

namespace cache = probe::egress::cache;

namespace {

using Clock = std::chrono::steady_clock;

// Payloads pulled from the memory queue per cache append batch. The batch is
// held outside mu_ while it is encrypted and written, so it must stay small.
constexpr std::size_t kCachePumpBatch = 64;
// Re-open attempt interval after a KEK/disk/permission failure.
constexpr std::chrono::seconds kCacheReopenInterval{30};
constexpr std::chrono::seconds kCacheDegradeAuditInterval{60};
constexpr std::chrono::seconds kCacheStoreAuditInterval{1};

std::int64_t wall_clock_ns() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string sanitize_detail(std::string_view text, std::size_t max_len = 160) {
    std::string out;
    out.reserve(std::min(text.size(), max_len));
    for (const char value : text) {
        if (out.size() >= max_len) {
            break;
        }
        const unsigned char byte = static_cast<unsigned char>(value);
        out.push_back(byte < 0x20U || byte == 0x7fU ? ' ' : value);
    }
    return out;
}

bool json_string_field(std::string_view text, std::string_view key, std::string& value) {
    const std::string quoted_key = "\"" + std::string(key) + "\"";
    const std::size_t key_pos = text.find(quoted_key);
    if (key_pos == std::string_view::npos) {
        return false;
    }
    std::size_t pos = text.find(':', key_pos + quoted_key.size());
    if (pos == std::string_view::npos) {
        return false;
    }
    ++pos;
    while (pos < text.size() &&
           (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n' || text[pos] == '\r')) {
        ++pos;
    }
    if (pos >= text.size() || text[pos] != '"') {
        return false;
    }
    ++pos;
    value.clear();
    while (pos < text.size()) {
        const char value_char = text[pos];
        if (value_char == '"') {
            return true;
        }
        if (value_char == '\\') {
            // The connector only writes simple state strings; reject escaped
            // content rather than implementing a full JSON unescaper.
            return false;
        }
        value.push_back(value_char);
        ++pos;
    }
    return false;
}

std::chrono::milliseconds milliseconds(int value) {
    return std::chrono::milliseconds(value < 0 ? 0 : value);
}

}  // namespace

UdsClient::UdsClient(UdsClientConfig config, AuditSink audit_sink)
    : config_(std::move(config)),
      audit_sink_(std::move(audit_sink)),
      queue_(config_.queue_capacity, config_.queue_bytes),
      backpressure_delay_ms_(config_.reconnect_initial_ms) {}

UdsClient::~UdsClient() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        stopping_ = true;
        finishing_ = true;
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
        cv_.notify_all();
    }
    if (sender_.joinable()) {
        sender_.join();
    }
    // Graceful destruction (DoFinish was not necessarily called): commit the
    // open segment so the appended records survive. A hard process crash
    // still discards the open tail, which is the documented crash semantic.
    close_cache();
    flush_audits();
}

bool UdsClient::start(std::string& error) {
    // Check before touching the cache: a second start() must neither replace
    // cache_ (the sender may be using it) nor reset its counters.
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (started_) {
            error = "writer client already started";
            return false;
        }
        if (starting_) {
            error = "writer client is starting";
            return false;
        }
        starting_ = true;
    }
    // Opening the cache performs bounded setup I/O (mkdir/key read/recovery)
    // on the writer backend thread, never on enqueue().
    open_cache();
    std::lock_guard<std::mutex> lock(mu_);
    if (started_) {
        error = "writer client already started";
        starting_ = false;
        return false;
    }
    try {
        sender_ = std::thread(&UdsClient::sender_loop, this);
    } catch (const std::exception& exception) {
        starting_ = false;
        error = std::string("cannot start writer thread: ") + exception.what();
        return false;
    } catch (...) {
        starting_ = false;
        error = "cannot start writer thread";
        return false;
    }
    starting_ = false;
    started_ = true;
    return true;
}

bool UdsClient::enqueue(std::string payload) {
    std::lock_guard<std::mutex> lock(mu_);
    if (stopping_ || finishing_) {
        ++dropped_finish_;
        return false;
    }
    if (kafka_unavailable_) {
        ++dropped_c_state_;
        // Audit the first drop of each C episode even when entering C already
        // discarded frames (dropped_c_state_ then starts above 1), plus every
        // 1024th drop after that.
        if (!c_drop_new_audited_ || dropped_c_state_ % 1024 == 0) {
            c_drop_new_audited_ = true;
            queue_audit_locked("c_state_drop_new", stats_detail_locked());
        }
        return false;
    }
    if (payload.empty()) {
        ++dropped_invalid_;
        queue_audit_locked("empty_payload", "");
        return false;
    }
    if (queue_.push(std::move(payload)) == PayloadQueue::PushResult::kFull) {
        const std::uint64_t dropped = queue_.dropped_count();
        if (dropped == 1 || dropped % 1024 == 0) {
            queue_audit_locked("queue_drop_new", stats_detail_locked());
        }
        return false;
    }
    cv_.notify_all();
    return true;
}

void UdsClient::emit_periodic_audit() {
    if (config_.audit_interval_ms <= 0) {
        return;
    }
    bool due = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const auto now = Clock::now();
        if (last_audit_.time_since_epoch().count() == 0 ||
            now - last_audit_ >= milliseconds(config_.audit_interval_ms)) {
            last_audit_ = now;
            queue_audit_locked("stats", stats_detail_locked());
            due = true;
        }
    }
    if (due) {
        flush_audits();
    }
}

void UdsClient::finish() {
    std::unique_lock<std::mutex> lock(mu_);
    if (finish_started_) {
        lock.unlock();
        if (sender_.joinable()) {
            sender_.join();
        }
        return;
    }
    finish_started_ = true;
    finishing_ = true;
    cv_.notify_all();

    const auto deadline = Clock::now() + milliseconds(config_.flush_timeout_ms);
    while (!stopping_ && !kafka_unavailable_) {
        const bool drained = queue_.empty() && inflight_.empty() && resend_.empty() &&
                             !preparing_ && !backpressure_ && !replay_.active &&
                             !replay_loading_ && pump_payloads_ == 0;
        if (drained) {
            break;
        }
        if (Clock::now() >= deadline) {
            break;
        }
        cv_.wait_for(lock, std::chrono::milliseconds(50));
    }

    stopping_ = true;
    if (fd_ >= 0) {
        ::shutdown(fd_, SHUT_RDWR);
    }
    cv_.notify_all();
    lock.unlock();

    flush_audits();
    if (sender_.joinable()) {
        sender_.join();
    }
    flush_audits();

    // The sender thread is gone; it is now safe to use the cache from this
    // thread. Anything still in memory is persisted when the writer is in B
    // and the cache is available, so a graceful stop does not lose unacked
    // frames. In C nothing is ever written to the cache.
    std::vector<std::string> leftovers;
    bool flush_to_cache = false;
    {
        std::lock_guard<std::mutex> relock(mu_);
        // B only: a healthy A never writes the cache, and C never does. The
        // sender marks b_classified_ while disconnected and clears it on a
        // successful connect, so it still identifies the final state here
        // (connected_ itself is reset by the sender's shutdown path).
        flush_to_cache = cache_enabled_ && cache_available_ && cache_ &&
                         b_classified_ && !kafka_unavailable_ && !cache_control_c_;
        take_shutdown_payloads_locked(leftovers);
        if (!flush_to_cache) {
            dropped_finish_ += static_cast<std::uint64_t>(leftovers.size());
            leftovers.clear();
        }
    }
    if (flush_to_cache && !leftovers.empty()) {
        std::uint64_t persisted = 0;
        for (const std::string& payload : leftovers) {
            std::uint64_t sequence = 0;
            std::string append_error;
            const cache::AppendStatus status = cache_->append(payload, sequence, append_error);
            if (status == cache::AppendStatus::kOk) {
                ++persisted;
                continue;
            }
            // kNoSpace / kUnavailable / kInvalid: no plaintext or memory
            // fallback at shutdown; account the loss.
            std::lock_guard<std::mutex> relock(mu_);
            ++dropped_finish_;
            if (status == cache::AppendStatus::kUnavailable) {
                cache_available_ = false;
            }
        }
        std::string commit_error;
        if (persisted > 0) {
            if (!cache_->commit_open(commit_error)) {
                std::lock_guard<std::mutex> relock(mu_);
                queue_audit_locked("CACHE_COMMIT_FAILED",
                                   "reason=" + sanitize_detail(commit_error));
            }
        }
        {
            std::lock_guard<std::mutex> relock(mu_);
            cache_stats_ = cache_->stats();
            queue_audit_locked("CACHE_FINISH_FLUSH",
                               "leftovers=" + std::to_string(leftovers.size()) +
                                   " persisted=" + std::to_string(persisted) + " " +
                                   cache_detail_locked());
        }
    }
    close_cache();

    lock.lock();
    if (!final_audited_) {
        final_audited_ = true;
        queue_audit_locked("final", stats_detail_locked());
    }
    lock.unlock();
    flush_audits();
}

ClientStats UdsClient::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    ClientStats stats;
    stats.kafka_unavailable = kafka_unavailable_;
    stats.connected = connected_;
    stats.enqueued = queue_.enqueued();
    stats.sent_frames = sent_frames_;
    stats.acked_frames = acked_frames_;
    stats.requeued_frames = requeued_frames_;
    stats.connects = connects_;
    stats.connect_failures = connect_failures_;
    stats.dropped_queue_full = queue_.dropped_count();
    stats.dropped_queue_bytes = queue_.dropped_bytes();
    stats.dropped_c_state = dropped_c_state_;
    stats.dropped_finish = dropped_finish_;
    stats.dropped_invalid = dropped_invalid_;
    stats.dropped_oversize = dropped_oversize_;
    stats.backpressure_retries = backpressure_retries_;
    stats.protocol_errors = protocol_errors_;
    stats.kafka_unavailable_events = kafka_unavailable_events_;
    stats.connector_stopping_events = connector_stopping_events_;
    stats.recovery_events = recovery_events_;
    stats.half_frames = half_frames_;
    stats.queue_frames = queue_.count();
    stats.queue_bytes = queue_.bytes();
    stats.queue_capacity = queue_.max_count();
    stats.queue_byte_limit = queue_.max_bytes();
    stats.inflight_frames = inflight_.size();
    stats.inflight_bytes = inflight_bytes_;

    stats.cache_enabled = cache_enabled_;
    stats.cache_available = cache_available_;
    stats.classified_b_events = classified_b_events_;
    stats.cache_appended_events = cache_stats_.appended_events;
    stats.cache_appended_bytes = cache_stats_.appended_bytes;
    stats.cache_undelivered_segments = cache_stats_.undelivered_segments;
    stats.cache_undelivered_bytes = cache_stats_.undelivered_bytes;
    stats.cache_undelivered_events = cache_stats_.undelivered_events;
    stats.cache_open_bytes = cache_stats_.open_bytes;
    stats.cache_oldest_undelivered_ms = cache_stats_.oldest_undelivered_observed_ms;
    stats.cache_dropped_new_events = cache_stats_.dropped_new_events;
    stats.cache_evicted_undelivered_segments = cache_stats_.evicted_undelivered_segments;
    stats.cache_evicted_undelivered_events = cache_stats_.evicted_undelivered_events;
    stats.cache_unavailable_events = cache_unavailable_events_;
    stats.cache_delivered_segments = cache_stats_.delivered_segments;
    stats.cache_delivered_events = cache_stats_.delivered_events;
    stats.cache_corrupt_segments = cache_stats_.corrupt_segments;
    stats.cache_drain_segments = cache_drain_delivered_segments_;
    stats.cache_drain_records = cache_drain_delivered_records_;
    return stats;
}

void UdsClient::sender_loop() {
    std::uint64_t backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);

    for (;;) {
        flush_audits();
        std::unique_lock<std::mutex> lock(mu_);
        if (stopping_) {
            break;
        }

        if (kafka_unavailable_) {
            lock.unlock();
            // stat() must never run under mu_: a hung filesystem would block
            // enqueue() on Zeek's logging thread.
            capture_c_entry_stamp();
            const bool recovered = check_state_recovery();
            lock.lock();
            if (stopping_) {
                break;
            }
            if (recovered && kafka_unavailable_) {
                kafka_unavailable_ = false;
                ++recovery_events_;
                queue_audit_locked("kafka_recovered", stats_detail_locked());
                backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);
            }
            if (kafka_unavailable_) {
                cv_.wait_for(lock, milliseconds(config_.state_poll_ms), [this] {
                    return stopping_ || !kafka_unavailable_;
                });
                continue;
            }
            lock.unlock();
            continue;
        }

        if (connection_failed_) {
            lock.unlock();
            teardown_connection(true);
            flush_audits();
            lock.lock();
            if (stopping_) {
                break;
            }
            if (kafka_unavailable_) {
                continue;
            }
            // B: the connector is gone. Classify once per episode, move the
            // unacked frames into the SPK-04 cache, then back off.
            classify_b_locked(lock, "connection_lost");
            if (stopping_) {
                break;
            }
            if (kafka_unavailable_) {
                continue;
            }
            wait_for_backoff(lock, backoff_ms);
            backoff_ms = std::min<std::uint64_t>(backoff_ms * 2U,
                                                 static_cast<std::uint64_t>(
                                                     config_.reconnect_max_ms));
            continue;
        }

        if (fd_ < 0) {
            // Retry an unavailable cache once in a while: the KEK file may
            // have been installed after startup.
            if (cache_enabled_ && !cache_available_ && Clock::now() >= cache_retry_after_) {
                lock.unlock();
                open_cache();
                lock.lock();
                if (stopping_) {
                    break;
                }
            }
            if (b_classified_) {
                // Ongoing B episode: refresh the control view and pump the
                // memory queue to disk. fd_ < 0 before the first connection
                // attempt is not B yet; only a failed connect or a lost
                // connection starts an episode.
                classify_b_locked(lock, "disconnected");
                if (stopping_) {
                    break;
                }
                if (kafka_unavailable_) {
                    continue;
                }
                cache_pump(lock);
                if (stopping_) {
                    break;
                }
                if (kafka_unavailable_) {
                    continue;
                }
            }

            lock.unlock();
            if (reader_.joinable()) {
                // Defensive: the sender is the only thread joining readers.
                reader_.join();
            }
            std::string connect_error;
            const int fd = connect_once(connect_error);
            lock.lock();
            if (stopping_) {
                if (fd >= 0) {
                    ::close(fd);
                }
                break;
            }
            if (kafka_unavailable_) {
                if (fd >= 0) {
                    ::close(fd);
                }
                continue;
            }
            if (fd < 0) {
                ++connect_failures_;
                const auto now = Clock::now();
                if (last_connect_audit_.time_since_epoch().count() == 0 ||
                    now - last_connect_audit_ >= std::chrono::seconds(1)) {
                    last_connect_audit_ = now;
                    queue_audit_locked("connect_failed",
                                       "reason=" + sanitize_detail(connect_error));
                }
                classify_b_locked(lock, "connect_failed");
                if (stopping_) {
                    break;
                }
                if (kafka_unavailable_) {
                    continue;
                }
                wait_for_backoff(lock, backoff_ms);
                backoff_ms = std::min<std::uint64_t>(
                    backoff_ms * 2U,
                    static_cast<std::uint64_t>(config_.reconnect_max_ms));
                continue;
            }

            fd_ = fd;
            connected_ = true;
            ++connection_generation_;
            epoch_set_ = false;
            epoch_ = 0;
            next_seq_ = 1;
            last_sent_seq_ = 0;
            highest_acked_ = 0;
            inflight_.clear();
            inflight_bytes_ = 0;
            backpressure_.reset();
            backpressure_delay_ms_ = config_.reconnect_initial_ms;
            b_classified_ = false;
            b_trigger_.clear();
            cache_control_c_ = false;
            ++connects_;
            queue_audit_locked("connect", stats_detail_locked());
            try {
                reader_ = std::thread(&UdsClient::reader_loop, this, fd,
                                      connection_generation_);
            } catch (const std::exception& exception) {
                connected_ = false;
                fd_ = -1;
                ::close(fd);
                ++connect_failures_;
                queue_audit_locked("reader_thread_failed",
                                   sanitize_detail(exception.what()));
                lock.unlock();
                flush_audits();
                continue;
            } catch (...) {
                connected_ = false;
                fd_ = -1;
                ::close(fd);
                ++connect_failures_;
                queue_audit_locked("reader_thread_failed", "unknown error");
                lock.unlock();
                flush_audits();
                continue;
            }
            backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);
            lock.unlock();
            continue;
        }

        // Connected. A frame rejected with BACKPRESSURE is retried first and
        // no later frame is sent while it is pending.
        if (backpressure_) {
            const auto now = Clock::now();
            if (now < backpressure_->due) {
                cv_.wait_until(lock, backpressure_->due, [this] {
                    return stopping_ || kafka_unavailable_ || connection_failed_;
                });
                continue;
            }
            PendingFrame pending = std::move(*backpressure_);
            backpressure_.reset();
            if (stopping_) {
                if (!pending.from_cache) {
                    ++dropped_finish_;
                }
                lock.unlock();
                break;
            }
            if (kafka_unavailable_ || connection_failed_) {
                // C drops the retry payload by design (no cache). A plain
                // connection failure keeps it for the next connection: a
                // cached payload is resent from its segment, a memory
                // payload is re-encoded with a fresh seq.
                if (kafka_unavailable_) {
                    if (!pending.from_cache) {
                        ++dropped_c_state_;
                    }
                } else if (!pending.from_cache) {
                    resend_.push_front(std::move(pending.payload));
                }
                lock.unlock();
                continue;
            }
            std::string encode_error;
            std::string frame;
            if (!encode_request_frame(pending.seq, config_.stream, pending.payload, frame,
                                      encode_error)) {
                if (pending.from_cache) {
                    // A cached payload must always fit the wire protocol;
                    // abort the drain without marking the segment delivered
                    // rather than silently losing records.
                    abort_replay_locked("encode_error", encode_error);
                } else {
                    ++dropped_invalid_;
                    queue_audit_locked("frame_dropped",
                                       "reason=" + sanitize_detail(encode_error));
                }
                lock.unlock();
                flush_audits();
                continue;
            }
            inflight_bytes_ += pending.payload.size();
            inflight_.emplace(pending.seq,
                              InflightFrame{std::move(pending.payload), pending.from_cache});
            const int fd = fd_;
            lock.unlock();

            std::string write_error;
            std::size_t partial = 0;
            if (!write_all(fd, frame, write_error, partial)) {
                std::lock_guard<std::mutex> relock(mu_);
                if (partial > 0) {
                    // A request frame was only partially written before the
                    // connection failed; the whole payload is requeued and
                    // re-sent, so count/audit the half frame like the reader
                    // does for responses.
                    ++half_frames_;
                    queue_audit_locked("half_frame",
                                       "request bytes=" + std::to_string(partial));
                }
                mark_connection_failed_locked(
                    "backpressure_retry_failed", sanitize_detail(write_error));
                continue;
            }
            {
                std::lock_guard<std::mutex> relock(mu_);
                ++sent_frames_;
                ++backpressure_retries_;
                queue_audit_locked("backpressure_retry",
                                   "seq=" + std::to_string(pending.seq) + " " +
                                       stats_detail_locked());
            }
            flush_audits();
            continue;
        }

        // Drain committed cache segments first: sequence order is preserved
        // across a connector outage and committed segments are never dropped
        // by the drain path (only the bounded eviction policy may remove
        // them, and that is audited separately).
        if (!replay_.active && !replay_loading_ && cache_available_ && cache_ &&
            !cache_control_c_) {
            if (cache_->has_undelivered()) {
                if (Clock::now() >= drain_retry_after_) {
                    load_replay_segment(lock);
                } else {
                    cv_.wait_for(lock, std::chrono::milliseconds(50), [this] {
                        return stopping_ || kafka_unavailable_ || connection_failed_;
                    });
                }
                continue;
            }
            if (cache_drain_episode_) {
                cache_drain_episode_ = false;
                queue_audit_locked("CACHE_DRAIN_COMPLETE",
                                   "segments=" +
                                       std::to_string(cache_drain_delivered_segments_) +
                                       " records=" +
                                       std::to_string(cache_drain_delivered_records_) +
                                       " " + cache_detail_locked());
                continue;
            }
        }

        if (inflight_.size() >= config_.max_inflight_frames ||
            inflight_bytes_ >= config_.max_inflight_bytes) {
            cv_.wait_for(lock, std::chrono::milliseconds(100), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_;
            });
            continue;
        }

        if (replay_.active && replay_.next_index >= replay_.payloads.size()) {
            // Every record of the segment was sent on this connection; wait
            // for a cumulative ACK covering the last one before deleting it.
            if (highest_acked_ >= replay_.last_sent_seq) {
                const std::uint64_t segment_id = replay_.segment_id;
                const std::uint64_t records =
                    static_cast<std::uint64_t>(replay_.payloads.size());
                lock.unlock();
                std::string deliver_error;
                const bool delivered = cache_ && cache_->mark_delivered(segment_id, deliver_error);
                lock.lock();
                if (stopping_) {
                    break;
                }
                if (kafka_unavailable_) {
                    continue;
                }
                refresh_cache_stats_locked();
                if (delivered) {
                    replay_ = ReplayState{};
                    drain_retry_after_ = Clock::time_point{};
                    ++cache_drain_delivered_segments_;
                    cache_drain_delivered_records_ += records;
                    queue_audit_locked(
                        "CACHE_DRAIN_PROGRESS",
                        "segment=" + std::to_string(segment_id) +
                            " records=" + std::to_string(records) + " " +
                            cache_detail_locked());
                } else {
                    const auto now = Clock::now();
                    if (now >= drain_retry_after_) {
                        drain_retry_after_ = now + milliseconds(config_.cache_state_check_ms);
                        queue_audit_locked(
                            "CACHE_DRAIN_FAILED",
                            "segment=" + std::to_string(segment_id) +
                                " stage=mark_delivered reason=" +
                                sanitize_detail(deliver_error));
                    }
                    cv_.wait_for(lock, std::chrono::milliseconds(50), [this] {
                        return stopping_ || kafka_unavailable_ || connection_failed_;
                    });
                }
                continue;
            }
            cv_.wait_for(lock, std::chrono::milliseconds(50), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_;
            });
            continue;
        }

        std::string payload;
        bool from_cache = false;
        bool has_payload = false;
        if (replay_.active) {
            // Copy: the payload is kept in replay_ until the whole segment is
            // ACKed so a reconnect can resend it.
            payload = replay_.payloads[replay_.next_index];
            from_cache = true;
            has_payload = true;
        } else if (!resend_.empty()) {
            payload = std::move(resend_.front());
            resend_.pop_front();
            has_payload = true;
        } else if (!queue_.empty()) {
            has_payload = queue_.pop(payload);
        } else {
            cv_.wait_for(lock, std::chrono::milliseconds(200), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_ ||
                       !queue_.empty() || !resend_.empty() || replay_.active;
            });
            continue;
        }
        if (!has_payload) {
            continue;
        }
        preparing_ = true;

        const std::uint64_t seq = next_seq_;
        lock.unlock();

        std::string frame;
        std::string encode_error;
        if (!encode_request_frame(seq, config_.stream, payload, frame, encode_error)) {
            std::lock_guard<std::mutex> relock(mu_);
            preparing_ = false;
            if (from_cache) {
                abort_replay_locked("encode_error", encode_error);
            } else {
                ++dropped_invalid_;
                queue_audit_locked("frame_dropped",
                                   "reason=" + sanitize_detail(encode_error));
            }
            continue;
        }

        lock.lock();
        if (stopping_) {
            preparing_ = false;
            if (!from_cache) {
                ++dropped_finish_;
            }
            lock.unlock();
            break;
        }
        if (kafka_unavailable_) {
            preparing_ = false;
            if (!from_cache) {
                ++dropped_c_state_;
            }
            lock.unlock();
            continue;
        }
        if (connection_failed_) {
            preparing_ = false;
            if (!from_cache) {
                resend_.push_front(std::move(payload));
            }
            lock.unlock();
            continue;
        }
        if (payload.size() > config_.max_inflight_bytes) {
            // A single record larger than the whole inflight byte window can
            // never be admitted. Drop it instead of requeueing forever (a
            // permanent requeue+backoff loop would also block later frames).
            preparing_ = false;
            if (from_cache) {
                abort_replay_locked("payload_too_large",
                                    "bytes=" + std::to_string(payload.size()));
            } else {
                ++dropped_oversize_;
                queue_audit_locked(
                    "frame_too_large",
                    "bytes=" + std::to_string(payload.size()) +
                        " limit=" + std::to_string(config_.max_inflight_bytes));
            }
            lock.unlock();
            flush_audits();
            continue;
        }
        if (inflight_bytes_ + payload.size() > config_.max_inflight_bytes) {
            if (!from_cache) {
                resend_.push_front(std::move(payload));
            }
            preparing_ = false;
            cv_.wait_for(lock, std::chrono::milliseconds(50), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_;
            });
            lock.unlock();
            continue;
        }
        inflight_bytes_ += payload.size();
        inflight_.emplace(seq, InflightFrame{std::move(payload), from_cache});
        preparing_ = false;
        last_sent_seq_ = seq;
        next_seq_ = seq + 1;
        if (from_cache) {
            if (replay_.last_sent_seq == 0) {
                // First record of this segment sent on this connection; the
                // per-connection seq of replay index i is first_seq + i.
                replay_.first_seq = seq;
            }
            ++replay_.next_index;
            replay_.last_sent_seq = seq;
        }
        const int fd = fd_;
        lock.unlock();

        std::string write_error;
        std::size_t partial = 0;
        if (!write_all(fd, frame, write_error, partial)) {
            std::lock_guard<std::mutex> relock(mu_);
            if (partial > 0) {
                ++half_frames_;
                queue_audit_locked("half_frame",
                                   "request bytes=" + std::to_string(partial));
            }
            mark_connection_failed_locked("send_failed", sanitize_detail(write_error));
            continue;
        }
        {
            std::lock_guard<std::mutex> relock(mu_);
            ++sent_frames_;
        }
        flush_audits();
    }

    // Sender shutdown: wake/join the reader, close the socket. Unacked frames
    // are only dropped by finish() (which owns orderly shutdown accounting).
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
    if (reader_.joinable()) {
        reader_.join();
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        connected_ = false;
        connection_failed_ = false;
    }
    flush_audits();
}

void UdsClient::reader_loop(int fd, std::uint64_t generation) {
    ResponseParser parser;
    char buffer[8192];

    const auto fail = [&](const std::string& event, const std::string& detail,
                          bool count_half_frame) {
        std::lock_guard<std::mutex> lock(mu_);
        if (count_half_frame && parser.buffered_bytes() > 0) {
            ++half_frames_;
            queue_audit_locked("half_frame",
                               "bytes=" + std::to_string(parser.buffered_bytes()));
        }
        if (stopping_ || kafka_unavailable_) {
            return;
        }
        mark_connection_failed_locked(event, detail);
    };

    for (;;) {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || kafka_unavailable_ || connection_generation_ != generation ||
                fd_ != fd) {
                return;
            }
        }

        pollfd descriptor{};
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        const int poll_result = ::poll(&descriptor, 1, 200);
        if (poll_result == 0) {
            continue;
        }
        if (poll_result < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail("response_poll_failed", std::strerror(errno), true);
            return;
        }
        // Drain readable bytes before acting on POLLHUP/POLLERR: Linux
        // reports POLLIN|POLLHUP when the peer wrote a partial frame and then
        // closed. Failing on the hangup first would lose those bytes and
        // undercount half frames.
        if ((descriptor.revents & POLLIN) == 0) {
            if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                fail("response_hangup", "poll revents", true);
                return;
            }
            continue;
        }

        const ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
        if (received == 0) {
            fail("response_eof", "connector closed the connection", true);
            return;
        }
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            fail("response_read_failed", std::strerror(errno), true);
            return;
        }

        parser.append(std::string_view(buffer, static_cast<std::size_t>(received)));
        for (;;) {
            ResponseFrame frame;
            std::string parse_error;
            const ResponseParser::Status status = parser.next(frame, parse_error);
            if (status == ResponseParser::Status::kNeedMore) {
                break;
            }
            if (status == ResponseParser::Status::kError) {
                std::lock_guard<std::mutex> lock(mu_);
                ++protocol_errors_;
                mark_connection_failed_locked(
                    "response_protocol_error", sanitize_detail(parse_error));
                return;
            }

            {
                std::lock_guard<std::mutex> lock(mu_);
                handle_response_locked(frame);
                if (stopping_ || kafka_unavailable_ || connection_failed_) {
                    return;
                }
            }
        }
    }
}

int UdsClient::connect_once(std::string& error) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        error = std::string("socket: ") + std::strerror(errno);
        return -1;
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, config_.socket_path.data(), config_.socket_path.size());
    const int result =
        ::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (result == 0) {
        return fd;
    }
    if (errno != EINPROGRESS && errno != EAGAIN) {
        error = std::string("connect: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }

    pollfd descriptor{};
    descriptor.fd = fd;
    descriptor.events = POLLOUT;
    int poll_result = 0;
    do {
        poll_result = ::poll(&descriptor, 1, config_.connect_timeout_ms);
    } while (poll_result < 0 && errno == EINTR);
    if (poll_result == 0) {
        error = "connect timed out";
        ::close(fd);
        return -1;
    }
    if (poll_result < 0) {
        error = std::string("connect poll: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    int socket_error = 0;
    socklen_t length = sizeof(socket_error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &length) != 0) {
        error = std::string("getsockopt: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    if (socket_error != 0) {
        error = std::string("connect: ") + std::strerror(socket_error);
        ::close(fd);
        return -1;
    }
    return fd;
}

bool UdsClient::write_all(int fd, const std::string& bytes, std::string& error,
                          std::size_t& partial_bytes) {
    partial_bytes = 0;
    std::size_t offset = 0;
    auto last_progress = Clock::now();
    while (offset < bytes.size()) {
        const ssize_t sent =
            ::send(fd, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
        if (sent > 0) {
            offset += static_cast<std::size_t>(sent);
            last_progress = Clock::now();
            continue;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (Clock::now() - last_progress >= milliseconds(config_.write_stall_timeout_ms)) {
                error = "send stalled";
                partial_bytes = offset;
                return false;
            }
            pollfd descriptor{};
            descriptor.fd = fd;
            descriptor.events = POLLOUT;
            const int poll_result = ::poll(&descriptor, 1, 200);
            if (poll_result < 0 && errno == EINTR) {
                continue;
            }
            if (poll_result < 0) {
                error = std::string("send poll: ") + std::strerror(errno);
                partial_bytes = offset;
                return false;
            }
            if (poll_result > 0 &&
                (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                error = "send poll: connection error";
                partial_bytes = offset;
                return false;
            }
            continue;
        }
        error = std::string("send: ") + std::strerror(errno);
        partial_bytes = offset;
        return false;
    }
    return true;
}

void UdsClient::teardown_connection(bool requeue_unacked) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
    if (reader_.joinable()) {
        reader_.join();
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    connected_ = false;
    if (replay_.active) {
        // Resume the segment at the first unacked record. Replay frames are
        // sent contiguously starting at first_seq, so the cumulative ACK
        // maps directly onto the payload index. Duplicates are allowed.
        std::uint64_t acked = 0;
        if (replay_.first_seq > 0 && highest_acked_ >= replay_.first_seq) {
            acked = highest_acked_ - replay_.first_seq + 1;
        }
        if (acked > replay_.payloads.size()) {
            acked = replay_.payloads.size();
        }
        replay_.next_index = static_cast<std::size_t>(acked);
        replay_.last_sent_seq = 0;
        replay_.first_seq = 0;
    }
    if (requeue_unacked && !kafka_unavailable_ && !stopping_) {
        requeue_unacked_locked();
    }
    connection_failed_ = false;
    queue_audit_locked("disconnect", stats_detail_locked());
    cv_.notify_all();
}

void UdsClient::requeue_unacked_locked() {
    std::vector<std::pair<std::uint64_t, std::string>> frames;
    frames.reserve(inflight_.size() + 1U);
    for (auto& entry : inflight_) {
        if (entry.second.from_cache) {
            // Owned by the replay segment; resent from disk on reconnect.
            continue;
        }
        frames.emplace_back(entry.first, std::move(entry.second.payload));
    }
    inflight_.clear();
    inflight_bytes_ = 0;
    if (backpressure_) {
        if (!backpressure_->from_cache) {
            frames.emplace_back(backpressure_->seq, std::move(backpressure_->payload));
        }
        backpressure_.reset();
    }
    std::sort(frames.begin(), frames.end(),
              [](const auto& left, const auto& right) { return left.first < right.first; });
    // Unacked frames are logically older than anything already in resend_
    // (resend_ only holds payloads that had not been sent yet), so insert
    // them at the front to keep the original per-stream order.
    std::deque<std::string> requeued;
    for (auto& frame : frames) {
        requeued.push_back(std::move(frame.second));
        ++requeued_frames_;
    }
    resend_.insert(resend_.begin(), std::make_move_iterator(requeued.begin()),
                   std::make_move_iterator(requeued.end()));
}

void UdsClient::handle_response_locked(const ResponseFrame& frame) {
    if (stopping_) {
        return;
    }
    if (!epoch_set_) {
        epoch_set_ = true;
        epoch_ = frame.epoch;
    } else if (frame.epoch != epoch_) {
        ++protocol_errors_;
        mark_connection_failed_locked(
            "epoch_mismatch", "epoch=" + std::to_string(frame.epoch) +
                                  " expected=" + std::to_string(epoch_));
        return;
    }

    if (frame.type == kFrameTypeAck) {
        if (frame.seq == 0 || frame.seq > last_sent_seq_) {
            ++protocol_errors_;
            mark_connection_failed_locked(
                "ack_seq_invalid", "seq=" + std::to_string(frame.seq) +
                                       " last_sent=" + std::to_string(last_sent_seq_));
            return;
        }
        if (frame.seq <= highest_acked_) {
            return;
        }
        std::uint64_t acked = 0;
        auto it = inflight_.begin();
        while (it != inflight_.end() && it->first <= frame.seq) {
            inflight_bytes_ -= it->second.payload.size();
            it = inflight_.erase(it);
            ++acked;
        }
        if (backpressure_ && backpressure_->seq <= frame.seq) {
            // A cumulative ACK for the retried seq means the connector
            // actually accepted it; do not replay it later.
            backpressure_.reset();
        }
        highest_acked_ = frame.seq;
        acked_frames_ += acked;
        backpressure_delay_ms_ = config_.reconnect_initial_ms;
        cv_.notify_all();
        return;
    }

    if (frame.seq != 0 && frame.seq > last_sent_seq_) {
        ++protocol_errors_;
        mark_connection_failed_locked(
            "error_seq_invalid", "seq=" + std::to_string(frame.seq) +
                                     " last_sent=" + std::to_string(last_sent_seq_));
        return;
    }

    switch (frame.code) {
        case ErrorCode::kKafkaUnavailable:
            enter_kafka_unavailable_locked(frame.seq, frame.message);
            return;

        case ErrorCode::kConnectorStopping:
            ++connector_stopping_events_;
            // B: the connector is going away but Kafka itself is not known to
            // be unavailable. The unacked frames are cached and the drain
            // resumes on the next successful connection.
            mark_connection_failed_locked("connector_stopping",
                                          sanitize_detail(frame.message));
            return;

        case ErrorCode::kBackpressure: {
            // Same-seq retry is only valid when no later frame was sent;
            // otherwise the connector would see a non-monotonic seq.
            if (frame.seq == 0 || frame.seq != last_sent_seq_) {
                mark_connection_failed_locked(
                    "backpressure_inflight",
                    "seq=" + std::to_string(frame.seq) +
                        " last_sent=" + std::to_string(last_sent_seq_));
                return;
            }
            auto it = inflight_.find(frame.seq);
            if (it == inflight_.end()) {
                ++protocol_errors_;
                mark_connection_failed_locked(
                    "backpressure_unknown_seq", "seq=" + std::to_string(frame.seq));
                return;
            }
            PendingFrame pending;
            pending.seq = frame.seq;
            pending.payload = std::move(it->second.payload);
            pending.from_cache = it->second.from_cache;
            inflight_bytes_ -= pending.payload.size();
            inflight_.erase(it);
            pending.due = Clock::now() + milliseconds(backpressure_delay_ms_);
            const int retry_in_ms = backpressure_delay_ms_;
            backpressure_delay_ms_ =
                std::min(backpressure_delay_ms_ * 2, config_.reconnect_max_ms);
            backpressure_ = std::move(pending);
            queue_audit_locked("backpressure",
                               "seq=" + std::to_string(frame.seq) +
                                   " retry_in_ms=" + std::to_string(retry_in_ms));
            cv_.notify_all();
            return;
        }

        case ErrorCode::kInternal:
            mark_connection_failed_locked("internal_error", sanitize_detail(frame.message));
            return;

        case ErrorCode::kProtocol:
            ++protocol_errors_;
            mark_connection_failed_locked("response_protocol_error",
                                          sanitize_detail(frame.message));
            return;

        case ErrorCode::kOk:
            return;
    }
}

void UdsClient::mark_connection_failed_locked(const std::string& event,
                                              const std::string& detail) {
    if (stopping_) {
        return;
    }
    if (!connection_failed_) {
        connection_failed_ = true;
        if (b_trigger_.empty()) {
            b_trigger_ = event;
        }
        queue_audit_locked(event, detail);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
        cv_.notify_all();
    }
}

void UdsClient::enter_kafka_unavailable_locked(std::uint64_t seq,
                                               const std::string& message) {
    const bool first_entry = !kafka_unavailable_;
    kafka_unavailable_ = true;
    ++kafka_unavailable_events_;

    std::uint64_t dropped = 0;
    std::string discarded;
    while (queue_.pop(discarded)) {
        ++dropped;
    }
    dropped += static_cast<std::uint64_t>(inflight_.size());
    inflight_.clear();
    inflight_bytes_ = 0;
    if (backpressure_) {
        backpressure_.reset();
        ++dropped;
    }
    dropped += static_cast<std::uint64_t>(resend_.size());
    resend_.clear();
    dropped_c_state_ += dropped;

    // C never writes the cache. An in-progress replay is abandoned without
    // marking the segment delivered: the committed segments stay on disk and
    // are drained after the connector recovers to A.
    replay_ = ReplayState{};
    replay_loading_ = false;
    b_classified_ = false;
    b_trigger_.clear();
    cache_control_c_ = false;
    c_drop_new_audited_ = false;

    if (first_entry) {
        // Capture the state-file stamp on the sender thread, outside mu_.
        // stat() on the caller's thread here would run under mu_ (enqueue()).
        c_entry_stamp_ = FileStamp{};
        c_entry_wall_ns_ = 0;
        c_entry_stamp_pending_ = true;
    }
    connection_failed_ = true;
    queue_audit_locked(
        "kafka_unavailable", "seq=" + std::to_string(seq) +
                                 " dropped=" + std::to_string(dropped) +
                                 " message=" + sanitize_detail(message) + " " +
                                 stats_detail_locked());
    if (fd_ >= 0) {
        ::shutdown(fd_, SHUT_RDWR);
    }
    cv_.notify_all();
}

void UdsClient::open_cache() {
    // Never replace a live store without closing it first: its destructor
    // discards the open tail by design (crash semantics), which on this path
    // would silently drop events that could still be committed.
    close_cache();
    if (!config_.cache_enabled) {
        std::lock_guard<std::mutex> lock(mu_);
        cache_enabled_ = false;
        cache_available_ = false;
        return;
    }

    cache::CacheConfig cache_config;
    // DESIGN §3: per-stream directory below the shared push cache root.
    cache_config.directory = config_.cache_root + "/zeek/" + config_.stream;
    cache_config.key_file = config_.cache_key_file;
    cache_config.injected_key = config_.cache_kek;
    cache_config.max_bytes = config_.cache_max_bytes;
    cache_config.segment_bytes = config_.cache_segment_bytes;
    cache_config.segment_events = config_.cache_segment_events;
    cache_config.min_free_bytes = config_.cache_min_free_bytes;

    auto store = std::make_unique<cache::CacheStore>(
        std::move(cache_config),
        [this](const std::string& event, const std::string& detail) {
            // The cache calls this from the sender thread (or from finish()
            // after it joined); it must never be called with mu_ held.
            std::lock_guard<std::mutex> audit_lock(mu_);
            queue_audit_locked(event, detail);
        });

    std::string open_error;
    const bool opened = store->open(open_error);
    const cache::CacheStats stats = store->stats();
    const bool available = store->available();
    const std::string reason = store->unavailable_reason();

    std::lock_guard<std::mutex> lock(mu_);
    cache_enabled_ = true;
    cache_closed_ = false;
    cache_ = std::move(store);
    cache_stats_ = stats;
    cache_available_ = available;
    if (!opened) {
        cache_available_ = false;
    }
    if (cache_available_) {
        cache_retry_after_ = Clock::time_point{};
        cache_degrade_audit_at_ = Clock::time_point{};
        // Recovery may already have found committed segments to drain.
        if (cache_stats_.undelivered_segments > 0) {
            queue_audit_locked("CACHE_RECOVERED",
                               "segments=" +
                                   std::to_string(cache_stats_.undelivered_segments) +
                                   " " + cache_detail_locked());
        } else {
            queue_audit_locked("CACHE_OPENED", cache_detail_locked());
        }
        cv_.notify_all();
        return;
    }

    ++cache_unavailable_events_;
    cache_retry_after_ = Clock::now() + kCacheReopenInterval;
    const auto now = Clock::now();
    if (cache_degrade_audit_at_.time_since_epoch().count() == 0 ||
        now - cache_degrade_audit_at_ >= kCacheDegradeAuditInterval) {
        cache_degrade_audit_at_ = now;
        const std::string detail =
            open_error.empty() ? reason : open_error;
        queue_audit_locked("CACHE_DEGRADED",
                           "reason=" + sanitize_detail(detail) + " " +
                               cache_detail_locked());
    }
    cv_.notify_all();
}

void UdsClient::close_cache() {
    cache::CacheStore* store = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!cache_ || cache_closed_) {
            return;
        }
        cache_closed_ = true;
        store = cache_.get();
    }
    // close() commits the open segment and reaps delivered leftovers; it
    // audits through the callback, which takes mu_, so no lock is held here.
    store->close();
    const cache::CacheStats stats = store->stats();
    std::lock_guard<std::mutex> lock(mu_);
    cache_stats_ = stats;
}

void UdsClient::refresh_cache_stats_locked() {
    if (!cache_) {
        return;
    }
    cache_stats_ = cache_->stats();
    if (cache_available_ && !cache_stats_.available) {
        cache_available_ = false;
        ++cache_unavailable_events_;
        cache_retry_after_ = Clock::now() + kCacheReopenInterval;
        const auto now = Clock::now();
        if (cache_degrade_audit_at_.time_since_epoch().count() == 0 ||
            now - cache_degrade_audit_at_ >= kCacheDegradeAuditInterval) {
            cache_degrade_audit_at_ = now;
            queue_audit_locked(
                "CACHE_DEGRADED",
                "reason=" + sanitize_detail(cache_->unavailable_reason()) + " " +
                    cache_detail_locked());
        }
    }
}

UdsClient::ControlView UdsClient::read_control_state() const {
    if (config_.state_file.empty()) {
        return ControlView::kUnknown;
    }
    const FileStamp stamp = stat_state_file();
    if (!stamp.valid) {
        return ControlView::kUnknown;
    }
    const std::int64_t now_wall_ns = wall_clock_ns();
    const std::int64_t max_age_ns =
        static_cast<std::int64_t>(config_.state_max_age_ms) * 1000000LL;
    if (stamp.mtime_ns <= 0 || now_wall_ns - stamp.mtime_ns > max_age_ns) {
        // A missing or stale state file cannot vouch for Kafka being healthy
        // or unavailable; only a fresh C suppresses the cache.
        return ControlView::kUnknown;
    }
    std::string text;
    if (!read_state_file(text)) {
        return ControlView::kUnknown;
    }
    std::string state;
    if (!json_string_field(text, "state", state)) {
        return ControlView::kUnknown;
    }
    if (state == "A") {
        return ControlView::kFreshA;
    }
    if (state == "C") {
        return ControlView::kFreshC;
    }
    return ControlView::kUnknown;
}

const char* UdsClient::control_view_name(ControlView view) {
    switch (view) {
        case ControlView::kFreshA:
            return "A";
        case ControlView::kFreshC:
            return "C";
        case ControlView::kUnknown:
            return "unknown";
    }
    return "unknown";
}

void UdsClient::classify_b_locked(std::unique_lock<std::mutex>& lock,
                                  const std::string& trigger) {
    if (!cache_enabled_) {
        // Without a cache there is no B/C cache decision to make, and the
        // control state file must not be stat'ed for a memory-only writer.
        return;
    }
    if (kafka_unavailable_ || stopping_ || connected_) {
        return;
    }
    const auto now = Clock::now();
    if (last_control_check_.time_since_epoch().count() != 0 &&
        now - last_control_check_ < milliseconds(config_.cache_state_check_ms)) {
        return;
    }
    last_control_check_ = now;
    lock.unlock();
    const ControlView view = read_control_state();
    lock.lock();
    if (kafka_unavailable_ || stopping_ || connected_) {
        return;
    }
    if (!b_classified_) {
        b_classified_ = true;
        ++classified_b_events_;
        const std::string effective =
            b_trigger_.empty() ? trigger : b_trigger_;
        queue_audit_locked("CLASSIFIED_B",
                           "trigger=" + sanitize_detail(effective) +
                               " control=" + control_view_name(view) + " " +
                               cache_detail_locked());
    }
    const bool suppress = view == ControlView::kFreshC;
    if (suppress && !cache_control_c_) {
        cache_control_c_ = true;
        queue_audit_locked("CACHE_SUPPRESSED_CONTROL_C",
                           "control=C " + cache_detail_locked());
    } else if (!suppress && cache_control_c_) {
        cache_control_c_ = false;
        queue_audit_locked("CACHE_CONTROL_C_CLEARED",
                           "control=" + std::string(control_view_name(view)));
    }
}

void UdsClient::refresh_control_for_pump_locked(std::unique_lock<std::mutex>& lock) {
    if (!cache_enabled_) {
        return;
    }
    // Deliberately ignores cache_state_check_ms: the pump may append several
    // 64-event batches back to back, and a fresh control C must stop that
    // within one batch. The read is outside mu_ like classify_b_locked.
    lock.unlock();
    const ControlView view = read_control_state();
    lock.lock();
    last_control_check_ = Clock::now();
    if (kafka_unavailable_ || stopping_ || connected_ || connection_failed_) {
        return;
    }
    const bool suppress = view == ControlView::kFreshC;
    if (suppress && !cache_control_c_) {
        cache_control_c_ = true;
        queue_audit_locked("CACHE_SUPPRESSED_CONTROL_C",
                           "control=C " + cache_detail_locked());
    } else if (!suppress && cache_control_c_) {
        cache_control_c_ = false;
        queue_audit_locked("CACHE_CONTROL_C_CLEARED",
                           "control=" + std::string(control_view_name(view)));
    }
}

void UdsClient::cache_pump(std::unique_lock<std::mutex>& lock) {
    if (kafka_unavailable_ || stopping_ || connected_ || connection_failed_) {
        return;
    }
    if (!cache_enabled_ || !cache_ || !cache_available_ || cache_control_c_ ||
        !b_classified_) {
        return;
    }
    if (resend_.empty() && queue_.empty()) {
        return;
    }

    std::uint64_t appended_total = 0;
    std::uint64_t dropped_total = 0;
    bool unavailable = false;

    for (;;) {
        // Re-read the control state before every batch so a fresh control C
        // suppresses the remaining disk writes immediately; already written
        // batches stay in the cache and are delivered after A returns.
        refresh_control_for_pump_locked(lock);
        if (kafka_unavailable_ || stopping_ || connected_ || connection_failed_ ||
            cache_control_c_ || !cache_available_ || !cache_ || !cache_enabled_) {
            break;
        }
        std::vector<std::string> batch;
        batch.reserve(kCachePumpBatch);
        while (batch.size() < kCachePumpBatch) {
            if (!resend_.empty()) {
                batch.push_back(std::move(resend_.front()));
                resend_.pop_front();
                continue;
            }
            std::string queued;
            if (!queue_.pop(queued)) {
                break;
            }
            batch.push_back(std::move(queued));
        }
        if (batch.empty()) {
            break;
        }
        const bool drained_after_batch = resend_.empty() && queue_.empty();
        pump_payloads_ += batch.size();
        lock.unlock();

        std::uint64_t appended = 0;
        std::uint64_t dropped = 0;
        std::uint64_t no_space = 0;
        std::size_t requeue_from = batch.size();
        for (std::size_t index = 0; index < batch.size(); ++index) {
            std::uint64_t sequence = 0;
            std::string append_error;
            const cache::AppendStatus status =
                cache_->append(batch[index], sequence, append_error);
            if (status == cache::AppendStatus::kOk) {
                ++appended;
                continue;
            }
            if (status == cache::AppendStatus::kNoSpace) {
                // Bounded eviction could not free space without deleting the
                // open segment; drop new events (audited by the cache) but
                // keep draining the rest of the queue the same way.
                ++no_space;
                continue;
            }
            if (status == cache::AppendStatus::kInvalid) {
                ++dropped;
                continue;
            }
            unavailable = true;
            requeue_from = index;
            break;
        }
        const bool store_available = cache_->available();
        const std::string store_reason = cache_->unavailable_reason();
        if (!unavailable && store_available && appended > 0 && drained_after_batch) {
            // Make everything already handed to the cache deliverable even if
            // the writer crashes before the next rotation threshold.
            std::string commit_error;
            (void)cache_->commit_open(commit_error);
        }
        const cache::CacheStats after_stats = cache_->stats();
        const bool after_available = cache_->available();
        const std::string after_reason = cache_->unavailable_reason();

        lock.lock();
        pump_payloads_ -= batch.size();
        cache_stats_ = after_stats;
        if (appended > 0) {
            appended_total += appended;
        }
        if (dropped > 0 || no_space > 0) {
            dropped_total += dropped + no_space;
        }
        if (unavailable) {
            if (kafka_unavailable_) {
                // C arrived while the batch was on disk: the cache never
                // keeps these frames (C drops), and the batch must not leak
                // back into the memory queue after enter C cleared it.
                dropped_c_state_ +=
                    static_cast<std::uint64_t>(batch.size() - requeue_from);
            } else {
                // The tail was not written: put it back in order for the
                // bounded in-memory fallback. No plaintext fallback exists.
                for (std::size_t index = batch.size(); index-- > requeue_from;) {
                    resend_.push_front(std::move(batch[index]));
                }
            }
        }
        if ((unavailable || !after_available) && cache_available_) {
            cache_available_ = false;
            ++cache_unavailable_events_;
            cache_retry_after_ = Clock::now() + kCacheReopenInterval;
            const auto now = Clock::now();
            if (cache_degrade_audit_at_.time_since_epoch().count() == 0 ||
                now - cache_degrade_audit_at_ >= kCacheDegradeAuditInterval) {
                cache_degrade_audit_at_ = now;
                queue_audit_locked("CACHE_DEGRADED",
                                   "reason=" + sanitize_detail(
                                                   after_reason.empty() ? store_reason
                                                                        : after_reason) +
                                       " " + cache_detail_locked());
            }
        }
        cv_.notify_all();
        if (unavailable || !after_available || !store_available || kafka_unavailable_ ||
            stopping_ || cache_control_c_) {
            break;
        }
        if (batch.size() < kCachePumpBatch) {
            break;
        }
    }

    if (appended_total > 0) {
        const auto now = Clock::now();
        if (last_cache_store_audit_.time_since_epoch().count() == 0 ||
            now - last_cache_store_audit_ >= kCacheStoreAuditInterval) {
            last_cache_store_audit_ = now;
            queue_audit_locked("CACHE_STORED",
                               "appended=" + std::to_string(appended_total) + " " +
                                   cache_detail_locked());
        }
    }
    if (dropped_total > 0) {
        ++cache_drop_audit_events_;
        if (cache_drop_audit_events_ == 1 || cache_drop_audit_events_ % 64 == 0) {
            queue_audit_locked("CACHE_DROP_NEW",
                               "dropped=" + std::to_string(dropped_total) + " " +
                                   cache_detail_locked());
        }
    }
    refresh_cache_stats_locked();
}

void UdsClient::wait_for_backoff(std::unique_lock<std::mutex>& lock,
                                 std::uint64_t backoff_ms) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(
                                            std::min<std::uint64_t>(backoff_ms, 600000ULL));
    while (!stopping_ && !kafka_unavailable_) {
        // Refresh the SPK-04 control view before pumping: a fresh control C
        // must suppress this round of disk writes (cache_pump re-checks the
        // state before every batch as well).
        classify_b_locked(lock, "backoff");
        if (stopping_ || kafka_unavailable_) {
            return;
        }
        cache_pump(lock);
        if (stopping_ || kafka_unavailable_) {
            return;
        }
        const auto now = Clock::now();
        if (now >= deadline) {
            return;
        }
        auto slice_end = deadline;
        const auto slice = now + milliseconds(std::max(config_.cache_state_check_ms, 10));
        if (slice < slice_end) {
            slice_end = slice;
        }
        cv_.wait_until(lock, slice_end, [this] {
            if (stopping_ || kafka_unavailable_) {
                return true;
            }
            return cache_available_ && !cache_control_c_ &&
                   (!queue_.empty() || !resend_.empty());
        });
    }
}

void UdsClient::load_replay_segment(std::unique_lock<std::mutex>& lock) {
    if (!cache_ || !cache_available_ || replay_.active || replay_loading_) {
        return;
    }
    replay_loading_ = true;
    lock.unlock();

    std::string error;
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    // The cache returns the per-stream sequences for completeness only; replay
    // order is the on-disk record order, so they are not kept in ReplayState.
    std::vector<std::uint64_t> sequences;
    bool committed = false;
    {
        std::string commit_error;
        committed = cache_->commit_open(commit_error);
        if (!committed) {
            error = commit_error;
        }
    }
    cache::LoadStatus status = cache::LoadStatus::kError;
    if (committed) {
        status = cache_->load_next_undelivered(segment_id, payloads, sequences, error);
    }
    const cache::CacheStats stats = cache_->stats();
    const bool store_available = cache_->available();
    const std::string reason = cache_->unavailable_reason();

    lock.lock();
    replay_loading_ = false;
    cache_stats_ = stats;
    if (stopping_ || kafka_unavailable_) {
        // C arrived while the segment was being read/committed. The segment
        // stays on disk undelivered; nothing may be marked delivered in C.
        return;
    }
    if (!store_available && cache_available_) {
        cache_available_ = false;
        ++cache_unavailable_events_;
        cache_retry_after_ = Clock::now() + kCacheReopenInterval;
        queue_audit_locked("CACHE_DEGRADED",
                           "reason=" + sanitize_detail(reason) + " " +
                               cache_detail_locked());
        return;
    }
    if (status == cache::LoadStatus::kLoaded) {
        replay_ = ReplayState{};
        replay_.active = true;
        replay_.segment_id = segment_id;
        replay_.payloads = std::move(payloads);
        cache_drain_episode_ = true;
        drain_retry_after_ = Clock::time_point{};
        queue_audit_locked("CACHE_DRAIN_START",
                           "segment=" + std::to_string(segment_id) +
                               " records=" + std::to_string(replay_.payloads.size()) +
                               " " + cache_detail_locked());
        cv_.notify_all();
        return;
    }
    if (status == cache::LoadStatus::kNone) {
        if (cache_drain_episode_) {
            cache_drain_episode_ = false;
            queue_audit_locked("CACHE_DRAIN_COMPLETE",
                               "segments=" +
                                   std::to_string(cache_drain_delivered_segments_) +
                                   " records=" +
                                   std::to_string(cache_drain_delivered_records_) +
                                   " " + cache_detail_locked());
        }
        return;
    }
    if (status == cache::LoadStatus::kCorrupt) {
        // The store already removed and audited the corrupt segment; try the
        // next one immediately.
        drain_retry_after_ = Clock::now();
        return;
    }
    // kError: keep the committed segment and retry later. Nothing is dropped.
    drain_retry_after_ = Clock::now() + milliseconds(config_.cache_state_check_ms);
    const auto now = Clock::now();
    if (replay_failure_audit_at_.time_since_epoch().count() == 0 ||
        now - replay_failure_audit_at_ >= std::chrono::seconds(1)) {
        replay_failure_audit_at_ = now;
        queue_audit_locked("CACHE_DRAIN_FAILED",
                           "stage=load reason=" + sanitize_detail(error) + " " +
                               cache_detail_locked());
    }
}

void UdsClient::abort_replay_locked(const std::string& stage, const std::string& detail) {
    if (!replay_.active) {
        return;
    }
    const std::uint64_t segment_id = replay_.segment_id;
    // Never mark the segment delivered: it stays on disk and is retried. Back
    // off so a permanently undeliverable segment cannot spin the sender.
    replay_ = ReplayState{};
    drain_retry_after_ = Clock::now() + kCacheReopenInterval;
    queue_audit_locked("CACHE_DRAIN_ABORT",
                       "segment=" + std::to_string(segment_id) + " stage=" + stage +
                           " reason=" + sanitize_detail(detail) + " " +
                           cache_detail_locked());
}

void UdsClient::take_shutdown_payloads_locked(std::vector<std::string>& out) {
    std::vector<std::pair<std::uint64_t, std::string>> ordered;
    ordered.reserve(inflight_.size() + 1U);
    for (auto& entry : inflight_) {
        if (entry.second.from_cache) {
            continue;
        }
        ordered.emplace_back(entry.first, entry.second.payload);
    }
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& left, const auto& right) { return left.first < right.first; });
    for (auto& entry : ordered) {
        out.push_back(std::move(entry.second));
    }
    inflight_.clear();
    inflight_bytes_ = 0;
    if (backpressure_) {
        if (!backpressure_->from_cache) {
            out.push_back(std::move(backpressure_->payload));
        }
        backpressure_.reset();
    }
    while (!resend_.empty()) {
        out.push_back(std::move(resend_.front()));
        resend_.pop_front();
    }
    std::string queued;
    while (queue_.pop(queued)) {
        out.push_back(std::move(queued));
    }
    // Cached records stay in their committed segments and are drained on the
    // next start; they are not lost and must not be double-appended.
    replay_ = ReplayState{};
    replay_loading_ = false;
}

UdsClient::FileStamp UdsClient::stat_state_file() const {
    FileStamp stamp;
    if (config_.state_file.empty()) {
        return stamp;
    }
    if (config_.state_stat_hook) {
        std::int64_t mtime_ns = 0;
        if (config_.state_stat_hook(config_.state_file, mtime_ns)) {
            stamp.valid = true;
            stamp.mtime_ns = mtime_ns;
        }
        return stamp;
    }
    struct stat info {};
    if (::stat(config_.state_file.c_str(), &info) != 0) {
        return stamp;
    }
    stamp.valid = true;
#if defined(__APPLE__)
    stamp.mtime_ns = static_cast<std::int64_t>(info.st_mtimespec.tv_sec) * 1000000000LL +
                     static_cast<std::int64_t>(info.st_mtimespec.tv_nsec);
#else
    stamp.mtime_ns = static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1000000000LL +
                     static_cast<std::int64_t>(info.st_mtim.tv_nsec);
#endif
    return stamp;
}

bool UdsClient::read_state_file(std::string& out) const {
    if (config_.state_file.empty()) {
        return false;
    }
    std::ifstream input(config_.state_file, std::ios::binary);
    if (!input) {
        return false;
    }
    out.assign(64U * 1024U, '\0');
    input.read(out.data(), static_cast<std::streamsize>(out.size()));
    const std::streamsize read_bytes = input.gcount();
    if (read_bytes <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<std::size_t>(read_bytes));
    return true;
}

void UdsClient::capture_c_entry_stamp() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!kafka_unavailable_ || !c_entry_stamp_pending_) {
            return;
        }
    }
    // Filesystem access happens here, on the sender thread and outside mu_.
    const FileStamp stamp = stat_state_file();
    const std::int64_t wall_ns = wall_clock_ns();
    std::lock_guard<std::mutex> lock(mu_);
    if (kafka_unavailable_ && c_entry_stamp_pending_) {
        c_entry_stamp_ = stamp;
        c_entry_wall_ns_ = wall_ns;
        c_entry_stamp_pending_ = false;
    }
}

bool UdsClient::check_state_recovery() {
    FileStamp entry_stamp;
    std::int64_t entry_wall_ns = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!kafka_unavailable_ || c_entry_stamp_pending_) {
            return false;
        }
        entry_stamp = c_entry_stamp_;
        entry_wall_ns = c_entry_wall_ns_;
    }
    if (config_.state_file.empty()) {
        return false;
    }
    const FileStamp now = stat_state_file();
    if (!now.valid) {
        return false;
    }
    if (entry_stamp.valid) {
        if (now.mtime_ns <= entry_stamp.mtime_ns) {
            return false;
        }
    } else if (now.mtime_ns < entry_wall_ns - 2000000000LL) {
        return false;
    }

    std::string text;
    if (!read_state_file(text)) {
        return false;
    }
    std::string state;
    if (!json_string_field(text, "state", state)) {
        return false;
    }
    return state == "A";
}

void UdsClient::queue_audit_locked(const std::string& event, const std::string& detail) {
    if (audit_outbox_.size() >= audit_outbox_limit_) {
        ++audit_dropped_;
        return;
    }
    std::string line = "stream=" + config_.stream + " event=" + event;
    if (!detail.empty()) {
        line.push_back(' ');
        line += sanitize_detail(detail, 512);
    }
    audit_outbox_.push_back(std::move(line));
}

void UdsClient::flush_audits() {
    std::deque<std::string> lines;
    {
        std::lock_guard<std::mutex> lock(mu_);
        lines.swap(audit_outbox_);
    }
    if (lines.empty()) {
        return;
    }
    std::lock_guard<std::mutex> audit_lock(audit_mu_);
    if (!audit_sink_) {
        return;
    }
    for (const std::string& line : lines) {
        audit_sink_(line);
    }
}

std::string UdsClient::cache_detail_locked() const {
    std::string detail;
    detail.reserve(240);
    if (!cache_enabled_) {
        detail += "cache=off";
        return detail;
    }
    detail += cache_available_ ? "cache=on" : "cache=degraded";
    detail += " cache_segments=" + std::to_string(cache_stats_.undelivered_segments);
    detail += " cache_bytes=" + std::to_string(cache_stats_.undelivered_bytes);
    detail += " cache_events=" + std::to_string(cache_stats_.undelivered_events);
    detail += " cache_open_bytes=" + std::to_string(cache_stats_.open_bytes);
    detail += " cache_oldest_observed_ms=" +
              std::to_string(cache_stats_.oldest_undelivered_observed_ms);
    detail += " cache_dropped_new=" + std::to_string(cache_stats_.dropped_new_events);
    detail += " cache_evicted_undelivered=" +
              std::to_string(cache_stats_.evicted_undelivered_segments);
    detail += " cache_evicted_events=" +
              std::to_string(cache_stats_.evicted_undelivered_events);
    detail += " cache_corrupt=" + std::to_string(cache_stats_.corrupt_segments);
    detail += " cache_appended=" + std::to_string(cache_stats_.appended_events);
    detail += " classified_b=" + std::to_string(classified_b_events_);
    detail += " control_c=" + std::to_string(cache_control_c_ ? 1 : 0);
    detail += " drain_segments=" + std::to_string(cache_drain_delivered_segments_);
    detail += " drain_records=" + std::to_string(cache_drain_delivered_records_);
    detail += " cache_unavailable_events=" + std::to_string(cache_unavailable_events_);
    return detail;
}

std::string UdsClient::stats_detail_locked() const {
    std::string detail;
    detail.reserve(520);
    detail += "state=";
    if (kafka_unavailable_) {
        detail += "C";
    } else if (connected_) {
        detail += "A";
    } else {
        detail += "B";
    }
    detail += " queue=" + std::to_string(queue_.count()) + "/" +
              std::to_string(queue_.max_count());
    detail += " queue_bytes=" + std::to_string(queue_.bytes()) + "/" +
              std::to_string(queue_.max_bytes());
    detail += " inflight=" + std::to_string(inflight_.size()) + "/" +
              std::to_string(config_.max_inflight_frames);
    detail += " inflight_bytes=" + std::to_string(inflight_bytes_);
    detail += " enqueued=" + std::to_string(queue_.enqueued());
    detail += " sent=" + std::to_string(sent_frames_);
    detail += " acked=" + std::to_string(acked_frames_);
    detail += " dropped_queue=" + std::to_string(queue_.dropped_count());
    detail += " dropped_queue_bytes=" + std::to_string(queue_.dropped_bytes());
    detail += " dropped_c=" + std::to_string(dropped_c_state_);
    detail += " dropped_finish=" + std::to_string(dropped_finish_);
    detail += " dropped_invalid=" + std::to_string(dropped_invalid_);
    detail += " dropped_oversize=" + std::to_string(dropped_oversize_);
    detail += " connects=" + std::to_string(connects_);
    detail += " connect_failures=" + std::to_string(connect_failures_);
    detail += " backpressure_retries=" + std::to_string(backpressure_retries_);
    detail += " protocol_errors=" + std::to_string(protocol_errors_);
    detail += " c_events=" + std::to_string(kafka_unavailable_events_);
    detail += " c_recoveries=" + std::to_string(recovery_events_);
    detail += " stopping_events=" + std::to_string(connector_stopping_events_);
    detail += " half_frames=" + std::to_string(half_frames_);
    detail += " requeued=" + std::to_string(requeued_frames_);
    detail += " audit_dropped=" + std::to_string(audit_dropped_);
    detail.push_back(' ');
    detail += cache_detail_locked();
    return detail;
}

}  // namespace writer
}  // namespace probe
