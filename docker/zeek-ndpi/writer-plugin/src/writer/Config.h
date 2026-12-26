// SPK-01 writer client configuration shared by the Zeek backend and the
// Zeek-independent unit tests. Values default in C++ and may be overridden
// through the log filter's `config` table (ProbeWriter::filter_config()).

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace probe {
namespace writer {

struct UdsClientConfig {
    // Agent socket owned by probe-connector (writer is the client).
    std::string socket_path;

    // Log stream name carried in every frame ("conn", "http", ...).
    std::string stream;

    // Bounded per-stream queue. When either limit would be exceeded the
    // writer drops the new record and audits the counter; it never blocks
    // Zeek's logging thread and never touches disk.
    std::size_t queue_capacity = 8192;
    std::size_t queue_bytes = 16U * 1024U * 1024U;

    // Frames written but not yet ACKed. This bounds memory when a slow
    // connector stops reading; the queue fills and drops new records.
    std::size_t max_inflight_frames = 64;
    std::size_t max_inflight_bytes = 8U * 1024U * 1024U;

    // Reconnect backoff (exponential, capped).
    int reconnect_initial_ms = 100;
    int reconnect_max_ms = 5000;

    // Bounded non-blocking connect. Zeek's logging thread never connects.
    int connect_timeout_ms = 1000;

    // A send that cannot make progress for this long is treated as a
    // connector failure: close, requeue unacked frames, reconnect.
    int write_stall_timeout_ms = 5000;

    // SPK-04 control state file used only to leave the C state after a
    // KAFKA_UNAVAILABLE error frame. Empty disables recovery detection.
    std::string state_file;
    int state_poll_ms = 500;

    // Test seam only (never set from the script config): when set, replaces
    // ::stat() for the state file. Returning false means "cannot stat".
    std::function<bool(const std::string& path, std::int64_t& mtime_ns)>
        state_stat_hook;

    // How long DoFinish() waits for the in-memory queue and unacked frames
    // to drain before dropping them (bounded, never unbounded on shutdown).
    int flush_timeout_ms = 2000;

    // Periodic audit/stat line interval. 0 disables periodic lines (the
    // final line is always emitted).
    int audit_interval_ms = 5000;

    // ---- SPK-04 disk cache (B state only) ------------------------------
    //
    // The cache is written only after a data-plane failure without
    // KAFKA_UNAVAILABLE (B). C never touches the cache. Missing/wrong KEK,
    // permission or I/O errors disable the cache; there is no plaintext
    // fallback and the writer degrades to the bounded in-memory queue.
    //
    // These options are parsed from the filter config when present. The
    // bundled probe-writer.zeek script does not expose them yet (that file is
    // outside this change); production uses the defaults below and tests use
    // the C++ struct directly.
    bool cache_enabled = true;
    std::string cache_root = "/xbits/data/cache/kafka-logs-push";
    std::string cache_key_file = "/xbits/etc/probe/cache-key";
    std::size_t cache_max_bytes = 64U * 1024U * 1024U;
    std::size_t cache_segment_bytes = 1U * 1024U * 1024U;
    std::size_t cache_segment_events = 4096;
    std::size_t cache_min_free_bytes = 64U * 1024U * 1024U;

    // B/C classification from the SPK-04 control state file: entries older
    // than state_max_age_ms are "unknown" (B caches; CLASSIFIED_B records
    // control=unknown); a fresh C suppresses caching. Re-read at most every
    // cache_state_check_ms while in B.
    int state_max_age_ms = 3000;
    int cache_state_check_ms = 500;

    // Test seam only (never set from the script config): 32-byte KEK.
    std::string cache_kek;
};

// Fills defaults, applies the string map from the Zeek filter config, and
// validates ranges/paths. Returns false with a human readable error.
bool parse_client_config(const std::map<std::string, std::string>& values,
                         const std::string& stream, UdsClientConfig& out,
                         std::string& error);

// 1..255 bytes of ASCII letters/digits/'.'/'_'/'-' (same rule as connector).
bool valid_stream_name(const std::string& name) noexcept;

bool valid_absolute_path(const std::string& path) noexcept;

}  // namespace writer
}  // namespace probe
