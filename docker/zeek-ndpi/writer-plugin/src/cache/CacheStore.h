// SPK-04 egress disk cache (segmented, encrypted, crash-safe).
//
// This is the first slice of the shared egress cache library described in
// src/egress/cache/DESIGN.md. It lives under the writer plugin because the
// Zeek image build context is docker/zeek-ndpi/ and cannot see src/egress/;
// the interface is intentionally Zeek-free so it can be extracted later.
//
// On-disk model (per writer stream):
//
//   <directory>/
//     manifest                 atomic text manifest (tmp + fsync + rename)
//     seg-<id>.open            segment being appended (never delivered)
//     seg-<id>.seg             committed segment (deliverable)
//
// Segment states:
//   open       appended but not committed. A crash discards it (truncate /
//              unlink); it is never replayed and never counted as delivered.
//   committed  fsynced, renamed and listed in the manifest. Deliverable.
//   delivered  acknowledged by the connector. Normal cleanup deletes it;
//              the state only lingers if an unlink failed or after a crash.
//
// Encryption: AES-256-GCM with a random DEK per segment. The DEK is wrapped
// by the KEK (32-byte file or test injection) and stored in the segment
// header together with key_id = SHA-256(KEK)[0..8]. Records carry random
// nonces. There is no plaintext downgrade path.
//
// Eviction (DESIGN §4, bounded delivery):
//   1. normal cleanup only deletes delivered segments;
//   2. under space pressure, delete the oldest committed+delivered segments;
//   3. then evict the oldest committed+undelivered segments and audit
//      CACHE_EVICT_UNDELIVERED (count + oldest observed_at);
//   4. if only open segments remain (or space is still short), stop writing,
//      drop new events and audit CACHE_DROP_NEW;
//   5. the open segment is never deleted and capture is never back-pressured.
//
// Threading: one CacheStore belongs to one UdsClient. All mutating calls are
// made from that client's sender thread (and from finish() after the sender
// has joined); stats() is safe to call from another thread because counters
// are atomics.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace probe {
namespace egress {
namespace cache {

inline constexpr std::size_t kMaxPayloadBytes = 1024U * 1024U;

struct CacheConfig {
    // Full per-stream segment directory, e.g.
    // /xbits/data/cache/kafka-logs-push/zeek/conn
    std::string directory;

    // KEK file: 32 bytes, mode without world access (0600/0640).
    std::string key_file;

    // Test seam: a 32-byte key supplied directly. Never set from the script
    // config so the key cannot leak through Zeek's filter config table.
    std::string injected_key;

    // Soft budget for this directory. Eviction starts when appending would
    // exceed it. The number is provisional: combined watermark values are
    // still WP0 work (DESIGN §5).
    std::size_t max_bytes = 64U * 1024U * 1024U;

    // Segment rotation thresholds. A segment commits once either is reached.
    std::size_t segment_bytes = 1U * 1024U * 1024U;
    std::size_t segment_events = 4096;

    // Keep at least this much free space on the cache filesystem. 0 disables
    // the statvfs check (tests).
    std::size_t min_free_bytes = 64U * 1024U * 1024U;

    // Test seam: overrides the directory fsync that follows a successful
    // manifest rename. Returning false simulates "rename is visible, fsync
    // failed" without permission tricks. Production leaves this empty (the
    // script config never sets it); the store then calls fsync_directory().
    std::function<bool(const std::string& directory)> manifest_dir_fsync;
};

struct CacheStats {
    bool available = false;
    std::uint64_t appended_events = 0;
    std::uint64_t appended_bytes = 0;
    std::uint64_t undelivered_segments = 0;
    std::uint64_t undelivered_bytes = 0;
    std::uint64_t undelivered_events = 0;
    std::uint64_t open_bytes = 0;
    std::uint64_t oldest_undelivered_observed_ms = 0;
    std::uint64_t delivered_segments = 0;
    std::uint64_t delivered_events = 0;
    std::uint64_t evicted_delivered_segments = 0;
    std::uint64_t evicted_undelivered_segments = 0;
    std::uint64_t evicted_undelivered_events = 0;
    std::uint64_t dropped_new_events = 0;
    std::uint64_t dropped_new_bytes = 0;
    std::uint64_t corrupt_segments = 0;
    std::uint64_t unavailable_events = 0;
};

enum class AppendStatus {
    kOk,
    // No space could be freed without deleting the open segment; the event
    // was dropped (CACHE_DROP_NEW) and the caller must not retry it.
    kNoSpace,
    // Cache disabled (key/disk/permission failure); the caller falls back to
    // bounded memory.
    kUnavailable,
    // Payload rejected before touching disk (empty/oversize).
    kInvalid,
};

enum class LoadStatus {
    kLoaded,
    // No committed undelivered segment remains.
    kNone,
    // The next segment was corrupt and has been removed (audited); the
    // caller may immediately try the next one.
    kCorrupt,
    // I/O or manifest failure; the caller should retry later.
    kError,
};

class CacheStore {
public:
    using AuditFn = std::function<void(const std::string& event, const std::string& detail)>;

    CacheStore(CacheConfig config, AuditFn audit);
    ~CacheStore();

    CacheStore(const CacheStore&) = delete;
    CacheStore& operator=(const CacheStore&) = delete;

    // Creates/validates the directory, loads the KEK, recovers committed
    // segments and discards open/orphan data. Returns false and leaves the
    // store unavailable on any key/disk/permission failure. Manifest read
    // errors fail closed (nothing is deleted); only a missing or corrupt
    // manifest resets the directory. May be retried on the same object after
    // a failure (recovery rebuilds all state from disk). Never falls back to
    // plaintext.
    bool open(std::string& error);

    bool available() const noexcept { return available_.load(std::memory_order_relaxed); }
    const std::string& unavailable_reason() const noexcept { return unavailable_reason_; }
    const std::string& directory() const noexcept { return config_.directory; }

    CacheStats stats() const;

    // Appends one event, assigning the next per-stream sequence. The segment
    // is committed lazily when a rotation threshold is reached (or on
    // commit_open()/close()).
    AppendStatus append(std::string_view payload, std::uint64_t& sequence,
                        std::string& error);

    // Commits the open segment, making it deliverable. No-op when empty.
    bool commit_open(std::string& error);

    // True when at least one committed, undelivered segment is known.
    bool has_undelivered() const { return !undelivered_order_.empty(); }

    // Loads (verifies + decrypts) the oldest committed, undelivered segment.
    // On kCorrupt the segment has already been removed and audited.
    LoadStatus load_next_undelivered(std::uint64_t& segment_id,
                                     std::vector<std::string>& payloads,
                                     std::vector<std::uint64_t>& sequences,
                                     std::string& error);

    // Marks a segment delivered: manifest state first, then unlink and
    // manifest cleanup. On failure the segment stays on disk and can be
    // retried; nothing is lost.
    bool mark_delivered(std::uint64_t segment_id, std::string& error);

    // Graceful shutdown: commits the complete open-segment prefix even when
    // the store is unavailable and reaps delivered segments. A tail that
    // cannot be committed is counted as dropped and audited
    // (CACHE_OPEN_TAIL_LOST) instead of disappearing silently. Crash
    // semantics are the destructor's (close the fd without committing, so
    // the open tail is discarded on the next open).
    void close();

    bool closed() const noexcept { return closed_; }

    // Exposed for white-box storage tests and crash simulation.
    static std::string manifest_path(const std::string& directory);

private:
    struct SegmentMeta {
        std::uint64_t id = 0;
        bool delivered = false;
        std::uint64_t file_bytes = 0;
        std::uint64_t events = 0;
        std::uint64_t first_sequence = 0;
        std::uint64_t last_sequence = 0;
        std::uint64_t oldest_observed_ms = 0;
        std::uint64_t newest_observed_ms = 0;
        std::string key_id;
        std::string sha256;
    };

    struct Manifest {
        std::uint64_t next_segment = 1;
        std::uint64_t next_sequence = 1;
        std::string key_id;
        std::map<std::uint64_t, SegmentMeta> segments;
    };

    // Manifest classification. Missing and corrupt manifests may be reset
    // (with an audit); an I/O error must fail closed and keep every file so
    // a transient EMFILE/EIO/EACCES cannot destroy undelivered events.
    enum class ManifestStatus {
        kLoaded,
        kMissing,
        kCorrupt,
        kIoError,
    };

    // Manifest write outcome. kFailed means the rename did not happen: the
    // old manifest is still authoritative and rotate_locked() may roll the
    // segment back to `.open`. kDirFsyncFailed means the rename already
    // succeeded (the new manifest is what readers see) and only its directory
    // entry durability is in doubt; callers must treat the new state as
    // committed and audit CACHE_MANIFEST_DIR_FSYNC_FAILED instead of rolling
    // back (rolling back would leave the manifest pointing at an `.open`).
    enum class ManifestWriteStatus {
        kOk,
        kFailed,
        kDirFsyncFailed,
    };

    bool load_key(std::string& key, std::string& error);
    ManifestStatus load_manifest(Manifest& manifest, std::string& error);
    ManifestWriteStatus write_manifest(std::string& error);
    // Manifest body including a segment that is durable on disk but not yet
    // published in segments_ (rotate_locked's commit point).
    std::string manifest_text(const SegmentMeta* pending) const;
    ManifestWriteStatus write_manifest(const SegmentMeta* pending, std::string& error);
    bool recover(std::string& error);

    bool open_segment(std::string& error);
    bool write_record(std::string_view payload, std::uint64_t observed_ms,
                      std::uint64_t sequence, std::string& error);
    bool rotate_locked(std::string& error);
    // Rolls a renamed-but-unmanifested segment back to its `.open` name and
    // reopens the append fd so a later rotate/close can retry it. Returns
    // false when the rename itself cannot be undone.
    bool rollback_commit_locked(std::uint64_t id, std::string& error);
    // Handles a failure after the segment rename. Rolls the file back for a
    // retry; if that is impossible, counts the whole segment as dropped,
    // audits events/bytes and removes the file so recovery can never discard
    // it uncounted. Always returns false with `error` set.
    bool abort_commit_locked(std::uint64_t id, std::uint64_t events,
                             std::uint64_t bytes, const std::string& reason,
                             std::string& error);
    // Parses and decrypts an in-memory segment. payloads/sequences may be
    // null when only the record count is needed (orphan accounting).
    LoadStatus decode_segment(const std::string& data, std::uint64_t segment_id,
                              std::vector<std::string>* payloads,
                              std::vector<std::uint64_t>* sequences,
                              std::uint64_t& events, std::string& error);
    // Closes the open fd and clears every open-segment counter/DEK.
    void reset_open_state();
    // Counts the current open segment as dropped and audits
    // CACHE_OPEN_TAIL_LOST; used when a tail can never be committed.
    void account_lost_open_tail(const std::string& reason);
    bool make_room(std::size_t projected_bytes, std::string& error);
    bool delete_segment(SegmentMeta meta, bool delivered, bool count_evicted,
                        std::string& error);
    bool needs_space(std::size_t projected_bytes) const;
    std::uint64_t filesystem_free_bytes() const;

    LoadStatus read_segment(const SegmentMeta& meta, std::vector<std::string>& payloads,
                            std::vector<std::uint64_t>& sequences, std::string& error);
    std::string segment_path(std::uint64_t segment_id, bool open) const;

    void publish_stats() const;
    void audit(const std::string& event, const std::string& detail) const;
    void mark_unavailable(const std::string& reason, const std::string& error);

    CacheConfig config_;
    AuditFn audit_;
    std::string key_;
    std::string key_id_;
    std::uint64_t next_segment_ = 1;
    std::uint64_t next_sequence_ = 1;
    std::map<std::uint64_t, SegmentMeta> segments_;
    std::vector<std::uint64_t> undelivered_order_;
    std::uint64_t undelivered_bytes_ = 0;
    std::uint64_t undelivered_events_ = 0;

    // Open (uncommitted) segment.
    int open_fd_ = -1;
    std::uint64_t open_id_ = 0;
    std::uint64_t open_bytes_ = 0;
    std::uint64_t open_events_ = 0;
    std::uint64_t open_first_sequence_ = 0;
    std::uint64_t open_last_sequence_ = 0;
    std::uint64_t open_oldest_observed_ms_ = 0;
    std::uint64_t open_newest_observed_ms_ = 0;
    std::string open_dek_;
    // Set when a failed record write could not be truncated away; the open
    // segment must then never be committed (its tail is not a whole record).
    bool open_uncommittable_ = false;

    bool opened_ = false;
    bool closed_ = false;
    bool unavailable_reported_ = false;
    std::uint64_t total_segment_bytes_ = 0;

    // Rate limiting for repeated space-drop audits.
    std::uint64_t last_drop_audit_events_ = 0;
    mutable std::atomic<std::uint64_t> stat_statvfs_failures_{0};

    mutable std::atomic<bool> available_{false};
    mutable std::atomic<std::uint64_t> stat_appended_events_{0};
    mutable std::atomic<std::uint64_t> stat_appended_bytes_{0};
    mutable std::atomic<std::uint64_t> stat_undelivered_segments_{0};
    mutable std::atomic<std::uint64_t> stat_undelivered_bytes_{0};
    mutable std::atomic<std::uint64_t> stat_undelivered_events_{0};
    mutable std::atomic<std::uint64_t> stat_open_bytes_{0};
    mutable std::atomic<std::uint64_t> stat_oldest_undelivered_ms_{0};
    mutable std::atomic<std::uint64_t> stat_delivered_segments_{0};
    mutable std::atomic<std::uint64_t> stat_delivered_events_{0};
    mutable std::atomic<std::uint64_t> stat_evicted_delivered_{0};
    mutable std::atomic<std::uint64_t> stat_evicted_undelivered_{0};
    mutable std::atomic<std::uint64_t> stat_evicted_undelivered_events_{0};
    mutable std::atomic<std::uint64_t> stat_dropped_new_{0};
    mutable std::atomic<std::uint64_t> stat_dropped_new_bytes_{0};
    mutable std::atomic<std::uint64_t> stat_corrupt_segments_{0};
    mutable std::atomic<std::uint64_t> stat_unavailable_events_{0};

    std::string unavailable_reason_;
};

// Parses the Zeek JSON "ts" field into epoch milliseconds. Returns 0 when the
// payload has no usable timestamp (the cache still stores the event).
std::uint64_t parse_observed_ms(std::string_view payload);

}  // namespace cache
}  // namespace egress
}  // namespace probe
