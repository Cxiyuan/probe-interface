// Unit tests for the SPK-04 egress disk cache (format, recovery, eviction,
// key handling, at-rest encryption). Runs on Linux CI only.

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include "cache/CacheStore.h"
#include "test_support.h"

namespace {

namespace cache = probe::egress::cache;

constexpr const char* kTestKek = "0123456789abcdef0123456789abcdef";
constexpr const char* kOtherKek = "fedcba9876543210fedcba9876543210";

cache::CacheConfig make_config(const std::string& root) {
    cache::CacheConfig config;
    config.directory = root + "/cache/zeek/conn";
    config.injected_key = kTestKek;
    config.key_file = root + "/does-not-exist.key";
    config.max_bytes = 8U * 1024U * 1024U;
    config.segment_bytes = 1024U * 1024U;
    config.segment_events = 4096;
    config.min_free_bytes = 0;
    return config;
}

std::function<void(const std::string&, const std::string&)> audit_to(
    test::AuditCapture& capture) {
    return [sink = capture.sink()](const std::string& event, const std::string& detail) {
        sink(event + " " + detail);
    };
}

std::vector<std::string> segment_files(const std::string& directory) {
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
            names.push_back(name);
        }
        it.increment(error);
        if (error) {
            break;
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::string read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    test::require(input.good(), "cannot read " + path);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

void write_file(const std::string& path, std::string_view bytes, mode_t mode = 0600) {
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        test::require(out.good(), "cannot create " + path);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        out.close();
        test::require(out.good(), "cannot write " + path);
    }
    test::require(::chmod(path.c_str(), mode) == 0, "cannot chmod " + path);
}

mode_t file_mode(const std::string& path) {
    struct stat info {};
    test::require(::stat(path.c_str(), &info) == 0, "cannot stat " + path);
    return info.st_mode & 0777;
}

// Exactly 100 bytes, unique prefix, so segment sizes are deterministic:
// header 80 + record 52 + 100 = 232 bytes per one-event segment.
std::string make_payload(int index) {
    const std::string tag = "evt-" + std::to_string(index) + "-";
    if (tag.size() >= 100) {
        return tag;
    }
    return tag + std::string(100 - tag.size(), 'x');
}

std::uint64_t append_ok(cache::CacheStore& store, const std::string& payload,
                        std::uint64_t expected_sequence) {
    std::uint64_t sequence = 0;
    std::string error;
    test::require_eq(store.append(payload, sequence, error), cache::AppendStatus::kOk,
                     "append failed: " + error);
    test::require_eq(sequence, expected_sequence, "assigned sequence");
    return sequence;
}

TEST_CASE(cache_append_commit_recover_and_deliver) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    const std::string p1 = make_payload(1);
    const std::string p2 = make_payload(2);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        test::require(store.available(), "store must be available");
        test::require_eq(store.stats().appended_events, std::uint64_t{0}, "initial events");

        append_ok(store, p1, 1);
        append_ok(store, p2, 2);
        const auto open_files = segment_files(config.directory);
        test::require_eq(open_files.size(), std::size_t{1}, "open segment count");
        test::require(open_files[0].find(".open") != std::string::npos,
                      "segment must stay open until commit");
        test::require(store.stats().open_bytes > 0, "open bytes not published");
        test::require(!store.has_undelivered(), "open data is not deliverable yet");

        test::require(store.commit_open(error), "commit failed: " + error);
        const auto committed = segment_files(config.directory);
        test::require_eq(committed.size(), std::size_t{1}, "committed segment count");
        test::require(committed[0].find(".seg") != std::string::npos,
                      "committed segment suffix");
        const std::string manifest =
            read_file(cache::CacheStore::manifest_path(config.directory));
        test::require(manifest.find("state=committed") != std::string::npos,
                      "manifest must record the committed state");
        test::require(manifest.find("events=2") != std::string::npos,
                      "manifest must record the event count");
        test::require(manifest.find("first_sequence=1") != std::string::npos,
                      "manifest first sequence");
        test::require(manifest.find("last_sequence=2") != std::string::npos,
                      "manifest last sequence");
        test::require(manifest.find("key_id=") != std::string::npos,
                      "manifest must record the key id");

        const cache::CacheStats stats = store.stats();
        test::require_eq(stats.undelivered_segments, std::uint64_t{1},
                         "undelivered segment count");
        test::require_eq(stats.undelivered_events, std::uint64_t{2},
                         "undelivered event count");
        test::require(store.has_undelivered(), "committed segment must be deliverable");
        // No close(): the next scope simulates a process crash after commit.
    }
    test::require(audit.contains("CACHE_OPEN"), "CACHE_OPEN audit missing");

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "reopen failed: " + error);
        test::require_eq(store.stats().undelivered_segments, std::uint64_t{1},
                         "committed segment must survive a crash");
        test::require(segment_files(config.directory).size() == 1,
                      "committed file must be present after recovery");

        std::uint64_t segment_id = 0;
        std::vector<std::string> payloads;
        std::vector<std::uint64_t> sequences;
        test::require_eq(
            store.load_next_undelivered(segment_id, payloads, sequences, error),
            cache::LoadStatus::kLoaded, "load failed: " + error);
        test::require_eq(segment_id, std::uint64_t{1}, "segment id");
        test::require_eq(payloads.size(), std::size_t{2}, "loaded payload count");
        test::require_eq(payloads[0], p1, "first payload");
        test::require_eq(payloads[1], p2, "second payload");
        test::require_eq(sequences[0], std::uint64_t{1}, "first sequence");
        test::require_eq(sequences[1], std::uint64_t{2}, "second sequence");

        test::require(store.mark_delivered(segment_id, error),
                      "mark_delivered failed: " + error);
        test::require(!store.has_undelivered(), "delivered segment must leave the queue");
        test::require(segment_files(config.directory).empty(),
                      "delivered segment file must be removed");
        test::require_eq(store.stats().delivered_segments, std::uint64_t{1},
                         "delivered segment counter");
        test::require_eq(store.stats().delivered_events, std::uint64_t{2},
                         "delivered event counter");
        test::require_eq(
            store.load_next_undelivered(segment_id, payloads, sequences, error),
            cache::LoadStatus::kNone, "no segment must remain");

        store.close();
        test::require(store.closed(), "close must mark the store closed");
    }
    test::require(audit.contains("CACHE_SEGMENT_DELIVERED"),
                  "CACHE_SEGMENT_DELIVERED audit missing");
}

TEST_CASE(cache_discards_open_segment_on_crash) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.segment_events = 2;  // append 1+2 commit; append 3 stays open

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        append_ok(store, make_payload(2), 2);
        append_ok(store, make_payload(3), 3);  // rotates into a fresh open segment
        const auto files = segment_files(config.directory);
        test::require_eq(files.size(), std::size_t{2}, "segment files before crash");
        test::require(std::any_of(files.begin(), files.end(), [](const std::string& name) {
                          return name.find(".open") != std::string::npos;
                      }),
                      "an open segment must exist before the crash");
        // No close()/commit: the open tail must never be delivered.
    }

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "reopen failed: " + error);
    // Recovery removes the open tail and audits it.
    test::require(audit.contains("CACHE_DISCARD_OPEN"), "open discard audit missing");
    test::require_eq(store.stats().undelivered_segments, std::uint64_t{1},
                     "only the committed segment may be recovered");
    test::require_eq(store.stats().undelivered_events, std::uint64_t{2},
                     "the open tail must not be recovered");
    const auto files = segment_files(config.directory);
    test::require_eq(files.size(), std::size_t{1}, "open file must be removed");
    test::require(files[0].find(".seg") != std::string::npos, "remaining segment suffix");

    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(
        store.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(payloads.size(), std::size_t{2},
                     "open-segment records must never be delivered");
    test::require_eq(payloads[0], make_payload(1), "first recovered payload");
    test::require_eq(payloads[1], make_payload(2), "second recovered payload");
    store.close();
}

TEST_CASE(cache_manifest_corruption_resets_the_directory) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    test::require_eq(segment_files(config.directory).size(), std::size_t{1},
                     "committed segment before corruption");

    write_file(manifest_path, "not-a-probe-manifest\n");
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "corrupt manifest must not brick the cache: " +
                                             error);
        test::require(store.available(), "store must recover by resetting");
        test::require_eq(store.stats().undelivered_segments, std::uint64_t{0},
                         "untrusted segments must not be recovered");
        test::require(segment_files(config.directory).empty(),
                      "segments without a trusted manifest must be removed");
        store.close();
    }
    test::require(audit.contains("CACHE_MANIFEST_CORRUPT"),
                  "CACHE_MANIFEST_CORRUPT audit missing");

    // Orphan committed file (crash between rename and manifest update) and a
    // leftover manifest temp file must both be discarded on open.
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(2), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    const std::string orphan = config.directory + "/seg-0000000000000099.seg";
    write_file(orphan, "orphan-data");
    write_file(manifest_path + ".tmp", "stale-tmp");
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "reopen failed: " + error);
        test::require_eq(store.stats().undelivered_segments, std::uint64_t{1},
                         "trusted segment must survive");
        test::require(!std::filesystem::exists(orphan), "orphan segment must be removed");
        test::require(!std::filesystem::exists(manifest_path + ".tmp"),
                      "stale manifest temp file must be removed");
        store.close();
    }
    test::require(audit.contains("CACHE_DISCARD_ORPHAN"), "orphan discard audit missing");
    test::require(audit.contains("unknown_segments=1"),
                  "an undecodable orphan must be counted as unknown");
    test::require(audit.contains("unknown_bytes=11"),
                  "an undecodable orphan must report its file size");
}

TEST_CASE(cache_discard_orphan_reports_decodable_events) {
    // P2-4: an orphan `.seg` (crash between rename and manifest update) is
    // still decryptable; its event/byte counts must be audited before the
    // file is removed instead of only reporting segments=N.
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    // Recreate the crash window: keep the durable `.seg` but drop its manifest
    // entry, as if the process died between rename and manifest update.
    std::string manifest = read_file(manifest_path);
    std::string without_segment;
    std::size_t position = 0;
    while (position < manifest.size()) {
        const std::size_t end = manifest.find('\n', position);
        const std::string line =
            manifest.substr(position, end == std::string::npos ? std::string::npos
                                                               : end - position);
        if (line.rfind("segment ", 0) != 0) {
            without_segment += line;
            without_segment += '\n';
        }
        if (end == std::string::npos) {
            break;
        }
        position = end + 1;
    }
    write_file(manifest_path, without_segment);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "reopen failed: " + error);
        test::require_eq(store.stats().undelivered_events, std::uint64_t{0},
                         "an unmanifested segment must not be recovered");
        test::require(segment_files(config.directory).empty(),
                      "the orphan segment must be removed");
        store.close();
    }
    test::require(audit.contains("CACHE_DISCARD_ORPHAN"), "orphan discard audit missing");
    test::require(audit.contains("known_events=1"),
                  "a decodable orphan must report its decoded event count");
    test::require(audit.contains("known_bytes=232"),
                  "a decodable orphan must report its file size");
    test::require(audit.contains("unknown_segments=0"),
                  "a decodable orphan must not be counted as unknown");
}

TEST_CASE(cache_reaps_delivered_segments_left_by_a_crash) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    // Simulate a crash between the durable "delivered" state and the unlink.
    std::string manifest = read_file(manifest_path);
    const std::size_t position = manifest.find("state=committed");
    test::require(position != std::string::npos, "manifest must contain the segment state");
    manifest.replace(position, std::string("state=committed").size(), "state=delivered");
    write_file(manifest_path, manifest);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "reopen failed: " + error);
        test::require_eq(store.stats().undelivered_segments, std::uint64_t{0},
                         "delivered data must never be replayed");
        test::require_eq(store.stats().delivered_segments, std::uint64_t{0},
                         "delivered segments are not counted until reaped");
        store.close();
        test::require(segment_files(config.directory).empty(),
                      "close must reap the delivered leftover");
    }
}

TEST_CASE(cache_evicts_oldest_undelivered_under_pressure) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 500;  // two 232-byte one-event segments fit, three do not
    config.segment_events = 1;

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    for (int index = 1; index <= 4; ++index) {
        append_ok(store, make_payload(index), static_cast<std::uint64_t>(index));
    }

    const cache::CacheStats stats = store.stats();
    test::require_eq(stats.evicted_undelivered_segments, std::uint64_t{2},
                     "the two oldest undelivered segments must be evicted");
    test::require_eq(stats.evicted_undelivered_events, std::uint64_t{2},
                     "evicted event counter");
    test::require_eq(stats.undelivered_segments, std::uint64_t{2},
                     "two newest segments must remain");
    test::require_eq(segment_files(config.directory).size(), std::size_t{2},
                     "evicted files must be removed");
    test::require(audit.contains("CACHE_EVICT_UNDELIVERED"),
                  "CACHE_EVICT_UNDELIVERED audit missing");

    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(
        store.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(segment_id, std::uint64_t{3}, "oldest surviving segment id");
    test::require_eq(payloads.size(), std::size_t{1}, "segment record count");
    test::require_eq(payloads[0], make_payload(3), "oldest surviving payload");
    test::require(store.mark_delivered(segment_id, error), "deliver failed: " + error);
    test::require_eq(
        store.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kLoaded, "second load failed: " + error);
    test::require_eq(segment_id, std::uint64_t{4}, "next segment id");
    test::require_eq(payloads[0], make_payload(4), "newest surviving payload");
    store.close();
}

TEST_CASE(cache_eviction_deletes_delivered_segments_before_undelivered) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 300;  // one 232-byte segment fits, two do not
    config.segment_events = 1;
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        store.close();
    }
    std::string manifest = read_file(manifest_path);
    const std::size_t position = manifest.find("state=committed");
    test::require(position != std::string::npos, "manifest must contain the segment state");
    manifest.replace(position, std::string("state=committed").size(), "state=delivered");
    write_file(manifest_path, manifest);

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "reopen failed: " + error);
    append_ok(store, make_payload(2), 2);

    const cache::CacheStats stats = store.stats();
    test::require_eq(stats.evicted_delivered_segments, std::uint64_t{1},
                     "the delivered segment must be evicted first");
    test::require_eq(stats.evicted_undelivered_segments, std::uint64_t{0},
                     "no undelivered segment may be evicted while delivered data exists");
    test::require(!audit.contains("CACHE_EVICT_UNDELIVERED"),
                  "delivered eviction must not audit CACHE_EVICT_UNDELIVERED");
    test::require_eq(stats.undelivered_segments, std::uint64_t{1},
                     "the new segment must remain undelivered");
    store.close();
}

TEST_CASE(cache_never_deletes_the_open_segment_and_drops_new) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 300;  // one open segment (232 bytes) fits, a second record does not
    config.segment_bytes = 1024U * 1024U;
    config.segment_events = 1000;

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    append_ok(store, make_payload(1), 1);

    std::uint64_t sequence = 0;
    test::require_eq(store.append(make_payload(2), sequence, error),
                     cache::AppendStatus::kNoSpace, "second record must be dropped");
    test::require_eq(store.append(make_payload(3), sequence, error),
                     cache::AppendStatus::kNoSpace, "third record must be dropped");
    test::require(store.available(),
                  "space pressure drops new events but must not disable the cache");

    const auto files = segment_files(config.directory);
    test::require_eq(files.size(), std::size_t{1}, "the open segment must be kept");
    test::require(files[0].find(".open") != std::string::npos, "segment must stay open");
    const cache::CacheStats stats = store.stats();
    test::require_eq(stats.dropped_new_events, std::uint64_t{2},
                     "dropped new event counter");
    test::require_eq(stats.open_bytes, std::uint64_t{232}, "open segment size");
    test::require(audit.contains("CACHE_DROP_NEW"), "CACHE_DROP_NEW audit missing");

    // Committing the open segment makes it a normal eviction candidate.
    test::require(store.commit_open(error), "commit failed: " + error);
    append_ok(store, make_payload(4), 2);
    test::require_eq(store.stats().evicted_undelivered_segments, std::uint64_t{1},
                     "the committed segment may be evicted once it is no longer open");
    test::require_eq(store.stats().undelivered_segments, std::uint64_t{0},
                     "the evicted segment must not stay undelivered");
    test::require_eq(store.stats().open_bytes, std::uint64_t{232},
                     "the new record must live in a fresh open segment");
    store.close();
}

TEST_CASE(cache_key_missing_wrong_size_or_public_fails_closed) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.injected_key.clear();
    config.key_file = dir.path() + "/keys/cache.key";

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(!store.open(error), "missing key file must fail");
        test::require(!store.available(), "store must not be available without a key");
        test::require(store.unavailable_reason().find("key") != std::string::npos,
                      "unavailable reason must name the key: " +
                          store.unavailable_reason());
        std::uint64_t sequence = 0;
        test::require_eq(store.append(make_payload(1), sequence, error),
                         cache::AppendStatus::kUnavailable,
                         "append without a key must be refused");
        test::require(segment_files(config.directory).empty(),
                      "no plaintext segment may be created without a key");
    }
    test::require(audit.contains("CACHE_UNAVAILABLE"), "CACHE_UNAVAILABLE audit missing");

    test::require(::mkdir((dir.path() + "/keys").c_str(), 0700) == 0, "mkdir keys");
    write_file(config.key_file, std::string(31, 'k'));
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(!store.open(error), "31-byte key must be rejected");
    }
    write_file(config.key_file, kTestKek, 0644);
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(!store.open(error), "world-accessible key must be rejected");
        test::require(store.unavailable_reason().find("world") != std::string::npos,
                      "reason must mention world access: " + store.unavailable_reason());
    }
    write_file(config.key_file, kTestKek, 0600);
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "0600 32-byte key file must work: " + error);
        append_ok(store, make_payload(1), 1);
        store.close();
    }
}

TEST_CASE(cache_wrong_key_detected_without_deleting_segments) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    const std::vector<std::string> before = segment_files(config.directory);
    test::require_eq(before.size(), std::size_t{1}, "committed segment before key change");

    config.injected_key = kOtherKek;
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(!store.open(error), "open with the wrong KEK must fail");
        test::require(!store.available(), "store must stay unavailable");
        test::require(store.unavailable_reason().find("key_mismatch") != std::string::npos,
                      "reason must be key_mismatch: " + store.unavailable_reason());
        std::uint64_t sequence = 0;
        test::require_eq(store.append(make_payload(2), sequence, error),
                         cache::AppendStatus::kUnavailable, "no write with the wrong key");
    }
    test::require(segment_files(config.directory) == before,
                  "a wrong key must never delete undelivered segments");

    config.injected_key = kTestKek;
    cache::CacheStore restored(config, audit_to(audit));
    std::string error;
    test::require(restored.open(error), "restored key must reopen the cache: " + error);
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(
        restored.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kLoaded, "load after key restore failed: " + error);
    test::require_eq(payloads[0], make_payload(1), "payload after key restore");
    restored.close();
}

TEST_CASE(cache_segments_are_encrypted_and_tamper_is_detected) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    const std::string marker = "TOP-SECRET-CONN-PAYLOAD-MARKER";
    const std::string payload = "{\"ts\":1700000000.5,\"note\":\"" + marker + "\"}";

    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, payload, 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }

    const std::vector<std::string> files = segment_files(config.directory);
    test::require_eq(files.size(), std::size_t{1}, "segment count");
    const std::string path = config.directory + "/" + files[0];
    std::string data = read_file(path);
    test::require(data.find(marker) == std::string::npos,
                  "payload plaintext must not appear in the segment file");
    test::require(data.compare(0, 8, "PROBCSEG") == 0, "segment magic missing");

    data.back() = static_cast<char>(data.back() ^ 0x01);
    write_file(path, data);

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "reopen failed: " + error);
    test::require(store.available(), "tampered segment must not disable the store");
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(
        store.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kCorrupt, "tampered segment must be rejected");
    test::require(payloads.empty(), "no payload may be returned for a tampered segment");
    test::require_eq(store.stats().corrupt_segments, std::uint64_t{1},
                     "corrupt segment counter");
    test::require(segment_files(config.directory).empty(),
                  "corrupt segment must be removed");
    test::require_eq(
        store.load_next_undelivered(segment_id, payloads, sequences, error),
        cache::LoadStatus::kNone, "no segment remains after the corrupt one");
    store.close();
    test::require(audit.contains("CACHE_CORRUPT_SEGMENT"), "corrupt audit missing");
}

TEST_CASE(cache_creates_private_directories_and_files) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    test::require_eq(file_mode(config.directory), mode_t{0700}, "cache directory mode");

    append_ok(store, make_payload(1), 1);
    auto files = segment_files(config.directory);
    test::require_eq(files.size(), std::size_t{1}, "open segment count");
    test::require_eq(file_mode(config.directory + "/" + files[0]), mode_t{0600},
                     "open segment mode");

    test::require(store.commit_open(error), "commit failed: " + error);
    files = segment_files(config.directory);
    test::require_eq(files.size(), std::size_t{1}, "committed segment count");
    test::require_eq(file_mode(config.directory + "/" + files[0]), mode_t{0600},
                     "committed segment mode");
    test::require_eq(
        file_mode(cache::CacheStore::manifest_path(config.directory)), mode_t{0600},
        "manifest mode");
    store.close();
}

TEST_CASE(cache_open_close_and_append_rejections) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    test::require(store.open(error), "second open must be idempotent");
    test::require(store.commit_open(error), "empty commit must be a no-op");

    std::uint64_t sequence = 0;
    test::require_eq(store.append("", sequence, error), cache::AppendStatus::kInvalid,
                     "empty payload must be rejected");
    test::require_eq(store.append(std::string(cache::kMaxPayloadBytes + 1, 'x'), sequence,
                                  error),
                     cache::AppendStatus::kInvalid,
                     "oversize payload must be rejected");
    test::require(store.available(), "invalid payloads must not disable the cache");
    test::require(segment_files(config.directory).empty(),
                  "invalid payloads must not create a segment");

    store.close();
    test::require(store.closed(), "store must be closed");
    test::require_eq(store.append(make_payload(1), sequence, error),
                     cache::AppendStatus::kUnavailable, "append after close must fail");
    test::require(!store.commit_open(error), "commit after close must fail");
    store.close();  // idempotent
}

TEST_CASE(cache_rejects_a_relative_directory) {
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.directory = "relative/cache";

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(!store.open(error), "relative directory must be rejected");
    test::require(!store.available(), "store must be unavailable");
    test::require(store.unavailable_reason().find("config") != std::string::npos,
                  "reason must be config: " + store.unavailable_reason());
}

TEST_CASE(cache_parse_observed_ms_from_zeek_json) {
    using probe::egress::cache::parse_observed_ms;
    test::require_eq(parse_observed_ms("{\"ts\":1700000000.5,\"id\":1}"),
                     std::uint64_t{1700000000500}, "fractional ts");
    test::require_eq(parse_observed_ms("{\"ts\": 1700000000 }"),
                     std::uint64_t{1700000000000}, "integer ts with spaces");
    test::require_eq(parse_observed_ms("{\"ts\":1.25}"), std::uint64_t{1250},
                     "quarter second");
    test::require_eq(parse_observed_ms("{\"id\":1}"), std::uint64_t{0}, "missing ts");
    test::require_eq(parse_observed_ms("{\"ts\":\"1700000000.5\"}"), std::uint64_t{0},
                     "quoted ts");
    test::require_eq(parse_observed_ms("{\"ts\":-1}"), std::uint64_t{0}, "negative ts");
    test::require_eq(parse_observed_ms("{\"ts\":}"), std::uint64_t{0}, "empty ts");
    test::require_eq(parse_observed_ms("{\"ts\":true}"), std::uint64_t{0}, "boolean ts");
}

TEST_CASE(cache_parse_observed_ms_clamps_extremes) {
    using probe::egress::cache::parse_observed_ms;
    const auto int64_max =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    // The parser reads plain decimal seconds (no exponent); llround() is
    // undefined above the int64 range, so huge but finite values are clamped
    // instead of overflowing.
    test::require_eq(parse_observed_ms("{\"ts\":9300000000000000}"), int64_max,
                     "milliseconds above int64 must clamp");
    test::require_eq(
        parse_observed_ms(
            "{\"ts\":999999999999999999999999999999999999999999999999999999999999}"),
        int64_max, "huge ts must clamp to the int64 millisecond limit");
    test::require_eq(parse_observed_ms("{\"ts\":-999999999999999999999}"), std::uint64_t{0},
                     "negative huge ts must be rejected");
}

TEST_CASE(cache_manifest_io_error_fails_closed) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    std::error_code fs_error;
    std::filesystem::create_directories(config.directory, fs_error);
    test::require(!fs_error, "cannot create the cache directory");
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);
    // A symlink loop makes open(O_NOFOLLOW) fail with ELOOP. That is an I/O
    // error, not corruption: nothing may be deleted and open() must fail.
    test::require(::symlink(manifest_path.c_str(), manifest_path.c_str()) == 0,
                  "cannot create the manifest symlink loop");
    const std::string segment_path = config.directory + "/seg-0000000000000001.seg";
    write_file(segment_path, "segment-bytes");

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(!store.open(error), "a manifest I/O error must fail open()");
    test::require(!store.available(), "store must be unavailable");
    test::require(store.unavailable_reason().rfind("manifest_io", 0) == 0,
                  "unavailable reason must be manifest_io: " + store.unavailable_reason());
    struct stat info {};
    test::require(::lstat(manifest_path.c_str(), &info) == 0 && S_ISLNK(info.st_mode),
                  "the manifest symlink must be preserved");
    test::require(::stat(segment_path.c_str(), &info) == 0,
                  "segments must be preserved on a manifest I/O error");
    test::require(audit.contains("CACHE_UNAVAILABLE"), "CACHE_UNAVAILABLE audit missing");
    test::require(audit.contains("reason=manifest_io"), "manifest_io audit detail missing");
    test::require(!audit.contains("CACHE_MANIFEST_CORRUPT"),
                  "an I/O error must not be reported as corruption");

    // The same object may retry; it must still fail closed and keep the files.
    test::require(!store.open(error), "retry must still fail closed");
    test::require(!store.available(), "retry must not mark the store available");
    test::require(::lstat(manifest_path.c_str(), &info) == 0,
                  "manifest must survive a retry");
    test::require(::stat(segment_path.c_str(), &info) == 0,
                  "segment must survive a retry");

    // A directory at the manifest path is an I/O error too (not a regular
    // file), and must not reset the stream either.
    test::require(::unlink(manifest_path.c_str()) == 0, "cannot remove the manifest symlink");
    test::require(::mkdir(manifest_path.c_str(), 0700) == 0,
                  "cannot create a directory at the manifest path");
    cache::CacheStore second(config, audit_to(audit));
    test::require(!second.open(error), "a manifest directory must fail open()");
    test::require(second.unavailable_reason().rfind("manifest_io", 0) == 0,
                  "directory manifest must report manifest_io");
    test::require(::stat(segment_path.c_str(), &info) == 0,
                  "segment must be preserved when the manifest is a directory");
}

TEST_CASE(cache_segment_stat_error_fails_closed) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    const std::string manifest_path = cache::CacheStore::manifest_path(config.directory);
    const std::string manifest_before = read_file(manifest_path);
    const std::string segment_path = config.directory + "/seg-0000000000000001.seg";
    test::require(::unlink(segment_path.c_str()) == 0, "cannot remove the segment");
    test::require(::symlink(segment_path.c_str(), segment_path.c_str()) == 0,
                  "cannot create the segment symlink loop");

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(!store.open(error), "a segment stat ELOOP must fail closed");
    test::require(!store.available(), "store must be unavailable");
    test::require(store.unavailable_reason().rfind("segment_stat", 0) == 0,
                  "unavailable reason must be segment_stat: " + store.unavailable_reason());
    test::require(audit.contains("CACHE_SEGMENT_STAT_FAILED"),
                  "CACHE_SEGMENT_STAT_FAILED audit missing");
    test::require(audit.contains("errno=" + std::to_string(ELOOP)),
                  "the stat errno must be reported");
    struct stat info {};
    test::require(::lstat(segment_path.c_str(), &info) == 0 && S_ISLNK(info.st_mode),
                  "the segment must be preserved on a stat error");
    test::require_eq(read_file(manifest_path), manifest_before,
                     "the manifest must not be rewritten on a segment stat error");
    test::require(!audit.contains("CACHE_SEGMENT_MISSING"),
                  "an I/O error must not be reported as a missing segment");
}

TEST_CASE(cache_segment_size_mismatch_is_removed_immediately) {
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    const std::string segment_path = config.directory + "/seg-0000000000000001.seg";
    write_file(segment_path, "short");

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "size mismatch must not brick the cache: " + error);
    test::require(store.available(), "store must stay available");
    test::require_eq(store.stats().undelivered_segments, std::uint64_t{0},
                     "a mismatched segment must not be recovered");
    struct stat info {};
    test::require(::stat(segment_path.c_str(), &info) != 0,
                  "the mismatched segment must be unlinked immediately");
    test::require(audit.contains("CACHE_SEGMENT_SIZE_MISMATCH"),
                  "CACHE_SEGMENT_SIZE_MISMATCH audit missing");
    test::require(audit.contains("CACHE_SEGMENT_MISSING"),
                  "the removed entry must still be reported as missing");
    store.close();
}

TEST_CASE(cache_close_commits_prefix_after_eviction_failure) {
    // The store went unavailable because an eviction failed, then the
    // directory became writable again before close. This is the "commit the
    // complete prefix even when unavailable" path; the directory still being
    // unwritable at close is covered by cache_close_accounts_lost_open_tail.
    if (::geteuid() == 0) {
        // Root bypasses directory permissions, so the eviction failure below
        // cannot be produced. The CI unit tests run as a regular user.
        return;
    }
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 1024;
    config.segment_events = 1000;
    config.segment_bytes = 1000000;

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    append_ok(store, make_payload(1), 1);
    append_ok(store, make_payload(2), 2);
    append_ok(store, make_payload(3), 3);
    test::require(store.commit_open(error), "commit failed: " + error);
    append_ok(store, make_payload(4), 4);
    append_ok(store, make_payload(5), 5);
    test::require(::chmod(config.directory.c_str(), 0500) == 0,
                  "cannot make the cache directory read-only");
    std::uint64_t sequence = 0;
    test::require_eq(store.append(make_payload(6), sequence, error),
                     cache::AppendStatus::kUnavailable,
                     "a failed eviction must stop the cache");
    test::require(!store.available(), "store must be unavailable after the eviction error");
    test::require(::chmod(config.directory.c_str(), 0700) == 0,
                  "cannot restore the cache directory permissions");

    store.close();
    test::require(audit.contains("CACHE_CLOSE_COMMITTED"),
                  "close must commit the complete prefix even when unavailable");
    test::require(!audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "nothing may be reported lost when the prefix was committed");
    test::require_eq(store.stats().undelivered_segments, std::uint64_t{2},
                     "the close-committed prefix must be persisted");
    test::require_eq(store.stats().undelivered_events, std::uint64_t{5},
                     "three committed events plus the two close-committed ones");

    cache::CacheStore reopened(config, audit_to(audit));
    test::require(reopened.open(error), "reopen failed: " + error);
    test::require_eq(reopened.stats().undelivered_events, std::uint64_t{5},
                     "recovered events after the close commit");
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(reopened.load_next_undelivered(segment_id, payloads, sequences, error),
                     cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(payloads.size(), std::size_t{3}, "first segment payload count");
    reopened.close();
}

TEST_CASE(cache_close_accounts_lost_open_tail) {
    if (::geteuid() == 0) {
        return;
    }
    test::TempDir dir;
    test::AuditCapture audit;
    const cache::CacheConfig config = make_config(dir.path());
    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    append_ok(store, make_payload(1), 1);
    // The rename at close fails (directory not writable), so the tail cannot
    // be committed; it must be counted and audited, not silently dropped.
    test::require(::chmod(config.directory.c_str(), 0500) == 0,
                  "cannot make the cache directory read-only");
    store.close();
    test::require(::chmod(config.directory.c_str(), 0700) == 0,
                  "cannot restore the cache directory permissions");
    test::require(audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "CACHE_OPEN_TAIL_LOST audit missing");
    test::require(audit.contains("events=1"), "the lost event count must be reported");
    test::require_eq(store.stats().dropped_new_events, std::uint64_t{1},
                     "the lost tail must be counted as dropped");
    test::require_eq(store.stats().dropped_new_bytes, std::uint64_t{232},
                     "the lost tail bytes (80-byte header + 152-byte record)");
    test::require(!store.available(), "a closed store must not be available");
}

TEST_CASE(cache_manifest_failure_after_rename_keeps_segment_retryable) {
    // P1: the segment rename succeeds but write_manifest() fails (the temp
    // path is a directory). The segment must not become a deliverable-looking
    // `.seg` that recovery silently discards; it is rolled back to `.open`,
    // stays retryable, and close() commits it once the manifest is writable.
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.segment_events = 1;  // commit on the first append

    const std::string open_path = config.directory + "/seg-0000000000000001.open";
    const std::string final_path = config.directory + "/seg-0000000000000001.seg";
    const std::string manifest_tmp =
        cache::CacheStore::manifest_path(config.directory) + ".tmp";

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    test::require(::mkdir(manifest_tmp.c_str(), 0700) == 0,
                  "cannot block the manifest temp path");

    std::uint64_t sequence = 0;
    test::require_eq(store.append(make_payload(1), sequence, error),
                     cache::AppendStatus::kOk,
                     "the record is written before the commit fails: " + error);
    test::require_eq(sequence, std::uint64_t{1}, "assigned sequence");
    test::require(!store.available(), "a manifest failure must stop the cache");
    test::require(audit.contains("CACHE_UNAVAILABLE"), "CACHE_UNAVAILABLE audit missing");
    test::require(std::filesystem::exists(open_path),
                  "the segment must be rolled back to .open for retry");
    test::require(!std::filesystem::exists(final_path),
                  "no unmanifested .seg may be left behind");
    test::require_eq(store.stats().dropped_new_events, std::uint64_t{0},
                     "a retryable segment must not be counted as dropped");
    test::require_eq(store.stats().dropped_new_bytes, std::uint64_t{0},
                     "no dropped bytes while the segment is retryable");
    test::require(!audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "nothing is lost while the segment is retryable");

    // Unblock the manifest and let close() retry the commit of the prefix.
    test::require(::rmdir(manifest_tmp.c_str()) == 0,
                  "cannot unblock the manifest temp path");
    store.close();
    test::require(audit.contains("CACHE_CLOSE_COMMITTED"),
                  "close must commit the rolled-back segment");
    test::require(!audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "the retried segment must not be reported lost");
    test::require_eq(store.stats().dropped_new_events, std::uint64_t{0},
                     "the retried segment must survive");
    test::require_eq(store.stats().undelivered_events, std::uint64_t{1},
                     "the close-committed event must be persisted");

    // A restart sees an ordinary committed segment: the event is deliverable
    // and recover() must not orphan-discard it.
    cache::CacheStore reopened(config, audit_to(audit));
    test::require(reopened.open(error), "reopen failed: " + error);
    test::require_eq(reopened.stats().undelivered_events, std::uint64_t{1},
                     "the retried event must be recoverable");
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(reopened.load_next_undelivered(segment_id, payloads, sequences, error),
                     cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(payloads.size(), std::size_t{1}, "payload count");
    test::require_eq(payloads[0], make_payload(1), "the retried payload must survive");
    test::require(!audit.contains("CACHE_DISCARD_ORPHAN"),
                  "the retried segment must not be treated as an orphan");
    reopened.close();
}

TEST_CASE(cache_open_retry_after_append_failure_rebuilds_open_state) {
    // P2-1: an append failure leaves a live open-segment fd behind. Retrying
    // open() on the same object must reset that state (recover discards the
    // .open tail), otherwise appends write into the unlinked inode.
    if (::geteuid() == 0) {
        // Root bypasses directory permissions, so the eviction failure below
        // cannot be produced.
        return;
    }
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 1024;
    config.segment_events = 1000;
    config.segment_bytes = 1000000;

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    append_ok(store, make_payload(1), 1);
    append_ok(store, make_payload(2), 2);
    append_ok(store, make_payload(3), 3);
    test::require(store.commit_open(error), "commit failed: " + error);
    append_ok(store, make_payload(4), 4);
    append_ok(store, make_payload(5), 5);
    test::require(::chmod(config.directory.c_str(), 0500) == 0,
                  "cannot make the cache directory read-only");
    std::uint64_t sequence = 0;
    test::require_eq(store.append(make_payload(6), sequence, error),
                     cache::AppendStatus::kUnavailable,
                     "a failed eviction must stop the cache");
    test::require(!store.available(), "store must be unavailable after the eviction error");
    // The failed append left the open segment's fd alive; the same-object
    // retry must drop it and rebuild the view from the manifest.
    test::require(store.open(error), "same-object open retry failed: " + error);
    test::require(store.available(), "the retry must make the store available");
    test::require(audit.contains("CACHE_DISCARD_OPEN"),
                  "the crash-style open tail must be discarded on rebuild");
    // The rebuilt store appends to a live segment again (the stale fd used to
    // point at the unlinked .open inode).
    append_ok(store, make_payload(7), 4);
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(store.load_next_undelivered(segment_id, payloads, sequences, error),
                     cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(payloads.size(), std::size_t{3},
                     "the committed segment must survive the retry");
    test::require_eq(payloads[0], make_payload(1), "oldest committed payload");
    store.close();
}

TEST_CASE(cache_manifest_dir_fsync_failure_keeps_segment_committed) {
    // P1 (round 3): the manifest rename already succeeded and only the
    // following directory fsync failed. The rename is the commit point: the
    // segment must stay committed (never rolled back to .open), be audited,
    // keep the store available, and survive a restart through the manifest.
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.segment_events = 1;  // commit on the first append
    config.manifest_dir_fsync = [](const std::string&) { return false; };

    const std::string committed_path = config.directory + "/seg-0000000000000001.seg";
    const std::string open_path = config.directory + "/seg-0000000000000001.open";

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    std::uint64_t sequence = 0;
    test::require_eq(store.append(make_payload(1), sequence, error),
                     cache::AppendStatus::kOk, "append failed: " + error);
    test::require_eq(sequence, std::uint64_t{1}, "assigned sequence");
    test::require(store.available(),
                  "a manifest dir-fsync warning must keep the store available");
    test::require_eq(store.stats().undelivered_segments, std::uint64_t{1},
                     "the segment must be published after the manifest rename");
    test::require_eq(store.stats().undelivered_events, std::uint64_t{1},
                     "the committed event must stay deliverable");
    test::require_eq(store.stats().dropped_new_events, std::uint64_t{0},
                     "a committed segment must not be counted as dropped");
    test::require_eq(store.stats().dropped_new_bytes, std::uint64_t{0},
                     "no dropped bytes for a committed segment");
    test::require(audit.contains("CACHE_MANIFEST_DIR_FSYNC_FAILED segment=1 events=1 bytes=232"),
                  "the dir-fsync warning must be audited with segment events/bytes");
    test::require(std::filesystem::exists(committed_path),
                  "the segment must stay committed as .seg");
    test::require(!std::filesystem::exists(open_path),
                  "the segment must not be rolled back to .open");
    test::require(!audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "nothing is lost when only the manifest dir fsync failed");
    store.close();

    // Restart: the manifest names the segment and the file is a normal .seg.
    cache::CacheConfig restarted = config;
    restarted.manifest_dir_fsync = {};
    cache::CacheStore reopened(restarted, audit_to(audit));
    test::require(reopened.open(error), "reopen failed: " + error);
    test::require_eq(reopened.stats().undelivered_events, std::uint64_t{1},
                     "the committed event must be recovered from the manifest");
    std::uint64_t segment_id = 0;
    std::vector<std::string> payloads;
    std::vector<std::uint64_t> sequences;
    test::require_eq(reopened.load_next_undelivered(segment_id, payloads, sequences, error),
                     cache::LoadStatus::kLoaded, "load failed: " + error);
    test::require_eq(segment_id, std::uint64_t{1}, "segment id");
    test::require_eq(payloads.size(), std::size_t{1}, "payload count");
    test::require_eq(payloads[0], make_payload(1), "payload must survive the restart");
    test::require(!audit.contains("CACHE_SEGMENT_MISSING"),
                  "the committed segment must not be reported missing");
    test::require(!audit.contains("CACHE_DISCARD_OPEN"),
                  "no .open may be discarded for the committed segment");
    test::require(!audit.contains("CACHE_OPEN_TAIL_LOST"),
                  "the event must not be reported lost");
    reopened.close();
}

TEST_CASE(cache_manifest_dir_fsync_warning_is_audited_on_deliver_and_evict) {
    // The same rename-succeeded/fsync-failed warning can occur when
    // mark_delivered() or an eviction (delete_segment) rewrites the manifest.
    // Both must audit it instead of staying silent.
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    config.max_bytes = 500;      // two 232-byte segments fit, three do not
    config.segment_events = 1;   // rotate after every append
    config.manifest_dir_fsync = [](const std::string&) { return false; };

    cache::CacheStore store(config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "open failed: " + error);
    append_ok(store, make_payload(1), 1);  // segment 1 committed (warning)
    append_ok(store, make_payload(2), 2);  // segment 2 committed (warning)
    test::require(store.mark_delivered(1, error), "deliver failed: " + error);
    test::require(audit.contains("CACHE_MANIFEST_DIR_FSYNC_FAILED"),
                  "the dir-fsync warning must be audited");
    test::require(audit.contains("state=delivered"),
                  "mark_delivered must audit the dir-fsync warning");
    test::require(audit.contains("state=cleanup"),
                  "the delivered cleanup rewrite must audit the dir-fsync warning");
    append_ok(store, make_payload(3), 3);  // segment 2 + 3 = 464 bytes, fits
    append_ok(store, make_payload(4), 4);  // needs the eviction of segment 2
    test::require(audit.contains("state=deleted"),
                  "delete_segment must audit the dir-fsync warning");
    test::require_eq(store.stats().evicted_undelivered_segments, std::uint64_t{1},
                     "one undelivered segment must be evicted");
    test::require_eq(store.stats().delivered_events, std::uint64_t{1},
                     "the delivered event count");
    store.close();
}

TEST_CASE(cache_manifest_dir_fsync_warning_is_audited_on_recover_rewrite) {
    // recover() rewrites the manifest when it drops entries whose file is
    // missing; a dir-fsync failure there must be audited as well.
    test::TempDir dir;
    test::AuditCapture audit;
    cache::CacheConfig config = make_config(dir.path());
    {
        cache::CacheStore store(config, audit_to(audit));
        std::string error;
        test::require(store.open(error), "open failed: " + error);
        append_ok(store, make_payload(1), 1);
        test::require(store.commit_open(error), "commit failed: " + error);
        store.close();
    }
    const std::string segment = config.directory + "/seg-0000000000000001.seg";
    test::require(std::filesystem::remove(segment), "cannot remove the segment");
    cache::CacheConfig recovery_config = config;
    recovery_config.manifest_dir_fsync = [](const std::string&) { return false; };
    cache::CacheStore store(recovery_config, audit_to(audit));
    std::string error;
    test::require(store.open(error), "reopen failed: " + error);
    test::require_eq(store.stats().undelivered_events, std::uint64_t{0},
                     "the missing segment must be dropped");
    test::require(audit.contains("CACHE_SEGMENT_MISSING"),
                  "the missing segment must still be audited");
    test::require(audit.contains("state=recover"),
                  "the recovery manifest rewrite must audit the dir-fsync warning");
    store.close();
}

}  // namespace
