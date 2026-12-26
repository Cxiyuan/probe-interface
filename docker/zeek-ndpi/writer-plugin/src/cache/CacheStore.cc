#include "cache/CacheStore.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <utility>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "cache/Crypto.h"

namespace probe {
namespace egress {
namespace cache {
namespace {

using crypto::kKeyBytes;
using crypto::kKeyIdBytes;
using crypto::kNonceBytes;
using crypto::kTagBytes;
using crypto::kWrappedDekBytes;

constexpr char kSegmentMagic[8] = {'P', 'R', 'O', 'B', 'C', 'S', 'E', 'G'};
constexpr std::uint8_t kSegmentVersion = 1;
constexpr std::size_t kSegmentHeaderBytes =
    sizeof(kSegmentMagic) + 1 + 1 + kKeyIdBytes + kNonceBytes + 2 + kWrappedDekBytes;
constexpr std::size_t kRecordHeaderBytes = 4 + kNonceBytes;
constexpr std::size_t kPlaintextHeaderBytes = 8 + 8 + 4;
constexpr std::size_t kMaxManifestBytes = 8U * 1024U * 1024U;
constexpr std::size_t kMaxSegmentFileBytes = 64U * 1024U * 1024U;
constexpr std::uint64_t kDropAuditInterval = 1024;

void append_u16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

void append_u32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xffU));
    out.push_back(static_cast<char>((value >> 16) & 0xffU));
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

void append_u64(std::string& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> static_cast<unsigned>(shift)) & 0xffU));
    }
}

std::uint16_t read_u16(const char* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<unsigned char>(data[0])) << 8) |
        static_cast<std::uint16_t>(static_cast<unsigned char>(data[1])));
}

std::uint32_t read_u32(const char* data) {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[0])) << 24) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[1])) << 16) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[2])) << 8) |
           static_cast<std::uint32_t>(static_cast<unsigned char>(data[3]));
}

std::uint64_t read_u64(const char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) |
                static_cast<std::uint64_t>(static_cast<unsigned char>(data[i]));
    }
    return value;
}

std::string hex_encode(std::string_view bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char value : bytes) {
        const unsigned char byte = static_cast<unsigned char>(value);
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0fU]);
    }
    return out;
}

bool hex_decode(std::string_view text, std::size_t bytes, std::string& out) {
    if (text.size() != bytes * 2) {
        return false;
    }
    const auto nibble = [](char value) -> int {
        if (value >= '0' && value <= '9') {
            return value - '0';
        }
        if (value >= 'a' && value <= 'f') {
            return value - 'a' + 10;
        }
        if (value >= 'A' && value <= 'F') {
            return value - 'A' + 10;
        }
        return -1;
    };
    std::string decoded(bytes, '\0');
    for (std::size_t i = 0; i < bytes; ++i) {
        const int high = nibble(text[i * 2]);
        const int low = nibble(text[i * 2 + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        decoded[i] = static_cast<char>((high << 4) | low);
    }
    out = std::move(decoded);
    return true;
}

bool parse_u64_text(std::string_view text, std::uint64_t& out) {
    if (text.empty()) {
        return false;
    }
    constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t value = 0;
    for (const char digit : text) {
        if (digit < '0' || digit > '9') {
            return false;
        }
        const std::uint64_t next_digit = static_cast<std::uint64_t>(digit - '0');
        if (value > (kMax - next_digit) / 10U) {
            return false;
        }
        value = value * 10U + next_digit;
    }
    out = value;
    return true;
}

bool write_all(int fd, const char* data, std::size_t size) {
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t written = ::write(fd, data + offset, size - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool fsync_directory(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (fd < 0) {
        return false;
    }
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

bool ensure_directory(const std::string& path, std::string& error) {
    if (path.empty() || path.front() != '/') {
        error = "cache directory must be an absolute path";
        return false;
    }
    std::size_t position = 1;
    while (position <= path.size()) {
        const std::size_t slash = path.find('/', position);
        const std::string partial =
            slash == std::string::npos ? path : path.substr(0, slash);
        if (::mkdir(partial.c_str(), 0700) != 0 && errno != EEXIST) {
            error = "cannot create " + partial + ": " + std::strerror(errno);
            return false;
        }
        if (slash == std::string::npos) {
            break;
        }
        position = slash + 1;
    }
    struct stat info {};
    // lstat: the final path must be a real directory, never a symlink that
    // could redirect the cache (and its 0600 files) elsewhere.
    if (::lstat(path.c_str(), &info) != 0) {
        error = "cannot stat cache directory " + path + ": " + std::strerror(errno);
        return false;
    }
    if (S_ISLNK(info.st_mode)) {
        error = "cache path must not be a symlink: " + path;
        return false;
    }
    if (!S_ISDIR(info.st_mode)) {
        error = "cache path is not a directory: " + path;
        return false;
    }
    if (::chmod(path.c_str(), 0700) != 0 && (info.st_mode & 0077) != 0) {
        error = "cache directory is group/world accessible and chmod failed: " + path;
        return false;
    }
    return true;
}

enum class FileReadStatus {
    kOk,
    // The file does not exist (ENOENT); callers treat this as "nothing yet".
    kMissing,
    // The file exceeds the caller's limit; the content is not trusted.
    kTooLarge,
    // Any other open/read/stat failure (EACCES, ELOOP, EMFILE, EIO, EISDIR,
    // ...). Callers must fail closed: the file is not damaged, it is just not
    // readable right now.
    kIoError,
};

FileReadStatus read_file_limited(const std::string& path, std::size_t max_bytes,
                                 std::string& out, std::string& error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) {
            return FileReadStatus::kMissing;
        }
        error = "cannot open " + path + ": " + std::strerror(errno);
        return FileReadStatus::kIoError;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
        error = "cannot stat " + path + ": " + std::strerror(errno);
        ::close(fd);
        return FileReadStatus::kIoError;
    }
    if (!S_ISREG(info.st_mode)) {
        error = "not a regular file: " + path;
        ::close(fd);
        return FileReadStatus::kIoError;
    }
    out.clear();
    char buffer[64U * 1024U];
    for (;;) {
        const ssize_t got = ::read(fd, buffer, sizeof(buffer));
        if (got > 0) {
            if (out.size() + static_cast<std::size_t>(got) > max_bytes) {
                error = "file too large: " + path;
                ::close(fd);
                return FileReadStatus::kTooLarge;
            }
            out.append(buffer, static_cast<std::size_t>(got));
            continue;
        }
        if (got == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        error = "cannot read " + path + ": " + std::strerror(errno);
        ::close(fd);
        return FileReadStatus::kIoError;
    }
    if (::close(fd) != 0) {
        error = "cannot close " + path + ": " + std::strerror(errno);
        out.clear();
        return FileReadStatus::kIoError;
    }
    return FileReadStatus::kOk;
}

bool unlink_if_exists(const std::string& path) {
    if (::unlink(path.c_str()) == 0) {
        return true;
    }
    return errno == ENOENT;
}

std::string format_segment_name(std::uint64_t id, bool open) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "seg-%016llu%s",
                  static_cast<unsigned long long>(id), open ? ".open" : ".seg");
    return buffer;
}

bool parse_segment_name(const std::string& name, std::uint64_t& id, bool& open) {
    if (name.size() < 21 || name.compare(0, 4, "seg-") != 0) {
        return false;
    }
    std::uint64_t parsed = 0;
    for (std::size_t i = 4; i < 20; ++i) {
        if (name[i] < '0' || name[i] > '9') {
            return false;
        }
        parsed = parsed * 10U + static_cast<std::uint64_t>(name[i] - '0');
    }
    const std::string suffix = name.substr(20);
    if (suffix != ".open" && suffix != ".seg") {
        return false;
    }
    id = parsed;
    open = suffix == ".open";
    return true;
}

std::vector<std::pair<std::uint64_t, bool>> list_segments(const std::string& directory) {
    std::vector<std::pair<std::uint64_t, bool>> entries;
    DIR* dir = ::opendir(directory.c_str());
    if (dir == nullptr) {
        return entries;
    }
    while (const dirent* entry = ::readdir(dir)) {
        std::uint64_t id = 0;
        bool open = false;
        if (parse_segment_name(entry->d_name, id, open)) {
            entries.emplace_back(id, open);
        }
    }
    ::closedir(dir);
    std::sort(entries.begin(), entries.end(),
              [](const auto& left, const auto& right) { return left.first < right.first; });
    return entries;
}

// Parses "key=value key=value" tokens; values never contain spaces.
std::map<std::string, std::string> manifest_tokens(const std::string& line) {
    std::map<std::string, std::string> tokens;
    std::size_t position = 0;
    while (position < line.size()) {
        while (position < line.size() && line[position] == ' ') {
            ++position;
        }
        const std::size_t start = position;
        while (position < line.size() && line[position] != ' ') {
            ++position;
        }
        if (position == start) {
            break;
        }
        const std::string token = line.substr(start, position - start);
        const std::size_t equals = token.find('=');
        if (equals == std::string::npos) {
            return {};
        }
        tokens.emplace(token.substr(0, equals), token.substr(equals + 1));
    }
    return tokens;
}

bool token_u64(const std::map<std::string, std::string>& tokens, const char* key,
               std::uint64_t& out, bool required) {
    const auto it = tokens.find(key);
    if (it == tokens.end()) {
        return !required;
    }
    return parse_u64_text(it->second, out);
}

bool token_hex(const std::map<std::string, std::string>& tokens, const char* key,
               std::size_t bytes, std::string& out, bool required) {
    const auto it = tokens.find(key);
    if (it == tokens.end()) {
        return !required;
    }
    return hex_decode(it->second, bytes, out);
}

}  // namespace

std::uint64_t parse_observed_ms(std::string_view payload) {
    const std::string needle = "\"ts\"";
    std::size_t position = payload.find(needle);
    if (position == std::string_view::npos) {
        return 0;
    }
    position += needle.size();
    while (position < payload.size() &&
           (payload[position] == ' ' || payload[position] == '\t')) {
        ++position;
    }
    if (position >= payload.size() || payload[position] != ':') {
        return 0;
    }
    ++position;
    while (position < payload.size() &&
           (payload[position] == ' ' || payload[position] == '\t')) {
        ++position;
    }
    const std::size_t start = position;
    if (position < payload.size() && (payload[position] == '-' || payload[position] == '+')) {
        ++position;
    }
    while (position < payload.size() && payload[position] >= '0' && payload[position] <= '9') {
        ++position;
    }
    if (position < payload.size() && payload[position] == '.') {
        ++position;
        while (position < payload.size() && payload[position] >= '0' &&
               payload[position] <= '9') {
            ++position;
        }
    }
    if (position == start || position - start > 63) {
        return 0;
    }
    char buffer[64];
    std::memcpy(buffer, payload.data() + start, position - start);
    buffer[position - start] = '\0';
    errno = 0;
    char* end = nullptr;
    const double seconds = std::strtod(buffer, &end);
    if (errno != 0 || end == buffer || !std::isfinite(seconds) || seconds < 0.0) {
        return 0;
    }
    const double millis = seconds * 1000.0;
    // llround() is undefined for values outside the int64 range; clamp first
    // (a huge but finite ts keeps the event, it just pins the timestamp).
    const double max_millis =
        static_cast<double>(std::numeric_limits<std::int64_t>::max());
    if (!std::isfinite(millis)) {
        return 0;
    }
    if (millis >= max_millis) {
        return static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    }
    return static_cast<std::uint64_t>(std::llround(millis));
}

CacheStore::CacheStore(CacheConfig config, AuditFn audit)
    : config_(std::move(config)), audit_(std::move(audit)) {}

CacheStore::~CacheStore() {
    // Simulate a crash: never commit the open segment from the destructor.
    // Graceful shutdown goes through close().
    if (open_fd_ >= 0) {
        ::close(open_fd_);
        open_fd_ = -1;
    }
}

bool CacheStore::open(std::string& error) {
    error.clear();
    if (opened_ && available()) {
        return true;
    }
    if (closed_) {
        error = "cache store is closed";
        return false;
    }
    // A previous open() may have failed (missing KEK, manifest/segment I/O).
    // Retrying the same object is allowed: recover() rebuilds all state from
    // disk. The writer also rebuilds the store after its reopen interval.
    opened_ = true;

    if (config_.directory.empty() || config_.directory.front() != '/') {
        error = "cache directory is not absolute";
        mark_unavailable("config", error);
        return false;
    }
    if (!ensure_directory(config_.directory, error)) {
        mark_unavailable("directory", error);
        return false;
    }
    if (!load_key(key_, error)) {
        mark_unavailable("key", error);
        return false;
    }
    if (!crypto::key_id(key_, key_id_, error)) {
        mark_unavailable("key", error);
        return false;
    }

    if (!recover(error)) {
        if (unavailable_reason_.empty()) {
            mark_unavailable("recover", error);
        }
        return false;
    }

    available_.store(true, std::memory_order_relaxed);
    // A successful retry clears the previous failure so a later failure is
    // audited again instead of being swallowed by the report-once flag.
    unavailable_reason_.clear();
    unavailable_reported_ = false;
    publish_stats();
    audit("CACHE_OPEN", "segments=" + std::to_string(segments_.size()) +
                            " bytes=" + std::to_string(total_segment_bytes_) +
                            " next_sequence=" + std::to_string(next_sequence_));
    return true;
}

bool CacheStore::load_key(std::string& key, std::string& error) {
    if (!config_.injected_key.empty()) {
        if (config_.injected_key.size() != kKeyBytes) {
            error = "injected key must be 32 bytes";
            return false;
        }
        key = config_.injected_key;
        return true;
    }
    if (config_.key_file.empty()) {
        error = "cache key file is not configured";
        return false;
    }
    const int fd = ::open(config_.key_file.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = "cannot open cache key " + config_.key_file + ": " + std::strerror(errno);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        error = "cache key is not a regular file: " + config_.key_file;
        ::close(fd);
        return false;
    }
    if ((info.st_mode & 0007) != 0) {
        error = "cache key must not be world accessible: " + config_.key_file;
        ::close(fd);
        return false;
    }
    if (info.st_size != static_cast<off_t>(kKeyBytes)) {
        error = "cache key must be exactly 32 bytes: " + config_.key_file;
        ::close(fd);
        return false;
    }
    std::string buffer(kKeyBytes, '\0');
    std::size_t offset = 0;
    while (offset < buffer.size()) {
        const ssize_t got = ::read(fd, buffer.data() + offset, buffer.size() - offset);
        if (got > 0) {
            offset += static_cast<std::size_t>(got);
            continue;
        }
        if (got < 0 && errno == EINTR) {
            continue;
        }
        error = got == 0 ? "cache key is truncated: " + config_.key_file
                         : "cannot read cache key: " + std::string(std::strerror(errno));
        ::close(fd);
        return false;
    }
    ::close(fd);
    key = std::move(buffer);
    return true;
}

CacheStore::ManifestStatus CacheStore::load_manifest(Manifest& manifest, std::string& error) {
    const std::string path = manifest_path(config_.directory);
    std::string text;
    const FileReadStatus read_status =
        read_file_limited(path, kMaxManifestBytes, text, error);
    if (read_status == FileReadStatus::kMissing) {
        error.clear();
        return ManifestStatus::kMissing;
    }
    if (read_status == FileReadStatus::kTooLarge) {
        // Far above any manifest this plugin writes: treat it as corruption
        // (reset allowed) but keep the "too large" detail in the audit.
        error = "manifest exceeds " + std::to_string(kMaxManifestBytes) + " bytes";
        return ManifestStatus::kCorrupt;
    }
    if (read_status == FileReadStatus::kIoError) {
        return ManifestStatus::kIoError;
    }
    manifest = Manifest{};
    std::size_t position = 0;
    bool first = true;
    while (position < text.size()) {
        std::size_t end = text.find('\n', position);
        if (end == std::string::npos) {
            end = text.size();
        }
        const std::string line = text.substr(position, end - position);
        position = end + 1;
        if (line.empty()) {
            continue;
        }
        if (first) {
            if (line != "probe-egress-cache 1") {
                error = "unexpected manifest header";
                return ManifestStatus::kCorrupt;
            }
            first = false;
            continue;
        }
        if (line.compare(0, 7, "key_id=") == 0) {
            if (!hex_decode(line.substr(7), kKeyIdBytes, manifest.key_id)) {
                error = "invalid manifest key_id";
                return ManifestStatus::kCorrupt;
            }
            continue;
        }
        if (line.compare(0, 13, "next_segment=") == 0) {
            if (!parse_u64_text(line.substr(13), manifest.next_segment)) {
                error = "invalid manifest next_segment";
                return ManifestStatus::kCorrupt;
            }
            continue;
        }
        if (line.compare(0, 14, "next_sequence=") == 0) {
            if (!parse_u64_text(line.substr(14), manifest.next_sequence)) {
                error = "invalid manifest next_sequence";
                return ManifestStatus::kCorrupt;
            }
            continue;
        }
        if (line.compare(0, 8, "segment ") == 0) {
            const auto tokens = manifest_tokens(line.substr(8));
            if (tokens.empty()) {
                error = "invalid manifest segment line";
                return ManifestStatus::kCorrupt;
            }
            SegmentMeta meta;
            const auto state_it = tokens.find("state");
            if (state_it == tokens.end()) {
                error = "manifest segment without state";
                return ManifestStatus::kCorrupt;
            }
            if (state_it->second == "committed") {
                meta.delivered = false;
            } else if (state_it->second == "delivered") {
                meta.delivered = true;
            } else {
                error = "manifest segment has an invalid state";
                return ManifestStatus::kCorrupt;
            }
            if (!token_u64(tokens, "id", meta.id, true) ||
                !token_u64(tokens, "bytes", meta.file_bytes, true) ||
                !token_u64(tokens, "events", meta.events, true) ||
                !token_u64(tokens, "first_sequence", meta.first_sequence, true) ||
                !token_u64(tokens, "last_sequence", meta.last_sequence, true) ||
                !token_u64(tokens, "oldest_observed_ms", meta.oldest_observed_ms, false) ||
                !token_u64(tokens, "newest_observed_ms", meta.newest_observed_ms, false) ||
                !token_hex(tokens, "key_id", kKeyIdBytes, meta.key_id, true) ||
                !token_hex(tokens, "sha256", 32, meta.sha256, true)) {
                error = "manifest segment has invalid fields";
                return ManifestStatus::kCorrupt;
            }
            if (meta.id == 0 || meta.file_bytes == 0 || meta.events == 0 ||
                meta.last_sequence < meta.first_sequence) {
                error = "manifest segment has inconsistent counters";
                return ManifestStatus::kCorrupt;
            }
            if (!manifest.segments.emplace(meta.id, meta).second) {
                error = "duplicate manifest segment id";
                return ManifestStatus::kCorrupt;
            }
            continue;
        }
        error = "unexpected manifest line";
        return ManifestStatus::kCorrupt;
    }
    if (first) {
        error = "empty manifest";
        return ManifestStatus::kCorrupt;
    }
    return ManifestStatus::kLoaded;
}

std::string CacheStore::manifest_text(const SegmentMeta* pending) const {
    std::uint64_t next_segment = next_segment_;
    std::uint64_t next_sequence = next_sequence_;
    if (pending != nullptr) {
        // The pending segment is durable on disk but not yet in segments_;
        // the persisted counters must already account for it so a crash right
        // after this write recovers a consistent view.
        next_segment = std::max(next_segment, pending->id + 1U);
        next_sequence = std::max(next_sequence, pending->last_sequence + 1U);
    }
    std::string text = "probe-egress-cache 1\n";
    if (!key_id_.empty()) {
        text += "key_id=" + hex_encode(key_id_) + "\n";
    }
    text += "next_segment=" + std::to_string(next_segment) + "\n";
    text += "next_sequence=" + std::to_string(next_sequence) + "\n";
    const auto append_segment = [&text](const SegmentMeta& meta) {
        text += "segment id=" + std::to_string(meta.id);
        text += meta.delivered ? " state=delivered" : " state=committed";
        text += " bytes=" + std::to_string(meta.file_bytes);
        text += " events=" + std::to_string(meta.events);
        text += " first_sequence=" + std::to_string(meta.first_sequence);
        text += " last_sequence=" + std::to_string(meta.last_sequence);
        text += " oldest_observed_ms=" + std::to_string(meta.oldest_observed_ms);
        text += " newest_observed_ms=" + std::to_string(meta.newest_observed_ms);
        text += " key_id=" + hex_encode(meta.key_id);
        text += " sha256=" + hex_encode(meta.sha256);
        text += "\n";
    };
    for (const auto& entry : segments_) {
        append_segment(entry.second);
    }
    if (pending != nullptr) {
        append_segment(*pending);
    }
    return text;
}

CacheStore::ManifestWriteStatus CacheStore::write_manifest(std::string& error) {
    return write_manifest(nullptr, error);
}

CacheStore::ManifestWriteStatus CacheStore::write_manifest(const SegmentMeta* pending,
                                                           std::string& error) {
    const std::string text = manifest_text(pending);

    const std::string path = manifest_path(config_.directory);
    const std::string temp_path = path + ".tmp";
    const int fd = ::open(temp_path.c_str(),
                          O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = "cannot open manifest temp file: " + std::string(std::strerror(errno));
        return ManifestWriteStatus::kFailed;
    }
    (void)::fchmod(fd, 0600);
    bool ok = write_all(fd, text.data(), text.size());
    if (ok && ::fsync(fd) != 0) {
        ok = false;
        error = "cannot fsync manifest: " + std::string(std::strerror(errno));
    }
    if (::close(fd) != 0 && ok) {
        ok = false;
        error = "cannot close manifest: " + std::string(std::strerror(errno));
    }
    if (!ok) {
        if (error.empty()) {
            error = "cannot write manifest: " + std::string(std::strerror(errno));
        }
        (void)::unlink(temp_path.c_str());
        return ManifestWriteStatus::kFailed;
    }
    if (::rename(temp_path.c_str(), path.c_str()) != 0) {
        error = "cannot rename manifest: " + std::string(std::strerror(errno));
        (void)::unlink(temp_path.c_str());
        return ManifestWriteStatus::kFailed;
    }
    // From here on the rename is already visible to every reader: the new
    // manifest is authoritative even if the directory fsync fails. Report
    // that as a durability warning, never as a failed commit.
    const bool synced = config_.manifest_dir_fsync
                            ? config_.manifest_dir_fsync(config_.directory)
                            : fsync_directory(config_.directory);
    if (!synced) {
        error = "cannot fsync cache directory after manifest rename";
        return ManifestWriteStatus::kDirFsyncFailed;
    }
    return ManifestWriteStatus::kOk;
}

bool CacheStore::recover(std::string& error) {
    // P2-1: this may be a same-object retry after append/commit failed. The
    // previous open-segment fd/counters refer to a file this recovery is
    // about to discard (or already unlinked); start from a clean open state
    // so append() opens a fresh segment instead of writing into a dead inode.
    reset_open_state();
    Manifest manifest;
    const ManifestStatus manifest_status = load_manifest(manifest, error);
    if (manifest_status == ManifestStatus::kIoError) {
        // A transient I/O error (EMFILE/EIO/EACCES/ELOOP/...) is not
        // corruption: the manifest and every segment may still be perfectly
        // valid. Never delete anything; stay unavailable and retry later.
        segments_.clear();
        undelivered_order_.clear();
        undelivered_bytes_ = 0;
        undelivered_events_ = 0;
        total_segment_bytes_ = 0;
        mark_unavailable("manifest_io", error);
        return false;
    }
    bool exists = manifest_status == ManifestStatus::kLoaded;
    if (manifest_status == ManifestStatus::kCorrupt) {
        audit("CACHE_MANIFEST_CORRUPT", error + " dir=" + config_.directory);
        // The manifest is the authority. Without a readable one no segment can
        // be trusted, so reset the directory instead of delivering garbage.
        for (const auto& entry : list_segments(config_.directory)) {
            unlink_if_exists(segment_path(entry.first, entry.second));
        }
        (void)unlink_if_exists(manifest_path(config_.directory));
        (void)unlink_if_exists(manifest_path(config_.directory) + ".tmp");
        manifest = Manifest{};
        exists = false;
        error.clear();
    }
    (void)unlink_if_exists(manifest_path(config_.directory) + ".tmp");

    if (exists && !manifest.segments.empty()) {
        bool key_mismatch = false;
        for (const auto& entry : manifest.segments) {
            if (entry.second.key_id != key_id_) {
                key_mismatch = true;
                break;
            }
        }
        if (key_mismatch) {
            // Wrong/rotated KEK: never decrypt with the wrong key and never
            // silently delete the old segments. Cache stays unavailable until
            // the right key is restored (KEK rotation is a follow-up,
            // DESIGN §4).
            mark_unavailable("key_mismatch",
                             "manifest key_id does not match the configured cache key");
            error = "cache key does not match existing segments (key_id mismatch)";
            return false;
        }
    }

    std::uint64_t discarded_open = 0;
    std::uint64_t discarded_orphan = 0;
    // Orphan accounting (P2-4): a decodable `.seg` gives the exact event and
    // byte counts that were lost; an undecodable one can only be reported by
    // its file size. Never discard an orphan without saying how much data it
    // held.
    std::uint64_t orphan_events = 0;
    std::uint64_t orphan_bytes = 0;
    std::uint64_t orphan_unknown_segments = 0;
    std::uint64_t orphan_unknown_bytes = 0;
    for (const auto& entry : list_segments(config_.directory)) {
        const std::uint64_t id = entry.first;
        const bool open = entry.second;
        const std::string path = segment_path(id, open);
        if (open) {
            // Uncommitted segment: truncate/discard on recovery, never replay.
            if (::unlink(path.c_str()) == 0) {
                ++discarded_open;
            }
            continue;
        }
        if (!exists || manifest.segments.find(id) == manifest.segments.end()) {
            // Committed file without a manifest entry: the crash happened
            // between rename and manifest update; the segment was never
            // committed, so it must not be delivered. Decode it first (it
            // still carries a valid per-segment DEK) so the discard is
            // accounted with real events/bytes where possible.
            struct stat info {};
            std::uint64_t file_bytes = 0;
            if (::stat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode)) {
                file_bytes = static_cast<std::uint64_t>(info.st_size);
            }
            std::string data;
            std::string decode_error;
            std::uint64_t events = 0;
            bool decoded = false;
            if (read_file_limited(path, kMaxSegmentFileBytes, data, decode_error) ==
                FileReadStatus::kOk) {
                std::string parse_error;
                decoded = decode_segment(data, id, nullptr, nullptr, events, parse_error) ==
                          LoadStatus::kLoaded;
                if (decoded) {
                    file_bytes = data.size();
                }
            }
            if (::unlink(path.c_str()) == 0) {
                ++discarded_orphan;
                if (decoded) {
                    orphan_events += events;
                    orphan_bytes += file_bytes;
                } else {
                    ++orphan_unknown_segments;
                    orphan_unknown_bytes += file_bytes;
                }
            }
        }
    }
    if (discarded_open > 0) {
        audit("CACHE_DISCARD_OPEN", "segments=" + std::to_string(discarded_open));
    }
    if (discarded_orphan > 0) {
        audit("CACHE_DISCARD_ORPHAN",
              "segments=" + std::to_string(discarded_orphan) +
                  " known_events=" + std::to_string(orphan_events) +
                  " known_bytes=" + std::to_string(orphan_bytes) +
                  " unknown_segments=" + std::to_string(orphan_unknown_segments) +
                  " unknown_bytes=" + std::to_string(orphan_unknown_bytes));
    }

    segments_.clear();
    undelivered_order_.clear();
    undelivered_bytes_ = 0;
    undelivered_events_ = 0;
    total_segment_bytes_ = 0;
    std::uint64_t max_id = 0;
    std::uint64_t max_sequence = 0;
    std::uint64_t missing_files = 0;
    if (exists) {
        for (auto it = manifest.segments.begin(); it != manifest.segments.end();) {
            const SegmentMeta meta = it->second;
            struct stat info {};
            const std::string path = segment_path(meta.id, false);
            if (::stat(path.c_str(), &info) != 0) {
                const int stat_errno = errno;
                if (stat_errno == ENOENT) {
                    // The delivered cleanup already removed the file, or it
                    // was lost. That is a real gap but not an I/O fault.
                    ++missing_files;
                    it = manifest.segments.erase(it);
                    continue;
                }
                // EACCES/EIO/ELOOP/...: the segment may be fine, we just
                // cannot see it. Fail closed: keep the manifest entry and the
                // file; never rewrite the manifest or unlink anything.
                const std::string detail =
                    "segment=" + std::to_string(meta.id) +
                    " errno=" + std::to_string(stat_errno) + " (" +
                    std::strerror(stat_errno) + ")";
                audit("CACHE_SEGMENT_STAT_FAILED", detail);
                // Do not keep a partially loaded view around: the store is
                // unavailable and a retry rebuilds it from the manifest.
                segments_.clear();
                undelivered_order_.clear();
                undelivered_bytes_ = 0;
                undelivered_events_ = 0;
                total_segment_bytes_ = 0;
                mark_unavailable("segment_stat", detail);
                return false;
            }
            if (static_cast<std::uint64_t>(info.st_size) != meta.file_bytes) {
                // Size mismatch: the file cannot be the segment the manifest
                // committed. Drop the entry and unlink the file right away so
                // it cannot be picked up as an orphan on the next start.
                audit("CACHE_SEGMENT_SIZE_MISMATCH",
                      "segment=" + std::to_string(meta.id) +
                          " expected=" + std::to_string(meta.file_bytes) +
                          " actual=" + std::to_string(static_cast<std::uint64_t>(info.st_size)));
                (void)::unlink(path.c_str());
                ++missing_files;
                it = manifest.segments.erase(it);
                continue;
            }
            max_id = std::max(max_id, meta.id);
            max_sequence = std::max(max_sequence, meta.last_sequence);
            segments_.emplace(meta.id, meta);
            total_segment_bytes_ += meta.file_bytes;
            if (!meta.delivered) {
                undelivered_order_.push_back(meta.id);
                undelivered_bytes_ += meta.file_bytes;
                undelivered_events_ += meta.events;
            }
            ++it;
        }
        std::sort(undelivered_order_.begin(), undelivered_order_.end());
        next_segment_ = std::max(manifest.next_segment, max_id + 1U);
        next_sequence_ = std::max(manifest.next_sequence, max_sequence + 1U);
    }
    if (missing_files > 0) {
        audit("CACHE_SEGMENT_MISSING", "segments=" + std::to_string(missing_files));
    }
    if (next_segment_ == 0) {
        next_segment_ = 1;
    }
    if (next_sequence_ == 0) {
        next_sequence_ = 1;
    }
    // Persist the corrected view when recovery changed it (e.g. missing
    // entries). Failure is not fatal: the next commit rewrites the manifest.
    if (exists && missing_files > 0) {
        std::string write_error;
        const ManifestWriteStatus write_status = write_manifest(write_error);
        if (write_status == ManifestWriteStatus::kFailed) {
            audit("CACHE_MANIFEST_WRITE_FAILED", write_error);
        } else if (write_status == ManifestWriteStatus::kDirFsyncFailed) {
            audit("CACHE_MANIFEST_DIR_FSYNC_FAILED",
                  "state=recover error=" + write_error);
        }
    }
    return true;
}

std::string CacheStore::manifest_path(const std::string& directory) {
    return directory + "/manifest";
}

std::string CacheStore::segment_path(std::uint64_t segment_id, bool open) const {
    return config_.directory + "/" + format_segment_name(segment_id, open);
}

bool CacheStore::open_segment(std::string& error) {
    if (open_fd_ >= 0) {
        return true;
    }
    open_id_ = next_segment_;
    std::string dek;
    std::string nonce;
    std::string wrapped;
    if (!crypto::random_bytes(kKeyBytes, dek, error) ||
        !crypto::random_bytes(kNonceBytes, nonce, error) ||
        !crypto::wrap_key(key_, nonce, dek, wrapped, error)) {
        return false;
    }

    std::string header;
    header.append(kSegmentMagic, sizeof(kSegmentMagic));
    header.push_back(static_cast<char>(kSegmentVersion));
    header.push_back('\0');
    header.append(key_id_);
    header.append(nonce);
    append_u16(header, static_cast<std::uint16_t>(wrapped.size()));
    header.append(wrapped);

    const std::string path = segment_path(open_id_, true);
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = "cannot create segment " + path + ": " + std::strerror(errno);
        return false;
    }
    (void)::fchmod(fd, 0600);
    if (!write_all(fd, header.data(), header.size())) {
        error = "cannot write segment header: " + std::string(std::strerror(errno));
        ::close(fd);
        (void)::unlink(path.c_str());
        return false;
    }
    open_fd_ = fd;
    open_dek_ = std::move(dek);
    open_bytes_ = header.size();
    open_events_ = 0;
    open_uncommittable_ = false;
    open_first_sequence_ = 0;
    open_last_sequence_ = 0;
    open_oldest_observed_ms_ = 0;
    open_newest_observed_ms_ = 0;
    return true;
}

bool CacheStore::write_record(std::string_view payload, std::uint64_t observed_ms,
                              std::uint64_t sequence, std::string& error) {
    std::string plaintext;
    append_u64(plaintext, sequence);
    append_u64(plaintext, observed_ms);
    append_u32(plaintext, static_cast<std::uint32_t>(payload.size()));
    plaintext.append(payload);

    std::string nonce;
    if (!crypto::random_bytes(kNonceBytes, nonce, error)) {
        return false;
    }
    std::string aad;
    append_u64(aad, open_id_);
    std::string sealed;
    if (!crypto::seal(open_dek_, nonce, plaintext, aad, sealed, error)) {
        return false;
    }

    std::string frame;
    append_u32(frame, static_cast<std::uint32_t>(nonce.size() + sealed.size()));
    frame.append(nonce);
    frame.append(sealed);
    if (!write_all(open_fd_, frame.data(), frame.size())) {
        const int write_errno = errno;
        error = "cannot append segment record: " + std::string(std::strerror(write_errno));
        // Drop the half-written frame so the segment still ends on a record
        // boundary. If even that fails the segment must never be committed.
        if (::ftruncate(open_fd_, static_cast<off_t>(open_bytes_)) != 0) {
            const int truncate_errno = errno;
            open_uncommittable_ = true;
            audit("CACHE_OPEN_TRUNCATE_FAILED",
                  "segment=" + std::to_string(open_id_) +
                      " bytes=" + std::to_string(open_bytes_) +
                      " errno=" + std::to_string(truncate_errno) + " (" +
                      std::strerror(truncate_errno) + ")");
        }
        return false;
    }
    open_bytes_ += frame.size();
    ++open_events_;
    if (open_first_sequence_ == 0) {
        open_first_sequence_ = sequence;
        open_oldest_observed_ms_ = observed_ms;
    }
    open_last_sequence_ = sequence;
    open_newest_observed_ms_ = observed_ms;
    return true;
}

AppendStatus CacheStore::append(std::string_view payload, std::uint64_t& sequence,
                                std::string& error) {
    error.clear();
    if (!available_.load(std::memory_order_relaxed) || closed_) {
        return AppendStatus::kUnavailable;
    }
    if (payload.empty() || payload.size() > kMaxPayloadBytes) {
        error = payload.empty() ? "empty payload" : "payload above 1 MiB";
        return AppendStatus::kInvalid;
    }
    if (open_uncommittable_ || (open_fd_ < 0 && open_bytes_ > 0)) {
        // Should not happen: a previous open segment lost its fd or its tail
        // could not be truncated. Stop writing rather than corrupt it more.
        error = open_uncommittable_ ? "cache open segment is not committable"
                                    : "cache open segment is inconsistent";
        mark_unavailable("io", error);
        return AppendStatus::kUnavailable;
    }

    const std::uint64_t observed_ms = parse_observed_ms(payload);
    const std::size_t record_bytes = kRecordHeaderBytes + kPlaintextHeaderBytes +
                                     payload.size() + kTagBytes;
    const std::size_t projected = (open_fd_ < 0 ? kSegmentHeaderBytes : 0) + record_bytes;

    if (!make_room(projected, error)) {
        if (!error.empty()) {
            // Eviction itself failed (e.g. unlink denied): the bounds can no
            // longer be enforced, so the cache must stop accepting writes.
            mark_unavailable("evict", error);
            return AppendStatus::kUnavailable;
        }
        ++stat_dropped_new_;
        stat_dropped_new_bytes_ += payload.size();
        const std::uint64_t dropped = stat_dropped_new_.load(std::memory_order_relaxed);
        if (dropped == 1 || dropped - last_drop_audit_events_ >= kDropAuditInterval) {
            last_drop_audit_events_ = dropped;
            audit("CACHE_DROP_NEW",
                  "reason=no_space dropped_new=" + std::to_string(dropped) +
                      " dropped_bytes=" +
                      std::to_string(stat_dropped_new_bytes_.load(std::memory_order_relaxed)) +
                      " max_bytes=" + std::to_string(config_.max_bytes) +
                      " open_bytes=" + std::to_string(open_bytes_) +
                      " segments=" + std::to_string(segments_.size()));
        }
        return AppendStatus::kNoSpace;
    }

    if (open_fd_ < 0 && !open_segment(error)) {
        return AppendStatus::kUnavailable;
    }
    const std::uint64_t assigned = next_sequence_;
    if (!write_record(payload, observed_ms, assigned, error)) {
        mark_unavailable("io", error);
        return AppendStatus::kUnavailable;
    }
    ++next_sequence_;
    ++stat_appended_events_;
    stat_appended_bytes_ += payload.size();
    publish_stats();

    if (open_events_ >= config_.segment_events || open_bytes_ >= config_.segment_bytes) {
        std::string commit_error;
        if (!rotate_locked(commit_error)) {
            // The record is in the open segment; stop accepting new events
            // until the operator fixes the filesystem. close() retries.
            mark_unavailable("commit", commit_error);
            error = commit_error;
            // The event itself was written; do not drop it in the caller's
            // accounting, but the cache is now disabled for new events.
            sequence = assigned;
            return AppendStatus::kOk;
        }
    }
    sequence = assigned;
    return AppendStatus::kOk;
}

bool CacheStore::rotate_locked(std::string& error) {
    if (open_uncommittable_) {
        // A failed write could not be truncated away, so the tail is not a
        // whole record. Committing it would make recovery treat the segment
        // as corrupt and delete it wholesale.
        error = "open segment is not committable after a failed truncate";
        return false;
    }
    if (open_fd_ < 0) {
        if (open_bytes_ > 0) {
            error = "open segment lost its file descriptor before commit";
            return false;
        }
        return true;
    }
    if (open_events_ == 0) {
        // Header-only segment: nothing to deliver, remove the file instead of
        // leaving an empty .open behind for the next recovery to discard.
        const std::uint64_t id = open_id_;
        ::close(open_fd_);
        open_fd_ = -1;
        open_bytes_ = 0;
        open_dek_.clear();
        if (id != 0) {
            (void)::unlink(segment_path(id, true).c_str());
        }
        return true;
    }
    const std::uint64_t id = open_id_;
    const std::uint64_t events = open_events_;
    const std::uint64_t bytes = open_bytes_;
    const std::uint64_t first_sequence = open_first_sequence_;
    const std::uint64_t last_sequence = open_last_sequence_;
    const std::uint64_t oldest = open_oldest_observed_ms_;
    const std::uint64_t newest = open_newest_observed_ms_;

    if (::fsync(open_fd_) != 0) {
        error = "cannot fsync open segment: " + std::string(std::strerror(errno));
        return false;
    }
    if (::close(open_fd_) != 0) {
        error = "cannot close open segment: " + std::string(std::strerror(errno));
        open_fd_ = -1;
        return false;
    }
    open_fd_ = -1;
    // open_dek_ / open_* are intentionally kept: until the manifest names the
    // segment the commit can still be rolled back to `.open` and retried.

    const std::string open_path = segment_path(id, true);
    const std::string final_path = segment_path(id, false);
    std::string digest;
    if (!crypto::sha256_file(open_path, digest, error)) {
        return false;
    }
    if (::rename(open_path.c_str(), final_path.c_str()) != 0) {
        error = "cannot rename committed segment: " + std::string(std::strerror(errno));
        return false;
    }

    SegmentMeta meta;
    meta.id = id;
    meta.delivered = false;
    meta.file_bytes = bytes;
    meta.events = events;
    meta.first_sequence = first_sequence;
    meta.last_sequence = last_sequence;
    meta.oldest_observed_ms = oldest;
    meta.newest_observed_ms = newest;
    meta.key_id = key_id_;
    meta.sha256 = std::move(digest);

    // P1: the manifest is the commit point. Do not publish the segment into
    // segments_/undelivered_* and do not clear open_* until it is durable in
    // the manifest; otherwise a manifest failure would leave a `.seg` that is
    // deliverable in memory but an uncounted orphan after a restart.
    if (!fsync_directory(config_.directory)) {
        return abort_commit_locked(id, events, bytes,
                                   "cannot fsync cache directory after segment rename",
                                   error);
    }
    std::string manifest_error;
    const ManifestWriteStatus manifest_status = write_manifest(&meta, manifest_error);
    if (manifest_status == ManifestWriteStatus::kFailed) {
        return abort_commit_locked(id, events, bytes, manifest_error, error);
    }
    if (manifest_status == ManifestWriteStatus::kDirFsyncFailed) {
        // The rename is already visible, so the segment is committed. Only the
        // manifest directory entry's crash durability is in doubt: rolling the
        // `.seg` back to `.open` would leave the on-disk manifest pointing at a
        // non-deliverable file. Keep the segment, record the warning, and let
        // the worst crash case leave the `.seg` as an orphan that recovery
        // audits with its decoded events/bytes.
        audit("CACHE_MANIFEST_DIR_FSYNC_FAILED",
              "segment=" + std::to_string(id) +
                  " events=" + std::to_string(events) +
                  " bytes=" + std::to_string(bytes) +
                  " error=" + manifest_error);
    }

    // The manifest names the segment: it is committed. Publish it in memory.
    segments_.emplace(id, meta);
    undelivered_order_.push_back(id);
    std::sort(undelivered_order_.begin(), undelivered_order_.end());
    undelivered_bytes_ += bytes;
    undelivered_events_ += events;
    total_segment_bytes_ += bytes;
    next_segment_ = std::max(next_segment_, id + 1U);
    next_sequence_ = std::max(next_sequence_, last_sequence + 1U);
    reset_open_state();
    publish_stats();
    return true;
}

bool CacheStore::rollback_commit_locked(std::uint64_t id, std::string& error) {
    const std::string open_path = segment_path(id, true);
    const std::string final_path = segment_path(id, false);
    if (::rename(final_path.c_str(), open_path.c_str()) != 0) {
        error = "cannot roll back committed segment rename: " +
                std::string(std::strerror(errno));
        return false;
    }
    // Reopen for appends so a later rotate/close retries the same records.
    // When this fails the file is still named `.open`; append() then stops
    // the cache and close() accounts the tail via CACHE_OPEN_TAIL_LOST.
    const int fd =
        ::open(open_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        open_fd_ = fd;
    }
    // Persist the rolled-back name; a crash before this point may leave the
    // `.seg` behind, which recovery now audits with its decoded events/bytes.
    (void)fsync_directory(config_.directory);
    return true;
}

bool CacheStore::abort_commit_locked(std::uint64_t id, std::uint64_t events,
                                     std::uint64_t bytes, const std::string& reason,
                                     std::string& error) {
    std::string rollback_error;
    if (rollback_commit_locked(id, rollback_error)) {
        error = reason + " (segment " + std::to_string(id) +
                " rolled back to open for retry)";
        return false;
    }
    // The `.seg` can neither enter the manifest nor be renamed back. Never
    // leave it behind for recovery to discard without a count: account the
    // whole segment exactly once and remove it. The file is complete (fsync +
    // close succeeded) but without a manifest entry it is not deliverable.
    const std::string final_path = segment_path(id, false);
    bool removed = ::unlink(final_path.c_str()) == 0;
    const int unlink_errno = removed ? 0 : errno;
    if (!removed && unlink_errno == ENOENT) {
        removed = true;
    }
    std::string audit_detail =
        "segment=" + std::to_string(id) + " events=" + std::to_string(events) +
        " bytes=" + std::to_string(bytes) + " reason=" + reason + "; " +
        rollback_error;
    if (!removed) {
        audit_detail += " (segment file could not be removed: " +
                        std::string(std::strerror(unlink_errno)) + ")";
    }
    stat_dropped_new_ += events;
    stat_dropped_new_bytes_ += bytes;
    reset_open_state();
    audit("CACHE_OPEN_TAIL_LOST", audit_detail);
    publish_stats();
    error = reason + "; cannot roll back committed segment " + std::to_string(id) +
            ": " + rollback_error + " (events=" + std::to_string(events) +
            " bytes=" + std::to_string(bytes) + " counted as dropped)";
    return false;
}

void CacheStore::reset_open_state() {
    if (open_fd_ >= 0) {
        (void)::close(open_fd_);
        open_fd_ = -1;
    }
    open_id_ = 0;
    open_bytes_ = 0;
    open_events_ = 0;
    open_first_sequence_ = 0;
    open_last_sequence_ = 0;
    open_oldest_observed_ms_ = 0;
    open_newest_observed_ms_ = 0;
    open_dek_.clear();
    open_uncommittable_ = false;
    stat_open_bytes_.store(0, std::memory_order_relaxed);
}

void CacheStore::account_lost_open_tail(const std::string& reason) {
    const std::uint64_t lost_id = open_id_;
    const std::uint64_t lost_events = open_events_;
    const std::uint64_t lost_bytes = open_bytes_;
    stat_dropped_new_ += lost_events;
    stat_dropped_new_bytes_ += lost_bytes;
    reset_open_state();
    audit("CACHE_OPEN_TAIL_LOST",
          "segment=" + std::to_string(lost_id) +
              " events=" + std::to_string(lost_events) +
              " bytes=" + std::to_string(lost_bytes) + " reason=" + reason);
    publish_stats();
}

bool CacheStore::commit_open(std::string& error) {
    error.clear();
    if (!available_.load(std::memory_order_relaxed) || closed_) {
        return false;
    }
    if (!rotate_locked(error)) {
        // The records stay in the open segment (or, for a manifest failure,
        // in the in-memory segment map) and are retried; audit so an operator
        // sees a cache that cannot make progress.
        audit("CACHE_COMMIT_FAILED", error);
        return false;
    }
    return true;
}

bool CacheStore::needs_space(std::size_t projected_bytes) const {
    if (total_segment_bytes_ + open_bytes_ + projected_bytes > config_.max_bytes) {
        return true;
    }
    if (config_.min_free_bytes == 0) {
        return false;
    }
    const std::uint64_t free_bytes = filesystem_free_bytes();
    if (free_bytes == std::numeric_limits<std::uint64_t>::max()) {
        // The max_bytes bound above is still enforced; only the filesystem
        // free-space guard is skipped. Audit (rate limited) so an operator
        // can see that the weaker bound is in effect.
        const std::uint64_t failures =
            stat_statvfs_failures_.fetch_add(1, std::memory_order_relaxed) + 1;
        if (failures == 1 || failures % 1024 == 0) {
            audit("CACHE_STATVFS_FAILED",
                  "dir=" + config_.directory + " failures=" + std::to_string(failures) +
                      " max_bytes=" + std::to_string(config_.max_bytes));
        }
        return false;
    }
    return free_bytes < config_.min_free_bytes ||
           free_bytes - config_.min_free_bytes < projected_bytes;
}

std::uint64_t CacheStore::filesystem_free_bytes() const {
    struct statvfs info {};
    if (::statvfs(config_.directory.c_str(), &info) != 0) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    return static_cast<std::uint64_t>(info.f_bavail) *
           static_cast<std::uint64_t>(info.f_frsize);
}

bool CacheStore::delete_segment(SegmentMeta meta, bool delivered, bool count_evicted,
                                std::string& error) {
    // meta is intentionally by value: callers may pass a reference into
    // segments_, and this function erases that entry, which would dangle.
    const std::string path = segment_path(meta.id, false);
    if (!unlink_if_exists(path)) {
        error = "cannot delete segment " + path + ": " + std::strerror(errno);
        return false;
    }
    segments_.erase(meta.id);
    undelivered_order_.erase(
        std::remove(undelivered_order_.begin(), undelivered_order_.end(), meta.id),
        undelivered_order_.end());
    total_segment_bytes_ -= meta.file_bytes;
    if (!delivered) {
        undelivered_bytes_ -= meta.file_bytes;
        undelivered_events_ -= meta.events;
    }
    if (count_evicted) {
        if (delivered) {
            ++stat_evicted_delivered_;
        } else {
            ++stat_evicted_undelivered_;
            stat_evicted_undelivered_events_ += meta.events;
            audit("CACHE_EVICT_UNDELIVERED",
                  "segment=" + std::to_string(meta.id) +
                      " events=" + std::to_string(meta.events) +
                      " bytes=" + std::to_string(meta.file_bytes) +
                      " oldest_observed_ms=" + std::to_string(meta.oldest_observed_ms) +
                      " evicted_segments=" +
                      std::to_string(stat_evicted_undelivered_.load(
                          std::memory_order_relaxed)) +
                      " evicted_events=" +
                      std::to_string(stat_evicted_undelivered_events_.load(
                          std::memory_order_relaxed)));
        }
    }
    publish_stats();
    std::string manifest_error;
    const ManifestWriteStatus manifest_status = write_manifest(manifest_error);
    if (manifest_status == ManifestWriteStatus::kFailed) {
        // The file is gone; a stale manifest entry is benign because recovery
        // drops entries whose file is missing. Keep going.
        audit("CACHE_MANIFEST_WRITE_FAILED", manifest_error);
    } else if (manifest_status == ManifestWriteStatus::kDirFsyncFailed) {
        audit("CACHE_MANIFEST_DIR_FSYNC_FAILED",
              "segment=" + std::to_string(meta.id) +
                  " events=" + std::to_string(meta.events) +
                  " bytes=" + std::to_string(meta.file_bytes) +
                  " state=deleted error=" + manifest_error);
    }
    return true;
}

bool CacheStore::make_room(std::size_t projected_bytes, std::string& error) {
    error.clear();
    while (needs_space(projected_bytes)) {
        // 1. Normal cleanup deletes delivered segments first (oldest first).
        bool deleted = false;
        for (const auto& entry : segments_) {
            if (entry.second.delivered) {
                deleted = delete_segment(entry.second, true, true, error);
                break;
            }
        }
        if (deleted) {
            if (!error.empty()) {
                return false;
            }
            continue;
        }
        if (!error.empty()) {
            return false;
        }
        // 2. Bounded delivery: evict the oldest committed, undelivered
        //    segment. The open segment is never a candidate.
        if (!undelivered_order_.empty()) {
            const SegmentMeta meta = segments_.at(undelivered_order_.front());
            if (!delete_segment(meta, false, true, error)) {
                return false;
            }
            continue;
        }
        // 3. Only open data remains: stop writing and drop new events.
        return false;
    }
    return true;
}

CacheStats CacheStore::stats() const {
    CacheStats stats;
    stats.available = available_.load(std::memory_order_relaxed);
    stats.appended_events = stat_appended_events_.load(std::memory_order_relaxed);
    stats.appended_bytes = stat_appended_bytes_.load(std::memory_order_relaxed);
    stats.undelivered_segments = stat_undelivered_segments_.load(std::memory_order_relaxed);
    stats.undelivered_bytes = stat_undelivered_bytes_.load(std::memory_order_relaxed);
    stats.undelivered_events = stat_undelivered_events_.load(std::memory_order_relaxed);
    stats.open_bytes = stat_open_bytes_.load(std::memory_order_relaxed);
    stats.oldest_undelivered_observed_ms =
        stat_oldest_undelivered_ms_.load(std::memory_order_relaxed);
    stats.delivered_segments = stat_delivered_segments_.load(std::memory_order_relaxed);
    stats.delivered_events = stat_delivered_events_.load(std::memory_order_relaxed);
    stats.evicted_delivered_segments =
        stat_evicted_delivered_.load(std::memory_order_relaxed);
    stats.evicted_undelivered_segments =
        stat_evicted_undelivered_.load(std::memory_order_relaxed);
    stats.evicted_undelivered_events =
        stat_evicted_undelivered_events_.load(std::memory_order_relaxed);
    stats.dropped_new_events = stat_dropped_new_.load(std::memory_order_relaxed);
    stats.dropped_new_bytes = stat_dropped_new_bytes_.load(std::memory_order_relaxed);
    stats.corrupt_segments = stat_corrupt_segments_.load(std::memory_order_relaxed);
    stats.unavailable_events = stat_unavailable_events_.load(std::memory_order_relaxed);
    return stats;
}

void CacheStore::publish_stats() const {
    stat_undelivered_segments_.store(undelivered_order_.size(),
                                     std::memory_order_relaxed);
    stat_undelivered_bytes_.store(undelivered_bytes_, std::memory_order_relaxed);
    stat_undelivered_events_.store(undelivered_events_, std::memory_order_relaxed);
    stat_open_bytes_.store(open_bytes_, std::memory_order_relaxed);
    std::uint64_t oldest = 0;
    for (const std::uint64_t id : undelivered_order_) {
        const auto it = segments_.find(id);
        if (it == segments_.end()) {
            continue;
        }
        if (oldest == 0 || it->second.oldest_observed_ms < oldest) {
            oldest = it->second.oldest_observed_ms;
        }
    }
    stat_oldest_undelivered_ms_.store(oldest, std::memory_order_relaxed);
}

LoadStatus CacheStore::load_next_undelivered(std::uint64_t& segment_id,
                                             std::vector<std::string>& payloads,
                                             std::vector<std::uint64_t>& sequences,
                                             std::string& error) {
    error.clear();
    payloads.clear();
    sequences.clear();
    if (!available_.load(std::memory_order_relaxed) || closed_) {
        error = "cache is not available";
        return LoadStatus::kError;
    }
    if (undelivered_order_.empty()) {
        return LoadStatus::kNone;
    }
    const std::uint64_t id = undelivered_order_.front();
    const auto it = segments_.find(id);
    if (it == segments_.end()) {
        undelivered_order_.erase(undelivered_order_.begin());
        error = "manifest entry for the next segment is missing";
        return LoadStatus::kCorrupt;
    }
    const SegmentMeta meta = it->second;
    const LoadStatus status = read_segment(meta, payloads, sequences, error);
    if (status == LoadStatus::kLoaded) {
        segment_id = id;
        return status;
    }
    if (status == LoadStatus::kCorrupt) {
        const std::string detail = error;
        ++stat_corrupt_segments_;
        audit("CACHE_CORRUPT_SEGMENT",
              "segment=" + std::to_string(meta.id) + " reason=" + detail);
        std::string delete_error;
        (void)delete_segment(meta, false, false, delete_error);
        error = detail;
        return LoadStatus::kCorrupt;
    }
    return status;
}

LoadStatus CacheStore::read_segment(const SegmentMeta& meta,
                                    std::vector<std::string>& payloads,
                                    std::vector<std::uint64_t>& sequences,
                                    std::string& error) {
    payloads.clear();
    sequences.clear();
    if (meta.file_bytes == 0 || meta.file_bytes > kMaxSegmentFileBytes) {
        error = "segment size out of range";
        return LoadStatus::kCorrupt;
    }
    const std::string path = segment_path(meta.id, false);
    std::string data;
    std::string read_error;
    const FileReadStatus read_status =
        read_file_limited(path, kMaxSegmentFileBytes, data, read_error);
    if (read_status == FileReadStatus::kMissing) {
        // ENOENT is an explicit gap between manifest and disk: corruption.
        error = "segment file is missing";
        return LoadStatus::kCorrupt;
    }
    if (read_status == FileReadStatus::kTooLarge) {
        error = "segment file exceeds the manifest limit";
        return LoadStatus::kCorrupt;
    }
    if (read_status == FileReadStatus::kIoError) {
        // Do not delete a segment we merely could not read; retry later.
        error = read_error;
        return LoadStatus::kError;
    }
    if (data.size() != meta.file_bytes) {
        error = "segment size does not match the manifest";
        return LoadStatus::kCorrupt;
    }
    std::string digest;
    std::string crypto_error;
    if (!crypto::sha256(data, digest, crypto_error)) {
        error = crypto_error;
        return LoadStatus::kError;
    }
    if (digest != meta.sha256) {
        error = "segment checksum mismatch";
        return LoadStatus::kCorrupt;
    }
    std::uint64_t events = 0;
    const LoadStatus status =
        decode_segment(data, meta.id, &payloads, &sequences, events, error);
    if (status != LoadStatus::kLoaded) {
        return status;
    }
    if (payloads.size() != meta.events || sequences.empty() ||
        sequences.front() != meta.first_sequence ||
        sequences.back() != meta.last_sequence) {
        error = "record counters do not match the manifest";
        return LoadStatus::kCorrupt;
    }
    return LoadStatus::kLoaded;
}

LoadStatus CacheStore::decode_segment(const std::string& data, std::uint64_t segment_id,
                                      std::vector<std::string>* payloads,
                                      std::vector<std::uint64_t>* sequences,
                                      std::uint64_t& events, std::string& error) {
    events = 0;
    if (data.size() < kSegmentHeaderBytes) {
        error = "segment shorter than its header";
        return LoadStatus::kCorrupt;
    }
    const char* cursor = data.data();
    if (std::memcmp(cursor, kSegmentMagic, sizeof(kSegmentMagic)) != 0) {
        error = "segment magic mismatch";
        return LoadStatus::kCorrupt;
    }
    std::size_t offset = sizeof(kSegmentMagic);
    if (static_cast<std::uint8_t>(cursor[offset]) != kSegmentVersion) {
        error = "segment version mismatch";
        return LoadStatus::kCorrupt;
    }
    ++offset;
    if (static_cast<std::uint8_t>(cursor[offset]) != 0) {
        error = "segment flags mismatch";
        return LoadStatus::kCorrupt;
    }
    ++offset;
    const std::string header_key_id(cursor + offset, kKeyIdBytes);
    offset += kKeyIdBytes;
    if (header_key_id != key_id_) {
        error = "segment key_id mismatch";
        return LoadStatus::kCorrupt;
    }
    const std::string nonce(cursor + offset, kNonceBytes);
    offset += kNonceBytes;
    const std::uint16_t wrapped_len = read_u16(cursor + offset);
    offset += 2;
    if (wrapped_len != kWrappedDekBytes || data.size() < offset + wrapped_len) {
        error = "segment wrapped DEK length mismatch";
        return LoadStatus::kCorrupt;
    }
    const std::string wrapped(cursor + offset, wrapped_len);
    offset += wrapped_len;
    std::string dek;
    std::string crypto_error;
    if (!crypto::unwrap_key(key_, nonce, wrapped, dek, crypto_error)) {
        error = "cannot unwrap segment DEK: " + crypto_error;
        return LoadStatus::kCorrupt;
    }

    std::uint64_t previous_sequence = 0;
    bool have_sequence = false;
    while (offset < data.size()) {
        if (data.size() - offset < 4) {
            error = "truncated record length";
            return LoadStatus::kCorrupt;
        }
        const std::uint32_t record_len = read_u32(cursor + offset);
        offset += 4;
        if (record_len <= kNonceBytes || record_len > data.size() - offset) {
            error = "record length out of range";
            return LoadStatus::kCorrupt;
        }
        const std::string record_nonce(cursor + offset, kNonceBytes);
        offset += kNonceBytes;
        const std::string sealed(cursor + offset, record_len - kNonceBytes);
        offset += record_len - kNonceBytes;
        std::string aad;
        append_u64(aad, segment_id);
        std::string plaintext;
        if (!crypto::open(dek, record_nonce, sealed, aad, plaintext, crypto_error)) {
            error = "record authentication failed";
            return LoadStatus::kCorrupt;
        }
        if (plaintext.size() < kPlaintextHeaderBytes) {
            error = "record plaintext too short";
            return LoadStatus::kCorrupt;
        }
        const std::uint64_t sequence = read_u64(plaintext.data());
        const std::uint32_t payload_len = read_u32(plaintext.data() + 16);
        if (static_cast<std::size_t>(payload_len) !=
            plaintext.size() - kPlaintextHeaderBytes) {
            error = "record payload length mismatch";
            return LoadStatus::kCorrupt;
        }
        if (have_sequence && sequence <= previous_sequence) {
            error = "record sequences are not increasing";
            return LoadStatus::kCorrupt;
        }
        previous_sequence = sequence;
        have_sequence = true;
        ++events;
        if (payloads != nullptr) {
            payloads->emplace_back(plaintext.data() + kPlaintextHeaderBytes, payload_len);
        }
        if (sequences != nullptr) {
            sequences->push_back(sequence);
        }
    }
    return LoadStatus::kLoaded;
}

bool CacheStore::mark_delivered(std::uint64_t segment_id, std::string& error) {
    error.clear();
    if (closed_) {
        error = "cache is closed";
        return false;
    }
    const auto it = segments_.find(segment_id);
    if (it == segments_.end()) {
        // Already delivered and removed: idempotent.
        return true;
    }
    SegmentMeta meta = it->second;
    if (!meta.delivered) {
        meta.delivered = true;
        segments_[segment_id] = meta;
        std::string manifest_error;
        const ManifestWriteStatus manifest_status = write_manifest(manifest_error);
        if (manifest_status == ManifestWriteStatus::kFailed) {
            segments_[segment_id] = it->second;
            error = manifest_error;
            return false;
        }
        if (manifest_status == ManifestWriteStatus::kDirFsyncFailed) {
            // The renamed manifest already says delivered; only its crash
            // durability is in doubt. Keep the new state and audit.
            audit("CACHE_MANIFEST_DIR_FSYNC_FAILED",
                  "segment=" + std::to_string(segment_id) +
                      " events=" + std::to_string(meta.events) +
                      " bytes=" + std::to_string(meta.file_bytes) +
                      " state=delivered error=" + manifest_error);
        }
    }
    const std::string path = segment_path(segment_id, false);
    if (!unlink_if_exists(path)) {
        error = "cannot unlink delivered segment: " + std::string(std::strerror(errno));
        // The delivered state is durable; recovery/reap will retry.
        return false;
    }
    const std::uint64_t events = meta.events;
    const std::uint64_t bytes = meta.file_bytes;
    segments_.erase(segment_id);
    undelivered_order_.erase(
        std::remove(undelivered_order_.begin(), undelivered_order_.end(), segment_id),
        undelivered_order_.end());
    total_segment_bytes_ -= bytes;
    undelivered_bytes_ -= bytes;
    undelivered_events_ -= events;
    ++stat_delivered_segments_;
    stat_delivered_events_ += events;
    publish_stats();
    std::string manifest_error;
    const ManifestWriteStatus cleanup_status = write_manifest(manifest_error);
    if (cleanup_status == ManifestWriteStatus::kFailed) {
        audit("CACHE_MANIFEST_WRITE_FAILED", manifest_error);
    } else if (cleanup_status == ManifestWriteStatus::kDirFsyncFailed) {
        audit("CACHE_MANIFEST_DIR_FSYNC_FAILED",
              "segment=" + std::to_string(segment_id) +
                  " events=" + std::to_string(events) +
                  " bytes=" + std::to_string(bytes) +
                  " state=cleanup error=" + manifest_error);
    }
    audit("CACHE_SEGMENT_DELIVERED",
          "segment=" + std::to_string(segment_id) + " events=" + std::to_string(events) +
              " bytes=" + std::to_string(bytes));
    return true;
}

void CacheStore::close() {
    if (closed_) {
        return;
    }
    closed_ = true;

    // P2-1: commit the complete prefix even when the store went unavailable
    // (eviction/commit error). Only the open tail is at risk here; committed
    // segments and the manifest are already durable.
    std::string commit_error;
    bool rotate_attempted = false;
    bool committed = false;
    if (open_events_ > 0) {
        if (open_uncommittable_) {
            commit_error = "open segment is not committable after a failed truncate";
        } else if (open_fd_ < 0) {
            commit_error = "open segment lost its file descriptor before commit";
        } else {
            rotate_attempted = true;
            const std::uint64_t id = open_id_;
            const std::uint64_t events = open_events_;
            const std::uint64_t bytes = open_bytes_;
            if (rotate_locked(commit_error)) {
                committed = true;
                audit("CACHE_CLOSE_COMMITTED",
                      "segment=" + std::to_string(id) +
                          " events=" + std::to_string(events) +
                          " bytes=" + std::to_string(bytes));
            }
        }
    } else if (open_fd_ >= 0) {
        // Header-only segment: rotate_locked unlinks the empty file. If even
        // that failed, no event is at risk; the empty file is discarded by the
        // next recovery, so just drop the counters.
        std::string drop_error;
        if (!rotate_locked(drop_error)) {
            open_bytes_ = 0;
            open_dek_.clear();
        }
    }

    if (!committed && open_events_ > 0) {
        // The tail never reached the manifest. Account it as dropped and
        // report it instead of letting the destructor discard it silently.
        account_lost_open_tail(commit_error.empty() ? "unknown" : commit_error);
    }
    if (rotate_attempted && !committed) {
        audit("CACHE_COMMIT_FAILED", "during close: " + commit_error);
    }

    if (available_.load(std::memory_order_relaxed)) {
        // Normal cleanup: remove any delivered segment left on disk.
        std::vector<std::uint64_t> delivered_ids;
        for (const auto& entry : segments_) {
            if (entry.second.delivered) {
                delivered_ids.push_back(entry.first);
            }
        }
        for (const std::uint64_t id : delivered_ids) {
            const auto it = segments_.find(id);
            if (it == segments_.end()) {
                continue;
            }
            const SegmentMeta meta = it->second;
            std::string delete_error;
            if (!delete_segment(meta, true, false, delete_error)) {
                audit("CACHE_REAP_DELIVERED_FAILED", delete_error);
            }
        }
    }
    if (open_fd_ >= 0) {
        ::close(open_fd_);
        open_fd_ = -1;
    }
    // A closed store never accepts appends again, even if open() is retried.
    available_.store(false, std::memory_order_relaxed);
    publish_stats();
}

void CacheStore::audit(const std::string& event, const std::string& detail) const {
    if (audit_) {
        audit_(event, detail);
    }
}

void CacheStore::mark_unavailable(const std::string& reason, const std::string& error) {
    available_.store(false, std::memory_order_relaxed);
    if (unavailable_reason_.empty()) {
        unavailable_reason_ = reason;
        if (!error.empty()) {
            unavailable_reason_ += ": " + error;
        }
    }
    if (unavailable_reported_) {
        return;
    }
    unavailable_reported_ = true;
    ++stat_unavailable_events_;
    audit("CACHE_UNAVAILABLE",
          "reason=" + reason + (error.empty() ? "" : " detail=" + error) +
              " dir=" + config_.directory);
}

}  // namespace cache
}  // namespace egress
}  // namespace probe
