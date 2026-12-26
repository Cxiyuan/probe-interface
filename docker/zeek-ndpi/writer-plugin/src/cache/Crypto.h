// SPK-04 egress cache at-rest crypto primitives (AES-256-GCM / SHA-256).
//
// The cache library has no Zeek dependency and is built both into the writer
// plugin and into the plain C++ writer-core tests. OpenSSL is provided by the
// Zeek image build stage (libssl-dev) and by the GitHub Actions ubuntu runner.
//
// At-rest layout (see CacheStore.cc):
//   - every segment gets a random 32-byte DEK;
//   - the DEK is wrapped with the 32-byte KEK using AES-256-GCM; the wrapped
//     blob and its nonce live in the segment header;
//   - every record is sealed with the segment DEK under a fresh random nonce;
//   - key_id is the first 8 bytes of SHA-256(KEK) and is stored in the header
//     and in the manifest so a wrong key is detected before any decryption.
//
// There is no plaintext fallback: any crypto failure makes the cache
// unavailable (see CacheStore::open()).

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace probe {
namespace egress {
namespace cache {
namespace crypto {

inline constexpr std::size_t kKeyBytes = 32;
inline constexpr std::size_t kKeyIdBytes = 8;
inline constexpr std::size_t kNonceBytes = 12;
inline constexpr std::size_t kTagBytes = 16;
inline constexpr std::size_t kWrappedDekBytes = kKeyBytes + kTagBytes;

// Fills `out` with `size` bytes from the OS CSPRNG.
bool random_bytes(std::size_t size, std::string& out, std::string& error);

// Raw 32-byte SHA-256 digest of `data`.
bool sha256(std::string_view data, std::string& out, std::string& error);

// Raw 32-byte SHA-256 digest of the file contents.
bool sha256_file(const std::string& path, std::string& out, std::string& error);

// 8-byte key id = SHA-256(key)[0..7].
bool key_id(std::string_view key, std::string& out, std::string& error);

// AES-256-GCM seal/open. `ciphertext` is ciphertext followed by the 16-byte
// GCM tag. `aad` is authenticated but not encrypted.
bool seal(std::string_view key, std::string_view nonce, std::string_view plaintext,
          std::string_view aad, std::string& ciphertext, std::string& error);
bool open(std::string_view key, std::string_view nonce, std::string_view ciphertext,
          std::string_view aad, std::string& plaintext, std::string& error);

// Wraps / unwraps a 32-byte DEK under the KEK. The wrapped blob is 48 bytes
// (32-byte ciphertext + 16-byte tag) and must be stored with `nonce`.
bool wrap_key(std::string_view kek, std::string_view nonce, std::string_view dek,
              std::string& wrapped, std::string& error);
bool unwrap_key(std::string_view kek, std::string_view nonce, std::string_view wrapped,
                std::string& dek, std::string& error);

}  // namespace crypto
}  // namespace cache
}  // namespace egress
}  // namespace probe
