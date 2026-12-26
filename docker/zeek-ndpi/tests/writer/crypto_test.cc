// Unit tests for the SPK-04 cache at-rest crypto primitives.

#include <cstddef>
#include <fstream>
#include <string>
#include <string_view>

#include "cache/Crypto.h"
#include "test_support.h"

namespace {

using probe::egress::cache::crypto::kKeyBytes;
using probe::egress::cache::crypto::kKeyIdBytes;
using probe::egress::cache::crypto::kNonceBytes;
using probe::egress::cache::crypto::kTagBytes;
using probe::egress::cache::crypto::kWrappedDekBytes;

std::string hex(std::string_view bytes) {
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

std::string repeat(char value, std::size_t count) {
    return std::string(count, value);
}

TEST_CASE(crypto_random_bytes_differ_and_have_requested_size) {
    std::string error;
    std::string first;
    std::string second;
    test::require(
        probe::egress::cache::crypto::random_bytes(kKeyBytes, first, error),
        "random_bytes failed: " + error);
    test::require(
        probe::egress::cache::crypto::random_bytes(kKeyBytes, second, error),
        "random_bytes failed: " + error);
    test::require_eq(first.size(), kKeyBytes, "random byte count");
    test::require_eq(second.size(), kKeyBytes, "random byte count");
    test::require(first != second, "two random draws must differ");

    std::string empty = "unchanged";
    test::require(probe::egress::cache::crypto::random_bytes(0, empty, error),
                  "zero-length random_bytes failed: " + error);
    test::require(empty.empty(), "zero-length random_bytes must clear the output");
}

TEST_CASE(crypto_sha256_matches_known_vectors) {
    using probe::egress::cache::crypto::sha256;
    std::string digest;
    std::string error;
    test::require(sha256("abc", digest, error), "sha256 failed: " + error);
    test::require_eq(
        hex(digest),
        std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        "sha256(abc)");
    test::require(sha256("", digest, error), "sha256 failed: " + error);
    test::require_eq(
        hex(digest),
        std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "sha256(empty)");
}

TEST_CASE(crypto_sha256_file_matches_memory_and_rejects_missing_files) {
    using probe::egress::cache::crypto::sha256;
    using probe::egress::cache::crypto::sha256_file;
    test::TempDir dir;
    const std::string path = dir.path() + "/payload.bin";
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        test::require(out.good(), "cannot create " + path);
        out << "conn.log payload";
    }
    std::string from_file;
    std::string from_memory;
    std::string error;
    test::require(sha256_file(path, from_file, error), "sha256_file failed: " + error);
    test::require(sha256("conn.log payload", from_memory, error),
                  "sha256 failed: " + error);
    test::require(from_file == from_memory, "file and memory digests differ");
    test::require_eq(from_file.size(), std::size_t{32}, "digest size");

    std::string missing;
    test::require(!sha256_file(dir.path() + "/missing.bin", missing, error),
                  "missing file must fail");
    test::require(missing.empty(), "failed sha256_file must not return a digest");
}

TEST_CASE(crypto_gcm_roundtrip_and_tamper_detection) {
    using probe::egress::cache::crypto::open;
    using probe::egress::cache::crypto::seal;
    const std::string key = repeat('k', kKeyBytes);
    const std::string nonce = repeat('n', kNonceBytes);
    const std::string plaintext = "{\"ts\":1700000000.25,\"id\":\"conn\"}";
    const std::string aad = "segment-1";
    std::string error;

    std::string ciphertext;
    test::require(seal(key, nonce, plaintext, aad, ciphertext, error),
                  "seal failed: " + error);
    test::require_eq(ciphertext.size(), plaintext.size() + kTagBytes, "gcm tag appended");
    test::require(ciphertext.find(plaintext) == std::string::npos,
                  "ciphertext must not contain the plaintext");

    std::string opened;
    test::require(open(key, nonce, ciphertext, aad, opened, error),
                  "open failed: " + error);
    test::require(opened == plaintext, "gcm roundtrip mismatch");

    std::string tampered_body = ciphertext;
    tampered_body[0] = static_cast<char>(tampered_body[0] ^ 0x01);
    std::string scratch;
    test::require(!open(key, nonce, tampered_body, aad, scratch, error),
                  "modified ciphertext must not authenticate");

    std::string tampered_tag = ciphertext;
    tampered_tag[tampered_tag.size() - 1] =
        static_cast<char>(tampered_tag[tampered_tag.size() - 1] ^ 0x80);
    test::require(!open(key, nonce, tampered_tag, aad, scratch, error),
                  "modified gcm tag must not authenticate");

    test::require(!open(key, nonce, ciphertext, "segment-2", scratch, error),
                  "different aad must not authenticate");
    test::require(!open(key, repeat('m', kNonceBytes), ciphertext, aad, scratch, error),
                  "different nonce must not authenticate");
    test::require(!open(repeat('x', kKeyBytes), nonce, ciphertext, aad, scratch, error),
                  "different key must not authenticate");

    test::require(!open(key, nonce, ciphertext.substr(0, kTagBytes - 1), aad, scratch,
                        error),
                  "ciphertext shorter than the tag must fail");
}

TEST_CASE(crypto_gcm_handles_empty_plaintext) {
    using probe::egress::cache::crypto::open;
    using probe::egress::cache::crypto::seal;
    const std::string key = repeat('k', kKeyBytes);
    const std::string nonce = repeat('n', kNonceBytes);
    std::string error;
    std::string ciphertext;
    test::require(seal(key, nonce, "", "", ciphertext, error), "seal failed: " + error);
    test::require_eq(ciphertext.size(), kTagBytes, "empty plaintext leaves only the tag");
    std::string plaintext = "not empty";
    test::require(open(key, nonce, ciphertext, "", plaintext, error),
                  "open failed: " + error);
    test::require(plaintext.empty(), "empty plaintext roundtrip");
}

TEST_CASE(crypto_wraps_and_unwraps_the_dek) {
    using probe::egress::cache::crypto::unwrap_key;
    using probe::egress::cache::crypto::wrap_key;
    const std::string kek = repeat('k', kKeyBytes);
    const std::string dek = repeat('d', kKeyBytes);
    const std::string nonce = repeat('n', kNonceBytes);
    std::string error;

    std::string wrapped;
    test::require(wrap_key(kek, nonce, dek, wrapped, error), "wrap failed: " + error);
    test::require_eq(wrapped.size(), kWrappedDekBytes, "wrapped DEK size");
    test::require(wrapped.find(dek) == std::string::npos,
                  "wrapped DEK must not contain the plaintext DEK");

    std::string unwrapped;
    test::require(unwrap_key(kek, nonce, wrapped, unwrapped, error),
                  "unwrap failed: " + error);
    test::require(unwrapped == dek, "DEK roundtrip mismatch");

    std::string tampered = wrapped;
    tampered[tampered.size() / 2] = static_cast<char>(tampered[tampered.size() / 2] ^ 0x40);
    std::string scratch;
    test::require(!unwrap_key(kek, nonce, tampered, scratch, error),
                  "tampered wrapped DEK must not unwrap");
    test::require(!unwrap_key(kek, repeat('m', kNonceBytes), wrapped, scratch, error),
                  "wrong wrapping nonce must not unwrap");
    test::require(!unwrap_key(repeat('x', kKeyBytes), nonce, wrapped, scratch, error),
                  "wrong KEK must not unwrap");
    test::require(!unwrap_key(kek, nonce, wrapped.substr(0, kWrappedDekBytes - 1), scratch,
                              error),
                  "truncated wrapped DEK must not unwrap");

    std::string short_wrap;
    test::require(!wrap_key(kek, nonce, repeat('d', kKeyBytes - 1), short_wrap, error),
                  "wrap must reject a short DEK");
}

TEST_CASE(crypto_key_id_is_the_first_eight_sha256_bytes) {
    using probe::egress::cache::crypto::key_id;
    using probe::egress::cache::crypto::sha256;
    const std::string key = repeat('k', kKeyBytes);
    std::string error;
    std::string digest;
    std::string id;
    test::require(sha256(key, digest, error), "sha256 failed: " + error);
    test::require(key_id(key, id, error), "key_id failed: " + error);
    test::require_eq(id.size(), kKeyIdBytes, "key id size");
    test::require(id == digest.substr(0, kKeyIdBytes), "key id must be the sha256 prefix");

    std::string other_id;
    test::require(key_id(repeat('x', kKeyBytes), other_id, error),
                  "key_id failed: " + error);
    test::require(id != other_id, "different KEKs must have different ids");

    std::string rejected;
    test::require(!key_id(repeat('k', kKeyBytes - 1), rejected, error),
                  "key_id must reject a short KEK");
}

TEST_CASE(crypto_rejects_invalid_parameters) {
    using namespace probe::egress::cache::crypto;
    const std::string key = repeat('k', kKeyBytes);
    const std::string nonce = repeat('n', kNonceBytes);
    std::string error;
    std::string out;

    test::require(!seal(repeat('k', kKeyBytes - 1), nonce, "data", "", out, error),
                  "seal must reject a short key");
    test::require(!seal(key, repeat('n', kNonceBytes - 1), "data", "", out, error),
                  "seal must reject a short nonce");
    test::require(!open(key, nonce, repeat('c', kTagBytes), "wrong-aad", out, error),
                  "open must reject invalid authentication");
}

}  // namespace
