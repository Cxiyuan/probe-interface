#include "cache/Crypto.h"

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>

namespace probe {
namespace egress {
namespace cache {
namespace crypto {
namespace {

// Lengths are bounded by the 1 MiB writer frame limit, far below INT_MAX, but
// every cast goes through this guard so the compiler and UBSan stay happy.
bool fits_int(std::size_t size) { return size <= static_cast<std::size_t>(INT_MAX); }

std::string openssl_error(const char* what) {
    const unsigned long code = ERR_get_error();
    if (code == 0) {
        return what;
    }
    char text[256];
    ERR_error_string_n(code, text, sizeof(text));
    return std::string(what) + ": " + text;
}

using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using DigestCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

// Common AES-256-GCM setup. When `encrypt` is false the tag is applied by the
// caller before EVP_DecryptFinal_ex().
CipherCtx make_gcm_ctx(std::string_view key, std::string_view nonce, bool encrypt,
                       std::string& error) {
    if (key.size() != kKeyBytes) {
        error = "aes-gcm key must be 32 bytes";
        return CipherCtx(nullptr, &EVP_CIPHER_CTX_free);
    }
    if (nonce.size() != kNonceBytes) {
        error = "aes-gcm nonce must be 12 bytes";
        return CipherCtx(nullptr, &EVP_CIPHER_CTX_free);
    }
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        error = "aes-gcm context allocation failed";
        return ctx;
    }
    if (EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr,
                          encrypt ? 1 : 0) != 1) {
        error = openssl_error("aes-gcm init failed");
        return CipherCtx(nullptr, &EVP_CIPHER_CTX_free);
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kNonceBytes), nullptr) != 1) {
        error = openssl_error("aes-gcm iv length failed");
        return CipherCtx(nullptr, &EVP_CIPHER_CTX_free);
    }
    if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr,
                          reinterpret_cast<const unsigned char*>(key.data()),
                          reinterpret_cast<const unsigned char*>(nonce.data()),
                          encrypt ? 1 : 0) != 1) {
        error = openssl_error("aes-gcm key setup failed");
        return CipherCtx(nullptr, &EVP_CIPHER_CTX_free);
    }
    return ctx;
}

bool update_aad(EVP_CIPHER_CTX* ctx, std::string_view aad, std::string& error) {
    if (aad.empty()) {
        return true;
    }
    if (!fits_int(aad.size())) {
        error = "aes-gcm aad too large";
        return false;
    }
    int produced = 0;
    if (EVP_CipherUpdate(ctx, nullptr, &produced,
                         reinterpret_cast<const unsigned char*>(aad.data()),
                         static_cast<int>(aad.size())) != 1) {
        error = openssl_error("aes-gcm aad failed");
        return false;
    }
    return true;
}

}  // namespace

bool random_bytes(std::size_t size, std::string& out, std::string& error) {
    if (!fits_int(size)) {
        error = "random request too large";
        return false;
    }
    out.assign(size, '\0');
    if (size == 0) {
        return true;
    }
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()),
                   static_cast<int>(size)) != 1) {
        out.clear();
        error = openssl_error("random bytes failed");
        return false;
    }
    return true;
}

bool sha256(std::string_view data, std::string& out, std::string& error) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (EVP_Digest(data.data(), data.size(), digest, &digest_len, EVP_sha256(), nullptr) !=
        1) {
        error = openssl_error("sha256 failed");
        return false;
    }
    if (digest_len != 32) {
        error = "sha256 produced an unexpected length";
        return false;
    }
    out.assign(reinterpret_cast<const char*>(digest), digest_len);
    return true;
}

bool sha256_file(const std::string& path, std::string& out, std::string& error) {
    // O_NOFOLLOW: a symlink planted in the cache directory must not redirect
    // the digest at another file.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = "cannot open " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        error = "not a regular file: " + path;
        ::close(fd);
        return false;
    }
    DigestCtx ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        error = openssl_error("sha256 init failed");
        ::close(fd);
        return false;
    }
    char buffer[64U * 1024U];
    for (;;) {
        const ssize_t got = ::read(fd, buffer, sizeof(buffer));
        if (got > 0) {
            if (EVP_DigestUpdate(ctx.get(), buffer, static_cast<std::size_t>(got)) != 1) {
                error = openssl_error("sha256 update failed");
                ::close(fd);
                return false;
            }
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
        return false;
    }
    if (::close(fd) != 0) {
        error = "cannot close " + path + ": " + std::strerror(errno);
        return false;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1) {
        error = openssl_error("sha256 final failed");
        return false;
    }
    if (digest_len != 32) {
        error = "sha256 produced an unexpected length";
        return false;
    }
    out.assign(reinterpret_cast<const char*>(digest), digest_len);
    return true;
}

bool key_id(std::string_view key, std::string& out, std::string& error) {
    if (key.size() != kKeyBytes) {
        error = "kek must be 32 bytes";
        return false;
    }
    std::string digest;
    if (!sha256(key, digest, error)) {
        return false;
    }
    out.assign(digest.data(), kKeyIdBytes);
    return true;
}

bool seal(std::string_view key, std::string_view nonce, std::string_view plaintext,
          std::string_view aad, std::string& ciphertext, std::string& error) {
    ciphertext.clear();
    CipherCtx ctx = make_gcm_ctx(key, nonce, true, error);
    if (!ctx) {
        return false;
    }
    if (!update_aad(ctx.get(), aad, error)) {
        return false;
    }
    if (!fits_int(plaintext.size())) {
        error = "aes-gcm plaintext too large";
        return false;
    }
    ciphertext.assign(plaintext.size() + kTagBytes, '\0');
    int produced = 0;
    if (!plaintext.empty()) {
        if (EVP_CipherUpdate(ctx.get(),
                             reinterpret_cast<unsigned char*>(ciphertext.data()), &produced,
                             reinterpret_cast<const unsigned char*>(plaintext.data()),
                             static_cast<int>(plaintext.size())) != 1) {
            error = openssl_error("aes-gcm encrypt failed");
            ciphertext.clear();
            return false;
        }
    }
    std::size_t total = static_cast<std::size_t>(produced);
    int final_len = 0;
    if (EVP_CipherFinal_ex(ctx.get(),
                           reinterpret_cast<unsigned char*>(ciphertext.data()) + total,
                           &final_len) != 1) {
        error = openssl_error("aes-gcm encrypt final failed");
        ciphertext.clear();
        return false;
    }
    total += static_cast<std::size_t>(final_len);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(kTagBytes),
                            ciphertext.data() + total) != 1) {
        error = openssl_error("aes-gcm tag failed");
        ciphertext.clear();
        return false;
    }
    ciphertext.resize(total + kTagBytes);
    return true;
}

bool open(std::string_view key, std::string_view nonce, std::string_view ciphertext,
          std::string_view aad, std::string& plaintext, std::string& error) {
    plaintext.clear();
    if (ciphertext.size() < kTagBytes) {
        error = "ciphertext shorter than the gcm tag";
        return false;
    }
    CipherCtx ctx = make_gcm_ctx(key, nonce, false, error);
    if (!ctx) {
        return false;
    }
    if (!update_aad(ctx.get(), aad, error)) {
        return false;
    }
    const std::size_t body_bytes = ciphertext.size() - kTagBytes;
    if (!fits_int(body_bytes)) {
        error = "aes-gcm ciphertext too large";
        return false;
    }
    plaintext.assign(body_bytes, '\0');
    int produced = 0;
    if (body_bytes > 0) {
        if (EVP_CipherUpdate(ctx.get(),
                             reinterpret_cast<unsigned char*>(plaintext.data()), &produced,
                             reinterpret_cast<const unsigned char*>(ciphertext.data()),
                             static_cast<int>(body_bytes)) != 1) {
            error = openssl_error("aes-gcm decrypt failed");
            plaintext.clear();
            return false;
        }
    }
    std::size_t total = static_cast<std::size_t>(produced);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kTagBytes),
                            const_cast<char*>(ciphertext.data() + body_bytes)) != 1) {
        error = openssl_error("aes-gcm tag setup failed");
        plaintext.clear();
        return false;
    }
    int final_len = 0;
    if (EVP_CipherFinal_ex(ctx.get(),
                           reinterpret_cast<unsigned char*>(plaintext.data()) + total,
                           &final_len) != 1) {
        ERR_clear_error();
        error = "aes-gcm authentication failed";
        plaintext.clear();
        return false;
    }
    total += static_cast<std::size_t>(final_len);
    plaintext.resize(total);
    return true;
}

bool wrap_key(std::string_view kek, std::string_view nonce, std::string_view dek,
              std::string& wrapped, std::string& error) {
    if (dek.size() != kKeyBytes) {
        error = "dek must be 32 bytes";
        return false;
    }
    std::string aad;
    std::string id;
    if (!key_id(kek, id, error)) {
        return false;
    }
    aad = id;
    return seal(kek, nonce, dek, aad, wrapped, error);
}

bool unwrap_key(std::string_view kek, std::string_view nonce, std::string_view wrapped,
                std::string& dek, std::string& error) {
    if (wrapped.size() != kWrappedDekBytes) {
        error = "wrapped dek must be 48 bytes";
        return false;
    }
    std::string id;
    if (!key_id(kek, id, error)) {
        return false;
    }
    if (!open(kek, nonce, wrapped, id, dek, error)) {
        return false;
    }
    if (dek.size() != kKeyBytes) {
        error = "unwrapped dek has an unexpected length";
        dek.clear();
        return false;
    }
    return true;
}

}  // namespace crypto
}  // namespace cache
}  // namespace egress
}  // namespace probe
