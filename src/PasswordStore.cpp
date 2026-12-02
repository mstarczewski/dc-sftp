#include "PasswordStore.h"
#include "UtfUtils.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifdef DCSFTP_HAVE_LIBSECRET
#include <libsecret/secret.h>
#endif

namespace dcsftp {

namespace {

constexpr std::array<uint8_t, 8> kVaultMagic = {'D', 'C', 'S', 'V', '0', '1', '\0', '\0'};
constexpr size_t kVaultNonceLen = 12;
constexpr size_t kVaultTagLen   = 16;

#ifdef DCSFTP_HAVE_LIBSECRET
const SecretSchema* dcSftpSecretSchema() {
    static const SecretSchema kSchema = {
        "org.doublecmd.dcsftp.Credential",
        SECRET_SCHEMA_NONE,
        {
            {"site_id",  SECRET_SCHEMA_ATTRIBUTE_STRING},
            {"protocol", SECRET_SCHEMA_ATTRIBUTE_STRING},
            {"host",     SECRET_SCHEMA_ATTRIBUTE_STRING},
            {"username", SECRET_SCHEMA_ATTRIBUTE_STRING},
            {"kind",     SECRET_SCHEMA_ATTRIBUTE_STRING},
            {nullptr,    static_cast<SecretSchemaAttributeType>(0)}
        },
        0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
    };
    return &kSchema;
}
#endif

std::string vaultFilePath() {
    std::filesystem::path cfg(SiteConfig::instance().configPath());
    return (cfg.parent_path() / "dcsftp.vault").string();
}

std::string readMachineId() {
    for (const char* p : {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
        std::ifstream f(p);
        std::string id;
        if (f.is_open() && std::getline(f, id)) {
            id = utf::trim(id);
            if (!id.empty()) return id;
        }
    }
    char host[256] = {};
    gethostname(host, sizeof(host) - 1);
    const char* home = std::getenv("HOME");
    return std::string(host) + ":" + (home ? home : "");
}

std::array<uint8_t, 32> deriveVaultKey(const std::string& path) {
    std::string material = "dc-sftp-vault-v1|" + readMachineId() + "|" +
                           std::to_string(static_cast<unsigned long>(getuid())) + "|" + path;
    std::array<uint8_t, 32> key{};
    SHA256(reinterpret_cast<const unsigned char*>(material.data()), material.size(), key.data());
    utf::secureZero(material);
    return key;
}

void appendU32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

bool readU32(const std::vector<uint8_t>& in, size_t& pos, uint32_t& out) {
    if (pos + 4 > in.size()) return false;
    out = static_cast<uint32_t>(in[pos]) |
          (static_cast<uint32_t>(in[pos + 1]) << 8) |
          (static_cast<uint32_t>(in[pos + 2]) << 16) |
          (static_cast<uint32_t>(in[pos + 3]) << 24);
    pos += 4;
    return true;
}

std::mutex gVaultMutex;

std::map<std::string, std::string> loadVaultUnlocked() {
    std::map<std::string, std::string> entries;
    const std::string path = vaultFilePath();

    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return entries;

    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    const size_t headerLen = kVaultMagic.size() + kVaultNonceLen + kVaultTagLen;
    if (raw.size() < headerLen) return entries;
    if (std::memcmp(raw.data(), kVaultMagic.data(), kVaultMagic.size()) != 0) return entries;

    const uint8_t* nonce = raw.data() + kVaultMagic.size();
    const uint8_t* tag   = nonce + kVaultNonceLen;
    const uint8_t* ct    = tag + kVaultTagLen;
    const size_t   ctLen = raw.size() - headerLen;

    auto key = deriveVaultKey(path);
    std::vector<uint8_t> plain(ctLen + 16);
    int outLen1 = 0, outLen2 = 0;
    bool ok = false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx) {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kVaultNonceLen), nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1 &&
            EVP_DecryptUpdate(ctx, plain.data(), &outLen1, ct, static_cast<int>(ctLen)) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kVaultTagLen),
                                const_cast<uint8_t*>(tag)) == 1 &&
            EVP_DecryptFinal_ex(ctx, plain.data() + outLen1, &outLen2) == 1) {
            plain.resize(static_cast<size_t>(outLen1 + outLen2));
            ok = true;
        }
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(key.data(), key.size());

    if (ok) {
        size_t pos = 0;
        while (pos < plain.size()) {
            uint32_t kLen = 0, vLen = 0;
            if (!readU32(plain, pos, kLen) || pos + kLen > plain.size()) break;
            std::string k(reinterpret_cast<const char*>(plain.data() + pos), kLen);
            pos += kLen;
            if (!readU32(plain, pos, vLen) || pos + vLen > plain.size()) break;
            std::string v(reinterpret_cast<const char*>(plain.data() + pos), vLen);
            pos += vLen;
            entries[std::move(k)] = std::move(v);
        }
    }

    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
    return entries;
}

bool saveVaultUnlocked(const std::map<std::string, std::string>& entries) {
    const std::string path = vaultFilePath();
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);

    if (entries.empty()) {
        std::filesystem::remove(path, ec);
        return true;
    }

    std::vector<uint8_t> plain;
    for (const auto& [k, v] : entries) {
        appendU32(plain, static_cast<uint32_t>(k.size()));
        plain.insert(plain.end(), k.begin(), k.end());
        appendU32(plain, static_cast<uint32_t>(v.size()));
        plain.insert(plain.end(), v.begin(), v.end());
    }

    std::array<uint8_t, kVaultNonceLen> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
        return false;
    }

    auto key = deriveVaultKey(path);
    std::vector<uint8_t> ct(plain.size() + 16);
    std::array<uint8_t, kVaultTagLen> tag{};
    int outLen1 = 0, outLen2 = 0;
    bool ok = false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx) {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kVaultNonceLen), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) == 1 &&
            EVP_EncryptUpdate(ctx, ct.data(), &outLen1, plain.data(), static_cast<int>(plain.size())) == 1 &&
            EVP_EncryptFinal_ex(ctx, ct.data() + outLen1, &outLen2) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kVaultTagLen), tag.data()) == 1) {
            ct.resize(static_cast<size_t>(outLen1 + outLen2));
            ok = true;
        }
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(key.data(), key.size());
    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
    if (!ok) return false;

    std::vector<uint8_t> blob;
    blob.reserve(kVaultMagic.size() + nonce.size() + tag.size() + ct.size());
    blob.insert(blob.end(), kVaultMagic.begin(), kVaultMagic.end());
    blob.insert(blob.end(), nonce.begin(), nonce.end());
    blob.insert(blob.end(), tag.begin(), tag.end());
    blob.insert(blob.end(), ct.begin(), ct.end());

    const std::string tmpPath = path + ".tmp";
    int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    (void)::fchmod(fd, 0600);

    size_t written = 0;
    while (written < blob.size()) {
        ssize_t n = ::write(fd, blob.data() + written, blob.size() - written);
        if (n <= 0) {
            ::close(fd);
            std::filesystem::remove(tmpPath, ec);
            return false;
        }
        written += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);

    std::filesystem::rename(tmpPath, path, ec);
    if (ec) {
        std::filesystem::remove(tmpPath, ec);
        return false;
    }
    return true;
}

std::optional<std::string> vaultGet(const std::string& key) {
    std::lock_guard<std::mutex> lk(gVaultMutex);
    auto entries = loadVaultUnlocked();
    std::optional<std::string> res;
    if (auto it = entries.find(key); it != entries.end() && !it->second.empty()) {
        res = it->second;
    }
    for (auto& [k, v] : entries) utf::secureZero(v);
    return res;
}

void vaultPut(const std::string& key, const std::string& secret) {
    std::lock_guard<std::mutex> lk(gVaultMutex);
    auto entries = loadVaultUnlocked();
    entries[key] = secret;
    saveVaultUnlocked(entries);
    for (auto& [k, v] : entries) utf::secureZero(v);
}

void vaultErase(const std::string& key) {
    std::lock_guard<std::mutex> lk(gVaultMutex);
    auto entries = loadVaultUnlocked();
    auto it = entries.find(key);
    if (it != entries.end()) {
        utf::secureZero(it->second);
        entries.erase(it);
        saveVaultUnlocked(entries);
    }
    for (auto& [k, v] : entries) utf::secureZero(v);
}

} // namespace

PasswordStore& PasswordStore::instance() {
    static PasswordStore inst;
    return inst;
}

PasswordStore::~PasswordStore() {
    clearRamCache();
}

void PasswordStore::setStartupInfo(const tExtensionStartupInfo* info) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!info) {
        hasStartupInfo_ = false;
        return;
    }
    const size_t n = std::min<size_t>(info->StructSize, sizeof(startupInfo_));
    std::memset(&startupInfo_, 0, sizeof(startupInfo_));
    std::memcpy(&startupInfo_, info, n);
    hasStartupInfo_ = true;
}

const tExtensionStartupInfo* PasswordStore::startupInfo() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return hasStartupInfo_ ? &startupInfo_ : nullptr;
}

void PasswordStore::setPromptHandler(PromptFn fn) {
    std::lock_guard<std::mutex> lk(mutex_);
    promptHandler_ = std::move(fn);
}

void PasswordStore::setHostKeyHandler(HostKeyFn fn) {
    std::lock_guard<std::mutex> lk(mutex_);
    hostKeyHandler_ = std::move(fn);
}

std::string PasswordStore::makeKey(const SiteProfile& site, const std::string& kind) {
    return site.fullVirtualPath() + "|" + protocolToString(site.protocol) + "|" +
           site.host + ":" + std::to_string(site.effectivePort()) + "|" +
           site.username + "|" + kind;
}

std::optional<std::string> PasswordStore::get(const SiteProfile& site, const std::string& kind) {
    const int ttl = SiteConfig::instance().settings().passwordCacheTtlSec;
    const std::string key = makeKey(site, kind);

    // 1) In-RAM TTL cache
    if (ttl > 0) {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = ramCache_.find(key);
        if (it != ramCache_.end()) {
            const auto age = std::chrono::steady_clock::now() - it->second.storedAt;
            if (std::chrono::duration_cast<std::chrono::seconds>(age).count() <= ttl) {
                return it->second.secret;
            }
            utf::secureZero(it->second.secret);
            ramCache_.erase(it);
        }
    }

    auto cacheInRam = [&](const std::string& val) {
        if (!val.empty() && ttl > 0) {
            std::lock_guard<std::mutex> lk(mutex_);
            ramCache_[key] = RamEntry{val, std::chrono::steady_clock::now()};
        }
    };

    // 2) System keyring (KWallet / GNOME Keyring via libsecret) — always checked regardless of flag
#ifdef DCSFTP_HAVE_LIBSECRET
    {
        GError* err = nullptr;
        gchar* secret = secret_password_lookup_sync(
            dcSftpSecretSchema(),
            nullptr,
            &err,
            "site_id",  site.fullVirtualPath().c_str(),
            "protocol", protocolToString(site.protocol),
            "host",     site.host.c_str(),
            "username", site.username.c_str(),
            "kind",     kind.c_str(),
            nullptr);
        if (err) {
            g_error_free(err);
        }
        if (secret) {
            std::string result(secret);
            secret_password_free(secret);
            if (!result.empty()) {
                cacheInRam(result);
                return result;
            }
        }
    }
#endif

    // 3) Encrypted local vault fallback (AES-256-GCM, 0600)
    if (auto v = vaultGet(key)) {
        cacheInRam(*v);
        return v;
    }

    return std::nullopt;
}

bool PasswordStore::hasSavedSecret(const SiteProfile& site, const std::string& kind) {
    auto s = get(site, kind);
    if (s) {
        utf::secureZero(*s);
        return true;
    }
    return false;
}

void PasswordStore::put(const SiteProfile& site, const std::string& secret,
                        bool persistToKeyring, const std::string& kind) {
    if (secret.empty()) return;
    const int ttl = SiteConfig::instance().settings().passwordCacheTtlSec;
    const std::string key = makeKey(site, kind);

    if (ttl > 0) {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = ramCache_.find(key);
        if (it != ramCache_.end()) {
            utf::secureZero(it->second.secret);
        }
        ramCache_[key] = RamEntry{secret, std::chrono::steady_clock::now()};
    }

    if (!persistToKeyring) return;

    bool storedInSystemKeyring = false;
#ifdef DCSFTP_HAVE_LIBSECRET
    {
        const std::string label = "dc-sftp: " + site.fullVirtualPath() +
                                  " (" + site.username + "@" + site.host + ")";
        GError* err = nullptr;
        gboolean ok = secret_password_store_sync(
            dcSftpSecretSchema(),
            SECRET_COLLECTION_DEFAULT,
            label.c_str(),
            secret.c_str(),
            nullptr,
            &err,
            "site_id",  site.fullVirtualPath().c_str(),
            "protocol", protocolToString(site.protocol),
            "host",     site.host.c_str(),
            "username", site.username.c_str(),
            "kind",     kind.c_str(),
            nullptr);
        if (err) {
            g_error_free(err);
        } else if (ok) {
            storedInSystemKeyring = true;
        }
    }
#endif

    if (storedInSystemKeyring) {
        // Keep storage single-sourced when system keyring works
        vaultErase(key);
    } else {
        // System Secret Service unavailable/locked/disabled -> store encrypted in 0600 dcsftp.vault
        vaultPut(key, secret);
    }
}

void PasswordStore::migrateSecret(const SiteProfile& oldSite, const SiteProfile& newSite,
                                  bool persistToKeyring, const std::string& kind) {
    if (makeKey(oldSite, kind) == makeKey(newSite, kind)) {
        if (!persistToKeyring) {
            invalidate(newSite, true, kind);
        }
        return;
    }
    auto existing = get(oldSite, kind);
    invalidate(oldSite, true, kind);
    if (existing && !existing->empty()) {
        put(newSite, *existing, persistToKeyring, kind);
        utf::secureZero(*existing);
    }
}

void PasswordStore::invalidate(const SiteProfile& site, bool removeFromKeyring,
                               const std::string& kind) {
    const std::string key = makeKey(site, kind);
    {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = ramCache_.find(key);
        if (it != ramCache_.end()) {
            utf::secureZero(it->second.secret);
            ramCache_.erase(it);
        }
    }
    if (!removeFromKeyring) return;

#ifdef DCSFTP_HAVE_LIBSECRET
    {
        GError* err = nullptr;
        secret_password_clear_sync(
            dcSftpSecretSchema(),
            nullptr,
            &err,
            "site_id",  site.fullVirtualPath().c_str(),
            "protocol", protocolToString(site.protocol),
            "host",     site.host.c_str(),
            "username", site.username.c_str(),
            "kind",     kind.c_str(),
            nullptr);
        if (err) g_error_free(err);
    }
#endif
    vaultErase(key);
}

size_t PasswordStore::clearRamCache() {
    std::lock_guard<std::mutex> lk(mutex_);
    const size_t n = ramCache_.size();
    for (auto& [k, entry] : ramCache_) {
        utf::secureZero(entry.secret);
    }
    ramCache_.clear();
    return n;
}

PasswordPromptResult PasswordStore::promptUser(const SiteProfile& site,
                                               const std::string& promptText,
                                               bool askUsername) {
    PromptFn handler;
    tInputBoxProc fallbackInput = nullptr;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        handler = promptHandler_;
        if (hasStartupInfo_) fallbackInput = startupInfo_.InputBox;
    }

    if (handler) {
        return handler(site, promptText, askUsername);
    }

    PasswordPromptResult res;
    res.username = site.username;
    if (fallbackInput) {
        std::array<char, 512> buf{};
        std::string caption = "dc-sftp — " + site.name;
        if (fallbackInput(caption.c_str(), promptText.c_str(), 1, buf.data(),
                          static_cast<int32_t>(buf.size()))) {
            res.accepted = true;
            res.password = std::string(buf.data());
            std::memset(buf.data(), 0, buf.size());
        }
    }
    return res;
}

bool PasswordStore::verifyHostKey(const HostKeyVerifyInfo& info) {
    HostKeyFn handler;
    tMessageBoxProc fallbackMsg = nullptr;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        handler = hostKeyHandler_;
        if (hasStartupInfo_) fallbackMsg = startupInfo_.MessageBox;
    }

    if (handler) {
        return handler(info);
    }
    if (SiteConfig::instance().settings().autoAcceptNewHostKeys && !info.keyChanged) {
        return true;
    }
    if (fallbackMsg) {
        std::string msg = info.keyChanged
            ? ("WARNING: Host key for " + info.host + " has CHANGED!\n"
               "Key type: " + info.keyType + "\nFingerprint: " + info.fingerprintSha256 +
               "\n\nAccept anyway?")
            : ("Unknown SSH host key for " + info.host + ":" + std::to_string(info.port) +
               "\nKey type: " + info.keyType + "\nFingerprint: " + info.fingerprintSha256 +
               "\n\nTrust and save to known_hosts?");
        long flags = DC_MB_YESNO | (info.keyChanged ? DC_MB_ICONWARNING : DC_MB_ICONQUESTION);
        return fallbackMsg(msg.c_str(), "dc-sftp SSH Host Key", flags) == DC_IDYES;
    }
    return false;
}

} // namespace dcsftp
