#pragma once

#include "SiteConfig.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace dcsftp {

struct PasswordPromptResult {
    bool accepted = false;
    std::string username;
    std::string password;
    bool rememberInKeyring = false;

    ~PasswordPromptResult() { utf::secureZero(password); }
    PasswordPromptResult() = default;
    PasswordPromptResult(PasswordPromptResult&&) noexcept = default;
    PasswordPromptResult& operator=(PasswordPromptResult&&) noexcept = default;
    PasswordPromptResult(const PasswordPromptResult&) = default;
    PasswordPromptResult& operator=(const PasswordPromptResult&) = default;
};

struct HostKeyVerifyInfo {
    std::string host;
    uint16_t    port = 22;
    std::string keyType;
    std::string fingerprintSha256;
    bool        keyChanged = false; // true = WARNING: host key mismatch!
};

class PasswordStore {
public:
    using PromptFn = std::function<PasswordPromptResult(const SiteProfile& site,
                                                        const std::string& promptText,
                                                        bool askUsername)>;
    using HostKeyFn = std::function<bool(const HostKeyVerifyInfo& info)>;

    static PasswordStore& instance();

    void setStartupInfo(const tExtensionStartupInfo* info);
    const tExtensionStartupInfo* startupInfo() const;

    void setPromptHandler(PromptFn fn);
    void setHostKeyHandler(HostKeyFn fn);

    // Retrieve password from RAM cache, system keyring (libsecret / KWallet), or encrypted local vault
    std::optional<std::string> get(const SiteProfile& site, const std::string& kind = "password");

    // Returns true if a secret is currently stored (in RAM, system keyring, or encrypted local vault)
    bool hasSavedSecret(const SiteProfile& site, const std::string& kind = "password");

    // Store password in RAM cache, and optionally persist to system keyring (with encrypted vault fallback)
    void put(const SiteProfile& site, const std::string& secret, bool persistToKeyring,
             const std::string& kind = "password");

    // Move a saved secret from oldSite to newSite when a site is renamed or edited
    void migrateSecret(const SiteProfile& oldSite, const SiteProfile& newSite,
                       bool persistToKeyring, const std::string& kind = "password");

    // Remove from RAM cache and optionally from keyring + encrypted local vault
    void invalidate(const SiteProfile& site, bool removeFromKeyring = false,
                    const std::string& kind = "password");

    size_t clearRamCache();

    // Ask user for password / passphrase (delegates to Qt6 dialog or DC Extension InputBox)
    PasswordPromptResult promptUser(const SiteProfile& site, const std::string& promptText,
                                    bool askUsername = false);

    // Ask user to accept unknown / changed SSH host key
    bool verifyHostKey(const HostKeyVerifyInfo& info);

private:
    PasswordStore() = default;
    ~PasswordStore();

    static std::string makeKey(const SiteProfile& site, const std::string& kind);

    struct RamEntry {
        std::string secret;
        std::chrono::steady_clock::time_point storedAt;
    };

    mutable std::mutex mutex_;
    tExtensionStartupInfo startupInfo_{};
    bool hasStartupInfo_ = false;
    std::unordered_map<std::string, RamEntry> ramCache_;
    PromptFn promptHandler_;
    HostKeyFn hostKeyHandler_;
};

} // namespace dcsftp
