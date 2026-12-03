#include "SftpBackend.h"
#include "ListParser.h"
#include "PasswordStore.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace dcsftp {

namespace {

RemoteEntry entryFromSftpAttrs(const sftp_attributes attrs, const std::string& fallbackName = {}) {
    RemoteEntry e;
    e.name      = attrs->name ? attrs->name : fallbackName;
    e.size      = attrs->size;
    e.mtime     = static_cast<std::time_t>(attrs->mtime);
    e.unixMode  = attrs->permissions;
    e.isDir     = (attrs->type == SSH_FILEXFER_TYPE_DIRECTORY) || S_ISDIR(attrs->permissions);
    e.isSymlink = (attrs->type == SSH_FILEXFER_TYPE_SYMLINK) || S_ISLNK(attrs->permissions);
    if (attrs->owner) e.owner = attrs->owner;
    else if (attrs->flags & SSH_FILEXFER_ATTR_UIDGID) e.owner = std::to_string(attrs->uid);
    if (attrs->group) e.group = attrs->group;
    else if (attrs->flags & SSH_FILEXFER_ATTR_UIDGID) e.group = std::to_string(attrs->gid);

    // Ensure S_IFMT type bits are populated so Double Commander shows dirs/symlinks properly
    if ((e.unixMode & S_IFMT) == 0) {
        if (e.isDir) e.unixMode |= S_IFDIR;
        else if (e.isSymlink) e.unixMode |= S_IFLNK;
        else e.unixMode |= S_IFREG;
    }
    return e;
}

int getChannelExitCode(ssh_channel ch) {
    uint32_t code = 0;
    if (ssh_channel_get_exit_state(ch, &code, nullptr, nullptr) == SSH_OK) {
        return static_cast<int>(code);
    }
    return 0;
}

std::string expandHome(const std::string& p) {
    if (p.empty() || p[0] != '~') return p;
    const char* home = std::getenv("HOME");
    if (!home) return p;
    if (p.size() == 1 || p[1] == '/') return std::string(home) + p.substr(1);
    return p;
}

bool isLiveUnixSocket(const std::string& path) {
    if (path.empty()) return false;
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
}

std::string findLiveSshAgentSocket() {
    if (const char* envSock = std::getenv("SSH_AUTH_SOCK"); envSock && envSock[0] != '\0') {
        if (isLiveUnixSocket(envSock)) return envSock;
    }
    std::string runtimeDir;
    if (const char* xdg = std::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] != '\0') {
        runtimeDir = xdg;
    } else {
        runtimeDir = "/run/user/" + std::to_string(::getuid());
    }
    static const char* kCandidates[] = {
        "/ssh-agent.socket",
        "/gcr/ssh",
        "/keyring/ssh",
        "/gnupg/S.gpg-agent.ssh",
        "/openssh_agent"
    };
    for (const char* rel : kCandidates) {
        std::string full = runtimeDir + rel;
        if (isLiveUnixSocket(full)) return full;
    }
    return {};
}

std::string formatAuthMethods(int methods) {
    std::vector<std::string> names;
    if (methods & SSH_AUTH_METHOD_PUBLICKEY)   names.push_back("publickey");
    if (methods & SSH_AUTH_METHOD_PASSWORD)    names.push_back("password");
    if (methods & SSH_AUTH_METHOD_INTERACTIVE) names.push_back("keyboard-interactive");
    if (methods & SSH_AUTH_METHOD_GSSAPI_MIC)  names.push_back("gssapi");
    if (names.empty()) return "none";
    std::string out;
    for (size_t i = 0; i < names.size(); ++i) {
        if (i > 0) out += ", ";
        out += names[i];
    }
    return out;
}

void applyTcpKeepAlive(ssh_session sess, int keepAliveSec) {
    if (!sess || keepAliveSec <= 0) return;
    socket_t fd = ssh_get_fd(sess);
    if (fd < 0) return;
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof(yes));
#ifdef TCP_KEEPIDLE
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &keepAliveSec, sizeof(keepAliveSec));
#endif
#ifdef TCP_KEEPINTVL
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepAliveSec, sizeof(keepAliveSec));
#endif
#ifdef TCP_KEEPCNT
    int cnt = 4;
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
}

struct SpeedThrottler {
    uint64_t bytesPerSec = 0;
    std::chrono::steady_clock::time_point startTime = std::chrono::steady_clock::now();

    explicit SpeedThrottler(int kbps)
        : bytesPerSec(kbps > 0 ? static_cast<uint64_t>(kbps) * 1024ULL : 0ULL) {}

    void throttle(uint64_t totalTransferred) const {
        if (bytesPerSec == 0 || totalTransferred == 0) return;
        const double expectedSec = static_cast<double>(totalTransferred) / static_cast<double>(bytesPerSec);
        const auto expectedDur = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::duration<double>(expectedSec));
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startTime);
        if (expectedDur > elapsed) {
            std::this_thread::sleep_for(std::min<std::chrono::milliseconds>(
                expectedDur - elapsed, std::chrono::milliseconds(500)));
        }
    }
};

} // namespace

SftpBackend::SftpBackend(SiteProfile profile, LogFn logFn)
    : profile_(std::move(profile)),
      logFn_(std::move(logFn)),
      useScpMode_(profile_.protocol == Protocol::Scp) {}

SftpBackend::~SftpBackend() {
    disconnect();
}

void SftpBackend::log(int msgType, const std::string& msg) const {
    if (logFn_) logFn_(msgType, msg);
}

std::string SftpBackend::resolveServerPath(const std::string& path) const {
    if (path.empty() || path == "~") {
        return homeDir_.empty() ? "/" : homeDir_;
    }
    if (path.rfind("~/", 0) == 0) {
        std::string base = homeDir_.empty() ? "/" : homeDir_;
        return utf::joinRemotePath(base, path.substr(2));
    }
    if (!rootPrefix_.empty()) {
        if (path == "/") return rootPrefix_;
        // Avoid double-prefixing if path already starts with rootPrefix_
        if (path == rootPrefix_ || path.rfind(rootPrefix_ + "/", 0) == 0) {
            return path;
        }
        return utf::joinRemotePath(rootPrefix_, path);
    }
    return path;
}

OpResult SftpBackend::mapSftpError(const std::string& opName) const {
    if (!sftp_) {
        return OpResult::fail(OpStatus::ConnectionError, opName + ": SFTP session closed");
    }
    int err = sftp_get_error(sftp_);
    std::string detail = session_ ? ssh_get_error(session_) : "";
    std::string msg = opName;
    if (!effectiveUser_.empty()) msg += " [user=" + effectiveUser_ + "]";
    msg += " (SFTP code " + std::to_string(err) + ")";
    if (!detail.empty()) msg += ": " + detail;

    switch (err) {
        case SSH_FX_OK:               return OpResult::success();
        case SSH_FX_NO_SUCH_FILE:     return OpResult::fail(OpStatus::NotFound, msg);
        case SSH_FX_FILE_ALREADY_EXISTS: return OpResult::fail(OpStatus::AlreadyExists, msg);
        case SSH_FX_PERMISSION_DENIED:return OpResult::fail(OpStatus::WriteError, msg);
        case SSH_FX_OP_UNSUPPORTED:   return OpResult::fail(OpStatus::NotSupported, msg);
        case SSH_FX_NO_CONNECTION:
        case SSH_FX_CONNECTION_LOST:  return OpResult::fail(OpStatus::ConnectionError, msg);
        default:                      return OpResult::fail(OpStatus::ReadError, msg);
    }
}

OpResult SftpBackend::verifyHostKey() {
    ssh_key srvPubKey = nullptr;
    if (ssh_get_server_publickey(session_, &srvPubKey) < 0) {
        return OpResult::fail(OpStatus::ConnectionError, "Failed to retrieve server public key");
    }

    unsigned char* hash = nullptr;
    size_t hlen = 0;
    std::string fpStr;
    if (ssh_get_publickey_hash(srvPubKey, SSH_PUBLICKEY_HASH_SHA256, &hash, &hlen) == 0) {
        char* b64 = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hlen);
        if (b64) {
            fpStr = b64;
            ssh_string_free_char(b64);
        }
        ssh_clean_pubkey_hash(&hash);
    }
    const char* keyTypeStr = ssh_key_type_to_char(ssh_key_type(srvPubKey));
    std::string keyType = keyTypeStr ? keyTypeStr : "unknown";
    ssh_key_free(srvPubKey);

    enum ssh_known_hosts_e state = ssh_session_is_known_server(session_);
    switch (state) {
        case SSH_KNOWN_HOSTS_OK:
            return OpResult::success();
        case SSH_KNOWN_HOSTS_NOT_FOUND:
        case SSH_KNOWN_HOSTS_UNKNOWN: {
            HostKeyVerifyInfo info{profile_.host, profile_.effectivePort(), keyType, fpStr, false};
            if (!PasswordStore::instance().verifyHostKey(info)) {
                return OpResult::fail(OpStatus::AuthFailed, "SSH host key rejected by user");
            }
            ssh_session_update_known_hosts(session_);
            return OpResult::success();
        }
        case SSH_KNOWN_HOSTS_CHANGED:
        case SSH_KNOWN_HOSTS_OTHER: {
            HostKeyVerifyInfo info{profile_.host, profile_.effectivePort(), keyType, fpStr, true};
            if (!PasswordStore::instance().verifyHostKey(info)) {
                return OpResult::fail(OpStatus::AuthFailed, "SSH host key mismatch rejected");
            }
            return OpResult::success();
        }
        default:
            return OpResult::fail(OpStatus::ConnectionError,
                                  std::string("SSH host key check error: ") + ssh_get_error(session_));
    }
}

OpResult SftpBackend::authenticate(bool& needReconnectWithNewUser) {
    needReconnectWithNewUser = false;

    int rc = ssh_userauth_none(session_, nullptr);
    if (rc == SSH_AUTH_SUCCESS) return OpResult::success();
    if (rc == SSH_AUTH_ERROR) {
        return OpResult::fail(OpStatus::ConnectionError,
                              std::string("SSH userauth_none failed: ") + ssh_get_error(session_));
    }

    const int methods = ssh_userauth_list(session_, nullptr);
    const bool allowPubKey = (methods & SSH_AUTH_METHOD_PUBLICKEY) != 0 || methods == 0;
    const bool allowPass   = (methods & SSH_AUTH_METHOD_PASSWORD) != 0 || methods == 0;
    const bool allowKbdInt = (methods & SSH_AUTH_METHOD_INTERACTIVE) != 0;

    bool agentTried = false;
    int keysTried = 0;

    auto importPrivateKeyWithPassphrase = [&](const std::string& keyPath, ssh_key* outKey) -> int {
        int krc = ssh_pki_import_privkey_file(keyPath.c_str(), nullptr, nullptr, nullptr, outKey);
        if (krc == SSH_OK) return SSH_OK;

        // Try cached passphrase first
        if (auto cached = PasswordStore::instance().get(profile_, "passphrase:" + keyPath)) {
            krc = ssh_pki_import_privkey_file(keyPath.c_str(), cached->c_str(), nullptr, nullptr, outKey);
            if (krc == SSH_OK) return SSH_OK;
            PasswordStore::instance().invalidate(profile_, true, "passphrase:" + keyPath);
        }

        // Prompt user for key passphrase (only reached when server already accepted the key or user explicitly chose it)
        auto pr = PasswordStore::instance().promptUser(
            profile_, "Passphrase for SSH private key:\n" + keyPath, false);
        if (!pr.accepted) return SSH_AGAIN; // user cancelled
        krc = ssh_pki_import_privkey_file(keyPath.c_str(), pr.password.c_str(), nullptr, nullptr, outKey);
        if (krc == SSH_OK) {
            PasswordStore::instance().put(profile_, pr.password,
                                          pr.rememberInKeyring || profile_.savePasswordInKeyring,
                                          "passphrase:" + keyPath);
        }
        return krc;
    };

    auto tryKeyFile = [&](const std::string& keyPath, bool explicitKey) -> int {
        std::error_code ec;
        if (!std::filesystem::exists(keyPath, ec) || !std::filesystem::is_regular_file(keyPath, ec)) {
            return SSH_AUTH_DENIED;
        }
        ++keysTried;

        // Prefer probing <key>.pub first so we never prompt for a passphrase unless the server accepts this key!
        const std::string pubPath = keyPath + ".pub";
        ssh_key pubKey = nullptr;
        if (std::filesystem::exists(pubPath, ec) &&
            ssh_pki_import_pubkey_file(pubPath.c_str(), &pubKey) == SSH_OK && pubKey) {
            int tryRc = ssh_userauth_try_publickey(session_, nullptr, pubKey);
            ssh_key_free(pubKey);
            if (tryRc != SSH_AUTH_SUCCESS) {
                return tryRc;
            }
            // Server accepted this public key! Now load private key (asking passphrase if encrypted).
            ssh_key privKey = nullptr;
            int krc = importPrivateKeyWithPassphrase(keyPath, &privKey);
            if (krc == SSH_AGAIN) return SSH_AUTH_PARTIAL; // user cancelled passphrase
            if (krc != SSH_OK || !privKey) return SSH_AUTH_DENIED;
            int authRc = ssh_userauth_publickey(session_, nullptr, privKey);
            ssh_key_free(privKey);
            return authRc;
        }

        // No .pub sibling file: try loading private key directly (only prompt passphrase if explicitKey)
        ssh_key privKey = nullptr;
        int krc = explicitKey
            ? importPrivateKeyWithPassphrase(keyPath, &privKey)
            : ssh_pki_import_privkey_file(keyPath.c_str(), nullptr, nullptr, nullptr, &privKey);
        if (krc == SSH_AGAIN) return SSH_AUTH_PARTIAL;
        if (krc != SSH_OK || !privKey) return SSH_AUTH_DENIED;

        ssh_key derivedPub = nullptr;
        if (ssh_pki_export_privkey_to_pubkey(privKey, &derivedPub) == SSH_OK && derivedPub) {
            int tryRc = ssh_userauth_try_publickey(session_, nullptr, derivedPub);
            ssh_key_free(derivedPub);
            if (tryRc != SSH_AUTH_SUCCESS) {
                ssh_key_free(privKey);
                return tryRc;
            }
        }
        int authRc = ssh_userauth_publickey(session_, nullptr, privKey);
        ssh_key_free(privKey);
        return authRc;
    };

    if (allowPubKey) {
        // 1) Explicit private key configured in profile
        if (!profile_.privateKeyPath.empty()) {
            int r = tryKeyFile(expandHome(profile_.privateKeyPath), true);
            if (r == SSH_AUTH_SUCCESS) return OpResult::success();
            if (r == SSH_AUTH_PARTIAL) return OpResult::fail(OpStatus::Aborted, "SSH key passphrase cancelled");
        }

        // 2) Live ssh-agent (ONLY if a real socket exists — avoids stale ENOENT socket error!)
        if (profile_.useSshAgent) {
            std::string agentSock = findLiveSshAgentSocket();
            if (!agentSock.empty()) {
                agentTried = true;
                ssh_options_set(session_, SSH_OPTIONS_IDENTITY_AGENT, agentSock.c_str());
                rc = ssh_userauth_agent(session_, nullptr);
                if (rc == SSH_AUTH_SUCCESS) return OpResult::success();
            }
        }

        // 3) Standard default keys in ~/.ssh/ (probed safely via .pub without unnecessary passphrase prompts)
        if (profile_.useSshAgent) {
            std::vector<std::string> defaults = {
                expandHome("~/.ssh/id_ed25519"),
                expandHome("~/.ssh/id_ecdsa"),
                expandHome("~/.ssh/id_rsa"),
                expandHome("~/.ssh/id_dsa")
            };
            std::string explicitExpanded = expandHome(profile_.privateKeyPath);
            for (const auto& kp : defaults) {
                if (kp == explicitExpanded) continue;
                int r = tryKeyFile(kp, false);
                if (r == SSH_AUTH_SUCCESS) return OpResult::success();
                if (r == SSH_AUTH_PARTIAL) return OpResult::fail(OpStatus::Aborted, "SSH key passphrase cancelled");
                if (!ssh_is_connected(session_)) break;
            }
            // Fallback: pick up any custom IdentityFile loaded from ~/.ssh/config (e.g. Host * blocks)
            if (ssh_is_connected(session_)) {
                int autoRc = ssh_userauth_publickey_auto(session_, nullptr, nullptr);
                if (autoRc == SSH_AUTH_SUCCESS) return OpResult::success();
            }
        }
    }

    // 4) Password / keyboard-interactive authentication (ONLY if server allows it!)
    if (!allowPass && !allowKbdInt) {
        std::string userLabel = effectiveUser_.empty() ? "<default>" : effectiveUser_;
        return OpResult::fail(
            OpStatus::AuthFailed,
            "SSH publickey authentication failed for user '" + userLabel + "' on " + profile_.host +
            " (server only allows: " + formatAuthMethods(methods) +
            "; ssh-agent=" + (agentTried ? "checked" : "not running") +
            ", keys tried=" + std::to_string(keysTried) +
            "). Check username, Private Key path, or add key to ssh-agent.");
    }

    if (!ssh_is_connected(session_)) {
        return OpResult::fail(OpStatus::ConnectionError,
                              "SSH server closed connection during authentication (too many auth failures?)");
    }

    auto tryPasswordAuth = [&](const std::string& pwd) -> int {
        if (allowPass) {
            int r = ssh_userauth_password(session_, nullptr, pwd.c_str());
            if (r == SSH_AUTH_SUCCESS) return r;
            if (r == SSH_AUTH_ERROR && !ssh_is_connected(session_)) return r;
        }
        if (allowKbdInt) {
            int r = ssh_userauth_kbdint(session_, nullptr, nullptr);
            while (r == SSH_AUTH_INFO) {
                int nprompts = ssh_userauth_kbdint_getnprompts(session_);
                for (int i = 0; i < nprompts; ++i) {
                    ssh_userauth_kbdint_setanswer(session_, static_cast<unsigned int>(i), pwd.c_str());
                }
                r = ssh_userauth_kbdint(session_, nullptr, nullptr);
            }
            return r;
        }
        return SSH_AUTH_DENIED;
    };

    if (auto cached = PasswordStore::instance().get(profile_)) {
        if (tryPasswordAuth(*cached) == SSH_AUTH_SUCCESS) {
            return OpResult::success();
        }
        PasswordStore::instance().invalidate(profile_, true);
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
        if (!ssh_is_connected(session_)) {
            return OpResult::fail(OpStatus::ConnectionError,
                                  "SSH server closed connection while waiting for password");
        }
        std::string userLabel = effectiveUser_.empty() ? profile_.host : (effectiveUser_ + "@" + profile_.host);
        auto pr = PasswordStore::instance().promptUser(
            profile_,
            (attempt == 0 ? "SSH Password for " : "Authentication failed. Retry password for ") + userLabel + ":",
            effectiveUser_.empty());
        if (!pr.accepted) {
            return OpResult::fail(OpStatus::Aborted, "SSH authentication cancelled");
        }
        if (!pr.username.empty() && pr.username != effectiveUser_) {
            // SSH protocol forbids switching usernames mid-session; save password in RAM and reconnect cleanly!
            profile_.username = pr.username;
            PasswordStore::instance().put(profile_, pr.password,
                                          pr.rememberInKeyring || profile_.savePasswordInKeyring);
            needReconnectWithNewUser = true;
            return OpResult::fail(OpStatus::AuthFailed, "Reconnecting with updated username");
        }
        int r = tryPasswordAuth(pr.password);
        if (r == SSH_AUTH_SUCCESS) {
            const bool persist = pr.rememberInKeyring || profile_.savePasswordInKeyring;
            PasswordStore::instance().put(profile_, pr.password, persist);
            if (pr.rememberInKeyring && !profile_.fromSshConfig && !profile_.savePasswordInKeyring) {
                if (auto saved = SiteConfig::instance().findByVirtualPath(profile_.fullVirtualPath())) {
                    saved->savePasswordInKeyring = true;
                    SiteConfig::instance().upsertSite(*saved);
                    SiteConfig::instance().save();
                }
            }
            return OpResult::success();
        }
    }

    std::string userLabel = effectiveUser_.empty() ? "<default>" : effectiveUser_;
    return OpResult::fail(
        OpStatus::AuthFailed,
        "SSH authentication denied for user '" + userLabel + "' on " + profile_.host +
        " (allowed methods: " + formatAuthMethods(methods) + ")");
}

OpResult SftpBackend::connect() {
    for (int connAttempt = 0; connAttempt < 2; ++connAttempt) {
        disconnect();

        session_ = ssh_new();
        if (!session_) {
            return OpResult::fail(OpStatus::ConnectionError, "Failed to allocate ssh_session");
        }

        const std::string targetHost = !profile_.sshConfigAlias.empty() ? profile_.sshConfigAlias : profile_.host;
        ssh_options_set(session_, SSH_OPTIONS_HOST, targetHost.c_str());

        // Prevent libssh from attempting to open a non-existent SSH_AUTH_SOCK unless a real socket exists
        std::string liveAgent = findLiveSshAgentSocket();
        if (!liveAgent.empty()) {
            ssh_options_set(session_, SSH_OPTIONS_IDENTITY_AGENT, liveAgent.c_str());
        } else {
            ssh_options_set(session_, SSH_OPTIONS_IDENTITY_AGENT, "none");
        }

        // Load ~/.ssh/config first (applies HostName, User, Port, IdentityFile, ProxyJump, etc.)
        ssh_options_parse_config(session_, nullptr);

        // Apply explicit overrides from profile (only when not purely delegating to alias)
        if (!profile_.host.empty() && profile_.sshConfigAlias.empty()) {
            ssh_options_set(session_, SSH_OPTIONS_HOST, profile_.host.c_str());
        }
        if (!profile_.username.empty()) {
            ssh_options_set(session_, SSH_OPTIONS_USER, profile_.username.c_str());
        }
        if (profile_.port != 0 && (!profile_.fromSshConfig || profile_.port != 22)) {
            unsigned int p = profile_.effectivePort();
            ssh_options_set(session_, SSH_OPTIONS_PORT, &p);
        }
        if (!profile_.proxyJump.empty()) {
            ssh_options_set(session_, SSH_OPTIONS_PROXYJUMP, profile_.proxyJump.c_str());
        }
        long timeout = static_cast<long>(std::max(profile_.connectTimeoutSec, 3));
        ssh_options_set(session_, SSH_OPTIONS_TIMEOUT, &timeout);

        log(MSGTYPE_DETAILS, "Connecting to " + std::string(protocolDisplayName(profile_.protocol)) +
                             " " + targetHost + ":" + std::to_string(profile_.effectivePort()));

        if (ssh_connect(session_) != SSH_OK) {
            std::string err = ssh_get_error(session_);
            disconnect();
            log(MSGTYPE_IMPORTANTERROR, "SSH connect failed: " + err);
            return OpResult::fail(OpStatus::ConnectionError, "SSH connect failed: " + err);
        }

        applyTcpKeepAlive(session_, profile_.keepAliveSec);

        if (auto hk = verifyHostKey(); !hk.ok()) {
            disconnect();
            log(MSGTYPE_IMPORTANTERROR, hk.error);
            return hk;
        }

        // Record effective username resolved by libssh (including ~/.ssh/config)
        char* resolvedUser = nullptr;
        if (ssh_options_get(session_, SSH_OPTIONS_USER, &resolvedUser) == SSH_OK && resolvedUser && resolvedUser[0] != '\0') {
            effectiveUser_ = resolvedUser;
            ssh_string_free_char(resolvedUser);
        } else {
            if (resolvedUser) ssh_string_free_char(resolvedUser);
            effectiveUser_ = profile_.username;
            if (effectiveUser_.empty()) {
                if (const char* envUser = std::getenv("USER")) effectiveUser_ = envUser;
            }
        }

        bool needReconnect = false;
        if (auto auth = authenticate(needReconnect); !auth.ok()) {
            disconnect();
            if (needReconnect && connAttempt == 0) {
                continue;
            }
            log(MSGTYPE_IMPORTANTERROR, auth.error);
            return auth;
        }

        if (!useScpMode_) {
            sftp_ = sftp_new(session_);
            if (!sftp_) {
                std::string err = ssh_get_error(session_);
                disconnect();
                return OpResult::fail(OpStatus::ConnectionError, "sftp_new failed: " + err);
            }
            if (sftp_init(sftp_) != SSH_OK) {
                // Gracefully fall back to SCP mode if remote has no sftp-server (e.g. minimal OpenWrt/Alpine)
                log(MSGTYPE_DETAILS, "sftp-server unavailable on " + targetHost + ", switching to SCP exec mode");
                sftp_free(sftp_);
                sftp_ = nullptr;
                useScpMode_ = true;
            }
        }

        // Discover login home directory (essential for external/shared SFTP servers where "/" is Permission Denied!)
        homeDir_.clear();
        rootPrefix_.clear();
        if (!useScpMode_ && sftp_) {
            if (char* canon = sftp_canonicalize_path(sftp_, ".")) {
                homeDir_ = canon;
                ssh_string_free_char(canon);
            }
        } else {
            std::string pwdOut, pwdErr;
            int pwdRc = -1;
            if (runExecCommand("pwd", pwdOut, pwdErr, pwdRc).ok() && pwdRc == 0) {
                homeDir_ = utf::trim(pwdOut);
            }
        }
        if ((profile_.remoteDir.empty() || profile_.remoteDir == "~") && !homeDir_.empty() && homeDir_ != "/") {
            rootPrefix_ = homeDir_;
        } else if (profile_.remoteDir == "/" && !homeDir_.empty() && homeDir_ != "/" && !useScpMode_ && sftp_) {
            // Probe "/" once on connect so restricted external/shared SFTP servers automatically
            // map "/" -> login home directory across ALL pooled connections (browsing, F5, search).
            if (sftp_dir testRoot = sftp_opendir(sftp_, "/")) {
                sftp_closedir(testRoot);
            } else if (sftp_get_error(sftp_) == SSH_FX_PERMISSION_DENIED) {
                rootPrefix_ = homeDir_;
                log(MSGTYPE_DETAILS, "Root '/' denied on " + targetHost +
                                     "; automatically using login home directory '" + homeDir_ + "'");
            }
        }

        log(MSGTYPE_CONNECTCOMPLETE, "Connected to " + targetHost +
                                     (effectiveUser_.empty() ? "" : (" as '" + effectiveUser_ + "'")) +
                                     (homeDir_.empty() ? "" : (" [home: " + homeDir_ + "]")) +
                                     (useScpMode_ ? " (SCP mode)" : " (SFTP mode)"));
        return OpResult::success();
    }
    return OpResult::fail(OpStatus::AuthFailed, "SSH authentication failed");
}

void SftpBackend::disconnect() {
    if (sftp_) {
        sftp_free(sftp_);
        sftp_ = nullptr;
    }
    if (session_) {
        if (ssh_is_connected(session_)) {
            ssh_disconnect(session_);
            log(MSGTYPE_DETAILS, "Closed SSH connection to " + profile_.host);
        }
        ssh_free(session_);
        session_ = nullptr;
    }
}

bool SftpBackend::isConnected() const {
    return session_ != nullptr && ssh_is_connected(session_) && (useScpMode_ || sftp_ != nullptr);
}

bool SftpBackend::ping() {
    if (!isConnected()) return false;
    return ssh_send_ignore(session_, "dc-sftp-keepalive") == SSH_OK && ssh_is_connected(session_);
}

OpResult SftpBackend::ensureConnected() {
    if (isConnected()) return OpResult::success();
    return connect();
}

OpResult SftpBackend::runExecCommand(const std::string& cmd, std::string& stdoutOut,
                                     std::string& stderrOut, int& exitCode) {
    stdoutOut.clear();
    stderrOut.clear();
    exitCode = -1;
    if (auto c = ensureConnected(); !c.ok()) return c;

    ssh_channel ch = ssh_channel_new(session_);
    if (!ch) return OpResult::fail(OpStatus::ConnectionError, "Failed to create SSH channel");
    if (ssh_channel_open_session(ch) != SSH_OK) {
        std::string err = ssh_get_error(session_);
        ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ConnectionError, "SSH open channel failed: " + err);
    }
    if (ssh_channel_request_exec(ch, cmd.c_str()) != SSH_OK) {
        std::string err = ssh_get_error(session_);
        ssh_channel_close(ch);
        ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ReadError, "SSH exec failed: " + err);
    }

    char buf[16384];
    int n = 0;
    while ((n = ssh_channel_read(ch, buf, sizeof(buf), 0)) > 0) {
        stdoutOut.append(buf, static_cast<size_t>(n));
    }
    while ((n = ssh_channel_read(ch, buf, sizeof(buf), 1)) > 0) {
        stderrOut.append(buf, static_cast<size_t>(n));
    }

    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
    exitCode = getChannelExitCode(ch);
    ssh_channel_free(ch);
    return OpResult::success();
}

OpResult SftpBackend::scpListDir(const std::string& remotePath, std::vector<RemoteEntry>& out) {
    const std::string q = utf::shellSingleQuote(remotePath);
    std::string stdoutOut, stderrOut;
    int exitCode = -1;
    auto res = runExecCommand(
        "LC_ALL=C QUOTING_STYLE=literal ls -la --full-time -- " + q +
        " 2>/dev/null || LC_ALL=C QUOTING_STYLE=literal ls -la -- " + q,
        stdoutOut, stderrOut, exitCode);
    if (!res.ok()) return res;
    if (exitCode != 0 && stdoutOut.empty()) {
        return OpResult::fail(OpStatus::NotFound, "SCP list failed: " + stderrOut);
    }
    out = ListParser::parseList(stdoutOut);
    return OpResult::success();
}

OpResult SftpBackend::scpStat(const std::string& remotePath, RemoteEntry& out) {
    if (remotePath == "/") {
        out = RemoteEntry{};
        out.name = "/";
        out.isDir = true;
        out.unixMode = S_IFDIR | 0755;
        return OpResult::success();
    }
    const std::string parent = utf::parentRemotePath(remotePath);
    const std::string base = utf::baseNameRemote(remotePath);
    std::vector<RemoteEntry> list;
    auto res = scpListDir(parent, list);
    if (!res.ok()) return res;
    for (const auto& e : list) {
        if (e.name == base) {
            out = e;
            return OpResult::success();
        }
    }
    return OpResult::fail(OpStatus::NotFound, "Not found: " + remotePath);
}

OpResult SftpBackend::scpDownloadToSink(const std::string& remotePath, uint64_t expectedSize,
                                        const SinkFn& sink, const TransferProgress& progress) {
    if (auto c = ensureConnected(); !c.ok()) return c;

    ssh_channel ch = ssh_channel_new(session_);
    if (!ch || ssh_channel_open_session(ch) != SSH_OK) {
        if (ch) ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ConnectionError, "Failed to open SSH channel for SCP read");
    }
    const std::string cmd = "cat -- " + utf::shellSingleQuote(remotePath);
    if (ssh_channel_request_exec(ch, cmd.c_str()) != SSH_OK) {
        ssh_channel_close(ch);
        ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ReadError, "SCP read exec failed");
    }

    std::vector<char> buf(131072);
    uint64_t transferred = 0;
    bool aborted = false;
    while (true) {
        int n = ssh_channel_read(ch, buf.data(), static_cast<uint32_t>(buf.size()), 0);
        if (n < 0) {
            ssh_channel_close(ch);
            ssh_channel_free(ch);
            return OpResult::fail(OpStatus::ReadError, std::string("SCP read error: ") + ssh_get_error(session_));
        }
        if (n == 0) break;
        if (!sink(buf.data(), static_cast<size_t>(n))) {
            aborted = true;
            break;
        }
        transferred += static_cast<uint64_t>(n);
        if (progress.onProgress && !progress.onProgress(transferred, expectedSize)) {
            aborted = true;
            break;
        }
    }

    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
    int exitCode = getChannelExitCode(ch);
    ssh_channel_free(ch);

    if (aborted) return OpResult::fail(OpStatus::Aborted, "Transfer aborted");
    if (exitCode != 0) return OpResult::fail(OpStatus::ReadError, "Remote cat exited with " + std::to_string(exitCode));
    return OpResult::success();
}

OpResult SftpBackend::scpUploadFromSource(const std::string& remotePath, uint64_t totalSize,
                                          const SourceFn& source, const TransferProgress& progress) {
    if (auto c = ensureConnected(); !c.ok()) return c;

    ssh_channel ch = ssh_channel_new(session_);
    if (!ch || ssh_channel_open_session(ch) != SSH_OK) {
        if (ch) ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ConnectionError, "Failed to open SSH channel for SCP write");
    }
    const std::string cmd = "cat > " + utf::shellSingleQuote(remotePath);
    if (ssh_channel_request_exec(ch, cmd.c_str()) != SSH_OK) {
        ssh_channel_close(ch);
        ssh_channel_free(ch);
        return OpResult::fail(OpStatus::WriteError, "SCP write exec failed");
    }

    std::vector<char> buf(131072);
    uint64_t transferred = 0;
    bool aborted = false;
    while (true) {
        ssize_t n = source(buf.data(), buf.size());
        if (n < 0) {
            aborted = true;
            break;
        }
        if (n == 0) break;
        ssize_t written = 0;
        while (written < n) {
            int w = ssh_channel_write(ch, buf.data() + written, static_cast<uint32_t>(n - written));
            if (w < 0) {
                ssh_channel_close(ch);
                ssh_channel_free(ch);
                return OpResult::fail(OpStatus::WriteError, std::string("SCP write error: ") + ssh_get_error(session_));
            }
            written += w;
        }
        transferred += static_cast<uint64_t>(n);
        if (progress.onProgress && !progress.onProgress(transferred, totalSize)) {
            aborted = true;
            break;
        }
    }

    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
    int exitCode = getChannelExitCode(ch);
    ssh_channel_free(ch);

    if (aborted) return OpResult::fail(OpStatus::Aborted, "Transfer aborted");
    if (exitCode != 0) return OpResult::fail(OpStatus::WriteError, "Remote write exited with " + std::to_string(exitCode));
    return OpResult::success();
}

OpResult SftpBackend::listDir(const std::string& remotePath, std::vector<RemoteEntry>& out) {
    out.clear();
    if (auto c = ensureConnected(); !c.ok()) return c;

    std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) {
        auto r = scpListDir(serverPath, out);
        if (!r.ok() && remotePath == "/" && rootPrefix_.empty() && !homeDir_.empty() && homeDir_ != "/") {
            rootPrefix_ = homeDir_;
            log(MSGTYPE_DETAILS, "Root '/' unavailable on " + profile_.host + "; switched to home directory '" + homeDir_ + "'");
            return scpListDir(homeDir_, out);
        }
        return r;
    }

    sftp_dir dir = sftp_opendir(sftp_, serverPath.c_str());
    if (!dir) {
        // Reconnect once if connection dropped
        if (!ssh_is_connected(session_)) {
            if (auto r = connect(); !r.ok()) return r;
            serverPath = resolveServerPath(remotePath);
            if (useScpMode_) return scpListDir(serverPath, out);
            dir = sftp_opendir(sftp_, serverPath.c_str());
        }
        // On external/shared SFTP servers where "/" is Permission Denied, transparently
        // switch the session base to the user's login home directory (just like FileZilla/WinSCP)!
        if (!dir && remotePath == "/" && rootPrefix_.empty() &&
            sftp_get_error(sftp_) == SSH_FX_PERMISSION_DENIED &&
            !homeDir_.empty() && homeDir_ != "/") {
            rootPrefix_ = homeDir_;
            serverPath = homeDir_;
            log(MSGTYPE_DETAILS, "Root '/' denied on " + profile_.host +
                                 "; automatically using login home directory '" + homeDir_ + "'");
            dir = sftp_opendir(sftp_, serverPath.c_str());
        }
        if (!dir) return mapSftpError("sftp_opendir '" + serverPath + "'");
    }

    // Skip eager sftp_readlink() in listDir (fetched on-demand in stat()/Properties) to halve RTTs,
    // and cap sftp_stat() directory-symlink probing so huge /usr/lib dirs stay responsive on high-latency links.
    int symlinksStatted = 0;
    constexpr int kMaxSymlinkStatsPerDir = 200;
    while (sftp_attributes attrs = sftp_readdir(sftp_, dir)) {
        std::string name = attrs->name ? attrs->name : "";
        if (!name.empty() && name != "." && name != "..") {
            RemoteEntry e = entryFromSftpAttrs(attrs);
            if (e.isSymlink && symlinksStatted < kMaxSymlinkStatsPerDir) {
                ++symlinksStatted;
                const std::string fullPath = utf::joinRemotePath(serverPath, e.name);
                if (sftp_attributes st = sftp_stat(sftp_, fullPath.c_str())) {
                    if (st->type == SSH_FILEXFER_TYPE_DIRECTORY || S_ISDIR(st->permissions)) {
                        e.isDir = true;
                    }
                    sftp_attributes_free(st);
                }
            }
            out.push_back(std::move(e));
        }
        sftp_attributes_free(attrs);
    }

    sftp_closedir(dir);
    return OpResult::success();
}

OpResult SftpBackend::stat(const std::string& remotePath, RemoteEntry& out) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) return scpStat(serverPath, out);

    sftp_attributes attrs = sftp_lstat(sftp_, serverPath.c_str());
    if (!attrs) return mapSftpError("sftp_lstat '" + serverPath + "'");
    out = entryFromSftpAttrs(attrs, utf::baseNameRemote(serverPath));
    sftp_attributes_free(attrs);

    if (out.isSymlink) {
        if (char* target = sftp_readlink(sftp_, serverPath.c_str())) {
            out.linkTarget = target;
            ssh_string_free_char(target);
        }
        if (sftp_attributes st = sftp_stat(sftp_, serverPath.c_str())) {
            if (st->type == SSH_FILEXFER_TYPE_DIRECTORY || S_ISDIR(st->permissions)) {
                out.isDir = true;
            }
            out.size = st->size;
            sftp_attributes_free(st);
        }
    }
    return OpResult::success();
}

OpResult SftpBackend::downloadToSink(const std::string& remotePath,
                                     uint64_t resumeOffset,
                                     uint64_t expectedSize,
                                     const SinkFn& sink,
                                     const TransferProgress& progress) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) return scpDownloadToSink(serverPath, expectedSize, sink, progress);

    sftp_file file = sftp_open(sftp_, serverPath.c_str(), O_RDONLY, 0);
    if (!file) return mapSftpError("sftp_open(read) '" + serverPath + "'");

    uint64_t fileSize = expectedSize;
    if (sftp_attributes st = sftp_fstat(file)) {
        if (st->size > 0) fileSize = st->size;
        sftp_attributes_free(st);
    }

    if (resumeOffset > 0) {
        if (sftp_seek64(file, resumeOffset) != 0) {
            sftp_close(file);
            return mapSftpError("sftp_seek64");
        }
    }

    const auto cfg = SiteConfig::instance().settings();
    SpeedThrottler throttler(profile_.speedLimitKbps);
    size_t chunkSize = static_cast<size_t>(std::clamp(cfg.sftpChunkSizeKb, 16, 512)) * 1024;
    size_t maxInFlight = static_cast<size_t>(std::clamp(cfg.sftpPipelineRequests, 1, 64));
    if (profile_.speedLimitKbps > 0) {
        maxInFlight = std::min<size_t>(maxInFlight, 2);
    }

    if (sftp_limits_t lim = sftp_limits(sftp_)) {
        if (lim->max_read_length > 0 && lim->max_read_length < chunkSize) {
            chunkSize = static_cast<size_t>(lim->max_read_length);
        }
        sftp_limits_free(lim);
    }

    // Use high-throughput pipelined sftp_aio when we know fileSize > chunkSize
    if (fileSize > resumeOffset + chunkSize) {
        struct PendingRead {
            sftp_aio aio = nullptr;
            size_t reqLen = 0;
        };
        std::deque<PendingRead> queue;
        std::vector<char> buf(chunkSize);
        uint64_t remainingToRequest = fileSize - resumeOffset;
        uint64_t transferred = 0;
        OpResult result = OpResult::success();

        auto drainRemaining = [&] {
            std::vector<char> discard(chunkSize);
            while (!queue.empty()) {
                auto p = queue.front();
                queue.pop_front();
                if (p.aio) {
                    sftp_aio_wait_read(&p.aio, discard.data(), discard.size());
                    SFTP_AIO_FREE(p.aio);
                }
            }
        };

        auto enqueueReads = [&]() -> bool {
            while (queue.size() < maxInFlight && remainingToRequest > 0) {
                size_t toReq = static_cast<size_t>(std::min<uint64_t>(chunkSize, remainingToRequest));
                sftp_aio aio = nullptr;
                ssize_t capped = sftp_aio_begin_read(file, toReq, &aio);
                if (capped <= 0 || !aio) {
                    result = mapSftpError("sftp_aio_begin_read");
                    return false;
                }
                queue.push_back({aio, static_cast<size_t>(capped)});
                remainingToRequest -= static_cast<uint64_t>(capped);
            }
            return true;
        };

        if (enqueueReads()) {
            while (!queue.empty()) {
                auto p = queue.front();
                queue.pop_front();
                if (buf.size() < p.reqLen) buf.resize(p.reqLen);
                ssize_t n = sftp_aio_wait_read(&p.aio, buf.data(), p.reqLen);
                SFTP_AIO_FREE(p.aio);
                if (n < 0) {
                    result = mapSftpError("sftp_aio_wait_read");
                    break;
                }
                if (n == 0) {
                    break; // EOF
                }
                if (!sink(buf.data(), static_cast<size_t>(n))) {
                    result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
                    break;
                }
                transferred += static_cast<uint64_t>(n);
                throttler.throttle(transferred);
                if (progress.onProgress && !progress.onProgress(resumeOffset + transferred, fileSize)) {
                    result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
                    break;
                }
                // Handle short read cleanly: fall back if server truncated mid-file
                if (static_cast<size_t>(n) < p.reqLen && remainingToRequest > 0) {
                    // Drain pipeline and seek to exact position to continue sequentially if needed
                    drainRemaining();
                    sftp_seek64(file, resumeOffset + transferred);
                    while (true) {
                        ssize_t r = sftp_read(file, buf.data(), buf.size());
                        if (r < 0) { result = mapSftpError("sftp_read"); break; }
                        if (r == 0) break;
                        if (!sink(buf.data(), static_cast<size_t>(r))) {
                            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
                            break;
                        }
                        transferred += static_cast<uint64_t>(r);
                        if (progress.onProgress && !progress.onProgress(resumeOffset + transferred, fileSize)) {
                            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
                            break;
                        }
                    }
                    break;
                }
                if (!enqueueReads()) break;
            }
        }

        drainRemaining();
        sftp_close(file);
        return result;
    }

    // Small file or unknown size: clean sequential read
    std::vector<char> buf(chunkSize);
    uint64_t transferred = 0;
    OpResult result = OpResult::success();
    while (true) {
        ssize_t n = sftp_read(file, buf.data(), buf.size());
        if (n < 0) {
            result = mapSftpError("sftp_read");
            break;
        }
        if (n == 0) break;
        if (!sink(buf.data(), static_cast<size_t>(n))) {
            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
            break;
        }
        transferred += static_cast<uint64_t>(n);
        throttler.throttle(transferred);
        if (progress.onProgress && !progress.onProgress(resumeOffset + transferred, fileSize)) {
            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
            break;
        }
    }
    sftp_close(file);
    return result;
}

OpResult SftpBackend::uploadFromSource(const std::string& remotePath,
                                       uint64_t resumeOffset,
                                       uint64_t totalSize,
                                       const SourceFn& source,
                                       const TransferProgress& progress) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) return scpUploadFromSource(serverPath, totalSize, source, progress);

    int flags = O_WRONLY | O_CREAT | (resumeOffset > 0 ? 0 : O_TRUNC);
    sftp_file file = sftp_open(sftp_, serverPath.c_str(), flags, 0644);
    if (!file) return mapSftpError("sftp_open(write) '" + serverPath + "'");

    if (resumeOffset > 0) {
        if (sftp_seek64(file, resumeOffset) != 0) {
            sftp_close(file);
            return mapSftpError("sftp_seek64");
        }
    }

    const auto cfg = SiteConfig::instance().settings();
    SpeedThrottler throttler(profile_.speedLimitKbps);
    size_t chunkSize = static_cast<size_t>(std::clamp(cfg.sftpChunkSizeKb, 16, 512)) * 1024;
    size_t maxInFlight = static_cast<size_t>(std::clamp(cfg.sftpPipelineRequests, 1, 64));
    if (profile_.speedLimitKbps > 0) {
        maxInFlight = std::min<size_t>(maxInFlight, 2);
    }

    if (sftp_limits_t lim = sftp_limits(sftp_)) {
        if (lim->max_write_length > 0 && lim->max_write_length < chunkSize) {
            chunkSize = static_cast<size_t>(lim->max_write_length);
        }
        sftp_limits_free(lim);
    }

    std::vector<char> buf(chunkSize);
    std::deque<sftp_aio> queue;
    uint64_t transferred = 0;
    OpResult result = OpResult::success();

    auto waitOne = [&]() -> bool {
        if (queue.empty()) return true;
        sftp_aio aio = queue.front();
        queue.pop_front();
        ssize_t w = sftp_aio_wait_write(&aio);
        SFTP_AIO_FREE(aio);
        if (w < 0) {
            result = mapSftpError("sftp_aio_wait_write");
            return false;
        }
        transferred += static_cast<uint64_t>(w);
        throttler.throttle(transferred);
        if (progress.onProgress && !progress.onProgress(resumeOffset + transferred, totalSize)) {
            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
            return false;
        }
        return true;
    };

    while (result.ok()) {
        ssize_t n = source(buf.data(), chunkSize);
        if (n < 0) {
            result = OpResult::fail(OpStatus::Aborted, "Transfer aborted");
            break;
        }
        if (n == 0) break;

        size_t offset = 0;
        while (offset < static_cast<size_t>(n) && result.ok()) {
            while (queue.size() >= maxInFlight) {
                if (!waitOne()) break;
            }
            if (!result.ok()) break;

            sftp_aio aio = nullptr;
            ssize_t sent = sftp_aio_begin_write(file, buf.data() + offset,
                                                static_cast<size_t>(n) - offset, &aio);
            if (sent <= 0 || !aio) {
                result = mapSftpError("sftp_aio_begin_write");
                break;
            }
            queue.push_back(aio);
            offset += static_cast<size_t>(sent);
        }
    }

    // Always drain all remaining in-flight writes before closing file handle
    while (!queue.empty()) {
        sftp_aio aio = queue.front();
        queue.pop_front();
        ssize_t w = sftp_aio_wait_write(&aio);
        SFTP_AIO_FREE(aio);
        if (result.ok() && w < 0) {
            result = mapSftpError("sftp_aio_wait_write");
        } else if (result.ok() && w > 0) {
            transferred += static_cast<uint64_t>(w);
            if (progress.onProgress) {
                progress.onProgress(resumeOffset + transferred, totalSize);
            }
        }
    }

    if (sftp_close(file) != SSH_OK && result.ok()) {
        result = mapSftpError("sftp_close");
    }
    return result;
}

OpResult SftpBackend::removeFile(const std::string& remotePath) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand("rm -f -- " + utf::shellSingleQuote(serverPath), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }
    return sftp_unlink(sftp_, serverPath.c_str()) == 0
        ? OpResult::success()
        : mapSftpError("sftp_unlink '" + serverPath + "'");
}

OpResult SftpBackend::makeDir(const std::string& remotePath) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (serverPath.empty() || serverPath == "/") {
        return OpResult::success();
    }
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand("mkdir -p -- " + utf::shellSingleQuote(serverPath), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }

    auto isExistingDir = [&](const std::string& p) -> bool {
        if (sftp_attributes st = sftp_stat(sftp_, p.c_str())) {
            bool dir = (st->type == SSH_FILEXFER_TYPE_DIRECTORY) || S_ISDIR(st->permissions);
            sftp_attributes_free(st);
            return dir;
        }
        return false;
    };

    auto mkdirOne = [&](const std::string& p, int& sftpErrOut) -> bool {
        sftpErrOut = SSH_FX_OK;
        if (sftp_mkdir(sftp_, p.c_str(), 0755) == 0) {
            return true;
        }
        sftpErrOut = sftp_get_error(sftp_);
        // SFTP servers return SSH_FX_FILE_ALREADY_EXISTS (11) or SSH_FX_FAILURE (4) when
        // copying/merging into an existing directory (Double Commander calls FsMkDirW unconditionally).
        if ((sftpErrOut == SSH_FX_FILE_ALREADY_EXISTS || sftpErrOut == SSH_FX_FAILURE) &&
            isExistingDir(p)) {
            return true;
        }
        return false;
    };

    int err = SSH_FX_OK;
    if (mkdirOne(serverPath, err)) {
        return OpResult::success();
    }

    // If parent directories don't exist yet, create them iteratively (like `mkdir -p`)
    if (err == SSH_FX_NO_SUCH_FILE || err == SSH_FX_NO_SUCH_PATH) {
        size_t pos = 1;
        while (pos < serverPath.size()) {
            size_t slash = serverPath.find('/', pos);
            std::string sub = (slash == std::string::npos) ? serverPath : serverPath.substr(0, slash);
            if (!sub.empty() && !isExistingDir(sub)) {
                int subErr = SSH_FX_OK;
                if (!mkdirOne(sub, subErr)) {
                    return mapSftpError("sftp_mkdir '" + sub + "'");
                }
            }
            if (slash == std::string::npos) break;
            pos = slash + 1;
        }
        return OpResult::success();
    }

    return mapSftpError("sftp_mkdir '" + serverPath + "'");
}

OpResult SftpBackend::removeDir(const std::string& remotePath) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand("rmdir -- " + utf::shellSingleQuote(serverPath), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }
    return sftp_rmdir(sftp_, serverPath.c_str()) == 0
        ? OpResult::success()
        : mapSftpError("sftp_rmdir '" + serverPath + "'");
}

OpResult SftpBackend::rename(const std::string& oldPath, const std::string& newPath) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string oldSrv = resolveServerPath(oldPath);
    const std::string newSrv = resolveServerPath(newPath);
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand("mv -f -- " + utf::shellSingleQuote(oldSrv) + " " +
                                utf::shellSingleQuote(newSrv), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }
    if (sftp_rename(sftp_, oldSrv.c_str(), newSrv.c_str()) == 0) {
        return OpResult::success();
    }
    // Standard SFTP v3 rename fails if target exists; retry after unlinking target if overwrite requested
    if (sftp_get_error(sftp_) == SSH_FX_FILE_ALREADY_EXISTS ||
        sftp_get_error(sftp_) == SSH_FX_FAILURE) {
        sftp_unlink(sftp_, newSrv.c_str());
        if (sftp_rename(sftp_, oldSrv.c_str(), newSrv.c_str()) == 0) {
            return OpResult::success();
        }
    }
    return mapSftpError("sftp_rename '" + oldSrv + "'");
}

OpResult SftpBackend::chmod(const std::string& remotePath, uint32_t mode) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "chmod %04o -- ", mode & 07777u);
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand(std::string(buf) + utf::shellSingleQuote(serverPath), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }
    return sftp_chmod(sftp_, serverPath.c_str(), mode & 07777u) == 0
        ? OpResult::success()
        : mapSftpError("sftp_chmod '" + serverPath + "'");
}

OpResult SftpBackend::setMtime(const std::string& remotePath, std::time_t mtime) {
    if (mtime <= 0) return OpResult::success();
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string serverPath = resolveServerPath(remotePath);
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        runExecCommand("touch -d @" + std::to_string(mtime) + " -- " +
                       utf::shellSingleQuote(serverPath), out, err, rc);
        return OpResult::success();
    }
    struct sftp_attributes_struct attr{};
    attr.flags = SSH_FILEXFER_ATTR_ACMODTIME;
    attr.atime = static_cast<uint32_t>(mtime);
    attr.mtime = static_cast<uint32_t>(mtime);
    sftp_setstat(sftp_, serverPath.c_str(), &attr);
    return OpResult::success();
}

OpResult SftpBackend::createSymlink(const std::string& target, const std::string& linkPath) {
    if (auto c = ensureConnected(); !c.ok()) return c;
    const std::string linkSrv = resolveServerPath(linkPath);
    if (useScpMode_) {
        std::string out, err;
        int rc = -1;
        auto r = runExecCommand("ln -s -- " + utf::shellSingleQuote(target) + " " +
                                utf::shellSingleQuote(linkSrv), out, err, rc);
        if (!r.ok()) return r;
        return rc == 0 ? OpResult::success() : OpResult::fail(OpStatus::WriteError, err);
    }
    return sftp_symlink(sftp_, target.c_str(), linkSrv.c_str()) == 0
        ? OpResult::success()
        : mapSftpError("sftp_symlink '" + linkSrv + "'");
}

OpResult SftpBackend::rawCommand(const std::string& cmd, std::string& output) {
    std::string err;
    int rc = -1;
    auto res = runExecCommand(cmd, output, err, rc);
    if (!res.ok()) return res;
    if (!err.empty()) {
        if (!output.empty()) output += "\n";
        output += err;
    }
    return rc == 0 ? OpResult::success()
                   : OpResult::fail(OpStatus::ReadError, "Command exited " + std::to_string(rc) + ": " + output);
}

OpResult SftpBackend::searchServerSide(const SearchQuery& query,
                                       const std::function<bool(const SearchHit&)>& onHit,
                                       const std::atomic<bool>& cancelFlag) {
    if (auto c = ensureConnected(); !c.ok()) return c;

    const std::string base = resolveServerPath(query.baseDir.empty() ? "/" : query.baseDir);
    const std::string pat  = query.namePattern.empty() ? "*" : query.namePattern;

    // Strip auto-applied rootPrefix_ from search hits so Go-to-Directory stays inside the WFX session root
    auto toVirtualHitPath = [&](const std::string& p) -> std::string {
        if (rootPrefix_.empty()) return p;
        if (p == rootPrefix_) return "/";
        if (p.rfind(rootPrefix_ + "/", 0) == 0) return p.substr(rootPrefix_.size());
        return p;
    };

    std::string cmd;
    if (query.contentPattern.empty()) {
        // Test GNU find -printf support BEFORE running the search!
        // (Using `find ... -printf || find ...` would run find TWICE whenever GNU find exits 1
        // due to a single unreadable /proc or /sys directory, duplicating every match with size 0!)
        const std::string depthArg = (query.maxDepth > 0)
            ? (" -maxdepth " + std::to_string(query.maxDepth))
            : "";
        const std::string nameFlag = query.caseSensitive ? " -name " : " -iname ";
        const std::string qBase = utf::shellSingleQuote(base);
        const std::string qPat  = utf::shellSingleQuote(pat);
        cmd = "if find /dev/null -maxdepth 0 -printf '' 2>/dev/null; then "
              "find " + qBase + depthArg + nameFlag + qPat + " -printf '%y\\t%s\\t%p\\n' 2>/dev/null; "
              "else "
              "find " + qBase + depthArg + " -name " + qPat + " 2>/dev/null; "
              "fi";
    } else {
        // Fast server-side grep (skips binary files via -I)
        cmd = "grep -rnI";
        if (!query.caseSensitive) cmd += "i";
        if (pat != "*") {
            cmd += " --include=" + utf::shellSingleQuote(pat);
        }
        cmd += " -F -- " + utf::shellSingleQuote(query.contentPattern) + " " +
               utf::shellSingleQuote(base) + " 2>/dev/null";
    }

    ssh_channel ch = ssh_channel_new(session_);
    if (!ch || ssh_channel_open_session(ch) != SSH_OK) {
        if (ch) ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ConnectionError, "Failed to open SSH channel for search");
    }
    if (ssh_channel_request_exec(ch, cmd.c_str()) != SSH_OK) {
        ssh_channel_close(ch);
        ssh_channel_free(ch);
        return OpResult::fail(OpStatus::ReadError, "Failed to start remote search command");
    }

    std::string lineBuf;
    char buf[16384];
    int count = 0;
    std::unordered_set<std::string> seenPaths;

    auto processLine = [&](const std::string& line) -> bool {
        if (line.empty()) return true;
        SearchHit hit;
        if (query.contentPattern.empty()) {
            auto t1 = line.find('\t');
            auto t2 = (t1 != std::string::npos) ? line.find('\t', t1 + 1) : std::string::npos;
            if (t1 != std::string::npos && t2 != std::string::npos) {
                hit.isDir = (line[0] == 'd');
                hit.size = std::strtoull(line.substr(t1 + 1, t2 - t1 - 1).c_str(), nullptr, 10);
                hit.fullPath = line.substr(t2 + 1);
            } else {
                hit.fullPath = line;
            }
            hit.fullPath = utf::normalizeWfxPath(hit.fullPath);
            if (hit.fullPath == base) return true;
            hit.fullPath = toVirtualHitPath(hit.fullPath);
            if (!seenPaths.insert(hit.fullPath).second) return true;
            hit.name = utf::baseNameRemote(hit.fullPath);
        } else {
            // grep -rnI output: /path/to/file:lineNo:matched text
            // Locate ":<digits>:" so filenames containing ':' (e.g. backup-14:30.log) parse intact!
            size_t c1 = std::string::npos;
            size_t c2 = std::string::npos;
            for (size_t pos = 0; (pos = line.find(':', pos)) != std::string::npos; ++pos) {
                size_t j = pos + 1;
                while (j < line.size() && std::isdigit(static_cast<unsigned char>(line[j]))) ++j;
                if (j > pos + 1 && j < line.size() && line[j] == ':') {
                    c1 = pos;
                    c2 = j;
                    break;
                }
            }
            if (c1 == std::string::npos) {
                c1 = line.find(':');
                if (c1 == std::string::npos) return true;
                c2 = line.find(':', c1 + 1);
            }
            hit.fullPath = toVirtualHitPath(utf::normalizeWfxPath(line.substr(0, c1)));
            hit.name = utf::baseNameRemote(hit.fullPath);
            if (c2 != std::string::npos) {
                hit.matchedLine = "L" + line.substr(c1 + 1, c2 - c1 - 1) + ": " +
                                  utf::trim(line.substr(c2 + 1));
                if (hit.matchedLine.size() > 160) hit.matchedLine.resize(160);
            }
        }
        ++count;
        if (!onHit(hit)) return false;
        if (query.maxResults > 0 && count >= query.maxResults) return false;
        return true;
    };

    bool keepGoing = true;
    while (keepGoing && !cancelFlag.load()) {
        int n = ssh_channel_read_timeout(ch, buf, sizeof(buf), 0, 250);
        if (n == SSH_AGAIN) continue;
        if (n < 0) break;
        if (n == 0) {
            if (ssh_channel_is_eof(ch)) break;
            continue;
        }
        lineBuf.append(buf, static_cast<size_t>(n));
        size_t pos = 0;
        while (keepGoing && !cancelFlag.load()) {
            auto nl = lineBuf.find('\n', pos);
            if (nl == std::string::npos) break;
            std::string line = lineBuf.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            pos = nl + 1;
            keepGoing = processLine(line);
        }
        if (pos > 0) lineBuf.erase(0, pos);
    }
    if (keepGoing && !cancelFlag.load() && !lineBuf.empty()) {
        processLine(lineBuf);
    }

    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
    ssh_channel_free(ch);
    return cancelFlag.load() ? OpResult::fail(OpStatus::Aborted, "Search cancelled") : OpResult::success();
}

} // namespace dcsftp
