#pragma once

#include "RemoteBackend.h"

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace dcsftp {

struct SiteProfile {
    std::string id;                // Unique key / display path (e.g. "Proxmox/LXC-A" or "MyFTP")
    std::string folder;            // Optional folder path (e.g. "Proxmox" or "Proxmox/Prod")
    std::string name;              // Leaf display name (e.g. "LXC-A")
    Protocol    protocol = Protocol::Sftp;
    std::string host;
    uint16_t    port = 22;
    std::string username;
    std::string remoteDir = "/";
    std::string privateKeyPath;
    std::string proxyJump;         // Optional SSH JumpHost (for SFTP/SCP)
    std::string sshConfigAlias;    // Non-empty when imported/resolved via ~/.ssh/config

    // FTP/FTPS options
    bool        ftpPassive = true;
    bool        verifyTlsCert = false; // Self-signed certs are common on LAN/Proxmox FTP
    bool        useMlsd = true;
    std::string charset = "UTF-8";
    std::string proxyUrl;              // Optional proxy (e.g. socks5h://127.0.0.1:1080 or http://...)
    std::string initCommands;          // Optional semicolon-separated FTP commands on connect

    // Auth / Storage options
    bool        useSshAgent = true;
    bool        savePasswordInKeyring = true;
    bool        fromSshConfig = false; // Ephemeral entry discovered from ~/.ssh/config

    // Timeouts & behavior
    int         connectTimeoutSec = 15;
    int         keepAliveSec = 30;
    int         speedLimitKbps = 0;    // 0 = unlimited (KiB/s)

    std::string fullVirtualPath() const {
        if (folder.empty()) return name;
        return folder + "/" + name;
    }

    uint16_t effectivePort() const {
        return port ? port : defaultPortForProtocol(protocol);
    }
};

struct GlobalSettings {
    std::string terminalCommand;     // Empty = auto-detect ($TERMINAL, konsole, kitty, alacritty, ...)
    int         dirCacheTtlSec = 20; // Directory listing cache TTL
    int         passwordCacheTtlSec = 1800; // In-RAM password cache TTL (30 min)
    bool        showSshConfigFolder = true; // Expose ~/.ssh/config hosts under _ssh_config
    bool        showRemoteToolsEntry = true;// Show [!dc-sftp tools] folder in remote directories
    bool        registerDriveBarConnections = true; // Emit MSGTYPE_CONNECT for DC drive bar (0, 1...)
    bool        autoAcceptNewHostKeys = false; // Prompt by default; can be toggled
    int         sftpPipelineRequests = 16; // Concurrent sftp_aio requests for LAN speed
    int         sftpChunkSizeKb = 128;     // Chunk size per SFTP request
};

class SiteConfig {
public:
    static SiteConfig& instance();

    void setConfigPath(const std::string& path);
    std::string configPath() const;

    bool load();
    bool save() const;

    std::vector<SiteProfile> savedSites() const;
    std::vector<SiteProfile> sshConfigSites() const;
    std::vector<SiteProfile> allSites() const;

    std::optional<SiteProfile> findByVirtualPath(const std::string& vpath) const;
    void upsertSite(const SiteProfile& profile);
    bool removeSite(const std::string& fullVirtualPath);
    bool renameSite(const std::string& oldFullPath, const std::string& newFullPath);

    // Virtual folders declared explicitly (so empty folders exist in the tree)
    std::vector<std::string> folders() const;
    void addFolder(const std::string& folderPath);
    bool removeFolder(const std::string& folderPath);

    GlobalSettings settings() const;
    void setSettings(const GlobalSettings& s);

    // Parse an arbitrary ssh config file (public for unit testing)
    static std::vector<SiteProfile> parseSshConfigFile(const std::string& path);

    // Detect an installed terminal emulator on Linux
    static std::string detectTerminalBinary();

private:
    SiteConfig() = default;
    void reloadSshConfigLocked() const;

    mutable std::mutex mutex_;
    std::string configPath_;
    std::vector<SiteProfile> sites_;
    std::vector<std::string> folders_;
    GlobalSettings settings_;
    mutable std::vector<SiteProfile> cachedSshSites_;
    mutable std::time_t sshConfigMtime_ = 0;
};

} // namespace dcsftp
