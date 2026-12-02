#pragma once

#include "RemoteBackend.h"
#include "SiteConfig.h"

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dcsftp {

class SessionManager {
public:
    using LogFn = std::function<void(int msgType, const std::string& msg)>;

    // RAII lease for a borrowed IRemoteClient from the connection pool
    class ClientLease {
    public:
        ClientLease() = default;
        ClientLease(SessionManager* mgr, std::string siteKey, std::unique_ptr<IRemoteClient> client);
        ~ClientLease();

        ClientLease(ClientLease&& other) noexcept;
        ClientLease& operator=(ClientLease&& other) noexcept;
        ClientLease(const ClientLease&) = delete;
        ClientLease& operator=(const ClientLease&) = delete;

        IRemoteClient* get() const { return client_.get(); }
        IRemoteClient* operator->() const { return client_.get(); }
        explicit operator bool() const { return client_ != nullptr; }

        void discard(); // Destroy client instead of returning to pool (e.g. after fatal error)

    private:
        SessionManager* mgr_ = nullptr;
        std::string siteKey_;
        std::unique_ptr<IRemoteClient> client_;
    };

    static SessionManager& instance();

    void setLogHandler(LogFn fn);
    void log(int msgType, const std::string& msg) const;

    // Create a fresh unconnected client for the given profile
    std::unique_ptr<IRemoteClient> createClient(const SiteProfile& profile) const;

    // Acquire a connected client from the pool (or establish a new connection)
    OpResult acquire(const SiteProfile& profile, ClientLease& outLease);

    // Disconnect & evict all pooled connections for a site (or all sites if siteKey is empty)
    // emitWfxDisconnect should be true when invoked from FsDisconnectW
    void disconnectSite(const std::string& siteKey = {}, bool emitWfxDisconnect = false);

    // Read a small/text remote file into memory (for quick edit from Search dialog)
    OpResult readRemoteFileToString(const SiteProfile& profile, const std::string& remotePath,
                                    std::string& contentOut, size_t maxBytes = 4 * 1024 * 1024);

    // Directory listing with TTL cache
    OpResult listDirCached(const SiteProfile& profile, const std::string& remotePath,
                           std::vector<RemoteEntry>& out, bool forceRefresh = false);
    std::optional<RemoteEntry> lookupCachedEntry(const std::string& siteKey,
                                                 const std::string& remotePath) const;
    void invalidateDirCache(const std::string& siteKey, const std::string& remoteDir = {});

    // Transfer between local file and remote server
    OpResult downloadFile(const SiteProfile& profile,
                          const std::string& remotePath,
                          const std::string& localPath,
                          bool overwrite,
                          bool resume,
                          bool move,
                          uint64_t expectedSize,
                          const TransferProgress& progress);

    OpResult uploadFile(const SiteProfile& profile,
                        const std::string& localPath,
                        const std::string& remotePath,
                        bool overwrite,
                        bool resume,
                        bool move,
                        const TransferProgress& progress);

    // Direct RAM-buffered streaming transfer between two remote panels (e.g. LXC A <-> LXC B)
    // Zero temporary disk files used!
    OpResult transferBetweenSessions(const SiteProfile& srcProfile,
                                     const std::string& srcRemotePath,
                                     const SiteProfile& dstProfile,
                                     const std::string& dstRemotePath,
                                     bool move,
                                     bool overwrite,
                                     uint64_t expectedSize,
                                     const TransferProgress& progress);

    // Test connection synchronously (for Qt6 Site Manager "Test Connection" button)
    OpResult testConnection(const SiteProfile& profile, std::string& summaryOut);

    // Create a new file on the remote server (for Shift+F4 alternative / `new` / `touch`)
    OpResult createRemoteFile(const SiteProfile& profile, const std::string& remotePath,
                              const std::string& initialContent = {});

    // Create a symlink on SFTP/SCP servers
    OpResult createRemoteSymlink(const SiteProfile& profile, const std::string& target,
                                 const std::string& linkPath);

    // Search files on remote server (server-side find/grep on SSH, recursive traversal on FTP)
    OpResult searchRemote(const SiteProfile& profile,
                          const SearchQuery& query,
                          const std::function<bool(const SearchHit&)>& onHit,
                          const std::function<void(const std::string&)>& onStatus,
                          const std::atomic<bool>& cancelFlag);

    // Launch an interactive SSH terminal in the exact remote directory
    OpResult launchSshTerminal(const SiteProfile& profile, const std::string& remoteDir);

private:
    SessionManager() = default;
    ~SessionManager();

    void releaseClient(const std::string& siteKey, std::unique_ptr<IRemoteClient> client);

    struct DirCacheEntry {
        std::vector<RemoteEntry> entries;
        std::chrono::steady_clock::time_point fetchedAt;
    };

    mutable std::mutex logMutex_;
    LogFn logFn_;

    mutable std::mutex poolMutex_;
    std::unordered_map<std::string, std::vector<std::unique_ptr<IRemoteClient>>> idlePool_;
    std::unordered_set<std::string> announcedConnections_;

    mutable std::mutex cacheMutex_;
    // key = siteKey + "\n" + remoteDir
    std::unordered_map<std::string, DirCacheEntry> dirCache_;
};

} // namespace dcsftp
