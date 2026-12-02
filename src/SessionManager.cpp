#include "SessionManager.h"
#include "FtpBackend.h"
#include "SftpBackend.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace dcsftp {

namespace {

std::string normalizeRemoteKey(const std::string& p) {
    if (p == "~") return "~";
    if (p.rfind("~/", 0) == 0) {
        std::string rest = utf::normalizeWfxPath(p.substr(1));
        return (rest == "/") ? "~" : ("~" + rest);
    }
    return utf::normalizeWfxPath(p);
}

} // namespace

SessionManager::ClientLease::ClientLease(SessionManager* mgr, std::string siteKey,
                                         std::unique_ptr<IRemoteClient> client)
    : mgr_(mgr), siteKey_(std::move(siteKey)), client_(std::move(client)) {}

SessionManager::ClientLease::~ClientLease() {
    if (mgr_ && client_) {
        mgr_->releaseClient(siteKey_, std::move(client_));
    }
}

SessionManager::ClientLease::ClientLease(ClientLease&& other) noexcept
    : mgr_(other.mgr_), siteKey_(std::move(other.siteKey_)), client_(std::move(other.client_)) {
    other.mgr_ = nullptr;
}

SessionManager::ClientLease& SessionManager::ClientLease::operator=(ClientLease&& other) noexcept {
    if (this != &other) {
        if (mgr_ && client_) mgr_->releaseClient(siteKey_, std::move(client_));
        mgr_ = other.mgr_;
        siteKey_ = std::move(other.siteKey_);
        client_ = std::move(other.client_);
        other.mgr_ = nullptr;
    }
    return *this;
}

void SessionManager::ClientLease::discard() {
    if (client_) {
        client_->disconnect();
        client_.reset();
    }
    mgr_ = nullptr;
}

SessionManager& SessionManager::instance() {
    static SessionManager inst;
    return inst;
}

SessionManager::~SessionManager() {
    disconnectSite();
}

void SessionManager::setLogHandler(LogFn fn) {
    std::lock_guard<std::mutex> lk(logMutex_);
    logFn_ = std::move(fn);
}

void SessionManager::log(int msgType, const std::string& msg) const {
    LogFn fn;
    {
        std::lock_guard<std::mutex> lk(logMutex_);
        fn = logFn_;
    }
    if (fn) fn(msgType, msg);
}

std::unique_ptr<IRemoteClient> SessionManager::createClient(const SiteProfile& profile) const {
    LogFn logCb = [this](int t, const std::string& m) { this->log(t, m); };
    switch (profile.protocol) {
        case Protocol::Ftp:
        case Protocol::FtpsExplicit:
        case Protocol::FtpsImplicit:
            return std::make_unique<FtpBackend>(profile, std::move(logCb));
        case Protocol::Sftp:
        case Protocol::Scp:
            return std::make_unique<SftpBackend>(profile, std::move(logCb));
    }
    return std::make_unique<SftpBackend>(profile, std::move(logCb));
}

OpResult SessionManager::acquire(const SiteProfile& profile, ClientLease& outLease) {
    const std::string key = profile.fullVirtualPath();
    std::unique_ptr<IRemoteClient> client;
    {
        std::lock_guard<std::mutex> lk(poolMutex_);
        auto it = idlePool_.find(key);
        if (it != idlePool_.end() && !it->second.empty()) {
            client = std::move(it->second.back());
            it->second.pop_back();
        }
    }

    if (client && client->isConnected()) {
        outLease = ClientLease(this, key, std::move(client));
        return OpResult::success();
    }

    client = createClient(profile);
    auto res = client->connect();
    if (!res.ok()) {
        return res;
    }

    if (SiteConfig::instance().settings().registerDriveBarConnections) {
        bool shouldAnnounce = false;
        {
            std::lock_guard<std::mutex> lk(poolMutex_);
            shouldAnnounce = announcedConnections_.insert(key).second;
        }
        if (shouldAnnounce) {
            // Exact WFX protocol format verified against Double Commander's ftp.wfx:
            // "CONNECT /<virtual_site_path>" (registers DisconnectRoot for the toolbar Disconnect button)
            log(MSGTYPE_CONNECT, "CONNECT /" + key);
        }
    }

    outLease = ClientLease(this, key, std::move(client));
    return OpResult::success();
}

void SessionManager::releaseClient(const std::string& siteKey, std::unique_ptr<IRemoteClient> client) {
    if (!client) return;
    if (!client->isConnected()) {
        client->disconnect();
        return;
    }
    std::lock_guard<std::mutex> lk(poolMutex_);
    auto& vec = idlePool_[siteKey];
    if (vec.size() >= 4) {
        client->disconnect();
        return;
    }
    vec.push_back(std::move(client));
}

void SessionManager::disconnectSite(const std::string& siteKey, bool emitWfxDisconnect) {
    std::vector<std::unique_ptr<IRemoteClient>> toClose;
    std::vector<std::string> disconnectedKeys;
    {
        std::lock_guard<std::mutex> lk(poolMutex_);
        if (siteKey.empty()) {
            for (auto& [k, vec] : idlePool_) {
                for (auto& c : vec) toClose.push_back(std::move(c));
            }
            idlePool_.clear();
            for (const auto& k : announcedConnections_) disconnectedKeys.push_back(k);
            announcedConnections_.clear();
        } else {
            auto it = idlePool_.find(siteKey);
            if (it != idlePool_.end()) {
                toClose = std::move(it->second);
                idlePool_.erase(it);
            }
            if (announcedConnections_.erase(siteKey) > 0) {
                disconnectedKeys.push_back(siteKey);
            }
        }
    }
    for (auto& c : toClose) {
        if (c) c->disconnect();
    }
    invalidateDirCache(siteKey);

    if (emitWfxDisconnect) {
        for (const auto& k : disconnectedKeys) {
            log(MSGTYPE_DISCONNECT, "DISCONNECT /" + k);
        }
    }
}

OpResult SessionManager::readRemoteFileToString(const SiteProfile& profile,
                                                const std::string& remotePath,
                                                std::string& contentOut,
                                                size_t maxBytes) {
    contentOut.clear();
    ClientLease lease;
    if (auto acq = acquire(profile, lease); !acq.ok()) return acq;

    TransferProgress prog;
    bool tooLarge = false;
    auto res = lease->downloadToSink(
        remotePath, 0, 0,
        [&](const char* data, size_t len) -> bool {
            if (contentOut.size() + len > maxBytes) {
                tooLarge = true;
                return false;
            }
            contentOut.append(data, len);
            return true;
        },
        prog);
    if (tooLarge) {
        return OpResult::fail(OpStatus::ReadError, "File exceeds quick-edit limit (4 MiB)");
    }
    return res;
}

OpResult SessionManager::listDirCached(const SiteProfile& profile, const std::string& remotePath,
                                       std::vector<RemoteEntry>& out, bool forceRefresh) {
    const std::string siteKey = profile.fullVirtualPath();
    const std::string normDir = normalizeRemoteKey(remotePath);
    const std::string cacheKey = siteKey + "\n" + normDir;
    const int ttl = SiteConfig::instance().settings().dirCacheTtlSec;

    if (!forceRefresh && ttl > 0) {
        std::lock_guard<std::mutex> lk(cacheMutex_);
        auto it = dirCache_.find(cacheKey);
        if (it != dirCache_.end()) {
            auto age = std::chrono::steady_clock::now() - it->second.fetchedAt;
            if (std::chrono::duration_cast<std::chrono::seconds>(age).count() <= ttl) {
                out = it->second.entries;
                return OpResult::success();
            }
        }
    }

    ClientLease lease;
    auto acq = acquire(profile, lease);
    if (!acq.ok()) return acq;

    auto res = lease->listDir(normDir, out);
    if (!res.ok()) {
        if (res.status == OpStatus::ConnectionError) {
            lease.discard();
        }
        return res;
    }

    if (ttl > 0) {
        std::lock_guard<std::mutex> lk(cacheMutex_);
        dirCache_[cacheKey] = DirCacheEntry{out, std::chrono::steady_clock::now()};
    }
    return OpResult::success();
}

std::optional<RemoteEntry> SessionManager::lookupCachedEntry(const std::string& siteKey,
                                                             const std::string& remotePath) const {
    const std::string norm = normalizeRemoteKey(remotePath);
    const std::string parent = (norm.rfind("~/", 0) == 0 && norm.find('/', 2) == std::string::npos)
        ? "~"
        : utf::parentRemotePath(norm);
    const std::string base = utf::baseNameRemote(norm);
    const std::string cacheKey = siteKey + "\n" + parent;

    std::lock_guard<std::mutex> lk(cacheMutex_);
    auto it = dirCache_.find(cacheKey);
    if (it == dirCache_.end()) return std::nullopt;
    for (const auto& e : it->second.entries) {
        if (e.name == base) return e;
    }
    return std::nullopt;
}

void SessionManager::invalidateDirCache(const std::string& siteKey, const std::string& remoteDir) {
    std::lock_guard<std::mutex> lk(cacheMutex_);
    if (siteKey.empty()) {
        dirCache_.clear();
        return;
    }
    if (remoteDir.empty()) {
        const std::string prefix = siteKey + "\n";
        for (auto it = dirCache_.begin(); it != dirCache_.end();) {
            if (it->first.rfind(prefix, 0) == 0) it = dirCache_.erase(it);
            else ++it;
        }
    } else {
        const std::string cacheKey = siteKey + "\n" + normalizeRemoteKey(remoteDir);
        dirCache_.erase(cacheKey);
    }
}

OpResult SessionManager::downloadFile(const SiteProfile& profile,
                                      const std::string& remotePath,
                                      const std::string& localPath,
                                      bool overwrite,
                                      bool resume,
                                      bool move,
                                      uint64_t expectedSize,
                                      const TransferProgress& progress) {
    std::error_code ec;
    const bool localExists = std::filesystem::exists(localPath, ec);
    if (localExists && !overwrite && !resume) {
        return OpResult::fail(OpStatus::AlreadyExists, "Local file already exists");
    }

    uint64_t resumeOffset = 0;
    if (resume && localExists) {
        resumeOffset = std::filesystem::file_size(localPath, ec);
        if (ec) resumeOffset = 0;
    }

    ClientLease lease;
    auto acq = acquire(profile, lease);
    if (!acq.ok()) return acq;

    std::ios::openmode mode = std::ios::binary | std::ios::out;
    if (resume && resumeOffset > 0) {
        mode |= std::ios::app;
    } else {
        mode |= std::ios::trunc;
    }

    std::ofstream out(localPath, mode);
    if (!out.is_open()) {
        return OpResult::fail(OpStatus::WriteError, "Cannot open local file for writing: " + localPath);
    }

    auto res = lease->downloadToSink(
        remotePath,
        resumeOffset,
        expectedSize,
        [&](const char* data, size_t len) -> bool {
            out.write(data, static_cast<std::streamsize>(len));
            return out.good();
        },
        progress);

    out.flush();
    out.close();

    if (!res.ok()) {
        if (!resume && !localExists) {
            std::filesystem::remove(localPath, ec);
        }
        if (res.status == OpStatus::ConnectionError) lease.discard();
        return res;
    }

    if (move) {
        auto rmRes = lease->removeFile(remotePath);
        if (rmRes.ok()) {
            invalidateDirCache(profile.fullVirtualPath(), utf::parentRemotePath(remotePath));
        }
    }

    log(MSGTYPE_TRANSFERCOMPLETE, profile.fullVirtualPath() + ":" + remotePath + " -> " + localPath);
    return OpResult::success();
}

OpResult SessionManager::uploadFile(const SiteProfile& profile,
                                    const std::string& localPath,
                                    const std::string& remotePath,
                                    bool overwrite,
                                    bool resume,
                                    bool move,
                                    const TransferProgress& progress) {
    std::error_code ec;
    if (!std::filesystem::exists(localPath, ec)) {
        return OpResult::fail(OpStatus::NotFound, "Local file not found: " + localPath);
    }
    const uint64_t localSize = std::filesystem::file_size(localPath, ec);

    ClientLease lease;
    auto acq = acquire(profile, lease);
    if (!acq.ok()) return acq;

    uint64_t resumeOffset = 0;
    if (!overwrite || resume) {
        RemoteEntry existing;
        if (lease->stat(remotePath, existing).ok()) {
            if (!overwrite && !resume) {
                return OpResult::fail(OpStatus::AlreadyExists, "Remote file already exists");
            }
            if (resume && !existing.isDir) {
                resumeOffset = existing.size;
                if (resumeOffset >= localSize) {
                    return OpResult::success();
                }
            }
        }
    }

    std::ifstream in(localPath, std::ios::binary);
    if (!in.is_open()) {
        return OpResult::fail(OpStatus::ReadError, "Cannot open local file: " + localPath);
    }
    if (resumeOffset > 0) {
        in.seekg(static_cast<std::streamoff>(resumeOffset));
    }

    auto res = lease->uploadFromSource(
        remotePath,
        resumeOffset,
        localSize,
        [&](char* dst, size_t maxLen) -> ssize_t {
            if (in.eof()) return 0;
            in.read(dst, static_cast<std::streamsize>(maxLen));
            std::streamsize got = in.gcount();
            if (got > 0) return static_cast<ssize_t>(got);
            if (in.eof()) return 0;
            return -1;
        },
        progress);

    in.close();
    if (!res.ok()) {
        if (res.status == OpStatus::ConnectionError) lease.discard();
        return res;
    }

    invalidateDirCache(profile.fullVirtualPath(), utf::parentRemotePath(remotePath));

    if (move) {
        std::filesystem::remove(localPath, ec);
    }

    log(MSGTYPE_TRANSFERCOMPLETE, localPath + " -> " + profile.fullVirtualPath() + ":" + remotePath);
    return OpResult::success();
}

OpResult SessionManager::transferBetweenSessions(const SiteProfile& srcProfile,
                                                 const std::string& srcRemotePath,
                                                 const SiteProfile& dstProfile,
                                                 const std::string& dstRemotePath,
                                                 bool move,
                                                 bool overwrite,
                                                 uint64_t expectedSize,
                                                 const TransferProgress& progress) {
    const bool sameSite = (srcProfile.fullVirtualPath() == dstProfile.fullVirtualPath());

    // Fast path: move/rename within the same server -> instant server-side rename!
    if (sameSite && move) {
        ClientLease lease;
        auto acq = acquire(srcProfile, lease);
        if (!acq.ok()) return acq;

        if (!overwrite) {
            RemoteEntry existing;
            if (lease->stat(dstRemotePath, existing).ok()) {
                return OpResult::fail(OpStatus::AlreadyExists, "Destination already exists");
            }
        }
        auto r = lease->rename(srcRemotePath, dstRemotePath);
        if (r.ok()) {
            invalidateDirCache(srcProfile.fullVirtualPath(), utf::parentRemotePath(srcRemotePath));
            invalidateDirCache(dstProfile.fullVirtualPath(), utf::parentRemotePath(dstRemotePath));
        }
        return r;
    }

    // Acquire TWO independent clients (so simultaneous read from LXC A and write to LXC B
    // run full-duplex in parallel over a 4 MB RAM ring buffer, zero temp disk touched!)
    ClientLease srcLease;
    if (auto acq = acquire(srcProfile, srcLease); !acq.ok()) return acq;

    ClientLease dstLease;
    if (auto acq = acquire(dstProfile, dstLease); !acq.ok()) return acq;

    // Check overwrite on destination if needed
    if (!overwrite) {
        RemoteEntry existing;
        if (dstLease->stat(dstRemotePath, existing).ok()) {
            return OpResult::fail(OpStatus::AlreadyExists, "Destination file already exists");
        }
    }

    // Determine exact source size for accurate progress bar & SFTP AIO pipelining
    uint64_t totalSize = expectedSize;
    std::time_t srcMtime = 0;
    uint32_t srcMode = 0;
    {
        RemoteEntry srcInfo;
        if (srcLease->stat(srcRemotePath, srcInfo).ok()) {
            if (srcInfo.isDir) {
                // Directory creation on target
                auto mk = dstLease->makeDir(dstRemotePath);
                invalidateDirCache(dstProfile.fullVirtualPath(), utf::parentRemotePath(dstRemotePath));
                return mk;
            }
            if (totalSize == 0) totalSize = srcInfo.size;
            srcMtime = srcInfo.mtime;
            srcMode  = srcInfo.unixMode;
        }
    }

    log(MSGTYPE_DETAILS, "Streaming (RAM pipe) " + srcProfile.fullVirtualPath() + ":" + srcRemotePath +
                         " -> " + dstProfile.fullVirtualPath() + ":" + dstRemotePath);

    MemoryPipe pipe(4 * 1024 * 1024);
    OpResult srcResult = OpResult::success();

    // Producer thread: reads from LXC A into RAM pipe
    std::thread producer([&] {
        TransferProgress prodProg;
        prodProg.onProgress = [&](uint64_t, uint64_t) {
            return !pipe.isCancelled();
        };
        srcResult = srcLease->downloadToSink(
            srcRemotePath,
            0,
            totalSize,
            [&](const char* data, size_t len) {
                return pipe.write(data, len);
            },
            prodProg);
        pipe.finishProducer(srcResult.ok() ? std::string{} : srcResult.error);
    });

    // Consumer (current thread): reads from RAM pipe and writes to LXC B, driving DC progress UI
    TransferProgress consProg;
    consProg.onProgress = [&](uint64_t transferred, uint64_t total) -> bool {
        if (progress.onProgress && !progress.onProgress(transferred, total ? total : totalSize)) {
            pipe.cancel();
            return false;
        }
        return true;
    };

    OpResult dstResult = dstLease->uploadFromSource(
        dstRemotePath,
        0,
        totalSize,
        [&](char* dst, size_t maxLen) {
            return pipe.read(dst, maxLen);
        },
        consProg);

    if (!dstResult.ok()) {
        pipe.cancel();
    }
    pipe.closeConsumer();
    producer.join();

    if (!dstResult.ok()) {
        if (dstResult.status == OpStatus::ConnectionError) dstLease.discard();
        if (!srcResult.ok() && srcResult.status != OpStatus::Aborted) return srcResult;
        return dstResult;
    }
    if (!srcResult.ok()) {
        if (srcResult.status == OpStatus::ConnectionError) srcLease.discard();
        return srcResult;
    }

    // Preserve permissions & mtime best-effort
    if ((srcMode & 0777u) != 0) {
        dstLease->chmod(dstRemotePath, srcMode & 0777u);
    }
    if (srcMtime > 0) {
        dstLease->setMtime(dstRemotePath, srcMtime);
    }

    invalidateDirCache(dstProfile.fullVirtualPath(), utf::parentRemotePath(dstRemotePath));

    if (move) {
        auto rmRes = srcLease->removeFile(srcRemotePath);
        if (rmRes.ok()) {
            invalidateDirCache(srcProfile.fullVirtualPath(), utf::parentRemotePath(srcRemotePath));
        }
    }

    log(MSGTYPE_TRANSFERCOMPLETE, srcProfile.fullVirtualPath() + ":" + srcRemotePath +
                                  " => " + dstProfile.fullVirtualPath() + ":" + dstRemotePath);
    return OpResult::success();
}

OpResult SessionManager::testConnection(const SiteProfile& profile, std::string& summaryOut) {
    auto client = createClient(profile);
    auto res = client->connect();
    if (!res.ok()) {
        summaryOut = res.error;
        return res;
    }
    std::vector<RemoteEntry> entries;
    const std::string dir = profile.remoteDir.empty() ? "/" : profile.remoteDir;
    auto listRes = client->listDir(dir, entries);
    client->disconnect();
    if (!listRes.ok()) {
        summaryOut = "Connected, but listing '" + dir + "' failed: " + listRes.error;
        return listRes;
    }
    summaryOut = "Connected OK (" + std::string(protocolDisplayName(profile.protocol)) +
                 ") — listed " + std::to_string(entries.size()) + " entries in " + dir;
    return OpResult::success();
}

OpResult SessionManager::createRemoteFile(const SiteProfile& profile,
                                          const std::string& remotePath,
                                          const std::string& initialContent) {
    ClientLease lease;
    if (auto acq = acquire(profile, lease); !acq.ok()) return acq;

    size_t offset = 0;
    TransferProgress prog;
    auto res = lease->uploadFromSource(
        remotePath,
        0,
        initialContent.size(),
        [&](char* dst, size_t maxLen) -> ssize_t {
            if (offset >= initialContent.size()) return 0;
            size_t n = std::min(maxLen, initialContent.size() - offset);
            std::memcpy(dst, initialContent.data() + offset, n);
            offset += n;
            return static_cast<ssize_t>(n);
        },
        prog);

    if (res.ok()) {
        invalidateDirCache(profile.fullVirtualPath(), utf::parentRemotePath(remotePath));
        log(MSGTYPE_DETAILS, "Created remote file " + profile.fullVirtualPath() + ":" + remotePath);
    }
    return res;
}

OpResult SessionManager::createRemoteSymlink(const SiteProfile& profile,
                                             const std::string& target,
                                             const std::string& linkPath) {
    ClientLease lease;
    if (auto acq = acquire(profile, lease); !acq.ok()) return acq;
    auto res = lease->createSymlink(target, linkPath);
    if (res.ok()) {
        invalidateDirCache(profile.fullVirtualPath(), utf::parentRemotePath(linkPath));
    }
    return res;
}

OpResult SessionManager::searchRemote(const SiteProfile& profile,
                                      const SearchQuery& query,
                                      const std::function<bool(const SearchHit&)>& onHit,
                                      const std::function<void(const std::string&)>& onStatus,
                                      const std::atomic<bool>& cancelFlag) {
    // Reuse an authenticated pooled client (zero redundant SSH handshake / password prompt!)
    ClientLease lease;
    if (auto c = acquire(profile, lease); !c.ok()) return c;

    if (onStatus) onStatus("Searching " + query.baseDir + "...");

    // 1) Fast server-side search (SFTP / SCP via SSH find / grep)
    auto srvRes = lease->searchServerSide(query, onHit, cancelFlag);
    if (srvRes.status != OpStatus::NotSupported) {
        if (srvRes.status == OpStatus::ConnectionError) lease.discard();
        return srvRes;
    }

    // 2) Breadth-first recursive fallback (FTP / FTPS)
    struct QueueItem { std::string dir; int depth; };
    std::deque<QueueItem> queue;
    queue.push_back({query.baseDir.empty() ? "/" : query.baseDir, 0});

    const std::string pat = query.namePattern.empty() ? "*" : query.namePattern;
    int hitCount = 0;

    while (!queue.empty() && !cancelFlag.load()) {
        auto cur = queue.front();
        queue.pop_front();

        if (onStatus) onStatus("Scanning " + cur.dir + "...");
        std::vector<RemoteEntry> entries;
        auto lr = lease->listDir(cur.dir, entries);
        if (!lr.ok()) continue;

        for (const auto& e : entries) {
            if (cancelFlag.load()) break;
            const std::string full = utf::joinRemotePath(cur.dir, e.name);
            if (e.isDir && !e.isSymlink) {
                if (query.maxDepth <= 0 || cur.depth + 1 < query.maxDepth) {
                    queue.push_back({full, cur.depth + 1});
                }
            }
            if (utf::wildcardMatch(pat, e.name, query.caseSensitive)) {
                SearchHit hit{full, e.name, e.size, e.isDir, {}};
                ++hitCount;
                if (!onHit(hit)) {
                    return OpResult::success();
                }
                if (query.maxResults > 0 && hitCount >= query.maxResults) {
                    return OpResult::success();
                }
            }
        }
    }

    return cancelFlag.load() ? OpResult::fail(OpStatus::Aborted, "Search cancelled") : OpResult::success();
}

OpResult SessionManager::launchSshTerminal(const SiteProfile& profile, const std::string& remoteDir) {
    if (profile.protocol != Protocol::Sftp && profile.protocol != Protocol::Scp) {
        return OpResult::fail(OpStatus::NotSupported, "SSH terminal is only available for SFTP/SCP sessions");
    }

    const auto cfg = SiteConfig::instance().settings();
    std::string termBin = cfg.terminalCommand.empty()
        ? SiteConfig::detectTerminalBinary()
        : cfg.terminalCommand;

    const std::string targetDir = remoteDir.empty() ? "~" : remoteDir;
    std::string remoteCmd;
    if (targetDir == "~") {
        remoteCmd = "exec \"${SHELL:-/bin/sh}\" -l";
    } else if (targetDir.rfind("~/", 0) == 0) {
        remoteCmd = "cd \"$HOME/\"" + utf::shellSingleQuote(targetDir.substr(2)) +
                    " && exec \"${SHELL:-/bin/sh}\" -l";
    } else {
        remoteCmd = "cd " + utf::shellSingleQuote(targetDir) + " && exec \"${SHELL:-/bin/sh}\" -l";
    }

    std::vector<std::string> sshArgs;
    sshArgs.push_back("ssh");
    sshArgs.push_back("-t");

    if (!profile.sshConfigAlias.empty()) {
        if (profile.port != 0 && !profile.fromSshConfig) {
            sshArgs.push_back("-p");
            sshArgs.push_back(std::to_string(profile.effectivePort()));
        }
        if (!profile.privateKeyPath.empty()) {
            sshArgs.push_back("-i");
            sshArgs.push_back(profile.privateKeyPath);
        }
        if (!profile.proxyJump.empty()) {
            sshArgs.push_back("-J");
            sshArgs.push_back(profile.proxyJump);
        }
        sshArgs.push_back(profile.sshConfigAlias);
    } else {
        sshArgs.push_back("-p");
        sshArgs.push_back(std::to_string(profile.effectivePort()));
        if (!profile.privateKeyPath.empty()) {
            sshArgs.push_back("-i");
            sshArgs.push_back(profile.privateKeyPath);
        }
        if (!profile.proxyJump.empty()) {
            sshArgs.push_back("-J");
            sshArgs.push_back(profile.proxyJump);
        }
        std::string target = profile.username.empty()
            ? profile.host
            : (profile.username + "@" + profile.host);
        sshArgs.push_back(std::move(target));
    }
    sshArgs.push_back(remoteCmd);

    // Build terminal-specific argv
    std::vector<std::string> argv;
    std::string baseName = std::filesystem::path(termBin).filename().string();
    argv.push_back(termBin);
    if (baseName == "konsole" || baseName == "alacritty" || baseName == "ghostty" || baseName == "xterm") {
        argv.push_back("-e");
    } else if (baseName == "kitty" || baseName == "foot" || baseName == "gnome-terminal") {
        argv.push_back("--");
    } else if (baseName == "wezterm") {
        argv.push_back("start");
        argv.push_back("--");
    } else if (baseName == "xfce4-terminal") {
        argv.push_back("-x");
    } else {
        argv.push_back("-e");
    }
    argv.insert(argv.end(), sshArgs.begin(), sshArgs.end());

    // Double-fork detached spawn so Double Commander is never blocked and no zombies remain
    pid_t pid = ::fork();
    if (pid < 0) {
        return OpResult::fail(OpStatus::ReadError, "fork() failed launching terminal");
    }
    if (pid == 0) {
        ::setsid();
        pid_t pid2 = ::fork();
        if (pid2 == 0) {
            std::vector<char*> cargv;
            cargv.reserve(argv.size() + 1);
            for (auto& a : argv) cargv.push_back(a.data());
            cargv.push_back(nullptr);
            ::execvp(cargv[0], cargv.data());
            ::_exit(127);
        }
        ::_exit(0);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);

    log(MSGTYPE_DETAILS, "Launched SSH terminal (" + baseName + ") for " + profile.name + " in " + targetDir);
    return OpResult::success();
}

} // namespace dcsftp
