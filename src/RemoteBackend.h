#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace dcsftp {

enum class Protocol {
    Sftp,
    Scp,
    Ftp,
    FtpsExplicit,
    FtpsImplicit
};

inline const char* protocolToString(Protocol p) {
    switch (p) {
        case Protocol::Sftp:         return "sftp";
        case Protocol::Scp:          return "scp";
        case Protocol::Ftp:          return "ftp";
        case Protocol::FtpsExplicit: return "ftps";
        case Protocol::FtpsImplicit: return "ftps-implicit";
    }
    return "sftp";
}

inline const char* protocolDisplayName(Protocol p) {
    switch (p) {
        case Protocol::Sftp:         return "SFTP (SSH)";
        case Protocol::Scp:          return "SCP (SSH)";
        case Protocol::Ftp:          return "FTP";
        case Protocol::FtpsExplicit: return "FTPS (Explicit TLS)";
        case Protocol::FtpsImplicit: return "FTPS (Implicit TLS)";
    }
    return "SFTP (SSH)";
}

inline uint16_t defaultPortForProtocol(Protocol p) {
    switch (p) {
        case Protocol::Sftp:
        case Protocol::Scp:          return 22;
        case Protocol::Ftp:
        case Protocol::FtpsExplicit: return 21;
        case Protocol::FtpsImplicit: return 990;
    }
    return 22;
}

inline Protocol protocolFromString(const std::string& s) {
    if (s == "scp")           return Protocol::Scp;
    if (s == "ftp")           return Protocol::Ftp;
    if (s == "ftps")          return Protocol::FtpsExplicit;
    if (s == "ftps-implicit") return Protocol::FtpsImplicit;
    return Protocol::Sftp;
}

struct RemoteEntry {
    std::string name;
    uint64_t    size = 0;
    std::time_t mtime = 0;
    uint32_t    unixMode = 0;   // Full POSIX st_mode (S_IFDIR/S_IFREG/S_IFLNK | perms)
    bool        isDir = false;
    bool        isSymlink = false;
    std::string owner;
    std::string group;
    std::string linkTarget;
};

struct TransferProgress {
    // Returns false to abort transfer
    std::function<bool(uint64_t transferred, uint64_t total)> onProgress;
    std::function<void(int msgType, const std::string& msg)> onLog;
};

// Bounded, thread-safe zero-allocation circular ring buffer for direct streaming between
// two remote sessions (e.g., Proxmox LXC A -> LXC B) without touching local disk.
class MemoryPipe {
public:
    explicit MemoryPipe(size_t maxBytes = 4 * 1024 * 1024)
        : cap_(std::max<size_t>(maxBytes, 64 * 1024)), buf_(cap_) {}

    // Producer writes data; returns false if cancelled or closed by consumer.
    bool write(const char* data, size_t len) {
        size_t offset = 0;
        std::unique_lock<std::mutex> lk(mutex_);
        while (offset < len) {
            notFull_.wait(lk, [&] {
                return cancelled_ || consumerClosed_ || buffered_ < cap_;
            });
            if (cancelled_ || consumerClosed_) return false;
            const size_t space = cap_ - buffered_;
            const size_t chunk = std::min(len - offset, space);

            const size_t firstPart = std::min(chunk, cap_ - tail_);
            std::memcpy(buf_.data() + tail_, data + offset, firstPart);
            if (chunk > firstPart) {
                std::memcpy(buf_.data(), data + offset + firstPart, chunk - firstPart);
            }
            tail_ = (tail_ + chunk) % cap_;
            buffered_ += chunk;
            offset += chunk;
            notEmpty_.notify_one();
        }
        return true;
    }

    // Consumer reads up to maxLen bytes; returns bytes read, 0 on clean EOF, -1 on cancel/error.
    ssize_t read(char* dst, size_t maxLen) {
        std::unique_lock<std::mutex> lk(mutex_);
        notEmpty_.wait(lk, [&] {
            return cancelled_ || producerDone_ || buffered_ > 0;
        });
        if (cancelled_) return -1;
        if (buffered_ == 0 && producerDone_) {
            return producerError_.empty() ? 0 : -1;
        }
        const size_t n = std::min(maxLen, buffered_);
        const size_t firstPart = std::min(n, cap_ - head_);
        std::memcpy(dst, buf_.data() + head_, firstPart);
        if (n > firstPart) {
            std::memcpy(dst + firstPart, buf_.data(), n - firstPart);
        }
        head_ = (head_ + n) % cap_;
        buffered_ -= n;
        notFull_.notify_one();
        return static_cast<ssize_t>(n);
    }

    void finishProducer(std::string error = {}) {
        std::lock_guard<std::mutex> lk(mutex_);
        producerDone_ = true;
        if (!error.empty()) producerError_ = std::move(error);
        notEmpty_.notify_all();
    }

    void closeConsumer() {
        std::lock_guard<std::mutex> lk(mutex_);
        consumerClosed_ = true;
        notFull_.notify_all();
    }

    void cancel() {
        std::lock_guard<std::mutex> lk(mutex_);
        cancelled_ = true;
        notEmpty_.notify_all();
        notFull_.notify_all();
    }

    bool isCancelled() const {
        std::lock_guard<std::mutex> lk(mutex_);
        return cancelled_;
    }

    std::string producerError() const {
        std::lock_guard<std::mutex> lk(mutex_);
        return producerError_;
    }

private:
    size_t cap_;
    std::vector<char> buf_;
    size_t head_ = 0;
    size_t tail_ = 0;
    size_t buffered_ = 0;
    mutable std::mutex mutex_;
    std::condition_variable notEmpty_;
    std::condition_variable notFull_;
    bool producerDone_ = false;
    bool consumerClosed_ = false;
    bool cancelled_ = false;
    std::string producerError_;
};

// Sink callback receives chunks downloaded from remote; return false to abort.
using SinkFn = std::function<bool(const char* data, size_t len)>;
// Source callback fills dst up to maxLen; return bytes read, 0 for EOF, <0 to abort.
using SourceFn = std::function<ssize_t(char* dst, size_t maxLen)>;

enum class OpStatus {
    Ok = 0,
    NotFound,
    AlreadyExists,
    ReadError,
    WriteError,
    Aborted,
    NotSupported,
    AuthFailed,
    ConnectionError
};

struct OpResult {
    OpStatus status = OpStatus::Ok;
    std::string error;

    bool ok() const { return status == OpStatus::Ok; }
    static OpResult success() { return {OpStatus::Ok, {}}; }
    static OpResult fail(OpStatus st, std::string msg) { return {st, std::move(msg)}; }
};

struct SearchQuery {
    std::string baseDir = "/";
    std::string namePattern = "*"; // Wildcard (e.g. "*.conf", "*nginx*")
    std::string contentPattern;    // Optional text grep inside files
    bool        caseSensitive = false;
    int         maxDepth = 16;     // 0 = unlimited
    int         maxResults = 2000;
};

struct SearchHit {
    std::string fullPath;
    std::string name;
    uint64_t    size = 0;
    bool        isDir = false;
    std::string matchedLine;       // Optional preview snippet when searching content
};

class IRemoteClient {
public:
    virtual ~IRemoteClient() = default;

    virtual OpResult connect() = 0;
    virtual void disconnect() = 0;
    virtual bool isConnected() const = 0;
    virtual bool ping() = 0;

    virtual OpResult listDir(const std::string& remotePath, std::vector<RemoteEntry>& out) = 0;
    virtual OpResult stat(const std::string& remotePath, RemoteEntry& out) = 0;

    virtual OpResult downloadToSink(const std::string& remotePath,
                                    uint64_t resumeOffset,
                                    uint64_t expectedSize,
                                    const SinkFn& sink,
                                    const TransferProgress& progress) = 0;

    virtual OpResult uploadFromSource(const std::string& remotePath,
                                      uint64_t resumeOffset,
                                      uint64_t totalSize,
                                      const SourceFn& source,
                                      const TransferProgress& progress) = 0;

    virtual OpResult removeFile(const std::string& remotePath) = 0;
    virtual OpResult makeDir(const std::string& remotePath) = 0;
    virtual OpResult removeDir(const std::string& remotePath) = 0;
    virtual OpResult rename(const std::string& oldPath, const std::string& newPath) = 0;
    virtual OpResult chmod(const std::string& remotePath, uint32_t mode) = 0;
    virtual OpResult setMtime(const std::string& remotePath, std::time_t mtime) = 0;
    virtual OpResult createSymlink(const std::string& target, const std::string& linkPath) {
        (void)target; (void)linkPath;
        return OpResult::fail(OpStatus::NotSupported, "Symlinks not supported by this protocol");
    }
    virtual OpResult rawCommand(const std::string& cmd, std::string& output) = 0;

    // Optional fast server-side search override (returns NotSupported if client wants generic fallback)
    virtual OpResult searchServerSide(const SearchQuery& query,
                                      const std::function<bool(const SearchHit&)>& onHit,
                                      const std::atomic<bool>& cancelFlag) {
        (void)query; (void)onHit; (void)cancelFlag;
        return OpResult::fail(OpStatus::NotSupported, "No server-side search");
    }
};

} // namespace dcsftp
