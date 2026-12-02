#pragma once

#include "RemoteBackend.h"
#include "SiteConfig.h"

#include <functional>
#include <libssh/libssh.h>
#include <libssh/sftp.h>
#include <string>

namespace dcsftp {

class SftpBackend final : public IRemoteClient {
public:
    using LogFn = std::function<void(int msgType, const std::string& msg)>;

    explicit SftpBackend(SiteProfile profile, LogFn logFn = {});
    ~SftpBackend() override;

    OpResult connect() override;
    void disconnect() override;
    bool isConnected() const override;
    bool ping() override;

    OpResult listDir(const std::string& remotePath, std::vector<RemoteEntry>& out) override;
    OpResult stat(const std::string& remotePath, RemoteEntry& out) override;

    OpResult downloadToSink(const std::string& remotePath,
                            uint64_t resumeOffset,
                            uint64_t expectedSize,
                            const SinkFn& sink,
                            const TransferProgress& progress) override;

    OpResult uploadFromSource(const std::string& remotePath,
                              uint64_t resumeOffset,
                              uint64_t totalSize,
                              const SourceFn& source,
                              const TransferProgress& progress) override;

    OpResult removeFile(const std::string& remotePath) override;
    OpResult makeDir(const std::string& remotePath) override;
    OpResult removeDir(const std::string& remotePath) override;
    OpResult rename(const std::string& oldPath, const std::string& newPath) override;
    OpResult chmod(const std::string& remotePath, uint32_t mode) override;
    OpResult setMtime(const std::string& remotePath, std::time_t mtime) override;
    OpResult createSymlink(const std::string& target, const std::string& linkPath) override;
    OpResult rawCommand(const std::string& cmd, std::string& output) override;
    OpResult searchServerSide(const SearchQuery& query,
                              const std::function<bool(const SearchHit&)>& onHit,
                              const std::atomic<bool>& cancelFlag) override;

private:
    OpResult ensureConnected();
    OpResult verifyHostKey();
    OpResult authenticate(bool& needReconnectWithNewUser);
    OpResult runExecCommand(const std::string& cmd, std::string& stdoutOut, std::string& stderrOut, int& exitCode);

    // SCP-mode implementations (over SSH exec channels, works without sftp-server!)
    OpResult scpListDir(const std::string& remotePath, std::vector<RemoteEntry>& out);
    OpResult scpStat(const std::string& remotePath, RemoteEntry& out);
    OpResult scpDownloadToSink(const std::string& remotePath, uint64_t expectedSize,
                               const SinkFn& sink, const TransferProgress& progress);
    OpResult scpUploadFromSource(const std::string& remotePath, uint64_t totalSize,
                                 const SourceFn& source, const TransferProgress& progress);

    OpResult mapSftpError(const std::string& opName) const;
    std::string resolveServerPath(const std::string& path) const;
    void log(int msgType, const std::string& msg) const;

    SiteProfile profile_;
    LogFn logFn_;
    ssh_session session_ = nullptr;
    sftp_session sftp_ = nullptr;
    bool useScpMode_ = false;
    std::string effectiveUser_;
    std::string homeDir_;      // Resolved login home directory (via sftp_canonicalize_path(".") or pwd)
    std::string rootPrefix_;   // Set to homeDir_ when "/" is denied (external/shared SFTP servers) or remoteDir == "~"
};

} // namespace dcsftp
