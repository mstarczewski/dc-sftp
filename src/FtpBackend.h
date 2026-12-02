#pragma once

#include "RemoteBackend.h"
#include "SiteConfig.h"

#include <curl/curl.h>
#include <functional>
#include <string>

namespace dcsftp {

class FtpBackend final : public IRemoteClient {
public:
    using LogFn = std::function<void(int msgType, const std::string& msg)>;

    explicit FtpBackend(SiteProfile profile, LogFn logFn = {});
    ~FtpBackend() override;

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
    OpResult rawCommand(const std::string& cmd, std::string& output) override;

private:
    void ensureHandle();
    void applyBaseOptions(CURL* h);
    std::string toServerCharset(const std::string& utf8Path) const;
    std::string buildUrl(const std::string& remotePath, bool isDirectory) const;
    OpResult runQuoteCommands(const std::vector<std::string>& cmds, std::string* responseOut = nullptr);
    OpResult performWithReconnect(const std::function<CURLcode()>& fn, const char* opName);
    OpResult mapCurlError(CURLcode code, const char* opName) const;
    bool ensureCredentials();
    void log(int msgType, const std::string& msg) const;

    SiteProfile profile_;
    LogFn logFn_;
    CURL* curl_ = nullptr;
    bool connected_ = false;
    bool mlsdSupported_ = true;
    bool listDashASupported_ = true;
    bool epsvSupported_ = true;
    std::string password_;
    char errBuf_[CURL_ERROR_SIZE] = {};
};

} // namespace dcsftp
