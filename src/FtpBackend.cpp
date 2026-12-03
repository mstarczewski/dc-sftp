#include "FtpBackend.h"
#include "ListParser.h"
#include "PasswordStore.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace dcsftp {

namespace {

void ensureCurlGlobalInit() {
    static std::once_flag flag;
    std::call_once(flag, [] {
        curl_global_init(CURL_GLOBAL_DEFAULT);
    });
}

struct WriteStringCtx {
    std::string* out = nullptr;
};

size_t writeToStringCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<WriteStringCtx*>(userdata);
    const size_t total = size * nmemb;
    if (ctx && ctx->out && total > 0) {
        ctx->out->append(ptr, total);
    }
    return total;
}

size_t discardWriteCb(char*, size_t size, size_t nmemb, void*) {
    return size * nmemb;
}

struct SinkCtx {
    const SinkFn* sink = nullptr;
    const TransferProgress* progress = nullptr;
    uint64_t baseOffset = 0;
    uint64_t expectedTotal = 0;
    uint64_t transferred = 0;
    bool aborted = false;
};

size_t writeToSinkCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<SinkCtx*>(userdata);
    const size_t bytes = size * nmemb;
    if (!ctx || !ctx->sink) return 0;
    if (bytes > 0) {
        if (!(*ctx->sink)(ptr, bytes)) {
            ctx->aborted = true;
            return 0;
        }
        ctx->transferred += bytes;
        if (ctx->progress && ctx->progress->onProgress) {
            if (!ctx->progress->onProgress(ctx->baseOffset + ctx->transferred, ctx->expectedTotal)) {
                ctx->aborted = true;
                return 0;
            }
        }
    }
    return bytes;
}

struct SourceCtx {
    const SourceFn* source = nullptr;
    const TransferProgress* progress = nullptr;
    uint64_t baseOffset = 0;
    uint64_t expectedTotal = 0;
    uint64_t transferred = 0;
    bool aborted = false;
};

size_t readFromSourceCb(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* ctx = static_cast<SourceCtx*>(userdata);
    if (!ctx || !ctx->source) return CURL_READFUNC_ABORT;
    const size_t maxLen = size * nitems;
    ssize_t n = (*ctx->source)(buffer, maxLen);
    if (n < 0) {
        ctx->aborted = true;
        return CURL_READFUNC_ABORT;
    }
    if (n > 0) {
        ctx->transferred += static_cast<uint64_t>(n);
        if (ctx->progress && ctx->progress->onProgress) {
            if (!ctx->progress->onProgress(ctx->baseOffset + ctx->transferred, ctx->expectedTotal)) {
                ctx->aborted = true;
                return CURL_READFUNC_ABORT;
            }
        }
    }
    return static_cast<size_t>(n);
}

struct XferProgressCtx {
    const TransferProgress* progress = nullptr;
    uint64_t baseOffset = 0;
    uint64_t expectedTotal = 0;
    bool isUpload = false;
    bool* abortedFlag = nullptr;
};

int xferInfoCb(void* clientp, curl_off_t dltotal, curl_off_t dlnow,
               curl_off_t ultotal, curl_off_t ulnow) {
    auto* ctx = static_cast<XferProgressCtx*>(clientp);
    if (!ctx || !ctx->progress || !ctx->progress->onProgress) return 0;
    uint64_t now = ctx->baseOffset + static_cast<uint64_t>(ctx->isUpload ? ulnow : dlnow);
    uint64_t tot = ctx->expectedTotal;
    if (tot == 0) {
        curl_off_t ct = ctx->isUpload ? ultotal : dltotal;
        if (ct > 0) tot = ctx->baseOffset + static_cast<uint64_t>(ct);
    }
    if (!ctx->progress->onProgress(now, tot)) {
        if (ctx->abortedFlag) *ctx->abortedFlag = true;
        return 1; // Non-zero aborts curl transfer
    }
    return 0;
}

bool isTransientCurlError(CURLcode code) {
    return code == CURLE_COULDNT_CONNECT ||
           code == CURLE_OPERATION_TIMEDOUT ||
           code == CURLE_GOT_NOTHING ||
           code == CURLE_RECV_ERROR ||
           code == CURLE_SEND_ERROR ||
           code == CURLE_FTP_WEIRD_SERVER_REPLY ||
           code == CURLE_FTP_ACCEPT_TIMEOUT;
}

} // namespace

FtpBackend::FtpBackend(SiteProfile profile, LogFn logFn)
    : profile_(std::move(profile)), logFn_(std::move(logFn)) {
    ensureCurlGlobalInit();
    mlsdSupported_ = profile_.useMlsd;
}

FtpBackend::~FtpBackend() {
    disconnect();
    utf::secureZero(password_);
}

void FtpBackend::log(int msgType, const std::string& msg) const {
    if (logFn_) logFn_(msgType, msg);
}

void FtpBackend::ensureHandle() {
    if (!curl_) {
        curl_ = curl_easy_init();
    }
}

void FtpBackend::applyBaseOptions(CURL* h) {
    curl_easy_reset(h);
    std::memset(errBuf_, 0, sizeof(errBuf_));
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, errBuf_);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, static_cast<long>(profile_.connectTimeoutSec));
    curl_easy_setopt(h, CURLOPT_FTP_RESPONSE_TIMEOUT, static_cast<long>(std::max(profile_.connectTimeoutSec, 20)));

    if (profile_.keepAliveSec > 0) {
        curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
        curl_easy_setopt(h, CURLOPT_TCP_KEEPIDLE, static_cast<long>(profile_.keepAliveSec));
        curl_easy_setopt(h, CURLOPT_TCP_KEEPINTVL, static_cast<long>(profile_.keepAliveSec));
    }

    if (!profile_.proxyUrl.empty()) {
        curl_easy_setopt(h, CURLOPT_PROXY, profile_.proxyUrl.c_str());
    }

    if (profile_.speedLimitKbps > 0) {
        curl_off_t bytesPerSec = static_cast<curl_off_t>(profile_.speedLimitKbps) * 1024;
        curl_easy_setopt(h, CURLOPT_MAX_SEND_SPEED_LARGE, bytesPerSec);
        curl_easy_setopt(h, CURLOPT_MAX_RECV_SPEED_LARGE, bytesPerSec);
    }

    // Credentials (anonymous if username is empty)
    if (!profile_.username.empty()) {
        curl_easy_setopt(h, CURLOPT_USERNAME, profile_.username.c_str());
        if (!password_.empty()) {
            curl_easy_setopt(h, CURLOPT_PASSWORD, password_.c_str());
        }
    } else {
        curl_easy_setopt(h, CURLOPT_USERNAME, "anonymous");
        curl_easy_setopt(h, CURLOPT_PASSWORD, "dc-sftp@localhost");
    }

    // Active vs Passive FTP (with automatic EPSV -> PASV fallback)
    if (profile_.ftpPassive) {
        curl_easy_setopt(h, CURLOPT_FTP_USE_EPSV, epsvSupported_ ? 1L : 0L);
        curl_easy_setopt(h, CURLOPT_FTP_SKIP_PASV_IP, 1L);
    } else {
        curl_easy_setopt(h, CURLOPT_FTPPORT, "-");
    }

    // FTPS (Explicit / Implicit TLS + session reuse!)
    if (profile_.protocol == Protocol::FtpsExplicit || profile_.protocol == Protocol::FtpsImplicit) {
        curl_easy_setopt(h, CURLOPT_USE_SSL, static_cast<long>(CURLUSESSL_ALL));
        curl_easy_setopt(h, CURLOPT_FTPSSLAUTH, static_cast<long>(CURLFTPAUTH_TLS));
        curl_easy_setopt(h, CURLOPT_SSL_SESSIONID_CACHE, 1L);
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, profile_.verifyTlsCert ? 1L : 0L);
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, profile_.verifyTlsCert ? 2L : 0L);
    }

    // Keep paths absolute from FTP root
    curl_easy_setopt(h, CURLOPT_FTP_FILEMETHOD, static_cast<long>(CURLFTPMETHOD_SINGLECWD));
}

std::string FtpBackend::toServerCharset(const std::string& utf8Path) const {
    if (profile_.charset.empty() || utf::toLowerAscii(profile_.charset) == "utf-8") {
        return utf8Path;
    }
    return utf::convertCharset(utf8Path, "UTF-8", profile_.charset);
}

std::string FtpBackend::buildUrl(const std::string& remotePath, bool isDirectory) const {
    const char* scheme = (profile_.protocol == Protocol::FtpsImplicit) ? "ftps://" : "ftp://";
    std::string p = remotePath;
    if (p.empty()) p = "/";
    if (p.front() != '/') p.insert(p.begin(), '/');
    if (isDirectory && p.back() != '/') p.push_back('/');

    // Convert UTF-8 path to server charset (e.g. WINDOWS-1250 for legacy Polish FTP servers)
    p = toServerCharset(p);

    // In RFC 1738 FTP URLs, curl treats ftp://host/foo relative to login dir unless
    // we encode a leading %2F or pass root "/" directly.
    std::string encoded = utf::urlEncodePath(p);
    std::string url = std::string(scheme) + profile_.host + ":" +
                      std::to_string(profile_.effectivePort()) + encoded;
    return url;
}

bool FtpBackend::ensureCredentials() {
    if (profile_.username.empty() || utf::toLowerAscii(profile_.username) == "anonymous") {
        return true;
    }
    if (!password_.empty()) return true;

    if (auto cached = PasswordStore::instance().get(profile_)) {
        password_ = *cached;
        return true;
    }

    auto res = PasswordStore::instance().promptUser(
        profile_,
        "Password for " + profile_.username + "@" + profile_.host + ":",
        false);
    if (!res.accepted) return false;
    password_ = res.password;
    const bool persist = res.rememberInKeyring || profile_.savePasswordInKeyring;
    PasswordStore::instance().put(profile_, password_, persist);
    if (res.rememberInKeyring && !profile_.fromSshConfig && !profile_.savePasswordInKeyring) {
        if (auto saved = SiteConfig::instance().findByVirtualPath(profile_.fullVirtualPath())) {
            saved->savePasswordInKeyring = true;
            SiteConfig::instance().upsertSite(*saved);
            SiteConfig::instance().save();
        }
    }
    return true;
}

OpResult FtpBackend::mapCurlError(CURLcode code, const char* opName) const {
    std::string msg = std::string(opName) + ": ";
    if (errBuf_[0] != '\0') msg += errBuf_;
    else msg += curl_easy_strerror(code);

    switch (code) {
        case CURLE_OK:
            return OpResult::success();
        case CURLE_LOGIN_DENIED:
            return OpResult::fail(OpStatus::AuthFailed, msg);
        case CURLE_REMOTE_FILE_NOT_FOUND:
            return OpResult::fail(OpStatus::NotFound, msg);
        case CURLE_ABORTED_BY_CALLBACK:
            return OpResult::fail(OpStatus::Aborted, "Aborted by user");
        case CURLE_WRITE_ERROR:
            return OpResult::fail(OpStatus::WriteError, msg);
        case CURLE_READ_ERROR:
            return OpResult::fail(OpStatus::ReadError, msg);
        case CURLE_COULDNT_CONNECT:
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_OPERATION_TIMEDOUT:
            return OpResult::fail(OpStatus::ConnectionError, msg);
        default:
            return OpResult::fail(OpStatus::ReadError, msg);
    }
}

OpResult FtpBackend::performWithReconnect(const std::function<CURLcode()>& fn, const char* opName) {
    CURLcode rc = fn();
    if (rc == CURLE_LOGIN_DENIED && !profile_.username.empty()) {
        // Password might be stale or wrong; invalidate RAM + persisted secret and re-prompt once
        PasswordStore::instance().invalidate(profile_, true);
        utf::secureZero(password_);
        if (ensureCredentials()) {
            rc = fn();
        }
    } else if (profile_.ftpPassive && epsvSupported_ &&
               (rc == CURLE_FTP_WEIRD_PASV_REPLY || rc == CURLE_FTP_CANT_GET_HOST ||
                rc == CURLE_FTP_ACCEPT_TIMEOUT || rc == CURLE_FTP_WEIRD_227_FORMAT)) {
        log(MSGTYPE_DETAILS, "FTP EPSV failed on " + profile_.host + ", falling back to PASV");
        epsvSupported_ = false;
        rc = fn();
    } else if (isTransientCurlError(rc)) {
        log(MSGTYPE_DETAILS, std::string("FTP reconnect after transient error: ") + curl_easy_strerror(rc));
        if (curl_) {
            curl_easy_cleanup(curl_);
            curl_ = nullptr;
        }
        ensureHandle();
        rc = fn();
    }
    return mapCurlError(rc, opName);
}

OpResult FtpBackend::connect() {
    if (!ensureCredentials()) {
        return OpResult::fail(OpStatus::Aborted, "Authentication cancelled");
    }
    ensureHandle();
    log(MSGTYPE_DETAILS, "Connecting to " + std::string(protocolDisplayName(profile_.protocol)) +
                         " " + profile_.host + ":" + std::to_string(profile_.effectivePort()));

    // Verify login & reachability with NOOP
    auto res = runQuoteCommands({"NOOP"});
    if (!res.ok()) {
        // Some servers dislike NOOP with NOBODY; try listing root dir as fallback verification
        std::vector<RemoteEntry> dummy;
        res = listDir(profile_.remoteDir.empty() ? "/" : profile_.remoteDir, dummy);
    }
    if (res.ok()) {
        connected_ = true;
        // Execute optional user-configured init commands (semicolon-separated)
        if (!profile_.initCommands.empty()) {
            std::vector<std::string> cmds;
            size_t start = 0;
            while (start < profile_.initCommands.size()) {
                auto semi = profile_.initCommands.find(';', start);
                if (semi == std::string::npos) semi = profile_.initCommands.size();
                std::string c = utf::trim(profile_.initCommands.substr(start, semi - start));
                if (!c.empty()) cmds.push_back(std::move(c));
                start = semi + 1;
            }
            if (!cmds.empty()) {
                runQuoteCommands(cmds);
            }
        }
        log(MSGTYPE_CONNECTCOMPLETE, "Connected to " + profile_.host);
    } else {
        log(MSGTYPE_IMPORTANTERROR, res.error);
    }
    return res;
}

void FtpBackend::disconnect() {
    if (curl_) {
        curl_easy_cleanup(curl_);
        curl_ = nullptr;
    }
    if (connected_) {
        log(MSGTYPE_DETAILS, "Closed connection to " + profile_.host);
        connected_ = false;
    }
}

bool FtpBackend::isConnected() const {
    return connected_ && curl_ != nullptr;
}

bool FtpBackend::ping() {
    if (!curl_) return false;
    return runQuoteCommands({"NOOP"}).ok();
}

OpResult FtpBackend::listDir(const std::string& remotePath, std::vector<RemoteEntry>& out) {
    out.clear();
    if (!ensureCredentials()) return OpResult::fail(OpStatus::Aborted, "Authentication cancelled");
    ensureHandle();

    const std::string url = buildUrl(remotePath, true);
    std::string rawListing;

    auto tryList = [&](const char* customReq) -> CURLcode {
        rawListing.clear();
        applyBaseOptions(curl_);
        WriteStringCtx wctx{&rawListing};
        curl_easy_setopt(curl_, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, writeToStringCb);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &wctx);
        if (customReq) {
            curl_easy_setopt(curl_, CURLOPT_CUSTOMREQUEST, customReq);
        }
        return curl_easy_perform(curl_);
    };

    auto convertEntriesCharset = [&](std::vector<RemoteEntry>& entries) {
        if (profile_.charset.empty() || utf::toLowerAscii(profile_.charset) == "utf-8") return;
        for (auto& e : entries) {
            e.name = utf::convertCharset(e.name, profile_.charset, "UTF-8");
            if (!e.linkTarget.empty()) {
                e.linkTarget = utf::convertCharset(e.linkTarget, profile_.charset, "UTF-8");
            }
        }
    };

    // 1) Try RFC 3659 MLSD (precise timestamps, UTF-8, unambiguous spaces, unix.mode)
    if (mlsdSupported_) {
        auto res = performWithReconnect([&] { return tryList("MLSD"); }, "MLSD");
        if (res.ok()) {
            out = ListParser::parseMlsd(rawListing);
            convertEntriesCharset(out);
            connected_ = true;
            return OpResult::success();
        }
        if (res.status == OpStatus::AuthFailed || res.status == OpStatus::ConnectionError) {
            return res;
        }
        // Server probably doesn't support MLSD; remember and fall back to LIST
        mlsdSupported_ = false;
        log(MSGTYPE_DETAILS, "MLSD not supported by " + profile_.host + ", falling back to LIST");
    }

    // 2) Try LIST -a (shows dotfiles like .htaccess), fall back to plain LIST
    if (listDashASupported_) {
        auto res = performWithReconnect([&] { return tryList("LIST -a"); }, "LIST -a");
        if (res.ok()) {
            out = ListParser::parseList(rawListing);
            convertEntriesCharset(out);
            connected_ = true;
            return OpResult::success();
        }
        if (res.status == OpStatus::AuthFailed || res.status == OpStatus::ConnectionError) {
            return res;
        }
        listDashASupported_ = false;
    }

    auto res = performWithReconnect([&] { return tryList(nullptr); }, "LIST");
    if (res.ok()) {
        out = ListParser::parseList(rawListing);
        convertEntriesCharset(out);
        connected_ = true;
    }
    return res;
}

OpResult FtpBackend::stat(const std::string& remotePath, RemoteEntry& out) {
    // Check parent directory listing for accurate entry info
    const std::string parent = utf::parentRemotePath(remotePath);
    const std::string base   = utf::baseNameRemote(remotePath);
    if (base.empty() || remotePath == "/") {
        out = RemoteEntry{};
        out.name = "/";
        out.isDir = true;
        out.unixMode = 0040755;
        return OpResult::success();
    }
    std::vector<RemoteEntry> entries;
    auto res = listDir(parent, entries);
    if (!res.ok()) return res;
    for (const auto& e : entries) {
        if (e.name == base) {
            out = e;
            return OpResult::success();
        }
    }
    return OpResult::fail(OpStatus::NotFound, "File not found: " + remotePath);
}

OpResult FtpBackend::downloadToSink(const std::string& remotePath,
                                    uint64_t resumeOffset,
                                    uint64_t expectedSize,
                                    const SinkFn& sink,
                                    const TransferProgress& progress) {
    if (!ensureCredentials()) return OpResult::fail(OpStatus::Aborted, "Authentication cancelled");
    ensureHandle();

    const std::string url = buildUrl(remotePath, false);
    SinkCtx sctx{&sink, &progress, resumeOffset, expectedSize, 0, false};
    XferProgressCtx pctx{&progress, resumeOffset, expectedSize, false, &sctx.aborted};

    auto res = performWithReconnect([&] {
        sctx.transferred = 0;
        sctx.aborted = false;
        applyBaseOptions(curl_);
        curl_easy_setopt(curl_, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, writeToSinkCb);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &sctx);
        curl_easy_setopt(curl_, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl_, CURLOPT_XFERINFOFUNCTION, xferInfoCb);
        curl_easy_setopt(curl_, CURLOPT_XFERINFODATA, &pctx);
        if (resumeOffset > 0) {
            curl_easy_setopt(curl_, CURLOPT_RESUME_FROM_LARGE, static_cast<curl_off_t>(resumeOffset));
        }
        return curl_easy_perform(curl_);
    }, "FTP Download");

    if (sctx.aborted) {
        return OpResult::fail(OpStatus::Aborted, "Transfer aborted");
    }
    return res;
}

OpResult FtpBackend::uploadFromSource(const std::string& remotePath,
                                      uint64_t resumeOffset,
                                      uint64_t totalSize,
                                      const SourceFn& source,
                                      const TransferProgress& progress) {
    if (!ensureCredentials()) return OpResult::fail(OpStatus::Aborted, "Authentication cancelled");
    ensureHandle();

    const std::string url = buildUrl(remotePath, false);
    SourceCtx sctx{&source, &progress, resumeOffset, totalSize, 0, false};
    XferProgressCtx pctx{&progress, resumeOffset, totalSize, true, &sctx.aborted};

    auto runUpload = [&]() -> CURLcode {
        sctx.aborted = false;
        applyBaseOptions(curl_);
        curl_easy_setopt(curl_, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl_, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(curl_, CURLOPT_FTP_CREATE_MISSING_DIRS, static_cast<long>(CURLFTP_CREATE_DIR_RETRY));
        curl_easy_setopt(curl_, CURLOPT_READFUNCTION, readFromSourceCb);
        curl_easy_setopt(curl_, CURLOPT_READDATA, &sctx);
        curl_easy_setopt(curl_, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl_, CURLOPT_XFERINFOFUNCTION, xferInfoCb);
        curl_easy_setopt(curl_, CURLOPT_XFERINFODATA, &pctx);
        if (totalSize >= resumeOffset) {
            curl_easy_setopt(curl_, CURLOPT_INFILESIZE_LARGE, static_cast<curl_off_t>(totalSize - resumeOffset));
        }
        if (resumeOffset > 0) {
            curl_easy_setopt(curl_, CURLOPT_APPEND, 1L);
        }
        return curl_easy_perform(curl_);
    };

    CURLcode rc = runUpload();
    // Safe to retry once if zero bytes have been pulled from source yet (e.g. stale control connection or auth)
    if (!sctx.aborted && sctx.transferred == 0) {
        if (rc == CURLE_LOGIN_DENIED && !profile_.username.empty()) {
            PasswordStore::instance().invalidate(profile_, true);
            utf::secureZero(password_);
            if (ensureCredentials()) rc = runUpload();
        } else if (profile_.ftpPassive && epsvSupported_ &&
                   (rc == CURLE_FTP_WEIRD_PASV_REPLY || rc == CURLE_FTP_CANT_GET_HOST ||
                    rc == CURLE_FTP_ACCEPT_TIMEOUT)) {
            epsvSupported_ = false;
            rc = runUpload();
        } else if (isTransientCurlError(rc)) {
            if (curl_) { curl_easy_cleanup(curl_); curl_ = nullptr; }
            ensureHandle();
            rc = runUpload();
        }
    }
    if (sctx.aborted) {
        return OpResult::fail(OpStatus::Aborted, "Transfer aborted");
    }
    return mapCurlError(rc, "FTP Upload");
}

OpResult FtpBackend::runQuoteCommands(const std::vector<std::string>& cmds, std::string* responseOut) {
    if (!ensureCredentials()) return OpResult::fail(OpStatus::Aborted, "Authentication cancelled");
    ensureHandle();

    const std::string rootUrl = buildUrl("/", true);
    return performWithReconnect([&] {
        applyBaseOptions(curl_);
        struct curl_slist* qlist = nullptr;
        for (const auto& c : cmds) {
            qlist = curl_slist_append(qlist, c.c_str());
        }
        WriteStringCtx hctx{responseOut};
        curl_easy_setopt(curl_, CURLOPT_URL, rootUrl.c_str());
        curl_easy_setopt(curl_, CURLOPT_NOBODY, 1L);
        curl_easy_setopt(curl_, CURLOPT_QUOTE, qlist);
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, discardWriteCb);
        if (responseOut) {
            responseOut->clear();
            curl_easy_setopt(curl_, CURLOPT_HEADERFUNCTION, writeToStringCb);
            curl_easy_setopt(curl_, CURLOPT_HEADERDATA, &hctx);
        }
        CURLcode rc = curl_easy_perform(curl_);
        curl_slist_free_all(qlist);
        return rc;
    }, "FTP Command");
}

OpResult FtpBackend::removeFile(const std::string& remotePath) {
    return runQuoteCommands({"DELE " + toServerCharset(remotePath)});
}

OpResult FtpBackend::makeDir(const std::string& remotePath) {
    const std::string norm = utf::normalizeWfxPath(remotePath);
    if (norm.empty() || norm == "/") {
        return OpResult::success();
    }
    auto res = runQuoteCommands({"MKD " + toServerCharset(norm)});
    if (res.ok()) return res;
    if (res.status == OpStatus::AuthFailed ||
        res.status == OpStatus::ConnectionError ||
        res.status == OpStatus::Aborted) {
        return res;
    }

    // Double Commander calls FsMkDirW unconditionally when copying/merging directories:
    // treat already-existing directory as success.
    RemoteEntry existing;
    if (stat(norm, existing).ok() && existing.isDir) {
        return OpResult::success();
    }

    // Create missing parent directories iteratively if needed
    const std::string parent = utf::parentRemotePath(norm);
    if (parent != "/" && parent != norm) {
        RemoteEntry parentInfo;
        if (!stat(parent, parentInfo).ok()) {
            if (makeDir(parent).ok()) {
                auto retry = runQuoteCommands({"MKD " + toServerCharset(norm)});
                if (retry.ok()) return retry;
                if (stat(norm, existing).ok() && existing.isDir) {
                    return OpResult::success();
                }
                return retry;
            }
        }
    }
    return res;
}

OpResult FtpBackend::removeDir(const std::string& remotePath) {
    return runQuoteCommands({"RMD " + toServerCharset(remotePath)});
}

OpResult FtpBackend::rename(const std::string& oldPath, const std::string& newPath) {
    return runQuoteCommands({"RNFR " + toServerCharset(oldPath),
                             "RNTO " + toServerCharset(newPath)});
}

OpResult FtpBackend::chmod(const std::string& remotePath, uint32_t mode) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "SITE CHMOD %04o ", mode & 07777u);
    return runQuoteCommands({std::string(buf) + toServerCharset(remotePath)});
}

OpResult FtpBackend::setMtime(const std::string& remotePath, std::time_t mtime) {
    if (mtime <= 0) return OpResult::success();
    std::tm tm{};
    gmtime_r(&mtime, &tm);
    char ts[32];
    std::snprintf(ts, sizeof(ts), "%04d%02d%02d%02d%02d%02d",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec);
    // RFC draft MFMT command (supported by vsftpd, ProFTPD, Pure-FTPd, FileZilla Server)
    auto res = runQuoteCommands({"MFMT " + std::string(ts) + " " + toServerCharset(remotePath)});
    return res.ok() ? res : OpResult::success(); // Ignore gracefully if server lacks MFMT
}

OpResult FtpBackend::rawCommand(const std::string& cmd, std::string& output) {
    return runQuoteCommands({cmd}, &output);
}

} // namespace dcsftp
