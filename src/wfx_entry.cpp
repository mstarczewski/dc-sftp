#include "PasswordStore.h"
#include "RemoteBackend.h"
#include "SessionManager.h"
#include "SiteConfig.h"
#include "SiteDialog.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>

namespace {

using namespace dcsftp;

constexpr const char* kActionNewConn     = "<New connection>";
constexpr const char* kActionImport      = "<Import connections>";
constexpr const char* kActionSettings    = "<Settings>";
constexpr const char* kActionRemoteTools = "!dc-sftp tools";
constexpr const char* kSshConfigDir      = "_ssh_config";

constexpr const char* kToolOpenSsh       = "1) Open SSH Terminal Here";
constexpr const char* kToolSearch        = "2) Find & Search Files";
constexpr const char* kToolNewFile       = "3) New File";
constexpr const char* kToolSymlink       = "4) Create Symlink";
constexpr const char* kToolRawCmd        = "5) Run Raw Command";
constexpr const char* kToolConnProps     = "6) Connection Properties";
constexpr const char* kToolDisconnect    = "7) Disconnect";

thread_local int tlsStatusOp = 0;

bool isRemoteToolsDirPath(const std::string& remotePath) {
    return utf::baseNameRemote(remotePath) == kActionRemoteTools;
}

bool isInsideRemoteToolsDir(const std::string& remotePath, std::string& parentDirOut, std::string& actionOut) {
    std::string parent = utf::parentRemotePath(remotePath);
    if (utf::baseNameRemote(parent) == kActionRemoteTools) {
        parentDirOut = utf::parentRemotePath(parent);
        actionOut = utf::baseNameRemote(remotePath);
        return true;
    }
    return false;
}

bool isRemoteToolsOrChild(const std::string& remotePath) {
    std::string dummyDir, dummyAct;
    return isRemoteToolsDirPath(remotePath) || isInsideRemoteToolsDir(remotePath, dummyDir, dummyAct);
}

std::mutex gCallbackMutex;
int            gPluginNr      = 0;
tProgressProcW gProgressProcW = nullptr;
tProgressProc  gProgressProcA = nullptr;
tLogProcW      gLogProcW      = nullptr;
tLogProc       gLogProcA      = nullptr;
tRequestProcW  gRequestProcW  = nullptr;
tRequestProc   gRequestProcA  = nullptr;

void emitLog(int msgType, const std::string& msg) {
    int nr = 0;
    tLogProcW logW = nullptr;
    tLogProc  logA = nullptr;
    {
        std::lock_guard<std::mutex> lk(gCallbackMutex);
        nr = gPluginNr;
        logW = gLogProcW;
        logA = gLogProcA;
    }
    if (logW) {
        auto u16 = utf::utf8ToUtf16(msg);
        logW(nr, msgType, reinterpret_cast<WCHAR*>(u16.data()));
    } else if (logA) {
        std::string copy = msg;
        logA(nr, msgType, copy.data());
    }
}

bool emitProgress(const std::string& src, const std::string& dst, int percent) {
    percent = std::clamp(percent, 0, 100);
    int nr = 0;
    tProgressProcW progW = nullptr;
    tProgressProc  progA = nullptr;
    {
        std::lock_guard<std::mutex> lk(gCallbackMutex);
        nr = gPluginNr;
        progW = gProgressProcW;
        progA = gProgressProcA;
    }
    if (progW) {
        auto s16 = utf::utf8ToUtf16(src);
        auto d16 = utf::utf8ToUtf16(dst);
        return progW(nr, reinterpret_cast<WCHAR*>(s16.data()),
                     reinterpret_cast<WCHAR*>(d16.data()), percent) == 0;
    }
    if (progA) {
        std::string sc = src;
        std::string dc = dst;
        return progA(nr, sc.data(), dc.data(), percent) == 0;
    }
    return true;
}

TransferProgress makeTransferProgress(const std::string& srcLabel, const std::string& dstLabel) {
    TransferProgress tp;
    auto lastPct = std::make_shared<int>(-1);
    tp.onProgress = [srcLabel, dstLabel, lastPct](uint64_t done, uint64_t total) -> bool {
        int pct = 0;
        if (total > 0) {
            pct = static_cast<int>(std::min<uint64_t>(100, (done * 100ULL) / total));
        } else {
            pct = (done > 0) ? 50 : 0;
        }
        if (pct != *lastPct || pct == 0 || pct == 100) {
            *lastPct = pct;
            return emitProgress(srcLabel, dstLabel, pct);
        }
        return true;
    };
    tp.onLog = [](int t, const std::string& m) { emitLog(t, m); };
    return tp;
}

int mapOpStatusToFsFile(OpStatus st) {
    switch (st) {
        case OpStatus::Ok:            return FS_FILE_OK;
        case OpStatus::AlreadyExists: return FS_FILE_EXISTSRESUMEALLOWED;
        case OpStatus::NotFound:      return FS_FILE_NOTFOUND;
        case OpStatus::WriteError:    return FS_FILE_WRITEERROR;
        case OpStatus::Aborted:       return FS_FILE_USERABORT;
        case OpStatus::NotSupported:  return FS_FILE_NOTSUPPORTED;
        default:                      return FS_FILE_READERROR;
    }
}

struct ResolvedPath {
    enum class Kind {
        VirtualRoot,
        VirtualFolder,
        VirtualAction,
        SiteRoot,
        RemotePath
    };
    Kind kind = Kind::VirtualRoot;
    std::string virtualFolder; // Without leading slash, e.g. "Proxmox" or ""
    std::string actionName;
    SiteProfile site;
    std::string remotePath;    // Remote POSIX path on site, e.g. "/etc/nginx"
};

ResolvedPath resolveWfxPath(const std::string& rawWfxPath) {
    const std::string norm = utf::normalizeWfxPath(rawWfxPath);
    ResolvedPath r;
    if (norm == "/") {
        r.kind = ResolvedPath::Kind::VirtualRoot;
        return r;
    }

    const std::string rel = norm.substr(1); // strip leading '/'
    if (rel == kActionNewConn || rel == kActionImport || rel == kActionSettings) {
        r.kind = ResolvedPath::Kind::VirtualAction;
        r.actionName = rel;
        return r;
    }

    // Longest-prefix match against all configured + ~/.ssh/config sites
    const auto sites = SiteConfig::instance().allSites();
    const SiteProfile* best = nullptr;
    size_t bestLen = 0;
    for (const auto& s : sites) {
        const std::string vp = s.fullVirtualPath();
        if (rel == vp || (rel.size() > vp.size() && rel.rfind(vp + "/", 0) == 0)) {
            if (vp.size() > bestLen) {
                best = &s;
                bestLen = vp.size();
            }
        }
    }

    if (best) {
        r.site = *best;
        const std::string baseDir = best->remoteDir.empty() ? "/" : best->remoteDir;
        if (rel.size() == bestLen) {
            r.kind = ResolvedPath::Kind::SiteRoot;
            r.remotePath = (baseDir == "~") ? "~" : utf::normalizeWfxPath(baseDir);
        } else {
            r.kind = ResolvedPath::Kind::RemotePath;
            const std::string sub = rel.substr(bestLen + 1);
            r.remotePath = (baseDir == "~") ? ("~/" + sub) : utf::joinRemotePath(baseDir, sub);
        }
        return r;
    }

    r.kind = ResolvedPath::Kind::VirtualFolder;
    r.virtualFolder = rel;
    return r;
}

struct FindItem {
    std::string name;
    DWORD attributes = 0;
    uint64_t size = 0;
    std::time_t mtime = 0;
    uint32_t unixMode = 0;
    bool virtualNoMeta = false;
};

struct FindHandle {
    std::vector<FindItem> items;
    size_t index = 0;
};

std::mutex gFindMutex;
std::unordered_map<HANDLE, std::unique_ptr<FindHandle>> gFindHandles;

void fillFindDataW(const FindItem& item, WIN32_FIND_DATAW* fd) {
    std::memset(fd, 0, sizeof(WIN32_FIND_DATAW));
    fd->dwFileAttributes = item.attributes;
    fd->dwReserved0 = item.unixMode;
    if (item.virtualNoMeta) {
        fd->nFileSizeHigh = 0xFFFFFFFFu;
        fd->nFileSizeLow  = 0xFFFFFFFEu;
        fd->ftLastWriteTime.dwLowDateTime  = 0xFFFFFFFEu;
        fd->ftLastWriteTime.dwHighDateTime = 0xFFFFFFFFu;
    } else {
        fd->nFileSizeHigh = static_cast<DWORD>(item.size >> 32);
        fd->nFileSizeLow  = static_cast<DWORD>(item.size & 0xFFFFFFFFu);
        WFX_FILETIME ft = utf::unixTimeToFileTime(item.mtime);
        fd->ftLastWriteTime = ft;
        fd->ftCreationTime  = ft;
        fd->ftLastAccessTime = ft;
    }
    utf::copyUtf8ToUtf16Buf(item.name, fd->cFileName, WFX_MAX_PATH);
}

void fillFindDataA(const FindItem& item, WIN32_FIND_DATAA* fd) {
    std::memset(fd, 0, sizeof(WIN32_FIND_DATAA));
    fd->dwFileAttributes = item.attributes;
    fd->dwReserved0 = item.unixMode;
    if (item.virtualNoMeta) {
        fd->nFileSizeHigh = 0xFFFFFFFFu;
        fd->nFileSizeLow  = 0xFFFFFFFEu;
        fd->ftLastWriteTime.dwLowDateTime  = 0xFFFFFFFEu;
        fd->ftLastWriteTime.dwHighDateTime = 0xFFFFFFFFu;
    } else {
        fd->nFileSizeHigh = static_cast<DWORD>(item.size >> 32);
        fd->nFileSizeLow  = static_cast<DWORD>(item.size & 0xFFFFFFFFu);
        WFX_FILETIME ft = utf::unixTimeToFileTime(item.mtime);
        fd->ftLastWriteTime = ft;
        fd->ftCreationTime  = ft;
        fd->ftLastAccessTime = ft;
    }
    utf::copyUtf8ToAnsiBuf(item.name, fd->cFileName, WFX_MAX_PATH);
}

std::vector<FindItem> buildVirtualFolderItems(const std::string& folder) {
    std::vector<FindItem> items;
    if (folder.empty()) {
        items.push_back({kActionNewConn, 0, 0, 0, 0, true});
        items.push_back({kActionImport, 0, 0, 0, 0, true});
        items.push_back({kActionSettings, 0, 0, 0, 0, true});
    }

    std::set<std::string> childFolders;
    std::vector<std::string> childSites;

    const auto allSites = SiteConfig::instance().allSites();
    for (const auto& s : allSites) {
        if (s.folder == folder) {
            childSites.push_back(s.name);
        } else if (folder.empty() && !s.folder.empty()) {
            auto slash = s.folder.find('/');
            childFolders.insert(slash == std::string::npos ? s.folder : s.folder.substr(0, slash));
        } else if (!folder.empty() && s.folder.rfind(folder + "/", 0) == 0) {
            std::string rest = s.folder.substr(folder.size() + 1);
            auto slash = rest.find('/');
            childFolders.insert(slash == std::string::npos ? rest : rest.substr(0, slash));
        }
    }

    for (const auto& f : SiteConfig::instance().folders()) {
        if (folder.empty() && !f.empty()) {
            auto slash = f.find('/');
            childFolders.insert(slash == std::string::npos ? f : f.substr(0, slash));
        } else if (!folder.empty() && f.rfind(folder + "/", 0) == 0) {
            std::string rest = f.substr(folder.size() + 1);
            auto slash = rest.find('/');
            if (!rest.empty()) {
                childFolders.insert(slash == std::string::npos ? rest : rest.substr(0, slash));
            }
        }
    }

    for (const auto& cf : childFolders) {
        items.push_back({cf, WFX_FA_DIRECTORY, 0, 0, S_IFDIR | 0755, true});
    }
    std::sort(childSites.begin(), childSites.end());
    for (const auto& sn : childSites) {
        items.push_back({sn, WFX_FA_DIRECTORY, 0, 0, S_IFDIR | 0755, true});
    }
    return items;
}

HANDLE findFirstImpl(const std::string& path, FindItem& firstOut) {
    const auto resolved = resolveWfxPath(path);
    auto fh = std::make_unique<FindHandle>();

    if (resolved.kind == ResolvedPath::Kind::VirtualRoot ||
        resolved.kind == ResolvedPath::Kind::VirtualFolder) {
        fh->items = buildVirtualFolderItems(resolved.virtualFolder);
    } else if (resolved.kind == ResolvedPath::Kind::SiteRoot ||
               resolved.kind == ResolvedPath::Kind::RemotePath) {
        // Virtual [!dc-sftp tools] subfolder: lists all quick actions cleanly!
        if (resolved.kind == ResolvedPath::Kind::RemotePath && isRemoteToolsDirPath(resolved.remotePath)) {
            if (tlsStatusOp == FS_STATUS_OP_DELETE ||
                tlsStatusOp == FS_STATUS_OP_CALCSIZE ||
                tlsStatusOp == FS_STATUS_OP_GET_MULTI ||
                tlsStatusOp == FS_STATUS_OP_GET_MULTI_THREAD ||
                tlsStatusOp == FS_STATUS_OP_RENMOV_MULTI ||
                tlsStatusOp == FS_STATUS_OP_SEARCH) {
                errno = ENOENT;
                return WFX_INVALID_HANDLE_VALUE;
            }
            const bool isSsh = (resolved.site.protocol == Protocol::Sftp || resolved.site.protocol == Protocol::Scp);
            if (isSsh) fh->items.push_back({kToolOpenSsh, 0, 0, 0, 0, true});
            fh->items.push_back({kToolSearch, 0, 0, 0, 0, true});
            fh->items.push_back({kToolNewFile, 0, 0, 0, 0, true});
            if (isSsh) fh->items.push_back({kToolSymlink, 0, 0, 0, 0, true});
            fh->items.push_back({kToolRawCmd, 0, 0, 0, 0, true});
            fh->items.push_back({kToolConnProps, 0, 0, 0, 0, true});
            fh->items.push_back({kToolDisconnect, 0, 0, 0, 0, true});
        } else {
            std::vector<RemoteEntry> entries;
            // Always fetch live listing on directory open / Ctrl+R, updating cache for fast metadata lookups
            auto res = SessionManager::instance().listDirCached(resolved.site, resolved.remotePath, entries, true);
            if (!res.ok()) {
                emitLog(MSGTYPE_IMPORTANTERROR, res.error);
                errno = (res.status == OpStatus::WriteError) ? EACCES : EIO;
                return WFX_INVALID_HANDLE_VALUE;
            }
            fh->items.reserve(entries.size() + 1);
            const bool suppressTools =
                tlsStatusOp == FS_STATUS_OP_DELETE ||
                tlsStatusOp == FS_STATUS_OP_CALCSIZE ||
                tlsStatusOp == FS_STATUS_OP_GET_MULTI ||
                tlsStatusOp == FS_STATUS_OP_GET_MULTI_THREAD ||
                tlsStatusOp == FS_STATUS_OP_RENMOV_MULTI ||
                tlsStatusOp == FS_STATUS_OP_SEARCH;
            if (!suppressTools && SiteConfig::instance().settings().showRemoteToolsEntry) {
                // Marked as directory + leading '!' so DC ALWAYS pins [!dc-sftp tools] #1 right under '..'!
                fh->items.push_back({kActionRemoteTools, WFX_FA_DIRECTORY, 0, 0, S_IFDIR | 0755, true});
            }
            for (const auto& e : entries) {
                DWORD attrs = WFX_FA_UNIX_MODE;
                if (e.isDir) attrs |= WFX_FA_DIRECTORY;
                if (e.isSymlink) attrs |= WFX_FA_SYMLINK;
                fh->items.push_back({e.name, attrs, e.size, e.mtime, e.unixMode, false});
            }
        }
    } else {
        errno = ENOENT;
        return WFX_INVALID_HANDLE_VALUE;
    }

    if (fh->items.empty()) {
        errno = ENOENT;
        return WFX_INVALID_HANDLE_VALUE;
    }

    firstOut = fh->items[0];
    fh->index = 1;
    HANDLE h = static_cast<HANDLE>(fh.get());
    std::lock_guard<std::mutex> lk(gFindMutex);
    gFindHandles.emplace(h, std::move(fh));
    return h;
}

bool findNextImpl(HANDLE h, FindItem& nextOut) {
    std::lock_guard<std::mutex> lk(gFindMutex);
    auto it = gFindHandles.find(h);
    if (it == gFindHandles.end()) return false;
    auto& fh = *it->second;
    if (fh.index >= fh.items.size()) return false;
    nextOut = fh.items[fh.index++];
    return true;
}

int findCloseImpl(HANDLE h) {
    std::lock_guard<std::mutex> lk(gFindMutex);
    gFindHandles.erase(h);
    return 0;
}

std::string formatModeRwx(uint32_t mode) {
    std::string s(10, '-');
    if (S_ISDIR(mode)) s[0] = 'd';
    else if (S_ISLNK(mode)) s[0] = 'l';
    else if (S_ISCHR(mode)) s[0] = 'c';
    else if (S_ISBLK(mode)) s[0] = 'b';
    else if (S_ISFIFO(mode)) s[0] = 'p';
    else if (S_ISSOCK(mode)) s[0] = 's';

    s[1] = (mode & 0400) ? 'r' : '-';
    s[2] = (mode & 0200) ? 'w' : '-';
    s[3] = (mode & 0100) ? ((mode & 04000) ? 's' : 'x') : ((mode & 04000) ? 'S' : '-');
    s[4] = (mode & 0040) ? 'r' : '-';
    s[5] = (mode & 0020) ? 'w' : '-';
    s[6] = (mode & 0010) ? ((mode & 02000) ? 's' : 'x') : ((mode & 02000) ? 'S' : '-');
    s[7] = (mode & 0004) ? 'r' : '-';
    s[8] = (mode & 0002) ? 'w' : '-';
    s[9] = (mode & 0001) ? ((mode & 01000) ? 't' : 'x') : ((mode & 01000) ? 'T' : '-');
    return s;
}

std::string buildWfxRedirectPath(const SiteProfile& site, const std::string& targetRemoteDir) {
    const std::string rawBase = site.remoteDir.empty() ? "/" : site.remoteDir;
    std::string rel;
    if (rawBase == "~") {
        if (targetRemoteDir == "~" || targetRemoteDir == "/") {
            rel.clear();
        } else if (targetRemoteDir.rfind("~/", 0) == 0) {
            rel = targetRemoteDir.substr(2);
        } else {
            std::string normT = utf::normalizeWfxPath(targetRemoteDir);
            rel = (normT == "/") ? "" : normT.substr(1);
        }
    } else {
        std::string base = utf::normalizeWfxPath(rawBase);
        std::string target = utf::normalizeWfxPath(targetRemoteDir);
        if (base == "/") {
            rel = (target == "/") ? "" : target.substr(1);
        } else if (target == base) {
            rel.clear();
        } else if (target.rfind(base + "/", 0) == 0) {
            rel = target.substr(base.size() + 1);
        } else {
            // Target is outside site's configured start remoteDir; cannot redirect via relative WFX path
            return {};
        }
    }
    // Double Commander on Linux requires POSIX forward slashes '/' in FS_EXEC_SYMLINK RemoteName!
    std::string wfx = "/" + site.fullVirtualPath();
    if (!rel.empty()) wfx += "/" + rel;
    std::replace(wfx.begin(), wfx.end(), '\\', '/');
    return wfx;
}

int executeFileImpl(const std::string& remoteName, const std::string& verb, std::string& redirectOut) {
    const auto resolved = resolveWfxPath(remoteName);
    const std::string vLower = utf::toLowerAscii(utf::trim(verb));

    // Handle Double Commander command line ("quote <command>")
    if (vLower.rfind("quote ", 0) == 0) {
        std::string cmd = utf::trim(verb.substr(6));
        std::string cmdLower = utf::toLowerAscii(cmd);

        if (cmdLower == "help") {
            emitLog(MSGTYPE_DETAILS,
                    "dc-sftp commands: ssh | find [pattern] | search [pattern] | "
                    "new [filename] | touch <filename> | chmod <octal> <file> | "
                    "ln <target> <link> | import | <raw FTP/SSH command>");
            return FS_EXEC_OK;
        }
        if (cmdLower == "import") {
            showImportConnectionsDialog();
            return FS_EXEC_OK;
        }

        if (resolved.kind != ResolvedPath::Kind::SiteRoot &&
            resolved.kind != ResolvedPath::Kind::RemotePath) {
            if (cmdLower == "new" || cmdLower == "add") {
                auto ed = showSiteEditorDialog(SiteProfile{}, true);
                if (ed.saved) {
                    SiteConfig::instance().upsertSite(ed.profile);
                    SiteConfig::instance().save();
                    if (ed.passwordChanged) {
                        PasswordStore::instance().put(ed.profile, ed.newPassword,
                                                      ed.profile.savePasswordInKeyring);
                    }
                }
                return FS_EXEC_OK;
            }
            return FS_EXEC_ERROR;
        }

        // If the user typed a quote command while standing inside [!dc-sftp tools], target its parent dir!
        std::string cmdDir = resolved.remotePath;
        {
            std::string toolDir, toolAct;
            if (isInsideRemoteToolsDir(cmdDir, toolDir, toolAct)) {
                cmdDir = toolDir;
            } else if (isRemoteToolsDirPath(cmdDir)) {
                cmdDir = utf::parentRemotePath(cmdDir);
            }
        }

        // Launch SSH terminal right in current remote directory!
        if (cmdLower == "ssh" || cmdLower == "term" || cmdLower == "terminal" || cmdLower == "shell") {
            auto r = SessionManager::instance().launchSshTerminal(resolved.site, cmdDir);
            if (!r.ok()) {
                emitLog(MSGTYPE_IMPORTANTERROR, r.error);
                return FS_EXEC_ERROR;
            }
            return FS_EXEC_OK;
        }

        // Remote search (Alt+F7 replacement — server-side find/grep on SSH, recursive scan on FTP!)
        if (cmdLower == "find" || cmdLower == "search" ||
            cmdLower.rfind("find ", 0) == 0 || cmdLower.rfind("search ", 0) == 0) {
            std::string pattern = "*";
            auto sp = cmd.find(' ');
            if (sp != std::string::npos) {
                std::string arg = utf::trim(cmd.substr(sp + 1));
                if (!arg.empty()) pattern = arg;
            }
            auto sr = showRemoteSearchDialog(resolved.site, cmdDir, pattern);
            if (sr.navigate && !sr.targetRemoteDir.empty()) {
                std::string redir = buildWfxRedirectPath(resolved.site, sr.targetRemoteDir);
                if (!redir.empty()) {
                    redirectOut = redir;
                    return FS_EXEC_SYMLINK;
                }
            }
            return FS_EXEC_OK;
        }

        // Create new remote file with dialog (Shift+F4 replacement!)
        if (cmdLower == "new" || cmdLower.rfind("new ", 0) == 0) {
            std::string initialName;
            auto sp = cmd.find(' ');
            if (sp != std::string::npos) initialName = utf::trim(cmd.substr(sp + 1));
            showCreateFileDialog(resolved.site, cmdDir, initialName);
            return FS_EXEC_OK;
        }

        // Quick empty file creation: "touch filename"
        if (cmdLower.rfind("touch ", 0) == 0) {
            std::string fname = utf::trim(cmd.substr(6));
            if (fname.empty()) {
                showCreateFileDialog(resolved.site, cmdDir);
                return FS_EXEC_OK;
            }
            std::string fullTarget = (fname[0] == '/')
                ? fname
                : utf::joinRemotePath(cmdDir, fname);
            auto r = SessionManager::instance().createRemoteFile(resolved.site, fullTarget, "");
            if (!r.ok()) {
                emitLog(MSGTYPE_IMPORTANTERROR, r.error);
                return FS_EXEC_ERROR;
            }
            return FS_EXEC_OK;
        }

        // Symlink creation: "ln <target> <linkname>"
        if (cmdLower.rfind("ln ", 0) == 0) {
            std::stringstream ss(cmd.substr(3));
            std::string first, second;
            ss >> first >> second;
            if (first == "-s") {
                first = second;
                second.clear();
                ss >> second;
            }
            if (!first.empty() && !second.empty()) {
                std::string fullLink = (second[0] == '/')
                    ? second
                    : utf::joinRemotePath(cmdDir, second);
                auto r = SessionManager::instance().createRemoteSymlink(resolved.site, first, fullLink);
                emitLog(r.ok() ? MSGTYPE_DETAILS : MSGTYPE_IMPORTANTERROR,
                        r.ok() ? ("ln -s " + first + " " + fullLink + " OK") : r.error);
                return r.ok() ? FS_EXEC_OK : FS_EXEC_ERROR;
            }
            return FS_EXEC_ERROR;
        }

        // Quick chmod command: "chmod 755 filename"
        if (cmdLower.rfind("chmod ", 0) == 0) {
            std::stringstream ss(cmd.substr(6));
            std::string modeStr, target;
            ss >> modeStr;
            std::getline(ss, target);
            target = utf::trim(target);
            if (!modeStr.empty() && !target.empty()) {
                uint32_t m = static_cast<uint32_t>(std::strtoul(modeStr.c_str(), nullptr, 8));
                std::string fullTarget = (target[0] == '/')
                    ? target
                    : utf::joinRemotePath(cmdDir, target);
                SessionManager::ClientLease lease;
                if (SessionManager::instance().acquire(resolved.site, lease).ok()) {
                    auto r = lease->chmod(fullTarget, m);
                    SessionManager::instance().invalidateDirCache(resolved.site.fullVirtualPath(),
                                                                  utf::parentRemotePath(fullTarget));
                    emitLog(r.ok() ? MSGTYPE_DETAILS : MSGTYPE_IMPORTANTERROR,
                            r.ok() ? ("chmod " + modeStr + " " + fullTarget + " OK") : r.error);
                    return r.ok() ? FS_EXEC_OK : FS_EXEC_ERROR;
                }
            }
            return FS_EXEC_ERROR;
        }

        // Generic raw command (FTP SITE / quote or remote SSH command)
        SessionManager::ClientLease lease;
        auto acq = SessionManager::instance().acquire(resolved.site, lease);
        if (!acq.ok()) {
            emitLog(MSGTYPE_IMPORTANTERROR, acq.error);
            return FS_EXEC_ERROR;
        }
        std::string output;
        auto r = lease->rawCommand(cmd, output);
        if (!output.empty()) {
            emitLog(MSGTYPE_DETAILS, output);
        }
        if (!r.ok()) {
            emitLog(MSGTYPE_IMPORTANTERROR, r.error);
            return FS_EXEC_ERROR;
        }
        return FS_EXEC_OK;
    }

    if (vLower == "open") {
        if (resolved.kind == ResolvedPath::Kind::VirtualAction) {
            if (resolved.actionName == kActionNewConn) {
                auto ed = showSiteEditorDialog(SiteProfile{}, true);
                if (ed.saved) {
                    SiteConfig::instance().upsertSite(ed.profile);
                    SiteConfig::instance().save();
                    if (ed.passwordChanged) {
                        PasswordStore::instance().put(ed.profile, ed.newPassword,
                                                      ed.profile.savePasswordInKeyring);
                    }
                }
                return FS_EXEC_OK;
            }
            if (resolved.actionName == kActionImport) {
                showImportConnectionsDialog();
                return FS_EXEC_OK;
            }
            if (resolved.actionName == kActionSettings) {
                showGlobalSettingsDialog();
                return FS_EXEC_OK;
            }
        }
        if (resolved.kind == ResolvedPath::Kind::RemotePath) {
            std::string toolDir, toolAct;
            if (isInsideRemoteToolsDir(resolved.remotePath, toolDir, toolAct)) {
                if (toolAct == kToolOpenSsh) {
                    auto r = SessionManager::instance().launchSshTerminal(resolved.site, toolDir);
                    if (!r.ok()) emitLog(MSGTYPE_IMPORTANTERROR, r.error);
                    return r.ok() ? FS_EXEC_OK : FS_EXEC_ERROR;
                }
                if (toolAct == kToolSearch) {
                    auto sr = showRemoteSearchDialog(resolved.site, toolDir);
                    if (sr.navigate && !sr.targetRemoteDir.empty()) {
                        std::string redir = buildWfxRedirectPath(resolved.site, sr.targetRemoteDir);
                        if (!redir.empty()) {
                            redirectOut = redir;
                            return FS_EXEC_SYMLINK;
                        }
                    }
                    return FS_EXEC_OK;
                }
                if (toolAct == kToolNewFile) {
                    auto cr = showCreateFileDialog(resolved.site, toolDir);
                    if (cr.created) {
                        std::string redir = buildWfxRedirectPath(resolved.site, toolDir);
                        if (!redir.empty()) {
                            redirectOut = redir;
                            return FS_EXEC_SYMLINK;
                        }
                    }
                    return FS_EXEC_OK;
                }
                if (toolAct == kToolSymlink) {
                    if (showCreateSymlinkDialog(resolved.site, toolDir)) {
                        std::string redir = buildWfxRedirectPath(resolved.site, toolDir);
                        if (!redir.empty()) {
                            redirectOut = redir;
                            return FS_EXEC_SYMLINK;
                        }
                    }
                    return FS_EXEC_OK;
                }
                if (toolAct == kToolRawCmd) {
                    showRunRawCommandDialog(resolved.site, toolDir);
                    return FS_EXEC_OK;
                }
                if (toolAct == kToolConnProps) {
                    const std::string oldPath = resolved.site.fullVirtualPath();
                    auto ed = showSiteEditorDialog(resolved.site, false);
                    if (ed.deleted) {
                        SessionManager::instance().disconnectSite(oldPath, true);
                        PasswordStore::instance().invalidate(resolved.site, true);
                        SiteConfig::instance().removeSite(oldPath);
                        SiteConfig::instance().save();
                        redirectOut = "/";
                        return FS_EXEC_SYMLINK;
                    } else if (ed.saved) {
                        if (!resolved.site.fromSshConfig && oldPath != ed.profile.fullVirtualPath()) {
                            SiteConfig::instance().removeSite(oldPath);
                        }
                        SessionManager::instance().disconnectSite(oldPath, true);
                        SiteConfig::instance().upsertSite(ed.profile);
                        SiteConfig::instance().save();
                        if (ed.passwordChanged) {
                            if (oldPath != ed.profile.fullVirtualPath()) {
                                PasswordStore::instance().invalidate(resolved.site, true);
                            }
                            PasswordStore::instance().put(ed.profile, ed.newPassword,
                                                          ed.profile.savePasswordInKeyring);
                        } else {
                            PasswordStore::instance().migrateSecret(resolved.site, ed.profile,
                                                                    ed.profile.savePasswordInKeyring);
                        }
                    }
                    return FS_EXEC_OK;
                }
                if (toolAct == kToolDisconnect) {
                    SessionManager::instance().disconnectSite(resolved.site.fullVirtualPath(), true);
                    redirectOut = "/";
                    return FS_EXEC_SYMLINK;
                }
                return FS_EXEC_OK;
            }
            if (isRemoteToolsDirPath(resolved.remotePath)) {
                const std::string curDir = utf::parentRemotePath(resolved.remotePath);
                auto tr = showRemoteToolsMenu(resolved.site, curDir);
                if (!tr.navigateToRemoteDir.empty()) {
                    std::string redir = buildWfxRedirectPath(resolved.site, tr.navigateToRemoteDir);
                    if (!redir.empty()) {
                        redirectOut = redir;
                        return FS_EXEC_SYMLINK;
                    }
                }
                if (tr.disconnected) {
                    redirectOut = "/";
                    return FS_EXEC_SYMLINK;
                }
                return FS_EXEC_OK;
            }
            return FS_EXEC_YOURSELF; // Let DC download & open/edit the remote file
        }
        return FS_EXEC_OK;
    }

    if (vLower == "properties") {
        if (resolved.kind == ResolvedPath::Kind::RemotePath && isRemoteToolsOrChild(resolved.remotePath)) {
            std::string toolDir, toolAct;
            const std::string curDir = isInsideRemoteToolsDir(resolved.remotePath, toolDir, toolAct)
                ? toolDir
                : utf::parentRemotePath(resolved.remotePath);
            auto tr = showRemoteToolsMenu(resolved.site, curDir);
            if (!tr.navigateToRemoteDir.empty()) {
                std::string redir = buildWfxRedirectPath(resolved.site, tr.navigateToRemoteDir);
                if (!redir.empty()) {
                    redirectOut = redir;
                    return FS_EXEC_SYMLINK;
                }
            }
            if (tr.disconnected) {
                redirectOut = "/";
                return FS_EXEC_SYMLINK;
            }
            return FS_EXEC_OK;
        }
        if (resolved.kind == ResolvedPath::Kind::SiteRoot) {
            const std::string oldPath = resolved.site.fullVirtualPath();
            auto ed = showSiteEditorDialog(resolved.site, false);
            if (ed.deleted) {
                SessionManager::instance().disconnectSite(oldPath, true);
                PasswordStore::instance().invalidate(resolved.site, true);
                SiteConfig::instance().removeSite(oldPath);
                SiteConfig::instance().save();
            } else if (ed.saved) {
                if (!resolved.site.fromSshConfig && oldPath != ed.profile.fullVirtualPath()) {
                    SiteConfig::instance().removeSite(oldPath);
                }
                SessionManager::instance().disconnectSite(oldPath, true);
                SiteConfig::instance().upsertSite(ed.profile);
                SiteConfig::instance().save();
                if (ed.passwordChanged) {
                    if (oldPath != ed.profile.fullVirtualPath()) {
                        PasswordStore::instance().invalidate(resolved.site, true);
                    }
                    PasswordStore::instance().put(ed.profile, ed.newPassword,
                                                  ed.profile.savePasswordInKeyring);
                } else {
                    PasswordStore::instance().migrateSecret(resolved.site, ed.profile,
                                                            ed.profile.savePasswordInKeyring);
                }
            }
            return FS_EXEC_OK;
        }

        if (resolved.kind == ResolvedPath::Kind::RemotePath) {
            RemoteEntry entry;
            if (auto cached = SessionManager::instance().lookupCachedEntry(
                    resolved.site.fullVirtualPath(), resolved.remotePath)) {
                entry = *cached;
            } else {
                SessionManager::ClientLease lease;
                if (SessionManager::instance().acquire(resolved.site, lease).ok()) {
                    lease->stat(resolved.remotePath, entry);
                }
                if (entry.name.empty()) entry.name = utf::baseNameRemote(resolved.remotePath);
            }
            auto propRes = showRemotePropertiesDialog(resolved.site, resolved.remotePath, entry);
            if (propRes.chmodApplied) {
                SessionManager::ClientLease lease;
                if (SessionManager::instance().acquire(resolved.site, lease).ok()) {
                    auto r = lease->chmod(resolved.remotePath, propRes.newMode);
                    if (r.ok()) {
                        SessionManager::instance().invalidateDirCache(
                            resolved.site.fullVirtualPath(), utf::parentRemotePath(resolved.remotePath));
                    } else {
                        emitLog(MSGTYPE_IMPORTANTERROR, r.error);
                    }
                }
            }
            if (!propRes.navigateToRemoteDir.empty()) {
                std::string redir = buildWfxRedirectPath(resolved.site, propRes.navigateToRemoteDir);
                if (!redir.empty()) {
                    redirectOut = redir;
                    return FS_EXEC_SYMLINK;
                }
            }
            return FS_EXEC_OK;
        }
        if (resolved.kind == ResolvedPath::Kind::VirtualAction && resolved.actionName == kActionSettings) {
            showGlobalSettingsDialog();
            return FS_EXEC_OK;
        }
        if (resolved.kind == ResolvedPath::Kind::VirtualAction && resolved.actionName == kActionImport) {
            showImportConnectionsDialog();
            return FS_EXEC_OK;
        }
    }

    (void)redirectOut;
    return FS_EXEC_OK;
}

int getFileImpl(const std::string& remoteName, const std::string& localName,
                int copyFlags, RemoteInfoStruct* ri) {
    const auto resolved = resolveWfxPath(remoteName);
    if (resolved.kind != ResolvedPath::Kind::RemotePath ||
        isRemoteToolsOrChild(resolved.remotePath)) {
        return FS_FILE_NOTSUPPORTED;
    }

    const bool overwrite = (copyFlags & FS_COPYFLAGS_OVERWRITE) != 0;
    const bool resume    = (copyFlags & FS_COPYFLAGS_RESUME) != 0;
    const bool move      = (copyFlags & FS_COPYFLAGS_MOVE) != 0;

    uint64_t expectedSize = 0;
    if (ri) {
        expectedSize = (static_cast<uint64_t>(ri->SizeHigh) << 32) | ri->SizeLow;
    }

    auto prog = makeTransferProgress(remoteName, localName);
    emitProgress(remoteName, localName, 0);
    auto res = SessionManager::instance().downloadFile(
        resolved.site, resolved.remotePath, localName,
        overwrite, resume, move, expectedSize, prog);
    if (!res.ok()) {
        if (res.status != OpStatus::AlreadyExists && res.status != OpStatus::Aborted) {
            emitLog(MSGTYPE_IMPORTANTERROR, res.error);
        }
        return mapOpStatusToFsFile(res.status);
    }
    emitProgress(remoteName, localName, 100);
    return FS_FILE_OK;
}

int putFileImpl(const std::string& localName, const std::string& remoteName, int copyFlags) {
    const auto resolved = resolveWfxPath(remoteName);
    if (resolved.kind != ResolvedPath::Kind::RemotePath ||
        isRemoteToolsOrChild(resolved.remotePath)) {
        return FS_FILE_NOTSUPPORTED;
    }

    const bool overwrite = (copyFlags & FS_COPYFLAGS_OVERWRITE) != 0;
    const bool resume    = (copyFlags & FS_COPYFLAGS_RESUME) != 0;
    const bool move      = (copyFlags & FS_COPYFLAGS_MOVE) != 0;

    auto prog = makeTransferProgress(localName, remoteName);
    emitProgress(localName, remoteName, 0);
    auto res = SessionManager::instance().uploadFile(
        resolved.site, localName, resolved.remotePath,
        overwrite, resume, move, prog);
    if (!res.ok()) {
        if (res.status != OpStatus::AlreadyExists && res.status != OpStatus::Aborted) {
            emitLog(MSGTYPE_IMPORTANTERROR, res.error);
        }
        return mapOpStatusToFsFile(res.status);
    }
    emitProgress(localName, remoteName, 100);
    return FS_FILE_OK;
}

int renMovFileImpl(const std::string& oldName, const std::string& newName,
                   bool move, bool overwrite, RemoteInfoStruct* ri) {
    const auto src = resolveWfxPath(oldName);
    const auto dst = resolveWfxPath(newName);

    // Renaming / moving a saved connection in the virtual tree
    if (src.kind == ResolvedPath::Kind::SiteRoot && !src.site.fromSshConfig) {
        std::string newRel = utf::normalizeWfxPath(newName);
        if (!newRel.empty() && newRel.front() == '/') newRel.erase(newRel.begin());
        if (move) {
            SessionManager::instance().disconnectSite(src.site.fullVirtualPath(), true);
            if (SiteConfig::instance().renameSite(src.site.fullVirtualPath(), newRel)) {
                SiteConfig::instance().save();
                if (auto renamed = SiteConfig::instance().findByVirtualPath(newRel)) {
                    PasswordStore::instance().migrateSecret(src.site, *renamed,
                                                            renamed->savePasswordInKeyring);
                }
                return FS_FILE_OK;
            }
        } else {
            SiteProfile dup = src.site;
            auto slash = newRel.find_last_of('/');
            if (slash == std::string::npos) {
                dup.folder.clear();
                dup.name = newRel;
            } else {
                dup.folder = newRel.substr(0, slash);
                dup.name = newRel.substr(slash + 1);
            }
            dup.id = dup.fullVirtualPath();
            SiteConfig::instance().upsertSite(dup);
            SiteConfig::instance().save();
            return FS_FILE_OK;
        }
        return FS_FILE_WRITEERROR;
    }

    // Remote <-> Remote transfer (same server OR cross-panel LXC A <-> LXC B!)
    if (src.kind == ResolvedPath::Kind::RemotePath &&
        dst.kind == ResolvedPath::Kind::RemotePath) {
        if (isRemoteToolsOrChild(src.remotePath) || isRemoteToolsOrChild(dst.remotePath)) {
            return FS_FILE_NOTSUPPORTED;
        }
        uint64_t expectedSize = 0;
        if (ri) {
            expectedSize = (static_cast<uint64_t>(ri->SizeHigh) << 32) | ri->SizeLow;
        }
        auto prog = makeTransferProgress(oldName, newName);
        emitProgress(oldName, newName, 0);
        auto res = SessionManager::instance().transferBetweenSessions(
            src.site, src.remotePath,
            dst.site, dst.remotePath,
            move, overwrite, expectedSize, prog);
        if (!res.ok()) {
            if (res.status != OpStatus::AlreadyExists && res.status != OpStatus::Aborted) {
                emitLog(MSGTYPE_IMPORTANTERROR, res.error);
            }
            return mapOpStatusToFsFile(res.status);
        }
        emitProgress(oldName, newName, 100);
        return FS_FILE_OK;
    }

    return FS_FILE_NOTSUPPORTED;
}

bool deleteFileImpl(const std::string& remoteName) {
    const auto resolved = resolveWfxPath(remoteName);
    if (resolved.kind == ResolvedPath::Kind::SiteRoot && !resolved.site.fromSshConfig) {
        SessionManager::instance().disconnectSite(resolved.site.fullVirtualPath(), true);
        PasswordStore::instance().invalidate(resolved.site, true);
        if (SiteConfig::instance().removeSite(resolved.site.fullVirtualPath())) {
            SiteConfig::instance().save();
            return true;
        }
        return false;
    }
    if (resolved.kind != ResolvedPath::Kind::RemotePath) return false;
    if (isRemoteToolsOrChild(resolved.remotePath)) {
        return true; // Harmless no-op so recursive folder deletion (F8) succeeds cleanly
    }

    SessionManager::ClientLease lease;
    auto acq = SessionManager::instance().acquire(resolved.site, lease);
    if (!acq.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, acq.error);
        return false;
    }
    auto res = lease->removeFile(resolved.remotePath);
    if (!res.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, res.error);
        return false;
    }
    SessionManager::instance().invalidateDirCache(
        resolved.site.fullVirtualPath(), utf::parentRemotePath(resolved.remotePath));
    return true;
}

bool mkDirImpl(const std::string& path) {
    const auto resolved = resolveWfxPath(path);
    if (resolved.kind == ResolvedPath::Kind::VirtualFolder) {
        SiteConfig::instance().addFolder(resolved.virtualFolder);
        SiteConfig::instance().save();
        return true;
    }
    if (resolved.kind == ResolvedPath::Kind::SiteRoot) {
        return true; // Site root directory already exists (DC calls FsMkDirW during recursive copy)
    }
    if (resolved.kind != ResolvedPath::Kind::RemotePath) return false;
    if (isRemoteToolsOrChild(resolved.remotePath)) {
        return true; // Harmless no-op so recursive folder deletion (F8) succeeds cleanly
    }

    SessionManager::ClientLease lease;
    auto acq = SessionManager::instance().acquire(resolved.site, lease);
    if (!acq.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, acq.error);
        return false;
    }
    auto res = lease->makeDir(resolved.remotePath);
    if (!res.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, res.error);
        return false;
    }
    SessionManager::instance().invalidateDirCache(
        resolved.site.fullVirtualPath(), utf::parentRemotePath(resolved.remotePath));
    return true;
}

bool removeDirImpl(const std::string& remoteName) {
    const auto resolved = resolveWfxPath(remoteName);
    if (resolved.kind == ResolvedPath::Kind::SiteRoot && !resolved.site.fromSshConfig) {
        SessionManager::instance().disconnectSite(resolved.site.fullVirtualPath(), true);
        PasswordStore::instance().invalidate(resolved.site, true);
        if (SiteConfig::instance().removeSite(resolved.site.fullVirtualPath())) {
            SiteConfig::instance().save();
            return true;
        }
        return false;
    }
    if (resolved.kind == ResolvedPath::Kind::VirtualFolder) {
        if (SiteConfig::instance().removeFolder(resolved.virtualFolder)) {
            SiteConfig::instance().save();
            return true;
        }
        return false;
    }
    if (resolved.kind != ResolvedPath::Kind::RemotePath) return false;
    if (isRemoteToolsOrChild(resolved.remotePath)) {
        return true; // Harmless no-op so recursive folder deletion (F8) succeeds cleanly
    }

    SessionManager::ClientLease lease;
    auto acq = SessionManager::instance().acquire(resolved.site, lease);
    if (!acq.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, acq.error);
        return false;
    }
    auto res = lease->removeDir(resolved.remotePath);
    if (!res.ok()) {
        emitLog(MSGTYPE_IMPORTANTERROR, res.error);
        return false;
    }
    SessionManager::instance().invalidateDirCache(
        resolved.site.fullVirtualPath(), utf::parentRemotePath(resolved.remotePath));
    return true;
}

bool setTimeImpl(const std::string& remoteName, WFX_FILETIME* lastWriteTime) {
    if (!lastWriteTime) return true;
    const auto resolved = resolveWfxPath(remoteName);
    if (resolved.kind != ResolvedPath::Kind::RemotePath) return false;
    if (isRemoteToolsOrChild(resolved.remotePath)) {
        return true; // Harmless no-op so recursive folder deletion (F8) succeeds cleanly
    }
    std::time_t mtime = utf::fileTimeToUnixTime(*lastWriteTime);
    if (mtime <= 0) return true;

    SessionManager::ClientLease lease;
    if (!SessionManager::instance().acquire(resolved.site, lease).ok()) return false;
    return lease->setMtime(resolved.remotePath, mtime).ok();
}

bool disconnectImpl(const std::string& root) {
    const std::string norm = utf::normalizeWfxPath(root);
    const auto resolved = resolveWfxPath(norm);
    if (resolved.kind == ResolvedPath::Kind::SiteRoot ||
        resolved.kind == ResolvedPath::Kind::RemotePath) {
        SessionManager::instance().disconnectSite(resolved.site.fullVirtualPath(), true);
        return true;
    }
    if (norm.size() > 1) {
        // Site may have been renamed/deleted while still registered on DC's drive bar:
        // always emit exact DISCONNECT <root> so DC clears the stale 0/1 button cleanly.
        const std::string rel = norm.substr(1);
        SessionManager::instance().disconnectSite(rel, false);
        emitLog(MSGTYPE_DISCONNECT, "DISCONNECT " + norm);
        return true;
    }
    SessionManager::instance().disconnectSite({}, true);
    return true;
}

void ensureInitialized() {
    static std::once_flag flag;
    std::call_once(flag, [] {
        registerQtDialogHandlers();
        SessionManager::instance().setLogHandler(emitLog);
        SiteConfig::instance().load();
    });
}

} // namespace

// ============================================================================
// Double Commander Extension & Initialization Exports
// ============================================================================

DCPEXPORT void DCPCALL ExtensionInitialize(tExtensionStartupInfo* StartupInfo) {
    try {
        if (!StartupInfo) return;
        PasswordStore::instance().setStartupInfo(StartupInfo);
        if (StartupInfo->PluginConfDir[0] != '\0') {
            auto cfg = std::filesystem::path(StartupInfo->PluginConfDir) / "dcsftp.json";
            SiteConfig::instance().setConfigPath(cfg.string());
            SiteConfig::instance().load();
        }
        ensureInitialized();
    } catch (...) {}
}

DCPEXPORT void DCPCALL FsGetDefRootName(char* DefRootName, int maxlen) {
    if (!DefRootName || maxlen <= 0) return;
    utf::copyUtf8ToAnsiBuf("dc-sftp", DefRootName, static_cast<size_t>(maxlen));
}

DCPEXPORT void DCPCALL FsSetDefaultParams(FsDefaultParamStruct* dps) {
    try {
        if (dps && dps->DefaultIniName[0] != '\0') {
            auto p = std::filesystem::path(dps->DefaultIniName);
            SiteConfig::instance().setConfigPath((p.parent_path() / "dcsftp.json").string());
            SiteConfig::instance().load();
        }
        ensureInitialized();
    } catch (...) {}
}

DCPEXPORT int DCPCALL FsGetBackgroundFlags() {
    return BG_DOWNLOAD | BG_UPLOAD | BG_ASK_USER;
}

// ============================================================================
// Primary Wide (UTF-16LE) WFX Exports (used by Double Commander on Linux)
// ============================================================================

DCPEXPORT int DCPCALL FsInitW(int PluginNr, tProgressProcW pProgressProc,
                              tLogProcW pLogProc, tRequestProcW pRequestProc) {
    try {
        {
            std::lock_guard<std::mutex> lk(gCallbackMutex);
            gPluginNr      = PluginNr;
            gProgressProcW = pProgressProc;
            gLogProcW      = pLogProc;
            gRequestProcW  = pRequestProc;
        }
        ensureInitialized();
        return 0;
    } catch (...) {
        return 1;
    }
}

DCPEXPORT HANDLE DCPCALL FsFindFirstW(WCHAR* Path, WIN32_FIND_DATAW* FindData) {
    try {
        if (!Path || !FindData) return WFX_INVALID_HANDLE_VALUE;
        ensureInitialized();
        FindItem first;
        HANDLE h = findFirstImpl(utf::utf16ToUtf8(Path), first);
        if (h == WFX_INVALID_HANDLE_VALUE) return WFX_INVALID_HANDLE_VALUE;
        fillFindDataW(first, FindData);
        return h;
    } catch (...) {
        return WFX_INVALID_HANDLE_VALUE;
    }
}

DCPEXPORT BOOL DCPCALL FsFindNextW(HANDLE Hdl, WIN32_FIND_DATAW* FindData) {
    try {
        if (!FindData) return 0;
        FindItem next;
        if (!findNextImpl(Hdl, next)) return 0;
        fillFindDataW(next, FindData);
        return 1;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT int DCPCALL FsFindClose(HANDLE Hdl) {
    try {
        return findCloseImpl(Hdl);
    } catch (...) {
        return 0;
    }
}

DCPEXPORT int DCPCALL FsExecuteFileW(HWND /*MainWin*/, WCHAR* RemoteName, WCHAR* Verb) {
    try {
        if (!RemoteName || !Verb) return FS_EXEC_ERROR;
        ensureInitialized();
        std::string redirect;
        int rc = executeFileImpl(utf::utf16ToUtf8(RemoteName), utf::utf16ToUtf8(Verb), redirect);
        if (rc == FS_EXEC_SYMLINK && !redirect.empty()) {
            utf::copyUtf8ToUtf16Buf(redirect, RemoteName, WFX_MAX_PATH);
        }
        return rc;
    } catch (...) {
        return FS_EXEC_ERROR;
    }
}

DCPEXPORT int DCPCALL FsGetFileW(WCHAR* RemoteName, WCHAR* LocalName, int CopyFlags, RemoteInfoStruct* ri) {
    try {
        if (!RemoteName || !LocalName) return FS_FILE_READERROR;
        ensureInitialized();
        return getFileImpl(utf::utf16ToUtf8(RemoteName), utf::utf16ToUtf8(LocalName), CopyFlags, ri);
    } catch (...) {
        return FS_FILE_READERROR;
    }
}

DCPEXPORT int DCPCALL FsPutFileW(WCHAR* LocalName, WCHAR* RemoteName, int CopyFlags) {
    try {
        if (!LocalName || !RemoteName) return FS_FILE_WRITEERROR;
        ensureInitialized();
        return putFileImpl(utf::utf16ToUtf8(LocalName), utf::utf16ToUtf8(RemoteName), CopyFlags);
    } catch (...) {
        return FS_FILE_WRITEERROR;
    }
}

DCPEXPORT int DCPCALL FsRenMovFileW(WCHAR* OldName, WCHAR* NewName, BOOL Move,
                                    BOOL OverWrite, RemoteInfoStruct* ri) {
    try {
        if (!OldName || !NewName) return FS_FILE_READERROR;
        ensureInitialized();
        return renMovFileImpl(utf::utf16ToUtf8(OldName), utf::utf16ToUtf8(NewName),
                              Move != 0, OverWrite != 0, ri);
    } catch (...) {
        return FS_FILE_WRITEERROR;
    }
}

DCPEXPORT BOOL DCPCALL FsDeleteFileW(WCHAR* RemoteName) {
    try {
        if (!RemoteName) return 0;
        ensureInitialized();
        return deleteFileImpl(utf::utf16ToUtf8(RemoteName)) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsMkDirW(WCHAR* Path) {
    try {
        if (!Path) return 0;
        ensureInitialized();
        return mkDirImpl(utf::utf16ToUtf8(Path)) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsRemoveDirW(WCHAR* RemoteName) {
    try {
        if (!RemoteName) return 0;
        ensureInitialized();
        return removeDirImpl(utf::utf16ToUtf8(RemoteName)) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsSetTimeW(WCHAR* RemoteName, WFX_FILETIME* /*CreationTime*/,
                                  WFX_FILETIME* /*LastAccessTime*/, WFX_FILETIME* LastWriteTime) {
    try {
        if (!RemoteName) return 0;
        ensureInitialized();
        return setTimeImpl(utf::utf16ToUtf8(RemoteName), LastWriteTime) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsDisconnectW(WCHAR* DisconnectRoot) {
    try {
        return disconnectImpl(DisconnectRoot ? utf::utf16ToUtf8(DisconnectRoot) : "/") ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT void DCPCALL FsStatusInfoW(WCHAR* /*RemoteDir*/, int InfoStartEnd, int InfoOperation) {
    tlsStatusOp = (InfoStartEnd == FS_STATUS_START) ? InfoOperation : 0;
}

// ============================================================================
// WDX-in-WFX Custom Columns (Permissions, Octal, Owner, Group, Link Target)
// ============================================================================

DCPEXPORT int DCPCALL FsContentGetSupportedField(int FieldIndex, char* FieldName, char* Units, int maxlen) {
    if (!FieldName || maxlen <= 0) return FT_NOMOREFIELDS;
    if (Units && maxlen > 0) Units[0] = '\0';
    switch (FieldIndex) {
        case 0: utf::copyUtf8ToAnsiBuf("Permissions", FieldName, static_cast<size_t>(maxlen)); return FT_STRINGW;
        case 1: utf::copyUtf8ToAnsiBuf("Octal Mode",  FieldName, static_cast<size_t>(maxlen)); return FT_STRINGW;
        case 2: utf::copyUtf8ToAnsiBuf("Owner",       FieldName, static_cast<size_t>(maxlen)); return FT_STRINGW;
        case 3: utf::copyUtf8ToAnsiBuf("Group",       FieldName, static_cast<size_t>(maxlen)); return FT_STRINGW;
        case 4: utf::copyUtf8ToAnsiBuf("Link Target", FieldName, static_cast<size_t>(maxlen)); return FT_STRINGW;
        default: return FT_NOMOREFIELDS;
    }
}

DCPEXPORT int DCPCALL FsContentGetValueW(WCHAR* FileName, int FieldIndex, int /*UnitIndex*/,
                                         void* FieldValue, int maxlen, int /*flags*/) {
    try {
        if (!FileName || !FieldValue || maxlen <= 2) return FT_FIELDEMPTY;
        const auto resolved = resolveWfxPath(utf::utf16ToUtf8(FileName));
        if (resolved.kind != ResolvedPath::Kind::RemotePath) return FT_FIELDEMPTY;

        auto entryOpt = SessionManager::instance().lookupCachedEntry(
            resolved.site.fullVirtualPath(), resolved.remotePath);
        if (!entryOpt) return FT_FIELDEMPTY;

        std::string val;
        switch (FieldIndex) {
            case 0: val = formatModeRwx(entryOpt->unixMode); break;
            case 1: {
                char buf[16];
                std::snprintf(buf, sizeof(buf), "%04o", entryOpt->unixMode & 07777u);
                val = buf;
                break;
            }
            case 2: val = entryOpt->owner; break;
            case 3: val = entryOpt->group; break;
            case 4: val = entryOpt->linkTarget; break;
            default: return FT_NOSUCHFIELD;
        }
        if (val.empty()) return FT_FIELDEMPTY;
        utf::copyUtf8ToUtf16Buf(val, static_cast<WCHAR*>(FieldValue), static_cast<size_t>(maxlen) / sizeof(WCHAR));
        return FT_STRINGW;
    } catch (...) {
        return FT_FIELDEMPTY;
    }
}

// ============================================================================
// ANSI / UTF-8 Fallback Exports
// ============================================================================

DCPEXPORT int DCPCALL FsInit(int PluginNr, tProgressProc pProgressProc,
                             tLogProc pLogProc, tRequestProc pRequestProc) {
    try {
        {
            std::lock_guard<std::mutex> lk(gCallbackMutex);
            gPluginNr      = PluginNr;
            gProgressProcA = pProgressProc;
            gLogProcA      = pLogProc;
            gRequestProcA  = pRequestProc;
        }
        ensureInitialized();
        return 0;
    } catch (...) {
        return 1;
    }
}

DCPEXPORT HANDLE DCPCALL FsFindFirst(char* Path, WIN32_FIND_DATAA* FindData) {
    try {
        if (!Path || !FindData) return WFX_INVALID_HANDLE_VALUE;
        ensureInitialized();
        FindItem first;
        HANDLE h = findFirstImpl(Path, first);
        if (h == WFX_INVALID_HANDLE_VALUE) return WFX_INVALID_HANDLE_VALUE;
        fillFindDataA(first, FindData);
        return h;
    } catch (...) {
        return WFX_INVALID_HANDLE_VALUE;
    }
}

DCPEXPORT BOOL DCPCALL FsFindNext(HANDLE Hdl, WIN32_FIND_DATAA* FindData) {
    try {
        if (!FindData) return 0;
        FindItem next;
        if (!findNextImpl(Hdl, next)) return 0;
        fillFindDataA(next, FindData);
        return 1;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT int DCPCALL FsExecuteFile(HWND /*MainWin*/, char* RemoteName, char* Verb) {
    try {
        if (!RemoteName || !Verb) return FS_EXEC_ERROR;
        ensureInitialized();
        std::string redirect;
        int rc = executeFileImpl(RemoteName, Verb, redirect);
        if (rc == FS_EXEC_SYMLINK && !redirect.empty()) {
            utf::copyUtf8ToAnsiBuf(redirect, RemoteName, WFX_MAX_PATH);
        }
        return rc;
    } catch (...) {
        return FS_EXEC_ERROR;
    }
}

DCPEXPORT int DCPCALL FsGetFile(char* RemoteName, char* LocalName, int CopyFlags, RemoteInfoStruct* ri) {
    try {
        if (!RemoteName || !LocalName) return FS_FILE_READERROR;
        ensureInitialized();
        return getFileImpl(RemoteName, LocalName, CopyFlags, ri);
    } catch (...) {
        return FS_FILE_READERROR;
    }
}

DCPEXPORT int DCPCALL FsPutFile(char* LocalName, char* RemoteName, int CopyFlags) {
    try {
        if (!LocalName || !RemoteName) return FS_FILE_WRITEERROR;
        ensureInitialized();
        return putFileImpl(LocalName, RemoteName, CopyFlags);
    } catch (...) {
        return FS_FILE_WRITEERROR;
    }
}

DCPEXPORT int DCPCALL FsRenMovFile(char* OldName, char* NewName, BOOL Move,
                                   BOOL OverWrite, RemoteInfoStruct* ri) {
    try {
        if (!OldName || !NewName) return FS_FILE_READERROR;
        ensureInitialized();
        return renMovFileImpl(OldName, NewName, Move != 0, OverWrite != 0, ri);
    } catch (...) {
        return FS_FILE_WRITEERROR;
    }
}

DCPEXPORT BOOL DCPCALL FsDeleteFile(char* RemoteName) {
    try {
        if (!RemoteName) return 0;
        ensureInitialized();
        return deleteFileImpl(RemoteName) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsMkDir(char* Path) {
    try {
        if (!Path) return 0;
        ensureInitialized();
        return mkDirImpl(Path) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsRemoveDir(char* RemoteName) {
    try {
        if (!RemoteName) return 0;
        ensureInitialized();
        return removeDirImpl(RemoteName) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

DCPEXPORT BOOL DCPCALL FsDisconnect(char* DisconnectRoot) {
    try {
        return disconnectImpl(DisconnectRoot ? DisconnectRoot : "/") ? 1 : 0;
    } catch (...) {
        return 0;
    }
}
