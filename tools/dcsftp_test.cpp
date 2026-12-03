#include "Importer.h"
#include "ListParser.h"
#include "PasswordStore.h"
#include "RemoteBackend.h"
#include "SiteConfig.h"
#include "UtfUtils.h"
#include "wfxplugin.h"

#include <sys/stat.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace dcsftp;

namespace {

int gTestsRun = 0;
int gTestsFailed = 0;

#define CHECK(cond) do { \
    ++gTestsRun; \
    if (!(cond)) { \
        std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " (" << #cond << ")\n"; \
        ++gTestsFailed; \
    } \
} while (0)

// Minimal loopback RFC 3659 FTP server for deterministic end-to-end tests of libcurl + WFX
class MiniFtpServer {
public:
    explicit MiniFtpServer(fs::path rootDir) : root_(std::move(rootDir)) {
        fs::create_directories(root_);
    }

    ~MiniFtpServer() { stop(); }

    bool start() {
        listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listenFd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0; // ephemeral port
        if (::bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) return false;
        socklen_t len = sizeof(addr);
        if (::getsockname(listenFd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) return false;
        port_ = ntohs(addr.sin_port);
        if (::listen(listenFd_, 8) < 0) return false;

        running_ = true;
        acceptThread_ = std::thread([this] { acceptLoop(); });
        return true;
    }

    void stop() {
        if (running_.exchange(false)) {
            if (listenFd_ >= 0) {
                ::shutdown(listenFd_, SHUT_RDWR);
                ::close(listenFd_);
                listenFd_ = -1;
            }
            if (acceptThread_.joinable()) acceptThread_.join();
            for (auto& t : workers_) {
                if (t.joinable()) t.join();
            }
            workers_.clear();
        }
    }

    uint16_t port() const { return port_; }

private:
    void acceptLoop() {
        while (running_) {
            sockaddr_in cli{};
            socklen_t clen = sizeof(cli);
            int fd = ::accept(listenFd_, reinterpret_cast<sockaddr*>(&cli), &clen);
            if (fd < 0) break;
            workers_.emplace_back([this, fd] { handleClient(fd); });
        }
    }

    static void sendStr(int fd, const std::string& s) {
        size_t off = 0;
        while (off < s.size()) {
            ssize_t n = ::send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
            if (n <= 0) break;
            off += static_cast<size_t>(n);
        }
    }

    static bool readLine(int fd, std::string& out) {
        out.clear();
        char c = 0;
        while (true) {
            ssize_t n = ::recv(fd, &c, 1, 0);
            if (n <= 0) return false;
            if (c == '\n') break;
            if (c != '\r') out.push_back(c);
        }
        return true;
    }

    fs::path resolveRel(const std::string& cwd, const std::string& arg) const {
        std::string combined;
        if (!arg.empty() && arg[0] == '/') combined = arg;
        else combined = (cwd == "/" ? "" : cwd) + "/" + arg;
        // Strip leading slashes and normalize safely inside root_
        while (!combined.empty() && combined.front() == '/') combined.erase(combined.begin());
        return root_ / fs::path(combined).lexically_normal();
    }

    void handleClient(int fd) {
        sendStr(fd, "220 MiniFTP Ready\r\n");
        std::string cwd = "/";
        std::string renameFrom;
        int dataListenFd = -1;
        uint64_t restOffset = 0;

        auto closeDataListen = [&] {
            if (dataListenFd >= 0) {
                ::close(dataListenFd);
                dataListenFd = -1;
            }
        };

        auto acceptData = [&]() -> int {
            if (dataListenFd < 0) return -1;
            sockaddr_in da{};
            socklen_t dl = sizeof(da);
            int dfd = ::accept(dataListenFd, reinterpret_cast<sockaddr*>(&da), &dl);
            closeDataListen();
            return dfd;
        };

        std::string line;
        while (readLine(fd, line)) {
            auto sp = line.find(' ');
            std::string cmd = utf::toLowerAscii(sp == std::string::npos ? line : line.substr(0, sp));
            std::string arg = (sp == std::string::npos) ? "" : line.substr(sp + 1);

            if (cmd == "user") {
                sendStr(fd, "331 Password required\r\n");
            } else if (cmd == "pass") {
                sendStr(fd, "230 Logged in\r\n");
            } else if (cmd == "syst") {
                sendStr(fd, "215 UNIX Type: L8\r\n");
            } else if (cmd == "feat") {
                sendStr(fd, "211-Features:\r\n MLSD\r\n SIZE\r\n REST STREAM\r\n UTF8\r\n211 End\r\n");
            } else if (cmd == "opts") {
                sendStr(fd, "200 OK\r\n");
            } else if (cmd == "pwd") {
                sendStr(fd, "257 \"" + cwd + "\" is current directory\r\n");
            } else if (cmd == "type" || cmd == "noop") {
                sendStr(fd, "200 OK\r\n");
            } else if (cmd == "cwd") {
                fs::path target = resolveRel(cwd, arg);
                if (fs::exists(target) && fs::is_directory(target)) {
                    if (!arg.empty() && arg[0] == '/') cwd = arg;
                    else cwd = utf::joinRemotePath(cwd, arg);
                    sendStr(fd, "250 Directory changed\r\n");
                } else {
                    sendStr(fd, "550 No such directory\r\n");
                }
            } else if (cmd == "epsv" || cmd == "pasv") {
                closeDataListen();
                dataListenFd = ::socket(AF_INET, SOCK_STREAM, 0);
                sockaddr_in da{};
                da.sin_family = AF_INET;
                da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                da.sin_port = 0;
                ::bind(dataListenFd, reinterpret_cast<sockaddr*>(&da), sizeof(da));
                socklen_t dl = sizeof(da);
                ::getsockname(dataListenFd, reinterpret_cast<sockaddr*>(&da), &dl);
                ::listen(dataListenFd, 2);
                uint16_t dp = ntohs(da.sin_port);
                if (cmd == "epsv") {
                    sendStr(fd, "229 Entering Extended Passive Mode (|||" + std::to_string(dp) + "|)\r\n");
                } else {
                    sendStr(fd, "227 Entering Passive Mode (127,0,0,1," +
                            std::to_string(dp >> 8) + "," + std::to_string(dp & 0xFF) + ")\r\n");
                }
            } else if (cmd == "mlsd") {
                fs::path dir = arg.empty() ? resolveRel(cwd, "") : resolveRel(cwd, arg);
                sendStr(fd, "150 Opening data connection\r\n");
                int dfd = acceptData();
                if (dfd >= 0) {
                    std::ostringstream out;
                    std::error_code ec;
                    for (const auto& entry : fs::directory_iterator(dir, ec)) {
                        std::string name = entry.path().filename().string();
                        if (entry.is_directory()) {
                            out << "type=dir;unix.mode=0755;modify=20261202100000; " << name << "\r\n";
                        } else {
                            out << "type=file;size=" << entry.file_size()
                                << ";unix.mode=0644;modify=20261202100000; " << name << "\r\n";
                        }
                    }
                    sendStr(dfd, out.str());
                    ::close(dfd);
                }
                sendStr(fd, "226 Transfer complete\r\n");
            } else if (cmd == "size") {
                fs::path f = resolveRel(cwd, arg);
                std::error_code ec;
                if (fs::exists(f, ec) && fs::is_regular_file(f, ec)) {
                    sendStr(fd, "213 " + std::to_string(fs::file_size(f, ec)) + "\r\n");
                } else {
                    sendStr(fd, "550 Not found\r\n");
                }
            } else if (cmd == "rest") {
                restOffset = std::strtoull(arg.c_str(), nullptr, 10);
                sendStr(fd, "350 Restarting at " + arg + "\r\n");
            } else if (cmd == "retr") {
                fs::path f = resolveRel(cwd, arg);
                std::ifstream in(f, std::ios::binary);
                if (!in.is_open()) {
                    sendStr(fd, "550 File not found\r\n");
                } else {
                    if (restOffset > 0) in.seekg(static_cast<std::streamoff>(restOffset));
                    restOffset = 0;
                    sendStr(fd, "150 Opening data connection\r\n");
                    int dfd = acceptData();
                    if (dfd >= 0) {
                        char buf[32768];
                        while (in.good()) {
                            in.read(buf, sizeof(buf));
                            std::streamsize n = in.gcount();
                            if (n > 0) {
                                size_t off = 0;
                                while (off < static_cast<size_t>(n)) {
                                    ssize_t w = ::send(dfd, buf + off, static_cast<size_t>(n) - off, MSG_NOSIGNAL);
                                    if (w <= 0) break;
                                    off += static_cast<size_t>(w);
                                }
                            }
                        }
                        ::close(dfd);
                    }
                    sendStr(fd, "226 Transfer complete\r\n");
                }
            } else if (cmd == "stor") {
                fs::path f = resolveRel(cwd, arg);
                std::error_code ec;
                fs::create_directories(f.parent_path(), ec);
                std::ofstream out(f, std::ios::binary | std::ios::trunc);
                if (!out.is_open()) {
                    sendStr(fd, "550 Cannot create file\r\n");
                } else {
                    sendStr(fd, "150 Opening data connection\r\n");
                    int dfd = acceptData();
                    if (dfd >= 0) {
                        char buf[32768];
                        ssize_t n = 0;
                        while ((n = ::recv(dfd, buf, sizeof(buf), 0)) > 0) {
                            out.write(buf, n);
                        }
                        ::close(dfd);
                    }
                    out.close();
                    sendStr(fd, "226 Transfer complete\r\n");
                }
            } else if (cmd == "mkd") {
                fs::path d = resolveRel(cwd, arg);
                std::error_code ec;
                if (fs::create_directories(d, ec) || fs::is_directory(d)) {
                    sendStr(fd, "257 Created\r\n");
                } else {
                    sendStr(fd, "550 Failed\r\n");
                }
            } else if (cmd == "rmd") {
                fs::path d = resolveRel(cwd, arg);
                std::error_code ec;
                if (fs::remove(d, ec)) sendStr(fd, "250 Removed\r\n");
                else sendStr(fd, "550 Failed\r\n");
            } else if (cmd == "dele") {
                fs::path f = resolveRel(cwd, arg);
                std::error_code ec;
                if (fs::remove(f, ec)) sendStr(fd, "250 Deleted\r\n");
                else sendStr(fd, "550 Not found\r\n");
            } else if (cmd == "rnfr") {
                renameFrom = arg;
                sendStr(fd, "350 Ready for RNTO\r\n");
            } else if (cmd == "rnto") {
                std::error_code ec;
                fs::rename(resolveRel(cwd, renameFrom), resolveRel(cwd, arg), ec);
                sendStr(fd, ec ? "550 Rename failed\r\n" : "250 Renamed\r\n");
            } else if (cmd == "site") {
                sendStr(fd, "200 SITE OK\r\n");
            } else if (cmd == "quit") {
                sendStr(fd, "221 Bye\r\n");
                break;
            } else {
                sendStr(fd, "502 Command not implemented\r\n");
            }
        }
        closeDataListen();
        ::close(fd);
    }

    fs::path root_;
    int listenFd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread acceptThread_;
    std::vector<std::thread> workers_;
};

void testListParsers() {
    std::cout << "[TEST] ListParser (MLSD + Unix LIST + --full-time + Windows IIS)...\n";
    const std::string mlsd =
        "type=cdir;modify=20261202100000; .\r\n"
        "type=dir;unix.mode=0755;unix.owner=root;unix.group=wheel;modify=20261202101530; My Folder\r\n"
        "type=file;size=123456;unix.mode=0640;modify=20261202112233; archive 2026.tar.zst\r\n";
    auto m = ListParser::parseMlsd(mlsd);
    CHECK(m.size() == 2);
    CHECK(m[0].name == "My Folder");
    CHECK(m[0].isDir);
    CHECK((m[0].unixMode & 0777u) == 0755);
    CHECK(m[0].owner == "root");
    CHECK(m[1].name == "archive 2026.tar.zst");
    CHECK(m[1].size == 123456);
    CHECK((m[1].unixMode & 0777u) == 0640);

    const std::string unixList =
        "total 42\n"
        "drwxr-xr-x 2 root root 4096 2026-12-02 10:20:30.000000000 +0100 etc\n"
        "drwxr-xr-x 2 root root 4096 2026-12-02 10:20:30.000000000 +0100  !1\n"
        "-rw-r--r-- 1 marcin users 987654 Dec  2 11:05 hello world.txt\n"
        "drwxr-xr-x 2 root root 4096 Jan  1  2024  spaced dir\n"
        "lrwxrwxrwx 1 root root 15 Jan 10 2025 current -> /opt/release/v2\n";
    auto u = ListParser::parseList(unixList);
    CHECK(u.size() == 5);
    CHECK(u[0].name == "etc" && u[0].isDir);
    CHECK(u[1].name == " !1" && u[1].isDir);
    CHECK(u[2].name == "hello world.txt" && u[2].size == 987654 && u[2].owner == "marcin");
    CHECK(u[3].name == " spaced dir" && u[3].isDir);
    CHECK(u[4].name == "current" && u[4].isSymlink && u[4].linkTarget == "/opt/release/v2");

    const std::string iisList =
        "12-02-26  11:15AM       <DIR>          Backups\r\n"
        "12-02-26  04:30PM                65536 report.pdf\r\n";
    auto w = ListParser::parseList(iisList);
    CHECK(w.size() == 2);
    CHECK(w[0].name == "Backups" && w[0].isDir);
    CHECK(w[1].name == "report.pdf" && w[1].size == 65536);
}

void testSshConfigParser() {
    std::cout << "[TEST] ~/.ssh/config parser & SiteConfig JSON round-trip...\n";
    fs::path tmpDir = fs::temp_directory_path() / "dcsftp_unit_test";
    fs::remove_all(tmpDir);
    fs::create_directories(tmpDir);

    fs::path sshCfg = tmpDir / "ssh_config";
    fs::path incDir = tmpDir / "config.d";
    fs::create_directories(incDir);
    {
        std::ofstream inc(incDir / "extra.conf");
        inc << "Host pve-lxc-b\n"
            << "  HostName 10.0.10.12\n";
    }
    {
        std::ofstream f(sshCfg);
        f << "# Proxmox LXCs\n"
          << "Include config.d/*.conf\n\n"
          << "Host pve-lxc-a\n"
          << "  HostName 10.0.10.11\n"
          << "  User root\n"
          << "  Port 2222\n"
          << "  IdentityFile ~/.ssh/id_ed25519\n"
          << "  ProxyJump pve-host\n\n"
          << "Host *\n"
          << "  User admin\n"
          << "  IdentityFile ~/.ssh/id_global\n"
          << "  ServerAliveInterval 30\n";
    }
    auto parsed = SiteConfig::parseSshConfigFile(sshCfg.string());
    CHECK(parsed.size() == 2);
    auto findAlias = [&](const std::string& name) -> const SiteProfile* {
        for (const auto& sp : parsed) if (sp.name == name) return &sp;
        return nullptr;
    };
    const SiteProfile* a = findAlias("pve-lxc-a");
    const SiteProfile* b = findAlias("pve-lxc-b");
    CHECK(a != nullptr && b != nullptr);
    if (a) {
        CHECK(a->folder == "_ssh_config");
        CHECK(a->host == "10.0.10.11");
        CHECK(a->username == "root");
        CHECK(a->port == 2222);
        CHECK(a->proxyJump == "pve-host");
    }
    if (b) {
        // Inherited from Include + Host * defaults!
        CHECK(b->host == "10.0.10.12");
        CHECK(b->username == "admin");
        CHECK(b->privateKeyPath.find("id_global") != std::string::npos);
    }

    fs::path jsonCfg = tmpDir / "dcsftp.json";
    SiteConfig::instance().setConfigPath(jsonCfg.string());
    SiteProfile p;
    p.name = "LXC-A";
    p.folder = "Proxmox";
    p.protocol = Protocol::Sftp;
    p.host = "10.0.10.11";
    p.port = 22;
    p.username = "root";
    SiteConfig::instance().upsertSite(p);
    CHECK(SiteConfig::instance().save());
    // Verify strict 0600 permissions on saved config file
    auto perms = fs::status(jsonCfg).permissions();
    CHECK((perms & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
    CHECK(SiteConfig::instance().load());
    auto found = SiteConfig::instance().findByVirtualPath("Proxmox/LXC-A");
    CHECK(found.has_value());
    CHECK(found->host == "10.0.10.11");

    fs::remove_all(tmpDir);
}

void testMemoryPipe() {
    std::cout << "[TEST] MemoryPipe multithreaded streaming (2 MiB payload)...\n";
    std::string payload(2 * 1024 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>((i * 31 + 17) & 0xFF);
    }
    MemoryPipe pipe(256 * 1024);
    std::string received;
    received.reserve(payload.size());

    std::thread prod([&] {
        size_t off = 0;
        while (off < payload.size()) {
            size_t chunk = std::min<size_t>(16384, payload.size() - off);
            CHECK(pipe.write(payload.data() + off, chunk));
            off += chunk;
        }
        pipe.finishProducer();
    });

    char buf[12000];
    while (true) {
        ssize_t n = pipe.read(buf, sizeof(buf));
        CHECK(n >= 0);
        if (n <= 0) break;
        received.append(buf, static_cast<size_t>(n));
    }
    pipe.closeConsumer();
    prod.join();
    CHECK(received == payload);

    // Verify clean cancel unblocks both sides immediately
    MemoryPipe cpipe(64 * 1024);
    std::atomic<bool> prodExited{false};
    std::thread blockedProd([&] {
        std::string chunk(128 * 1024, 'X');
        CHECK(!cpipe.write(chunk.data(), chunk.size()));
        prodExited.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    cpipe.cancel();
    blockedProd.join();
    CHECK(prodExited.load());
}

void testImportersAndCharset() {
    std::cout << "[TEST] Importers (DC ftp.ini, FileZilla XML, WinSCP.ini) & iconv CP1250...\n";

    // Polish charset round-trip (UTF-8 <-> WINDOWS-1250)
    const std::string polish = "zażółć gęślą jaźń ŹÓŁĆ";
    const std::string cp1250 = utf::convertCharset(polish, "UTF-8", "WINDOWS-1250");
    CHECK(!cp1250.empty() && cp1250 != polish);
    const std::string back = utf::convertCharset(cp1250, "WINDOWS-1250", "UTF-8");
    CHECK(back == polish);

    CHECK(utf::wildcardMatch("*.conf", "nginx.CONF", false));
    CHECK(!utf::wildcardMatch("*.conf", "nginx.CONF", true));
    CHECK(utf::wildcardMatch("lxc-?.*", "lxc-1.tar.zst", false));

    fs::path tmpDir = fs::temp_directory_path() / "dcsftp_import_test";
    fs::remove_all(tmpDir);
    fs::create_directories(tmpDir);

    // 1) Double Commander ftp.ini
    fs::path dcIni = tmpDir / "ftp.ini";
    {
        std::ofstream f(dcIni);
        f << "[FTP]\n"
          << "ConnectionCount=3\n"
          << "Connection1Name=LegacyFTP\n"
          << "Connection1Host=ftp.example.com:2121\n"
          << "Connection1Path=/pub\n"
          << "Connection1UserName=jan\n"
          << "Connection1PassiveMode=1\n"
          << "Connection1AutoTLS=1\n"
          << "Connection1Encoding=cp1250\n"
          << "Connection2Name=ProxmoxLXC\n"
          << "Connection2Host=10.0.10.20\n"
          << "Connection2Port=22\n"
          << "Connection2UserName=root\n"
          << "Connection2OpenSSH=1\n"
          << "Connection3Name=OpenWrtRouter\n"
          << "Connection3Host=192.168.1.1\n"
          << "Connection3UserName=root\n"
          << "Connection3OnlySCP=1\n";
    }
    auto dcSites = Importer::importDoubleCommanderFtpIni(dcIni.string());
    CHECK(dcSites.size() == 3);
    CHECK(dcSites[0].profile.name == "LegacyFTP");
    CHECK(dcSites[0].profile.host == "ftp.example.com");
    CHECK(dcSites[0].profile.port == 2121);
    CHECK(dcSites[0].profile.protocol == Protocol::FtpsExplicit);
    CHECK(dcSites[0].profile.charset == "WINDOWS-1250");
    CHECK(dcSites[1].profile.protocol == Protocol::Sftp);
    CHECK(dcSites[2].profile.protocol == Protocol::Scp);

    // 2) FileZilla sitemanager.xml
    fs::path fzXml = tmpDir / "sitemanager.xml";
    {
        std::ofstream f(fzXml);
        f << "<FileZilla3><Servers>\n"
          << "  <Folder>Proxmox\n"
          << "    <Server>\n"
          << "      <Host>10.0.0.5</Host><Port>22</Port><Protocol>1</Protocol>\n"
          << "      <User>root</User><Name>LXC-DB</Name>\n"
          << "      <RemoteDir>1 0 3 var 3 lib</RemoteDir>\n"
          << "    </Server>\n"
          << "  </Folder>\n"
          << "</Servers></FileZilla3>\n";
    }
    auto fzSites = Importer::importFileZillaXml(fzXml.string());
    CHECK(fzSites.size() == 1);
    CHECK(fzSites[0].profile.folder == "Proxmox");
    CHECK(fzSites[0].profile.name == "LXC-DB");
    CHECK(fzSites[0].profile.protocol == Protocol::Sftp);
    CHECK(fzSites[0].profile.remoteDir == "/var/lib");

    // 3) WinSCP.ini
    fs::path wIni = tmpDir / "WinSCP.ini";
    {
        std::ofstream f(wIni);
        f << "[Sessions\\Lab%2FNAS%20Box]\n"
          << "HostName=192.168.10.2\n"
          << "PortNumber=2222\n"
          << "UserName=admin\n"
          << "FSProtocol=0\n"
          << "RemoteDirectory=/mnt/tank\n";
    }
    auto wSites = Importer::importWinScpIni(wIni.string());
    CHECK(wSites.size() == 1);
    CHECK(wSites[0].profile.folder == "Lab");
    CHECK(wSites[0].profile.name == "NAS Box");
    CHECK(wSites[0].profile.port == 2222);
    CHECK(wSites[0].profile.remoteDir == "/mnt/tank");

    fs::remove_all(tmpDir);
}

std::vector<std::pair<int, std::string>> gCapturedLogs;
int DCPCALL dummyProgressW(int, WCHAR*, WCHAR*, int) { return 0; }
void DCPCALL dummyLogW(int, int msgType, WCHAR* msg) {
    if (msg) gCapturedLogs.emplace_back(msgType, utf::utf16ToUtf8(msg));
}
BOOL DCPCALL dummyRequestW(int, int, WCHAR*, WCHAR*, WCHAR*, int) { return 0; }

void testWfxPluginEndToEnd(const std::string& pluginPath) {
    std::cout << "[TEST] Loading " << pluginPath << " via dlopen & running dual-FTP cross-panel transfer...\n";

    void* dl = ::dlopen(pluginPath.c_str(), RTLD_NOW);
    if (!dl) {
        std::cerr << "dlopen failed: " << ::dlerror() << "\n";
        ++gTestsFailed;
        return;
    }

    auto sym = [&](const char* name) {
        void* p = ::dlsym(dl, name);
        CHECK(p != nullptr);
        return p;
    };

    using FnGetDefRoot  = void (DCPCALL *)(char*, int);
    using FnSetDefParam = void (DCPCALL *)(FsDefaultParamStruct*);
    using FnInitW       = int (DCPCALL *)(int, tProgressProcW, tLogProcW, tRequestProcW);
    using FnBgFlags     = int (DCPCALL *)();
    using FnFindFirstW  = HANDLE (DCPCALL *)(WCHAR*, WIN32_FIND_DATAW*);
    using FnFindNextW   = BOOL (DCPCALL *)(HANDLE, WIN32_FIND_DATAW*);
    using FnFindClose   = int (DCPCALL *)(HANDLE);
    using FnPutFileW    = int (DCPCALL *)(WCHAR*, WCHAR*, int);
    using FnGetFileW    = int (DCPCALL *)(WCHAR*, WCHAR*, int, RemoteInfoStruct*);
    using FnRenMovW     = int (DCPCALL *)(WCHAR*, WCHAR*, BOOL, BOOL, RemoteInfoStruct*);
    using FnMkDirW      = BOOL (DCPCALL *)(WCHAR*);
    using FnDeleteW     = BOOL (DCPCALL *)(WCHAR*);
    using FnRemoveDirW  = BOOL (DCPCALL *)(WCHAR*);
    using FnExecuteW    = int (DCPCALL *)(HWND, WCHAR*, WCHAR*);
    using FnDisconnectW = BOOL (DCPCALL *)(WCHAR*);
    using FnStatusInfoW = void (DCPCALL *)(WCHAR*, int, int);

    auto fnGetDefRoot  = reinterpret_cast<FnGetDefRoot>(sym("FsGetDefRootName"));
    auto fnSetDefParam = reinterpret_cast<FnSetDefParam>(sym("FsSetDefaultParams"));
    auto fnInitW       = reinterpret_cast<FnInitW>(sym("FsInitW"));
    auto fnBgFlags     = reinterpret_cast<FnBgFlags>(sym("FsGetBackgroundFlags"));
    auto fnFindFirstW  = reinterpret_cast<FnFindFirstW>(sym("FsFindFirstW"));
    auto fnFindNextW   = reinterpret_cast<FnFindNextW>(sym("FsFindNextW"));
    auto fnFindClose   = reinterpret_cast<FnFindClose>(sym("FsFindClose"));
    auto fnPutFileW    = reinterpret_cast<FnPutFileW>(sym("FsPutFileW"));
    auto fnGetFileW    = reinterpret_cast<FnGetFileW>(sym("FsGetFileW"));
    auto fnRenMovW     = reinterpret_cast<FnRenMovW>(sym("FsRenMovFileW"));
    auto fnMkDirW      = reinterpret_cast<FnMkDirW>(sym("FsMkDirW"));
    auto fnDeleteW     = reinterpret_cast<FnDeleteW>(sym("FsDeleteFileW"));
    auto fnRemoveDirW  = reinterpret_cast<FnRemoveDirW>(sym("FsRemoveDirW"));
    auto fnExecuteW    = reinterpret_cast<FnExecuteW>(sym("FsExecuteFileW"));
    auto fnDisconnectW = reinterpret_cast<FnDisconnectW>(sym("FsDisconnectW"));
    auto fnStatusInfoW = reinterpret_cast<FnStatusInfoW>(sym("FsStatusInfoW"));

    char rootName[64] = {};
    fnGetDefRoot(rootName, sizeof(rootName));
    CHECK(std::string(rootName) == "dc-sftp");
    CHECK((fnBgFlags() & (BG_DOWNLOAD | BG_UPLOAD)) == (BG_DOWNLOAD | BG_UPLOAD));

    // Set up isolated temp workspace & two live loopback FTP servers (simulating LXC A & LXC B)
    fs::path tmp = fs::temp_directory_path() / "dcsftp_e2e_test";
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    MiniFtpServer srvA(tmp / "srvA");
    MiniFtpServer srvB(tmp / "srvB");
    CHECK(srvA.start());
    CHECK(srvB.start());

    // Pre-populate dcsftp.json with two anonymous FTP sites under Proxmox/
    fs::path cfgFile = tmp / "dcsftp.json";
    {
        std::ofstream f(cfgFile);
        f << "{\n"
          << "  \"version\": 1,\n"
          << "  \"settings\": { \"showSshConfigFolder\": false, \"registerDriveBarConnections\": true, \"dirCacheTtlSec\": 5 },\n"
          << "  \"folders\": [\"Proxmox\"],\n"
          << "  \"sites\": [\n"
          << "    {\"name\": \"LXC-A\", \"folder\": \"Proxmox\", \"protocol\": \"ftp\", \"host\": \"127.0.0.1\", \"port\": " << srvA.port() << ", \"username\": \"\", \"remoteDir\": \"/\"},\n"
          << "    {\"name\": \"LXC-B\", \"folder\": \"Proxmox\", \"protocol\": \"ftp\", \"host\": \"127.0.0.1\", \"port\": " << srvB.port() << ", \"username\": \"\", \"remoteDir\": \"/\"}\n"
          << "  ]\n"
          << "}\n";
    }

    FsDefaultParamStruct dps{};
    dps.size = sizeof(dps);
    utf::copyUtf8ToAnsiBuf((tmp / "fsplugin.ini").string(), dps.DefaultIniName, WFX_MAX_PATH);
    fnSetDefParam(&dps);
    CHECK(fnInitW(1, dummyProgressW, dummyLogW, dummyRequestW) == 0);

    auto toW = [](const std::string& s) {
        auto u = utf::utf8ToUtf16(s);
        return std::vector<WCHAR>(u.begin(), u.end() + 1);
    };

    // 1) List root virtual directory -> must contain <New connection>, <Settings>, Proxmox
    {
        auto p = toW("\\");
        WIN32_FIND_DATAW fd{};
        HANDLE h = fnFindFirstW(p.data(), &fd);
        CHECK(h != WFX_INVALID_HANDLE_VALUE);
        std::vector<std::string> names;
        if (h != WFX_INVALID_HANDLE_VALUE) {
            names.push_back(utf::utf16ToUtf8(fd.cFileName));
            while (fnFindNextW(h, &fd)) {
                names.push_back(utf::utf16ToUtf8(fd.cFileName));
            }
            fnFindClose(h);
        }
        CHECK(std::find(names.begin(), names.end(), "<New connection>") != names.end());
        CHECK(std::find(names.begin(), names.end(), "<Import connections>") != names.end());
        CHECK(std::find(names.begin(), names.end(), "Proxmox") != names.end());
    }

    // 2) Create a 512 KiB local test file and upload to Proxmox/LXC-A via FsPutFileW
    fs::path localSrc = tmp / "payload.bin";
    std::string payload(512 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>((i * 73 + 9) & 0xFF);
    }
    {
        std::ofstream f(localSrc, std::ios::binary);
        f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }

    {
        auto l = toW(localSrc.string());
        auto r = toW("\\Proxmox\\LXC-A\\payload.bin");
        CHECK(fnPutFileW(l.data(), r.data(), FS_COPYFLAGS_OVERWRITE) == FS_FILE_OK);
    }

    // 3) List Proxmox/LXC-A and confirm [!dc-sftp tools] (as directory) + payload.bin with exact size
    {
        auto p = toW("\\Proxmox\\LXC-A");
        WIN32_FIND_DATAW fd{};
        HANDLE h = fnFindFirstW(p.data(), &fd);
        CHECK(h != WFX_INVALID_HANDLE_VALUE);
        bool foundFile = false;
        bool foundToolsDir = false;
        if (h != WFX_INVALID_HANDLE_VALUE) {
            do {
                std::string nm = utf::utf16ToUtf8(fd.cFileName);
                if (nm == "!dc-sftp tools") {
                    foundToolsDir = true;
                    CHECK((fd.dwFileAttributes & WFX_FA_DIRECTORY) != 0);
                } else if (nm == "payload.bin") {
                    foundFile = true;
                    uint64_t sz = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
                    CHECK(sz == payload.size());
                }
            } while (fnFindNextW(h, &fd));
            fnFindClose(h);
        }
        CHECK(foundToolsDir);
        CHECK(foundFile);

        // Entering [!dc-sftp tools] lists the quick actions cleanly
        auto tp = toW("\\Proxmox\\LXC-A\\!dc-sftp tools");
        HANDLE th = fnFindFirstW(tp.data(), &fd);
        CHECK(th != WFX_INVALID_HANDLE_VALUE);
        std::vector<std::string> toolNames;
        if (th != WFX_INVALID_HANDLE_VALUE) {
            do {
                toolNames.push_back(utf::utf16ToUtf8(fd.cFileName));
            } while (fnFindNextW(th, &fd));
            fnFindClose(th);
        }
        CHECK(std::find(toolNames.begin(), toolNames.end(), "2) Find & Search Files") != toolNames.end());
        CHECK(std::find(toolNames.begin(), toolNames.end(), "3) New File") != toolNames.end());
        CHECK(std::find(toolNames.begin(), toolNames.end(), "7) Disconnect") != toolNames.end());

        // During FS_STATUS_OP_DELETE, [!dc-sftp tools] is automatically suppressed
        fnStatusInfoW(p.data(), FS_STATUS_START, FS_STATUS_OP_DELETE);
        HANDLE dh = fnFindFirstW(p.data(), &fd);
        CHECK(dh != WFX_INVALID_HANDLE_VALUE);
        bool sawToolsDuringDelete = false;
        if (dh != WFX_INVALID_HANDLE_VALUE) {
            do {
                if (utf::utf16ToUtf8(fd.cFileName) == "!dc-sftp tools") sawToolsDuringDelete = true;
            } while (fnFindNextW(dh, &fd));
            fnFindClose(dh);
        }
        fnStatusInfoW(p.data(), FS_STATUS_END, FS_STATUS_OP_DELETE);
        CHECK(!sawToolsDuringDelete);
    }

    // 4) CROSS-PANEL RAM STREAMING: Proxmox/LXC-A/payload.bin -> Proxmox/LXC-B/transferred.bin!
    {
        auto srcP = toW("\\Proxmox\\LXC-A\\payload.bin");
        auto dstP = toW("\\Proxmox\\LXC-B\\transferred.bin");
        CHECK(fnRenMovW(srcP.data(), dstP.data(), 0 /*Copy*/, 1 /*Overwrite*/, nullptr) == FS_FILE_OK);
    }

    // 5) Download from Proxmox/LXC-B via FsGetFileW and compare byte-for-byte!
    fs::path localDst = tmp / "downloaded.bin";
    {
        auto r = toW("\\Proxmox\\LXC-B\\transferred.bin");
        auto l = toW(localDst.string());
        CHECK(fnGetFileW(r.data(), l.data(), FS_COPYFLAGS_OVERWRITE, nullptr) == FS_FILE_OK);
    }
    {
        std::ifstream f(localDst, std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        CHECK(got == payload);
    }

    // 6) Same-server rename, mkdir (idempotent on existing dirs & SiteRoot), touch via FsExecuteFileW, delete, rmdir
    {
        auto siteRoot = toW("\\Proxmox\\LXC-B");
        CHECK(fnMkDirW(siteRoot.data()) != 0);
        auto d = toW("\\Proxmox\\LXC-B\\sub");
        CHECK(fnMkDirW(d.data()) != 0);
        // Re-creating an existing directory must succeed cleanly (DC calls FsMkDirW on F5 folder merge)
        CHECK(fnMkDirW(d.data()) != 0);
        auto touchDir = toW("\\Proxmox\\LXC-B\\sub");
        auto touchVerb = toW("quote touch hello.txt");
        CHECK(fnExecuteW(nullptr, touchDir.data(), touchVerb.data()) == FS_EXEC_OK);
        CHECK(fs::exists(tmp / "srvB" / "sub" / "hello.txt"));
        auto helloDel = toW("\\Proxmox\\LXC-B\\sub\\hello.txt");
        CHECK(fnDeleteW(helloDel.data()) != 0);

        auto oldF = toW("\\Proxmox\\LXC-B\\transferred.bin");
        auto newF = toW("\\Proxmox\\LXC-B\\sub\\moved.bin");
        CHECK(fnRenMovW(oldF.data(), newF.data(), 1 /*Move*/, 1, nullptr) == FS_FILE_OK);
        CHECK(fnDeleteW(newF.data()) != 0);
        CHECK(fnRemoveDirW(d.data()) != 0);
    }

    auto disc = toW("/Proxmox/LXC-A");
    fnDisconnectW(disc.data());
    auto discAll = toW("/");
    fnDisconnectW(discAll.data());

    // Verify exact WFX MSGTYPE_CONNECT / MSGTYPE_DISCONNECT protocol strings
    bool sawConnectA = false, sawDisconnectA = false;
    for (const auto& [mt, text] : gCapturedLogs) {
        if (mt == MSGTYPE_CONNECT && text == "CONNECT /Proxmox/LXC-A") sawConnectA = true;
        if (mt == MSGTYPE_DISCONNECT && text == "DISCONNECT /Proxmox/LXC-A") sawDisconnectA = true;
    }
    CHECK(sawConnectA);
    CHECK(sawDisconnectA);

    srvA.stop();
    srvB.stop();
    fs::remove_all(tmp);
    // Do not dlclose since plugin uses -Wl,-z,nodelete
}

void testPasswordVaultPersistence() {
    std::cout << "[TEST] PasswordStore encrypted AES-256-GCM vault persistence & migration...\n";
    fs::path tmp = fs::temp_directory_path() / "dcsftp_vault_test";
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    SiteConfig::instance().setConfigPath((tmp / "dcsftp.json").string());

    SiteProfile site;
    site.folder = "External";
    site.name = "MyHosting";
    site.protocol = Protocol::Sftp;
    site.host = "sftp.example.org";
    site.port = 22;
    site.username = "marcin";
    site.savePasswordInKeyring = true;

    const std::string secret = "SuperSecret!2026#Haslo";
    PasswordStore::instance().put(site, secret, true);

    // Clear RAM cache (simulating full Double Commander restart!)
    PasswordStore::instance().clearRamCache();

    // Verify encrypted vault file exists with 0600 perms and does NOT contain plaintext secret
    fs::path vaultPath = tmp / "dcsftp.vault";
    CHECK(fs::exists(vaultPath));
    struct stat st{};
    CHECK(::stat(vaultPath.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    {
        std::ifstream vf(vaultPath, std::ios::binary);
        std::string raw((std::istreambuf_iterator<char>(vf)), std::istreambuf_iterator<char>());
        CHECK(raw.find(secret) == std::string::npos);
    }

    // Read back after restart — even if profile flag was false (e.g. saved from Password Prompt)!
    SiteProfile loadedSite = site;
    loadedSite.savePasswordInKeyring = false;
    auto got = PasswordStore::instance().get(loadedSite);
    CHECK(got.has_value());
    CHECK(*got == secret);

    // Rename site and migrate secret
    SiteProfile renamed = site;
    renamed.name = "MyHostingRenamed";
    PasswordStore::instance().migrateSecret(site, renamed, true);
    PasswordStore::instance().clearRamCache();
    CHECK(!PasswordStore::instance().get(site).has_value());
    auto gotRenamed = PasswordStore::instance().get(renamed);
    CHECK(gotRenamed.has_value());
    CHECK(*gotRenamed == secret);

    // Invalidate permanently
    PasswordStore::instance().invalidate(renamed, true);
    PasswordStore::instance().clearRamCache();
    CHECK(!PasswordStore::instance().get(renamed).has_value());

    fs::remove_all(tmp);
}

} // namespace

int main(int argc, char** argv) {
    testListParsers();
    testSshConfigParser();
    testMemoryPipe();
    testImportersAndCharset();
    testPasswordVaultPersistence();
    if (argc >= 2) {
        testWfxPluginEndToEnd(argv[1]);
    }

    std::cout << "\nSummary: " << (gTestsRun - gTestsFailed) << "/" << gTestsRun << " checks passed.\n";
    return gTestsFailed == 0 ? 0 : 1;
}
