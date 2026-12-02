#include "Importer.h"
#include "UtfUtils.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace dcsftp {

namespace {

using IniMap = std::unordered_map<std::string, std::unordered_map<std::string, std::string>>;

IniMap parseIniFile(const std::string& path) {
    IniMap sections;
    std::ifstream in(path);
    if (!in.is_open()) return sections;

    std::string currentSec;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = utf::trim(line);
        if (t.empty() || t[0] == ';' || t[0] == '#') continue;
        if (t.front() == '[' && t.back() == ']') {
            currentSec = utf::trim(t.substr(1, t.size() - 2));
            continue;
        }
        auto eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = utf::trim(t.substr(0, eq));
        std::string val = utf::trim(t.substr(eq + 1));
        sections[currentSec][key] = val;
    }
    return sections;
}

std::string getIni(const std::unordered_map<std::string, std::string>& m,
                   const std::string& key, const std::string& def = {}) {
    auto it = m.find(key);
    return it != m.end() ? it->second : def;
}

bool getIniBool(const std::unordered_map<std::string, std::string>& m,
                const std::string& key, bool def = false) {
    auto it = m.find(key);
    if (it == m.end()) return def;
    std::string lo = utf::toLowerAscii(it->second);
    return lo == "1" || lo == "true" || lo == "yes";
}

void splitHostPort(const std::string& hostPort, std::string& hostOut, uint16_t& portOut) {
    hostOut = hostPort;
    // Strip scheme if any (e.g. sftp://host:22)
    auto schemePos = hostOut.find("://");
    if (schemePos != std::string::npos) {
        hostOut = hostOut.substr(schemePos + 3);
    }
    // Strip trailing path if any
    auto slashPos = hostOut.find('/');
    if (slashPos != std::string::npos) {
        hostOut = hostOut.substr(0, slashPos);
    }
    // Handle IPv6 [::1]:22 or host:22
    if (!hostOut.empty() && hostOut.front() == '[') {
        auto rb = hostOut.find(']');
        if (rb != std::string::npos && rb + 2 <= hostOut.size() && hostOut[rb + 1] == ':') {
            int p = std::atoi(hostOut.substr(rb + 2).c_str());
            if (p > 0 && p <= 65535) portOut = static_cast<uint16_t>(p);
            hostOut = hostOut.substr(1, rb - 1);
        }
        return;
    }
    auto colon = hostOut.rfind(':');
    if (colon != std::string::npos && hostOut.find(':') == colon) {
        int p = std::atoi(hostOut.substr(colon + 1).c_str());
        if (p > 0 && p <= 65535) {
            portOut = static_cast<uint16_t>(p);
            hostOut = hostOut.substr(0, colon);
        }
    }
}

std::string urlDecode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = hexVal(s[i + 1]);
            int lo = hexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string xmlUnescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            if (s.substr(i, 5) == "&amp;")       { out.push_back('&'); i += 4; continue; }
            if (s.substr(i, 4) == "&lt;")        { out.push_back('<'); i += 3; continue; }
            if (s.substr(i, 4) == "&gt;")        { out.push_back('>'); i += 3; continue; }
            if (s.substr(i, 6) == "&quot;")      { out.push_back('"'); i += 5; continue; }
            if (s.substr(i, 6) == "&apos;")      { out.push_back('\''); i += 5; continue; }
            if (i + 3 < s.size() && s[i + 1] == '#') {
                auto semi = s.find(';', i + 2);
                if (semi != std::string_view::npos && semi - i < 10) {
                    std::string num(s.substr(i + 2, semi - (i + 2)));
                    int code = 0;
                    if (!num.empty() && (num[0] == 'x' || num[0] == 'X')) {
                        code = static_cast<int>(std::strtol(num.c_str() + 1, nullptr, 16));
                    } else {
                        code = std::atoi(num.c_str());
                    }
                    if (code > 0 && code < 128) {
                        out.push_back(static_cast<char>(code));
                        i = semi;
                        continue;
                    }
                }
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

// Decode FileZilla's encoded RemoteDir format: "1 0 3 etc 5 nginx" -> "/etc/nginx"
std::string decodeFileZillaRemoteDir(const std::string& raw) {
    if (raw.empty()) return "/";
    if (raw[0] == '/') return raw;
    std::stringstream ss(raw);
    int type = 0, prefixLen = 0;
    if (!(ss >> type >> prefixLen)) return "/";
    if (prefixLen > 0) {
        std::string skip;
        ss >> skip;
    }
    std::string result;
    int segLen = 0;
    while (ss >> segLen) {
        if (ss.peek() == ' ') ss.get();
        std::string seg(static_cast<size_t>(segLen), '\0');
        ss.read(seg.data(), segLen);
        if (ss.gcount() == segLen) {
            result += "/" + seg;
        }
    }
    return result.empty() ? "/" : result;
}

std::string extractXmlTag(std::string_view block, std::string_view tag) {
    std::string open = "<" + std::string(tag) + ">";
    std::string close = "</" + std::string(tag) + ">";
    auto s = block.find(open);
    if (s == std::string_view::npos) return {};
    s += open.size();
    auto e = block.find(close, s);
    if (e == std::string_view::npos) return {};
    return xmlUnescape(utf::trim(block.substr(s, e - s)));
}

std::string normalizeDcCharset(const std::string& enc) {
    std::string lo = utf::toLowerAscii(utf::trim(enc));
    if (lo.empty() || lo == "auto" || lo == "utf8" || lo == "utf-8") return "UTF-8";
    if (lo == "cp1250" || lo == "windows-1250" || lo == "ansi") return "WINDOWS-1250";
    if (lo == "cp1252" || lo == "windows-1252") return "WINDOWS-1252";
    if (lo == "iso88592" || lo == "iso-8859-2") return "ISO-8859-2";
    if (lo == "cp852") return "CP852";
    return enc;
}

} // namespace

std::vector<ImportedSite> Importer::importDoubleCommanderFtpIni(const std::string& path) {
    std::vector<ImportedSite> results;
    auto ini = parseIniFile(path);
    if (ini.empty()) return results;

    auto makeProfileFromFields = [&](const std::string& name,
                                     const std::string& rawHost,
                                     const std::string& portStr,
                                     const std::string& remotePath,
                                     const std::string& user,
                                     bool passive,
                                     bool autoTls,
                                     bool fullSsl,
                                     bool openSsh,
                                     bool onlyScp,
                                     const std::string& privKey,
                                     const std::string& encoding,
                                     bool keepAlive,
                                     const std::string& initCmds) {
        if (name.empty() || rawHost.empty()) return;
        SiteProfile p;
        p.name = name;
        if (onlyScp)       p.protocol = Protocol::Scp;
        else if (openSsh)  p.protocol = Protocol::Sftp;
        else if (fullSsl)  p.protocol = Protocol::FtpsImplicit;
        else if (autoTls)  p.protocol = Protocol::FtpsExplicit;
        else               p.protocol = Protocol::Ftp;

        p.port = defaultPortForProtocol(p.protocol);
        splitHostPort(rawHost, p.host, p.port);
        if (!portStr.empty()) {
            int parsedPort = std::atoi(portStr.c_str());
            if (parsedPort > 0 && parsedPort <= 65535) p.port = static_cast<uint16_t>(parsedPort);
        }
        p.username = user;
        p.remoteDir = remotePath.empty() ? "/" : remotePath;
        if (p.remoteDir[0] != '/') p.remoteDir.insert(p.remoteDir.begin(), '/');
        p.ftpPassive = passive;
        p.privateKeyPath = privKey;
        p.charset = normalizeDcCharset(encoding);
        p.keepAliveSec = keepAlive ? 30 : 0;
        p.initCommands = initCmds;
        p.id = p.fullVirtualPath();
        results.push_back({std::move(p), "Double Commander ftp.ini"});
    };

    // Format 1: [FTP] with ConnectionCount=N and Connection1Name / Connection1Host / ...
    if (auto ftpIt = ini.find("FTP"); ftpIt != ini.end()) {
        const auto& m = ftpIt->second;
        int count = std::atoi(getIni(m, "ConnectionCount", "0").c_str());
        for (int i = 1; i <= count; ++i) {
            std::string pfx = "Connection" + std::to_string(i);
            // Check both [FTP] Connection1Name=... and [Connection1] Name=...
            if (m.count(pfx + "Name") || m.count(pfx + "Host")) {
                makeProfileFromFields(
                    getIni(m, pfx + "Name"),
                    getIni(m, pfx + "Host"),
                    getIni(m, pfx + "Port"),
                    getIni(m, pfx + "Path", "/"),
                    getIni(m, pfx + "UserName"),
                    getIniBool(m, pfx + "PassiveMode", true),
                    getIniBool(m, pfx + "AutoTLS", false),
                    getIniBool(m, pfx + "FullSSL", false),
                    getIniBool(m, pfx + "OpenSSH", false),
                    getIniBool(m, pfx + "OnlySCP", false),
                    getIni(m, pfx + "PrivateKey"),
                    getIni(m, pfx + "Encoding", "UTF-8"),
                    getIniBool(m, pfx + "KeepAliveTransfer", true),
                    getIni(m, pfx + "InitCommands"));
            } else if (auto secIt = ini.find(pfx); secIt != ini.end()) {
                const auto& sm = secIt->second;
                makeProfileFromFields(
                    getIni(sm, "Name"),
                    getIni(sm, "Host"),
                    getIni(sm, "Port"),
                    getIni(sm, "Path", "/"),
                    getIni(sm, "UserName"),
                    getIniBool(sm, "PassiveMode", true),
                    getIniBool(sm, "AutoTLS", false),
                    getIniBool(sm, "FullSSL", false),
                    getIniBool(sm, "OpenSSH", false),
                    getIniBool(sm, "OnlySCP", false),
                    getIni(sm, "PrivateKey"),
                    getIni(sm, "Encoding", "UTF-8"),
                    getIniBool(sm, "KeepAliveTransfer", true),
                    getIni(sm, "InitCommands"));
            }
        }
    }

    // Format 2: standalone [ConnectionN] or Total Commander wcx_ftp.ini sections
    if (results.empty()) {
        for (const auto& [secName, sm] : ini) {
            if (secName == "FTP" || secName == "General" || secName == "Default" || secName == "Proxy") continue;
            std::string host = getIni(sm, "Host");
            if (host.empty()) host = getIni(sm, "host");
            if (host.empty()) continue;

            std::string name = getIni(sm, "Name", secName);
            std::string user = getIni(sm, "UserName");
            if (user.empty()) user = getIni(sm, "username");
            std::string dir = getIni(sm, "Path");
            if (dir.empty()) dir = getIni(sm, "directory", "/");

            makeProfileFromFields(
                name,
                host,
                getIni(sm, "Port"),
                dir,
                user,
                getIniBool(sm, "PassiveMode", getIniBool(sm, "pasvmode", true)),
                getIniBool(sm, "AutoTLS", getIniBool(sm, "ftps", false)),
                getIniBool(sm, "FullSSL", false),
                getIniBool(sm, "OpenSSH", false),
                getIniBool(sm, "OnlySCP", false),
                getIni(sm, "PrivateKey"),
                getIni(sm, "Encoding", "UTF-8"),
                getIniBool(sm, "KeepAliveTransfer", true),
                getIni(sm, "InitCommands"));
        }
    }

    return results;
}

std::vector<ImportedSite> Importer::importFileZillaXml(const std::string& path) {
    std::vector<ImportedSite> results;
    std::ifstream in(path);
    if (!in.is_open()) return results;
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string xml = ss.str();

    std::vector<std::string> folderStack;
    size_t pos = 0;

    auto currentFolderPath = [&]() -> std::string {
        std::string f;
        for (size_t i = 0; i < folderStack.size(); ++i) {
            if (i > 0) f += "/";
            f += folderStack[i];
        }
        return f;
    };

    while (pos < xml.size()) {
        auto lt = xml.find('<', pos);
        if (lt == std::string::npos) break;
        auto gt = xml.find('>', lt + 1);
        if (gt == std::string::npos) break;

        std::string tag = xml.substr(lt + 1, gt - lt - 1);
        pos = gt + 1;

        if (tag.rfind("Folder", 0) == 0 && (tag.size() == 6 || tag[6] == ' ')) {
            // Folder name is text immediately before first child '<'
            auto nextLt = xml.find('<', pos);
            std::string fname = (nextLt != std::string::npos)
                ? xmlUnescape(utf::trim(xml.substr(pos, nextLt - pos)))
                : "";
            folderStack.push_back(fname);
        } else if (tag == "/Folder") {
            if (!folderStack.empty()) folderStack.pop_back();
        } else if (tag == "Server") {
            auto endSrv = xml.find("</Server>", pos);
            if (endSrv == std::string::npos) break;
            std::string_view blk(xml.data() + pos, endSrv - pos);
            pos = endSrv + 9;

            SiteProfile p;
            p.name = extractXmlTag(blk, "Name");
            p.host = extractXmlTag(blk, "Host");
            if (p.host.empty()) continue;
            if (p.name.empty()) p.name = p.host;
            p.folder = currentFolderPath();

            int proto = std::atoi(extractXmlTag(blk, "Protocol").c_str());
            switch (proto) {
                case 1:  p.protocol = Protocol::Sftp; break;
                case 3:  p.protocol = Protocol::FtpsImplicit; break;
                case 4:  p.protocol = Protocol::FtpsExplicit; break;
                default: p.protocol = Protocol::Ftp; break;
            }
            int port = std::atoi(extractXmlTag(blk, "Port").c_str());
            p.port = (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : defaultPortForProtocol(p.protocol);
            p.username = extractXmlTag(blk, "User");
            p.privateKeyPath = extractXmlTag(blk, "Keyfile");
            p.remoteDir = decodeFileZillaRemoteDir(extractXmlTag(blk, "RemoteDir"));

            std::string pasv = extractXmlTag(blk, "PasvMode");
            p.ftpPassive = (pasv != "MODE_ACTIVE");

            std::string encType = extractXmlTag(blk, "EncodingType");
            if (encType == "Custom") {
                p.charset = normalizeDcCharset(extractXmlTag(blk, "CustomEncoding"));
            }
            p.id = p.fullVirtualPath();
            results.push_back({std::move(p), "FileZilla sitemanager.xml"});
        }
    }
    return results;
}

std::vector<ImportedSite> Importer::importWinScpIni(const std::string& path) {
    std::vector<ImportedSite> results;
    auto ini = parseIniFile(path);

    for (const auto& [sec, m] : ini) {
        if (sec.rfind("Sessions\\", 0) != 0) continue;
        std::string rawPath = urlDecode(sec.substr(9));
        if (rawPath == "Default Settings") continue;

        std::string host = getIni(m, "HostName");
        if (host.empty()) continue;

        SiteProfile p;
        auto slash = rawPath.rfind('/');
        if (slash != std::string::npos) {
            p.folder = rawPath.substr(0, slash);
            p.name   = rawPath.substr(slash + 1);
        } else {
            p.name = rawPath;
        }
        p.host = host;

        int fsProto = std::atoi(getIni(m, "FSProtocol", "0").c_str());
        int ftps    = std::atoi(getIni(m, "Ftps", "0").c_str());
        if (fsProto == 1)      p.protocol = Protocol::Scp;
        else if (fsProto == 5) {
            if (ftps == 1)      p.protocol = Protocol::FtpsImplicit;
            else if (ftps >= 2) p.protocol = Protocol::FtpsExplicit;
            else                p.protocol = Protocol::Ftp;
        } else {
            p.protocol = Protocol::Sftp;
        }

        int port = std::atoi(getIni(m, "PortNumber", "0").c_str());
        p.port = (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : defaultPortForProtocol(p.protocol);
        p.username = urlDecode(getIni(m, "UserName"));
        p.remoteDir = urlDecode(getIni(m, "RemoteDirectory", "/"));
        if (p.remoteDir.empty()) p.remoteDir = "/";
        p.privateKeyPath = urlDecode(getIni(m, "PublicKeyFile"));
        p.ftpPassive = getIniBool(m, "FtpPasvMode", true);
        p.id = p.fullVirtualPath();
        results.push_back({std::move(p), "WinSCP.ini"});
    }
    return results;
}

std::string Importer::detectDoubleCommanderFtpIni() {
    namespace fs = std::filesystem;
    std::vector<fs::path> candidates;
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && xdg[0] != '\0') {
        candidates.push_back(fs::path(xdg) / "doublecmd" / "ftp.ini");
    }
    if (const char* home = std::getenv("HOME")) {
        candidates.push_back(fs::path(home) / ".config" / "doublecmd" / "ftp.ini");
    }
    // Also check sibling of our own dcsftp.json config
    fs::path cfgDir = fs::path(SiteConfig::instance().configPath()).parent_path();
    if (!cfgDir.empty()) {
        candidates.push_back(cfgDir / "ftp.ini");
    }
    std::error_code ec;
    for (const auto& c : candidates) {
        if (fs::exists(c, ec) && fs::is_regular_file(c, ec)) {
            return c.string();
        }
    }
    return {};
}

std::string Importer::detectFileZillaXml() {
    namespace fs = std::filesystem;
    std::vector<fs::path> candidates;
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && xdg[0] != '\0') {
        candidates.push_back(fs::path(xdg) / "filezilla" / "sitemanager.xml");
    }
    if (const char* home = std::getenv("HOME")) {
        candidates.push_back(fs::path(home) / ".config" / "filezilla" / "sitemanager.xml");
        candidates.push_back(fs::path(home) / ".filezilla" / "sitemanager.xml");
    }
    std::error_code ec;
    for (const auto& c : candidates) {
        if (fs::exists(c, ec) && fs::is_regular_file(c, ec)) {
            return c.string();
        }
    }
    return {};
}

} // namespace dcsftp
