#include "SiteConfig.h"
#include "UtfUtils.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <glob.h>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace dcsftp {

namespace {

std::string defaultConfigFilePath() {
    const char* xdg = std::getenv("XDG_CONFIG_HOME");
    std::filesystem::path base;
    if (xdg && xdg[0] != '\0') {
        base = std::filesystem::path(xdg) / "doublecmd";
    } else if (const char* home = std::getenv("HOME")) {
        base = std::filesystem::path(home) / ".config" / "doublecmd";
    } else {
        base = "/tmp";
    }
    return (base / "dcsftp.json").string();
}

std::string expandTilde(const std::string& p) {
    if (p.empty() || p[0] != '~') return p;
    const char* home = std::getenv("HOME");
    if (!home) return p;
    if (p.size() == 1 || p[1] == '/') {
        return std::string(home) + p.substr(1);
    }
    return p;
}

std::string jsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

// Minimal, strict-enough recursive JSON parser for our config file (zero external deps)
struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<JsonValue> arr;
    std::vector<std::pair<std::string, JsonValue>> obj;

    const JsonValue* get(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& [k, v] : obj) {
            if (k == key) return &v;
        }
        return nullptr;
    }

    std::string getString(std::string_view key, const std::string& def = {}) const {
        const auto* v = get(key);
        return (v && v->type == Type::String) ? v->str : def;
    }
    int getInt(std::string_view key, int def = 0) const {
        const auto* v = get(key);
        return (v && v->type == Type::Number) ? static_cast<int>(v->num) : def;
    }
    bool getBool(std::string_view key, bool def = false) const {
        const auto* v = get(key);
        return (v && v->type == Type::Bool) ? v->b : def;
    }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view s) : s_(s) {}

    bool parse(JsonValue& out) {
        skipWs();
        if (!parseValue(out)) return false;
        skipWs();
        return pos_ == s_.size();
    }

private:
    void skipWs() {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) ++pos_;
    }

    bool parseValue(JsonValue& out) {
        skipWs();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '{') return parseObject(out);
        if (c == '[') return parseArray(out);
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return parseString(out.str);
        }
        if (c == 't' && s_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out.type = JsonValue::Type::Bool;
            out.b = true;
            return true;
        }
        if (c == 'f' && s_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out.type = JsonValue::Type::Bool;
            out.b = false;
            return true;
        }
        if (c == 'n' && s_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out.type = JsonValue::Type::Null;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parseNumber(out);
        }
        return false;
    }

    bool parseString(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char e = s_[pos_++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u':
                        if (pos_ + 4 > s_.size()) return false;
                        {
                            unsigned int cp = 0;
                            for (int i = 0; i < 4; ++i) {
                                char h = s_[pos_++];
                                cp <<= 4;
                                if (h >= '0' && h <= '9') cp |= (h - '0');
                                else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                                else return false;
                            }
                            if (cp < 0x80) out.push_back(static_cast<char>(cp));
                            else if (cp < 0x800) {
                                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            } else {
                                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            }
                        }
                        break;
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parseNumber(JsonValue& out) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[pos_])) ||
                                    s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E' ||
                                    s_[pos_] == '+' || s_[pos_] == '-')) {
            ++pos_;
        }
        std::string tmp(s_.substr(start, pos_ - start));
        char* end = nullptr;
        out.num = std::strtod(tmp.c_str(), &end);
        out.type = JsonValue::Type::Number;
        return end && *end == '\0';
    }

    bool parseArray(JsonValue& out) {
        ++pos_; // '['
        out.type = JsonValue::Type::Array;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            JsonValue elem;
            if (!parseValue(elem)) return false;
            out.arr.push_back(std::move(elem));
            skipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
        return false;
    }

    bool parseObject(JsonValue& out) {
        ++pos_; // '{'
        out.type = JsonValue::Type::Object;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            skipWs();
            std::string key;
            if (!parseString(key)) return false;
            skipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!parseValue(val)) return false;
            out.obj.emplace_back(std::move(key), std::move(val));
            skipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
        return false;
    }

    std::string_view s_;
    size_t pos_ = 0;
};

std::string normalizeFolder(std::string f) {
    std::replace(f.begin(), f.end(), '\\', '/');
    while (!f.empty() && f.front() == '/') f.erase(f.begin());
    while (!f.empty() && f.back() == '/') f.pop_back();
    return f;
}

bool isExecutableInPath(const std::string& bin) {
    if (bin.empty()) return false;
    if (bin.find('/') != std::string::npos) {
        return ::access(bin.c_str(), X_OK) == 0;
    }
    const char* pathEnv = std::getenv("PATH");
    if (!pathEnv) return false;
    std::stringstream ss(pathEnv);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) continue;
        std::string full = dir + "/" + bin;
        if (::access(full.c_str(), X_OK) == 0) return true;
    }
    return false;
}

} // namespace

SiteConfig& SiteConfig::instance() {
    static SiteConfig inst;
    return inst;
}

void SiteConfig::setConfigPath(const std::string& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    configPath_ = path;
}

std::string SiteConfig::configPath() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return configPath_.empty() ? defaultConfigFilePath() : configPath_;
}

bool SiteConfig::load() {
    std::string path;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (configPath_.empty()) configPath_ = defaultConfigFilePath();
        path = configPath_;
    }

    std::ifstream in(path);
    if (!in.is_open()) {
        return false;
    }
    std::stringstream buf;
    buf << in.rdbuf();
    std::string content = buf.str();

    JsonValue root;
    JsonParser parser(content);
    if (!parser.parse(root) || root.type != JsonValue::Type::Object) {
        return false;
    }

    std::vector<SiteProfile> loadedSites;
    std::vector<std::string> loadedFolders;
    GlobalSettings loadedSettings;

    if (const auto* s = root.get("settings"); s && s->type == JsonValue::Type::Object) {
        loadedSettings.terminalCommand       = s->getString("terminalCommand", "");
        loadedSettings.dirCacheTtlSec        = s->getInt("dirCacheTtlSec", 20);
        loadedSettings.passwordCacheTtlSec   = s->getInt("passwordCacheTtlSec", 1800);
        loadedSettings.showSshConfigFolder   = s->getBool("showSshConfigFolder", true);
        loadedSettings.showRemoteToolsEntry  = s->getBool("showRemoteToolsEntry", true);
        loadedSettings.registerDriveBarConnections = s->getBool("registerDriveBarConnections", true);
        loadedSettings.autoAcceptNewHostKeys = s->getBool("autoAcceptNewHostKeys", false);
        loadedSettings.sftpPipelineRequests  = std::clamp(s->getInt("sftpPipelineRequests", 16), 1, 64);
        loadedSettings.sftpChunkSizeKb       = std::clamp(s->getInt("sftpChunkSizeKb", 128), 16, 512);
    }

    if (const auto* f = root.get("folders"); f && f->type == JsonValue::Type::Array) {
        for (const auto& item : f->arr) {
            if (item.type == JsonValue::Type::String) {
                std::string nf = normalizeFolder(item.str);
                if (!nf.empty()) loadedFolders.push_back(std::move(nf));
            }
        }
    }

    if (const auto* arr = root.get("sites"); arr && arr->type == JsonValue::Type::Array) {
        for (const auto& item : arr->arr) {
            if (item.type != JsonValue::Type::Object) continue;
            SiteProfile p;
            p.name               = item.getString("name");
            p.folder             = normalizeFolder(item.getString("folder"));
            p.protocol           = protocolFromString(item.getString("protocol", "sftp"));
            p.host               = item.getString("host");
            p.port               = static_cast<uint16_t>(item.getInt("port", defaultPortForProtocol(p.protocol)));
            p.username           = item.getString("username");
            p.remoteDir          = item.getString("remoteDir", "/");
            if (p.remoteDir.empty()) p.remoteDir = "/";
            p.privateKeyPath     = item.getString("privateKeyPath");
            p.proxyJump          = item.getString("proxyJump");
            p.sshConfigAlias     = item.getString("sshConfigAlias");
            p.ftpPassive         = item.getBool("ftpPassive", true);
            p.verifyTlsCert      = item.getBool("verifyTlsCert", false);
            p.useMlsd            = item.getBool("useMlsd", true);
            p.charset            = item.getString("charset", "UTF-8");
            p.proxyUrl           = item.getString("proxyUrl");
            p.initCommands       = item.getString("initCommands");
            p.useSshAgent        = item.getBool("useSshAgent", true);
            p.savePasswordInKeyring = item.getBool("savePasswordInKeyring", true);
            p.connectTimeoutSec  = std::clamp(item.getInt("connectTimeoutSec", 15), 3, 120);
            p.keepAliveSec       = std::clamp(item.getInt("keepAliveSec", 30), 0, 300);
            p.speedLimitKbps     = std::max(0, item.getInt("speedLimitKbps", 0));
            p.id                 = p.fullVirtualPath();
            if (!p.name.empty() && (!p.host.empty() || !p.sshConfigAlias.empty())) {
                loadedSites.push_back(std::move(p));
            }
        }
    }

    std::lock_guard<std::mutex> lk(mutex_);
    sites_    = std::move(loadedSites);
    folders_  = std::move(loadedFolders);
    settings_ = loadedSettings;
    return true;
}

bool SiteConfig::save() const {
    std::string path;
    std::vector<SiteProfile> sitesCopy;
    std::vector<std::string> foldersCopy;
    GlobalSettings settingsCopy;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        path = configPath_.empty() ? defaultConfigFilePath() : configPath_;
        sitesCopy = sites_;
        foldersCopy = folders_;
        settingsCopy = settings_;
    }

    std::error_code ec;
    std::filesystem::path p(path);
    std::filesystem::create_directories(p.parent_path(), ec);

    const std::string tmpPath = path + ".tmp";
    std::ostringstream out;

    out << "{\n";
    out << "  \"version\": 1,\n";
    out << "  \"settings\": {\n";
    out << "    \"terminalCommand\": \"" << jsonEscape(settingsCopy.terminalCommand) << "\",\n";
    out << "    \"dirCacheTtlSec\": " << settingsCopy.dirCacheTtlSec << ",\n";
    out << "    \"passwordCacheTtlSec\": " << settingsCopy.passwordCacheTtlSec << ",\n";
    out << "    \"showSshConfigFolder\": " << (settingsCopy.showSshConfigFolder ? "true" : "false") << ",\n";
    out << "    \"showRemoteToolsEntry\": " << (settingsCopy.showRemoteToolsEntry ? "true" : "false") << ",\n";
    out << "    \"registerDriveBarConnections\": " << (settingsCopy.registerDriveBarConnections ? "true" : "false") << ",\n";
    out << "    \"autoAcceptNewHostKeys\": " << (settingsCopy.autoAcceptNewHostKeys ? "true" : "false") << ",\n";
    out << "    \"sftpPipelineRequests\": " << settingsCopy.sftpPipelineRequests << ",\n";
    out << "    \"sftpChunkSizeKb\": " << settingsCopy.sftpChunkSizeKb << "\n";
    out << "  },\n";

    out << "  \"folders\": [";
    for (size_t i = 0; i < foldersCopy.size(); ++i) {
        if (i > 0) out << ", ";
        out << "\"" << jsonEscape(foldersCopy[i]) << "\"";
    }
    out << "],\n";

    out << "  \"sites\": [\n";
    for (size_t i = 0; i < sitesCopy.size(); ++i) {
        const auto& s = sitesCopy[i];
        out << "    {\n";
        out << "      \"name\": \"" << jsonEscape(s.name) << "\",\n";
        out << "      \"folder\": \"" << jsonEscape(s.folder) << "\",\n";
        out << "      \"protocol\": \"" << protocolToString(s.protocol) << "\",\n";
        out << "      \"host\": \"" << jsonEscape(s.host) << "\",\n";
        out << "      \"port\": " << s.effectivePort() << ",\n";
        out << "      \"username\": \"" << jsonEscape(s.username) << "\",\n";
        out << "      \"remoteDir\": \"" << jsonEscape(s.remoteDir) << "\",\n";
        out << "      \"privateKeyPath\": \"" << jsonEscape(s.privateKeyPath) << "\",\n";
        out << "      \"proxyJump\": \"" << jsonEscape(s.proxyJump) << "\",\n";
        out << "      \"sshConfigAlias\": \"" << jsonEscape(s.sshConfigAlias) << "\",\n";
        out << "      \"ftpPassive\": " << (s.ftpPassive ? "true" : "false") << ",\n";
        out << "      \"verifyTlsCert\": " << (s.verifyTlsCert ? "true" : "false") << ",\n";
        out << "      \"useMlsd\": " << (s.useMlsd ? "true" : "false") << ",\n";
        out << "      \"charset\": \"" << jsonEscape(s.charset) << "\",\n";
        out << "      \"proxyUrl\": \"" << jsonEscape(s.proxyUrl) << "\",\n";
        out << "      \"initCommands\": \"" << jsonEscape(s.initCommands) << "\",\n";
        out << "      \"useSshAgent\": " << (s.useSshAgent ? "true" : "false") << ",\n";
        out << "      \"savePasswordInKeyring\": " << (s.savePasswordInKeyring ? "true" : "false") << ",\n";
        out << "      \"connectTimeoutSec\": " << s.connectTimeoutSec << ",\n";
        out << "      \"keepAliveSec\": " << s.keepAliveSec << ",\n";
        out << "      \"speedLimitKbps\": " << s.speedLimitKbps << "\n";
        out << "    }" << (i + 1 < sitesCopy.size() ? "," : "") << "\n";
    }
    out << "  ]\n";
    out << "}\n";

    // Create temp file atomically with strict 0600 permissions from creation
    const std::string data = out.str();
    int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    while (written < data.size()) {
        ssize_t n = ::write(fd, data.data() + written, data.size() - written);
        if (n <= 0) {
            ::close(fd);
            ::unlink(tmpPath.c_str());
            return false;
        }
        written += static_cast<size_t>(n);
    }
    ::fchmod(fd, 0600);
    ::close(fd);

    std::filesystem::rename(tmpPath, path, ec);
    return !ec;
}

std::vector<SiteProfile> SiteConfig::parseSshConfigFile(const std::string& path) {
    struct Block {
        std::vector<std::string> aliases;
        bool isWildcardAll = false;
        std::string hostName;
        std::string user;
        uint16_t port = 0;
        std::string identityFile;
        std::string proxyJump;
    };

    std::vector<Block> blocks;

    std::function<void(const std::string&, int)> parseOneFile = [&](const std::string& filePath, int depth) {
        if (depth > 4) return;
        std::ifstream in(filePath);
        if (!in.is_open()) return;

        const std::filesystem::path baseDir = std::filesystem::path(filePath).parent_path();
        std::optional<size_t> currentIdx;
        std::string line;
        while (std::getline(in, line)) {
            auto hash = line.find('#');
            if (hash != std::string::npos) line = line.substr(0, hash);
            line = utf::trim(line);
            if (line.empty()) continue;

            size_t sep = 0;
            while (sep < line.size() && !std::isspace(static_cast<unsigned char>(line[sep])) && line[sep] != '=') {
                ++sep;
            }
            std::string key = utf::toLowerAscii(line.substr(0, sep));
            while (sep < line.size() && (std::isspace(static_cast<unsigned char>(line[sep])) || line[sep] == '=')) {
                ++sep;
            }
            std::string val = utf::trim(line.substr(sep));
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
                val = val.substr(1, val.size() - 2);
            }

            if (key == "include") {
                std::stringstream ss(val);
                std::string pat;
                while (ss >> pat) {
                    pat = expandTilde(pat);
                    if (!pat.empty() && pat[0] != '/') {
                        pat = (baseDir / pat).string();
                    }
                    glob_t g{};
                    if (::glob(pat.c_str(), GLOB_TILDE, nullptr, &g) == 0) {
                        for (size_t i = 0; i < g.gl_pathc; ++i) {
                            parseOneFile(g.gl_pathv[i], depth + 1);
                        }
                        ::globfree(&g);
                    }
                }
            } else if (key == "host") {
                blocks.emplace_back();
                currentIdx = blocks.size() - 1;
                auto& current = blocks[*currentIdx];
                std::stringstream ss(val);
                std::string tok;
                while (ss >> tok) {
                    if (tok == "*") {
                        current.isWildcardAll = true;
                        continue;
                    }
                    if (tok.find('*') != std::string::npos ||
                        tok.find('?') != std::string::npos ||
                        tok.find('!') != std::string::npos) {
                        continue;
                    }
                    current.aliases.push_back(tok);
                }
            } else if (key == "match") {
                currentIdx.reset();
            } else if (currentIdx) {
                auto& current = blocks[*currentIdx];
                if (key == "hostname" && current.hostName.empty()) {
                    current.hostName = val;
                } else if (key == "user" && current.user.empty()) {
                    current.user = val;
                } else if (key == "port" && current.port == 0) {
                    int p = std::atoi(val.c_str());
                    if (p > 0 && p <= 65535) current.port = static_cast<uint16_t>(p);
                } else if (key == "identityfile" && current.identityFile.empty()) {
                    current.identityFile = expandTilde(val);
                } else if (key == "proxyjump" && current.proxyJump.empty()) {
                    current.proxyJump = val;
                }
            }
        }
    };

    parseOneFile(path, 0);

    // Collect global fallback defaults from `Host *` blocks
    Block defaults;
    for (const auto& b : blocks) {
        if (!b.isWildcardAll) continue;
        if (defaults.user.empty() && !b.user.empty()) defaults.user = b.user;
        if (defaults.port == 0 && b.port != 0) defaults.port = b.port;
        if (defaults.identityFile.empty() && !b.identityFile.empty()) defaults.identityFile = b.identityFile;
        if (defaults.proxyJump.empty() && !b.proxyJump.empty()) defaults.proxyJump = b.proxyJump;
    }

    std::vector<SiteProfile> result;
    for (const auto& b : blocks) {
        for (const auto& alias : b.aliases) {
            SiteProfile p;
            p.folder = "_ssh_config";
            p.name = alias;
            p.id = p.fullVirtualPath();
            p.protocol = Protocol::Sftp;
            p.host = b.hostName.empty() ? alias : b.hostName;
            p.port = b.port ? b.port : (defaults.port ? defaults.port : 22);
            p.username = !b.user.empty() ? b.user : defaults.user;
            p.privateKeyPath = !b.identityFile.empty() ? b.identityFile : defaults.identityFile;
            p.proxyJump = !b.proxyJump.empty() ? b.proxyJump : defaults.proxyJump;
            p.sshConfigAlias = alias;
            p.useSshAgent = true;
            p.fromSshConfig = true;
            p.remoteDir = "/";
            result.push_back(std::move(p));
        }
    }
    return result;
}

void SiteConfig::reloadSshConfigLocked() const {
    if (!settings_.showSshConfigFolder) {
        cachedSshSites_.clear();
        return;
    }
    const char* home = std::getenv("HOME");
    if (!home) return;
    const std::string sshCfg = std::string(home) + "/.ssh/config";
    struct stat st{};
    if (::stat(sshCfg.c_str(), &st) != 0) {
        cachedSshSites_.clear();
        sshConfigMtime_ = 0;
        return;
    }
    if (st.st_mtime != sshConfigMtime_) {
        cachedSshSites_ = parseSshConfigFile(sshCfg);
        sshConfigMtime_ = st.st_mtime;
    }
}

std::vector<SiteProfile> SiteConfig::savedSites() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return sites_;
}

std::vector<SiteProfile> SiteConfig::sshConfigSites() const {
    std::lock_guard<std::mutex> lk(mutex_);
    reloadSshConfigLocked();
    return cachedSshSites_;
}

std::vector<SiteProfile> SiteConfig::allSites() const {
    std::lock_guard<std::mutex> lk(mutex_);
    reloadSshConfigLocked();
    std::vector<SiteProfile> out = sites_;
    out.insert(out.end(), cachedSshSites_.begin(), cachedSshSites_.end());
    return out;
}

std::optional<SiteProfile> SiteConfig::findByVirtualPath(const std::string& vpath) const {
    std::string norm = normalizeFolder(vpath);
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& s : sites_) {
        if (s.fullVirtualPath() == norm) return s;
    }
    reloadSshConfigLocked();
    for (const auto& s : cachedSshSites_) {
        if (s.fullVirtualPath() == norm) return s;
    }
    return std::nullopt;
}

void SiteConfig::upsertSite(const SiteProfile& profile) {
    SiteProfile copy = profile;
    copy.folder = normalizeFolder(copy.folder);
    copy.fromSshConfig = false;
    copy.id = copy.fullVirtualPath();

    std::lock_guard<std::mutex> lk(mutex_);
    if (!copy.folder.empty()) {
        if (std::find(folders_.begin(), folders_.end(), copy.folder) == folders_.end()) {
            folders_.push_back(copy.folder);
        }
    }
    for (auto& s : sites_) {
        if (s.fullVirtualPath() == copy.fullVirtualPath()) {
            s = copy;
            return;
        }
    }
    sites_.push_back(std::move(copy));
}

bool SiteConfig::removeSite(const std::string& fullVirtualPath) {
    std::string norm = normalizeFolder(fullVirtualPath);
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = std::remove_if(sites_.begin(), sites_.end(), [&](const SiteProfile& s) {
        return s.fullVirtualPath() == norm;
    });
    if (it == sites_.end()) return false;
    sites_.erase(it, sites_.end());
    return true;
}

bool SiteConfig::renameSite(const std::string& oldFullPath, const std::string& newFullPath) {
    std::string oldNorm = normalizeFolder(oldFullPath);
    std::string newNorm = normalizeFolder(newFullPath);
    if (oldNorm.empty() || newNorm.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    for (auto& s : sites_) {
        if (s.fullVirtualPath() == oldNorm) {
            auto slash = newNorm.find_last_of('/');
            if (slash == std::string::npos) {
                s.folder.clear();
                s.name = newNorm;
            } else {
                s.folder = newNorm.substr(0, slash);
                s.name = newNorm.substr(slash + 1);
                if (std::find(folders_.begin(), folders_.end(), s.folder) == folders_.end()) {
                    folders_.push_back(s.folder);
                }
            }
            s.id = s.fullVirtualPath();
            return true;
        }
    }
    return false;
}

std::vector<std::string> SiteConfig::folders() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return folders_;
}

void SiteConfig::addFolder(const std::string& folderPath) {
    std::string nf = normalizeFolder(folderPath);
    if (nf.empty() || nf == "_ssh_config") return;
    std::lock_guard<std::mutex> lk(mutex_);
    if (std::find(folders_.begin(), folders_.end(), nf) == folders_.end()) {
        folders_.push_back(std::move(nf));
    }
}

bool SiteConfig::removeFolder(const std::string& folderPath) {
    std::string nf = normalizeFolder(folderPath);
    std::lock_guard<std::mutex> lk(mutex_);
    // Only remove empty folder
    for (const auto& s : sites_) {
        if (s.folder == nf || s.folder.rfind(nf + "/", 0) == 0) {
            return false;
        }
    }
    auto it = std::remove(folders_.begin(), folders_.end(), nf);
    if (it == folders_.end()) return false;
    folders_.erase(it, folders_.end());
    return true;
}

GlobalSettings SiteConfig::settings() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return settings_;
}

void SiteConfig::setSettings(const GlobalSettings& s) {
    std::lock_guard<std::mutex> lk(mutex_);
    settings_ = s;
}

std::string SiteConfig::detectTerminalBinary() {
    if (const char* envTerm = std::getenv("TERMINAL"); envTerm && envTerm[0] != '\0') {
        if (isExecutableInPath(envTerm)) return envTerm;
    }
    // Check desktop environment hint first (KDE Plasma on CachyOS -> konsole)
    if (const char* desktop = std::getenv("XDG_CURRENT_DESKTOP"); desktop && std::string_view(desktop).find("KDE") != std::string_view::npos) {
        if (isExecutableInPath("konsole")) return "konsole";
    }
    static const char* kCandidates[] = {
        "konsole", "kitty", "alacritty", "ghostty", "wezterm",
        "foot", "xfce4-terminal", "gnome-terminal", "tilix", "xterm"
    };
    for (const char* bin : kCandidates) {
        if (isExecutableInPath(bin)) return bin;
    }
    return "xterm";
}

} // namespace dcsftp
