#include "ListParser.h"
#include "UtfUtils.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <sys/stat.h>

namespace dcsftp {

namespace {

int parseMonthName(const std::string& m) {
    static const char* kMonths[12] = {
        "jan","feb","mar","apr","may","jun",
        "jul","aug","sep","oct","nov","dec"
    };
    const std::string lo = utf::toLowerAscii(m);
    for (int i = 0; i < 12; ++i) {
        if (lo == kMonths[i]) return i;
    }
    return -1;
}

uint32_t parsePermissionTriplets(std::string_view perm) {
    uint32_t mode = 0;
    if (perm.size() < 10) return 0;
    switch (perm[0]) {
        case 'd': mode |= S_IFDIR; break;
        case 'l': mode |= S_IFLNK; break;
        case 'c': mode |= S_IFCHR; break;
        case 'b': mode |= S_IFBLK; break;
        case 'p': mode |= S_IFIFO; break;
        case 's': mode |= S_IFSOCK; break;
        default:  mode |= S_IFREG; break;
    }
    if (perm[1] == 'r') mode |= 0400;
    if (perm[2] == 'w') mode |= 0200;
    if (perm[3] == 'x') mode |= 0100;
    else if (perm[3] == 's') mode |= 04100;
    else if (perm[3] == 'S') mode |= 04000;

    if (perm[4] == 'r') mode |= 0040;
    if (perm[5] == 'w') mode |= 0020;
    if (perm[6] == 'x') mode |= 0010;
    else if (perm[6] == 's') mode |= 02010;
    else if (perm[6] == 'S') mode |= 02000;

    if (perm[7] == 'r') mode |= 0004;
    if (perm[8] == 'w') mode |= 0002;
    if (perm[9] == 'x') mode |= 0001;
    else if (perm[9] == 't') mode |= 01001;
    else if (perm[9] == 'T') mode |= 01000;
    return mode;
}

std::time_t parseMlsdTime(const std::string& val) {
    if (val.size() < 14) return 0;
    std::tm tm{};
    if (std::sscanf(val.c_str(), "%4d%2d%2d%2d%2d%2d",
                    &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
                    &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6) {
        return 0;
    }
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    return timegm(&tm);
}

std::time_t parseIsoDateTime(const std::string& dateStr, const std::string& timeStr) {
    std::tm tm{};
    if (std::sscanf(dateStr.c_str(), "%4d-%2d-%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday) != 3) {
        return 0;
    }
    int hh = 0, mm = 0, ss = 0;
    std::sscanf(timeStr.c_str(), "%2d:%2d:%2d", &hh, &mm, &ss);
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    tm.tm_hour = hh;
    tm.tm_min = mm;
    tm.tm_sec = ss;
    tm.tm_isdst = -1;
    return std::mktime(&tm);
}

std::vector<std::string_view> splitLines(std::string_view text) {
    std::vector<std::string_view> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!line.empty()) lines.push_back(line);
        pos = nl + 1;
    }
    return lines;
}

} // namespace

bool ListParser::parseMlsdLine(std::string_view line, RemoteEntry& out) {
    // RFC 3659 format: fact1=val1;fact2=val2; <filename>
    size_t sp = line.find(' ');
    if (sp == std::string_view::npos || sp == 0 || sp + 1 >= line.size()) {
        return false;
    }
    std::string_view facts = line.substr(0, sp);
    std::string_view name  = line.substr(sp + 1);
    if (name.empty() || name == "." || name == "..") return false;

    out = RemoteEntry{};
    out.name = std::string(name);
    out.unixMode = S_IFREG | 0644;

    bool hasType = false;
    size_t pos = 0;
    while (pos < facts.size()) {
        size_t semi = facts.find(';', pos);
        if (semi == std::string_view::npos) semi = facts.size();
        std::string_view pair = facts.substr(pos, semi - pos);
        pos = semi + 1;
        size_t eq = pair.find('=');
        if (eq == std::string_view::npos) continue;
        std::string key = utf::toLowerAscii(pair.substr(0, eq));
        std::string val(pair.substr(eq + 1));
        if (key == "type") {
            hasType = true;
            std::string lo = utf::toLowerAscii(val);
            if (lo == "cdir" || lo == "pdir") return false;
            if (lo == "dir") {
                out.isDir = true;
                out.unixMode = (out.unixMode & 07777u) | S_IFDIR;
            } else if (lo.rfind("os.unix=slink", 0) == 0 || lo == "symlink") {
                out.isSymlink = true;
                out.unixMode = (out.unixMode & 07777u) | S_IFLNK;
                auto colon = val.find(':');
                if (colon != std::string::npos) {
                    out.linkTarget = val.substr(colon + 1);
                }
            } else {
                out.isDir = false;
                out.unixMode = (out.unixMode & 07777u) | S_IFREG;
            }
        } else if (key == "size") {
            out.size = std::strtoull(val.c_str(), nullptr, 10);
        } else if (key == "modify") {
            out.mtime = parseMlsdTime(val);
        } else if (key == "unix.mode") {
            uint32_t perms = static_cast<uint32_t>(std::strtoul(val.c_str(), nullptr, 8));
            uint32_t ftype = out.unixMode & S_IFMT;
            if (ftype == 0) ftype = out.isDir ? S_IFDIR : S_IFREG;
            out.unixMode = ftype | (perms & 07777u);
        } else if (key == "unix.owner" || key == "unix.uid") {
            if (out.owner.empty() || key == "unix.owner") out.owner = val;
        } else if (key == "unix.group" || key == "unix.gid") {
            if (out.group.empty() || key == "unix.group") out.group = val;
        }
    }
    if (out.isDir && (out.unixMode & 0777u) == 0644) {
        out.unixMode = S_IFDIR | 0755;
    }
    return hasType;
}

bool ListParser::parseUnixLine(std::string_view line, RemoteEntry& out) {
    if (line.size() < 20) return false;
    // Skip "total 123"
    if (line.rfind("total ", 0) == 0) return false;

    const char c0 = line[0];
    if (c0 != '-' && c0 != 'd' && c0 != 'l' && c0 != 'c' && c0 != 'b' && c0 != 'p' && c0 != 's') {
        return false;
    }

    // Tokenize with offsets so we preserve spaces in filenames!
    struct Tok { size_t start; size_t len; };
    std::vector<Tok> toks;
    size_t i = 0;
    const size_t n = line.size();
    while (i < n && toks.size() < 12) {
        while (i < n && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= n) break;
        size_t s = i;
        while (i < n && line[i] != ' ' && line[i] != '\t') ++i;
        toks.push_back({s, i - s});
    }
    if (toks.size() < 8) return false;

    auto tokStr = [&](size_t idx) -> std::string {
        return std::string(line.substr(toks[idx].start, toks[idx].len));
    };

    const std::string perm = tokStr(0);
    if (perm.size() < 10) return false;

    out = RemoteEntry{};
    out.unixMode  = parsePermissionTriplets(perm);
    out.isDir     = (c0 == 'd');
    out.isSymlink = (c0 == 'l');

    // Standard Unix ls -la:
    //   0:perm 1:links 2:owner 3:group 4:size 5:Mon 6:Day 7:HH:MM|Year 8+:Name
    // GNU ls -la --full-time:
    //   0:perm 1:links 2:owner 3:group 4:size 5:YYYY-MM-DD 6:HH:MM:SS.nnnn 7:+0100 8+:Name
    // Some FTP servers omit group:
    //   0:perm 1:links 2:owner 3:size 4:Mon 5:Day 6:HH:MM|Year 7+:Name
    // Device nodes have "major, minor" instead of size: skip comma.

    size_t dateIdx = 0;
    bool isoDate = false;

    // Scan tokens 3..6 to find either YYYY-MM-DD or month name (Jan..Dec)
    for (size_t idx = 3; idx < std::min<size_t>(toks.size(), 7); ++idx) {
        std::string t = tokStr(idx);
        if (t.size() == 10 && t[4] == '-' && t[7] == '-' &&
            std::isdigit(static_cast<unsigned char>(t[0]))) {
            dateIdx = idx;
            isoDate = true;
            break;
        }
        if (parseMonthName(t) >= 0) {
            dateIdx = idx;
            isoDate = false;
            break;
        }
    }
    if (dateIdx < 4) return false;

    out.owner = tokStr(2);
    if (dateIdx >= 5) {
        out.group = tokStr(3);
    }
    // Size is right before dateIdx (unless device node)
    const std::string sizeStr = tokStr(dateIdx - 1);
    out.size = std::strtoull(sizeStr.c_str(), nullptr, 10);

    size_t nameTokIdx = 0;
    if (isoDate) {
        if (dateIdx + 2 >= toks.size()) return false;
        out.mtime = parseIsoDateTime(tokStr(dateIdx), tokStr(dateIdx + 1));
        // Check if next token is timezone (+0100 / -0500 / Z)
        size_t tzIdx = dateIdx + 2;
        std::string maybeTz = tokStr(tzIdx);
        if (tzIdx + 1 < toks.size() &&
            ((maybeTz.size() == 5 && (maybeTz[0] == '+' || maybeTz[0] == '-')) || maybeTz == "Z")) {
            nameTokIdx = tzIdx + 1;
        } else {
            nameTokIdx = tzIdx;
        }
    } else {
        if (dateIdx + 3 >= toks.size()) return false;
        int mon = parseMonthName(tokStr(dateIdx));
        int day = std::atoi(tokStr(dateIdx + 1).c_str());
        std::string tOrY = tokStr(dateIdx + 2);
        std::time_t now = std::time(nullptr);
        std::tm nowTm{};
        localtime_r(&now, &nowTm);

        std::tm tm{};
        tm.tm_mon = mon;
        tm.tm_mday = day;
        tm.tm_isdst = -1;
        auto colon = tOrY.find(':');
        if (colon != std::string::npos) {
            tm.tm_year = nowTm.tm_year;
            tm.tm_hour = std::atoi(tOrY.substr(0, colon).c_str());
            tm.tm_min  = std::atoi(tOrY.substr(colon + 1).c_str());
            // If parsed date is > 1 day in the future, it belongs to previous year
            std::time_t candidate = std::mktime(&tm);
            if (candidate > now + 86400) {
                tm.tm_year -= 1;
                candidate = std::mktime(&tm);
            }
            out.mtime = candidate;
        } else {
            int yr = std::atoi(tOrY.c_str());
            tm.tm_year = yr - 1900;
            out.mtime = std::mktime(&tm);
        }
        nameTokIdx = dateIdx + 3;
    }

    if (nameTokIdx == 0 || nameTokIdx - 1 >= toks.size()) return false;
    const size_t prevEnd = toks[nameTokIdx - 1].start + toks[nameTokIdx - 1].len;
    if (prevEnd + 1 >= line.size() || (line[prevEnd] != ' ' && line[prevEnd] != '\t')) return false;
    // Preserve leading spaces in filenames (GNU/BSD ls outputs exactly 1 delimiter space after time/tz)
    std::string rawName(line.substr(prevEnd + 1));
    if (out.isSymlink) {
        auto arrow = rawName.find(" -> ");
        if (arrow != std::string::npos) {
            out.linkTarget = rawName.substr(arrow + 4);
            rawName = rawName.substr(0, arrow);
        }
    }
    if (rawName.empty() || rawName == "." || rawName == "..") return false;
    out.name = std::move(rawName);
    return true;
}

bool ListParser::parseWindowsLine(std::string_view line, RemoteEntry& out) {
    // IIS/DOS format: 01-23-24  04:56PM       <DIR>          FolderName
    // or              01-23-24  04:56PM                12345 file.txt
    if (line.size() < 20 || !std::isdigit(static_cast<unsigned char>(line[0]))) return false;
    int m = 0, d = 0, y = 0, hh = 0, mm = 0;
    char ampm[4] = {};
    int consumed = 0;
    if (std::sscanf(std::string(line).c_str(), "%2d-%2d-%4d %2d:%2d%2[APMapm]%n",
                    &m, &d, &y, &hh, &mm, ampm, &consumed) < 6 || consumed <= 0) {
        return false;
    }
    if (y < 70) y += 2000;
    else if (y < 100) y += 1900;
    if ((ampm[0] == 'P' || ampm[0] == 'p') && hh < 12) hh += 12;
    if ((ampm[0] == 'A' || ampm[0] == 'a') && hh == 12) hh = 0;

    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = d;
    tm.tm_hour = hh;
    tm.tm_min = mm;
    tm.tm_isdst = -1;

    size_t pos = static_cast<size_t>(consumed);
    while (pos < line.size() && line[pos] == ' ') ++pos;
    if (pos >= line.size()) return false;

    out = RemoteEntry{};
    out.mtime = std::mktime(&tm);

    if (line.substr(pos, 5) == "<DIR>") {
        out.isDir = true;
        out.unixMode = S_IFDIR | 0755;
        pos += 5;
    } else {
        size_t endNum = pos;
        while (endNum < line.size() && std::isdigit(static_cast<unsigned char>(line[endNum]))) ++endNum;
        if (endNum == pos) return false;
        out.size = std::strtoull(std::string(line.substr(pos, endNum - pos)).c_str(), nullptr, 10);
        out.unixMode = S_IFREG | 0644;
        pos = endNum;
    }
    while (pos < line.size() && line[pos] == ' ') ++pos;
    if (pos >= line.size()) return false;
    std::string name(line.substr(pos));
    if (name == "." || name == "..") return false;
    out.name = std::move(name);
    return true;
}

std::vector<RemoteEntry> ListParser::parseMlsd(std::string_view text) {
    std::vector<RemoteEntry> res;
    for (auto line : splitLines(text)) {
        RemoteEntry e;
        if (parseMlsdLine(line, e)) {
            res.push_back(std::move(e));
        }
    }
    return res;
}

std::vector<RemoteEntry> ListParser::parseList(std::string_view text) {
    std::vector<RemoteEntry> res;
    for (auto line : splitLines(text)) {
        RemoteEntry e;
        if (parseUnixLine(line, e) || parseWindowsLine(line, e)) {
            res.push_back(std::move(e));
        }
    }
    return res;
}

} // namespace dcsftp
