#include "UtfUtils.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iconv.h>

namespace utf {

namespace {
constexpr uint64_t kEpochDiffSecs = 11644473600ULL; // 1601-01-01 to 1970-01-01
constexpr uint64_t kTicksPerSec   = 10000000ULL;    // 100-ns intervals
} // namespace

std::string utf16ToUtf8(const WCHAR* s) {
    if (!s) return {};
    size_t len = 0;
    while (s[len] != 0) ++len;
    return utf16ToUtf8(s, len);
}

std::string utf16ToUtf8(const WCHAR* s, size_t len) {
    if (!s || len == 0) return {};
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        uint32_t cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len) {
            uint32_t lo = s[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                ++i;
            }
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::u16string utf8ToUtf16(std::string_view s) {
    std::u16string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0;
        if (c < 0x80) {
            cp = c;
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
            cp = ((c & 0x1F) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3F);
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
            cp = ((c & 0x0F) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3F);
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
            cp = ((c & 0x07) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3F);
            i += 4;
        } else {
            cp = 0xFFFD;
            ++i;
        }
        if (cp <= 0xFFFF) {
            out.push_back(static_cast<char16_t>(cp));
        } else {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 | (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 | (cp & 0x3FF)));
        }
    }
    return out;
}

void copyUtf8ToUtf16Buf(std::string_view src, WCHAR* dst, size_t dstCap) {
    if (!dst || dstCap == 0) return;
    auto u16 = utf8ToUtf16(src);
    const size_t n = std::min(u16.size(), dstCap - 1);
    for (size_t i = 0; i < n; ++i) {
        dst[i] = static_cast<WCHAR>(u16[i]);
    }
    dst[n] = 0;
}

void copyUtf8ToAnsiBuf(std::string_view src, char* dst, size_t dstCap) {
    if (!dst || dstCap == 0) return;
    const size_t n = std::min(src.size(), dstCap - 1);
    if (n > 0) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

std::string normalizeWfxPath(std::string_view wfxPath) {
    std::string s(wfxPath);
    std::replace(s.begin(), s.end(), '\\', '/');
    // Collapse multiple slashes
    std::string out;
    out.reserve(s.size() + 1);
    if (s.empty() || s.front() != '/') out.push_back('/');
    for (char ch : s) {
        if (ch == '/' && !out.empty() && out.back() == '/') continue;
        out.push_back(ch);
    }
    if (out.size() > 1 && out.back() == '/') {
        out.pop_back();
    }
    return out;
}

std::string joinRemotePath(std::string_view dir, std::string_view name) {
    std::string d(dir);
    std::string n(name);
    while (!n.empty() && n.front() == '/') n.erase(n.begin());
    if (d.empty() || d == "/") return "/" + n;
    while (d.size() > 1 && d.back() == '/') d.pop_back();
    if (n.empty()) return d;
    return d + "/" + n;
}

std::string parentRemotePath(std::string_view path) {
    std::string p(path);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    auto pos = p.find_last_of('/');
    if (pos == std::string::npos || pos == 0) return "/";
    return p.substr(0, pos);
}

std::string baseNameRemote(std::string_view path) {
    std::string p(path);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    auto pos = p.find_last_of('/');
    if (pos == std::string::npos) return p;
    return p.substr(pos + 1);
}

std::string shellSingleQuote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    out.push_back('\'');
    for (char ch : s) {
        if (ch == '\'') {
            out += "'\\''";
        } else {
            out.push_back(ch);
        }
    }
    out.push_back('\'');
    return out;
}

std::string urlEncodePath(std::string_view path) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(path.size() * 3 / 2);
    for (unsigned char c : path) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '/' || c == '-' ||
            c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

std::string trim(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(start, end - start));
}

std::string toLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool wildcardMatch(std::string_view pattern, std::string_view text, bool caseSensitive) {
    size_t p = 0, t = 0;
    size_t starP = std::string_view::npos;
    size_t starT = 0;
    auto eq = [caseSensitive](char a, char b) {
        if (caseSensitive) return a == b;
        return std::tolower(static_cast<unsigned char>(a)) ==
               std::tolower(static_cast<unsigned char>(b));
    };
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || eq(pattern[p], text[t]))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            starP = p++;
            starT = t;
        } else if (starP != std::string_view::npos) {
            p = starP + 1;
            t = ++starT;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

std::string convertCharset(std::string_view input, const std::string& fromCharset, const std::string& toCharset) {
    if (input.empty()) return {};
    const std::string f = toLowerAscii(fromCharset);
    const std::string t = toLowerAscii(toCharset);
    if (f.empty() || t.empty() || f == t ||
        ((f == "utf-8" || f == "utf8") && (t == "utf-8" || t == "utf8"))) {
        return std::string(input);
    }

    std::string target = toCharset + "//TRANSLIT//IGNORE";
    iconv_t cd = ::iconv_open(target.c_str(), fromCharset.c_str());
    if (cd == reinterpret_cast<iconv_t>(-1)) {
        cd = ::iconv_open(toCharset.c_str(), fromCharset.c_str());
        if (cd == reinterpret_cast<iconv_t>(-1)) {
            return std::string(input);
        }
    }

    std::string inCopy(input);
    char* inPtr = inCopy.data();
    size_t inLeft = inCopy.size();

    std::string out(input.size() * 4 + 16, '\0');
    char* outPtr = out.data();
    size_t outLeft = out.size();

    while (inLeft > 0) {
        size_t res = ::iconv(cd, &inPtr, &inLeft, &outPtr, &outLeft);
        if (res == static_cast<size_t>(-1)) {
            if (errno == E2BIG) {
                size_t used = out.size() - outLeft;
                out.resize(out.size() * 2);
                outPtr = out.data() + used;
                outLeft = out.size() - used;
            } else {
                // Skip undecodable byte gracefully
                if (outLeft > 0) {
                    *outPtr++ = '?';
                    --outLeft;
                }
                ++inPtr;
                --inLeft;
            }
        }
    }
    ::iconv_close(cd);
    out.resize(out.size() - outLeft);
    return out;
}

std::time_t fileTimeToUnixTime(const WFX_FILETIME& ft) {
    uint64_t v = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    uint64_t secs = v / kTicksPerSec;
    if (secs <= kEpochDiffSecs) return 0;
    return static_cast<std::time_t>(secs - kEpochDiffSecs);
}

WFX_FILETIME unixTimeToFileTime(std::time_t t) {
    if (t <= 0) {
        return WFX_FILETIME{0, 0};
    }
    uint64_t v = (static_cast<uint64_t>(t) + kEpochDiffSecs) * kTicksPerSec;
    return WFX_FILETIME{
        static_cast<DWORD>(v & 0xFFFFFFFFULL),
        static_cast<DWORD>((v >> 32) & 0xFFFFFFFFULL)
    };
}

void secureZero(std::string& s) {
    if (!s.empty()) {
        volatile char* p = s.data();
        for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    }
    s.clear();
    s.shrink_to_fit();
}

} // namespace utf
