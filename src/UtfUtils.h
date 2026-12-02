#pragma once

#include "wfxplugin.h"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

namespace utf {

// UTF-8 <-> UTF-16LE (Double Commander *W functions)
std::string utf16ToUtf8(const WCHAR* s);
std::string utf16ToUtf8(const WCHAR* s, size_t len);
std::u16string utf8ToUtf16(std::string_view s);
void copyUtf8ToUtf16Buf(std::string_view src, WCHAR* dst, size_t dstCap);
void copyUtf8ToAnsiBuf(std::string_view src, char* dst, size_t dstCap);

// Path helpers
std::string normalizeWfxPath(std::string_view wfxPath);
std::string joinRemotePath(std::string_view dir, std::string_view name);
std::string parentRemotePath(std::string_view path);
std::string baseNameRemote(std::string_view path);
std::string shellSingleQuote(std::string_view s);
std::string urlEncodePath(std::string_view path);
std::string trim(std::string_view s);
std::string toLowerAscii(std::string_view s);
bool wildcardMatch(std::string_view pattern, std::string_view text, bool caseSensitive = false);

// Charset conversion via POSIX iconv (e.g. "WINDOWS-1250" <-> "UTF-8" for legacy FTP servers)
std::string convertCharset(std::string_view input, const std::string& fromCharset, const std::string& toCharset);

// Timestamps: Windows FILETIME <-> time_t
std::time_t fileTimeToUnixTime(const WFX_FILETIME& ft);
WFX_FILETIME unixTimeToFileTime(std::time_t t);

// Securely zero a std::string's buffer before releasing
void secureZero(std::string& s);

} // namespace utf
