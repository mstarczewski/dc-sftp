#pragma once

#include "RemoteBackend.h"

#include <string>
#include <string_view>
#include <vector>

namespace dcsftp {

// Robust directory listing parsers for FTP (RFC 3659 MLSD, Unix LIST, Windows IIS LIST)
// and SSH/SCP `ls -la --full-time` / `ls -la`.
class ListParser {
public:
    static std::vector<RemoteEntry> parseMlsd(std::string_view text);
    static std::vector<RemoteEntry> parseList(std::string_view text);

    static bool parseMlsdLine(std::string_view line, RemoteEntry& out);
    static bool parseUnixLine(std::string_view line, RemoteEntry& out);
    static bool parseWindowsLine(std::string_view line, RemoteEntry& out);
};

} // namespace dcsftp
