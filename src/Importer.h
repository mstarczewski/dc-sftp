#pragma once

#include "SiteConfig.h"

#include <string>
#include <vector>

namespace dcsftp {

struct ImportedSite {
    SiteProfile profile;
    std::string sourceLabel; // e.g. "Double Commander ftp.ini", "FileZilla", "WinSCP"
};

class Importer {
public:
    // Import from Double Commander's built-in ftp.wfx configuration (ftp.ini / wfx.ini)
    static std::vector<ImportedSite> importDoubleCommanderFtpIni(const std::string& path);

    // Import from FileZilla's sitemanager.xml (preserving folder hierarchy)
    static std::vector<ImportedSite> importFileZillaXml(const std::string& path);

    // Import from WinSCP's WinSCP.ini ([Sessions\...])
    static std::vector<ImportedSite> importWinScpIni(const std::string& path);

    // Auto-detect default Double Commander ftp.ini path (or empty if not found)
    static std::string detectDoubleCommanderFtpIni();

    // Auto-detect default FileZilla sitemanager.xml path (or empty if not found)
    static std::string detectFileZillaXml();
};

} // namespace dcsftp
