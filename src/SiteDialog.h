#pragma once

#include "PasswordStore.h"
#include "RemoteBackend.h"
#include "SiteConfig.h"

#include <optional>
#include <string>

namespace dcsftp {

struct SiteEditorResult {
    bool saved = false;
    bool deleted = false;
    bool openSsh = false;
    SiteProfile profile;
    std::string newPassword;
    bool passwordChanged = false;

    ~SiteEditorResult() { utf::secureZero(newPassword); }
    SiteEditorResult() = default;
    SiteEditorResult(SiteEditorResult&&) noexcept = default;
    SiteEditorResult& operator=(SiteEditorResult&&) noexcept = default;
    SiteEditorResult(const SiteEditorResult&) = default;
    SiteEditorResult& operator=(const SiteEditorResult&) = default;
};

struct PropertiesResult {
    bool chmodApplied = false;
    uint32_t newMode = 0;
    bool openSsh = false;
    std::string navigateToRemoteDir; // Non-empty if user jumped from embedded Search
};

struct SearchDialogResult {
    bool navigate = false;
    std::string targetRemoteDir;     // Remote directory to jump Double Commander into
};

struct CreateFileResult {
    bool created = false;
    std::string fullRemotePath;
};

struct ToolsMenuResult {
    std::string navigateToRemoteDir; // Non-empty if user jumped via Search
    bool disconnected = false;
};

// Registers Qt6 dialog handlers into PasswordStore (call once on plugin init)
void registerQtDialogHandlers();

// Quick popup menu at cursor for [!dc-sftp tools] inside any remote directory
ToolsMenuResult showRemoteToolsMenu(const SiteProfile& site, const std::string& remoteDir);

// Direct prompt dialogs for creating a remote symlink or executing a raw SSH/FTP command
bool showCreateSymlinkDialog(const SiteProfile& site, const std::string& remoteDir);
void showRunRawCommandDialog(const SiteProfile& site, const std::string& remoteDir);

// Native Qt6 Site Editor (Add / Edit connection with Test Connection & Open SSH buttons)
SiteEditorResult showSiteEditorDialog(const SiteProfile& initial, bool isNewSite);

// Native Qt6 Global Settings Dialog (Terminal auto-detect, cache TTL, SFTP AIO tuning, Import)
bool showGlobalSettingsDialog();

// Native Qt6 Import Connections Dialog (Double Commander ftp.ini, FileZilla XML, WinSCP.ini)
int showImportConnectionsDialog();

// Native Qt6 Remote Search Dialog (server-side find/grep on SSH, recursive scan on FTP)
SearchDialogResult showRemoteSearchDialog(const SiteProfile& site,
                                          const std::string& startRemoteDir,
                                          const std::string& initialPattern = "*");

// Native Qt6 Create New Remote File Dialog (Shift+F4 alternative with quick content editor)
CreateFileResult showCreateFileDialog(const SiteProfile& site,
                                      const std::string& remoteDir,
                                      const std::string& initialName = {});

// Native Qt6 Password / Passphrase Prompt Dialog
PasswordPromptResult showPasswordPromptDialog(const SiteProfile& site,
                                              const std::string& promptText,
                                              bool askUsername);

// Native Qt6 SSH Host Key Verification Dialog
bool showHostKeyVerifyDialog(const HostKeyVerifyInfo& info);

// Native Qt6 Remote File / Directory Properties + chmod + Tools (SSH / Search / New File)
PropertiesResult showRemotePropertiesDialog(const SiteProfile& site,
                                            const std::string& remotePath,
                                            const RemoteEntry& entry);

} // namespace dcsftp
