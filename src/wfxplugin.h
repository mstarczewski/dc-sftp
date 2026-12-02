// Double Commander / Total Commander File System (WFX) + Extension API header.
// Struct layouts verified against Double Commander x86_64 Linux binaries (/usr/lib/doublecmd/plugins/wfx/ftp/ftp.wfx).
#pragma once

#include <cstddef>
#include <cstdint>

#define DCPCALL
#define DCPEXPORT extern "C" __attribute__((visibility("default")))

using HANDLE = void*;
using HWND   = void*;
using WCHAR  = uint16_t;   // UTF-16LE (NOT Linux 4-byte wchar_t!)
using DWORD  = uint32_t;
using BOOL   = int32_t;

inline const HANDLE WFX_INVALID_HANDLE_VALUE = reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1));

// Double Commander on Linux uses PATH_MAX = 4096 in WIN32_FIND_DATA* and FsDefaultParamStruct!
constexpr int WFX_MAX_PATH    = 4096;
constexpr int DC_EXT_MAX_PATH = 16384; // Verified from Double Commander x86_64 binaries

// File attributes (Windows + Double Commander Unix extension)
constexpr DWORD WFX_FA_READONLY  = 0x00000001u;
constexpr DWORD WFX_FA_HIDDEN    = 0x00000002u;
constexpr DWORD WFX_FA_SYSTEM    = 0x00000004u;
constexpr DWORD WFX_FA_VOLUMEID  = 0x00000008u;
constexpr DWORD WFX_FA_DIRECTORY = 0x00000010u;
constexpr DWORD WFX_FA_ARCHIVE   = 0x00000020u;
constexpr DWORD WFX_FA_SYMLINK   = 0x00000400u; // FILE_ATTRIBUTE_REPARSE_POINT
constexpr DWORD WFX_FA_UNIX_MODE = 0x80000000u; // dwReserved0 holds POSIX st_mode!

// Ids for FsGetFile / FsPutFile / FsRenMovFile
constexpr int FS_FILE_OK                  = 0;
constexpr int FS_FILE_EXISTS              = 1;
constexpr int FS_FILE_NOTFOUND            = 2;
constexpr int FS_FILE_READERROR           = 3;
constexpr int FS_FILE_WRITEERROR          = 4;
constexpr int FS_FILE_USERABORT           = 5;
constexpr int FS_FILE_NOTSUPPORTED        = 6;
constexpr int FS_FILE_EXISTSRESUMEALLOWED = 7;

// Ids for FsExecuteFile
constexpr int FS_EXEC_OK       = 0;
constexpr int FS_EXEC_ERROR    = 1;
constexpr int FS_EXEC_YOURSELF = -1;
constexpr int FS_EXEC_SYMLINK  = -2;

// CopyFlags for FsGetFile / FsPutFile
constexpr int FS_COPYFLAGS_OVERWRITE           = 1;
constexpr int FS_COPYFLAGS_RESUME              = 2;
constexpr int FS_COPYFLAGS_MOVE                = 4;
constexpr int FS_COPYFLAGS_EXISTS_SAMECASE     = 8;
constexpr int FS_COPYFLAGS_EXISTS_DIFFERENTCASE= 16;

// Flags for tRequestProc
constexpr int RT_Other                = 0;
constexpr int RT_UserName             = 1;
constexpr int RT_Password             = 2;
constexpr int RT_Account              = 3;
constexpr int RT_UserNameFirewall     = 4;
constexpr int RT_PasswordFirewall     = 5;
constexpr int RT_TargetDir            = 6;
constexpr int RT_URL                  = 7;
constexpr int RT_MsgOK                = 8;
constexpr int RT_MsgYesNo             = 9;
constexpr int RT_MsgOKCancel          = 10;

// Flags for tLogProc
constexpr int MSGTYPE_CONNECT         = 1;
constexpr int MSGTYPE_DISCONNECT      = 2;
constexpr int MSGTYPE_DETAILS         = 3;
constexpr int MSGTYPE_TRANSFERCOMPLETE= 4;
constexpr int MSGTYPE_CONNECTCOMPLETE = 5;
constexpr int MSGTYPE_IMPORTANTERROR  = 6;
constexpr int MSGTYPE_OPERATIONCOMPLETE = 7;

// Flags for FsStatusInfo
constexpr int FS_STATUS_START         = 0;
constexpr int FS_STATUS_END           = 1;

constexpr int FS_STATUS_OP_LIST       = 1;
constexpr int FS_STATUS_OP_GET_SINGLE = 2;
constexpr int FS_STATUS_OP_GET_MULTI  = 3;
constexpr int FS_STATUS_OP_PUT_SINGLE = 4;
constexpr int FS_STATUS_OP_PUT_MULTI  = 5;
constexpr int FS_STATUS_OP_RENMOV_SINGLE = 6;
constexpr int FS_STATUS_OP_RENMOV_MULTI  = 7;
constexpr int FS_STATUS_OP_DELETE     = 8;
constexpr int FS_STATUS_OP_ATTRIB     = 9;
constexpr int FS_STATUS_OP_MKDIR      = 10;
constexpr int FS_STATUS_OP_EXEC       = 11;
constexpr int FS_STATUS_OP_CALCSIZE   = 12;
constexpr int FS_STATUS_OP_SEARCH     = 13;
constexpr int FS_STATUS_OP_SEARCH_TEXT= 14;
constexpr int FS_STATUS_OP_SYNC_SEARCH= 15;
constexpr int FS_STATUS_OP_SYNC_GET   = 16;
constexpr int FS_STATUS_OP_SYNC_PUT   = 17;
constexpr int FS_STATUS_OP_SYNC_DELETE= 18;
constexpr int FS_STATUS_OP_GET_MULTI_THREAD = 19;
constexpr int FS_STATUS_OP_PUT_MULTI_THREAD = 20;

// Flags for FsGetBackgroundFlags
constexpr int BG_DOWNLOAD = 1;
constexpr int BG_UPLOAD   = 2;
constexpr int BG_ASK_USER = 4;

// Flags for FsExtractCustomIcon
constexpr int FS_ICONFLAG_SMALL        = 1;
constexpr int FS_ICONFLAG_BACKGROUND   = 2;
constexpr int FS_ICON_USEDEFAULT       = 0;
constexpr int FS_ICON_EXTRACTED        = 1;
constexpr int FS_ICON_EXTRACTED_DESTROY= 2;
constexpr int FS_ICON_DELAYED          = 3;

// Content (WDX-in-WFX) field types
constexpr int FT_NOMOREFIELDS = 0;
constexpr int FT_NUMERIC_32   = 1;
constexpr int FT_NUMERIC_64   = 2;
constexpr int FT_STRING       = 8;
constexpr int FT_STRINGW      = 11;
constexpr int FT_FIELDEMPTY   = -3;
constexpr int FT_NOSUCHFIELD  = -1;

// MessageBox flags (Double Commander Extension API)
constexpr long DC_MB_OK              = 0x00000000L;
constexpr long DC_MB_OKCANCEL        = 0x00000001L;
constexpr long DC_MB_YESNO           = 0x00000004L;
constexpr long DC_MB_ICONERROR       = 0x00000010L;
constexpr long DC_MB_ICONQUESTION    = 0x00000020L;
constexpr long DC_MB_ICONWARNING     = 0x00000030L;
constexpr long DC_MB_ICONINFORMATION = 0x00000040L;

constexpr int DC_IDOK     = 1;
constexpr int DC_IDCANCEL = 2;
constexpr int DC_IDYES    = 6;
constexpr int DC_IDNO     = 7;

#pragma pack(push, 1)

struct WFX_FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct WIN32_FIND_DATAA {
    DWORD        dwFileAttributes;
    WFX_FILETIME ftCreationTime;
    WFX_FILETIME ftLastAccessTime;
    WFX_FILETIME ftLastWriteTime;
    DWORD        nFileSizeHigh;
    DWORD        nFileSizeLow;
    DWORD        dwReserved0;
    DWORD        dwReserved1;
    char         cFileName[WFX_MAX_PATH];
    char         cAlternateFileName[14];
};

struct WIN32_FIND_DATAW {
    DWORD        dwFileAttributes;
    WFX_FILETIME ftCreationTime;
    WFX_FILETIME ftLastAccessTime;
    WFX_FILETIME ftLastWriteTime;
    DWORD        nFileSizeHigh;
    DWORD        nFileSizeLow;
    DWORD        dwReserved0;
    DWORD        dwReserved1;
    WCHAR        cFileName[WFX_MAX_PATH];
    WCHAR        cAlternateFileName[14];
};

struct RemoteInfoStruct {
    DWORD        SizeLow;
    DWORD        SizeHigh;
    WFX_FILETIME LastWriteTime;
    int32_t      Attr;
};

struct FsDefaultParamStruct {
    int32_t size;
    DWORD   PluginInterfaceVersionLow;
    DWORD   PluginInterfaceVersionHi;
    char    DefaultIniName[WFX_MAX_PATH];
};

// Callback types
using tProgressProc  = int  (DCPCALL *)(int PluginNr, char* SourceName, char* TargetName, int PercentDone);
using tProgressProcW = int  (DCPCALL *)(int PluginNr, WCHAR* SourceName, WCHAR* TargetName, int PercentDone);
using tLogProc       = void (DCPCALL *)(int PluginNr, int MsgType, char* LogString);
using tLogProcW      = void (DCPCALL *)(int PluginNr, int MsgType, WCHAR* LogString);
using tRequestProc   = BOOL (DCPCALL *)(int PluginNr, int RequestType, char* CustomTitle, char* CustomText, char* ReturnedText, int maxlen);
using tRequestProcW  = BOOL (DCPCALL *)(int PluginNr, int RequestType, WCHAR* CustomTitle, WCHAR* CustomText, WCHAR* ReturnedText, int maxlen);

// Double Commander Extension API
using tDlgProc           = intptr_t (DCPCALL *)(uintptr_t pDlg, char* DlgItemName, intptr_t Msg, intptr_t wParam, intptr_t lParam);
using tInputBoxProc      = BOOL     (DCPCALL *)(const char* Caption, const char* Prompt, BOOL MaskInput, char* Value, int32_t ValueMaxLen);
using tMessageBoxProc    = int32_t  (DCPCALL *)(const char* Text, const char* Caption, long Flags);
using tDialogBoxLFMProc  = BOOL     (DCPCALL *)(intptr_t LFMData, unsigned long DataSize, tDlgProc DlgProc);
using tDialogBoxLRSProc  = BOOL     (DCPCALL *)(intptr_t LRSData, unsigned long DataSize, tDlgProc DlgProc);
using tDialogBoxLFMFileProc = BOOL  (DCPCALL *)(const char* LFMFileName, tDlgProc DlgProc);
using tSendDlgMsgProc    = intptr_t (DCPCALL *)(uintptr_t pDlg, char* DlgItemName, intptr_t Msg, intptr_t wParam, intptr_t lParam);

struct tExtensionStartupInfo {
    uint32_t StructSize;
    char PluginDir[DC_EXT_MAX_PATH];
    char PluginConfDir[DC_EXT_MAX_PATH];
    tInputBoxProc InputBox;
    tMessageBoxProc MessageBox;
    tDialogBoxLFMProc DialogBoxLFM;
    tDialogBoxLRSProc DialogBoxLRS;
    tDialogBoxLFMFileProc DialogBoxLFMFile;
    tSendDlgMsgProc SendDlgMsg;
    uint8_t Reserved[4096 * sizeof(void*)];
};

#pragma pack(pop)

// ABI assertions verified against Double Commander Linux x86_64 binaries
static_assert(sizeof(WFX_FILETIME) == 8, "WFX_FILETIME must be 8 bytes");
static_assert(offsetof(WIN32_FIND_DATAW, ftLastWriteTime) == 0x14, "ftLastWriteTime offset must match DC ABI");
static_assert(offsetof(WIN32_FIND_DATAW, nFileSizeHigh) == 0x1c, "nFileSizeHigh offset must match DC ABI");
static_assert(offsetof(WIN32_FIND_DATAW, nFileSizeLow) == 0x20, "nFileSizeLow offset must match DC ABI");
static_assert(offsetof(WIN32_FIND_DATAW, cFileName) == 0x2c, "cFileName offset must match DC ABI");
static_assert(sizeof(WIN32_FIND_DATAW) == 0x2048, "WIN32_FIND_DATAW size must match DC Linux ABI (0x2048)");
static_assert(offsetof(FsDefaultParamStruct, DefaultIniName) == 0x0c, "DefaultIniName offset must match DC ABI");
static_assert(sizeof(tExtensionStartupInfo) == 65588, "tExtensionStartupInfo size must match DC ABI");
static_assert(offsetof(tExtensionStartupInfo, InputBox) == 0x8004, "InputBox offset must match DC ABI");
static_assert(offsetof(tExtensionStartupInfo, MessageBox) == 0x800c, "MessageBox offset must match DC ABI");
