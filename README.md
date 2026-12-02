# dc-sftp

[![Build Status](https://github.com/mstarczewski/dc-sftp/actions/workflows/ci.yml/badge.svg)](https://github.com/mstarczewski/dc-sftp/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/mstarczewski/dc-sftp?include_prereleases&label=Release)](https://github.com/mstarczewski/dc-sftp/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/mstarczewski/dc-sftp/total?label=Downloads)](https://github.com/mstarczewski/dc-sftp/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[![Linux](https://img.shields.io/badge/Linux-CachyOS%20%2F%20Arch%20(Qt6)-success?logo=linux&logoColor=white)](#installation-in-double-commander)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)](#building-from-source)
[![Protocols](https://img.shields.io/badge/Protocols-SFTP%20%7C%20SCP%20%7C%20FTP%20%7C%20FTPS-blue)](#features)
[![Qt 6](https://img.shields.io/badge/Qt-6-41CD52?logo=qt&logoColor=white)](#requirements)

Native C++20 **WFX (File System)** plugin for **Double Commander (Qt6)** on Linux (CachyOS / Arch Linux) providing fast, reliable **SFTP, SCP, FTP, and FTPS** with direct **panel-to-panel RAM streaming** (e.g., Proxmox LXC A ↔ LXC B without temporary disk files), **server-side remote search & quick editor**, **remote file creation**, **connection import**, and integrated **SSH terminal launching**.

---

## Features

- **Protocols:**
  - **SFTP** via `libssh` with pipelined asynchronous I/O (`sftp_aio_begin_read/write`) for high-throughput LAN/Proxmox transfers, full `~/.ssh/config` (`Host *` + `Include`), `ssh-agent` auto-discovery, Ed25519/ECDSA/RSA keys, `ProxyJump`, symlinks (`ln -s`), TCP keep-alive, bandwidth throttling, and automatic fallback from `/` to login home directory on restricted external SFTP servers.
  - **SCP** via SSH exec channels (works on minimal hosts / OpenWrt / Alpine LXCs without `sftp-server`, preserves leading spaces and special characters via `QUOTING_STYLE=literal`, and automatically falls back when `sftp-server` is unavailable).
  - **FTP / FTPS (Explicit & Implicit TLS)** via `libcurl` with persistent connection reuse, TLS 1.3 + TLS session resumption (for `vsftpd` / `ProFTPD` / FileZilla Server), RFC 3659 `MLSD` with automatic fallback to `LIST -a` / `LIST`, automatic `EPSV` → `PASV` fallback, filename charset conversion (`UTF-8`, `WINDOWS-1250`, `ISO-8859-2`, `CP852`), SOCKS5/HTTP proxy, speed limit, custom init commands, keep-alive, and auto-reconnect.
- **Cross-Panel Direct Streaming (`F5` / `F6` between two remote panels):**
  - Open **LXC A** in the left panel and **LXC B** in the right panel and press `F5` (Copy) or `F6` (Move): data streams directly through a 4 MiB in-RAM ring buffer with simultaneous network read/write and zero temporary disk files.
  - Works across any protocol combination (`SFTP ↔ SFTP`, `SFTP ↔ FTP`, `SCP ↔ FTP`, `FTP ↔ FTP`).
- **Quick Tools Folder (`[!dc-sftp tools]` pinned #1 at the top of every remote directory):**
  - Press `Enter` on `[!dc-sftp tools]` for quick keyboard access to **Open SSH Terminal Here**, **Find & Search Files**, **New File**, **Create Symlink**, **Run Raw Command**, **Connection Properties**, and **Disconnect** (or press `Alt+Enter` on it for an instant Qt6 popup menu at cursor).
  - Automatically suppressed during bulk copy/move/delete/size operations (`FsStatusInfoW`), and can be toggled in `<Settings>`.
- **Remote Search (`find` / `search` — fast replacement for `Alt+F7` in WFX):**
  - Uses server-side `find` and `grep -rnI` over SSH on SFTP/SCP (milliseconds across an entire LXC!), and cancellable recursive traversal on FTP/FTPS.
  - Supports **Go to Directory**, built-in **Edit File** quick text editor, **Properties / `chmod`**, **Open SSH Here**, and **Copy Path**.
- **Remote File Creation (`new` / `touch` — replacement for `Shift+F4` in WFX):**
  - Type `new [filename]` in DC's command line (or open `[!dc-sftp tools]`) for a Qt6 file creation & quick-edit dialog (with LF/CRLF selector), or `touch filename` for an instant empty file.
- **Connection Importer (`<Import connections>`):**
  - One-click import with preview checkboxes from **Double Commander (`ftp.ini`)**, **FileZilla (`sitemanager.xml`)**, and **WinSCP (`WinSCP.ini`)**, plus automatic `_ssh_config/` discovery from `~/.ssh/config`.
- **Integrated SSH Terminal Launcher:**
  - Inside any SFTP/SCP folder, type `ssh` (or use `[!dc-sftp tools]`) to open your auto-detected terminal emulator (`konsole`, `kitty`, `alacritty`, `ghostty`, `wezterm`, `foot`, `xterm`, or `$TERMINAL`) directly inside the current remote directory.
- **Native Qt6 UI & 3-Layer Password Storage:**
  - Virtual folder tree (`F7` creates folders), Qt6 **Site Editor** with live **Test Connection**, **Settings**, **SSH Host Key Verification**, **Password / Passphrase** prompt, and **Remote Properties / `chmod`** (`Alt+Enter`).
  - Persistent password storage via **KWallet / Secret Service** (`libsecret-1`) with automatic **AES-256-GCM encrypted local vault (`dcsftp.vault`, `0600`)** fallback + zeroed in-RAM TTL cache.
  - Custom Double Commander columns (WDX-in-WFX): `Permissions`, `Octal Mode`, `Owner`, `Group`, `Link Target`.

---

## Command Line Shortcuts (inside any remote folder)

Type directly in Double Commander's bottom command line bar:

| Command | Action |
| :--- | :--- |
| `ssh` / `terminal` | Open auto-detected terminal with SSH in the current remote directory |
| `find [pattern]` / `search` | Open Qt6 Remote Search (server-side `find`/`grep` on SSH, recursive scan on FTP) |
| `new [filename]` | Open Qt6 Create New Remote File & Quick Editor dialog |
| `touch <filename>` | Create an empty remote file immediately |
| `chmod <octal> <file>` | Change POSIX permissions (e.g. `chmod 755 deploy.sh`) |
| `ln <target> <link>` | Create a symlink on SFTP/SCP |
| `import` | Open Connection Importer (DC `ftp.ini`, FileZilla, WinSCP) |
| `help` | Print command list to Double Commander log |
| `<other>` | Execute raw FTP command or remote SSH shell command (output in DC log) |

---

## Requirements

Primary target: **CachyOS / Arch Linux** with **Double Commander (Qt6)** (`x86_64-Linux-qt6`). Other Linux distributions work by building from source.

### CachyOS / Arch Linux / EndeavourOS / Manjaro
```bash
sudo pacman -S --needed base-devel cmake ninja curl libssh libsecret openssl qt6-base
```

> `qt6-base` and `libsecret` are optional (pass `-DENABLE_QT6_DIALOG=OFF` and/or `-DENABLE_LIBSECRET=OFF` to build without them).

---

## Building from Source

```bash
git clone https://github.com/mstarczewski/dc-sftp.git
cd dc-sftp
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure -V
```

The compiled plugin is created at `build/dcsftp.wfx`.

Optional install to user directory (`~/.local/lib/doublecmd/wfx/dcsftp.wfx`):
```bash
cmake --install build
```

---

## Installation in Double Commander

1. Download `dcsftp.wfx` from the [latest release](https://github.com/mstarczewski/dc-sftp/releases/latest) or build from source.
2. Open **Configuration → Options → Plugins → Plugins WFX (File systems)**.
3. Click **Add** and select `build/dcsftp.wfx` (or `~/.local/lib/doublecmd/wfx/dcsftp.wfx`).
4. Open **Network (`\\\`) → `dc-sftp`** in either panel to add connections (`<New connection>`), import existing sites (`<Import connections>`), or browse `~/.ssh/config` hosts under `_ssh_config`.
5. Restart Double Commander if replacing an already-loaded plugin binary.

---

## License

Licensed under the [MIT License](LICENSE).
